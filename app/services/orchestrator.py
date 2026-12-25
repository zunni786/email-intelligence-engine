"""Phase 4 orchestrator: 5-layer pipeline, Smart Cache, and background queue.

Each domain runs Crawling -> OSINT -> Gemini AI -> Permutation -> SMTP
Verification, then its enriched records are persisted with
``MongoDatabase.save_domain_scan``. Network, AI, and parser failures are
isolated per stage so one bad source never crashes a bulk queue.
"""

from __future__ import annotations

import inspect
import logging
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from app.config import Settings, get_settings
from app.database import MongoDatabase, get_database
from app.models import (
    BulkScanResponse,
    DomainDetailResponse,
    DomainRecord,
    DomainScanStatus,
    EmailPattern,
    EmailRecord,
    EmailSource,
    EmailStatusLabel,
    ScanJob,
    ScanJobMode,
    ScanJobStatus,
    SingleScanResponse,
    SmtpStatus,
    VerificationResult,
    normalize_domain,
)
from app.services.ai_engine import (
    AiAnalysisResult,
    AiEngine,
    EmailClassification as AiEmailClassification,
    build_fallback_analysis,
    classify_email,
)
from app.services.crawler import (
    CrawlResult,
    DeepWebsiteCrawler,
    DiscoveredEmail,
    add_discovered_email,
    clean_message,
)
from app.services.osint import OsintReport, OsintService
from app.services.permutator import (
    EmailPermutator,
    PermutationResult,
)
from app.services.verifier import (
    DomainVerificationReport,
    EmailVerifier,
    VerificationCandidate,
    compute_authenticity_score,
    is_disposable_email,
    is_role_based_email,
    parse_email,
    should_keep_verified_email,
)

logger = logging.getLogger(__name__)

PIPELINE_SOURCE_PRIORITY: dict[EmailSource, int] = {
    EmailSource.CAREERS_PAGE: 7,
    EmailSource.WEBSITE_CRAWL: 6,
    EmailSource.PDF_DOCUMENT: 5,
    EmailSource.WAYBACK_MACHINE: 4,
    EmailSource.GITHUB_OSINT: 3,
    EmailSource.SEARCH_DORK: 2,
    EmailSource.AI_PERMUTATION: 1,
}

TEAM_TEXT_CHAR_LIMIT = 15000
SOURCE_URL_MAX_CHARS = 4096
MAX_ERROR_MESSAGE_CHARS = 320
TERMINAL_JOB_STATUSES = frozenset(
    {
        ScanJobStatus.COMPLETED.value,
        ScanJobStatus.FAILED.value,
        ScanJobStatus.CANCELLED.value,
    }
)

# Ordered pipeline stages and their share of one domain's overall progress.
SCAN_STAGE_ORDER: tuple[str, ...] = (
    "crawl",
    "osint",
    "gemini",
    "permute",
    "verify",
    "save",
)
SCAN_STAGE_WEIGHTS: dict[str, float] = {
    "crawl": 0.30,
    "osint": 0.15,
    "gemini": 0.15,
    "permute": 0.08,
    "verify": 0.27,
    "save": 0.05,
}
SCAN_STAGE_START: dict[str, float] = {
    stage: sum(SCAN_STAGE_WEIGHTS[item] for item in SCAN_STAGE_ORDER[:index])
    for index, stage in enumerate(SCAN_STAGE_ORDER)
}
SCAN_STAGE_INDEX: dict[str, int] = {
    stage: index for index, stage in enumerate(SCAN_STAGE_ORDER, start=1)
}


class ScanCancelledError(Exception):
    """Raised internally when a running scan job is cancelled mid-domain."""


def _filter_supported_kwargs(
    func: Any, candidates: Mapping[str, Any]
) -> dict[str, Any]:
    """Keep only keyword arguments accepted by ``func``.

    This keeps the orchestrator compatible with lightweight test doubles and
    older stage implementations that do not declare the optional ``quick``,
    ``progress_fn``, or ``should_cancel`` keywords.
    """
    if not candidates:
        return {}
    try:
        parameters = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return {}
    accepts_var_kw = any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in parameters.values()
    )
    if accepts_var_kw:
        return dict(candidates)
    return {
        name: value for name, value in candidates.items() if name in parameters
    }


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class PipelineResult:
    """Complete enriched output for one domain scan."""

    domain: str
    root_domain: str
    company_name: str | None = None
    detected_pattern: EmailPattern = EmailPattern.UNKNOWN
    records: list[EmailRecord] = field(default_factory=list)
    pruned_emails: list[str] = field(default_factory=list)
    domain_record: DomainRecord | None = None
    crawl: CrawlResult | None = None
    osint: OsintReport | None = None
    ai: AiAnalysisResult | None = None
    permutations: PermutationResult | None = None
    verification: DomainVerificationReport | None = None
    errors: list[str] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)

    @property
    def emails(self) -> list[str]:
        """Saved addresses in verification order."""
        return [record.email for record in self.records]


@dataclass(slots=True)
class _CandidateMeta:
    """Classification and provenance carried into verification/saving."""

    classification: AiEmailClassification
    source: EmailSource
    source_url: str | None = None


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def derive_company_name(domain: str) -> str | None:
    """Derive a readable company label from the first domain label."""
    try:
        root = normalize_domain(domain)
    except ValueError:
        return None
    label = root.split(".", 1)[0]
    words = [part for part in re.split(r"[-_]+", label) if part]
    if not words:
        return None
    return clean_message(" ".join(word.capitalize() for word in words), 160) or None


def _cap_team_text(text: str) -> str:
    if len(text) <= TEAM_TEXT_CHAR_LIMIT:
        return text
    return text[: max(1, TEAM_TEXT_CHAR_LIMIT - 1)].rstrip() + "\u2026"


def _merge_crawl_results(base: CrawlResult, extra: CrawlResult) -> CrawlResult:
    """Merge the initial crawl with an OSINT-seeded follow-up crawl."""
    merged = CrawlResult(
        domain=base.domain,
        root_domain=base.root_domain,
        base_url=base.base_url or extra.base_url,
    )
    index: dict[str, int] = {}
    for source in (base, extra):
        for candidate in source.discovered_emails:
            add_discovered_email(
                merged.discovered_emails,
                index,
                candidate,
                PIPELINE_SOURCE_PRIORITY,
            )

    pages_by_url: dict[str, Any] = {}
    for source in (base, extra):
        for page in source.pages:
            pages_by_url.setdefault(page.url, page)
    merged.pages = list(pages_by_url.values())

    pdfs_by_url: dict[str, Any] = {}
    for source in (base, extra):
        for document in source.pdf_documents:
            pdfs_by_url.setdefault(document.url, document)
    merged.pdf_documents = list(pdfs_by_url.values())

    snippet_keys: set[tuple[str, str]] = set()
    for source in (base, extra):
        for snippet in source.text_snippets:
            key = (snippet.url, snippet.kind)
            if key in snippet_keys:
                continue
            snippet_keys.add(key)
            merged.text_snippets.append(snippet)

    text_parts = [part for part in (base.team_text, extra.team_text) if part]
    merged.team_text = _cap_team_text("\n\n".join(text_parts))
    merged.sitemap_urls_found = max(
        base.sitemap_urls_found, extra.sitemap_urls_found
    )
    merged.errors = list(base.errors) + list(extra.errors)
    return merged


def _merge_discovered_emails(
    crawl: CrawlResult, osint: OsintReport
) -> list[DiscoveredEmail]:
    """Merge Layer 1 and Layer 2 candidates by highest source priority."""
    merged: list[DiscoveredEmail] = []
    index: dict[str, int] = {}
    for source in (crawl, osint):
        for candidate in source.discovered_emails:
            add_discovered_email(
                merged, index, candidate, PIPELINE_SOURCE_PRIORITY
            )
    return merged


def _fallback_verification_result(
    candidate: VerificationCandidate,
) -> VerificationResult:
    """Create an honest invalid/unverified result when SMTP could not run."""
    parsed = parse_email(candidate.email)
    try:
        source = EmailSource(candidate.source)
    except ValueError:
        source = EmailSource.WEBSITE_CRAWL
    disposable = (
        is_disposable_email(candidate.email, parsed) if parsed is not None else False
    )
    score, label = compute_authenticity_score(
        source=source,
        smtp_status=SmtpStatus.NO_MX,
        syntax_valid=parsed is not None,
        is_disposable=disposable,
        has_mx=False,
        is_catch_all=False,
        pattern_matched=candidate.pattern_matched,
    )
    return VerificationResult(
        syntax_valid=parsed is not None,
        has_mx=False,
        is_disposable=disposable,
        is_role_based=is_role_based_email(candidate.email),
        is_catch_all=False,
        smtp_status=SmtpStatus.NO_MX,
        smtp_code=None,
        smtp_message="Verification was unavailable; address saved unverified.",
        authenticity_score=score,
        status_label=label,
    )


def _fallback_verification_report(
    domain: str, candidates: Sequence[VerificationCandidate]
) -> DomainVerificationReport:
    report = DomainVerificationReport(
        domain=domain, mx_records=[], is_catch_all=False
    )
    for candidate in candidates:
        verification = _fallback_verification_result(candidate)
        report.results[candidate.email] = verification
        if should_keep_verified_email(candidate.source, verification):
            report.kept_emails.append(candidate.email)
        else:
            report.pruned_emails.append(candidate.email)
    return report


def _email_in_scope(email: str, root_domain: str) -> bool:
    parsed = parse_email(email)
    if parsed is None:
        return False
    return parsed.domain == root_domain or parsed.domain.endswith(
        "." + root_domain
    )


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


class ScanOrchestrator:
    """Coordinate all five layers, Smart Cache writes, and scan jobs."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        database: MongoDatabase | None = None,
        crawler: DeepWebsiteCrawler | None = None,
        osint: OsintService | None = None,
        ai_engine: AiEngine | None = None,
        permutator: EmailPermutator | None = None,
        verifier: EmailVerifier | None = None,
        auto_start: bool = True,
    ) -> None:
        self._settings = settings or get_settings()
        self._database = database
        self._crawler = crawler
        self._osint = osint
        self._ai_engine = ai_engine
        self._permutator = permutator
        self._verifier = verifier
        self._auto_start = bool(auto_start)
        self._instance_lock = threading.Lock()
        self._executor_lock = threading.Lock()
        self._executor: ThreadPoolExecutor | None = None

    # ------------------------------------------------------------------
    # Lazy dependencies
    # ------------------------------------------------------------------

    def _get_database(self) -> MongoDatabase:
        if self._database is None:
            with self._instance_lock:
                if self._database is None:
                    self._database = get_database()
        return self._database

    def _get_crawler(self) -> DeepWebsiteCrawler:
        if self._crawler is None:
            with self._instance_lock:
                if self._crawler is None:
                    self._crawler = DeepWebsiteCrawler(self._settings)
        return self._crawler

    def _get_osint(self) -> OsintService:
        if self._osint is None:
            with self._instance_lock:
                if self._osint is None:
                    self._osint = OsintService(self._settings)
        return self._osint

    def _get_ai_engine(self) -> AiEngine:
        if self._ai_engine is None:
            with self._instance_lock:
                if self._ai_engine is None:
                    self._ai_engine = AiEngine(self._settings)
        return self._ai_engine

    def _get_permutator(self) -> EmailPermutator:
        if self._permutator is None:
            with self._instance_lock:
                if self._permutator is None:
                    self._permutator = EmailPermutator()
        return self._permutator

    def _get_verifier(self) -> EmailVerifier:
        if self._verifier is None:
            with self._instance_lock:
                if self._verifier is None:
                    self._verifier = EmailVerifier(self._settings)
        return self._verifier

    # ------------------------------------------------------------------
    # Pipeline stages
    # ------------------------------------------------------------------

    def _build_candidates(
        self,
        root: str,
        discovered: Sequence[DiscoveredEmail],
        ai_result: AiAnalysisResult,
        permutations: PermutationResult,
        record_error: Callable[[str, str], None],
    ) -> tuple[list[VerificationCandidate], dict[str, _CandidateMeta]]:
        candidates: list[VerificationCandidate] = []
        meta_by_email: dict[str, _CandidateMeta] = {}
        classification_map = ai_result.classification_map

        def register(
            email: str,
            meta: _CandidateMeta,
            *,
            pattern_matched: bool = False,
        ) -> None:
            parsed = parse_email(email)
            if parsed is None:
                record_error(f"Skipped invalid email candidate: {email}", "WARN")
                return
            normalized = parsed.normalized
            if not _email_in_scope(normalized, root):
                return
            if normalized in meta_by_email:
                return
            meta_by_email[normalized] = meta
            candidates.append(
                VerificationCandidate(
                    email=normalized,
                    source=meta.source,
                    pattern_matched=pattern_matched,
                )
            )

        for candidate in discovered:
            parsed = parse_email(candidate.email)
            if parsed is None:
                record_error(
                    f"Skipped invalid discovered email: {candidate.email}", "WARN"
                )
                continue
            normalized = parsed.normalized
            if not _email_in_scope(normalized, root):
                continue
            try:
                source = EmailSource(candidate.source)
            except ValueError:
                record_error(
                    f"Skipped email with unknown source {candidate.source!r}: "
                    f"{normalized}",
                    "WARN",
                )
                continue
            classification = classification_map.get(normalized)
            if classification is None:
                classification = classify_email(
                    normalized,
                    source=source,
                    found_on_kind=candidate.found_on_kind,
                    source_url=candidate.source_url,
                )
            source_url = (
                clean_message(candidate.source_url, SOURCE_URL_MAX_CHARS)
                if candidate.source_url
                else None
            )
            register(
                normalized,
                _CandidateMeta(
                    classification=classification,
                    source=source,
                    source_url=source_url or None,
                ),
            )

        for permutation in permutations.candidates:
            classification = classify_email(
                permutation.email,
                source=EmailSource.AI_PERMUTATION,
                job_title=permutation.job_title,
                first_name=permutation.first_name,
                last_name=permutation.last_name,
                full_name=permutation.full_name,
            )
            if (
                classification.department.value == "General"
                and permutation.department.value != "General"
            ):
                classification.department = permutation.department
            register(
                permutation.email,
                _CandidateMeta(
                    classification=classification,
                    source=EmailSource.AI_PERMUTATION,
                    source_url=None,
                ),
                pattern_matched=permutation.pattern_matched,
            )
        return candidates, meta_by_email

    def _build_records(
        self,
        root: str,
        candidates: Sequence[VerificationCandidate],
        meta_by_email: dict[str, _CandidateMeta],
        verification: DomainVerificationReport,
    ) -> list[EmailRecord]:
        candidates_by_email = {
            candidate.email: candidate for candidate in candidates
        }
        kept_set = set(verification.kept_emails)
        records: list[EmailRecord] = []
        for candidate in candidates:
            email = candidate.email
            if email not in kept_set:
                continue
            meta = meta_by_email.get(email)
            if meta is None:
                continue
            classification = meta.classification
            result = verification.results.get(email)
            if result is None:
                result = _fallback_verification_result(candidates_by_email[email])
                verification.results[email] = result
            records.append(
                EmailRecord(
                    domain=root,
                    email=email,
                    first_name=classification.first_name,
                    last_name=classification.last_name,
                    full_name=classification.full_name,
                    job_title=classification.job_title,
                    department=classification.department,
                    is_jobs_hr=classification.is_jobs_hr,
                    is_decision_maker=classification.is_decision_maker,
                    decision_maker_badge=classification.decision_maker_badge,
                    source=meta.source,
                    source_url=meta.source_url,
                    verification=result,
                )
            )
        return records

    def scan_domain(
        self,
        domain: str,
        *,
        company_name: str | None = None,
        log_fn: Callable[[str, str], None] | None = None,
        quick: bool = False,
        progress_fn: Callable[[str, float, str | None], None] | None = None,
        should_cancel: Callable[[], bool] | None = None,
    ) -> PipelineResult:
        """Run the full 5-layer pipeline and save the result to MongoDB.

        ``quick`` keeps the pipeline unchanged but caps crawl pages/PDFs,
        skips sitemap parsing, and limits OSINT to GitHub search.
        ``progress_fn`` receives ``(stage, fraction, detail)`` updates, and
        ``should_cancel`` is polled between stages and SMTP probes so a
        cancelled job stops promptly via ``ScanCancelledError``.
        """
        root = normalize_domain(domain)
        quick_flag = bool(quick)
        clean_company = (
            clean_message(company_name, 160)
            if company_name and str(company_name).strip()
            else derive_company_name(root)
        ) or None
        result = PipelineResult(
            domain=root, root_domain=root, company_name=clean_company
        )

        def emit(message: str, level: str = "INFO") -> None:
            cleaned = clean_message(message, MAX_ERROR_MESSAGE_CHARS)
            if not cleaned:
                return
            result.logs.append(f"[{level}] {cleaned}")
            if log_fn is None:
                return
            try:
                log_fn(cleaned, level)
            except Exception as exc:
                logger.warning(
                    "Scan log callback failed for %s: %s",
                    root,
                    clean_message(f"{type(exc).__name__}: {exc}", 200),
                )

        def record_error(message: str, level: str = "WARN") -> None:
            cleaned = clean_message(message, MAX_ERROR_MESSAGE_CHARS)
            if not cleaned:
                return
            result.errors.append(cleaned)
            emit(cleaned, level)

        last_progress_detail: dict[str, str] = {}

        def check_cancel() -> None:
            if should_cancel is None:
                return
            try:
                cancelled = bool(should_cancel())
            except Exception:
                logger.debug("Cancel check failed for %s", root, exc_info=True)
                cancelled = False
            if cancelled:
                raise ScanCancelledError(f"Scan cancelled for {root}.")

        def stage_progress(
            stage: str, fraction: float, detail: str | None = None
        ) -> None:
            clean_stage = str(stage or "").strip().lower()[:32] or "scan"
            try:
                clamped = max(0.0, min(1.0, float(fraction)))
            except (TypeError, ValueError):
                clamped = 0.0
            clean_detail = clean_message(detail, 240) if detail else None
            if clean_detail and last_progress_detail.get(clean_stage) != clean_detail:
                last_progress_detail[clean_stage] = clean_detail
                emit(clean_detail, "INFO")
            if progress_fn is None:
                return
            try:
                progress_fn(clean_stage, clamped, clean_detail)
            except Exception as exc:
                logger.debug(
                    "Progress callback failed for %s: %s",
                    root,
                    clean_message(f"{type(exc).__name__}: {exc}", 200),
                )

        # Layer 1: crawl ---------------------------------------------------
        check_cancel()
        stage_progress("crawl", 0.0, None)
        if quick_flag:
            emit(
                "Quick scan mode: crawling key pages and careers links "
                f"(max {int(self._settings.quick_scan_max_pages)} page(s), "
                f"{int(self._settings.quick_scan_max_pdfs)} PDF(s))."
            )
        else:
            emit("Crawling website pages, sitemaps, and PDFs...")
        crawl_result = CrawlResult(domain=root, root_domain=root)
        crawler = self._get_crawler()
        try:
            crawl_kwargs = _filter_supported_kwargs(
                crawler.crawl,
                {"quick": quick_flag, "progress_fn": stage_progress},
            )
            crawl_result = crawler.crawl(root, **crawl_kwargs)
        except ScanCancelledError:
            raise
        except Exception as exc:
            record_error(
                "Crawler failed: "
                + clean_message(f"{type(exc).__name__}: {exc}", 260),
                "ERROR",
            )
        for crawl_error in crawl_result.errors:
            record_error(crawl_error)
        stage_progress("crawl", 1.0, None)
        emit(
            f"Crawl complete: {len(crawl_result.pages)} page(s), "
            f"{len(crawl_result.pdf_documents)} PDF(s), "
            f"{len(crawl_result.discovered_emails)} candidate email(s)."
        )

        # Layer 2: OSINT ---------------------------------------------------
        check_cancel()
        stage_progress("osint", 0.0, None)
        osint = self._get_osint()

        def osint_progress(
            stage: str, fraction: float, detail: str | None = None
        ) -> None:
            try:
                clamped = max(0.0, min(1.0, float(fraction)))
            except (TypeError, ValueError):
                clamped = 0.0
            stage_progress("osint", 0.75 * clamped, detail)

        def follow_up_progress(
            stage: str, fraction: float, detail: str | None = None
        ) -> None:
            try:
                clamped = max(0.0, min(1.0, float(fraction)))
            except (TypeError, ValueError):
                clamped = 0.0
            stage_progress("osint", 0.75 + 0.2 * clamped, detail)

        if quick_flag:
            emit(
                "Running quick OSINT (GitHub only; Wayback, crt.sh, and "
                "dorking skipped)..."
            )
        else:
            emit("Running OSINT sources (Wayback, crt.sh, GitHub, dorking)...")
        osint_report = OsintReport(
            domain=root, root_domain=root, company_name=clean_company
        )
        try:
            osint_kwargs = _filter_supported_kwargs(
                osint.collect,
                {
                    "company_name": clean_company,
                    "include_wayback": not quick_flag,
                    "include_subdomains": not quick_flag,
                    "include_github": True,
                    "include_dorking": not quick_flag,
                    "progress_fn": osint_progress,
                },
            )
            osint_report = osint.collect(root, **osint_kwargs)
        except ScanCancelledError:
            raise
        except Exception as exc:
            record_error(
                "OSINT failed: "
                + clean_message(f"{type(exc).__name__}: {exc}", 260),
                "ERROR",
            )
        for osint_error in osint_report.errors:
            record_error(osint_error)

        crawled_url_keys = {
            page.url.rstrip("/").casefold() for page in crawl_result.pages
        }
        follow_up_urls: list[str] = []
        seen_extra_urls: set[str] = set()
        for raw_url in osint_report.extra_urls:
            if not isinstance(raw_url, str) or not raw_url.strip():
                continue
            cleaned_url = raw_url.strip()
            url_key = cleaned_url.rstrip("/").casefold()
            if url_key in crawled_url_keys or url_key in seen_extra_urls:
                continue
            seen_extra_urls.add(url_key)
            follow_up_urls.append(cleaned_url)
        if follow_up_urls:
            check_cancel()
            emit(
                f"Following {len(follow_up_urls)} HR/careers URL(s) "
                "discovered by OSINT..."
            )
            try:
                extra_kwargs = _filter_supported_kwargs(
                    crawler.crawl,
                    {"quick": quick_flag, "progress_fn": follow_up_progress},
                )
                extra_crawl = crawler.crawl(
                    root,
                    root_domain=root,
                    extra_urls=follow_up_urls,
                    **extra_kwargs,
                )
                for extra_error in extra_crawl.errors:
                    record_error(extra_error)
                crawl_result = _merge_crawl_results(crawl_result, extra_crawl)
            except ScanCancelledError:
                raise
            except Exception as exc:
                record_error(
                    "Follow-up crawl failed: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 260),
                    "ERROR",
                )
        stage_progress("osint", 1.0, None)
        emit(
            f"OSINT complete: {len(osint_report.discovered_emails)} candidate "
            f"email(s), {len(follow_up_urls)} extra URL(s)."
        )

        discovered = _merge_discovered_emails(crawl_result, osint_report)
        linkedin_snippets = (
            osint_report.dorking.linkedin_snippets
            if osint_report.dorking is not None
            else []
        )

        # Layer 3: Gemini AI ----------------------------------------------
        check_cancel()
        stage_progress("gemini", 0.05, None)
        emit("Running Gemini AI people extraction and smart classification...")
        ai_result = build_fallback_analysis(
            root,
            company_name=clean_company,
            team_text=crawl_result.team_text,
            linkedin_snippets=linkedin_snippets,
            discovered_emails=discovered,
        )
        try:
            ai_result = self._get_ai_engine().analyze(
                root,
                company_name=clean_company,
                team_text=crawl_result.team_text,
                linkedin_snippets=linkedin_snippets,
                discovered_emails=discovered,
            )
        except Exception as exc:
            record_error(
                "Gemini AI stage failed: "
                + clean_message(f"{type(exc).__name__}: {exc}", 260),
                "ERROR",
            )
        for ai_error in ai_result.errors:
            record_error(ai_error)
        if ai_result.ai_used:
            emit(
                f"Gemini AI extracted {len(ai_result.people)} employee(s) "
                f"with model {ai_result.model}."
            )
        else:
            emit("Rule-based enrichment fallback used for employees/classification.")
        emit(f"Detected corporate email pattern: {ai_result.detected_pattern.value}.")
        stage_progress("gemini", 1.0, None)

        # Layer 4: permutations -------------------------------------------
        check_cancel()
        stage_progress("permute", 0.05, None)
        emit("Generating smart email permutations...")
        permutation_result = PermutationResult(
            domain=root, detected_pattern=ai_result.detected_pattern
        )
        try:
            permutation_result = self._get_permutator().generate(
                root,
                ai_result.people,
                detected_pattern=ai_result.detected_pattern,
                existing_emails=[item.email for item in discovered],
            )
        except Exception as exc:
            record_error(
                "Permutation stage failed: "
                + clean_message(f"{type(exc).__name__}: {exc}", 260),
                "ERROR",
            )
        for permutation_error in permutation_result.errors:
            record_error(permutation_error)
        emit(
            f"Permutation generated {len(permutation_result.candidates)} "
            f"candidate(s); skipped {permutation_result.skipped_people} employee(s)."
        )
        stage_progress("permute", 1.0, None)

        # Layer 5: SMTP verification --------------------------------------
        check_cancel()
        stage_progress("verify", 0.0, None)
        candidates, meta_by_email = self._build_candidates(
            root, discovered, ai_result, permutation_result, record_error
        )
        emit(
            f"Verifying {len(candidates)} unique email candidate(s) via live SMTP..."
        )
        verification = DomainVerificationReport(
            domain=root, mx_records=[], is_catch_all=False
        )
        if candidates:
            try:
                verifier = self._get_verifier()
                verify_kwargs = _filter_supported_kwargs(
                    verifier.verify_domain,
                    {
                        "progress_fn": stage_progress,
                        "should_cancel": should_cancel,
                    },
                )
                verification = verifier.verify_domain(
                    root, candidates, **verify_kwargs
                )
            except ScanCancelledError:
                raise
            except Exception as exc:
                record_error(
                    "Email verification failed: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 260),
                    "ERROR",
                )
                verification = _fallback_verification_report(root, candidates)
        check_cancel()
        stage_progress("verify", 1.0, None)
        records = self._build_records(
            root, candidates, meta_by_email, verification
        )
        emit(
            f"Verification complete: {len(records)} email(s) kept, "
            f"{len(verification.pruned_emails)} invalid permutation(s) pruned."
        )

        # Save -------------------------------------------------------------
        check_cancel()
        stage_progress("save", 0.05, None)
        emit("Saving enriched results to MongoDB Smart Cache...")
        domain_record = DomainRecord(
            domain=root,
            company_name=clean_company,
            detected_pattern=ai_result.detected_pattern,
            mx_records=verification.mx_records,
            is_catch_all=verification.is_catch_all,
            scan_status=DomainScanStatus.COMPLETED,
        )
        try:
            saved_domain = self._get_database().save_domain_scan(
                domain_record, records
            )
        except Exception as exc:
            record_error(
                "Could not save scan results: "
                + clean_message(f"{type(exc).__name__}: {exc}", 260),
                "ERROR",
            )
            raise

        result.detected_pattern = ai_result.detected_pattern
        result.records = records
        result.pruned_emails = list(verification.pruned_emails)
        result.domain_record = saved_domain
        result.crawl = crawl_result
        result.osint = osint_report
        result.ai = ai_result
        result.permutations = permutation_result
        result.verification = verification
        stage_progress("save", 1.0, None)
        emit(
            f"Scan saved for {root}: {saved_domain.total_emails} email(s), "
            f"{saved_domain.verified_80_plus_count} at 80%+, "
            f"{saved_domain.jobs_hr_count} jobs/HR, "
            f"{saved_domain.decision_makers_count} decision maker(s)."
        )
        return result

    # ------------------------------------------------------------------
    # Smart Cache and job entry points
    # ------------------------------------------------------------------

    def get_cached_result(
        self,
        domain: str,
        *,
        tab: str = "all",
        min_score: int = 0,
        search: str | None = None,
    ) -> DomainDetailResponse | None:
        """Return a cached domain summary with its emails when available."""
        normalised = normalize_domain(domain)
        detail = self._get_database().get_domain_detail(
            normalised, tab=tab, min_score=min_score, search=search
        )
        if detail is None:
            return None
        domain_record, emails = detail
        return DomainDetailResponse(domain=domain_record, emails=emails)

    def submit_single(
        self,
        domain: str,
        *,
        force_rescan: bool = False,
        quick: bool = False,
    ) -> SingleScanResponse:
        """Return a Smart Cache hit immediately or queue a single scan job."""
        normalised = normalize_domain(domain)
        if not force_rescan:
            cached = self.get_cached_result(normalised)
            if cached is not None:
                return SingleScanResponse(
                    cached=True,
                    job_id=None,
                    status="completed",
                    domain=normalised,
                    result=cached,
                )
        job = self._get_database().create_scan_job(
            ScanJobMode.SINGLE,
            [normalised],
            force_rescan=force_rescan,
            quick=bool(quick),
        )
        if self._auto_start:
            self._submit(job.job_id)
        return SingleScanResponse(
            cached=False,
            job_id=job.job_id,
            status=job.status,
            domain=normalised,
            result=None,
        )

    def submit_bulk(
        self,
        domains: Sequence[str],
        *,
        force_rescan: bool = False,
        quick: bool = False,
    ) -> BulkScanResponse:
        """Normalise and queue a bulk scan of up to ``bulk_max_domains``."""
        if isinstance(domains, (str, bytes)) or domains is None:
            raise ValueError("domains must be a sequence of domain names.")
        normalised: list[str] = []
        seen: set[str] = set()
        for raw in domains:
            domain = normalize_domain(raw)
            if domain not in seen:
                seen.add(domain)
                normalised.append(domain)
        if not normalised:
            raise ValueError("At least one domain is required.")
        limit = int(self._settings.bulk_max_domains)
        if len(normalised) > limit:
            raise ValueError(
                f"Bulk scans support at most {limit} domains "
                f"(received {len(normalised)} unique domains)."
            )
        job = self._get_database().create_scan_job(
            ScanJobMode.BULK,
            normalised,
            force_rescan=force_rescan,
            quick=bool(quick),
        )
        if self._auto_start:
            self._submit(job.job_id)
        return BulkScanResponse(
            job_id=job.job_id,
            status=job.status,
            total_domains=job.total_domains,
            domains=job.domains,
        )

    @property
    def database(self) -> MongoDatabase:
        """Return the MongoDB access layer used by this orchestrator."""
        return self._get_database()

    def get_domain(self, domain: str) -> DomainRecord | None:
        """Return a cached domain record, or ``None`` when it is not cached."""
        return self._get_database().get_domain(domain)

    def get_job(self, job_id: str) -> ScanJob | None:
        """Return the latest persisted state for a scan job."""
        return self._get_database().get_scan_job(job_id)

    def list_jobs(self, *, limit: int = 20) -> tuple[int, list[ScanJob]]:
        """Return ``(total_jobs, recent_jobs)`` newest first without log bodies."""
        capped = max(1, min(100, int(limit)))
        database = self._get_database()
        return (
            database.count_scan_jobs(),
            database.list_scan_jobs(limit=capped, include_logs=False),
        )

    def cancel_job(self, job_id: str) -> tuple[ScanJob | None, str]:
        """Cancel a queued job or request cancellation of a running job."""
        return self._get_database().cancel_scan_job(job_id)

    def test_gemini_connection(self) -> dict[str, Any]:
        """Run a minimal live Gemini check through the configured AI engine."""
        try:
            return self._get_ai_engine().test_connection()
        except Exception as exc:
            return {
                "ok": False,
                "configured": bool(self._settings.gemini_key_configured),
                "model": None,
                "latency_ms": None,
                "message": "Gemini connection test failed unexpectedly.",
                "error": clean_message(f"{type(exc).__name__}: {exc}", 240),
            }

    def run_job(self, job_id: str) -> ScanJob | None:
        """Execute a queued job synchronously (also used by the worker pool)."""
        database = self._get_database()
        job, started = database.begin_scan_job(job_id)
        if job is None:
            return None
        if not started:
            return job

        total_domains = max(1, int(job.total_domains))
        completed = 0
        succeeded = 0
        failed = 0
        failed_domains: list[str] = []

        def should_cancel() -> bool:
            try:
                current = database.get_scan_job(job.job_id)
            except Exception:
                logger.debug(
                    "Cancel check failed for job %s", job.job_id, exc_info=True
                )
                return False
            if current is None:
                return False
            return bool(
                current.cancel_requested
                or current.status == ScanJobStatus.CANCELLED.value
            )

        cancelled = False
        try:
            for index, domain in enumerate(job.domains):
                if should_cancel():
                    raise ScanCancelledError("Job cancelled before next domain.")
                database.update_scan_job(
                    job.job_id,
                    current_domain=domain,
                    completed_domains=index,
                    stage=None,
                    stage_index=None,
                    stage_progress=0.0,
                    progress=min(99, int(round(100.0 * index / total_domains))),
                )
                if not job.force_rescan:
                    cached = self.get_cached_result(domain)
                    if cached is not None:
                        database.append_scan_job_log(
                            job.job_id,
                            f"[{index + 1}/{job.total_domains}] {domain}: "
                            f"Smart Cache hit ({len(cached.emails)} email(s)); "
                            "stored result reused.",
                        )
                        completed = index + 1
                        succeeded += 1
                        database.update_scan_job(
                            job.job_id,
                            completed_domains=completed,
                            progress=min(
                                99,
                                int(round(100.0 * completed / total_domains)),
                            ),
                        )
                        continue

                database.append_scan_job_log(
                    job.job_id,
                    f"[{index + 1}/{job.total_domains}] {domain}: Scan started.",
                )

                def log_step(
                    message: str,
                    level: str = "INFO",
                    *,
                    _domain: str = domain,
                ) -> None:
                    try:
                        database.append_scan_job_log(
                            job.job_id,
                            f"[{_domain}] {message}",
                            level=level,
                        )
                    except Exception:
                        logger.exception(
                            "Could not append log line for job %s", job.job_id
                        )

                def job_progress(
                    stage: str,
                    fraction: float,
                    detail: str | None = None,
                    *,
                    _index: int = index,
                ) -> None:
                    stage_key = str(stage or "").strip().lower()[:32] or "scan"
                    try:
                        clamped = max(0.0, min(1.0, float(fraction)))
                    except (TypeError, ValueError):
                        clamped = 0.0
                    stage_start = SCAN_STAGE_START.get(stage_key)
                    weight = SCAN_STAGE_WEIGHTS.get(stage_key, 0.0)
                    if stage_start is not None:
                        domain_fraction = stage_start + clamped * weight
                    else:
                        domain_fraction = clamped
                    domain_fraction = max(0.0, min(1.0, domain_fraction))
                    overall = (_index + domain_fraction) / total_domains
                    percent = min(99, max(0, int(round(overall * 100.0))))
                    try:
                        database.update_scan_job(
                            job.job_id,
                            stage=stage_key,
                            stage_index=SCAN_STAGE_INDEX.get(stage_key),
                            stage_progress=round(clamped, 4),
                            progress=percent,
                        )
                    except Exception:
                        logger.exception(
                            "Could not update progress for job %s", job.job_id
                        )

                scan_kwargs = _filter_supported_kwargs(
                    self.scan_domain,
                    {
                        "log_fn": log_step,
                        "quick": bool(job.quick),
                        "progress_fn": job_progress,
                        "should_cancel": should_cancel,
                    },
                )
                try:
                    result = self.scan_domain(domain, **scan_kwargs)
                    succeeded += 1
                    database.append_scan_job_log(
                        job.job_id,
                        f"[{index + 1}/{job.total_domains}] {domain}: Completed "
                        f"with {len(result.records)} saved email(s).",
                    )
                except ScanCancelledError:
                    raise
                except Exception as exc:
                    failed += 1
                    failed_domains.append(domain)
                    database.append_scan_job_log(
                        job.job_id,
                        f"[{index + 1}/{job.total_domains}] {domain}: Failed: "
                        + clean_message(f"{type(exc).__name__}: {exc}", 260),
                        level="ERROR",
                    )
                completed = index + 1
                database.update_scan_job(
                    job.job_id,
                    completed_domains=completed,
                    failed_domains=list(failed_domains),
                    stage=None,
                    stage_index=None,
                    stage_progress=0.0,
                    progress=min(99, int(round(100.0 * completed / total_domains))),
                )
        except ScanCancelledError:
            cancelled = True

        if cancelled:
            database.append_scan_job_log(
                job.job_id,
                f"Job cancelled: {succeeded} succeeded, {failed} failed, "
                f"{max(0, total_domains - completed)} skipped out of "
                f"{total_domains}.",
                level="WARN",
            )
            return database.update_scan_job(
                job.job_id,
                status=ScanJobStatus.CANCELLED,
                current_domain=None,
                completed_domains=completed,
                failed_domains=list(failed_domains),
            )

        final_status = (
            ScanJobStatus.COMPLETED
            if succeeded > 0 or failed == 0
            else ScanJobStatus.FAILED
        )
        database.append_scan_job_log(
            job.job_id,
            f"Job finished with status {final_status.value}: {succeeded} "
            f"succeeded, {failed} failed out of {job.total_domains}.",
            level="INFO" if final_status == ScanJobStatus.COMPLETED else "ERROR",
        )
        return database.update_scan_job(
            job.job_id,
            status=final_status,
            current_domain=None,
            completed_domains=completed,
            failed_domains=list(failed_domains),
            progress=100,
        )

    def wait_for_job(
        self, job_id: str, *, timeout: float = 30.0, poll_interval: float = 0.1
    ) -> ScanJob | None:
        """Poll a job until it reaches a terminal status or the timeout expires."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        job = self.get_job(job_id)
        while job is not None and job.status not in TERMINAL_JOB_STATUSES:
            if time.monotonic() >= deadline:
                return job
            time.sleep(max(0.01, float(poll_interval)))
            job = self.get_job(job_id)
        return job

    # ------------------------------------------------------------------
    # Background worker management
    # ------------------------------------------------------------------

    def _submit(self, job_id: str) -> None:
        with self._executor_lock:
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix="scan-queue"
                )
            executor = self._executor
        executor.submit(self._run_job_safely, job_id)

    def _run_job_safely(self, job_id: str) -> None:
        try:
            self.run_job(job_id)
        except Exception as exc:
            logger.exception("Unexpected failure in scan job %s", job_id)
            try:
                database = self._get_database()
                database.append_scan_job_log(
                    job_id,
                    "Job crashed unexpectedly: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 260),
                    level="ERROR",
                )
                database.update_scan_job(
                    job_id,
                    status=ScanJobStatus.FAILED,
                    current_domain=None,
                )
            except Exception:
                logger.exception("Could not mark scan job %s failed", job_id)

    def shutdown(self, *, wait: bool = False) -> None:
        """Stop the background worker pool without killing an active scan."""
        with self._executor_lock:
            executor = self._executor
            self._executor = None
        if executor is not None:
            executor.shutdown(wait=wait, cancel_futures=True)


# Friendly alias for Phase 5 imports.
Orchestrator = ScanOrchestrator
