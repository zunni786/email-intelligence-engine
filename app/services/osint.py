"""Layer 2: OSINT collection and controlled aggressive search dorking.

Sources implemented with free, keyless (or optional free-token) endpoints:

* Wayback Machine CDX + archived snapshot rendering
* crt.sh certificate transparency subdomain enumeration
* GitHub commit, issue, and (optional token) code search
* DuckDuckGo HTML/Lite (httpx) and Google (Playwright) controlled dorking

Every request has a timeout and every source is isolated so a failing or
rate-limited provider returns a partial report with recorded errors rather
than crashing the caller.
"""

from __future__ import annotations

import json
import logging
import random
import re
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode, urljoin, urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup

from app.config import Settings, get_settings
from app.models import EmailSource, normalize_domain
from app.services.crawler import (
    DEFAULT_USER_AGENT,
    DiscoveredEmail,
    DownloadedDocument,
    FetchedPage,
    PageFetcher,
    PlaywrightPageFetcher,
    TextSnippet,
    add_discovered_email,
    classify_path,
    clean_message,
    download_document,
    extract_emails_from_html,
    extract_emails_from_text,
    extract_pdf_text_from_bytes,
    is_allowed_site_url,
)

logger = logging.getLogger(__name__)

WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"
WAYBACK_SNAPSHOT_URL = "https://web.archive.org/web/{timestamp}id_/{original}"
WAYBACK_ROW_LIMIT = 30
WAYBACK_PATH_SEGMENTS = (
    "(contact|contact-us|team|our-team|about|about-us|leadership|people|"
    "management|founders|careers?|jobs?|hiring|join-us|work-with-us|"
    "open-positions|recruitment|press|media)"
)
WAYBACK_FILTER_REGEX = (
    f"original:.*(?:^|/){WAYBACK_PATH_SEGMENTS}(/|$|\\?).*"
)

CRT_SH_URL = "https://crt.sh/"
CRT_SH_MAX_ATTEMPTS = 2
CRT_SH_RETRY_DELAY_SECONDS = 1.5
CRT_SH_RETRYABLE_STATUSES = frozenset({404, 408, 425, 429, 500, 502, 503, 504})
_HR_SUBDOMAIN_LABEL_PATTERN = re.compile(
    r"(?:^|[-_])(careers?|jobs?|hr|hiring|recruit(?:ing|ment)?|"
    r"talent|people|apply|join|work|vacanc(?:y|ies)|positions?)(?:$|[-_])",
    re.IGNORECASE,
)

GITHUB_API_BASE = "https://api.github.com"
GITHUB_RAW_BASE = "https://raw.githubusercontent.com"
GITHUB_SEARCH_PER_PAGE = 30
GITHUB_CODE_FILE_LIMIT = 5
GITHUB_CODE_MAX_BYTES = 512 * 1024

DDG_HTML_URL = "https://html.duckduckgo.com/html/"
DDG_LITE_URL = "https://lite.duckduckgo.com/lite/"
GOOGLE_SEARCH_URL = "https://www.google.com/search"
SEARCH_HTML_MAX_BYTES = 2 * 1024 * 1024
SEARCH_PDF_MAX_BYTES = 5 * 1024 * 1024
LINKEDIN_SNIPPET_CHAR_LIMIT = 6000
LINKEDIN_SNIPPET_LIMIT = 20
LINKEDIN_SNIPPET_ITEM_MAX_CHARS = 1200
SEARCH_CONTEXT_MAX_CHARS = 220

OSINT_SOURCE_PRIORITY: dict[EmailSource, int] = {
    EmailSource.WAYBACK_MACHINE: 4,
    EmailSource.GITHUB_OSINT: 3,
    EmailSource.SEARCH_DORK: 2,
}

_DDG_BLOCK_PHRASES = (
    "unfortunately, bots use duckduckgo",
    "bots use duckduckgo too",
    "anomaly-modal",
    "anomaly_modal",
    "challenge-form",
    "captcha",
    "are you a robot",
    "select all squares",
)
_GOOGLE_BLOCK_PHRASES = (
    "unusual traffic",
    "before you continue",
    "our systems have detected",
    "not a robot",
    "recaptcha",
    "captcha",
    "please enable javascript",
    "enablejs",
    "access denied",
)
_SEARCH_ENGINE_HOST_SUFFIXES = (
    "google.com",
    "googleusercontent.com",
    "gstatic.com",
    "googleapis.com",
    "duckduckgo.com",
    "bing.com",
    "yahoo.com",
)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class WaybackSnapshot:
    """One archived page fetched from the Wayback Machine."""

    timestamp: str
    original_url: str
    archive_url: str
    status_code: int | None = None
    emails: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass(slots=True)
class WaybackResult:
    """Wayback CDX and snapshot findings for a domain."""

    domain: str
    snapshots: list[WaybackSnapshot] = field(default_factory=list)
    discovered_emails: list[DiscoveredEmail] = field(default_factory=list)
    cdx_rows_found: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def emails(self) -> list[str]:
        return [item.email for item in self.discovered_emails]


@dataclass(slots=True)
class SubdomainResult:
    """Subdomains discovered through certificate transparency logs."""

    domain: str
    subdomains: list[str] = field(default_factory=list)
    hr_subdomains: list[str] = field(default_factory=list)
    extra_urls: list[str] = field(default_factory=list)
    certificates_seen: int = 0
    errors: list[str] = field(default_factory=list)


@dataclass(slots=True)
class GitHubResult:
    """Email findings and diagnostics from the GitHub search API."""

    domain: str
    discovered_emails: list[DiscoveredEmail] = field(default_factory=list)
    commit_items_seen: int = 0
    issue_items_seen: int = 0
    code_files_fetched: int = 0
    code_search_skipped: bool = True
    rate_limited: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def emails(self) -> list[str]:
        return [item.email for item in self.discovered_emails]


@dataclass(frozen=True, slots=True)
class DorkQuery:
    """One controlled search dork."""

    kind: str
    query: str


@dataclass(frozen=True, slots=True)
class DorkHit:
    """One parsed search-engine result."""

    url: str
    title: str = ""
    snippet: str = ""


@dataclass(slots=True)
class DorkResult:
    """A search result plus optional fetched page/PDF extraction outcome."""

    query: str
    dork_kind: str
    engine: str
    url: str
    title: str = ""
    snippet: str = ""
    fetched: bool = False
    is_pdf: bool = False
    emails: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass(slots=True)
class DorkReport:
    """Full controlled-dorking outcome for one domain."""

    domain: str
    root_domain: str
    queries: list[DorkQuery] = field(default_factory=list)
    results: list[DorkResult] = field(default_factory=list)
    discovered_emails: list[DiscoveredEmail] = field(default_factory=list)
    linkedin_snippets: list[TextSnippet] = field(default_factory=list)
    disabled_engines: dict[str, str] = field(default_factory=dict)
    search_requests: int = 0
    fetched_results: int = 0
    delays_seconds: list[float] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def emails(self) -> list[str]:
        return [item.email for item in self.discovered_emails]


@dataclass(slots=True)
class OsintReport:
    """Aggregated Layer 2 output for one domain."""

    domain: str
    root_domain: str
    company_name: str | None = None
    discovered_emails: list[DiscoveredEmail] = field(default_factory=list)
    wayback: WaybackResult | None = None
    subdomains: SubdomainResult | None = None
    github: GitHubResult | None = None
    dorking: DorkReport | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def emails(self) -> list[str]:
        """Discovered addresses in stable first-seen order."""
        return [item.email for item in self.discovered_emails]

    @property
    def extra_urls(self) -> list[str]:
        """HR/careers subdomain URLs that the crawler may crawl next."""
        if self.subdomains is None:
            return []
        return list(self.subdomains.extra_urls)


# ---------------------------------------------------------------------------
# Small URL/text helpers
# ---------------------------------------------------------------------------


def _is_http_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme.lower() in {"http", "https"} and bool(parts.hostname)


def _dedupe_url_key(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        path = re.sub(r"/+", "/", parts.path or "/").rstrip("/") or "/"
        query = parts.query.strip()
    except ValueError:
        return url.strip().lower()
    return f"{host}{path}" + (f"?{query}" if query else "")


def _strip_fragment(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.strip()
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path or "/", parts.query, "")
    )


def _is_pdf_url(url: str) -> bool:
    try:
        return urlsplit(url).path.lower().endswith(".pdf")
    except ValueError:
        return False


def _hostname(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _is_search_engine_url(url: str) -> bool:
    host = _hostname(url)
    if not host:
        return True
    return any(
        host == suffix or host.endswith("." + suffix)
        for suffix in _SEARCH_ENGINE_HOST_SUFFIXES
    )


def _is_public_result_url(url: str) -> bool:
    if not _is_http_url(url):
        return False
    host = _hostname(url)
    return "." in host and not _is_search_engine_url(url)


def _is_linkedin_profile_url(url: str) -> bool:
    host = _hostname(url)
    return host == "linkedin.com" or host.endswith(".linkedin.com")


def _hr_subdomain_scope(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _clean_context(value: Any, limit: int = SEARCH_CONTEXT_MAX_CHARS) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        return text[: max(1, limit - 1)].rstrip() + "\u2026"
    return text


# ---------------------------------------------------------------------------
# Wayback Machine
# ---------------------------------------------------------------------------


def _wayback_rank(timestamp: str, url: str) -> tuple[int, int, int, int, str]:
    """Rank archived URLs: careers, team, contact, press, then everything else."""
    try:
        parts = urlsplit(url)
    except ValueError:
        parts = None
    path = (parts.path if parts is not None else "").lower().rstrip("/")
    segments = [segment for segment in path.split("/") if segment]
    kind, _tier = classify_path(url)
    if kind == "careers":
        score = 0
    elif kind == "team":
        score = 1
    elif kind == "contact":
        score = 2
    elif kind == "press":
        score = 3
    else:
        score = 4
    numeric_timestamp = int(timestamp) if timestamp.isdigit() else 0
    has_query = 1 if (parts is not None and parts.query) else 0
    return (score, len(segments), has_query, -numeric_timestamp, url)


def _decode_document(document: DownloadedDocument) -> str:
    if not document.content:
        return ""
    if document.encoding:
        try:
            return document.content.decode(document.encoding, errors="replace")
        except LookupError:
            pass
    return document.content.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Search result parsers
# ---------------------------------------------------------------------------


def _unwrap_duckduckgo_href(href: str) -> str:
    raw = href.strip()
    if not raw:
        return ""
    if raw.startswith("//"):
        raw = "https:" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    is_duckduckgo = host == "duckduckgo.com" or host.endswith(".duckduckgo.com")
    if raw.startswith("/l/?") or (is_duckduckgo and parts.path.startswith("/l/")):
        values = parse_qs(parts.query).get("uddg", [])
        target = values[0].strip() if values else ""
        if target and not target.lower().startswith(("http://", "https://")):
            target = unquote(target)
        if target:
            return _strip_fragment(target)
        return ""
    if is_duckduckgo:
        return ""
    if not raw.startswith(("http://", "https://")):
        return ""
    return _strip_fragment(raw)


_GOOGLE_HOST_PATTERN = re.compile(
    r"^(?:www\.)?google\.[a-z]{2,3}(?:\.[a-z]{2})?$", re.IGNORECASE
)


def _is_google_host(host: str) -> bool:
    return bool(host) and (
        host == "google.com"
        or host.endswith(".google.com")
        or bool(_GOOGLE_HOST_PATTERN.fullmatch(host))
    )


def _unwrap_google_href(href: str) -> str:
    raw = href.strip()
    if not raw:
        return ""
    if raw.startswith("//"):
        raw = "https:" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    if raw.startswith("/url?") or (parts.path == "/url" and not host):
        values = parse_qs(parts.query)
        target = (values.get("q") or values.get("url") or [""])[0].strip()
        if not target or target.startswith("/"):
            return ""
        if not target.startswith(("http://", "https://")):
            target = unquote(target)
        if not target.startswith(("http://", "https://")):
            return ""
        return _strip_fragment(target)
    if _is_google_host(host):
        if parts.path == "/url":
            values = parse_qs(parts.query)
            target = (values.get("q") or values.get("url") or [""])[0].strip()
            if target:
                if not target.startswith(("http://", "https://")):
                    target = unquote(target)
                if target.startswith(("http://", "https://")):
                    return _strip_fragment(target)
        return ""
    if raw.startswith("/"):
        return ""
    if not raw.startswith(("http://", "https://")):
        return ""
    return _strip_fragment(raw)


def _find_ddg_snippet(anchor: Any) -> str:
    node = anchor
    for _ in range(3):
        node = node.parent
        if node is None:
            break
        snippet_node = node.select_one(
            ".result__snippet, .result-snippet, td.result-snippet"
        )
        if snippet_node is not None and snippet_node is not anchor:
            text = clean_message(snippet_node.get_text(" ", strip=True), 500)
            if text:
                return text
    return ""


def parse_duckduckgo_results(html: str) -> list[DorkHit]:
    """Parse DuckDuckGo HTML or Lite result markup into clean hits."""
    if not html or not html.strip():
        return []
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")
    hits: list[DorkHit] = []
    seen: set[str] = set()
    for anchor in soup.select("a.result__a, a.result-link"):
        target = _unwrap_duckduckgo_href(str(anchor.get("href") or ""))
        if not _is_public_result_url(target):
            continue
        key = _dedupe_url_key(target)
        if key in seen:
            continue
        seen.add(key)
        title = clean_message(anchor.get_text(" ", strip=True), 300)
        snippet = _find_ddg_snippet(anchor)
        hits.append(DorkHit(url=target, title=title, snippet=snippet))
    return hits


def _find_google_snippet(anchor: Any) -> str:
    node = anchor
    for _ in range(5):
        node = node.parent
        if node is None:
            break
        snippet_node = node.select_one(
            "div[data-sncf], .VwiC3b, .IsZvec, .lEBKkf"
        )
        if snippet_node is None or snippet_node is anchor:
            continue
        if snippet_node.find_parent("a", href=True) is anchor:
            continue
        text = clean_message(snippet_node.get_text(" ", strip=True), 500)
        if text:
            return text
    return ""


def parse_google_results(html: str) -> list[DorkHit]:
    """Parse Google organic result markup (anchors wrapping an ``<h3>``)."""
    if not html or not html.strip():
        return []
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")
    hits: list[DorkHit] = []
    seen: set[str] = set()
    for anchor in soup.find_all("a", href=True):
        heading = anchor.find("h3")
        if heading is None:
            continue
        target = _unwrap_google_href(str(anchor.get("href") or ""))
        if not _is_public_result_url(target):
            continue
        key = _dedupe_url_key(target)
        if key in seen:
            continue
        seen.add(key)
        title = clean_message(heading.get_text(" ", strip=True), 300)
        snippet = _find_google_snippet(anchor)
        hits.append(DorkHit(url=target, title=title, snippet=snippet))
    return hits


def build_dork_queries(domain: str, company_name: str | None = None) -> list[DorkQuery]:
    """Build the three controlled dorks for a domain."""
    cleaned_domain = normalize_domain(domain)
    company = clean_message(company_name or "", 120) if company_name else ""
    if not company:
        company = cleaned_domain.split(".", 1)[0].replace("-", " ").title()
    company = company.replace('"', " ").strip() or cleaned_domain
    return [
        DorkQuery("email", f'"@{cleaned_domain}" -site:{cleaned_domain}'),
        DorkQuery("linkedin", f'site:linkedin.com/in "{company}"'),
        DorkQuery(
            "careers",
            f'"{cleaned_domain}" ("careers" OR "hiring" OR "hr@" OR "jobs@")',
        ),
    ]


# ---------------------------------------------------------------------------
# OSINT service
# ---------------------------------------------------------------------------


class OsintService:
    """Collect Layer 2 OSINT with injectable HTTP, browser, and timing seams."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        http_client: httpx.Client | None = None,
        page_fetcher_factory: Callable[[], PageFetcher] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        random_source: random.Random | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._external_http_client = http_client
        self._page_fetcher_factory: Callable[[], PageFetcher] = (
            page_fetcher_factory or PlaywrightPageFetcher
        )
        self._sleep_fn = sleep_fn or time.sleep
        self._random_source = random_source or random.Random()

    def _timeout(self, connect: float | None = None) -> httpx.Timeout:
        total = max(3.0, float(self._settings.osint_timeout_seconds))
        return httpx.Timeout(
            total, connect=connect if connect is not None else min(8.0, total)
        )

    def _new_http_client(self) -> httpx.Client:
        total = max(3.0, float(self._settings.osint_timeout_seconds))
        return httpx.Client(
            timeout=httpx.Timeout(total, connect=min(8.0, total)),
            follow_redirects=True,
            headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept-Language": "en-US,en;q=0.9",
            },
        )

    # ------------------------------------------------------------------
    # Aggregate entry point
    # ------------------------------------------------------------------

    def collect(
        self,
        domain: str,
        *,
        company_name: str | None = None,
        include_wayback: bool = True,
        include_subdomains: bool = True,
        include_github: bool = True,
        include_dorking: bool = True,
        progress_fn: Callable[[str, float, str | None], None] | None = None,
    ) -> OsintReport:
        """Run enabled OSINT sources and merge deduplicated discoveries.

        ``progress_fn`` receives ``(stage, fraction, detail)`` updates. Control
        exceptions raised by the callback (such as job cancellation) are not
        swallowed so a running job can abort promptly.
        """
        normalised = normalize_domain(domain)
        cleaned_company = (
            clean_message(company_name, 160) if company_name else None
        )
        report = OsintReport(
            domain=normalised,
            root_domain=normalised,
            company_name=cleaned_company or None,
        )

        def emit_progress(fraction: float, detail: str | None = None) -> None:
            if progress_fn is None:
                return
            clamped = max(0.0, min(1.0, float(fraction)))
            try:
                progress_fn("osint", clamped, detail)
            except Exception:
                logger.debug("OSINT progress callback failed.", exc_info=True)

        client = self._external_http_client
        owns_client = client is None
        try:
            if client is None:
                client = self._new_http_client()

            steps: list[str] = []
            if include_wayback:
                steps.append("wayback")
            if include_subdomains:
                steps.append("subdomains")
            if include_github:
                steps.append("github")
            if include_dorking:
                steps.append("dorking")
            total_steps = max(1, len(steps))
            step_messages = {
                "wayback": "OSINT: checking Wayback Machine snapshots...",
                "subdomains": "OSINT: enumerating subdomains via crt.sh...",
                "github": "OSINT: searching GitHub commits, issues, and code...",
                "dorking": "OSINT: running controlled search dorking...",
            }

            def step_start(name: str) -> float:
                index = steps.index(name)
                emit_progress(index / total_steps, step_messages.get(name))
                return index / total_steps

            def step_end(name: str) -> None:
                emit_progress((steps.index(name) + 1) / total_steps, None)

            if not steps:
                emit_progress(1.0, "OSINT skipped: no sources enabled.")

            if include_wayback:
                step_start("wayback")
                try:
                    report.wayback = self._wayback_internal(client, normalised)
                    report.errors.extend(report.wayback.errors)
                except Exception as exc:
                    report.errors.append(
                        "Wayback step failed: "
                        + clean_message(f"{type(exc).__name__}: {exc}", 220)
                    )
                step_end("wayback")

            if include_subdomains:
                step_start("subdomains")
                try:
                    report.subdomains = self._subdomains_internal(
                        client, normalised
                    )
                    report.errors.extend(report.subdomains.errors)
                except Exception as exc:
                    report.errors.append(
                        "crt.sh step failed: "
                        + clean_message(f"{type(exc).__name__}: {exc}", 220)
                    )
                step_end("subdomains")

            if include_github:
                step_start("github")
                try:
                    report.github = self._github_internal(client, normalised)
                    report.errors.extend(report.github.errors)
                except Exception as exc:
                    report.errors.append(
                        "GitHub step failed: "
                        + clean_message(f"{type(exc).__name__}: {exc}", 220)
                    )
                step_end("github")

            if include_dorking:
                step_start("dorking")
                try:
                    report.dorking = self._dorking_internal(
                        client, normalised, cleaned_company
                    )
                    report.errors.extend(report.dorking.errors)
                except Exception as exc:
                    report.errors.append(
                        "Dorking step failed: "
                        + clean_message(f"{type(exc).__name__}: {exc}", 220)
                    )
                step_end("dorking")

            index: dict[str, int] = {}
            for source_result in (
                report.wayback,
                report.github,
                report.dorking,
            ):
                if source_result is None:
                    continue
                for candidate in source_result.discovered_emails:
                    add_discovered_email(
                        report.discovered_emails,
                        index,
                        candidate,
                        OSINT_SOURCE_PRIORITY,
                    )
            if steps:
                emit_progress(
                    1.0,
                    f"OSINT finished: {len(report.discovered_emails)} email "
                    f"candidate(s) from {len(steps)} source(s).",
                )
            return report
        except Exception as exc:
            logger.exception("Unexpected OSINT failure for %s", normalised)
            report.errors.append(
                "OSINT error: "
                + clean_message(f"{type(exc).__name__}: {exc}", 220)
            )
            return report
        finally:
            if owns_client and client is not None:
                with suppress(Exception):
                    client.close()

    # ------------------------------------------------------------------
    # Public individual source methods
    # ------------------------------------------------------------------

    def check_wayback(self, domain: str) -> WaybackResult:
        """Query Wayback CDX and fetch ranked archived snapshots."""
        normalised = normalize_domain(domain)
        client = self._external_http_client
        owns_client = client is None
        try:
            if client is None:
                client = self._new_http_client()
            return self._wayback_internal(client, normalised)
        except Exception as exc:
            return WaybackResult(
                domain=normalised,
                errors=[
                    "Wayback error: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 220)
                ],
            )
        finally:
            if owns_client and client is not None:
                with suppress(Exception):
                    client.close()

    def enumerate_subdomains(self, domain: str) -> SubdomainResult:
        """Enumerate subdomains from crt.sh certificate transparency logs."""
        normalised = normalize_domain(domain)
        client = self._external_http_client
        owns_client = client is None
        try:
            if client is None:
                client = self._new_http_client()
            return self._subdomains_internal(client, normalised)
        except Exception as exc:
            return SubdomainResult(
                domain=normalised,
                errors=[
                    "crt.sh error: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 220)
                ],
            )
        finally:
            if owns_client and client is not None:
                with suppress(Exception):
                    client.close()

    def search_github(self, domain: str) -> GitHubResult:
        """Search GitHub commits, issues, and optionally code for emails."""
        normalised = normalize_domain(domain)
        client = self._external_http_client
        owns_client = client is None
        try:
            if client is None:
                client = self._new_http_client()
            return self._github_internal(client, normalised)
        except Exception as exc:
            return GitHubResult(
                domain=normalised,
                errors=[
                    "GitHub error: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 220)
                ],
            )
        finally:
            if owns_client and client is not None:
                with suppress(Exception):
                    client.close()

    def controlled_dorking(
        self, domain: str, *, company_name: str | None = None
    ) -> DorkReport:
        """Run the controlled, rate-limited multi-engine dorking workflow."""
        normalised = normalize_domain(domain)
        cleaned_company = (
            clean_message(company_name, 160) if company_name else None
        )
        client = self._external_http_client
        owns_client = client is None
        try:
            if client is None:
                client = self._new_http_client()
            return self._dorking_internal(client, normalised, cleaned_company)
        except Exception as exc:
            logger.exception("Unexpected dorking failure for %s", normalised)
            return DorkReport(
                domain=normalised,
                root_domain=normalised,
                errors=[
                    "Dorking error: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 220)
                ],
            )
        finally:
            if owns_client and client is not None:
                with suppress(Exception):
                    client.close()

    # ------------------------------------------------------------------
    # Wayback implementation
    # ------------------------------------------------------------------

    def _wayback_internal(
        self, client: httpx.Client, domain: str
    ) -> WaybackResult:
        result = WaybackResult(domain=domain)
        params: list[tuple[str, str]] = [
            ("url", f"*.{domain}/*"),
            ("output", "json"),
            ("fl", "timestamp,original"),
            ("collapse", "urlkey"),
            ("limit", str(WAYBACK_ROW_LIMIT)),
            ("filter", "statuscode:200"),
            ("filter", "mimetype:text/html"),
            ("filter", WAYBACK_FILTER_REGEX),
        ]
        try:
            response = client.get(
                WAYBACK_CDX_URL,
                params=params,
                timeout=self._timeout(),
                follow_redirects=True,
                headers={
                    "User-Agent": DEFAULT_USER_AGENT,
                    "Accept": "application/json,text/plain,*/*;q=0.8",
                },
            )
        except httpx.HTTPError as exc:
            result.errors.append(
                "Wayback CDX request failed: "
                + clean_message(f"{type(exc).__name__}: {exc}", 200)
            )
            return result
        if response.status_code != 200:
            result.errors.append(
                f"Wayback CDX returned HTTP {response.status_code}."
            )
            return result
        try:
            payload = response.json()
        except (ValueError, json.JSONDecodeError) as exc:
            result.errors.append(
                "Wayback CDX returned invalid JSON: "
                + clean_message(str(exc), 160)
            )
            return result
        if not isinstance(payload, list):
            result.errors.append("Wayback CDX returned an unexpected payload.")
            return result

        rows: list[tuple[str, str]] = []
        seen_urls: set[str] = set()
        for row in payload:
            if not isinstance(row, list) or len(row) < 2:
                continue
            timestamp = str(row[0]).strip()
            original = str(row[1]).strip()
            if not timestamp or not original:
                continue
            if not is_allowed_site_url(original, domain):
                continue
            key = _dedupe_url_key(original)
            if key in seen_urls:
                continue
            seen_urls.add(key)
            rows.append((timestamp, original))
        result.cdx_rows_found = len(rows)
        if not rows:
            return result

        ranked = sorted(
            rows, key=lambda row: _wayback_rank(row[0], row[1])
        )
        snapshot_limit = max(
            1, int(self._settings.osint_wayback_snapshot_limit)
        )
        index: dict[str, int] = {}
        for timestamp, original in ranked[:snapshot_limit]:
            archive_url = WAYBACK_SNAPSHOT_URL.format(
                timestamp=timestamp, original=original
            )
            snapshot = WaybackSnapshot(
                timestamp=timestamp,
                original_url=original,
                archive_url=archive_url,
            )
            document = download_document(
                client,
                archive_url,
                max_bytes=SEARCH_HTML_MAX_BYTES,
                timeout=self._timeout(),
                headers={
                    "User-Agent": DEFAULT_USER_AGENT,
                    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                },
            )
            snapshot.status_code = document.status_code
            if document.error is not None or not document.content:
                snapshot.error = document.error or "Empty archived page."
                result.errors.append(
                    f"Wayback snapshot fetch failed for {original}: "
                    + clean_message(snapshot.error, 180)
                )
                result.snapshots.append(snapshot)
                continue
            html = _decode_document(document)
            kind, _tier = classify_path(original)
            for extracted in extract_emails_from_html(
                html, root_domain=domain, page_url=original
            ):
                if extracted.email not in snapshot.emails:
                    snapshot.emails.append(extracted.email)
                add_discovered_email(
                    result.discovered_emails,
                    index,
                    DiscoveredEmail(
                        email=extracted.email,
                        source=EmailSource.WAYBACK_MACHINE,
                        source_url=original,
                        discovery_method=f"wayback_{extracted.method}",
                        context=extracted.context,
                        page_title=None,
                        found_on_kind=kind,
                    ),
                    OSINT_SOURCE_PRIORITY,
                )
            result.snapshots.append(snapshot)
        return result

    # ------------------------------------------------------------------
    # crt.sh implementation
    # ------------------------------------------------------------------

    def _subdomains_internal(
        self, client: httpx.Client, domain: str
    ) -> SubdomainResult:
        result = SubdomainResult(domain=domain)
        response: httpx.Response | None = None
        last_error = "crt.sh request failed."
        for attempt in range(CRT_SH_MAX_ATTEMPTS):
            response = None
            try:
                response = client.get(
                    CRT_SH_URL,
                    params={"q": f"%.{domain}", "output": "json"},
                    timeout=self._timeout(),
                    follow_redirects=True,
                    headers={
                        "User-Agent": DEFAULT_USER_AGENT,
                        "Accept": "application/json,text/plain,*/*;q=0.8",
                    },
                )
            except httpx.HTTPError as exc:
                last_error = (
                    "crt.sh request failed: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 180)
                )
            else:
                if response.status_code == 200:
                    break
                last_error = f"crt.sh returned HTTP {response.status_code}."
                if response.status_code not in CRT_SH_RETRYABLE_STATUSES:
                    break
            if attempt < CRT_SH_MAX_ATTEMPTS - 1:
                with suppress(Exception):
                    self._sleep_fn(CRT_SH_RETRY_DELAY_SECONDS)

        if response is None or response.status_code != 200:
            result.errors.append(last_error)
            return result
        try:
            payload = response.json()
        except (ValueError, json.JSONDecodeError) as exc:
            result.errors.append(
                "crt.sh returned invalid JSON: "
                + clean_message(str(exc), 160)
            )
            return result
        if not isinstance(payload, list):
            result.errors.append("crt.sh returned an unexpected payload.")
            return result
        result.certificates_seen = len(payload)

        hosts: set[str] = set()
        for entry in payload:
            if not isinstance(entry, dict):
                continue
            raw_values: list[str] = []
            for field_name in ("name_value", "common_name"):
                value = entry.get(field_name)
                if isinstance(value, str):
                    raw_values.extend(value.splitlines())
            for raw_host in raw_values:
                candidate = raw_host.strip().lower().strip(".")
                if candidate.startswith("*."):
                    candidate = candidate[2:]
                if not candidate or "*" in candidate:
                    continue
                try:
                    normalised = normalize_domain(candidate)
                except ValueError:
                    continue
                if normalised == domain:
                    continue
                if not normalised.endswith("." + domain):
                    continue
                hosts.add(normalised)

        subdomains = sorted(hosts)
        hr_subdomains: list[str] = []
        for host in subdomains:
            prefix = host[: -(len(domain) + 1)]
            labels = prefix.split(".")
            if any(
                _HR_SUBDOMAIN_LABEL_PATTERN.search(label) for label in labels
            ):
                hr_subdomains.append(host)
        result.subdomains = subdomains
        result.hr_subdomains = hr_subdomains
        result.extra_urls = [f"https://{host}/" for host in hr_subdomains]
        return result

    # ------------------------------------------------------------------
    # GitHub implementation
    # ------------------------------------------------------------------

    def _github_headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": "email-intelligence-engine",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        token = self._settings.github_token_value
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _github_search(
        self,
        client: httpx.Client,
        path: str,
        query: str,
        headers: dict[str, str],
        result: GitHubResult,
        *,
        per_page: int = GITHUB_SEARCH_PER_PAGE,
    ) -> dict[str, Any] | None:
        if result.rate_limited:
            return None
        try:
            response = client.get(
                f"{GITHUB_API_BASE}{path}",
                params={"q": query, "per_page": str(per_page)},
                headers=headers,
                timeout=self._timeout(),
                follow_redirects=True,
            )
        except httpx.HTTPError as exc:
            result.errors.append(
                f"GitHub {path} request failed: "
                + clean_message(f"{type(exc).__name__}: {exc}", 180)
            )
            return None
        status_code = response.status_code
        if status_code != 200:
            body_preview = clean_message(response.text[:400], 180)
            if status_code in {403, 429}:
                remaining = response.headers.get("x-ratelimit-remaining", "")
                lowered = body_preview.lower()
                if (
                    remaining.strip() == "0"
                    or "rate limit" in lowered
                    or status_code == 429
                ):
                    result.rate_limited = True
                    reset_hint = response.headers.get("x-ratelimit-reset", "")
                    suffix = f" Reset epoch: {reset_hint}." if reset_hint else ""
                    result.errors.append(
                        f"GitHub rate limit reached during {path} "
                        f"(HTTP {status_code}).{suffix}"
                    )
                    return None
            if status_code == 401:
                result.errors.append(
                    f"GitHub {path} requires valid authentication (HTTP 401)."
                )
            else:
                result.errors.append(
                    f"GitHub {path} returned HTTP {status_code}: {body_preview}"
                )
            return None
        try:
            payload = response.json()
        except (ValueError, json.JSONDecodeError) as exc:
            result.errors.append(
                f"GitHub {path} returned invalid JSON: "
                + clean_message(str(exc), 160)
            )
            return None
        if not isinstance(payload, dict):
            result.errors.append(f"GitHub {path} returned an unexpected payload.")
            return None
        return payload

    def _github_internal(
        self, client: httpx.Client, domain: str
    ) -> GitHubResult:
        result = GitHubResult(domain=domain)
        headers = self._github_headers()
        index: dict[str, int] = {}
        query = f'"@{domain}"'

        def add_candidate(
            raw_text: str,
            *,
            method: str,
            source_url: str | None,
            context: str,
            page_title: str | None,
            found_on_kind: str,
        ) -> None:
            for extracted in extract_emails_from_text(
                raw_text, root_domain=domain, source_method=method
            ):
                add_discovered_email(
                    result.discovered_emails,
                    index,
                    DiscoveredEmail(
                        email=extracted.email,
                        source=EmailSource.GITHUB_OSINT,
                        source_url=source_url,
                        discovery_method=method,
                        context=context or extracted.context,
                        page_title=page_title,
                        found_on_kind=found_on_kind,
                    ),
                    OSINT_SOURCE_PRIORITY,
                )

        # Commits search works anonymously.
        commits_payload = self._github_search(
            client, "/search/commits", query, headers, result
        )
        if commits_payload is not None:
            items = commits_payload.get("items")
            if isinstance(items, list):
                result.commit_items_seen = len(items)
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    commit = item.get("commit")
                    if not isinstance(commit, dict):
                        commit = {}
                    repository = item.get("repository")
                    if not isinstance(repository, dict):
                        repository = {}
                    repo_name = str(repository.get("full_name") or "").strip()
                    commit_url = str(item.get("html_url") or "").strip()
                    if not commit_url:
                        commit_url = str(repository.get("html_url") or "").strip()
                    message = str(commit.get("message") or "")
                    author = commit.get("author")
                    author_email = (
                        str(author.get("email") or "")
                        if isinstance(author, dict)
                        else ""
                    )
                    committer = commit.get("committer")
                    committer_email = (
                        str(committer.get("email") or "")
                        if isinstance(committer, dict)
                        else ""
                    )
                    combined = "\n".join(
                        part
                        for part in (author_email, committer_email, message)
                        if part
                    )
                    context = _clean_context(
                        f"GitHub commit in {repo_name or 'repository'}: "
                        f"{clean_message(message, 140)}"
                    )
                    add_candidate(
                        combined,
                        method="github_commit",
                        source_url=commit_url or None,
                        context=context,
                        page_title=repo_name or None,
                        found_on_kind="github_commit",
                    )

        # Issues/PR search works anonymously.
        if not result.rate_limited:
            issues_payload = self._github_search(
                client, "/search/issues", query, headers, result
            )
            if issues_payload is not None:
                items = issues_payload.get("items")
                if isinstance(items, list):
                    result.issue_items_seen = len(items)
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        title = str(item.get("title") or "")
                        body = str(item.get("body") or "")
                        issue_url = str(item.get("html_url") or "").strip()
                        repository_url = str(
                            item.get("repository_url") or ""
                        )
                        repo_name = (
                            repository_url.rsplit("/repos/", 1)[-1]
                            if "/repos/" in repository_url
                            else ""
                        )
                        combined = "\n".join(
                            part for part in (title, body) if part
                        )
                        context = _clean_context(
                            f"GitHub issue in {repo_name or 'repository'}: "
                            f"{clean_message(title, 140)}"
                        )
                        add_candidate(
                            combined,
                            method="github_issue",
                            source_url=issue_url or None,
                            context=context,
                            page_title=repo_name or None,
                            found_on_kind="github_issue",
                        )

        # Code search needs authentication; skip it when limited or tokenless.
        if self._settings.github_token_value is None or result.rate_limited:
            result.code_search_skipped = True
        else:
            result.code_search_skipped = False
            code_payload = self._github_search(
                client,
                "/search/code",
                query,
                headers,
                result,
                per_page=GITHUB_CODE_FILE_LIMIT,
            )
            if code_payload is not None:
                items = code_payload.get("items")
                if isinstance(items, list):
                    for item in items[:GITHUB_CODE_FILE_LIMIT]:
                        if not isinstance(item, dict):
                            continue
                        repository = item.get("repository")
                        if not isinstance(repository, dict):
                            repository = {}
                        full_name = str(
                            repository.get("full_name") or ""
                        ).strip()
                        path = str(item.get("path") or "").strip()
                        if not full_name or not path:
                            continue
                        raw_url = (
                            f"{GITHUB_RAW_BASE}/{full_name}/HEAD/"
                            f"{path.lstrip('/')}"
                        )
                        raw_headers = {
                            "User-Agent": DEFAULT_USER_AGENT,
                            "Accept": "text/plain,*/*;q=0.8",
                        }
                        token = self._settings.github_token_value
                        if token:
                            raw_headers["Authorization"] = f"Bearer {token}"
                        document = download_document(
                            client,
                            raw_url,
                            max_bytes=GITHUB_CODE_MAX_BYTES,
                            timeout=self._timeout(),
                            headers=raw_headers,
                        )
                        if document.error is not None or not document.content:
                            if document.error:
                                result.errors.append(
                                    "GitHub raw file fetch failed for "
                                    f"{full_name}/{path}: "
                                    + clean_message(document.error, 160)
                                )
                            continue
                        result.code_files_fetched += 1
                        file_text = _decode_document(document)
                        context = _clean_context(
                            f"GitHub code in {full_name}: {path}"
                        )
                        add_candidate(
                            file_text,
                            method="github_code",
                            source_url=str(item.get("html_url") or raw_url),
                            context=context,
                            page_title=full_name,
                            found_on_kind="github_code",
                        )

        return result

    # ------------------------------------------------------------------
    # Controlled aggressive dorking
    # ------------------------------------------------------------------

    @staticmethod
    def _is_ddg_blocked(status_code: int | None, body: str) -> bool:
        if status_code in {202, 403, 429}:
            return True
        lowered = body.lower()
        return any(phrase in lowered for phrase in _DDG_BLOCK_PHRASES)

    @staticmethod
    def _is_google_blocked(status_code: int | None, body: str) -> bool:
        if status_code in {403, 429}:
            return True
        lowered = body.lower()
        return any(phrase in lowered for phrase in _GOOGLE_BLOCK_PHRASES)

    def _search_duckduckgo(
        self,
        client: httpx.Client,
        query: str,
        before_request: Callable[[], None],
    ) -> tuple[list[DorkHit], str | None, bool]:
        """Search DuckDuckGo HTML with a Lite fallback for transient errors."""
        endpoints = (
            ("html", DDG_HTML_URL),
            ("lite", DDG_LITE_URL),
        )
        last_error = "DuckDuckGo returned no response."
        for index, (_label, endpoint) in enumerate(endpoints):
            before_request()
            try:
                response = client.get(
                    endpoint,
                    params={"q": query},
                    timeout=self._timeout(),
                    follow_redirects=True,
                    headers={
                        "User-Agent": DEFAULT_USER_AGENT,
                        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                        "Referer": "https://duckduckgo.com/",
                    },
                )
            except httpx.HTTPError as exc:
                last_error = (
                    "DuckDuckGo request failed: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 180)
                )
                if index == 0:
                    continue
                return ([], last_error, False)
            status_code = response.status_code
            body = response.text or ""
            if status_code == 200:
                if self._is_ddg_blocked(status_code, body):
                    return (
                        [],
                        "DuckDuckGo blocked automated requests "
                        f"(HTTP {status_code}).",
                        True,
                    )
                return (parse_duckduckgo_results(body), None, False)
            if self._is_ddg_blocked(status_code, body):
                return (
                    [],
                    "DuckDuckGo blocked automated requests "
                    f"(HTTP {status_code}).",
                    True,
                )
            last_error = f"DuckDuckGo returned HTTP {status_code}."
            if status_code < 500 and status_code not in {408, 425}:
                break
        return ([], last_error, False)

    def _search_google(
        self,
        fetcher: PageFetcher,
        query: str,
        timeout_ms: int,
        before_request: Callable[[], None],
    ) -> tuple[list[DorkHit], str | None, bool]:
        """Run one Google query through the dedicated Playwright worker."""
        search_url = (
            f"{GOOGLE_SEARCH_URL}?"
            + urlencode({"q": query, "num": "10", "hl": "en", "gl": "us"})
        )
        before_request()
        fetched: FetchedPage = fetcher.fetch(search_url, timeout_ms)
        if fetched.error is not None:
            return (
                [],
                "Google request failed: " + clean_message(fetched.error, 180),
                False,
            )
        final_url = fetched.final_url or search_url
        visible_text = fetched.text or ""
        title = fetched.title or ""
        final_lower = final_url.lower()
        if "/sorry/" in final_lower or "consent.google." in final_lower:
            return (
                [],
                "Google blocked automated requests (redirected to "
                f"{_hostname(final_url) or 'challenge page'}).",
                True,
            )
        lowered_title = title.lower()
        if (
            self._is_google_blocked(fetched.status_code, visible_text)
            or "before you continue" in lowered_title
            or "unusual traffic" in lowered_title
            or "/sorry/" in lowered_title
        ):
            status_note = (
                f"HTTP {fetched.status_code}"
                if fetched.status_code is not None
                else "challenge page"
            )
            return (
                [],
                f"Google blocked automated requests ({status_note}).",
                True,
            )
        status_code = fetched.status_code
        if status_code is None:
            return ([], "Google returned no HTTP status.", False)
        if status_code >= 500:
            return ([], f"Google returned HTTP {status_code}.", False)
        if status_code >= 400:
            return ([], f"Google returned HTTP {status_code}.", False)
        return (parse_google_results(fetched.html or ""), None, False)

    def _record_dork_hit(
        self,
        report: DorkReport,
        dork: DorkQuery,
        engine: str,
        hit: DorkHit,
        domain: str,
        discovered_index: dict[str, int],
    ) -> None:
        cleaned_url = _strip_fragment(hit.url)
        if not _is_public_result_url(cleaned_url):
            return
        title = clean_message(hit.title, 300)
        snippet = clean_message(hit.snippet, 500)
        result = DorkResult(
            query=dork.query,
            dork_kind=dork.kind,
            engine=engine,
            url=cleaned_url,
            title=title,
            snippet=snippet,
        )
        report.results.append(result)

        snippet_source = "\n".join(part for part in (title, snippet) if part)
        for extracted in extract_emails_from_text(
            snippet_source, root_domain=domain, source_method="dork_snippet"
        ):
            if extracted.email not in result.emails:
                result.emails.append(extracted.email)
            add_discovered_email(
                report.discovered_emails,
                discovered_index,
                DiscoveredEmail(
                    email=extracted.email,
                    source=EmailSource.SEARCH_DORK,
                    source_url=cleaned_url,
                    discovery_method="dork_snippet",
                    context=extracted.context or snippet,
                    page_title=title or None,
                    found_on_kind="dork_snippet",
                ),
                OSINT_SOURCE_PRIORITY,
            )

        if dork.kind == "linkedin" or _is_linkedin_profile_url(cleaned_url):
            self._add_linkedin_snippet(report, cleaned_url, title, snippet)

    @staticmethod
    def _add_linkedin_snippet(
        report: DorkReport, url: str, title: str, snippet: str
    ) -> None:
        if len(report.linkedin_snippets) >= LINKEDIN_SNIPPET_LIMIT:
            return
        if any(item.url == url for item in report.linkedin_snippets):
            return
        text = "\n".join(part for part in (title, snippet) if part).strip()
        if not text:
            return
        if len(text) > LINKEDIN_SNIPPET_ITEM_MAX_CHARS:
            text = (
                text[: LINKEDIN_SNIPPET_ITEM_MAX_CHARS - 1].rstrip() + "\u2026"
            )
        used_chars = sum(len(item.text) for item in report.linkedin_snippets)
        remaining = LINKEDIN_SNIPPET_CHAR_LIMIT - used_chars
        if remaining <= 0:
            return
        if len(text) > remaining:
            text = text[: max(1, remaining - 1)].rstrip() + "\u2026"
        report.linkedin_snippets.append(
            TextSnippet(
                url=url, kind="linkedin", title=title, text=text
            )
        )

    @staticmethod
    def _dork_fetch_priority(item: DorkResult) -> tuple[int, int, int]:
        """Prefer PDFs and pages on the target domain or career/team paths."""
        url_lower = item.url.lower()
        is_pdf = _is_pdf_url(item.url)
        path_priority = 2
        if any(
            keyword in url_lower
            for keyword in (
                "career",
                "job",
                "hiring",
                "team",
                "about",
                "contact",
                "resume",
                "cv",
            )
        ):
            path_priority = 0
        return (
            0 if is_pdf else 1,
            path_priority,
            0 if item.dork_kind != "linkedin" else 1,
        )

    def _fetch_dork_result(
        self,
        client: httpx.Client,
        item: DorkResult,
        domain: str,
        report: DorkReport,
        discovered_index: dict[str, int],
    ) -> None:
        is_pdf = _is_pdf_url(item.url)
        item.is_pdf = is_pdf
        max_bytes = SEARCH_PDF_MAX_BYTES if is_pdf else SEARCH_HTML_MAX_BYTES
        try:
            document = download_document(
                client,
                item.url,
                max_bytes=max_bytes,
                timeout=self._timeout(),
                headers={
                    "User-Agent": DEFAULT_USER_AGENT,
                    "Accept": (
                        "application/pdf,*/*;q=0.8"
                        if is_pdf
                        else "text/html,application/xhtml+xml,*/*;q=0.8"
                    ),
                },
            )
        except Exception as exc:
            item.error = clean_message(f"{type(exc).__name__}: {exc}", 180)
            report.errors.append(
                f"Search result fetch failed for {item.url}: {item.error}"
            )
            return
        if document.error is not None or not document.content:
            item.error = document.error or "Empty response."
            report.errors.append(
                f"Search result fetch failed for {item.url}: {item.error}"
            )
            return
        final_url = document.final_url or item.url
        if is_pdf:
            try:
                parsed_pdf = extract_pdf_text_from_bytes(document.content)
            except Exception as exc:
                item.error = clean_message(
                    f"{type(exc).__name__}: {exc}", 180
                )
                report.errors.append(
                    f"Search result PDF parse failed for {item.url}: "
                    f"{item.error}"
                )
                return
            extracted_items = extract_emails_from_text(
                parsed_pdf.text, root_domain=domain, source_method="dork_pdf"
            )
            discovery_method = "dork_pdf"
            found_on_kind = "dork_pdf"
        else:
            body_text = _decode_document(document)
            extracted_items = extract_emails_from_html(
                body_text, root_domain=domain, page_url=final_url
            )
            discovery_method = "dork_page"
            found_on_kind = "dork_page"
        item.fetched = True
        for extracted in extracted_items:
            if extracted.email not in item.emails:
                item.emails.append(extracted.email)
            add_discovered_email(
                report.discovered_emails,
                discovered_index,
                DiscoveredEmail(
                    email=extracted.email,
                    source=EmailSource.SEARCH_DORK,
                    source_url=final_url,
                    discovery_method=discovery_method,
                    context=extracted.context,
                    page_title=item.title or None,
                    found_on_kind=found_on_kind,
                ),
                OSINT_SOURCE_PRIORITY,
            )

    def _dorking_internal(
        self,
        client: httpx.Client,
        domain: str,
        company_name: str | None,
    ) -> DorkReport:
        settings = self._settings
        queries = build_dork_queries(domain, company_name)
        report = DorkReport(
            domain=domain, root_domain=domain, queries=queries
        )
        delay_min = float(settings.dork_min_delay_seconds)
        delay_max = float(settings.dork_max_delay_seconds)
        if delay_max < delay_min:
            delay_max = delay_min
        timeout_ms = max(int(settings.crawl_page_timeout_ms), 20000)
        fetch_limit = max(0, int(settings.osint_dork_result_fetch_limit))
        discovered_index: dict[str, int] = {}
        request_counter = 0

        def wait_for_request_slot() -> None:
            nonlocal request_counter
            if request_counter > 0:
                delay = self._random_source.uniform(delay_min, delay_max)
                report.delays_seconds.append(delay)
                with suppress(Exception):
                    self._sleep_fn(delay)
            request_counter += 1

        def before_search_request() -> None:
            wait_for_request_slot()
            report.search_requests += 1

        fetcher: PageFetcher | None = None
        fetcher_started = False
        try:
            for dork in queries:
                for engine in ("duckduckgo", "google"):
                    if engine in report.disabled_engines:
                        continue
                    if engine == "duckduckgo":
                        hits, error, blocked = self._search_duckduckgo(
                            client, dork.query, before_search_request
                        )
                    else:
                        if fetcher is None:
                            try:
                                fetcher = self._page_fetcher_factory()
                            except Exception as exc:
                                message = (
                                    "Google search skipped: page renderer "
                                    "could not be created: "
                                    + clean_message(
                                        f"{type(exc).__name__}: {exc}", 180
                                    )
                                )
                                report.disabled_engines[engine] = message
                                report.errors.append(message)
                                continue
                        if not fetcher_started:
                            try:
                                fetcher.start()
                                fetcher_started = True
                            except Exception as exc:
                                message = (
                                    "Google search skipped: page renderer "
                                    "startup failed: "
                                    + clean_message(
                                        f"{type(exc).__name__}: {exc}", 180
                                    )
                                )
                                report.disabled_engines[engine] = message
                                report.errors.append(message)
                                continue
                            if not fetcher.available:
                                message = (
                                    "Google search skipped: page renderer "
                                    "is unavailable."
                                )
                                report.disabled_engines[engine] = message
                                report.errors.append(message)
                                continue
                        hits, error, blocked = self._search_google(
                            fetcher,
                            dork.query,
                            timeout_ms,
                            before_search_request,
                        )

                    if blocked:
                        message = error or (
                            f"{engine} blocked automated requests."
                        )
                        report.disabled_engines[engine] = message
                        report.errors.append(message)
                        continue
                    if error is not None:
                        report.errors.append(error)
                        continue
                    for hit in hits:
                        self._record_dork_hit(
                            report,
                            dork,
                            engine,
                            hit,
                            domain,
                            discovered_index,
                        )

            if fetch_limit > 0:
                candidates: list[DorkResult] = []
                seen_candidates: set[str] = set()
                for item in report.results:
                    if item.dork_kind == "linkedin":
                        continue
                    if _is_linkedin_profile_url(item.url):
                        continue
                    if not _is_public_result_url(item.url):
                        continue
                    key = _dedupe_url_key(item.url)
                    if key in seen_candidates:
                        continue
                    seen_candidates.add(key)
                    candidates.append(item)
                candidates.sort(key=self._dork_fetch_priority)
                for item in candidates[:fetch_limit]:
                    wait_for_request_slot()
                    report.fetched_results += 1
                    self._fetch_dork_result(
                        client,
                        item,
                        domain,
                        report,
                        discovered_index,
                    )
        finally:
            if fetcher is not None:
                if fetcher_started:
                    with suppress(Exception):
                        fetcher.close()
                else:
                    with suppress(Exception):
                        fetcher.close()
        return report
