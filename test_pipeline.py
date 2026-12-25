"""Test suite for Phase 4: Gemini AI layer, permutation engine, and orchestrator.

Run deterministic offline tests plus the live end-to-end pipeline check:

    .\\.venv\\Scripts\\python.exe test_pipeline.py

Run only deterministic offline tests (no external network/browser/SMTP calls):

    .\\.venv\\Scripts\\python.exe test_pipeline.py --offline

Offline tests use scripted Gemini clients, fake crawler/OSINT/SMTP services, and
a temporary local MongoDB database that is dropped after every test.
"""

from __future__ import annotations

import json
import sys
import unittest
import uuid
from collections.abc import Iterable, Sequence
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import Settings  # noqa: E402
from app.database import MongoDatabase  # noqa: E402
from app.models import (  # noqa: E402
    DecisionMakerBadge,
    Department,
    DomainRecord,
    DomainScanStatus,
    EmailPattern,
    EmailSource,
    EmailStatusLabel,
    ScanJobMode,
    ScanJobStatus,
    SmtpStatus,
    VerificationResult,
    normalize_domain,
)
from app.services.ai_engine import (  # noqa: E402
    AiEngine,
    EmployeeProfile,
    build_fallback_analysis,
    classify_email,
    detect_email_pattern,
    extract_people_heuristic,
    format_pattern_email,
    sanitize_first_name,
    sanitize_last_name,
)
from app.services.crawler import (  # noqa: E402
    CrawlResult,
    CrawledPage,
    DiscoveredEmail,
    TextSnippet,
    clean_message,
)
from app.services.orchestrator import (  # noqa: E402
    Orchestrator,
    PipelineResult,
    ScanCancelledError,
    ScanOrchestrator,
    derive_company_name,
)
from app.services.osint import (  # noqa: E402
    DorkReport,
    OsintReport,
    SubdomainResult,
)
from app.services.permutator import (  # noqa: E402
    EmailPermutator,
    PermutationResult,
    UNKNOWN_DEFAULT_PATTERNS,
    generate_permutations,
)
from app.services.verifier import (  # noqa: E402
    DomainVerificationReport,
    VerificationCandidate,
    compute_authenticity_score,
    should_keep_verified_email,
)

OFFLINE_MODE = "--offline" in sys.argv[1:]
RUN_LIVE_TESTS = not OFFLINE_MODE
if OFFLINE_MODE:
    sys.argv.remove("--offline")

if hasattr(sys.stdout, "reconfigure"):
    with suppress(OSError, ValueError):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

LIVE_DOMAIN = "tomba.io"
BASE_SETTINGS: dict[str, Any] = {
    "gemini_api_key": None,
    "gemini_model": "gemini-primary",
    "gemini_fallback_model": "gemini-fallback",
    "gemini_max_retries": 3,
    "gemini_timeout_seconds": 5.0,
    "github_token": None,
    "crawl_page_timeout_ms": 5000,
    "crawl_max_pages": 5,
    "crawl_max_pdfs": 1,
    "osint_timeout_seconds": 3.0,
    "osint_wayback_snapshot_limit": 1,
    "osint_dork_result_fetch_limit": 0,
    "dork_min_delay_seconds": 0.0,
    "dork_max_delay_seconds": 0.0,
    "smtp_timeout_seconds": 2.0,
    "smtp_delay_min_seconds": 0.0,
    "smtp_delay_max_seconds": 0.0,
}


def make_settings(**overrides: Any) -> Settings:
    values = dict(BASE_SETTINGS)
    values.update(overrides)
    return Settings(_env_file=None, **values)


class RateLimitError(Exception):
    """Deterministic stand-in for a Gemini HTTP 429 quota error."""

    code = 429


class FakeGeminiModels:
    def __init__(self, script: Sequence[Any]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []

    def generate_content(
        self, *, model: str, contents: str, config: Any
    ) -> SimpleNamespace:
        self.calls.append({"model": model, "contents": contents, "config": config})
        if not self.script:
            raise AssertionError("No scripted Gemini response remains.")
        item = self.script.pop(0)
        if callable(item) and not isinstance(item, BaseException):
            item = item(model=model, contents=contents, config=config)
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, dict):
            return SimpleNamespace(text=json.dumps(item))
        if isinstance(item, str):
            return SimpleNamespace(text=item)
        return item


class FakeGeminiClient:
    def __init__(self, script: Sequence[Any]) -> None:
        self.models = FakeGeminiModels(script)


def ai_payload(
    *,
    people: list[dict[str, str]] | None = None,
    detected_pattern: str = "unknown",
    classifications: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "people": people or [],
        "detected_pattern": detected_pattern,
        "email_classifications": classifications or [],
    }


def make_discovered(
    email: str,
    source: EmailSource = EmailSource.WEBSITE_CRAWL,
    *,
    found_on_kind: str | None = None,
    source_url: str | None = None,
    method: str = "text",
) -> DiscoveredEmail:
    return DiscoveredEmail(
        email=email,
        source=source,
        source_url=source_url,
        discovery_method=method,
        context=f"context for {email}",
        found_on_kind=found_on_kind,
    )


class AiRuleBasedTests(unittest.TestCase):
    """Rule-based pattern detection, name heuristics, and classification."""

    def test_detect_email_pattern_filters_role_and_out_of_scope_addresses(self) -> None:
        self.assertEqual(
            detect_email_pattern(
                "acme.test",
                [
                    "careers@acme.test",
                    "info@acme.test",
                    "jane.doe@acme.test",
                    "someone@external.org",
                ],
            ),
            EmailPattern.FIRST_DOT_LAST,
        )
        self.assertEqual(
            detect_email_pattern("acme.test", ["j.doe@acme.test"]),
            EmailPattern.F_DOT_LAST,
        )
        self.assertEqual(
            detect_email_pattern("acme.test", ["jane_doe@acme.test"]),
            EmailPattern.FIRST_UNDERSCORE_LAST,
        )
        self.assertEqual(
            detect_email_pattern("acme.test", ["john@acme.test"]),
            EmailPattern.FIRST,
        )
        self.assertEqual(
            detect_email_pattern("acme.test", ["johndoe@acme.test"]),
            EmailPattern.FIRST_LAST,
        )
        self.assertEqual(
            detect_email_pattern("acme.test", ["doe.jane@acme.test"]),
            EmailPattern.FIRST_DOT_LAST,
        )
        self.assertEqual(
            detect_email_pattern(
                "acme.test",
                ["doe.jane@acme.test"],
                [EmployeeProfile("Jane", "Doe", "CEO", Department.EXECUTIVE)],
            ),
            EmailPattern.LAST_DOT_FIRST,
        )
        self.assertEqual(
            detect_email_pattern(
                "acme.test", ["careers@acme.test", "sales@acme.test", "hr@acme.test"]
            ),
            EmailPattern.UNKNOWN,
        )
        self.assertEqual(detect_email_pattern("acme.test", []), EmailPattern.UNKNOWN)

    def test_people_heuristic_extracts_real_name_title_pairs(self) -> None:
        text = "\n".join(
            [
                "PAGE: Team at Acme",
                "Meet the people behind Acme.",
                "Jane Doe - Chief Executive Officer",
                "Mark Smith, Head of People",
                "CEO - Alice Wong",
                "Jane Doe | CEO (duplicate)",
                "Our office is open Monday to Friday.",
                "Contact support for help.",
            ]
        )
        people = extract_people_heuristic(text)
        summary = [
            (item.first_name, item.last_name, item.job_title, item.department)
            for item in people
        ]
        self.assertEqual(
            summary,
            [
                ("Jane", "Doe", "Chief Executive Officer", Department.EXECUTIVE),
                ("Mark", "Smith", "Head of People", Department.HR_RECRUITING),
                ("Alice", "Wong", "CEO", Department.EXECUTIVE),
            ],
        )
        self.assertEqual(extract_people_heuristic(""), [])
        self.assertEqual(extract_people_heuristic("Just a normal sentence."), [])

    def test_classify_email_marks_jobs_hr_and_decision_makers(self) -> None:
        careers = classify_email(
            "careers@acme.test", source=EmailSource.CAREERS_PAGE
        )
        self.assertTrue(careers.is_jobs_hr)
        self.assertFalse(careers.is_decision_maker)
        self.assertIsNone(careers.decision_maker_badge)
        self.assertEqual(careers.department, Department.HR_RECRUITING)

        press = classify_email("press@acme.test")
        self.assertFalse(press.is_jobs_hr)
        self.assertFalse(press.is_decision_maker)
        self.assertEqual(press.department, Department.GENERAL)

        ceo = classify_email(
            "jane.doe@acme.test",
            job_title="Chief Executive Officer",
            first_name="Jane",
            last_name="Doe",
        )
        self.assertFalse(ceo.is_jobs_hr)
        self.assertTrue(ceo.is_decision_maker)
        self.assertEqual(ceo.decision_maker_badge, DecisionMakerBadge.CEO)
        self.assertEqual(ceo.department, Department.EXECUTIVE)
        self.assertEqual(ceo.full_name, "Jane Doe")

        hr_head = classify_email(
            "mark.smith@acme.test", job_title="Head of People"
        )
        self.assertTrue(hr_head.is_jobs_hr)
        self.assertTrue(hr_head.is_decision_maker)
        self.assertEqual(hr_head.decision_maker_badge, DecisionMakerBadge.HR_HEAD)
        self.assertEqual(hr_head.department, Department.HR_RECRUITING)

        local_ceo = classify_email("ceo@acme.test")
        self.assertTrue(local_ceo.is_decision_maker)
        self.assertEqual(local_ceo.decision_maker_badge, DecisionMakerBadge.CEO)

        vp_sales = classify_email(
            "vp.sales@acme.test", job_title="VP of Sales"
        )
        self.assertEqual(vp_sales.decision_maker_badge, DecisionMakerBadge.VP_DIRECTOR)
        self.assertEqual(vp_sales.department, Department.SALES)

        found_on_careers = classify_email(
            "jobs@acme.test", found_on_kind="careers"
        )
        self.assertTrue(found_on_careers.is_jobs_hr)

        info = classify_email("info@acme.test")
        self.assertFalse(info.is_jobs_hr)
        self.assertFalse(info.is_decision_maker)
        self.assertEqual(info.department, Department.GENERAL)

    def test_fallback_analysis_extracts_people_and_matches_discovered_email(
        self,
    ) -> None:
        discovered = [
            make_discovered(
                "careers@acme.test",
                EmailSource.CAREERS_PAGE,
                found_on_kind="careers",
                source_url="https://acme.test/careers",
            ),
            make_discovered(
                "jane.doe@acme.test",
                found_on_kind="team",
                source_url="https://acme.test/team",
            ),
            make_discovered("info@acme.test"),
        ]
        team_text = "PAGE: Team\nJane Doe - CEO\nMark Smith - Head of People"
        result = build_fallback_analysis(
            "acme.test",
            company_name="Acme",
            team_text=team_text,
            discovered_emails=discovered,
        )
        self.assertFalse(result.ai_used)
        self.assertTrue(result.fallback_used)
        self.assertEqual(result.detected_pattern, EmailPattern.FIRST_DOT_LAST)
        self.assertEqual(
            [(person.first_name, person.last_name) for person in result.people],
            [("Jane", "Doe"), ("Mark", "Smith")],
        )
        by_email = result.classification_map
        self.assertTrue(by_email["careers@acme.test"].is_jobs_hr)
        self.assertTrue(by_email["jane.doe@acme.test"].is_decision_maker)
        self.assertEqual(
            by_email["jane.doe@acme.test"].decision_maker_badge,
            DecisionMakerBadge.CEO,
        )
        self.assertEqual(by_email["jane.doe@acme.test"].full_name, "Jane Doe")
        self.assertFalse(by_email["info@acme.test"].is_jobs_hr)
        self.assertFalse(by_email["info@acme.test"].is_decision_maker)

        engine = AiEngine(make_settings(gemini_api_key=None))
        no_key = engine.analyze(
            "acme.test",
            company_name="Acme",
            team_text=team_text,
            discovered_emails=discovered,
        )
        self.assertFalse(no_key.ai_used)
        self.assertTrue(no_key.fallback_used)
        self.assertEqual(no_key.detected_pattern, EmailPattern.FIRST_DOT_LAST)
        self.assertEqual(no_key.errors, [])
        self.assertTrue(any("not configured" in note for note in no_key.notes))


class AiGeminiTests(unittest.TestCase):
    """Scripted Gemini transport tests for schema, retries, and fallback."""

    def test_gemini_success_sends_strict_schema_and_merges_hints(self) -> None:
        script = [
            ai_payload(
                people=[
                    {
                        "first_name": "Jane",
                        "last_name": "Doe",
                        "job_title": "CEO",
                        "department": "Executive",
                    }
                ],
                detected_pattern="{first}.{last}",
                classifications=[
                    {
                        "email": "PRESS@ACME.TEST",
                        "is_jobs_hr": False,
                        "is_decision_maker": True,
                        "decision_maker_badge": "CMO",
                        "department": "Marketing",
                    }
                ],
            )
        ]
        client = FakeGeminiClient(script)
        settings = make_settings(gemini_api_key="test-key")
        engine = AiEngine(settings, client=client, sleep_fn=lambda _: None)
        discovered = [
            make_discovered("press@acme.test", source_url="https://acme.test/press"),
            make_discovered(
                "jane.doe@acme.test",
                found_on_kind="team",
                source_url="https://acme.test/team",
            ),
        ]
        linkedin = TextSnippet(
            url="https://linkedin.com/in/jane",
            kind="linkedin",
            title="Jane Doe - LinkedIn",
            text="Jane Doe is the CEO at Acme.",
        )
        result = engine.analyze(
            "acme.test",
            company_name="Acme",
            team_text="Acme builds tools.\nJane Doe leads the company.",
            linkedin_snippets=[linkedin],
            discovered_emails=discovered,
        )

        self.assertTrue(result.ai_used)
        self.assertFalse(result.fallback_used)
        self.assertEqual(result.model, "gemini-primary")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.detected_pattern, EmailPattern.FIRST_DOT_LAST)
        self.assertEqual(
            [(person.first_name, person.last_name) for person in result.people],
            [("Jane", "Doe")],
        )
        by_email = result.classification_map
        press = by_email["press@acme.test"]
        self.assertTrue(press.is_decision_maker)
        self.assertEqual(press.decision_maker_badge, DecisionMakerBadge.CMO)
        self.assertEqual(press.department, Department.MARKETING)
        jane = by_email["jane.doe@acme.test"]
        self.assertTrue(jane.is_decision_maker)
        self.assertEqual(jane.decision_maker_badge, DecisionMakerBadge.CEO)
        self.assertEqual(jane.full_name, "Jane Doe")

        self.assertEqual(len(client.models.calls), 1)
        call = client.models.calls[0]
        self.assertEqual(call["model"], "gemini-primary")
        self.assertIn("Acme builds tools.", call["contents"])
        self.assertIn("jane.doe@acme.test", call["contents"])
        self.assertIn("Jane Doe - LinkedIn", call["contents"])
        self.assertEqual(call["config"].response_mime_type, "application/json")
        schema = call["config"].response_json_schema
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(
            set(schema["required"]),
            {"people", "detected_pattern", "email_classifications"},
        )
        self.assertIn("people", schema["properties"])
        self.assertIn("email_classifications", schema["properties"])

    def test_gemini_rate_limit_retries_with_exponential_backoff(self) -> None:
        script = [
            RateLimitError("429 RESOURCE_EXHAUSTED"),
            RateLimitError("429 RESOURCE_EXHAUSTED"),
            ai_payload(
                people=[
                    {
                        "first_name": "Jane",
                        "last_name": "Doe",
                        "job_title": "CEO",
                        "department": "Executive",
                    }
                ],
                detected_pattern="{first}.{last}",
            ),
        ]
        client = FakeGeminiClient(script)
        sleeps: list[float] = []
        engine = AiEngine(
            make_settings(gemini_api_key="test-key", gemini_max_retries=3),
            client=client,
            sleep_fn=sleeps.append,
        )
        result = engine.analyze(
            "acme.test",
            team_text="Jane Doe - CEO",
            discovered_emails=[make_discovered("jane.doe@acme.test")],
        )
        self.assertTrue(result.ai_used)
        self.assertFalse(result.fallback_used)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.model, "gemini-primary")
        self.assertEqual(sleeps, [1.0, 2.0])
        self.assertEqual(
            [call["model"] for call in client.models.calls],
            ["gemini-primary", "gemini-primary", "gemini-primary"],
        )

    def test_gemini_uses_fallback_model_after_primary_is_exhausted(self) -> None:
        script = [
            RateLimitError("429 RESOURCE_EXHAUSTED"),
            RateLimitError("429 RESOURCE_EXHAUSTED"),
            ai_payload(
                people=[
                    {
                        "first_name": "Jane",
                        "last_name": "Doe",
                        "job_title": "CEO",
                        "department": "Executive",
                    }
                ],
                detected_pattern="{first}.{last}",
            ),
        ]
        client = FakeGeminiClient(script)
        sleeps: list[float] = []
        engine = AiEngine(
            make_settings(gemini_api_key="test-key", gemini_max_retries=2),
            client=client,
            sleep_fn=sleeps.append,
        )
        result = engine.analyze(
            "acme.test",
            discovered_emails=[make_discovered("jane.doe@acme.test")],
        )
        self.assertTrue(result.ai_used)
        self.assertEqual(result.model, "gemini-fallback")
        self.assertEqual(result.errors, [])
        self.assertEqual(sleeps, [1.0])
        self.assertEqual(
            [call["model"] for call in client.models.calls],
            ["gemini-primary", "gemini-primary", "gemini-fallback"],
        )

    def test_gemini_failures_and_invalid_json_use_rule_based_fallback(self) -> None:
        client = FakeGeminiClient([RuntimeError("bad request"), RuntimeError("still bad")])
        sleeps: list[float] = []
        settings = make_settings(
            gemini_api_key="test-key",
            gemini_max_retries=2,
        )
        engine = AiEngine(settings, client=client, sleep_fn=sleeps.append)
        discovered = [
            make_discovered("careers@acme.test", EmailSource.CAREERS_PAGE)
        ]
        failed = engine.analyze("acme.test", discovered_emails=discovered)
        self.assertFalse(failed.ai_used)
        self.assertTrue(failed.fallback_used)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(failed.errors), 2)
        self.assertTrue(
            all("Gemini request failed on" in error for error in failed.errors)
        )
        self.assertTrue(failed.classification_map["careers@acme.test"].is_jobs_hr)

        same_model = make_settings(
            gemini_api_key="test-key",
            gemini_model="gemini-single",
            gemini_fallback_model="gemini-single",
            gemini_max_retries=1,
        )
        invalid_client = FakeGeminiClient(["this is not json"])
        invalid_engine = AiEngine(
            same_model, client=invalid_client, sleep_fn=lambda _: None
        )
        invalid = invalid_engine.analyze(
            "acme.test", discovered_emails=discovered
        )
        self.assertFalse(invalid.ai_used)
        self.assertTrue(invalid.fallback_used)
        self.assertEqual(len(invalid.errors), 1)
        self.assertIn("Gemini request failed", invalid.errors[0])
        self.assertTrue(invalid.classification_map["careers@acme.test"].is_jobs_hr)

        empty_client = FakeGeminiClient([ai_payload()])
        empty_engine = AiEngine(
            same_model, client=empty_client, sleep_fn=lambda _: None
        )
        empty = empty_engine.analyze("acme.test", discovered_emails=discovered)
        self.assertFalse(empty.ai_used)
        self.assertTrue(empty.fallback_used)
        self.assertTrue(any("no usable people" in error for error in empty.errors))
        self.assertTrue(empty.classification_map["careers@acme.test"].is_jobs_hr)


class PermutatorTests(unittest.TestCase):
    """Deterministic tests for name sanitization and email pattern generation."""

    def test_unknown_pattern_generates_top_six_with_clean_names(self) -> None:
        self.assertEqual(sanitize_first_name("Dr. José María"), "jose")
        self.assertEqual(sanitize_last_name("van der Berg, PhD"), "vanderberg")
        self.assertEqual(
            format_pattern_email(
                EmailPattern.F_DOT_LAST, "Dr. José María", "van der Berg, PhD", "acme.test"
            ),
            "j.vanderberg@acme.test",
        )
        self.assertIsNone(
            format_pattern_email(EmailPattern.UNKNOWN, "Jane", "Doe", "acme.test")
        )
        person = EmployeeProfile(
            first_name="Dr. José María",
            last_name="van der Berg, PhD",
            job_title="CTO",
            department=Department.EXECUTIVE,
        )
        result = EmailPermutator().generate("Acme.Test", [person])
        self.assertEqual(result.errors, [])
        self.assertEqual(result.detected_pattern, EmailPattern.UNKNOWN)
        self.assertEqual(result.skipped_people, 0)
        self.assertEqual(
            [candidate.email for candidate in result.candidates],
            [
                "jose.vanderberg@acme.test",
                "jose@acme.test",
                "jvanderberg@acme.test",
                "j.vanderberg@acme.test",
                "jose_vanderberg@acme.test",
                "josevanderberg@acme.test",
            ],
        )
        self.assertEqual(
            [candidate.pattern for candidate in result.candidates],
            list(UNKNOWN_DEFAULT_PATTERNS),
        )
        self.assertTrue(all(not item.pattern_matched for item in result.candidates))
        self.assertTrue(all(not item.is_primary for item in result.candidates))
        self.assertTrue(
            all(item.source == EmailSource.AI_PERMUTATION for item in result.candidates)
        )
        self.assertTrue(
            all(item.full_name == "Dr. José María van der Berg, PhD" for item in result.candidates)
        )
        self.assertTrue(all(item.job_title == "CTO" for item in result.candidates))
        self.assertTrue(
            all(item.department == Department.EXECUTIVE for item in result.candidates)
        )

    def test_known_pattern_generates_primary_plus_two_backups(self) -> None:
        person = EmployeeProfile(
            first_name="Jane",
            last_name="Doe",
            job_title="CEO",
            department=Department.EXECUTIVE,
        )
        result = EmailPermutator(backup_count=2).generate(
            "acme.test", [person], detected_pattern=EmailPattern.FIRST_DOT_LAST
        )
        self.assertEqual(
            [(item.email, item.pattern) for item in result.candidates],
            [
                ("jane.doe@acme.test", EmailPattern.FIRST_DOT_LAST),
                ("jane@acme.test", EmailPattern.FIRST),
                ("jdoe@acme.test", EmailPattern.F_LAST),
            ],
        )
        self.assertEqual(
            [item.pattern_matched for item in result.candidates],
            [True, False, False],
        )
        self.assertEqual(
            [item.is_primary for item in result.candidates], [True, False, False]
        )
        self.assertEqual(result.matched_emails, ["jane.doe@acme.test"])
        self.assertEqual(result.emails, [item.email for item in result.candidates])

        zero_backups = EmailPermutator(backup_count=0).generate(
            "acme.test", [person], detected_pattern=EmailPattern.F_DOT_LAST
        )
        self.assertEqual([item.email for item in zero_backups.candidates], ["j.doe@acme.test"])
        self.assertEqual(
            [item.pattern for item in zero_backups.candidates],
            [EmailPattern.F_DOT_LAST],
        )

    def test_existing_emails_skip_employees_and_deduplicate_candidates(self) -> None:
        people = [
            EmployeeProfile("Jane", "Doe", "CEO", Department.EXECUTIVE),
            EmployeeProfile("John", "Smith", "CTO", Department.EXECUTIVE),
        ]
        skipped = EmailPermutator().generate(
            "acme.test",
            people,
            detected_pattern=EmailPattern.FIRST_DOT_LAST,
            existing_emails=[
                "jane.doe@acme.test",
                "JOHN@ACME.TEST",
                "info@acme.test",
            ],
        )
        self.assertEqual(skipped.candidates, [])
        self.assertEqual(skipped.skipped_people, 2)

        generated = EmailPermutator().generate(
            "acme.test",
            [
                EmployeeProfile("Jane", "Doe"),
                EmployeeProfile("jane", "DOE"),
                EmployeeProfile("Cher", ""),
                EmployeeProfile("", "NoFirst"),
                {"first_name": "Ana", "last_name": "Lopez", "department": "Sales"},
            ],
            existing_emails=["info@acme.test", "jane@acme.test"],
        )
        generated_emails = [item.email for item in generated.candidates]
        self.assertNotIn("info@acme.test", generated_emails)
        self.assertNotIn("jane@acme.test", generated_emails)
        self.assertEqual(generated.skipped_people, 3)
        self.assertEqual(generated.errors, [])
        self.assertIn("ana.lopez@acme.test", generated_emails)
        self.assertEqual(len(generated_emails), len(set(generated_emails)))
        self.assertTrue(
            all(
                item.email.endswith("@acme.test")
                for item in generated.candidates
            )
        )

    def test_missing_last_name_and_validation(self) -> None:
        with self.assertRaises(ValueError):
            EmailPermutator(backup_count=-1)
        with self.assertRaises(ValueError):
            EmailPermutator(backup_count=6)
        with self.assertRaises(ValueError):
            EmailPermutator().generate("not a domain", [])

        result = EmailPermutator().generate(
            "acme.test",
            [
                EmployeeProfile("Cher", "", "Singer"),
                EmployeeProfile("", "Doe", "CEO"),
            ],
        )
        self.assertEqual(result.emails, ["cher@acme.test"])
        self.assertEqual(result.skipped_people, 1)
        self.assertEqual(result.candidates[0].full_name, "Cher")

        known_missing_last = EmailPermutator().generate(
            "acme.test",
            [EmployeeProfile("Cher", "")],
            detected_pattern=EmailPattern.FIRST_DOT_LAST,
        )
        self.assertEqual(
            [(item.email, item.pattern, item.pattern_matched, item.is_primary)
             for item in known_missing_last.candidates],
            [("cher@acme.test", EmailPattern.FIRST, False, False)],
        )

        functional = generate_permutations(
            "acme.test",
            [EmployeeProfile("Jane", "Doe")],
            detected_pattern=EmailPattern.FIRST,
            backup_count=0,
        )
        self.assertEqual(functional.emails, ["jane@acme.test"])
        self.assertTrue(functional.candidates[0].pattern_matched)
        self.assertTrue(functional.candidates[0].is_primary)

    def test_derive_company_name_and_alias(self) -> None:
        self.assertEqual(derive_company_name("acme-labs.test"), "Acme Labs")
        self.assertEqual(derive_company_name("https://www.tomba.io/about"), "Tomba")
        self.assertIs(Orchestrator, ScanOrchestrator)


class FakeCrawler:
    """Deterministic crawler double with HR/careers follow-up support."""

    def __init__(self, *, fail_domains: Iterable[str] = ()) -> None:
        self.calls: list[dict[str, Any]] = []
        self.fail_domains = {normalize_domain(item) for item in fail_domains}

    def crawl(
        self,
        domain: str,
        root_domain: str | None = None,
        extra_urls: Sequence[str] | None = None,
    ) -> CrawlResult:
        self.calls.append(
            {
                "domain": domain,
                "root_domain": root_domain,
                "extra_urls": list(extra_urls or []),
            }
        )
        if domain in self.fail_domains:
            raise RuntimeError(f"simulated crawler outage for {domain}")

        result = CrawlResult(
            domain=domain,
            root_domain=root_domain or domain,
            base_url=f"https://{domain}",
        )
        if extra_urls:
            for raw_url in extra_urls:
                result.pages.append(
                    CrawledPage(
                        url=raw_url,
                        final_url=raw_url,
                        status_code=200,
                        title="Careers Subdomain",
                        kind="careers",
                        priority_tier=1,
                    )
                )
            result.discovered_emails.append(
                DiscoveredEmail(
                    email=f"talent@{domain}",
                    source=EmailSource.CAREERS_PAGE,
                    source_url=extra_urls[0],
                    discovery_method="mailto",
                    found_on_kind="careers",
                )
            )
            result.text_snippets.append(
                TextSnippet(
                    url=extra_urls[0],
                    kind="careers",
                    title="Careers Subdomain",
                    text="Open roles at Acme. Join our team.",
                )
            )
            result.team_text = "PAGE: Careers Subdomain\nOpen roles at Acme. Join our team."
            return result

        result.pages.append(
            CrawledPage(
                url=f"https://{domain}/team",
                final_url=f"https://{domain}/team",
                status_code=200,
                title="Team",
                kind="team",
                priority_tier=2,
            )
        )
        result.discovered_emails = [
            DiscoveredEmail(
                email=f"careers@{domain}",
                source=EmailSource.CAREERS_PAGE,
                source_url=f"https://{domain}/careers",
                discovery_method="mailto",
                found_on_kind="careers",
            ),
            DiscoveredEmail(
                email=f"jane.doe@{domain}",
                source=EmailSource.WEBSITE_CRAWL,
                source_url=f"https://{domain}/team",
                discovery_method="text",
                found_on_kind="team",
            ),
            DiscoveredEmail(
                email=f"info@{domain}",
                source=EmailSource.WEBSITE_CRAWL,
                source_url=f"https://{domain}/",
                discovery_method="text",
                found_on_kind="home",
            ),
            DiscoveredEmail(
                email="outsider@external.test",
                source=EmailSource.WEBSITE_CRAWL,
                source_url=f"https://{domain}/team",
                discovery_method="text",
                found_on_kind="team",
            ),
        ]
        result.text_snippets = [
            TextSnippet(
                url=f"https://{domain}/team",
                kind="team",
                title="Team",
                text="Jane Doe - CEO\nMark Smith - Head of People",
            )
        ]
        result.team_text = "PAGE: Team\nJane Doe - CEO\nMark Smith - Head of People"
        return result


class FakeOsint:
    """Deterministic OSINT double returning a careers follow-up URL."""

    def __init__(self, *, fail_domains: Iterable[str] = ()) -> None:
        self.calls: list[dict[str, Any]] = []
        self.fail_domains = {normalize_domain(item) for item in fail_domains}

    def collect(
        self, domain: str, company_name: str | None = None, **_: Any
    ) -> OsintReport:
        self.calls.append({"domain": domain, "company_name": company_name})
        if domain in self.fail_domains:
            raise RuntimeError(f"simulated OSINT outage for {domain}")
        report = OsintReport(
            domain=domain, root_domain=domain, company_name=company_name
        )
        report.subdomains = SubdomainResult(
            domain=domain,
            subdomains=[f"careers.{domain}"],
            hr_subdomains=[f"careers.{domain}"],
            extra_urls=[
                f"https://{domain}/team",
                f"https://careers.{domain}/",
                f"https://careers.{domain}/",
                "",
            ],
        )
        report.discovered_emails = [
            DiscoveredEmail(
                email=f"careers@{domain}",
                source=EmailSource.GITHUB_OSINT,
                source_url="https://github.com/example/repo",
                discovery_method="github_commit",
                found_on_kind="github_commit",
            ),
            DiscoveredEmail(
                email=f"jane.doe@{domain}",
                source=EmailSource.WAYBACK_MACHINE,
                source_url=f"https://web.archive.org/web/20240101000000/https://{domain}/team",
                discovery_method="wayback_snapshot",
                found_on_kind="wayback",
            ),
            DiscoveredEmail(
                email=f"press@{domain}",
                source=EmailSource.SEARCH_DORK,
                source_url=f"https://news.example.org/{domain}-launch",
                discovery_method="dork",
                found_on_kind="dork_press",
            ),
        ]
        report.dorking = DorkReport(
            domain=domain,
            root_domain=domain,
            discovered_emails=list(report.discovered_emails),
            linkedin_snippets=[
                TextSnippet(
                    url="https://www.linkedin.com/in/jane-doe",
                    kind="linkedin",
                    title="Jane Doe - CEO at Acme",
                    text="Jane Doe is the CEO at Acme.",
                )
            ],
        )
        return report


class FakeVerifier:
    """Deterministic verifier double returning live-style scores."""

    def __init__(self, *, invalid_emails: Iterable[str] = ()) -> None:
        self.calls: list[tuple[str, list[VerificationCandidate]]] = []
        self.invalid_emails = {email.strip().casefold() for email in invalid_emails}

    def verify_domain(
        self, domain: str, candidates: Sequence[VerificationCandidate]
    ) -> DomainVerificationReport:
        candidate_list = list(candidates)
        self.calls.append((domain, candidate_list))
        report = DomainVerificationReport(
            domain=domain,
            mx_records=[f"mx1.{domain}", f"mx2.{domain}"],
            is_catch_all=False,
        )
        for candidate in candidate_list:
            source = EmailSource(candidate.source)
            invalid = candidate.email in self.invalid_emails
            status = (
                SmtpStatus.INVALID_DELETED if invalid else SmtpStatus.VALID
            )
            score, label = compute_authenticity_score(
                source=source,
                smtp_status=status,
                syntax_valid=True,
                is_disposable=False,
                has_mx=True,
                is_catch_all=False,
                pattern_matched=candidate.pattern_matched,
            )
            result = VerificationResult(
                syntax_valid=True,
                has_mx=True,
                is_disposable=False,
                is_role_based=False,
                is_catch_all=False,
                smtp_status=status,
                smtp_code=550 if invalid else 250,
                smtp_message=(
                    "Mailbox does not exist" if invalid else "Mailbox accepted"
                ),
                authenticity_score=score,
                status_label=label,
            )
            report.results[candidate.email] = result
            if should_keep_verified_email(source, result):
                report.kept_emails.append(candidate.email)
            else:
                report.pruned_emails.append(candidate.email)
        return report


class ExplodingCrawler:
    def crawl(self, domain: str, **_: Any) -> CrawlResult:
        raise RuntimeError(f"crawler exploded for {domain}")


class ExplodingOsint:
    def collect(self, domain: str, **_: Any) -> OsintReport:
        raise RuntimeError(f"osint exploded for {domain}")


class ExplodingAiEngine:
    def analyze(self, domain: str, **_: Any) -> Any:
        raise RuntimeError(f"ai exploded for {domain}")


class ExplodingPermutator:
    def generate(self, domain: str, *_: Any, **__: Any) -> Any:
        raise RuntimeError(f"permutator exploded for {domain}")


class ExplodingVerifier:
    def verify_domain(
        self, domain: str, candidates: Sequence[VerificationCandidate]
    ) -> DomainVerificationReport:
        raise RuntimeError(f"verifier exploded for {domain}")


class FlakySaveDatabase:
    """Database proxy whose save fails for selected domains only."""

    def __init__(self, database: MongoDatabase, fail_domains: Iterable[str]) -> None:
        self._database = database
        self._fail_domains = {normalize_domain(item) for item in fail_domains}

    def __getattr__(self, name: str) -> Any:
        return getattr(self._database, name)

    def save_domain_scan(
        self, domain_record: DomainRecord, emails: Sequence[Any]
    ) -> DomainRecord:
        if normalize_domain(domain_record.domain) in self._fail_domains:
            raise RuntimeError(
                f"simulated MongoDB write failure for {domain_record.domain}"
            )
        return self._database.save_domain_scan(domain_record, emails)


class PipelineDatabaseTestCase(unittest.TestCase):
    """Shared temporary MongoDB database, dropped after every test."""

    db_name = ""
    db: MongoDatabase

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.db_name = f"email_extractor_test_pipeline_{uuid.uuid4().hex[:10]}"
        cls.db = MongoDatabase("mongodb://localhost:27017", cls.db_name)
        if not cls.db.ping():
            cls.db.close()
            raise unittest.SkipTest("Local MongoDB is not reachable on localhost:27017.")

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.db.client.drop_database(cls.db_name)
        finally:
            cls.db.close()
        super().tearDownClass()

    def setUp(self) -> None:
        self.db.client.drop_database(self.db_name)
        self.db.ensure_indexes()

    def build_orchestrator(
        self,
        *,
        settings: Settings | None = None,
        database: Any | None = None,
        crawler: Any | None = None,
        osint: Any | None = None,
        ai_engine: Any | None = None,
        permutator: Any | None = None,
        verifier: Any | None = None,
        auto_start: bool = False,
    ) -> ScanOrchestrator:
        return ScanOrchestrator(
            settings or make_settings(gemini_api_key=None),
            database=database if database is not None else self.db,
            crawler=crawler if crawler is not None else FakeCrawler(),
            osint=osint if osint is not None else FakeOsint(),
            ai_engine=ai_engine,
            permutator=permutator if permutator is not None else EmailPermutator(),
            verifier=verifier if verifier is not None else FakeVerifier(),
            auto_start=auto_start,
        )


class OrchestratorPipelineTests(PipelineDatabaseTestCase):
    """Full 5-layer pipeline, Smart Cache, and MongoDB persistence tests."""

    def test_full_pipeline_persists_enriched_records_and_smart_cache(self) -> None:
        crawler = FakeCrawler()
        osint = FakeOsint()
        verifier = FakeVerifier(invalid_emails={"mark@acme.test"})
        orchestrator = self.build_orchestrator(
            crawler=crawler, osint=osint, verifier=verifier, auto_start=False
        )

        result = orchestrator.scan_domain("https://www.ACME.test/about")
        self.assertIsInstance(result, PipelineResult)
        self.assertEqual(result.domain, "acme.test")
        self.assertEqual(result.root_domain, "acme.test")
        self.assertEqual(result.company_name, "Acme")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.detected_pattern, EmailPattern.FIRST_DOT_LAST)

        # Layer 1 ran twice: initial crawl + OSINT-seeded careers follow-up.
        self.assertEqual(len(crawler.calls), 2)
        self.assertEqual(
            crawler.calls[0],
            {"domain": "acme.test", "root_domain": None, "extra_urls": []},
        )
        self.assertEqual(
            crawler.calls[1]["extra_urls"], ["https://careers.acme.test/"]
        )
        self.assertEqual(crawler.calls[1]["root_domain"], "acme.test")
        self.assertEqual(osint.calls, [{"domain": "acme.test", "company_name": "Acme"}])

        # Layer 3 fallback AI extracted both team members from merged text.
        self.assertIsNotNone(result.ai)
        self.assertFalse(result.ai.ai_used)
        self.assertTrue(result.ai.fallback_used)
        self.assertEqual(
            [(person.first_name, person.last_name) for person in result.ai.people],
            [("Jane", "Doe"), ("Mark", "Smith")],
        )

        # Layer 4 generated Mark's primary + backups; Jane already had a public email.
        self.assertIsNotNone(result.permutations)
        self.assertEqual(result.permutations.skipped_people, 1)
        self.assertEqual(
            [item.email for item in result.permutations.candidates],
            [
                "mark.smith@acme.test",
                "mark@acme.test",
                "msmith@acme.test",
            ],
        )
        self.assertEqual(
            [item.pattern_matched for item in result.permutations.candidates],
            [True, False, False],
        )

        # Layer 5 verified 8 unique in-scope candidates and pruned one dead guess.
        self.assertEqual(len(verifier.calls), 1)
        verified_domain, verified_candidates = verifier.calls[0]
        self.assertEqual(verified_domain, "acme.test")
        candidate_map = {item.email: item for item in verified_candidates}
        self.assertEqual(len(verified_candidates), 8)
        self.assertNotIn("outsider@external.test", candidate_map)
        self.assertEqual(
            candidate_map["careers@acme.test"].source, EmailSource.CAREERS_PAGE
        )
        self.assertEqual(
            candidate_map["jane.doe@acme.test"].source, EmailSource.WEBSITE_CRAWL
        )
        self.assertEqual(
            candidate_map["press@acme.test"].source, EmailSource.SEARCH_DORK
        )
        self.assertEqual(
            candidate_map["mark.smith@acme.test"].source, EmailSource.AI_PERMUTATION
        )
        self.assertTrue(candidate_map["mark.smith@acme.test"].pattern_matched)
        self.assertFalse(candidate_map["mark@acme.test"].pattern_matched)
        self.assertFalse(candidate_map["msmith@acme.test"].pattern_matched)
        self.assertEqual(result.pruned_emails, ["mark@acme.test"])
        self.assertEqual(len(result.records), 7)

        records = {record.email: record for record in result.records}
        careers = records["careers@acme.test"]
        self.assertTrue(careers.is_jobs_hr)
        self.assertFalse(careers.is_decision_maker)
        self.assertEqual(careers.department, Department.HR_RECRUITING)
        self.assertEqual(careers.source, EmailSource.CAREERS_PAGE)
        self.assertEqual(careers.source_url, "https://acme.test/careers")
        self.assertEqual(careers.verification.authenticity_score, 98)
        self.assertEqual(
            careers.verification.status_label, EmailStatusLabel.VERIFIED_ACTIVE
        )

        jane = records["jane.doe@acme.test"]
        self.assertEqual(jane.full_name, "Jane Doe")
        self.assertEqual(jane.first_name, "Jane")
        self.assertEqual(jane.last_name, "Doe")
        self.assertEqual(jane.job_title, "CEO")
        self.assertEqual(jane.department, Department.EXECUTIVE)
        self.assertTrue(jane.is_decision_maker)
        self.assertEqual(jane.decision_maker_badge, DecisionMakerBadge.CEO)
        self.assertFalse(jane.is_jobs_hr)
        self.assertEqual(jane.verification.authenticity_score, 98)

        press = records["press@acme.test"]
        self.assertEqual(press.source, EmailSource.SEARCH_DORK)
        self.assertEqual(press.verification.authenticity_score, 95)
        self.assertFalse(press.is_jobs_hr)
        self.assertFalse(press.is_decision_maker)

        talent = records["talent@acme.test"]
        self.assertTrue(talent.is_jobs_hr)
        self.assertTrue(talent.is_decision_maker)
        self.assertEqual(talent.decision_maker_badge, DecisionMakerBadge.HR_HEAD)
        self.assertEqual(talent.department, Department.HR_RECRUITING)
        self.assertEqual(talent.source, EmailSource.CAREERS_PAGE)
        self.assertEqual(talent.verification.authenticity_score, 98)

        mark_primary = records["mark.smith@acme.test"]
        self.assertEqual(mark_primary.full_name, "Mark Smith")
        self.assertEqual(mark_primary.job_title, "Head of People")
        self.assertTrue(mark_primary.is_jobs_hr)
        self.assertTrue(mark_primary.is_decision_maker)
        self.assertEqual(
            mark_primary.decision_maker_badge, DecisionMakerBadge.HR_HEAD
        )
        self.assertEqual(mark_primary.department, Department.HR_RECRUITING)
        self.assertEqual(mark_primary.source, EmailSource.AI_PERMUTATION)
        self.assertEqual(mark_primary.verification.authenticity_score, 90)
        self.assertEqual(
            mark_primary.verification.status_label,
            EmailStatusLabel.HIGH_CONFIDENCE,
        )

        mark_backup = records["msmith@acme.test"]
        self.assertEqual(mark_backup.verification.authenticity_score, 85)
        self.assertEqual(mark_backup.full_name, "Mark Smith")
        self.assertTrue(mark_backup.is_jobs_hr)

        # Smart Cache counters were computed and persisted in MongoDB.
        saved = self.db.get_domain("acme.test")
        self.assertIsNotNone(saved)
        assert saved is not None
        self.assertEqual(saved.company_name, "Acme")
        self.assertEqual(saved.detected_pattern, EmailPattern.FIRST_DOT_LAST)
        self.assertEqual(saved.mx_records, ["mx1.acme.test", "mx2.acme.test"])
        self.assertFalse(saved.is_catch_all)
        self.assertEqual(saved.scan_status, DomainScanStatus.COMPLETED)
        self.assertEqual(saved.total_emails, 7)
        self.assertEqual(saved.verified_80_plus_count, 7)
        self.assertEqual(saved.jobs_hr_count, 4)
        self.assertEqual(saved.decision_makers_count, 4)
        self.assertEqual(result.domain_record.total_emails, 7)

        detail = self.db.get_domain_detail("acme.test")
        self.assertIsNotNone(detail)
        assert detail is not None
        stored_domain, stored_emails = detail
        self.assertEqual(stored_domain.domain, "acme.test")
        self.assertEqual(
            sorted(item.email for item in stored_emails),
            sorted(record.email for record in result.records),
        )
        stored_by_email = {item.email: item for item in stored_emails}
        for record in result.records:
            stored = stored_by_email[record.email]
            self.assertEqual(stored.full_name, record.full_name)
            self.assertEqual(stored.job_title, record.job_title)
            self.assertEqual(stored.department, record.department)
            self.assertEqual(stored.is_jobs_hr, record.is_jobs_hr)
            self.assertEqual(stored.is_decision_maker, record.is_decision_maker)
            self.assertEqual(
                stored.decision_maker_badge, record.decision_maker_badge
            )
            self.assertEqual(stored.source, record.source)
            self.assertEqual(
                stored.verification.authenticity_score,
                record.verification.authenticity_score,
            )
            self.assertEqual(
                stored.verification.smtp_status,
                record.verification.smtp_status,
            )
            self.assertEqual(
                self.db.get_email("acme.test", record.email).email,  # type: ignore[union-attr]
                record.email,
            )

        # Smart Cache hit: no new job, no crawler/OSINT/verifier work.
        jobs_before = len(self.db.list_scan_jobs(limit=50))
        cached_hit = orchestrator.submit_single("https://www.acme.test/team")
        self.assertTrue(cached_hit.cached)
        self.assertIsNone(cached_hit.job_id)
        self.assertEqual(cached_hit.status, "completed")
        self.assertEqual(cached_hit.domain, "acme.test")
        self.assertIsNotNone(cached_hit.result)
        assert cached_hit.result is not None
        self.assertEqual(len(cached_hit.result.emails), 7)
        self.assertEqual(len(crawler.calls), 2)
        self.assertEqual(len(osint.calls), 1)
        self.assertEqual(len(verifier.calls), 1)
        self.assertEqual(len(self.db.list_scan_jobs(limit=50)), jobs_before)

        cached_result = orchestrator.get_cached_result("acme.test")
        self.assertIsNotNone(cached_result)
        assert cached_result is not None
        self.assertEqual(len(cached_result.emails), 7)
        self.assertIsNone(orchestrator.get_cached_result("never-scanned.test"))

        # Fresh re-scan queues a job even though the cache exists, then replaces rows.
        queued = orchestrator.submit_single("acme.test", force_rescan=True)
        self.assertFalse(queued.cached)
        self.assertIsNotNone(queued.job_id)
        self.assertEqual(queued.status, "queued")
        assert queued.job_id is not None
        queued_job = self.db.get_scan_job(queued.job_id)
        self.assertIsNotNone(queued_job)
        assert queued_job is not None
        self.assertEqual(queued_job.mode, ScanJobMode.SINGLE.value)
        self.assertTrue(queued_job.force_rescan)
        self.assertEqual(queued_job.domains, ["acme.test"])

        finished = orchestrator.run_job(queued.job_id)
        self.assertIsNotNone(finished)
        assert finished is not None
        self.assertEqual(finished.status, ScanJobStatus.COMPLETED.value)
        self.assertEqual(finished.completed_domains, 1)
        self.assertIsNone(finished.current_domain)
        self.assertEqual(len(crawler.calls), 4)
        self.assertEqual(len(verifier.calls), 2)
        self.assertIn("force_rescan=True", "\n".join(finished.logs))
        self.assertIn("acme.test: Completed with 7 saved email(s).", "\n".join(finished.logs))
        self.assertTrue(
            any("Scan saved for acme.test" in line for line in finished.logs)
        )
        self.assertIn(
            "Job finished with status completed: 1 succeeded, 0 failed out of 1.",
            finished.logs[-1],
        )

        # Re-scan replaced the cached rows instead of duplicating them.
        self.assertEqual(len(self.db.list_emails("acme.test")), 7)
        rescanned = self.db.get_domain("acme.test")
        assert rescanned is not None
        self.assertEqual(rescanned.total_emails, 7)
        self.assertEqual(rescanned.jobs_hr_count, 4)
        self.assertEqual(rescanned.decision_makers_count, 4)
        self.assertEqual(len(self.db.list_emails("acme.test")), len(result.records))

    def test_gemini_hints_are_merged_and_ai_only_employee_is_permuted(self) -> None:
        payload = ai_payload(
            people=[
                {
                    "first_name": "Alice",
                    "last_name": "Wong",
                    "job_title": "Founder",
                    "department": "Executive",
                },
                {
                    "first_name": "Jane",
                    "last_name": "Doe",
                    "job_title": "CEO",
                    "department": "Executive",
                },
            ],
            detected_pattern="{first}.{last}",
            classifications=[
                {
                    "email": "press@acme.test",
                    "is_jobs_hr": False,
                    "is_decision_maker": True,
                    "decision_maker_badge": "CMO",
                    "department": "Marketing",
                }
            ],
        )
        client = FakeGeminiClient([payload])
        settings = make_settings(
            gemini_api_key="test-key",
            gemini_model="gemini-primary",
            gemini_max_retries=2,
        )
        engine = AiEngine(settings, client=client, sleep_fn=lambda _: None)
        verifier = FakeVerifier()
        orchestrator = self.build_orchestrator(
            settings=settings, ai_engine=engine, verifier=verifier
        )

        result = orchestrator.scan_domain("acme.test")
        self.assertEqual(result.errors, [])
        self.assertIsNotNone(result.ai)
        self.assertTrue(result.ai.ai_used)
        self.assertFalse(result.ai.fallback_used)
        self.assertEqual(result.ai.model, "gemini-primary")
        self.assertEqual(
            [(person.first_name, person.last_name) for person in result.ai.people],
            [("Alice", "Wong"), ("Jane", "Doe"), ("Mark", "Smith")],
        )
        self.assertEqual(len(client.models.calls), 1)
        self.assertEqual(
            client.models.calls[0]["config"].response_mime_type,
            "application/json",
        )

        records = {record.email: record for record in result.records}
        self.assertEqual(len(result.records), 11)
        press = records["press@acme.test"]
        self.assertTrue(press.is_decision_maker)
        self.assertEqual(press.decision_maker_badge, DecisionMakerBadge.CMO)
        self.assertEqual(press.department, Department.MARKETING)

        alice_primary = records["alice.wong@acme.test"]
        self.assertEqual(alice_primary.first_name, "Alice")
        self.assertEqual(alice_primary.last_name, "Wong")
        self.assertEqual(alice_primary.job_title, "Founder")
        self.assertEqual(alice_primary.decision_maker_badge, DecisionMakerBadge.FOUNDER)
        self.assertEqual(alice_primary.department, Department.EXECUTIVE)
        self.assertEqual(alice_primary.source, EmailSource.AI_PERMUTATION)
        self.assertEqual(alice_primary.verification.authenticity_score, 90)
        self.assertEqual(records["awong@acme.test"].verification.authenticity_score, 85)
        self.assertEqual(records["mark.smith@acme.test"].verification.authenticity_score, 90)

        _, verified_candidates = verifier.calls[0]
        candidate_map = {item.email: item for item in verified_candidates}
        self.assertTrue(candidate_map["alice.wong@acme.test"].pattern_matched)
        self.assertFalse(candidate_map["alice@acme.test"].pattern_matched)
        self.assertFalse(candidate_map["awong@acme.test"].pattern_matched)
        self.assertTrue(candidate_map["mark.smith@acme.test"].pattern_matched)
        self.assertFalse(candidate_map["mark@acme.test"].pattern_matched)
        self.assertFalse(candidate_map["msmith@acme.test"].pattern_matched)

    def test_stage_failures_are_isolated_and_scan_still_saves(self) -> None:
        orchestrator = self.build_orchestrator(
            crawler=ExplodingCrawler(),
            osint=ExplodingOsint(),
            ai_engine=ExplodingAiEngine(),
            permutator=ExplodingPermutator(),
            verifier=ExplodingVerifier(),
        )
        result = orchestrator.scan_domain("acme.test")
        joined_errors = "\n".join(result.errors)
        self.assertIn("Crawler failed:", joined_errors)
        self.assertIn("OSINT failed:", joined_errors)
        self.assertIn("Gemini AI stage failed:", joined_errors)
        self.assertIn("Permutation stage failed:", joined_errors)
        self.assertEqual(result.records, [])
        saved = self.db.get_domain("acme.test")
        self.assertIsNotNone(saved)
        assert saved is not None
        self.assertEqual(saved.total_emails, 0)
        self.assertEqual(saved.verified_80_plus_count, 0)
        self.assertEqual(saved.scan_status, DomainScanStatus.COMPLETED)
        self.assertTrue(any("Crawler failed:" in line for line in result.logs))

    def test_verifier_failure_falls_back_and_keeps_public_only(self) -> None:
        orchestrator = self.build_orchestrator(verifier=ExplodingVerifier())
        result = orchestrator.scan_domain("acme.test")
        self.assertTrue(
            any("Email verification failed:" in error for error in result.errors)
        )
        self.assertEqual(
            [record.email for record in result.records],
            [
                "careers@acme.test",
                "jane.doe@acme.test",
                "info@acme.test",
                "talent@acme.test",
                "press@acme.test",
            ],
        )
        for record in result.records:
            self.assertEqual(record.verification.smtp_status, SmtpStatus.NO_MX)
            self.assertEqual(record.verification.authenticity_score, 0)
            self.assertFalse(record.verification.has_mx)
            self.assertEqual(
                record.verification.status_label,
                EmailStatusLabel.INVALID_DELETED,
            )
        self.assertEqual(
            sorted(result.pruned_emails),
            sorted(
                [
                    "mark.smith@acme.test",
                    "mark@acme.test",
                    "msmith@acme.test",
                ]
            ),
        )
        saved = self.db.get_domain("acme.test")
        assert saved is not None
        self.assertEqual(saved.total_emails, 5)
        self.assertEqual(saved.verified_80_plus_count, 0)
        self.assertEqual(saved.jobs_hr_count, 2)
        self.assertEqual(saved.decision_makers_count, 2)

    def test_log_callback_failure_does_not_break_scan(self) -> None:
        orchestrator = self.build_orchestrator()

        def broken_logger(message: str, level: str = "INFO") -> None:
            raise RuntimeError("dashboard socket closed")

        with self.assertLogs("app.services.orchestrator", level="WARNING") as captured:
            result = orchestrator.scan_domain("log.test", log_fn=broken_logger)
        self.assertEqual(result.errors, [])
        self.assertGreaterEqual(len(result.records), 5)
        self.assertTrue(any("Scan saved for log.test" in line for line in result.logs))
        self.assertTrue(
            any(
                "Scan log callback failed for log.test" in line
                for line in captured.output
            )
        )
        self.assertIsNotNone(self.db.get_domain("log.test"))

    def test_bulk_queue_uses_cache_isolates_save_failure_and_continues(self) -> None:
        self.db.save_domain_scan(
            DomainRecord(
                domain="cached.test",
                company_name="Cached Co",
                detected_pattern=EmailPattern.UNKNOWN,
                scan_status=DomainScanStatus.COMPLETED,
            ),
            [],
        )
        crawler = FakeCrawler()
        osint = FakeOsint()
        flaky_db = FlakySaveDatabase(self.db, {"broken.test"})
        orchestrator = self.build_orchestrator(
            database=flaky_db,
            crawler=crawler,
            osint=osint,
            verifier=FakeVerifier(invalid_emails={"mark@acme.test"}),
            auto_start=False,
        )

        bulk = orchestrator.submit_bulk(
            [
                "https://www.ACME.test/about",
                "acme.test",
                "broken.test",
                "cached.test",
            ]
        )
        self.assertEqual(bulk.total_domains, 3)
        self.assertEqual(bulk.domains, ["acme.test", "broken.test", "cached.test"])
        self.assertEqual(bulk.status, "queued")
        self.assertIsNotNone(orchestrator.get_job(bulk.job_id))

        job = orchestrator.run_job(bulk.job_id)
        self.assertIsNotNone(job)
        assert job is not None
        self.assertEqual(job.status, ScanJobStatus.COMPLETED.value)
        self.assertEqual(job.completed_domains, 3)
        self.assertEqual(job.total_domains, 3)
        self.assertIsNone(job.current_domain)

        joined_logs = "\n".join(job.logs)
        self.assertIn("Job queued with 3 domain(s).", joined_logs)
        self.assertIn("cached.test: Smart Cache hit (0 email(s)); stored result reused.", joined_logs)
        self.assertIn("broken.test: Failed:", joined_logs)
        self.assertIn("simulated MongoDB write failure for broken.test", joined_logs)
        self.assertIn("acme.test: Completed with 7 saved email(s).", joined_logs)
        self.assertIn(
            "Job finished with status completed: 2 succeeded, 1 failed out of 3.",
            job.logs[-1],
        )

        # Queue continued to acme.test after broken.test failed and skipped cached.test.
        self.assertIsNotNone(self.db.get_domain("acme.test"))
        self.assertIsNone(self.db.get_domain("broken.test"))
        self.assertIsNotNone(self.db.get_domain("cached.test"))
        self.assertEqual(self.db.get_domain("cached.test").total_emails, 0)  # type: ignore[union-attr]
        crawled_domains = [call["domain"] for call in crawler.calls]
        self.assertIn("acme.test", crawled_domains)
        self.assertNotIn("cached.test", crawled_domains)
        self.assertNotIn("cached.test", [call["domain"] for call in osint.calls])

        # A cache hit for a stored domain with emails returns the full detail too.
        detail = orchestrator.get_cached_result("acme.test")
        self.assertIsNotNone(detail)
        assert detail is not None
        self.assertEqual(len(detail.emails), 7)

    def test_bulk_validation_limits_and_missing_jobs(self) -> None:
        settings = make_settings(gemini_api_key=None, bulk_max_domains=2)
        orchestrator = self.build_orchestrator(settings=settings, auto_start=False)
        with self.assertRaises(ValueError):
            orchestrator.submit_single("not a valid domain")
        with self.assertRaises(ValueError):
            orchestrator.submit_bulk([])
        with self.assertRaises(ValueError):
            orchestrator.submit_bulk("acme.test")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            orchestrator.submit_bulk(["a.test", "b.test", "c.test"])

        queued = orchestrator.submit_bulk(["https://www.ACME.test/about", "beta.test"])
        self.assertEqual(queued.total_domains, 2)
        self.assertEqual(queued.domains, ["acme.test", "beta.test"])
        self.assertEqual(queued.status, "queued")
        self.assertIsNone(orchestrator.get_job("missing-job-id"))
        self.assertIsNone(orchestrator.run_job("missing-job-id"))

        completed = orchestrator.run_job(queued.job_id)
        self.assertIsNotNone(completed)
        assert completed is not None
        self.assertEqual(completed.status, ScanJobStatus.COMPLETED.value)
        again = orchestrator.run_job(queued.job_id)
        self.assertIsNotNone(again)
        assert again is not None
        self.assertEqual(again.logs, completed.logs)

    def test_background_queue_auto_start_completes(self) -> None:
        crawler = FakeCrawler()
        orchestrator = self.build_orchestrator(crawler=crawler, auto_start=True)
        try:
            queued = orchestrator.submit_single("bg.test")
            self.assertFalse(queued.cached)
            self.assertIsNotNone(queued.job_id)
            assert queued.job_id is not None
            job = orchestrator.wait_for_job(
                queued.job_id, timeout=20.0, poll_interval=0.05
            )
            self.assertIsNotNone(job)
            assert job is not None
            self.assertEqual(job.status, ScanJobStatus.COMPLETED.value)
            self.assertEqual(job.completed_domains, 1)
            self.assertIsNone(job.current_domain)
            saved = self.db.get_domain("bg.test")
            self.assertIsNotNone(saved)
            assert saved is not None
            self.assertEqual(saved.total_emails, 8)
            self.assertIsNotNone(orchestrator.get_cached_result("bg.test"))

            cached_hit = orchestrator.submit_single("bg.test")
            self.assertTrue(cached_hit.cached)
            self.assertIsNone(cached_hit.job_id)
            self.assertIsNotNone(cached_hit.result)
            assert cached_hit.result is not None
            self.assertEqual(len(cached_hit.result.emails), 8)
            self.assertEqual(len(crawler.calls), 2)
        finally:
            orchestrator.shutdown(wait=True)


class QuickAndCancelPipelineTests(PipelineDatabaseTestCase):
    """Phase 6 quick-scan, live progress, cancellation, and job tracking tests."""

    def test_quick_scan_flags_caps_osint_and_emits_stage_progress(self) -> None:
        crawler_calls: list[dict[str, Any]] = []
        osint_calls: list[dict[str, Any]] = []
        verifier_calls: list[dict[str, Any]] = []

        class RecordingCrawler(FakeCrawler):
            def crawl(
                self,
                domain: str,
                root_domain: str | None = None,
                extra_urls: Sequence[str] | None = None,
                *,
                quick: bool = False,
                progress_fn: Any = None,
            ) -> CrawlResult:
                crawler_calls.append(
                    {
                        "domain": domain,
                        "quick": quick,
                        "extra_urls": list(extra_urls or []),
                        "has_progress": progress_fn is not None,
                    }
                )
                if progress_fn is not None:
                    progress_fn(
                        "crawl", 0.5, "Crawling page 1/2: https://example.test/"
                    )
                    progress_fn("crawl", 1.0, None)
                return super().crawl(
                    domain, root_domain=root_domain, extra_urls=extra_urls
                )

        class RecordingOsint(FakeOsint):
            def collect(
                self,
                domain: str,
                company_name: str | None = None,
                *,
                include_wayback: bool = True,
                include_subdomains: bool = True,
                include_github: bool = True,
                include_dorking: bool = True,
                progress_fn: Any = None,
            ) -> OsintReport:
                osint_calls.append(
                    {
                        "domain": domain,
                        "include_wayback": include_wayback,
                        "include_subdomains": include_subdomains,
                        "include_github": include_github,
                        "include_dorking": include_dorking,
                        "has_progress": progress_fn is not None,
                    }
                )
                if progress_fn is not None:
                    progress_fn("osint", 0.5, "OSINT: checking GitHub...")
                    progress_fn("osint", 1.0, "OSINT finished: GitHub done.")
                return super().collect(domain, company_name=company_name)

        class RecordingVerifier(FakeVerifier):
            def verify_domain(
                self,
                domain: str,
                candidates: Sequence[VerificationCandidate],
                *,
                progress_fn: Any = None,
                should_cancel: Any = None,
            ) -> DomainVerificationReport:
                verifier_calls.append(
                    {
                        "count": len(candidates),
                        "has_progress": progress_fn is not None,
                        "has_cancel": should_cancel is not None,
                    }
                )
                if progress_fn is not None:
                    progress_fn("verify", 0.5, "Verifying 1/2: example")
                    progress_fn("verify", 1.0, None)
                return super().verify_domain(domain, candidates)

        orchestrator = self.build_orchestrator(
            crawler=RecordingCrawler(),
            osint=RecordingOsint(),
            verifier=RecordingVerifier(),
        )
        progress: list[tuple[str, float, str | None]] = []
        logs: list[str] = []

        def collect_log(message: str, level: str = "INFO") -> None:
            logs.append(message)

        result = orchestrator.scan_domain(
            "quickcap.test",
            quick=True,
            progress_fn=lambda stage, fraction, detail=None: progress.append(
                (stage, fraction, detail)
            ),
            log_fn=collect_log,
            should_cancel=lambda: False,
        )
        self.assertEqual(result.domain, "quickcap.test")
        self.assertEqual(len(crawler_calls), 2)
        self.assertTrue(all(call["quick"] for call in crawler_calls))
        self.assertTrue(all(call["has_progress"] for call in crawler_calls))
        self.assertEqual(len(osint_calls), 1)
        self.assertFalse(osint_calls[0]["include_wayback"])
        self.assertFalse(osint_calls[0]["include_subdomains"])
        self.assertTrue(osint_calls[0]["include_github"])
        self.assertFalse(osint_calls[0]["include_dorking"])
        self.assertTrue(osint_calls[0]["has_progress"])
        self.assertEqual(len(verifier_calls), 1)
        self.assertTrue(verifier_calls[0]["has_progress"])
        self.assertTrue(verifier_calls[0]["has_cancel"])

        stages = [stage for stage, _, _ in progress]
        self.assertEqual(
            set(stages),
            {"crawl", "osint", "gemini", "permute", "verify", "save"},
        )
        self.assertEqual(stages[0], "crawl")
        self.assertEqual(stages[-1], "save")
        weights = {
            "crawl": 0.30,
            "osint": 0.15,
            "gemini": 0.15,
            "permute": 0.08,
            "verify": 0.27,
            "save": 0.05,
        }
        starts: dict[str, float] = {}
        running = 0.0
        for stage in ("crawl", "osint", "gemini", "permute", "verify", "save"):
            starts[stage] = running
            running += weights[stage]
        overall_values = []
        for stage, fraction, detail in progress:
            self.assertGreaterEqual(fraction, 0.0)
            self.assertLessEqual(fraction, 1.0)
            if detail is not None:
                self.assertIsInstance(detail, str)
            overall_values.append(starts[stage] + weights[stage] * fraction)
        for before, after in zip(overall_values, overall_values[1:]):
            self.assertLessEqual(
                after + 1e-9,
                after + 1e-9 if before <= after else -1,
                f"progress went backwards: {before} -> {after}",
            )
            self.assertGreaterEqual(after + 1e-9, before)
        joined = "\n".join(logs)
        self.assertIn("Quick scan mode: crawling key pages and careers links", joined)
        self.assertIn("Running quick OSINT (GitHub only;", joined)
        self.assertIn("Crawling page 1/2: https://example.test/", joined)
        self.assertIn("OSINT: checking GitHub...", joined)
        self.assertIn("OSINT finished: GitHub done.", joined)
        self.assertIn("Verifying 1/2: example", joined)

        crawler_calls.clear()
        osint_calls.clear()
        verifier_calls.clear()
        progress.clear()
        logs.clear()
        full = orchestrator.scan_domain(
            "fullcap.test",
            quick=False,
            progress_fn=lambda stage, fraction, detail=None: progress.append(
                (stage, fraction, detail)
            ),
            log_fn=collect_log,
            should_cancel=lambda: False,
        )
        self.assertEqual(full.domain, "fullcap.test")
        self.assertTrue(all(call["quick"] is False for call in crawler_calls))
        self.assertEqual(len(osint_calls), 1)
        self.assertTrue(osint_calls[0]["include_wayback"])
        self.assertTrue(osint_calls[0]["include_subdomains"])
        self.assertTrue(osint_calls[0]["include_github"])
        self.assertTrue(osint_calls[0]["include_dorking"])
        self.assertNotIn("Quick scan mode", "\n".join(logs))

    def test_cancel_aborts_between_stages_and_before_save(self) -> None:
        state = {"cancel": False}
        crawler = FakeCrawler()
        osint = FakeOsint()
        verifier = FakeVerifier()
        orchestrator = self.build_orchestrator(
            crawler=crawler, osint=osint, verifier=verifier
        )
        logs: list[str] = []

        def collect_log(message: str, level: str = "INFO") -> None:
            logs.append(message)
            if "Crawl complete" in message:
                state["cancel"] = True

        with self.assertRaises(ScanCancelledError):
            orchestrator.scan_domain(
                "cancel-stage.test",
                log_fn=collect_log,
                should_cancel=lambda: state["cancel"],
                progress_fn=lambda stage, fraction, detail=None: None,
            )
        self.assertEqual(osint.calls, [])
        self.assertEqual(verifier.calls, [])
        self.assertIsNone(self.db.get_domain("cancel-stage.test"))
        joined = "\n".join(logs)
        self.assertIn("Crawl complete", joined)
        self.assertNotIn("Running OSINT sources", joined)

        verify_cancel = {"cancel": False}

        class CancelDuringVerify(FakeVerifier):
            def verify_domain(
                self,
                domain: str,
                candidates: Sequence[VerificationCandidate],
                *,
                progress_fn: Any = None,
                should_cancel: Any = None,
            ) -> DomainVerificationReport:
                report = super().verify_domain(domain, candidates)
                verify_cancel["cancel"] = True
                return report

        orchestrator2 = self.build_orchestrator(verifier=CancelDuringVerify())
        with self.assertRaises(ScanCancelledError):
            orchestrator2.scan_domain(
                "cancel-verify.test",
                should_cancel=lambda: verify_cancel["cancel"],
                progress_fn=lambda stage, fraction, detail=None: None,
            )
        self.assertIsNone(self.db.get_domain("cancel-verify.test"))

    def test_run_job_tracks_stage_progress_failed_domains_and_quick_log(self) -> None:
        crawler = FakeCrawler()
        osint = FakeOsint()
        flaky_db = FlakySaveDatabase(self.db, {"broken.test"})
        orchestrator = self.build_orchestrator(
            database=flaky_db,
            crawler=crawler,
            osint=osint,
            auto_start=False,
        )
        queued = orchestrator.submit_bulk(
            ["good.test", "broken.test", "second.test"],
            force_rescan=True,
            quick=True,
        )
        job_id = queued.job_id
        queued_record = self.db.get_scan_job(job_id)
        self.assertIsNotNone(queued_record)
        assert queued_record is not None
        self.assertTrue(queued_record.quick)

        observed: dict[str, Any] = {}
        original_scan = orchestrator.scan_domain

        def instrumented_scan(domain: str, **kwargs: Any) -> PipelineResult:
            progress_fn = kwargs.get("progress_fn")
            if domain == "good.test" and progress_fn is not None:
                progress_fn("verify", 0.5, None)
                snapshot = self.db.get_scan_job(job_id)
                self.assertIsNotNone(snapshot)
                assert snapshot is not None
                observed.update(
                    {
                        "stage": snapshot.stage,
                        "stage_index": snapshot.stage_index,
                        "stage_progress": snapshot.stage_progress,
                        "progress": snapshot.progress,
                        "current_domain": snapshot.current_domain,
                        "status": snapshot.status,
                    }
                )
            return original_scan(domain, **kwargs)

        orchestrator.scan_domain = instrumented_scan  # type: ignore[method-assign]
        final = orchestrator.run_job(job_id)
        self.assertIsNotNone(final)
        assert final is not None

        self.assertEqual(observed["status"], "running")
        self.assertEqual(observed["stage"], "verify")
        self.assertEqual(observed["stage_index"], 5)
        self.assertEqual(observed["stage_progress"], 0.5)
        self.assertEqual(observed["progress"], 27)
        self.assertEqual(observed["current_domain"], "good.test")

        self.assertEqual(final.status, ScanJobStatus.COMPLETED.value)
        self.assertEqual(final.completed_domains, 3)
        self.assertEqual(final.progress, 100)
        self.assertEqual(final.failed_domains, ["broken.test"])
        self.assertTrue(final.quick)
        self.assertIsNone(final.stage)
        self.assertIsNone(final.stage_index)
        self.assertEqual(final.stage_progress, 0.0)
        self.assertIsNone(final.current_domain)
        joined_logs = "\n".join(final.logs)
        self.assertIn(
            "Job started (bulk mode, 3 domain(s), quick=True, force_rescan=True).",
            joined_logs,
        )
        self.assertIn("Quick scan mode", joined_logs)
        self.assertIn("Job finished with status completed: 2 succeeded, 1 failed out of 3.", final.logs[-1])
        self.assertIsNotNone(self.db.get_domain("good.test"))
        self.assertIsNotNone(self.db.get_domain("second.test"))
        self.assertIsNone(self.db.get_domain("broken.test"))

        total, jobs = orchestrator.list_jobs(limit=10)
        self.assertEqual(total, 1)
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0].job_id, job_id)
        self.assertEqual(jobs[0].logs, [])
        self.assertTrue(jobs[0].quick)
        self.assertEqual(jobs[0].progress, 100)
        self.assertEqual(jobs[0].failed_domains, ["broken.test"])

        finished_job, outcome = orchestrator.cancel_job(job_id)
        self.assertEqual(outcome, "finished")
        self.assertEqual(finished_job.status, "completed")  # type: ignore[union-attr]
        missing_job, missing_outcome = orchestrator.cancel_job("does-not-exist")
        self.assertIsNone(missing_job)
        self.assertEqual(missing_outcome, "not_found")

        queued_two = orchestrator.submit_bulk(["cancelled.test"], force_rescan=True)
        cancelled_job, cancel_outcome = orchestrator.cancel_job(queued_two.job_id)
        self.assertEqual(cancel_outcome, "cancelled")
        self.assertEqual(cancelled_job.status, "cancelled")  # type: ignore[union-attr]


class GeminiConnectionTestTests(unittest.TestCase):
    """Minimal live Gemini connection test used by POST /api/gemini/test."""

    def test_missing_key_is_reported_without_client_calls(self) -> None:
        client = FakeGeminiClient(["OK"])
        engine = AiEngine(make_settings(gemini_api_key=None), client=client)
        result = engine.test_connection()
        self.assertFalse(result["ok"])
        self.assertFalse(result["configured"])
        self.assertIsNone(result["model"])
        self.assertIsNone(result["latency_ms"])
        self.assertIn("not configured", result["message"])
        self.assertEqual(client.models.calls, [])

    def test_primary_success_fallback_and_failures_are_reported(self) -> None:
        settings = make_settings(
            gemini_api_key="test-key",
            gemini_model="gemini-primary",
            gemini_fallback_model="gemini-fallback",
        )
        primary_client = FakeGeminiClient(["OK"])
        primary = AiEngine(settings, client=primary_client).test_connection()
        self.assertTrue(primary["ok"])
        self.assertTrue(primary["configured"])
        self.assertEqual(primary["model"], "gemini-primary")
        self.assertIsInstance(primary["latency_ms"], int)
        self.assertGreaterEqual(primary["latency_ms"], 0)
        self.assertIsNone(primary["error"])
        self.assertEqual(len(primary_client.models.calls), 1)
        call = primary_client.models.calls[0]
        self.assertEqual(call["model"], "gemini-primary")
        self.assertIn("OK", call["contents"])
        self.assertIsNotNone(call["config"])

        fallback_client = FakeGeminiClient([RuntimeError("primary down"), "OK"])
        fallback = AiEngine(settings, client=fallback_client).test_connection()
        self.assertTrue(fallback["ok"])
        self.assertEqual(fallback["model"], "gemini-fallback")
        self.assertEqual(
            [call["model"] for call in fallback_client.models.calls],
            ["gemini-primary", "gemini-fallback"],
        )

        failed_client = FakeGeminiClient(
            [RuntimeError("primary boom"), RuntimeError("fallback boom")]
        )
        failed = AiEngine(settings, client=failed_client).test_connection()
        self.assertFalse(failed["ok"])
        self.assertTrue(failed["configured"])
        self.assertIsNone(failed["model"])
        self.assertIn("primary boom", failed["error"])
        self.assertIn("fallback boom", failed["error"])
        self.assertEqual(len(failed_client.models.calls), 2)


class LivePipelineTests(PipelineDatabaseTestCase):
    """Opt-in live end-to-end check against a real domain and local MongoDB."""

    def test_live_five_layer_pipeline_persists_to_mongodb(self) -> None:
        if not RUN_LIVE_TESTS:
            self.skipTest("Live pipeline test skipped in --offline mode.")
        live_settings = Settings(
            mongo_uri="mongodb://localhost:27017",
            mongo_db_name=self.db_name,
            gemini_api_key=None,
            crawl_page_timeout_ms=8000,
            crawl_max_pages=5,
            crawl_max_pdfs=1,
            osint_timeout_seconds=10.0,
            osint_wayback_snapshot_limit=1,
            osint_dork_result_fetch_limit=0,
            dork_min_delay_seconds=0.0,
            dork_max_delay_seconds=0.0,
            smtp_timeout_seconds=3.0,
            smtp_delay_min_seconds=0.0,
            smtp_delay_max_seconds=0.0,
        )
        orchestrator = ScanOrchestrator(
            live_settings, database=self.db, auto_start=False
        )
        try:
            result = orchestrator.scan_domain(LIVE_DOMAIN)
            self.assertEqual(result.domain, LIVE_DOMAIN)
            self.assertIsNotNone(result.domain_record)
            self.assertGreaterEqual(len(result.crawl.pages), 1)  # type: ignore[union-attr]
            self.assertIsNotNone(result.osint)
            self.assertIsNotNone(result.ai)
            self.assertTrue(result.ai.fallback_used)  # type: ignore[union-attr]
            self.assertFalse(result.ai.ai_used)  # type: ignore[union-attr]

            joined_logs = "\n".join(result.logs)
            for stage_marker in (
                "Crawling website pages",
                "Running OSINT sources",
                "Running Gemini AI",
                "Generating smart email permutations",
                "Verifying ",
                "Saving enriched results",
                f"Scan saved for {LIVE_DOMAIN}",
            ):
                self.assertIn(stage_marker, joined_logs)

            saved = self.db.get_domain(LIVE_DOMAIN)
            self.assertIsNotNone(saved)
            assert saved is not None
            detail = self.db.get_domain_detail(LIVE_DOMAIN)
            self.assertIsNotNone(detail)
            assert detail is not None
            stored_domain, stored_emails = detail
            self.assertEqual(stored_domain.domain, LIVE_DOMAIN)
            self.assertEqual(stored_domain.scan_status, DomainScanStatus.COMPLETED)
            self.assertEqual(stored_domain.detected_pattern, result.detected_pattern)
            self.assertEqual(saved.total_emails, len(stored_emails))
            self.assertEqual(saved.total_emails, len(result.records))
            self.assertGreaterEqual(saved.total_emails, 1)
            self.assertEqual(
                saved.verified_80_plus_count,
                sum(
                    1
                    for record in stored_emails
                    if record.verification.authenticity_score >= 80
                ),
            )
            self.assertEqual(
                saved.jobs_hr_count,
                sum(1 for record in stored_emails if record.is_jobs_hr),
            )
            self.assertEqual(
                saved.decision_makers_count,
                sum(1 for record in stored_emails if record.is_decision_maker),
            )

            stored_by_email = {record.email: record for record in stored_emails}
            self.assertEqual(
                sorted(stored_by_email),
                sorted(record.email for record in result.records),
            )
            for record in result.records:
                persisted = stored_by_email[record.email]
                self.assertEqual(persisted.domain, LIVE_DOMAIN)
                self.assertEqual(persisted.first_name, record.first_name)
                self.assertEqual(persisted.last_name, record.last_name)
                self.assertEqual(persisted.full_name, record.full_name)
                self.assertEqual(persisted.job_title, record.job_title)
                self.assertEqual(persisted.department, record.department)
                self.assertEqual(persisted.is_jobs_hr, record.is_jobs_hr)
                self.assertEqual(
                    persisted.is_decision_maker, record.is_decision_maker
                )
                self.assertEqual(
                    persisted.decision_maker_badge, record.decision_maker_badge
                )
                self.assertEqual(persisted.source, record.source)
                self.assertEqual(
                    persisted.verification.authenticity_score,
                    record.verification.authenticity_score,
                )
                self.assertEqual(
                    persisted.verification.smtp_status,
                    record.verification.smtp_status,
                )
                fetched = self.db.get_email(LIVE_DOMAIN, record.email)
                self.assertIsNotNone(fetched)

            cached = orchestrator.get_cached_result(LIVE_DOMAIN)
            self.assertIsNotNone(cached)
            assert cached is not None
            self.assertEqual(len(cached.emails), saved.total_emails)
            self.assertEqual(cached.domain.domain, LIVE_DOMAIN)
        finally:
            self.db.client.drop_database(self.db_name)


if __name__ == "__main__":
    unittest.main(verbosity=2)

