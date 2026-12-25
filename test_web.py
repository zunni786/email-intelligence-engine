"""Phase 5 API, CSV export, upload, and dashboard asset tests.

Run with:

    .\\.venv\\Scripts\\python.exe test_web.py

Every test creates a uniquely named temporary MongoDB database, seeds
deterministic fixtures, exercises the FastAPI application through
``TestClient``, and drops the temporary database during teardown. The
production database ``email_extractor_db`` is never touched.
"""

from __future__ import annotations

import csv
import io
import json
import sys
import unittest
import uuid
from pathlib import Path
from typing import Any
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient  # noqa: E402
from pymongo.errors import PyMongoError  # noqa: E402

from app.config import Settings  # noqa: E402
from app.database import MongoDatabase, close_database  # noqa: E402
from app.main import CSV_COLUMNS, MAX_BULK_UPLOAD_BYTES, create_app  # noqa: E402
from app.models import (  # noqa: E402
    DecisionMakerBadge,
    Department,
    DomainRecord,
    EmailPattern,
    EmailRecord,
    EmailSource,
    EmailStatusLabel,
    SmtpStatus,
    VerificationResult,
)
from app.services.orchestrator import (  # noqa: E402
    PipelineResult,
    ScanCancelledError,
    ScanOrchestrator,
)

TEST_MONGO_URI = "mongodb://localhost:27017"


def make_verification(
    score: int,
    status: EmailStatusLabel = EmailStatusLabel.VERIFIED_ACTIVE,
    *,
    smtp: SmtpStatus = SmtpStatus.VALID,
    code: int | None = 250,
    message: str = "250 OK",
    role_based: bool = False,
    catch_all: bool = False,
) -> VerificationResult:
    """Build a deterministic verification result for a seeded email record."""
    return VerificationResult(
        syntax_valid=True,
        has_mx=True,
        is_disposable=False,
        is_role_based=role_based,
        is_catch_all=catch_all,
        smtp_status=smtp,
        smtp_code=code,
        smtp_message=message,
        authenticity_score=score,
        status_label=status,
    )


def seed_default_domains(db: MongoDatabase) -> None:
    """Seed two cached domains with jobs, decision-maker, and score variety."""
    acme_emails = [
        EmailRecord(
            domain="acme.test",
            email="jane.doe@acme.test",
            first_name="Jane",
            last_name="Doe",
            full_name="Jane Doe",
            job_title="Chief Executive Officer",
            department=Department.EXECUTIVE,
            is_jobs_hr=False,
            is_decision_maker=True,
            decision_maker_badge=DecisionMakerBadge.CEO,
            source=EmailSource.WEBSITE_CRAWL,
            source_url="https://acme.test/leadership",
            verification=make_verification(96, EmailStatusLabel.VERIFIED_ACTIVE),
        ),
        EmailRecord(
            domain="acme.test",
            email="marcus.lee@acme.test",
            first_name="Marcus",
            last_name="Lee",
            full_name="Marcus Lee",
            job_title="Head of People",
            department=Department.HR_RECRUITING,
            is_jobs_hr=True,
            is_decision_maker=True,
            decision_maker_badge=DecisionMakerBadge.HR_HEAD,
            source=EmailSource.CAREERS_PAGE,
            source_url="https://acme.test/careers",
            verification=make_verification(
                88, EmailStatusLabel.VERIFIED_ACTIVE, role_based=True
            ),
        ),
        EmailRecord(
            domain="acme.test",
            email="jobs@acme.test",
            department=Department.HR_RECRUITING,
            is_jobs_hr=True,
            is_decision_maker=True,
            decision_maker_badge=DecisionMakerBadge.HR_HEAD,
            source=EmailSource.CAREERS_PAGE,
            source_url="https://acme.test/careers",
            verification=make_verification(
                64,
                EmailStatusLabel.HIGH_CONFIDENCE,
                role_based=True,
                message="250 OK role mailbox",
            ),
        ),
        EmailRecord(
            domain="acme.test",
            email="priya.nair@acme.test",
            first_name="Priya",
            last_name="Nair",
            full_name="Priya Nair",
            job_title="VP of Marketing",
            department=Department.MARKETING,
            is_jobs_hr=False,
            is_decision_maker=True,
            decision_maker_badge=DecisionMakerBadge.MARKETING_HEAD,
            source=EmailSource.GITHUB_OSINT,
            source_url="https://github.com/acme",
            verification=make_verification(91, EmailStatusLabel.VERIFIED_ACTIVE),
        ),
        EmailRecord(
            domain="acme.test",
            email="sam.ortiz@acme.test",
            first_name="Sam",
            last_name="Ortiz",
            full_name="Sam Ortiz",
            job_title="Software Engineer",
            department=Department.ENGINEERING,
            source=EmailSource.AI_PERMUTATION,
            verification=make_verification(
                52,
                EmailStatusLabel.HIGH_CONFIDENCE,
                smtp=SmtpStatus.CATCH_ALL,
                catch_all=True,
                message="250 OK catch-all",
            ),
        ),
        EmailRecord(
            domain="acme.test",
            email="info@acme.test",
            department=Department.GENERAL,
            source=EmailSource.WEBSITE_CRAWL,
            source_url="https://acme.test/contact",
            verification=make_verification(
                42,
                EmailStatusLabel.RISKY_CATCH_ALL,
                smtp=SmtpStatus.CATCH_ALL,
                role_based=True,
                catch_all=True,
                message="250 OK catch-all",
            ),
        ),
        EmailRecord(
            domain="acme.test",
            email="old.person@acme.test",
            first_name="Old",
            last_name="Person",
            full_name="Old Person",
            job_title="Sales Director",
            department=Department.SALES,
            source=EmailSource.WAYBACK_MACHINE,
            source_url="https://web.archive.org/example/acme",
            verification=make_verification(
                5,
                EmailStatusLabel.INVALID_DELETED,
                smtp=SmtpStatus.INVALID_DELETED,
                code=550,
                message="550 User Unknown",
            ),
        ),
    ]
    db.save_domain_scan(
        DomainRecord(
            domain="acme.test",
            company_name="Acme Labs",
            detected_pattern=EmailPattern.FIRST_DOT_LAST,
            mx_records=["mx1.acme.test"],
            is_catch_all=True,
        ),
        acme_emails,
    )

    northwind_emails = [
        EmailRecord(
            domain="northwind.test",
            email="elena.rossi@northwind.test",
            first_name="Elena",
            last_name="Rossi",
            full_name="Elena Rossi",
            job_title="Founder",
            department=Department.EXECUTIVE,
            is_decision_maker=True,
            decision_maker_badge=DecisionMakerBadge.FOUNDER,
            source=EmailSource.WEBSITE_CRAWL,
            source_url="https://northwind.test/about",
            verification=make_verification(92, EmailStatusLabel.VERIFIED_ACTIVE),
        ),
        EmailRecord(
            domain="northwind.test",
            email="careers@northwind.test",
            department=Department.HR_RECRUITING,
            is_jobs_hr=True,
            source=EmailSource.PDF_DOCUMENT,
            source_url="https://northwind.test/team.pdf",
            verification=make_verification(
                84, EmailStatusLabel.VERIFIED_ACTIVE, role_based=True
            ),
        ),
        EmailRecord(
            domain="northwind.test",
            email="diego.silva@northwind.test",
            first_name="Diego",
            last_name="Silva",
            full_name="Diego Silva",
            job_title="CTO",
            department=Department.EXECUTIVE,
            is_decision_maker=True,
            decision_maker_badge=DecisionMakerBadge.CTO,
            source=EmailSource.SEARCH_DORK,
            source_url="https://example.org/result",
            verification=make_verification(90, EmailStatusLabel.VERIFIED_ACTIVE),
        ),
    ]
    db.save_domain_scan(
        DomainRecord(
            domain="northwind.test",
            company_name="Northwind Traders",
            detected_pattern=EmailPattern.FIRST_DOT_LAST,
            mx_records=["mx.northwind.test"],
            is_catch_all=False,
        ),
        northwind_emails,
    )


class WebTestCase(unittest.TestCase):
    """Shared temporary database, app factory, and CSV assertion helpers."""

    def setUp(self) -> None:
        self.db_name = f"email_extractor_test_web_{uuid.uuid4().hex[:10]}"
        self.db = MongoDatabase(
            TEST_MONGO_URI,
            self.db_name,
            connect_timeout_ms=2000,
            server_selection_timeout_ms=2000,
        )
        self.db.ensure_indexes()
        seed_default_domains(self.db)
        self.settings = Settings(
            _env_file=None,
            mongo_uri=TEST_MONGO_URI,
            mongo_db_name=self.db_name,
            gemini_api_key=None,
            github_token=None,
            bulk_max_domains=100,
        )
        self.orchestrator = ScanOrchestrator(
            self.settings, database=self.db, auto_start=False
        )
        self.app = create_app(
            self.settings, database=self.db, orchestrator=self.orchestrator
        )
        self.client = TestClient(self.app)
        self.client.__enter__()

    def tearDown(self) -> None:
        try:
            self.client.__exit__(None, None, None)
        finally:
            try:
                self.db.client.drop_database(self.db_name)
            finally:
                self.db.close()
                close_database()

    def assert_csv_response(
        self, response: Any, filename: str
    ) -> list[dict[str, str]]:
        """Validate CSV headers, encoding, line endings, and return row dicts."""
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertTrue(
            response.headers["content-type"].startswith("text/csv"),
            response.headers.get("content-type"),
        )
        self.assertEqual(
            response.headers["content-disposition"],
            f'attachment; filename="{filename}"',
        )
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        raw = response.content
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "CSV must start with BOM")
        text = raw.decode("utf-8-sig")
        self.assertIn("\r\n", text, "CSV must use CRLF line endings")
        self.assertNotIn("\n", text.replace("\r\n", ""), "CSV has bare LF")
        parsed = list(csv.reader(io.StringIO(text, newline="")))
        self.assertGreaterEqual(len(parsed), 1)
        self.assertEqual(tuple(parsed[0]), CSV_COLUMNS)
        rows: list[dict[str, str]] = []
        for values in parsed[1:]:
            self.assertEqual(len(values), len(CSV_COLUMNS))
            rows.append(dict(zip(CSV_COLUMNS, values)))
        return rows

    def _run_job(self, job_id: str) -> dict[str, Any]:
        """Run a queued job synchronously and return its persisted state."""
        finished = self.orchestrator.run_job(job_id)
        self.assertIsNotNone(finished)
        job = self.client.get(f"/api/jobs/{job_id}").json()
        return job


class DashboardAndHealthTests(WebTestCase):
    def test_dashboard_html_and_static_assets_are_served(self) -> None:
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertTrue(
            page.headers["content-type"].startswith("text/html"),
            page.headers.get("content-type"),
        )
        self.assertEqual(page.headers["cache-control"], "no-cache")
        html = page.text
        for token in (
            "Email Intelligence Engine",
            'id="singleScanForm"',
            'id="domainInput"',
            'id="openBulkBtn"',
            'id="domainList"',
            'id="jobPanel"',
            'id="jobLog"',
            'id="resultSection"',
            'id="freshRescanBtn"',
            'id="exportAllBtn"',
            'id="exportVerifiedBtn"',
            'id="exportJobsBtn"',
            'id="bulkExportBar"',
            'id="tabAll"',
            'id="tabJobs"',
            'id="tabDecision"',
            'id="emailTableBody"',
            'id="bulkModal"',
            'id="bulkFileInput"',
            'id="toastRegion"',
            'id="quickScanToggle"',
            'id="bulkQuickScan"',
            'id="cancelJobBtn"',
            'id="retryFailedBtn"',
            'id="jobStageDetail"',
            'id="jobFailedInfo"',
            'id="pipelineLegend"',
            'data-stage="save"',
            'id="jobHistoryPanel"',
            'id="jobHistoryList"',
            'id="deleteDomainBtn"',
            'id="geminiTestBtn"',
            'src="/static/app.js"',
        ):
            self.assertIn(token, html, f"Dashboard HTML is missing {token}")
        self.assertIn("Bulk Upload (20", html)
        self.assertIn("Fresh Re-Scan", html)
        self.assertIn("Test Gemini", html)
        self.assertIn("Quick scan", html)

        script = self.client.get("/static/app.js")
        self.assertEqual(script.status_code, 200)
        self.assertIn("javascript", script.headers["content-type"])
        js = script.text
        for token in (
            "/api/scan/single",
            "/api/scan/bulk",
            "/api/jobs/",
            "/api/jobs?limit=",
            "/api/export/job/",
            "/api/gemini/test",
            "/retry-failed",
            "/cancel",
            "force_rescan",
            "jobs_hr",
            "decision_makers",
            "quick",
            "localStorage",
            "DELETE"
        ):
            self.assertIn(token, js)

    def test_health_reports_ok_and_missing_gemini_key(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["mongodb"], "connected")
        self.assertFalse(payload["gemini_api_key_configured"])
        self.assertEqual(payload["database"], self.db_name)
        self.assertEqual(payload["version"], self.settings.app_version)

    def test_health_reports_configured_gemini_key(self) -> None:
        keyed_settings = Settings(
            _env_file=None,
            mongo_uri=TEST_MONGO_URI,
            mongo_db_name=self.db_name,
            gemini_api_key="demo-key",
        )
        keyed_orchestrator = ScanOrchestrator(
            keyed_settings, database=self.db, auto_start=False
        )
        keyed_app = create_app(
            keyed_settings, database=self.db, orchestrator=keyed_orchestrator
        )
        with TestClient(keyed_app) as keyed_client:
            payload = keyed_client.get("/api/health").json()
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["gemini_api_key_configured"])

    def test_health_returns_503_degraded_when_mongo_ping_fails(self) -> None:
        with mock.patch.object(self.db, "ping", return_value=False):
            response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 503)
        payload = response.json()
        self.assertEqual(payload["status"], "degraded")
        self.assertEqual(payload["mongodb"], "disconnected")

    def test_database_error_is_mapped_to_503(self) -> None:
        with mock.patch.object(
            self.db, "list_domains", side_effect=PyMongoError("simulated outage")
        ):
            response = self.client.get("/api/domains")
        self.assertEqual(response.status_code, 503)
        self.assertIn("MongoDB is unavailable", response.json()["detail"])


class SingleScanTests(WebTestCase):
    def test_single_cached_domain_returns_immediately(self) -> None:
        response = self.client.post(
            "/api/scan/single",
            json={"domain": "https://www.ACME.test/careers", "force_rescan": False},
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertTrue(payload["cached"])
        self.assertIsNone(payload["job_id"])
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["domain"], "acme.test")
        result = payload["result"]
        self.assertEqual(result["domain"]["domain"], "acme.test")
        self.assertEqual(result["domain"]["total_emails"], 7)
        self.assertEqual(result["domain"]["verified_80_plus_count"], 3)
        self.assertEqual(result["domain"]["jobs_hr_count"], 2)
        self.assertEqual(result["domain"]["decision_makers_count"], 4)
        self.assertEqual(len(result["emails"]), 7)
        self.assertEqual(
            {email["email"] for email in result["emails"]},
            {
                "jane.doe@acme.test",
                "marcus.lee@acme.test",
                "jobs@acme.test",
                "priya.nair@acme.test",
                "sam.ortiz@acme.test",
                "info@acme.test",
                "old.person@acme.test",
            },
        )

    def test_single_uncached_domain_queues_job(self) -> None:
        response = self.client.post(
            "/api/scan/single",
            json={"domain": "uncached.test", "force_rescan": False},
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertFalse(payload["cached"])
        self.assertIsNotNone(payload["job_id"])
        self.assertIsNone(payload["result"])
        self.assertEqual(payload["status"], "queued")
        self.assertEqual(payload["domain"], "uncached.test")

        job_response = self.client.get(f"/api/jobs/{payload['job_id']}")
        self.assertEqual(job_response.status_code, 200)
        job = job_response.json()
        self.assertEqual(job["job_id"], payload["job_id"])
        self.assertEqual(job["mode"], "single")
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["domains"], ["uncached.test"])
        self.assertEqual(job["total_domains"], 1)
        self.assertEqual(job["completed_domains"], 0)

        export = self.client.get(f"/api/export/job/{payload['job_id']}/all")
        self.assertEqual(export.status_code, 409)
        self.assertIn("after the scan job finishes", export.json()["detail"])

    def test_single_invalid_domain_payload_is_rejected(self) -> None:
        for bad_body in (
            {"domain": ""},
            {"domain": "not a domain"},
            {"domain": "127.0.0.1"},
            {},
        ):
            with self.subTest(body=bad_body):
                response = self.client.post("/api/scan/single", json=bad_body)
                self.assertEqual(response.status_code, 422)
                self.assertIsInstance(response.json()["detail"], list)

    def test_single_force_rescan_runs_pipeline_and_updates_cache(self) -> None:
        response = self.client.post(
            "/api/scan/single",
            json={"domain": "acme.test", "force_rescan": True},
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertFalse(payload["cached"])
        job_id = payload["job_id"]
        self.assertTrue(job_id)
        queued_job = self.client.get(f"/api/jobs/{job_id}").json()
        self.assertEqual(queued_job["status"], "queued")
        self.assertTrue(queued_job["force_rescan"])
        self.assertEqual(queued_job["mode"], "single")
        self.assertEqual(
            self.client.get(f"/api/export/job/{job_id}/jobs-hr").status_code, 409
        )

        fresh_record = EmailRecord(
            domain="acme.test",
            email="new.ceo@acme.test",
            first_name="New",
            last_name="Ceo",
            full_name="New Ceo",
            job_title="Co-Founder",
            department=Department.EXECUTIVE,
            is_decision_maker=True,
            decision_maker_badge=DecisionMakerBadge.CO_FOUNDER,
            source=EmailSource.WEBSITE_CRAWL,
            source_url="https://acme.test/about",
            verification=make_verification(97, EmailStatusLabel.VERIFIED_ACTIVE),
        )
        pipeline_logs: list[str] = []

        def fake_scan(domain: str, *, log_fn: Any = None) -> PipelineResult:
            if log_fn is not None:
                log_fn("Crawling website and careers pages.")
                log_fn("Running Gemini enrichment.")
            record = DomainRecord(
                domain=domain,
                company_name="Acme Reborn",
                detected_pattern=EmailPattern.FIRST_DOT_LAST,
                mx_records=["mx.acme.test"],
                is_catch_all=False,
            )
            saved = self.db.save_domain_scan(record, [fresh_record])
            pipeline_logs.append(domain)
            return PipelineResult(
                domain=domain,
                root_domain=domain,
                company_name="Acme Reborn",
                detected_pattern=EmailPattern.FIRST_DOT_LAST,
                records=[fresh_record],
                domain_record=saved,
            )

        self.orchestrator.scan_domain = fake_scan  # type: ignore[method-assign]
        finished = self.orchestrator.run_job(job_id)
        self.assertIsNotNone(finished)
        self.assertEqual(finished.status, "completed")
        self.assertEqual(finished.completed_domains, 1)
        self.assertEqual(pipeline_logs, ["acme.test"])

        job = self.client.get(f"/api/jobs/{job_id}").json()
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["completed_domains"], 1)
        self.assertIsNone(job["current_domain"])
        logs = "\n".join(job["logs"])
        self.assertIn("Scan started.", logs)
        self.assertIn("Crawling website and careers pages.", logs)
        self.assertIn("Completed with 1 saved email(s).", logs)
        self.assertIn(
            "Job finished with status completed: 1 succeeded, 0 failed out of 1.",
            logs,
        )

        cached = self.client.post(
            "/api/scan/single", json={"domain": "acme.test"}
        ).json()
        self.assertTrue(cached["cached"])
        detail = cached["result"]
        self.assertEqual(detail["domain"]["company_name"], "Acme Reborn")
        self.assertEqual(detail["domain"]["total_emails"], 1)
        self.assertEqual(detail["domain"]["verified_80_plus_count"], 1)
        self.assertEqual([item["email"] for item in detail["emails"]], ["new.ceo@acme.test"])

        export = self.client.get(f"/api/export/job/{job_id}/all")
        rows = self.assert_csv_response(
            export, f"bulk_{job_id[:8]}_all_emails.csv"
        )
        self.assertEqual([row["email"] for row in rows], ["new.ceo@acme.test"])

    def test_failed_scan_job_is_logged_and_terminal_exports_are_empty(self) -> None:
        payload = self.client.post(
            "/api/scan/single",
            json={"domain": "broken.test", "force_rescan": False},
        ).json()
        job_id = payload["job_id"]

        def exploding_scan(domain: str, *, log_fn: Any = None) -> PipelineResult:
            raise RuntimeError("simulated pipeline explosion")

        self.orchestrator.scan_domain = exploding_scan  # type: ignore[method-assign]
        finished = self.orchestrator.run_job(job_id)
        self.assertIsNotNone(finished)
        self.assertEqual(finished.status, "failed")

        job = self.client.get(f"/api/jobs/{job_id}").json()
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["completed_domains"], 1)
        logs = "\n".join(job["logs"])
        self.assertIn("RuntimeError: simulated pipeline explosion", logs)
        self.assertIn(
            "Job finished with status failed: 0 succeeded, 1 failed out of 1.", logs
        )

        for kind, suffix in (
            ("all", "all_emails.csv"),
            ("verified80", "verified_80plus.csv"),
            ("jobs-hr", "jobs_hr_emails.csv"),
        ):
            with self.subTest(kind=kind):
                export = self.client.get(f"/api/export/job/{job_id}/{kind}")
                rows = self.assert_csv_response(
                    export, f"bulk_{job_id[:8]}_{suffix}"
                )
                self.assertEqual(rows, [])

    def test_unknown_job_returns_404(self) -> None:
        self.assertEqual(self.client.get("/api/jobs/does-not-exist").status_code, 404)
        self.assertEqual(
            self.client.get("/api/export/job/does-not-exist/all").status_code, 404
        )


class DomainQueryAndExportTests(WebTestCase):
    def test_domain_list_supports_search_and_pagination(self) -> None:
        payload = self.client.get("/api/domains").json()
        self.assertEqual(payload["total"], 2)
        domains = [item["domain"] for item in payload["domains"]]
        self.assertEqual(set(domains), {"acme.test", "northwind.test"})
        acme = next(item for item in payload["domains"] if item["domain"] == "acme.test")
        self.assertEqual(acme["total_emails"], 7)
        self.assertEqual(acme["verified_80_plus_count"], 3)
        self.assertEqual(acme["jobs_hr_count"], 2)
        self.assertEqual(acme["decision_makers_count"], 4)
        self.assertEqual(acme["detected_pattern"], "{first}.{last}")
        self.assertTrue(acme["is_catch_all"])

        filtered = self.client.get("/api/domains", params={"search": "ACME"}).json()
        self.assertEqual(filtered["total"], 1)
        self.assertEqual([item["domain"] for item in filtered["domains"]], ["acme.test"])

        by_company = self.client.get(
            "/api/domains", params={"search": "Northwind"}
        ).json()
        self.assertEqual(by_company["total"], 1)
        self.assertEqual(by_company["domains"][0]["domain"], "northwind.test")

        none = self.client.get("/api/domains", params={"search": "missing"}).json()
        self.assertEqual(none["total"], 0)
        self.assertEqual(none["domains"], [])

        page_one = self.client.get("/api/domains", params={"limit": 1}).json()
        self.assertEqual(page_one["total"], 2)
        self.assertEqual(len(page_one["domains"]), 1)
        page_two = self.client.get(
            "/api/domains", params={"limit": 1, "skip": 1}
        ).json()
        self.assertEqual(page_two["total"], 2)
        self.assertEqual(len(page_two["domains"]), 1)
        self.assertNotEqual(
            page_one["domains"][0]["domain"], page_two["domains"][0]["domain"]
        )

        for bad_params in (
            {"limit": 0},
            {"limit": 201},
            {"skip": -1},
            {"search": "x" * 201},
        ):
            with self.subTest(params=bad_params):
                self.assertEqual(
                    self.client.get("/api/domains", params=bad_params).status_code,
                    422,
                )

    def test_domain_detail_tabs_filters_and_validation(self) -> None:
        full = self.client.get("/api/domains/acme.test").json()
        self.assertEqual(full["domain"]["domain"], "acme.test")
        self.assertEqual(len(full["emails"]), 7)

        jobs = self.client.get(
            "/api/domains/ACME.test", params={"tab": "jobs_hr"}
        ).json()
        self.assertEqual(
            {item["email"] for item in jobs["emails"]},
            {"marcus.lee@acme.test", "jobs@acme.test"},
        )
        self.assertEqual(jobs["domain"]["total_emails"], 7)
        self.assertEqual(jobs["domain"]["jobs_hr_count"], 2)
        self.assertTrue(all(item["is_jobs_hr"] for item in jobs["emails"]))

        decision = self.client.get(
            "/api/domains/acme.test", params={"tab": "decision_makers"}
        ).json()
        self.assertEqual(
            {item["email"] for item in decision["emails"]},
            {
                "jane.doe@acme.test",
                "priya.nair@acme.test",
                "marcus.lee@acme.test",
                "jobs@acme.test",
            },
        )
        self.assertTrue(all(item["is_decision_maker"] for item in decision["emails"]))
        self.assertEqual(decision["domain"]["decision_makers_count"], 4)

        high = self.client.get(
            "/api/domains/acme.test", params={"min_score": 80}
        ).json()
        self.assertEqual(
            {item["email"] for item in high["emails"]},
            {"jane.doe@acme.test", "priya.nair@acme.test", "marcus.lee@acme.test"},
        )
        self.assertTrue(
            all(item["verification"]["authenticity_score"] >= 80 for item in high["emails"])
        )

        boundary = self.client.get(
            "/api/domains/acme.test", params={"min_score": 52}
        ).json()
        self.assertEqual(
            {item["email"] for item in boundary["emails"]},
            {
                "jane.doe@acme.test",
                "marcus.lee@acme.test",
                "jobs@acme.test",
                "priya.nair@acme.test",
                "sam.ortiz@acme.test",
            },
        )

        search = self.client.get(
            "/api/domains/acme.test", params={"search": "PRIYA"}
        ).json()
        self.assertEqual([item["email"] for item in search["emails"]], ["priya.nair@acme.test"])

        combined = self.client.get(
            "/api/domains/acme.test",
            params={"tab": "jobs_hr", "min_score": 80, "search": "marcus"},
        ).json()
        self.assertEqual([item["email"] for item in combined["emails"]], ["marcus.lee@acme.test"])

        empty = self.client.get(
            "/api/domains/acme.test", params={"tab": "jobs_hr", "min_score": 90}
        ).json()
        self.assertEqual(empty["emails"], [])

        unknown = self.client.get("/api/domains/nope.test")
        self.assertEqual(unknown.status_code, 404)
        self.assertIn("No cached results found", unknown.json()["detail"])

        self.assertEqual(self.client.get("/api/domains/not%20a%20domain").status_code, 400)
        self.assertEqual(
            self.client.get("/api/domains/acme.test", params={"tab": "bogus"}).status_code,
            422,
        )
        for score in (-1, 101, "high"):
            with self.subTest(score=score):
                self.assertEqual(
                    self.client.get(
                        "/api/domains/acme.test", params={"min_score": score}
                    ).status_code,
                    422,
                )

    def test_domain_csv_exports_and_content_disposition(self) -> None:
        all_response = self.client.get("/api/export/acme.test/all")
        all_rows = self.assert_csv_response(
            all_response, "acme.test_all_emails.csv"
        )
        self.assertEqual(len(all_rows), 7)
        by_email = {row["email"]: row for row in all_rows}
        self.assertEqual(by_email["jane.doe@acme.test"]["is_jobs_hr"], "false")
        self.assertEqual(by_email["jane.doe@acme.test"]["is_decision_maker"], "true")
        self.assertEqual(by_email["jane.doe@acme.test"]["decision_maker_badge"], "CEO")
        self.assertEqual(by_email["marcus.lee@acme.test"]["is_jobs_hr"], "true")
        self.assertEqual(by_email["marcus.lee@acme.test"]["department"], "HR & Recruiting")
        self.assertEqual(by_email["marcus.lee@acme.test"]["source"], "careers_page")
        self.assertEqual(by_email["priya.nair@acme.test"]["authenticity_score"], "91")
        self.assertEqual(by_email["priya.nair@acme.test"]["status_label"], "Verified Active")
        self.assertEqual(by_email["old.person@acme.test"]["smtp_code"], "550")

        verified_response = self.client.get("/api/export/acme.test/verified80")
        verified_rows = self.assert_csv_response(
            verified_response, "acme.test_verified_80plus.csv"
        )
        self.assertEqual(len(verified_rows), 3)
        self.assertTrue(
            all(int(row["authenticity_score"]) >= 80 for row in verified_rows)
        )
        self.assertEqual(
            {row["email"] for row in verified_rows},
            {"jane.doe@acme.test", "priya.nair@acme.test", "marcus.lee@acme.test"},
        )

        jobs_response = self.client.get("/api/export/acme.test/jobs-hr")
        jobs_rows = self.assert_csv_response(
            jobs_response, "acme.test_jobs_hr_emails.csv"
        )
        self.assertEqual(len(jobs_rows), 2)
        self.assertTrue(all(row["is_jobs_hr"] == "true" for row in jobs_rows))
        self.assertEqual(
            {row["email"] for row in jobs_rows},
            {"marcus.lee@acme.test", "jobs@acme.test"},
        )

        uppercase_rows = self.assert_csv_response(
            self.client.get("/api/export/ACME.TEST/all"), "acme.test_all_emails.csv"
        )
        self.assertEqual(len(uppercase_rows), 7)

        missing = self.client.get("/api/export/missing.test/all")
        self.assertEqual(missing.status_code, 404)
        self.assertIn("Run a scan before exporting", missing.json()["detail"])
        self.assertEqual(self.client.get("/api/export/missing.test/verified80").status_code, 404)
        self.assertEqual(self.client.get("/api/export/missing.test/jobs-hr").status_code, 404)
        self.assertEqual(self.client.get("/api/export/not%20a%20domain/all").status_code, 400)
        self.assertEqual(self.client.get("/api/export/acme.test/unknown").status_code, 404)

    def test_csv_export_neutralises_formula_cells(self) -> None:
        risky = EmailRecord(
            domain="csvsafe.test",
            email="report@csvsafe.test",
            first_name="=1+1",
            last_name="Smith",
            full_name="=cmd|' /C calc'!A0",
            job_title="+SUM(A1)",
            department=Department.GENERAL,
            source=EmailSource.WEBSITE_CRAWL,
            source_url="https://csvsafe.test/team",
            verification=make_verification(
                95,
                EmailStatusLabel.VERIFIED_ACTIVE,
                message='=HYPERLINK("http://evil.example")',
            ),
        )
        self.db.save_domain_scan(
            DomainRecord(
                domain="csvsafe.test",
                company_name="CSV Safe Co",
                detected_pattern=EmailPattern.FIRST_DOT_LAST,
            ),
            [risky],
        )
        response = self.client.get("/api/export/csvsafe.test/all")
        rows = self.assert_csv_response(response, "csvsafe.test_all_emails.csv")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["email"], "report@csvsafe.test")
        self.assertEqual(row["first_name"], "'=1+1")
        self.assertEqual(row["full_name"], "'=cmd|' /C calc'!A0")
        self.assertEqual(row["job_title"], "'+SUM(A1)")
        self.assertEqual(row["smtp_message"], "'=HYPERLINK(\"http://evil.example\")")
        self.assertEqual(row["domain"], "csvsafe.test")

        safe = self.client.get("/api/export/acme.test/all")
        safe_rows = self.assert_csv_response(safe, "acme.test_all_emails.csv")
        self.assertEqual(safe_rows[0]["full_name"], "Jane Doe")


class BulkScanTests(WebTestCase):
    def test_bulk_json_uses_cache_hits_and_job_exports(self) -> None:
        response = self.client.post(
            "/api/scan/bulk",
            json={
                "domains": [
                    "https://www.ACME.test/careers",
                    "northwind.test",
                    "acme.test",
                ],
                "force_rescan": False,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        job_id = payload["job_id"]
        self.assertTrue(job_id)
        self.assertEqual(payload["status"], "queued")
        self.assertEqual(payload["total_domains"], 2)
        self.assertEqual(payload["domains"], ["acme.test", "northwind.test"])

        active_job = self.client.get(f"/api/jobs/{job_id}").json()
        self.assertEqual(active_job["status"], "queued")
        self.assertEqual(active_job["mode"], "bulk")
        self.assertEqual(active_job["total_domains"], 2)
        self.assertEqual(active_job["completed_domains"], 0)
        self.assertFalse(active_job["force_rescan"])
        for kind in ("all", "verified80", "jobs-hr"):
            with self.subTest(active_export=kind):
                export = self.client.get(f"/api/export/job/{job_id}/{kind}")
                self.assertEqual(export.status_code, 409)

        finished = self.orchestrator.run_job(job_id)
        self.assertIsNotNone(finished)
        self.assertEqual(finished.status, "completed")
        job = self.client.get(f"/api/jobs/{job_id}").json()
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["completed_domains"], 2)
        self.assertIsNone(job["current_domain"])
        logs = "\n".join(job["logs"])
        self.assertIn("Job started (bulk mode, 2 domain(s)", logs)
        self.assertEqual(logs.count("Smart Cache hit"), 2)
        self.assertIn(
            "Job finished with status completed: 2 succeeded, 0 failed out of 2.",
            logs,
        )

        all_export = self.client.get(f"/api/export/job/{job_id}/all")
        all_rows = self.assert_csv_response(
            all_export, f"bulk_{job_id[:8]}_all_emails.csv"
        )
        self.assertEqual(len(all_rows), 10)
        by_domain: dict[str, int] = {}
        for row in all_rows:
            by_domain[row["domain"]] = by_domain.get(row["domain"], 0) + 1
        self.assertEqual(by_domain, {"acme.test": 7, "northwind.test": 3})

        verified_export = self.client.get(f"/api/export/job/{job_id}/verified80")
        verified_rows = self.assert_csv_response(
            verified_export, f"bulk_{job_id[:8]}_verified_80plus.csv"
        )
        self.assertEqual(len(verified_rows), 6)
        self.assertTrue(
            all(int(row["authenticity_score"]) >= 80 for row in verified_rows)
        )

        jobs_export = self.client.get(f"/api/export/job/{job_id}/jobs-hr")
        jobs_rows = self.assert_csv_response(
            jobs_export, f"bulk_{job_id[:8]}_jobs_hr_emails.csv"
        )
        self.assertEqual(len(jobs_rows), 3)
        self.assertTrue(all(row["is_jobs_hr"] == "true" for row in jobs_rows))
        self.assertEqual(
            {row["email"] for row in jobs_rows},
            {
                "marcus.lee@acme.test",
                "jobs@acme.test",
                "careers@northwind.test",
            },
        )

    def test_bulk_csv_upload_combines_with_textarea_and_dedupes(self) -> None:
        csv_bytes = (
            "\ufeffcompany,domain,notes\r\n"
            "Acme,https://www.acme.test/about,primary target\r\n"
            "Northwind,northwind.test,cached\r\n"
            "Duplicate,ACME.TEST,should be ignored\r\n"
        ).encode("utf-8")
        response = self.client.post(
            "/api/scan/bulk",
            data={
                "domains": "northwind.test\n# comment line\n",
                "force_rescan": "false",
            },
            files={"file": ("targets.csv", csv_bytes, "text/csv")},
        )
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["total_domains"], 2)
        self.assertEqual(payload["domains"], ["acme.test", "northwind.test"])
        job = self.client.get(f"/api/jobs/{payload['job_id']}").json()
        self.assertEqual(job["mode"], "bulk")
        self.assertFalse(job["force_rescan"])

        finished = self.orchestrator.run_job(payload["job_id"])
        self.assertIsNotNone(finished)
        self.assertEqual(finished.status, "completed")
        rows = self.assert_csv_response(
            self.client.get(f"/api/export/job/{payload['job_id']}/all"),
            f"bulk_{payload['job_id'][:8]}_all_emails.csv",
        )
        self.assertEqual(len(rows), 10)

    def test_bulk_txt_upload_supports_utf16_and_comments(self) -> None:
        text = "# weekly batch\r\nnorthwind.test\r\nexample.org\r\n"
        response = self.client.post(
            "/api/scan/bulk",
            files={
                "file": (
                    "domains.txt",
                    text.encode("utf-16"),
                    "text/plain",
                )
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["status"], "queued")
        self.assertEqual(payload["total_domains"], 2)
        self.assertEqual(payload["domains"], ["northwind.test", "example.org"])
        job = self.client.get(f"/api/jobs/{payload['job_id']}").json()
        self.assertFalse(job["force_rescan"])
        self.assertIn("northwind.test", job["domains"])
        self.assertIn("example.org", job["domains"])

    def test_bulk_urlencoded_accepts_force_rescan_flag(self) -> None:
        response = self.client.post(
            "/api/scan/bulk",
            data={
                "domains": "acme.test\nhttps://northwind.test/team\n",
                "force_rescan": "true",
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["status"], "queued")
        self.assertEqual(payload["total_domains"], 2)
        job = self.client.get(f"/api/jobs/{payload['job_id']}").json()
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["mode"], "bulk")
        self.assertTrue(job["force_rescan"])
        self.assertEqual(job["domains"], ["acme.test", "northwind.test"])
        self.assertEqual(
            self.client.get(f"/api/export/job/{payload['job_id']}/all").status_code,
            409,
        )

        disabled = self.client.post(
            "/api/scan/bulk",
            data={"domains": "acme.test", "force_rescan": "0"},
        )
        self.assertEqual(disabled.status_code, 200, disabled.text)
        disabled_job = self.client.get(
            f"/api/jobs/{disabled.json()['job_id']}"
        ).json()
        self.assertFalse(disabled_job["force_rescan"])

    def test_bulk_json_validation_errors(self) -> None:
        malformed = self.client.post(
            "/api/scan/bulk",
            content=b"{not valid json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(malformed.status_code, 400)
        self.assertIn("valid JSON", malformed.json()["detail"])

        empty = self.client.post("/api/scan/bulk", json={"domains": []})
        self.assertEqual(empty.status_code, 422)
        self.assertIsInstance(empty.json()["detail"], list)

        missing = self.client.post(
            "/api/scan/bulk",
            content=b"{}",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(missing.status_code, 422)

        invalid = self.client.post(
            "/api/scan/bulk", json={"domains": ["not a domain"]}
        )
        self.assertEqual(invalid.status_code, 422)

        too_many = [f"domain-{index}.example" for index in range(101)]
        over_limit = self.client.post(
            "/api/scan/bulk", json={"domains": too_many, "force_rescan": False}
        )
        self.assertEqual(over_limit.status_code, 422)

        wrong_type = self.client.post(
            "/api/scan/bulk",
            content=b"acme.test",
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(wrong_type.status_code, 415)

    def test_bulk_multipart_validation_errors(self) -> None:
        def post_file(
            name: str, content: bytes, *, data: dict[str, str] | None = None
        ) -> Any:
            return self.client.post(
                "/api/scan/bulk",
                data=data or {"force_rescan": "false"},
                files={"file": (name, content, "application/octet-stream")},
            )

        excel = post_file("targets.xlsx", b"acme.test\n")
        self.assertEqual(excel.status_code, 400)
        self.assertIn("Only .txt and .csv", excel.json()["detail"])

        invalid_file = post_file("bad.csv", b"good.test\nnot valid!!\n")
        self.assertEqual(invalid_file.status_code, 400)
        self.assertIn("bad.csv", invalid_file.json()["detail"])
        self.assertIn("Invalid domain entries", invalid_file.json()["detail"])

        invalid_text = self.client.post(
            "/api/scan/bulk",
            data={"domains": "good.test\nnot valid!!", "force_rescan": "false"},
        )
        self.assertEqual(invalid_text.status_code, 400)
        self.assertIn("Invalid domain entries", invalid_text.json()["detail"])

        blank = self.client.post(
            "/api/scan/bulk",
            data={"domains": "   \n# only a comment\n", "force_rescan": "false"},
        )
        self.assertEqual(blank.status_code, 400)
        self.assertIn("at least one domain", blank.json()["detail"])

        header_only = post_file("empty.csv", b"domain\n")
        self.assertEqual(header_only.status_code, 400)
        self.assertIn("at least one domain", header_only.json()["detail"])

        blank_file = post_file("empty.txt", b"   \n")
        self.assertEqual(blank_file.status_code, 400)
        self.assertIn("at least one domain", blank_file.json()["detail"])

        bad_flag = self.client.post(
            "/api/scan/bulk",
            data={"domains": "acme.test", "force_rescan": "maybe"},
        )
        self.assertEqual(bad_flag.status_code, 400)
        self.assertIn("force_rescan must be true or false", bad_flag.json()["detail"])

        too_many_text = "\n".join(f"domain-{index}.example" for index in range(101))
        over_limit = self.client.post(
            "/api/scan/bulk",
            data={"domains": too_many_text, "force_rescan": "false"},
        )
        self.assertEqual(over_limit.status_code, 400)
        self.assertIn("at most 100 domains", over_limit.json()["detail"])

        oversized = post_file("huge.txt", b"a" * (MAX_BULK_UPLOAD_BYTES + 16))
        self.assertEqual(oversized.status_code, 413)
        self.assertIn("2 MB", oversized.json()["detail"])

    def test_bulk_empty_content_type_and_missing_body_are_rejected(self) -> None:
        no_body = self.client.post("/api/scan/bulk")
        self.assertEqual(no_body.status_code, 415)

        empty_json = self.client.post(
            "/api/scan/bulk",
            content=b"",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(empty_json.status_code, 400)


class EnhancementEndpointTests(WebTestCase):
    """Phase 6 job list/cancel/retry, quick flags, delete, and Gemini test."""

    def test_jobs_list_is_newest_first_and_omits_log_bodies(self) -> None:
        empty = self.client.get("/api/jobs").json()
        self.assertEqual(empty["total"], 0)
        self.assertEqual(empty["jobs"], [])

        single = self.client.post(
            "/api/scan/single",
            json={"domain": "fresh.test", "force_rescan": False, "quick": True},
        ).json()
        bulk = self.client.post(
            "/api/scan/bulk",
            json={"domains": ["acme.test", "northwind.test"], "quick": True},
        ).json()

        listed = self.client.get("/api/jobs", params={"limit": 10})
        self.assertEqual(listed.status_code, 200)
        payload = listed.json()
        self.assertEqual(payload["total"], 2)
        self.assertEqual(
            [item["job_id"] for item in payload["jobs"]],
            [bulk["job_id"], single["job_id"]],
        )
        for item in payload["jobs"]:
            self.assertEqual(item["logs"], [])
            self.assertTrue(item["quick"])
            self.assertIn("progress", item)
            self.assertIn("failed_domains", item)
            self.assertIn("stage", item)

        limited = self.client.get("/api/jobs", params={"limit": 1}).json()
        self.assertEqual(limited["total"], 2)
        self.assertEqual(len(limited["jobs"]), 1)
        self.assertEqual(limited["jobs"][0]["job_id"], bulk["job_id"])

        for bad_limit in (0, 101, "many"):
            with self.subTest(limit=bad_limit):
                self.assertEqual(
                    self.client.get(
                        "/api/jobs", params={"limit": bad_limit}
                    ).status_code,
                    422,
                )

    def test_quick_flag_is_accepted_on_single_bulk_json_and_forms(self) -> None:
        single_quick = self.client.post(
            "/api/scan/single", json={"domain": "quick-single.test", "quick": True}
        ).json()
        quick_job = self.client.get(f"/api/jobs/{single_quick['job_id']}").json()
        self.assertTrue(quick_job["quick"])

        single_full = self.client.post(
            "/api/scan/single", json={"domain": "full-single.test"}
        ).json()
        full_job = self.client.get(f"/api/jobs/{single_full['job_id']}").json()
        self.assertFalse(full_job["quick"])

        bulk_json = self.client.post(
            "/api/scan/bulk",
            json={"domains": ["json-quick.test"], "quick": True},
        ).json()
        self.assertTrue(
            self.client.get(f"/api/jobs/{bulk_json['job_id']}").json()["quick"]
        )

        multipart = self.client.post(
            "/api/scan/bulk",
            data={"domains": "m1.test\nm2.test", "quick": "true"},
        )
        self.assertEqual(multipart.status_code, 200, multipart.text)
        self.assertTrue(
            self.client.get(f"/api/jobs/{multipart.json()['job_id']}").json()["quick"]
        )

        urlencoded = self.client.post(
            "/api/scan/bulk",
            data={"domains": "u1.test", "quick": "1", "force_rescan": "yes"},
        )
        self.assertEqual(urlencoded.status_code, 200, urlencoded.text)
        form_job = self.client.get(f"/api/jobs/{urlencoded.json()['job_id']}").json()
        self.assertTrue(form_job["quick"])
        self.assertTrue(form_job["force_rescan"])

        invalid = self.client.post(
            "/api/scan/bulk", data={"domains": "u2.test", "quick": "maybe"}
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertIn("quick must be true or false.", invalid.json()["detail"])

    def test_cancel_unknown_queued_running_and_finished_jobs(self) -> None:
        missing = self.client.post("/api/jobs/missing-job/cancel")
        self.assertEqual(missing.status_code, 404)
        self.assertIn("Scan job not found.", missing.json()["detail"])

        queued = self.client.post(
            "/api/scan/single", json={"domain": "cancel-queued.test"}
        ).json()
        queued_id = queued["job_id"]
        cancelled = self.client.post(f"/api/jobs/{queued_id}/cancel")
        self.assertEqual(cancelled.status_code, 200, cancelled.text)
        body = cancelled.json()
        self.assertEqual(body["status"], "cancelled")
        self.assertTrue(body["cancel_requested"])
        self.assertIn(
            "Job cancelled by user before it started.", "\n".join(body["logs"])
        )
        again = self.orchestrator.run_job(queued_id)
        self.assertIsNotNone(again)
        self.assertEqual(again.status, "cancelled")
        self.assertEqual(
            self.client.post(f"/api/jobs/{queued_id}/cancel").status_code, 409
        )

        finished = self.client.post(
            "/api/scan/bulk",
            json={"domains": ["acme.test"], "force_rescan": False},
        ).json()
        self.orchestrator.run_job(finished["job_id"])
        conflict = self.client.post(f"/api/jobs/{finished['job_id']}/cancel")
        self.assertEqual(conflict.status_code, 409)
        self.assertIn("already finished", conflict.json()["detail"])

        # A running job records the cancel request and stops at the next boundary.
        slow = self.client.post(
            "/api/scan/bulk",
            json={
                "domains": ["slow-a.test", "slow-b.test"],
                "force_rescan": True,
                "quick": True,
            },
        ).json()
        slow_id = slow["job_id"]
        calls: list[dict[str, Any]] = []
        cancel_responses: list[Any] = []

        def slow_scan(domain: str, **kwargs: Any) -> PipelineResult:
            calls.append({"domain": domain, "quick": kwargs.get("quick")})
            response = self.client.post(f"/api/jobs/{slow_id}/cancel")
            cancel_responses.append(response)
            should_cancel = kwargs.get("should_cancel")
            if should_cancel is not None and should_cancel():
                raise ScanCancelledError("cancelled mid-domain")
            return PipelineResult(domain=domain, root_domain=domain)

        self.orchestrator.scan_domain = slow_scan  # type: ignore[method-assign]
        result = self.orchestrator.run_job(slow_id)
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result.status, "cancelled")
        self.assertEqual(len(cancel_responses), 1)
        self.assertEqual(cancel_responses[0].status_code, 200)
        self.assertEqual(cancel_responses[0].json()["status"], "running")
        self.assertTrue(cancel_responses[0].json()["cancel_requested"])
        self.assertEqual(calls, [{"domain": "slow-a.test", "quick": True}])

        job = self.client.get(f"/api/jobs/{slow_id}").json()
        self.assertEqual(job["status"], "cancelled")
        self.assertEqual(job["completed_domains"], 0)
        self.assertEqual(job["failed_domains"], [])
        self.assertTrue(job["quick"])
        self.assertTrue(job["cancel_requested"])
        self.assertIsNone(job["stage"])
        logs = "\n".join(job["logs"])
        self.assertIn(
            "Job started (bulk mode, 2 domain(s), quick=True, force_rescan=True).",
            logs,
        )
        self.assertIn("Cancel requested. Stopping after the current step...", logs)
        self.assertIn("Job cancelled: 0 succeeded, 0 failed, 2 skipped out of 2.", logs)
        self.assertNotIn("slow-b.test: Scan started.", logs)

    def test_retry_failed_creates_quick_bulk_job_from_failed_domains(self) -> None:
        self.assertEqual(
            self.client.post("/api/jobs/missing-job/retry-failed").status_code, 404
        )

        source = self.client.post(
            "/api/scan/bulk",
            json={
                "domains": ["broken.test", "good.test"],
                "force_rescan": True,
                "quick": True,
            },
        ).json()
        source_id = source["job_id"]

        def partial_scan(domain: str, **_: Any) -> PipelineResult:
            if domain == "broken.test":
                raise RuntimeError("simulated failure")
            return PipelineResult(
                domain=domain, root_domain=domain, company_name="Good Co"
            )

        self.orchestrator.scan_domain = partial_scan  # type: ignore[method-assign]
        self.orchestrator.run_job(source_id)
        source_job = self.client.get(f"/api/jobs/{source_id}").json()
        self.assertEqual(source_job["status"], "completed")
        self.assertEqual(source_job["completed_domains"], 2)
        self.assertEqual(source_job["failed_domains"], ["broken.test"])
        self.assertEqual(source_job["progress"], 100)
        self.assertIsNone(source_job["stage"])
        self.assertIn(
            "Job finished with status completed: 1 succeeded, 1 failed out of 2.",
            source_job["logs"][-1],
        )

        retried = self.client.post(f"/api/jobs/{source_id}/retry-failed")
        self.assertEqual(retried.status_code, 200, retried.text)
        payload = retried.json()
        self.assertNotEqual(payload["job_id"], source_id)
        self.assertEqual(payload["status"], "queued")
        self.assertEqual(payload["total_domains"], 1)
        self.assertEqual(payload["domains"], ["broken.test"])
        retry_job = self.client.get(f"/api/jobs/{payload['job_id']}").json()
        self.assertTrue(retry_job["quick"])
        self.assertTrue(retry_job["force_rescan"])
        self.assertEqual(retry_job["mode"], "bulk")
        self.assertEqual(retry_job["failed_domains"], [])

        active_retry = self.client.post(f"/api/jobs/{payload['job_id']}/retry-failed")
        self.assertEqual(active_retry.status_code, 409)

        clean = self.client.post(
            "/api/scan/bulk", json={"domains": ["acme.test"], "force_rescan": False}
        ).json()
        self.orchestrator.run_job(clean["job_id"])
        none_failed = self.client.post(f"/api/jobs/{clean['job_id']}/retry-failed")
        self.assertEqual(none_failed.status_code, 400)
        self.assertIn("no failed domains", none_failed.json()["detail"])

    def test_delete_domain_removes_summary_and_emails(self) -> None:
        self.assertEqual(self.client.get("/api/domains/acme.test").status_code, 200)
        self.assertEqual(
            self.db._emails.count_documents({"domain": "acme.test"}), 7
        )

        response = self.client.delete("/api/domains/ACME.test")
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["domain"], "acme.test")
        self.assertTrue(payload["deleted"])
        self.assertIn("Deleted cached results for acme.test.", payload["message"])
        self.assertIsNone(self.db.get_domain("acme.test"))
        self.assertEqual(
            self.db._emails.count_documents({"domain": "acme.test"}), 0
        )
        self.assertEqual(
            self.db._emails.count_documents({"domain": "northwind.test"}), 3
        )
        self.assertEqual(self.client.get("/api/domains/acme.test").status_code, 404)
        listing = self.client.get("/api/domains").json()
        self.assertEqual(listing["total"], 1)
        self.assertEqual(
            [item["domain"] for item in listing["domains"]], ["northwind.test"]
        )
        self.assertEqual(self.client.get("/api/export/acme.test/all").status_code, 404)
        self.assertEqual(self.client.delete("/api/domains/acme.test").status_code, 404)
        self.assertEqual(
            self.client.delete("/api/domains/not%20a%20domain").status_code, 400
        )

    def test_gemini_test_endpoint_missing_key_success_and_failure(self) -> None:
        missing = self.client.post("/api/gemini/test")
        self.assertEqual(missing.status_code, 200)
        payload = missing.json()
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["configured"])
        self.assertIsNone(payload["model"])
        self.assertIsNone(payload["latency_ms"])
        self.assertIn("not configured", payload["message"])
        self.assertIn("GEMINI_API_KEY", payload["error"])

        keyed_settings = Settings(
            _env_file=None,
            mongo_uri=TEST_MONGO_URI,
            mongo_db_name=self.db_name,
            gemini_api_key="demo-key",
        )
        success_engine = mock.Mock()
        success_engine.test_connection.return_value = {
            "ok": True,
            "configured": True,
            "model": "gemini-live-test",
            "latency_ms": 123,
            "message": "Gemini responded via gemini-live-test in 123 ms.",
            "error": None,
        }
        success_orchestrator = ScanOrchestrator(
            keyed_settings,
            database=self.db,
            ai_engine=success_engine,
            auto_start=False,
        )
        success_app = create_app(
            keyed_settings, database=self.db, orchestrator=success_orchestrator
        )
        with TestClient(success_app) as success_client:
            ok_response = success_client.post("/api/gemini/test")
        self.assertEqual(ok_response.status_code, 200)
        ok_payload = ok_response.json()
        self.assertTrue(ok_payload["ok"])
        self.assertTrue(ok_payload["configured"])
        self.assertEqual(ok_payload["model"], "gemini-live-test")
        self.assertEqual(ok_payload["latency_ms"], 123)
        self.assertIsNone(ok_payload["error"])

        failing_engine = mock.Mock()
        failing_engine.test_connection.side_effect = RuntimeError("sdk exploded")
        failing_orchestrator = ScanOrchestrator(
            keyed_settings,
            database=self.db,
            ai_engine=failing_engine,
            auto_start=False,
        )
        failing_app = create_app(
            keyed_settings, database=self.db, orchestrator=failing_orchestrator
        )
        with TestClient(failing_app) as failing_client:
            failed_response = failing_client.post("/api/gemini/test")
        self.assertEqual(failed_response.status_code, 200)
        failed_payload = failed_response.json()
        self.assertFalse(failed_payload["ok"])
        self.assertTrue(failed_payload["configured"])
        self.assertIn("RuntimeError: sdk exploded", failed_payload["error"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
