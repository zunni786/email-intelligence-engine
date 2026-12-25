"""Standalone test suite for Layer 5 SMTP verification and scoring.

Run every deterministic test plus live Port 25 checks (Windows PowerShell):

    .\\.venv\\Scripts\\python.exe test_verifier.py

Run only deterministic local checks (no external network access):

    .\\.venv\\Scripts\\python.exe test_verifier.py --offline

The live checks use Gmail for a known mailbox, a known fake mailbox, and a real
catch-all domain. They require outbound DNS and TCP Port 25 access.
"""

from __future__ import annotations

import random
import socket
import socketserver
import sys
import threading
import time
import unittest
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import dns.exception  # noqa: E402
import dns.resolver  # noqa: E402

from app.models import (  # noqa: E402
    EmailSource,
    EmailStatusLabel,
    SmtpStatus,
    VerificationResult,
    utc_now,
)
from app.services.verifier import (  # noqa: E402
    ACCEPTED_SMTP_CODES,
    CATCH_ALL_PROBE_LOCAL_PART,
    INVALID_SMTP_CODES,
    EmailVerifier,
    SmtpProbeSession,
    VerificationCandidate,
    compute_authenticity_score,
    is_disposable_email,
    is_role_based_email,
    is_valid_email_syntax,
    parse_email,
    resolve_mx,
    should_keep_verified_email,
)

OFFLINE_MODE = "--offline" in sys.argv[1:]
RUN_LIVE_TESTS = not OFFLINE_MODE
if OFFLINE_MODE:
    sys.argv.remove("--offline")

LIVE_GMAIL_REAL = "abuse@gmail.com"
LIVE_GMAIL_FAKE = "no-such-user-9f8a7b6c5d@gmail.com"
LIVE_GMAIL_FAKE_PERMUTATION = "zz-no-such-user-8a7b6c5d@gmail.com"
LIVE_CATCH_ALL_DOMAINS = ("mailto.plus", "linshiyouxiang.net")


# ---------------------------------------------------------------------------
# In-process SMTP test server
# ---------------------------------------------------------------------------


@dataclass
class _ServerState:
    """Thread-safe scripted behaviour and observations for the fake MTA."""

    accepted: set[str] = field(default_factory=set)
    catch_all: bool = False
    drop_rcpt_attempts: set[int] = field(default_factory=set)
    close_after_rcpt_attempts: set[int] = field(default_factory=set)
    rcpt_responses: dict[str, tuple[int, str]] = field(default_factory=dict)
    rcpt_delay_seconds: float = 0.0
    connections: int = 0
    rcpt_attempts: int = 0
    rcpts: list[str] = field(default_factory=list)
    mail_from: list[str] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


class _SmtpTestHandler(socketserver.StreamRequestHandler):
    """Minimal ESMTP server supporting EHLO, MAIL FROM, RCPT TO, RSET, QUIT."""

    def _write_raw(self, payload: bytes) -> bool:
        try:
            self.wfile.write(payload)
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionError, OSError):
            return False

    def _send(self, code: int, text: str) -> bool:
        return self._write_raw(f"{code} {text}\r\n".encode("utf-8"))

    def _abort_connection(self) -> None:
        with suppress(OSError):
            self.request.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            self.request.close()

    def handle(self) -> None:
        state: _ServerState = self.server.state  # type: ignore[attr-defined]
        self.request.settimeout(10.0)
        with state.lock:
            state.connections += 1
        if not self._send(220, "test.local ESMTP ready"):
            return

        while True:
            try:
                raw_line = self.rfile.readline()
            except (ConnectionError, OSError, socket.timeout):
                return
            if not raw_line:
                return
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            upper = line.upper()

            if upper.startswith("EHLO"):
                if not self._write_raw(b"250-test.local\r\n250 SIZE 1048576\r\n"):
                    return
            elif upper.startswith("HELO"):
                if not self._send(250, "test.local"):
                    return
            elif upper.startswith("MAIL FROM:"):
                with state.lock:
                    state.mail_from.append(line)
                if not self._send(250, "2.1.0 Sender OK"):
                    return
            elif upper.startswith("RCPT TO:"):
                address = line.partition(":")[2].strip().strip("<>").lower()
                with state.lock:
                    state.rcpt_attempts += 1
                    attempt = state.rcpt_attempts
                    state.rcpts.append(address)
                    drop_now = attempt in state.drop_rcpt_attempts
                    close_now = attempt in state.close_after_rcpt_attempts
                    delay = state.rcpt_delay_seconds
                    custom = state.rcpt_responses.get(address)
                    accepted = state.catch_all or address in state.accepted
                if drop_now:
                    self._abort_connection()
                    return
                if close_now:
                    self._send(421, "4.7.0 Closing transmission channel")
                    return
                if delay > 0:
                    time.sleep(delay)
                if custom is not None:
                    if not self._send(custom[0], custom[1]):
                        return
                    continue
                if accepted:
                    if not self._send(250, "2.1.5 Recipient OK"):
                        return
                else:
                    if not self._send(550, "5.1.1 No such user here"):
                        return
            elif upper.startswith("RSET"):
                if not self._send(250, "2.0.0 OK"):
                    return
            elif upper.startswith("QUIT"):
                self._send(221, "2.0.0 Bye")
                return
            else:
                if not self._send(500, "5.5.1 Command not recognized"):
                    return


class _ThreadingSmtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request: Any, client_address: Any) -> None:
        error = sys.exc_info()[1]
        if isinstance(error, (ConnectionError, OSError, socket.timeout)):
            return
        super().handle_error(request, client_address)


class LocalSmtpServer:
    """Context manager that runs the scripted SMTP server on a free port."""

    def __init__(self, state: _ServerState) -> None:
        self.state = state
        self._server: _ThreadingSmtpServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("The local SMTP test server is not running.")
        return int(self._server.server_address[1])

    def __enter__(self) -> "LocalSmtpServer":
        server = _ThreadingSmtpServer(("127.0.0.1", 0), _SmtpTestHandler)
        server.state = self.state  # type: ignore[attr-defined]
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
            name="verifier-test-smtp",
        )
        thread.start()
        self._server = server
        self._thread = thread
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is None:
            return
        server.shutdown()
        server.server_close()
        if thread is not None:
            thread.join(timeout=5)


def _make_local_verifier(
    port: int,
    *,
    lookup: Callable[[str], list[str]] | None = None,
    timeout: float = 2.0,
    delay_min: float = 0.0,
    delay_max: float = 0.0,
    sleep_fn: Callable[[float], None] | None = None,
) -> EmailVerifier:
    mx_lookup = lookup if lookup is not None else (lambda domain: ["127.0.0.1"])
    return EmailVerifier(
        mx_lookup=mx_lookup,
        smtp_port=port,
        timeout_seconds=timeout,
        dns_timeout_seconds=timeout,
        delay_min_seconds=delay_min,
        delay_max_seconds=delay_max,
        random_source=random.Random(20261223),
        sleep_fn=sleep_fn,
    )


# ---------------------------------------------------------------------------
# Fake DNS answer objects for MX ordering tests
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _FakeMxRecord:
    preference: Any
    exchange: str


class _FakeAnswer:
    def __init__(self, records: list[Any]) -> None:
        self._records = records

    def __iter__(self) -> Any:
        return iter(self._records)


class _FakeResolver:
    def __init__(self, answer: Any = None, error: BaseException | None = None) -> None:
        self.answer = answer
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def resolve(
        self,
        name: str,
        rdtype: str,
        *,
        lifetime: float | None = None,
        raise_on_no_answer: bool = True,
    ) -> Any:
        self.calls.append(
            {
                "name": name,
                "rdtype": rdtype,
                "lifetime": lifetime,
                "raise_on_no_answer": raise_on_no_answer,
            }
        )
        if self.error is not None:
            raise self.error
        return self.answer


def _verification_for_status(smtp_status: SmtpStatus) -> VerificationResult:
    return VerificationResult(
        syntax_valid=True,
        has_mx=smtp_status != SmtpStatus.NO_MX,
        is_disposable=False,
        is_role_based=False,
        is_catch_all=smtp_status == SmtpStatus.CATCH_ALL,
        smtp_status=smtp_status,
        smtp_code=None,
        smtp_message="Synthetic verification result.",
        authenticity_score=50,
        status_label=EmailStatusLabel.RISKY_CATCH_ALL,
        last_verified_at=utc_now(),
    )


# ---------------------------------------------------------------------------
# Pure local checks and scoring
# ---------------------------------------------------------------------------


class PureVerifierTests(unittest.TestCase):
    def test_syntax_accepts_rfc_style_dot_atom_addresses(self) -> None:
        valid = [
            "user@example.com",
            "USER.Name+tag@Example.COM",
            "a@b.co",
            "o'brien@example.com",
            "x@xn--bcher-kva.example",
            f"{'a' * 64}@example.com",
        ]
        for email in valid:
            with self.subTest(email=email):
                self.assertTrue(is_valid_email_syntax(email))
                self.assertIsNotNone(parse_email(email))

        parsed = parse_email("  Jane.Doe+Sales@Example.COM  ")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.normalized, "jane.doe+sales@example.com")
        self.assertEqual(parsed.local_part, "jane.doe+sales")
        self.assertEqual(parsed.domain, "example.com")

        max_length_address = f"{'a' * 64}@{'b' * 63}.{'c' * 63}.{'d' * 57}.com"
        self.assertEqual(len(max_length_address), 254)
        self.assertTrue(is_valid_email_syntax(max_length_address))

    def test_syntax_rejects_malformed_addresses(self) -> None:
        too_long_local = f"{'a' * 65}@example.com"
        too_long_total = f"{'a' * 64}@{'b' * 63}.{'c' * 63}.{'d' * 58}.com"
        invalid = [
            "",
            "   ",
            "plain-address",
            "user@",
            "@example.com",
            "user@localhost",
            "user@example",
            "user@example.c",
            "user@example.123",
            "user..name@example.com",
            ".user@example.com",
            "user.@example.com",
            "user@example..com",
            "user@-example.com",
            "user@example-.com",
            "user@example.com.",
            "user name@example.com",
            "user@exa_mple.com",
            "user@127.0.0.1",
            "user@[127.0.0.1]",
            "user@@example.com",
            "user@example.com@example.com",
            "usér@example.com",
            too_long_local,
            too_long_total,
        ]
        for email in invalid:
            with self.subTest(email=email):
                self.assertFalse(is_valid_email_syntax(email))
                self.assertIsNone(parse_email(email))

        non_string: Any = None
        self.assertIsNone(parse_email(non_string))
        self.assertFalse(is_valid_email_syntax(non_string))

    def test_disposable_domains_and_parent_matching(self) -> None:
        disposable = [
            "x@mailinator.com",
            "X@MAILINATOR.COM",
            "x@alias.mailinator.com",
            "x@a.b.mailinator.com",
            "x@10minutemail.com",
            "x@yopmail.fr",
            "x@guerrillamail.org",
        ]
        for email in disposable:
            with self.subTest(email=email):
                self.assertTrue(is_disposable_email(email))

        not_disposable = [
            "x@example.com",
            "x@mailinator-example.com",
            "x@mailinator.com.evil.test",
            "x@mailinator.co",
            "invalid-address",
        ]
        for email in not_disposable:
            with self.subTest(email=email):
                self.assertFalse(is_disposable_email(email))

        parsed = parse_email("alias@sub.mailinator.com")
        self.assertTrue(is_disposable_email("ignored", parsed))

    def test_role_based_mailboxes(self) -> None:
        role_addresses = [
            "hr@example.com",
            "HR@Example.com",
            "jobs@example.com",
            "careers@example.com",
            "hiring@example.com",
            "recruit@example.com",
            "talent@example.com",
            "apply@example.com",
            "people@example.com",
            "info@example.com",
            "support@example.com",
            "sales@example.com",
            "admin@example.com",
            "sales.us@example.com",
            "hr.team@example.com",
            "support+tag@example.com",
            "no-reply@example.com",
            "do-not-reply@example.com",
        ]
        for email in role_addresses:
            with self.subTest(email=email):
                self.assertTrue(is_role_based_email(email))

        personal_addresses = [
            "jane.doe@example.com",
            "john@example.com",
            "hrjane@example.com",
            "not-hr@example.com",
            "alex.sales@example.com",
            "",
        ]
        for email in personal_addresses:
            with self.subTest(email=email):
                self.assertFalse(is_role_based_email(email))
        self.assertFalse(is_role_based_email(None))  # type: ignore[arg-type]

    def test_scoring_rubric_for_valid_and_high_confidence(self) -> None:
        for source in (
            EmailSource.WEBSITE_CRAWL,
            EmailSource.CAREERS_PAGE,
            EmailSource.PDF_DOCUMENT,
        ):
            score, label = compute_authenticity_score(
                source=source, smtp_status=SmtpStatus.VALID
            )
            self.assertEqual((score, label), (98, EmailStatusLabel.VERIFIED_ACTIVE))

        for source in (
            EmailSource.WAYBACK_MACHINE,
            EmailSource.GITHUB_OSINT,
            EmailSource.SEARCH_DORK,
        ):
            score, label = compute_authenticity_score(
                source=source, smtp_status=SmtpStatus.VALID
            )
            self.assertEqual((score, label), (95, EmailStatusLabel.VERIFIED_ACTIVE))

        for matched, expected_score in ((True, 90), (False, 85)):
            score, label = compute_authenticity_score(
                source=EmailSource.AI_PERMUTATION,
                smtp_status=SmtpStatus.VALID,
                pattern_matched=matched,
            )
            self.assertEqual(score, expected_score)
            self.assertEqual(label, EmailStatusLabel.HIGH_CONFIDENCE)

        explicit = {
            EmailSource.WEBSITE_CRAWL: (98, EmailStatusLabel.VERIFIED_ACTIVE),
            EmailSource.WAYBACK_MACHINE: (95, EmailStatusLabel.VERIFIED_ACTIVE),
            EmailSource.AI_PERMUTATION: (85, EmailStatusLabel.HIGH_CONFIDENCE),
        }
        for source, expected_result in explicit.items():
            with self.subTest(explicit_source=source):
                result = compute_authenticity_score(
                    source=source,
                    smtp_status=SmtpStatus.VALID,
                    pattern_matched=False,
                    is_catch_all=False,
                )
                self.assertEqual(result, expected_result)

    def test_scoring_rubric_for_catch_all_and_timeout_risk(self) -> None:
        expected = {
            EmailSource.WEBSITE_CRAWL: 75,
            EmailSource.CAREERS_PAGE: 75,
            EmailSource.PDF_DOCUMENT: 75,
            EmailSource.WAYBACK_MACHINE: 68,
            EmailSource.GITHUB_OSINT: 68,
            EmailSource.SEARCH_DORK: 68,
        }
        for source, expected_score in expected.items():
            for status in (SmtpStatus.CATCH_ALL, SmtpStatus.BLOCKED_TIMEOUT):
                with self.subTest(source=source, status=status):
                    score, label = compute_authenticity_score(
                        source=source, smtp_status=status
                    )
                    self.assertEqual(score, expected_score)
                    self.assertEqual(label, EmailStatusLabel.RISKY_CATCH_ALL)

            with self.subTest(source=source, catch_all_flag=True):
                score, label = compute_authenticity_score(
                    source=source,
                    smtp_status=SmtpStatus.VALID,
                    is_catch_all=True,
                )
                self.assertEqual(score, expected_score)
                self.assertEqual(label, EmailStatusLabel.RISKY_CATCH_ALL)

        for status in (SmtpStatus.CATCH_ALL, SmtpStatus.BLOCKED_TIMEOUT):
            for matched, expected_score in ((True, 60), (False, 50)):
                score, label = compute_authenticity_score(
                    source=EmailSource.AI_PERMUTATION,
                    smtp_status=status,
                    pattern_matched=matched,
                )
                self.assertEqual(score, expected_score)
                self.assertEqual(label, EmailStatusLabel.RISKY_CATCH_ALL)

        for matched, expected_score in ((True, 60), (False, 50)):
            score, label = compute_authenticity_score(
                source=EmailSource.AI_PERMUTATION,
                smtp_status=SmtpStatus.VALID,
                is_catch_all=True,
                pattern_matched=matched,
            )
            self.assertEqual(score, expected_score)
            self.assertEqual(label, EmailStatusLabel.RISKY_CATCH_ALL)

    def test_scoring_rubric_for_invalid_deleted_and_disposable(self) -> None:
        sources = (
            EmailSource.WEBSITE_CRAWL,
            EmailSource.WAYBACK_MACHINE,
            EmailSource.AI_PERMUTATION,
        )
        for source in sources:
            with self.subTest(source=source, case="invalid_smtp"):
                score, label = compute_authenticity_score(
                    source=source, smtp_status=SmtpStatus.INVALID_DELETED
                )
                self.assertEqual((score, label), (5, EmailStatusLabel.INVALID_DELETED))

            with self.subTest(source=source, case="no_mx"):
                score, label = compute_authenticity_score(
                    source=source, smtp_status=SmtpStatus.NO_MX
                )
                self.assertEqual((score, label), (0, EmailStatusLabel.INVALID_DELETED))

            with self.subTest(source=source, case="has_mx_false"):
                score, label = compute_authenticity_score(
                    source=source, smtp_status=SmtpStatus.VALID, has_mx=False
                )
                self.assertEqual((score, label), (0, EmailStatusLabel.INVALID_DELETED))

            for flags in (
                {"syntax_valid": False},
                {"is_disposable": True},
            ):
                with self.subTest(source=source, flags=flags):
                    score, label = compute_authenticity_score(
                        source=source,
                        smtp_status=SmtpStatus.VALID,
                        **flags,
                    )
                    self.assertEqual(
                        (score, label), (0, EmailStatusLabel.INVALID_DELETED)
                    )

    def test_scoring_rejects_unknown_source_or_status(self) -> None:
        with self.assertRaises(ValueError):
            compute_authenticity_score(
                source="unknown_source", smtp_status=SmtpStatus.VALID
            )
        with self.assertRaises(ValueError):
            compute_authenticity_score(
                source=EmailSource.WEBSITE_CRAWL, smtp_status="not_a_status"
            )

    def test_permutation_retention_rules(self) -> None:
        public_sources = (
            EmailSource.WEBSITE_CRAWL,
            EmailSource.CAREERS_PAGE,
            EmailSource.PDF_DOCUMENT,
            EmailSource.WAYBACK_MACHINE,
            EmailSource.GITHUB_OSINT,
            EmailSource.SEARCH_DORK,
        )
        for source in public_sources:
            for status in SmtpStatus:
                with self.subTest(source=source, status=status):
                    self.assertTrue(
                        should_keep_verified_email(
                            source, _verification_for_status(status)
                        )
                    )

        for status in (
            SmtpStatus.VALID,
            SmtpStatus.CATCH_ALL,
            SmtpStatus.BLOCKED_TIMEOUT,
        ):
            with self.subTest(status=status, keep=True):
                self.assertTrue(
                    should_keep_verified_email(
                        EmailSource.AI_PERMUTATION,
                        _verification_for_status(status),
                    )
                )

        for status in (SmtpStatus.INVALID_DELETED, SmtpStatus.NO_MX):
            with self.subTest(status=status, keep=False):
                self.assertFalse(
                    should_keep_verified_email(
                        EmailSource.AI_PERMUTATION,
                        _verification_for_status(status),
                    )
                )

    def test_mx_resolver_sorts_deduplicates_and_skips_null_mx(self) -> None:
        resolver = _FakeResolver(
            _FakeAnswer(
                [
                    _FakeMxRecord(20, "mx-b.example."),
                    _FakeMxRecord(10, "MX-A.example."),
                    _FakeMxRecord(5, "mx-a.example."),
                    _FakeMxRecord(10, "mx-c.example."),
                    _FakeMxRecord(0, "."),
                    _FakeMxRecord(30, "mx-b.example."),
                ]
            )
        )
        hosts = resolve_mx(
            "https://www.Example.COM/contact", timeout=4.5, resolver=resolver
        )
        self.assertEqual(hosts, ["mx-a.example", "mx-c.example", "mx-b.example"])
        self.assertEqual(
            resolver.calls,
            [
                {
                    "name": "example.com",
                    "rdtype": "MX",
                    "lifetime": 4.5,
                    "raise_on_no_answer": False,
                }
            ],
        )

        null_only = _FakeResolver(_FakeAnswer([_FakeMxRecord(0, ".")]))
        self.assertEqual(resolve_mx("example.com", resolver=null_only), [])

        no_answer = _FakeResolver(None)
        self.assertEqual(resolve_mx("example.com", resolver=no_answer), [])

    def test_mx_resolver_handles_failures_without_raising(self) -> None:
        for error in (
            dns.resolver.NXDOMAIN(),
            dns.exception.Timeout(),
            OSError("DNS resolver unavailable"),
        ):
            with self.subTest(error=type(error).__name__):
                resolver = _FakeResolver(error=error)
                self.assertEqual(resolve_mx("example.com", resolver=resolver), [])

        malformed_resolver = _FakeResolver(_FakeAnswer([]))
        self.assertEqual(resolve_mx("not a domain", resolver=malformed_resolver), [])
        self.assertEqual(malformed_resolver.calls, [])
        self.assertEqual(resolve_mx("", resolver=malformed_resolver), [])
        self.assertEqual(
            resolve_mx("example.com", timeout="bad", resolver=malformed_resolver), []
        )

        malformed_records = _FakeResolver(
            _FakeAnswer(
                [
                    _FakeMxRecord("not-a-number", "mx.example."),
                    _FakeMxRecord(10, ""),
                    _FakeMxRecord(5, "valid.example."),
                ]
            )
        )
        self.assertEqual(
            resolve_mx("example.com", resolver=malformed_records),
            ["valid.example"],
        )

    def test_verifier_constructor_validation(self) -> None:
        with self.assertRaises(ValueError):
            EmailVerifier(smtp_port=0)
        with self.assertRaises(ValueError):
            EmailVerifier(timeout_seconds=0)
        with self.assertRaises(ValueError):
            EmailVerifier(dns_timeout_seconds=0)
        with self.assertRaises(ValueError):
            EmailVerifier(delay_min_seconds=2.0, delay_max_seconds=1.0)
        with self.assertRaises(ValueError):
            EmailVerifier(delay_min_seconds=-1.0, delay_max_seconds=1.0)
        with self.assertRaises(ValueError):
            EmailVerifier(mail_from="not-an-email-address")

    def test_probe_session_without_mx_hosts_disables_cleanly(self) -> None:
        with SmtpProbeSession([]) as session:
            outcome = session.probe("user@example.com")
            self.assertIsNone(outcome.code)
            self.assertIn("No MX hosts", outcome.message)
            self.assertTrue(session.disabled)
            self.assertIsNotNone(session.disabled_reason)
            second = session.probe("other@example.com")
            self.assertIsNone(second.code)
            self.assertIn("No MX hosts", second.message)


# ---------------------------------------------------------------------------
# Local SMTP protocol and verifier integration tests
# ---------------------------------------------------------------------------


class LocalSmtpVerificationTests(unittest.TestCase):
    def _assert_result(
        self,
        result: VerificationResult,
        *,
        smtp_status: SmtpStatus,
        smtp_code: int | None,
        score: int,
        label: EmailStatusLabel,
    ) -> None:
        self.assertEqual(result.smtp_status, smtp_status.value)
        self.assertEqual(result.smtp_code, smtp_code)
        self.assertEqual(result.authenticity_score, score)
        self.assertEqual(result.status_label, label.value)
        self.assertIsNotNone(result.last_verified_at.tzinfo)

    def test_local_valid_fake_role_permutation_and_pruning(self) -> None:
        catch_address = f"{CATCH_ALL_PROBE_LOCAL_PART}@example.test"
        state = _ServerState(
            accepted={
                "real@example.test",
                "hr@example.test",
                "jane.doe@example.test",
            }
        )
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port)
            candidates = [
                VerificationCandidate("Real@Example.test", EmailSource.WEBSITE_CRAWL),
                VerificationCandidate("HR@Example.test", EmailSource.CAREERS_PAGE),
                VerificationCandidate("fake@example.test", EmailSource.CAREERS_PAGE),
                VerificationCandidate(
                    "Jane.Doe@Example.test",
                    EmailSource.AI_PERMUTATION,
                    pattern_matched=True,
                ),
                VerificationCandidate(
                    "guess@example.test",
                    EmailSource.AI_PERMUTATION,
                    pattern_matched=False,
                ),
                VerificationCandidate(
                    "dup@example.test",
                    EmailSource.AI_PERMUTATION,
                    pattern_matched=True,
                ),
                VerificationCandidate("DUP@Example.test", EmailSource.WEBSITE_CRAWL),
                VerificationCandidate("bad@@example.test", EmailSource.WEBSITE_CRAWL),
            ]
            report = verifier.verify_domain("https://www.Example.test/team", candidates)

        self.assertEqual(report.domain, "example.test")
        self.assertEqual(report.mx_records, ["127.0.0.1"])
        self.assertFalse(report.is_catch_all)
        self.assertEqual(
            report.kept_emails,
            [
                "real@example.test",
                "hr@example.test",
                "fake@example.test",
                "jane.doe@example.test",
                "dup@example.test",
                "bad@@example.test",
            ],
        )
        self.assertEqual(report.pruned_emails, ["guess@example.test"])
        self.assertEqual(
            set(report.results), set(report.kept_emails + report.pruned_emails)
        )

        real = report.results["real@example.test"]
        self._assert_result(
            real,
            smtp_status=SmtpStatus.VALID,
            smtp_code=250,
            score=98,
            label=EmailStatusLabel.VERIFIED_ACTIVE,
        )
        self.assertTrue(real.syntax_valid)
        self.assertTrue(real.has_mx)
        self.assertFalse(real.is_disposable)
        self.assertFalse(real.is_role_based)
        self.assertFalse(real.is_catch_all)
        self.assertEqual(real.smtp_message, "2.1.5 Recipient OK")

        hr = report.results["hr@example.test"]
        self._assert_result(
            hr,
            smtp_status=SmtpStatus.VALID,
            smtp_code=250,
            score=98,
            label=EmailStatusLabel.VERIFIED_ACTIVE,
        )
        self.assertTrue(hr.is_role_based)

        fake = report.results["fake@example.test"]
        self._assert_result(
            fake,
            smtp_status=SmtpStatus.INVALID_DELETED,
            smtp_code=550,
            score=5,
            label=EmailStatusLabel.INVALID_DELETED,
        )
        self.assertFalse(fake.is_catch_all)
        self.assertTrue(fake.has_mx)

        jane = report.results["jane.doe@example.test"]
        self._assert_result(
            jane,
            smtp_status=SmtpStatus.VALID,
            smtp_code=250,
            score=90,
            label=EmailStatusLabel.HIGH_CONFIDENCE,
        )
        self.assertFalse(jane.is_role_based)

        guess = report.results["guess@example.test"]
        self._assert_result(
            guess,
            smtp_status=SmtpStatus.INVALID_DELETED,
            smtp_code=550,
            score=5,
            label=EmailStatusLabel.INVALID_DELETED,
        )

        duplicate = report.results["dup@example.test"]
        self._assert_result(
            duplicate,
            smtp_status=SmtpStatus.INVALID_DELETED,
            smtp_code=550,
            score=5,
            label=EmailStatusLabel.INVALID_DELETED,
        )

        invalid = report.results["bad@@example.test"]
        self._assert_result(
            invalid,
            smtp_status=SmtpStatus.INVALID_DELETED,
            smtp_code=None,
            score=0,
            label=EmailStatusLabel.INVALID_DELETED,
        )
        self.assertFalse(invalid.syntax_valid)
        self.assertFalse(invalid.has_mx)
        self.assertIn("Invalid email syntax", invalid.smtp_message or "")

        self.assertEqual(state.connections, 1)
        self.assertEqual(
            state.rcpts,
            [
                catch_address,
                "real@example.test",
                "hr@example.test",
                "fake@example.test",
                "jane.doe@example.test",
                "guess@example.test",
                "dup@example.test",
            ],
        )
        self.assertEqual(len(state.mail_from), 1)
        self.assertIn("verify@localhost", state.mail_from[0])

    def test_local_catch_all_detection_and_scores(self) -> None:
        catch_address = f"{CATCH_ALL_PROBE_LOCAL_PART}@example.test"
        state = _ServerState(catch_all=True)
        candidates = [
            (
                VerificationCandidate(
                    "contact@example.test", EmailSource.WEBSITE_CRAWL
                ),
                75,
            ),
            (
                VerificationCandidate("jobs@example.test", EmailSource.CAREERS_PAGE),
                75,
            ),
            (
                VerificationCandidate("report@example.test", EmailSource.PDF_DOCUMENT),
                75,
            ),
            (
                VerificationCandidate("old@example.test", EmailSource.WAYBACK_MACHINE),
                68,
            ),
            (
                VerificationCandidate("dev@example.test", EmailSource.GITHUB_OSINT),
                68,
            ),
            (
                VerificationCandidate("found@example.test", EmailSource.SEARCH_DORK),
                68,
            ),
            (
                VerificationCandidate(
                    "jane.doe@example.test",
                    EmailSource.AI_PERMUTATION,
                    pattern_matched=True,
                ),
                60,
            ),
            (
                VerificationCandidate(
                    "guess@example.test",
                    EmailSource.AI_PERMUTATION,
                    pattern_matched=False,
                ),
                50,
            ),
        ]
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port)
            report = verifier.verify_domain(
                "example.test", [candidate for candidate, _ in candidates]
            )

        self.assertTrue(report.is_catch_all)
        self.assertEqual(report.mx_records, ["127.0.0.1"])
        self.assertEqual(
            report.kept_emails, [candidate.email for candidate, _ in candidates]
        )
        self.assertEqual(report.pruned_emails, [])
        for candidate, expected_score in candidates:
            with self.subTest(email=candidate.email):
                result = report.results[candidate.email]
                self._assert_result(
                    result,
                    smtp_status=SmtpStatus.CATCH_ALL,
                    smtp_code=250,
                    score=expected_score,
                    label=EmailStatusLabel.RISKY_CATCH_ALL,
                )
                self.assertTrue(result.is_catch_all)
                self.assertTrue(result.has_mx)
                self.assertTrue(result.syntax_valid)
                self.assertFalse(result.is_disposable)
        self.assertTrue(report.results["contact@example.test"].is_role_based)
        self.assertTrue(report.results["jobs@example.test"].is_role_based)
        self.assertFalse(report.results["report@example.test"].is_role_based)
        self.assertEqual(state.connections, 1)
        self.assertEqual(state.rcpts[0], catch_address)
        self.assertEqual(
            state.rcpts[1:], [candidate.email for candidate, _ in candidates]
        )

    def test_local_no_mx_and_resolver_exception_are_isolated(self) -> None:
        lookup_calls: list[str] = []

        def mx_lookup(host: str) -> list[str]:
            lookup_calls.append(host)
            if host == "broken.test":
                raise RuntimeError("Simulated DNS resolver failure.")
            return []

        state = _ServerState()
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port, lookup=mx_lookup)
            report = verifier.verify_domain(
                "nomx.test",
                [
                    VerificationCandidate("real@nomx.test", EmailSource.WEBSITE_CRAWL),
                    VerificationCandidate(
                        "jane.doe@nomx.test",
                        EmailSource.AI_PERMUTATION,
                        pattern_matched=True,
                    ),
                    VerificationCandidate(
                        "contact@broken.test", EmailSource.WAYBACK_MACHINE
                    ),
                ],
            )

        self.assertEqual(lookup_calls, ["nomx.test", "broken.test"])
        self.assertEqual(report.mx_records, [])
        self.assertFalse(report.is_catch_all)
        self.assertEqual(report.kept_emails, ["real@nomx.test", "contact@broken.test"])
        self.assertEqual(report.pruned_emails, ["jane.doe@nomx.test"])
        self.assertEqual(state.connections, 0)
        self.assertEqual(state.rcpts, [])
        for email, expected_message in (
            ("real@nomx.test", "No MX records found for nomx.test."),
            ("contact@broken.test", "No MX records found for broken.test."),
        ):
            with self.subTest(email=email):
                result = report.results[email]
                self._assert_result(
                    result,
                    smtp_status=SmtpStatus.NO_MX,
                    smtp_code=None,
                    score=0,
                    label=EmailStatusLabel.INVALID_DELETED,
                )
                self.assertFalse(result.has_mx)
                self.assertFalse(result.is_disposable)
                self.assertTrue(result.syntax_valid)
                self.assertEqual(result.smtp_message, expected_message)

        pruned = report.results["jane.doe@nomx.test"]
        self._assert_result(
            pruned,
            smtp_status=SmtpStatus.NO_MX,
            smtp_code=None,
            score=0,
            label=EmailStatusLabel.INVALID_DELETED,
        )

    def test_local_disposable_addresses_skip_smtp_probes(self) -> None:
        mx_calls: list[str] = []

        def mx_lookup(host: str) -> list[str]:
            mx_calls.append(host)
            return ["127.0.0.1"]

        state = _ServerState(accepted={"real@mailinator.com"})
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port, lookup=mx_lookup)
            report = verifier.verify_domain(
                "mailinator.com",
                [
                    VerificationCandidate(
                        "real@mailinator.com", EmailSource.WEBSITE_CRAWL
                    ),
                    VerificationCandidate(
                        "guess@mailinator.com",
                        EmailSource.AI_PERMUTATION,
                        pattern_matched=True,
                    ),
                ],
            )

        self.assertEqual(mx_calls, ["mailinator.com"])
        self.assertEqual(report.mx_records, ["127.0.0.1"])
        self.assertFalse(report.is_catch_all)
        self.assertEqual(report.kept_emails, ["real@mailinator.com"])
        self.assertEqual(report.pruned_emails, ["guess@mailinator.com"])
        self.assertEqual(state.connections, 0)
        self.assertEqual(state.rcpts, [])
        for email in ("real@mailinator.com", "guess@mailinator.com"):
            with self.subTest(email=email):
                result = report.results[email]
                self._assert_result(
                    result,
                    smtp_status=SmtpStatus.INVALID_DELETED,
                    smtp_code=None,
                    score=0,
                    label=EmailStatusLabel.INVALID_DELETED,
                )
                self.assertTrue(result.syntax_valid)
                self.assertTrue(result.has_mx)
                self.assertTrue(result.is_disposable)
                self.assertFalse(result.is_catch_all)
                self.assertIn("Disposable", result.smtp_message or "")

    def test_local_subdomain_uses_own_mx_and_catch_all_probe(self) -> None:
        mx_calls: list[str] = []

        def mx_lookup(host: str) -> list[str]:
            mx_calls.append(host)
            return ["127.0.0.1"]

        state = _ServerState(accepted={"jane.doe@sub.example.test"})
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port, lookup=mx_lookup)
            report = verifier.verify_domain(
                "example.test",
                [
                    VerificationCandidate(
                        "jane.doe@sub.example.test",
                        EmailSource.AI_PERMUTATION,
                        pattern_matched=True,
                    )
                ],
            )

        self.assertEqual(mx_calls, ["example.test", "sub.example.test"])
        self.assertEqual(report.domain, "example.test")
        self.assertEqual(report.mx_records, ["127.0.0.1"])
        self.assertFalse(report.is_catch_all)
        result = report.results["jane.doe@sub.example.test"]
        self._assert_result(
            result,
            smtp_status=SmtpStatus.VALID,
            smtp_code=250,
            score=90,
            label=EmailStatusLabel.HIGH_CONFIDENCE,
        )
        self.assertEqual(
            state.rcpts,
            [
                f"{CATCH_ALL_PROBE_LOCAL_PART}@sub.example.test",
                "jane.doe@sub.example.test",
            ],
        )
        self.assertEqual(state.connections, 1)

    def test_local_disconnect_retries_on_new_connection(self) -> None:
        catch_address = f"{CATCH_ALL_PROBE_LOCAL_PART}@example.test"
        state = _ServerState(
            accepted={"real@example.test"},
            drop_rcpt_attempts={1},
        )
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port)
            report = verifier.verify_domain(
                "example.test",
                [VerificationCandidate("real@example.test", EmailSource.WEBSITE_CRAWL)],
            )

        self.assertFalse(report.is_catch_all)
        result = report.results["real@example.test"]
        self._assert_result(
            result,
            smtp_status=SmtpStatus.VALID,
            smtp_code=250,
            score=98,
            label=EmailStatusLabel.VERIFIED_ACTIVE,
        )
        self.assertEqual(state.connections, 2)
        self.assertEqual(
            state.rcpts,
            [catch_address, catch_address, "real@example.test"],
        )

    def test_local_421_drops_channel_before_next_recipient(self) -> None:
        catch_address = f"{CATCH_ALL_PROBE_LOCAL_PART}@example.test"
        state = _ServerState(
            accepted={"real@example.test"},
            close_after_rcpt_attempts={1},
        )
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port)
            report = verifier.verify_domain(
                "example.test",
                [VerificationCandidate("real@example.test", EmailSource.WEBSITE_CRAWL)],
            )

        self.assertFalse(report.is_catch_all)
        result = report.results["real@example.test"]
        self._assert_result(
            result,
            smtp_status=SmtpStatus.VALID,
            smtp_code=250,
            score=98,
            label=EmailStatusLabel.VERIFIED_ACTIVE,
        )
        self.assertEqual(state.connections, 2)
        self.assertEqual(state.rcpts, [catch_address, "real@example.test"])

    def test_local_temporary_4xx_responses_map_to_blocked_timeout(self) -> None:
        catch_address = f"{CATCH_ALL_PROBE_LOCAL_PART}@example.test"
        state = _ServerState(
            rcpt_responses={
                catch_address: (450, "4.2.0 Try again later"),
                "temp450@example.test": (450, "4.2.0 Mailbox busy"),
                "temp451@example.test": (451, "4.3.0 Temporary local error"),
                "temp452@example.test": (452, "4.2.2 Mailbox full"),
            }
        )
        cases = [
            (
                VerificationCandidate(
                    "temp450@example.test", EmailSource.WEBSITE_CRAWL
                ),
                450,
                "4.2.0 Mailbox busy",
                75,
            ),
            (
                VerificationCandidate(
                    "temp451@example.test", EmailSource.WAYBACK_MACHINE
                ),
                451,
                "4.3.0 Temporary local error",
                68,
            ),
            (
                VerificationCandidate(
                    "temp452@example.test",
                    EmailSource.AI_PERMUTATION,
                    pattern_matched=True,
                ),
                452,
                "4.2.2 Mailbox full",
                60,
            ),
        ]
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port)
            report = verifier.verify_domain(
                "example.test", [candidate for candidate, _, _, _ in cases]
            )

        self.assertFalse(report.is_catch_all)
        self.assertEqual(
            report.kept_emails, [candidate.email for candidate, _, _, _ in cases]
        )
        self.assertEqual(report.pruned_emails, [])
        self.assertEqual(state.connections, 1)
        self.assertEqual(state.rcpts[0], catch_address)
        for candidate, expected_code, expected_message, expected_score in cases:
            with self.subTest(email=candidate.email):
                result = report.results[candidate.email]
                self._assert_result(
                    result,
                    smtp_status=SmtpStatus.BLOCKED_TIMEOUT,
                    smtp_code=expected_code,
                    score=expected_score,
                    label=EmailStatusLabel.RISKY_CATCH_ALL,
                )
                self.assertEqual(result.smtp_message, expected_message)
                self.assertFalse(result.is_catch_all)

    def test_local_timeout_disables_tarpit_session(self) -> None:
        catch_address = f"{CATCH_ALL_PROBE_LOCAL_PART}@example.test"
        state = _ServerState(rcpt_delay_seconds=0.4)
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(server.port, timeout=0.12)
            started = time.monotonic()
            report = verifier.verify_domain(
                "example.test",
                [
                    VerificationCandidate(
                        "real@example.test", EmailSource.WEBSITE_CRAWL
                    ),
                    VerificationCandidate(
                        "guess@example.test",
                        EmailSource.AI_PERMUTATION,
                        pattern_matched=False,
                    ),
                ],
            )
            elapsed = time.monotonic() - started

        self.assertLess(elapsed, 2.0)
        self.assertFalse(report.is_catch_all)
        self.assertEqual(
            report.kept_emails, ["real@example.test", "guess@example.test"]
        )
        self.assertEqual(report.pruned_emails, [])
        self.assertEqual(state.connections, 2)
        self.assertEqual(state.rcpts, [catch_address, "real@example.test"])

        real = report.results["real@example.test"]
        self._assert_result(
            real,
            smtp_status=SmtpStatus.BLOCKED_TIMEOUT,
            smtp_code=None,
            score=75,
            label=EmailStatusLabel.RISKY_CATCH_ALL,
        )
        self.assertTrue(
            (real.smtp_message or "").startswith("SMTP timeout after 0.12s")
        )

        guess = report.results["guess@example.test"]
        self._assert_result(
            guess,
            smtp_status=SmtpStatus.BLOCKED_TIMEOUT,
            smtp_code=None,
            score=50,
            label=EmailStatusLabel.RISKY_CATCH_ALL,
        )
        self.assertIn("disabled after repeated timeouts", guess.smtp_message or "")

    def test_local_polite_delay_runs_before_each_candidate(self) -> None:
        delays: list[float] = []
        state = _ServerState()
        with LocalSmtpServer(state) as server:
            verifier = _make_local_verifier(
                server.port,
                delay_min=0.5,
                delay_max=0.7,
                sleep_fn=delays.append,
            )
            verifier.verify_domain(
                "example.test",
                [
                    VerificationCandidate(
                        "one@example.test", EmailSource.WEBSITE_CRAWL
                    ),
                    VerificationCandidate(
                        "two@example.test", EmailSource.WEBSITE_CRAWL
                    ),
                    VerificationCandidate(
                        "three@example.test", EmailSource.WEBSITE_CRAWL
                    ),
                ],
            )

        rng = random.Random(20261223)
        expected = [rng.uniform(0.5, 0.7) for _ in range(3)]
        self.assertEqual(delays, expected)
        self.assertEqual(state.connections, 1)
        self.assertEqual(len(state.rcpts), 4)


# ---------------------------------------------------------------------------
# Live Port 25 checks
# ---------------------------------------------------------------------------


def _live_verifier() -> EmailVerifier:
    return EmailVerifier(
        timeout_seconds=10.0,
        delay_min_seconds=0.3,
        delay_max_seconds=0.5,
        random_source=random.Random(4242),
    )


@unittest.skipUnless(RUN_LIVE_TESTS, "live Port 25 checks skipped in --offline mode")
class LivePort25VerificationTests(unittest.TestCase):
    def test_live_mx_resolution_and_nxdomain(self) -> None:
        mx_hosts = resolve_mx("gmail.com", timeout=10.0)
        self.assertGreater(len(mx_hosts), 0)
        for host in mx_hosts:
            self.assertTrue(host)
            self.assertEqual(host, host.lower().rstrip("."))

        missing = resolve_mx(
            "no-such-domain-for-verifier-9f8a7b6c5d.invalid", timeout=10.0
        )
        self.assertEqual(missing, [])

    def test_live_gmail_real_fake_and_permutation_pruning(self) -> None:
        verifier = _live_verifier()
        candidates = [
            VerificationCandidate(LIVE_GMAIL_REAL, EmailSource.WEBSITE_CRAWL),
            VerificationCandidate(LIVE_GMAIL_FAKE, EmailSource.CAREERS_PAGE),
            VerificationCandidate(
                LIVE_GMAIL_FAKE_PERMUTATION,
                EmailSource.AI_PERMUTATION,
                pattern_matched=True,
            ),
        ]
        report = verifier.verify_domain("gmail.com", candidates)

        self.assertEqual(report.domain, "gmail.com")
        self.assertGreater(len(report.mx_records), 0)
        self.assertFalse(report.is_catch_all)
        self.assertEqual(
            report.kept_emails,
            [LIVE_GMAIL_REAL, LIVE_GMAIL_FAKE],
        )
        self.assertEqual(report.pruned_emails, [LIVE_GMAIL_FAKE_PERMUTATION])

        real = report.results[LIVE_GMAIL_REAL]
        self.assertEqual(real.smtp_status, SmtpStatus.VALID.value)
        self.assertEqual(real.smtp_code, 250)
        self.assertEqual(real.authenticity_score, 98)
        self.assertEqual(real.status_label, EmailStatusLabel.VERIFIED_ACTIVE.value)
        self.assertTrue(real.syntax_valid)
        self.assertTrue(real.has_mx)
        self.assertFalse(real.is_disposable)
        self.assertTrue(real.is_role_based)
        self.assertFalse(real.is_catch_all)

        for email in (LIVE_GMAIL_FAKE, LIVE_GMAIL_FAKE_PERMUTATION):
            with self.subTest(email=email):
                fake = report.results[email]
                self.assertIn(fake.smtp_code, INVALID_SMTP_CODES)
                self.assertEqual(fake.smtp_status, SmtpStatus.INVALID_DELETED.value)
                self.assertEqual(fake.authenticity_score, 5)
                self.assertEqual(
                    fake.status_label, EmailStatusLabel.INVALID_DELETED.value
                )
                self.assertTrue(fake.syntax_valid)
                self.assertTrue(fake.has_mx)
                self.assertFalse(fake.is_disposable)
                self.assertFalse(fake.is_catch_all)

    def test_live_catch_all_detection_and_scores(self) -> None:
        verifier = _live_verifier()
        failures: list[str] = []

        for domain in LIVE_CATCH_ALL_DOMAINS:
            if is_disposable_email(f"contact@{domain}"):
                failures.append(f"{domain}: listed as disposable")
                continue

            candidates = [
                (
                    VerificationCandidate(
                        f"contact@{domain}", EmailSource.WEBSITE_CRAWL
                    ),
                    75,
                ),
                (
                    VerificationCandidate(
                        f"fake.user@{domain}", EmailSource.WAYBACK_MACHINE
                    ),
                    68,
                ),
                (
                    VerificationCandidate(
                        f"john.doe@{domain}",
                        EmailSource.AI_PERMUTATION,
                        pattern_matched=True,
                    ),
                    60,
                ),
                (
                    VerificationCandidate(
                        f"guess@{domain}",
                        EmailSource.AI_PERMUTATION,
                        pattern_matched=False,
                    ),
                    50,
                ),
            ]
            report = verifier.verify_domain(
                domain, [candidate for candidate, _ in candidates]
            )

            if not report.is_catch_all:
                observed = ", ".join(
                    f"{email}={result.smtp_code}/{result.smtp_status}"
                    for email, result in report.results.items()
                )
                failures.append(
                    f"{domain}: mx={report.mx_records!r}; results={observed}"
                )
                continue

            with self.subTest(domain=domain):
                self.assertGreater(len(report.mx_records), 0)
                self.assertEqual(
                    report.kept_emails, [candidate.email for candidate, _ in candidates]
                )
                self.assertEqual(report.pruned_emails, [])
                for candidate, expected_score in candidates:
                    result = report.results[candidate.email]
                    self.assertIn(result.smtp_code, ACCEPTED_SMTP_CODES)
                    self.assertEqual(result.smtp_status, SmtpStatus.CATCH_ALL.value)
                    self.assertEqual(result.authenticity_score, expected_score)
                    self.assertEqual(
                        result.status_label, EmailStatusLabel.RISKY_CATCH_ALL.value
                    )
                    self.assertTrue(result.is_catch_all)
                    self.assertTrue(result.has_mx)
                    self.assertTrue(result.syntax_valid)
                    self.assertFalse(result.is_disposable)
                self.assertTrue(report.results[f"contact@{domain}"].is_role_based)
                self.assertFalse(report.results[f"john.doe@{domain}"].is_role_based)
            return

        self.skipTest(
            "No live catch-all candidate accepted a random RCPT TO probe: "
            + " | ".join(failures)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
