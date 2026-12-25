"""Test suite for Layer 1 crawling and Layer 2 OSINT discovery.

Run deterministic local tests plus live real-domain discovery checks
(Windows PowerShell):

    .\\.venv\\Scripts\\python.exe test_discovery.py

Run only deterministic offline tests (no external network or browser use):

    .\\.venv\\Scripts\\python.exe test_discovery.py --offline

Live checks crawl a real domain through the Playwright worker thread and query
live OSINT endpoints (Wayback Machine, crt.sh, GitHub, and controlled dorking).
Each external source degrades gracefully, so the tests assert either real
findings or a recorded graceful status without Windows asyncio errors.
"""

from __future__ import annotations

import random
import sys
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import Settings  # noqa: E402
from app.models import EmailSource  # noqa: E402
from app.services.crawler import (  # noqa: E402
    DeepWebsiteCrawler,
    FetchedPage,
    PageFetcher,
    PlaywrightPageFetcher,
    classify_path,
    decode_cloudflare_email,
    decode_obfuscated_emails,
    download_document,
    extract_clean_page_text,
    extract_emails_from_html,
    extract_emails_from_text,
    extract_pdf_text_from_bytes,
    normalise_email_candidate,
)
from app.services.osint import (  # noqa: E402
    CRT_SH_RETRY_DELAY_SECONDS,
    OsintService,
    build_dork_queries,
    parse_duckduckgo_results,
    parse_google_results,
)

OFFLINE_MODE = "--offline" in sys.argv[1:]
RUN_LIVE_TESTS = not OFFLINE_MODE
if OFFLINE_MODE:
    sys.argv.remove("--offline")

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        pass

LIVE_DOMAIN = "tomba.io"
LIVE_COMPANY = "Tomba"

BASE_SETTINGS: dict[str, Any] = {
    "crawl_page_timeout_ms": 5000,
    "crawl_max_pages": 8,
    "crawl_max_pdfs": 3,
    "crawl_pdf_max_mb": 5.0,
    "osint_timeout_seconds": 3.0,
    "osint_wayback_snapshot_limit": 2,
    "osint_dork_result_fetch_limit": 2,
    "dork_min_delay_seconds": 0.0,
    "dork_max_delay_seconds": 0.0,
    "github_token": None,
}


def make_settings(**overrides: Any) -> Settings:
    values = dict(BASE_SETTINGS)
    values.update(overrides)
    return Settings(_env_file=None, **values)


# ---------------------------------------------------------------------------
# Shared test helpers
# ---------------------------------------------------------------------------


class ScriptedFetcher(PageFetcher):
    """Deterministic in-process page renderer with request recording."""

    def __init__(
        self,
        pages: dict[str, Any] | None = None,
        handler: Callable[[str, int], FetchedPage] | None = None,
        *,
        is_available: bool = True,
        start_error: Exception | None = None,
    ) -> None:
        self.pages = dict(pages or {})
        self.handler = handler
        self._available = is_available
        self.start_error = start_error
        self.requests: list[str] = []
        self.timeouts: list[int] = []
        self.start_calls = 0
        self.close_calls = 0

    @property
    def available(self) -> bool:
        return self._available

    def start(self) -> None:
        self.start_calls += 1
        if self.start_error is not None:
            raise self.start_error

    def fetch(self, url: str, timeout_ms: int) -> FetchedPage:
        self.requests.append(url)
        self.timeouts.append(timeout_ms)
        if self.handler is not None:
            return self.handler(url, timeout_ms)
        outcome = self.pages.get(url)
        if isinstance(outcome, Exception):
            raise outcome
        if outcome is None:
            return FetchedPage(
                requested_url=url,
                final_url=url,
                status_code=404,
                title="Not found",
                html="",
                text="",
            )
        return outcome

    def close(self) -> None:
        self.close_calls += 1


def ok_page(url: str, html: str, title: str = "", *, status: int = 200) -> FetchedPage:
    text = extract_clean_page_text(html)
    return FetchedPage(
        requested_url=url,
        final_url=url,
        status_code=status,
        title=title,
        html=html,
        text=text,
    )


def _pdf_escape(value: str) -> str:
    return (
        value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    )


def build_pdf(
    lines: list[str], *, title: str = "Test Document", author: str = "Test Team"
) -> bytes:
    """Build a minimal valid single-page PDF with extractable text."""
    content = "BT /F1 12 Tf 72 720 Td 14 TL\n" + "\n".join(
        f"({_pdf_escape(line)}) Tj T*" for line in lines
    )
    content += "\nET"
    content_bytes = content.encode("latin-1")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
        ),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        (
            b"<< /Length "
            + str(len(content_bytes)).encode("ascii")
            + b" >>\nstream\n"
            + content_bytes
            + b"\nendstream"
        ),
        (
            "<< /Title ("
            + _pdf_escape(title)
            + ") /Author ("
            + _pdf_escape(author)
            + ") >>"
        ).encode("latin-1"),
    ]
    document = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(document))
        document.extend(f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n")
    xref_offset = len(document)
    document.extend(
        f"xref\n0 {len(objects) + 1}\n".encode("ascii")
    )
    document.extend(b"0000000000 65535 f \n")
    for offset in offsets:
        document.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    document.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 6 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(document)


CF_KEY = 0x5A


def encode_cloudflare_email(email: str) -> str:
    encoded = [CF_KEY]
    encoded.extend(ord(character) ^ CF_KEY for character in email)
    return "".join(f"{value:02x}" for value in encoded)


def ddg_html(results: list[tuple[str, str, str]]) -> str:
    blocks: list[str] = []
    for url, title, snippet in results:
        target = "//duckduckgo.com/l/?" + urlencode({"uddg": url})
        blocks.append(
            '<div class="result">'
            f'<a class="result__a" href="{target}">{title}</a>'
            f'<a class="result__snippet" href="{target}">{snippet}</a>'
            "</div>"
        )
    return "<html><body>" + "".join(blocks) + "</body></html>"


def google_html(results: list[tuple[str, str, str]]) -> str:
    blocks: list[str] = []
    for url, title, snippet in results:
        target = "/url?" + urlencode({"q": url, "sa": "U"})
        blocks.append(
            '<div class="g">'
            f'<a href="{target}"><h3>{title}</h3></a>'
            f'<div class="VwiC3b">{snippet}</div>'
            "</div>"
        )
    return (
        "<html><head><title>Google Search</title></head><body>"
        + "".join(blocks)
        + "</body></html>"
    )


def google_blocked_html(title: str = "Sorry") -> str:
    return (
        f"<html><head><title>{title}</title></head><body>"
        "<p>Our systems have detected unusual traffic from your computer network.</p>"
        "</body></html>"
    )


def make_client(
    handler: Callable[[httpx.Request], httpx.Response],
    recorded: list[httpx.Request] | None = None,
) -> httpx.Client:
    def wrapped(request: httpx.Request) -> httpx.Response:
        if recorded is not None:
            recorded.append(request)
        return handler(request)

    return httpx.Client(
        transport=httpx.MockTransport(wrapped),
        follow_redirects=True,
        timeout=httpx.Timeout(5.0),
    )


def path_of(request: httpx.Request) -> str:
    return request.url.path


class EmailAndDocumentOfflineTests(unittest.TestCase):
    """Deterministic tests for email extraction and PDF/document helpers."""

    def test_cloudflare_decode_roundtrip_and_invalid_inputs(self) -> None:
        encoded = encode_cloudflare_email("careers@acme.test")
        self.assertEqual(decode_cloudflare_email(encoded), "careers@acme.test")
        self.assertEqual(
            decode_cloudflare_email(encoded.upper()), "careers@acme.test"
        )
        self.assertEqual(
            decode_cloudflare_email(" ".join(encoded[i : i + 2] for i in range(0, len(encoded), 2))),
            "careers@acme.test",
        )
        for bad in (None, 123, "", "zz", "abc", "ab"):
            self.assertIsNone(decode_cloudflare_email(bad), msg=repr(bad))

    def test_text_extraction_filters_noise_scope_and_duplicates(self) -> None:
        text = (
            "Reach Careers@Acme.test, jobs [at] acme [dot] test or "
            "hr at acme dot test. Ignore gdpr-badge@2x.webp, "
            "logo@acme.png, other@external.org and dup careers@acme.test."
        )
        extracted = extract_emails_from_text(text, "acme.test")
        self.assertEqual(
            [item.email for item in extracted],
            ["careers@acme.test", "jobs@acme.test", "hr@acme.test"],
        )
        self.assertEqual(extracted[0].method, "text")
        self.assertEqual(extracted[1].method, "obfuscated")
        self.assertEqual(extracted[2].method, "obfuscated")
        self.assertTrue(all(item.context for item in extracted))
        self.assertEqual(
            decode_obfuscated_emails(text, "acme.test"),
            ["jobs@acme.test", "hr@acme.test"],
        )
        self.assertEqual(
            normalise_email_candidate("mailto:Careers@Acme.test", "acme.test"),
            "careers@acme.test",
        )
        self.assertIsNone(
            normalise_email_candidate("other@external.org", "acme.test")
        )
        self.assertIsNone(
            normalise_email_candidate("gdpr-badge@2x.webp", "acme.test")
        )
        self.assertIsNone(normalise_email_candidate(None, "acme.test"))

    def test_html_extraction_covers_mailto_cloudflare_and_obfuscation(
        self,
    ) -> None:
        encoded = encode_cloudflare_email("hr@acme.test")
        html = (
            "<html><body>"
            "<p>Write to support@acme.test or sales [at] acme [dot] test.</p>"
            '<a href="mailto:careers@acme.test?subject=Jobs">Email careers</a>'
            f'<a href="/cdn-cgi/l/email-protection#{encoded}">'
            f'<span class="__cf_email__" data-cfemail="{encoded}">'
            "[email protected]</span></a>"
            "<p>Noise: gdpr-badge@2x.webp other@external.org "
            "asset@2x.webp</p>"
            "</body></html>"
        )
        extracted = extract_emails_from_html(
            html, "acme.test", page_url="https://acme.test/careers"
        )
        methods = {item.email: item.method for item in extracted}
        self.assertEqual(
            methods,
            {
                "support@acme.test": "text",
                "sales@acme.test": "obfuscated",
                "careers@acme.test": "mailto",
                "hr@acme.test": "cloudflare",
            },
        )
        self.assertEqual(
            [item.email for item in extracted],
            [
                "support@acme.test",
                "sales@acme.test",
                "careers@acme.test",
                "hr@acme.test",
            ],
        )
        self.assertTrue(
            all("https://acme.test/careers" in item.context for item in extracted)
        )

    def test_clean_page_text_removes_script_and_style_noise(self) -> None:
        html = (
            "<html><body><h1>Acme Team</h1>"
            "<p>We build tools for   modern teams.</p>"
            "<script>var hidden = 'script noise';</script>"
            "<style>body { color: red; }</style>"
            "<noscript>noscript noise</noscript>"
            "<svg><text>svg noise</text></svg>"
            "</body></html>"
        )
        text = extract_clean_page_text(html)
        self.assertIn("Acme Team", text)
        self.assertIn("We build tools for modern teams.", text)
        for noise in ("script noise", "color: red", "noscript noise", "svg noise"):
            self.assertNotIn(noise, text)

    def test_classify_path_tiers(self) -> None:
        cases = {
            "https://acme.test/": ("home", 3),
            "https://acme.test/careers": ("careers", 1),
            "https://acme.test/jobs/open-role": ("careers", 1),
            "https://acme.test/about": ("team", 2),
            "https://acme.test/leadership": ("team", 2),
            "https://acme.test/contact": ("contact", 3),
            "https://acme.test/press": ("press", 3),
            "https://acme.test/blog/post": ("blog", 3),
            "https://acme.test/pricing": ("other", 3),
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(classify_path(url), expected)

    def test_pdf_text_metadata_and_invalid_documents(self) -> None:
        data = build_pdf(
            [
                "Acme Careers Brochure",
                "Contact recruiting@acme.test or careers@acme.test",
                "External partner: external@other.org",
            ],
            title="Careers Brochure",
            author="Acme People Team",
        )
        parsed = extract_pdf_text_from_bytes(data)
        self.assertEqual(parsed.page_count, 1)
        self.assertEqual(parsed.metadata.get("title"), "Careers Brochure")
        self.assertEqual(parsed.metadata.get("author"), "Acme People Team")
        self.assertIn("recruiting@acme.test", parsed.text)
        self.assertIn("careers@acme.test", parsed.text)
        emails = extract_emails_from_text(
            parsed.text, "acme.test", source_method="pdf"
        )
        self.assertEqual(
            [item.email for item in emails],
            ["recruiting@acme.test", "careers@acme.test"],
        )
        self.assertTrue(all(item.method == "pdf" for item in emails))
        with self.assertRaises(ValueError):
            extract_pdf_text_from_bytes(b"")
        with self.assertRaises(ValueError):
            extract_pdf_text_from_bytes(b"not a pdf document")

    def test_download_document_enforces_status_and_byte_limits(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/small":
                return httpx.Response(
                    200, content=b"hello", headers={"content-type": "text/plain"}
                )
            if path == "/declared":
                return httpx.Response(
                    200,
                    content=b"x" * 20,
                    headers={"content-length": "20", "content-type": "application/pdf"},
                )
            if path == "/streamed":
                return httpx.Response(200, stream=httpx.ByteStream(b"x" * 20))
            return httpx.Response(404, content=b"missing")

        timeout = httpx.Timeout(2.0)
        with make_client(handler) as client:
            small = download_document(
                client, "https://acme.test/small", max_bytes=10, timeout=timeout
            )
            self.assertIsNone(small.error)
            self.assertEqual(small.content, b"hello")
            self.assertEqual(small.status_code, 200)
            self.assertEqual(small.content_type, "text/plain")

            declared = download_document(
                client, "https://acme.test/declared", max_bytes=10, timeout=timeout
            )
            self.assertIn("exceeds the 10 byte download limit", declared.error or "")
            self.assertEqual(declared.content, b"")

            streamed = download_document(
                client, "https://acme.test/streamed", max_bytes=10, timeout=timeout
            )
            self.assertIn("exceeds the 10 byte download limit", streamed.error or "")
            self.assertEqual(streamed.content, b"")

            missing = download_document(
                client, "https://acme.test/missing", max_bytes=10, timeout=timeout
            )
            self.assertEqual(missing.error, "HTTP 404")

            zero = download_document(
                client, "https://acme.test/small", max_bytes=0, timeout=timeout
            )
            self.assertIn("must be positive", zero.error or "")


class CrawlerOfflineTests(unittest.TestCase):
    """Deterministic crawler tests using a scripted renderer and HTTP mock."""

    DOMAIN = "acme.test"

    def _build_happy_path(self) -> tuple[ScriptedFetcher, httpx.Client, bytes]:
        domain = self.DOMAIN
        encoded_hr = encode_cloudflare_email("hr@acme.test")
        pdf_bytes = build_pdf(
            [
                "Acme Careers Brochure",
                "Talk to recruiting@acme.test or careers@acme.test",
                "External partner: external@other.org",
            ],
            title="Careers Brochure",
            author="Acme People Team",
        )
        home_html = (
            "<html><head><title>Acme Home</title></head><body>"
            "<h1>Acme</h1><p>General enquiries: info@acme.test</p>"
            '<a href="/careers">Careers</a>'
            '<a href="/about">About</a>'
            '<a href="/contact">Contact</a>'
            '<a href="/press">Press</a>'
            '<a href="/docs/careers.pdf">Careers brochure PDF</a>'
            '<a href="https://external.example/partner">External</a>'
            "</body></html>"
        )
        careers_html = (
            "<html><head><title>Careers at Acme</title></head><body>"
            "<h1>Careers</h1>"
            "<p>We are a remote-first team building email tools.</p>"
            '<p>Write to <a href="mailto:careers@acme.test">Email our team</a> '
            "or jobs [at] acme [dot] test.</p>"
            f'<p>Protected: <a href="/cdn-cgi/l/email-protection#{encoded_hr}">'
            f'<span class="__cf_email__" data-cfemail="{encoded_hr}">'
            "[email protected]</span></a></p>"
            "<p>Partner: someone@gmail.com</p>"
            "<p>Asset noise: gdpr-badge@2x.webp</p>"
            "</body></html>"
        )
        about_html = (
            "<html><head><title>About Acme</title></head><body>"
            "<h1>About us</h1>"
            "<p>Meet the leadership team behind Acme.</p>"
            "<p>For help email support@acme.test.</p>"
            "<script>var hiddenScriptNoise = 'hidden team noise';</script>"
            "</body></html>"
        )
        contact_html = (
            "<html><head><title>Contact Acme</title></head><body>"
            "<h1>Contact</h1><p>Sales: sales@acme.test</p>"
            "</body></html>"
        )
        press_html = (
            "<html><head><title>Press Acme</title></head><body>"
            "<h1>Press</h1><p>Media: press@acme.test</p>"
            "</body></html>"
        )
        pages = {
            "https://acme.test/": ok_page(
                "https://acme.test/", home_html, "Acme Home"
            ),
            "https://acme.test/careers": ok_page(
                "https://acme.test/careers", careers_html, "Careers at Acme"
            ),
            "https://acme.test/about": ok_page(
                "https://acme.test/about", about_html, "About Acme"
            ),
            "https://acme.test/contact": ok_page(
                "https://acme.test/contact", contact_html, "Contact Acme"
            ),
            "https://acme.test/press": ok_page(
                "https://acme.test/press", press_html, "Press Acme"
            ),
        }
        robots_text = "User-agent: *\nSitemap: https://acme.test/sitemap-index.xml\n"
        sitemap_index = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<sitemap><loc>https://acme.test/sitemap-pages.xml</loc></sitemap>"
            "</sitemapindex>"
        )
        sitemap_pages = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://acme.test/contact</loc></url>"
            "<url><loc>https://acme.test/press</loc></url>"
            "<url><loc>https://acme.test/careers</loc></url>"
            "<url><loc>https://external.example/contact</loc></url>"
            "<url><loc>https://acme.test/logo.png</loc></url>"
            "</urlset>"
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == domain:
                path = request.url.path
                if path == "/robots.txt":
                    return httpx.Response(
                        200,
                        text=robots_text,
                        headers={"content-type": "text/plain"},
                    )
                if path == "/sitemap-index.xml":
                    return httpx.Response(
                        200,
                        content=sitemap_index.encode("utf-8"),
                        headers={"content-type": "application/xml"},
                    )
                if path == "/sitemap-pages.xml":
                    return httpx.Response(
                        200,
                        content=sitemap_pages.encode("utf-8"),
                        headers={"content-type": "application/xml"},
                    )
                if path == "/docs/careers.pdf":
                    return httpx.Response(
                        200,
                        content=pdf_bytes,
                        headers={"content-type": "application/pdf"},
                    )
            return httpx.Response(404, content=b"not found")

        return ScriptedFetcher(pages), make_client(handler), pdf_bytes

    def test_crawl_extracts_emails_pdfs_team_text_in_priority_order(
        self,
    ) -> None:
        fetcher, client, _pdf_bytes = self._build_happy_path()
        settings = make_settings(crawl_max_pages=8, crawl_max_pdfs=3)
        crawler = DeepWebsiteCrawler(
            settings,
            page_fetcher_factory=lambda: fetcher,
            http_client=client,
        )
        with client:
            result = crawler.crawl(self.DOMAIN)

        self.assertEqual(result.domain, self.DOMAIN)
        self.assertEqual(result.root_domain, self.DOMAIN)
        self.assertEqual(result.base_url, "https://acme.test")
        self.assertEqual(result.errors, [])
        self.assertEqual(result.sitemap_urls_found, 3)
        self.assertEqual(fetcher.start_calls, 1)
        self.assertEqual(fetcher.close_calls, 1)
        self.assertEqual(fetcher.requests[0], "https://acme.test/")

        requested = fetcher.requests
        self.assertLess(
            requested.index("https://acme.test/careers"),
            requested.index("https://acme.test/about"),
        )
        self.assertLess(
            requested.index("https://acme.test/about"),
            requested.index("https://acme.test/contact"),
        )
        self.assertLess(
            requested.index("https://acme.test/contact"),
            requested.index("https://acme.test/press"),
        )

        kinds = [(page.kind, page.priority_tier, page.url) for page in result.pages]
        self.assertEqual(
            kinds,
            [
                ("home", 3, "https://acme.test/"),
                ("careers", 1, "https://acme.test/careers"),
                ("team", 2, "https://acme.test/about"),
                ("contact", 3, "https://acme.test/contact"),
                ("press", 3, "https://acme.test/press"),
            ],
        )
        self.assertEqual(result.pages_crawled, result.pages)

        discovered = {item.email: item for item in result.discovered_emails}
        self.assertEqual(len(result.emails), len(set(result.emails)))
        expected_sources = {
            "info@acme.test": (
                EmailSource.WEBSITE_CRAWL,
                "text",
                "https://acme.test/",
                "home",
            ),
            "careers@acme.test": (
                EmailSource.CAREERS_PAGE,
                "mailto",
                "https://acme.test/careers",
                "careers",
            ),
            "jobs@acme.test": (
                EmailSource.CAREERS_PAGE,
                "obfuscated",
                "https://acme.test/careers",
                "careers",
            ),
            "hr@acme.test": (
                EmailSource.CAREERS_PAGE,
                "cloudflare",
                "https://acme.test/careers",
                "careers",
            ),
            "support@acme.test": (
                EmailSource.WEBSITE_CRAWL,
                "text",
                "https://acme.test/about",
                "team",
            ),
            "sales@acme.test": (
                EmailSource.WEBSITE_CRAWL,
                "text",
                "https://acme.test/contact",
                "contact",
            ),
            "press@acme.test": (
                EmailSource.WEBSITE_CRAWL,
                "text",
                "https://acme.test/press",
                "press",
            ),
            "recruiting@acme.test": (
                EmailSource.PDF_DOCUMENT,
                "pdf",
                "https://acme.test/docs/careers.pdf",
                "pdf",
            ),
        }
        self.assertEqual(set(discovered), set(expected_sources))
        for email, (source, method, source_url, kind) in expected_sources.items():
            item = discovered[email]
            with self.subTest(email=email):
                self.assertEqual(item.source, source)
                self.assertEqual(item.discovery_method, method)
                self.assertEqual(item.source_url, source_url)
                self.assertEqual(item.found_on_kind, kind)
                self.assertTrue(item.context)
        for blocked in (
            "someone@gmail.com",
            "gdpr-badge@2x.webp",
            "external@other.org",
        ):
            self.assertNotIn(blocked, discovered)

        self.assertEqual(len(result.pdf_documents), 1)
        pdf = result.pdf_documents[0]
        self.assertIsNone(pdf.error)
        self.assertEqual(pdf.url, "https://acme.test/docs/careers.pdf")
        self.assertEqual(pdf.title, "Careers Brochure")
        self.assertEqual(pdf.page_count, 1)
        self.assertEqual(pdf.metadata.get("author"), "Acme People Team")
        self.assertIn("recruiting@acme.test", pdf.emails)
        self.assertIn("careers@acme.test", pdf.emails)
        self.assertNotIn("external@other.org", pdf.emails)
        self.assertIn("Acme Careers Brochure", pdf.text_excerpt)

        self.assertEqual(
            [snippet.kind for snippet in result.text_snippets],
            ["careers", "team"],
        )
        self.assertIn("remote-first team building email tools", result.team_text)
        self.assertIn("Meet the leadership team behind Acme.", result.team_text)
        self.assertIn("PAGE: Careers at Acme", result.team_text)
        self.assertIn("URL: https://acme.test/about", result.team_text)
        self.assertNotIn("hidden team noise", result.team_text)
        self.assertLessEqual(len(result.team_text), 15000)

    def test_crawl_falls_back_to_http_when_https_is_unavailable(self) -> None:
        domain = "fallback.test"
        https_url = f"https://{domain}/"
        http_url = f"http://{domain}/"
        home_html = (
            "<html><head><title>Fallback Home</title></head><body>"
            '<a href="mailto:fallback@fallback.test">Email us</a>'
            "<p>We still answer on plain HTTP.</p>"
            "</body></html>"
        )
        pages = {
            https_url: FetchedPage(
                requested_url=https_url,
                final_url=https_url,
                status_code=503,
                title="Unavailable",
                html="",
                text="",
            ),
            http_url: ok_page(http_url, home_html, "Fallback Home"),
        }
        fetcher = ScriptedFetcher(pages)
        client = make_client(lambda request: httpx.Response(404, content=b"missing"))
        crawler = DeepWebsiteCrawler(
            make_settings(crawl_max_pages=2),
            page_fetcher_factory=lambda: fetcher,
            http_client=client,
        )
        with client:
            result = crawler.crawl(domain)

        self.assertEqual(fetcher.requests[:2], [https_url, http_url])
        self.assertEqual(result.base_url, "http://fallback.test")
        self.assertEqual(len(result.pages), 1)
        self.assertEqual(result.pages[0].status_code, 200)
        self.assertEqual(result.emails, ["fallback@fallback.test"])
        self.assertEqual(result.errors, [])
        self.assertEqual(result.discovered_emails[0].source, EmailSource.WEBSITE_CRAWL)
        self.assertEqual(fetcher.close_calls, 1)

    def test_crawl_isolates_page_and_transport_errors(self) -> None:
        domain = "iso.test"
        home_html = (
            "<html><head><title>Iso Home</title></head><body>"
            '<a href="/careers">Careers</a>'
            "<p>Home: home@iso.test</p>"
            "</body></html>"
        )
        careers_html = (
            "<html><head><title>Iso Careers</title></head><body>"
            '<a href="mailto:resilient@iso.test">Email us</a>'
            "<p>We keep going even when other pages fail.</p>"
            "</body></html>"
        )
        pages = {
            "https://iso.test/": ok_page("https://iso.test/", home_html, "Iso Home"),
            "https://iso.test/careers": ok_page(
                "https://iso.test/careers", careers_html, "Iso Careers"
            ),
            "https://iso.test/team": RuntimeError("boom on team"),
            "https://iso.test/about": FetchedPage(
                requested_url="https://iso.test/about",
                final_url="https://iso.test/about",
                status_code=500,
                title="Server error",
                html="<html><body>error</body></html>",
                text="error",
            ),
            "https://iso.test/contact": FetchedPage(
                requested_url="https://iso.test/contact",
                final_url="https://iso.test/contact",
                status_code=None,
                error="Timeout 15000ms exceeded",
            ),
        }
        fetcher = ScriptedFetcher(pages)

        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("offline", request=request)

        client = make_client(handler)
        crawler = DeepWebsiteCrawler(
            make_settings(crawl_max_pages=5, crawl_max_pdfs=1),
            page_fetcher_factory=lambda: fetcher,
            http_client=client,
        )
        with client:
            result = crawler.crawl(domain)

        self.assertEqual(result.errors and True, True)
        errors = "\n".join(result.errors)
        self.assertIn("robots.txt fetch failed", errors)
        self.assertIn("Sitemap fetch failed", errors)
        self.assertIn("boom on team", errors)
        self.assertIn("HTTP 500", errors)
        self.assertIn("Timeout 15000ms exceeded", errors)
        self.assertNotIn("asyncio", errors.lower())

        self.assertIn("home@iso.test", result.emails)
        self.assertIn("resilient@iso.test", result.emails)
        self.assertTrue(any(page.url == "https://iso.test/careers" for page in result.pages))
        self.assertIn("We keep going even when other pages fail.", result.team_text)
        self.assertEqual(fetcher.close_calls, 1)

    def test_crawl_handles_unavailable_renderer_and_invalid_scope(self) -> None:
        fetcher = ScriptedFetcher(is_available=False)
        client = make_client(lambda request: httpx.Response(404))
        crawler = DeepWebsiteCrawler(
            make_settings(),
            page_fetcher_factory=lambda: fetcher,
            http_client=client,
        )
        with client:
            unavailable = crawler.crawl("unavailable.test")
        self.assertEqual(unavailable.pages, [])
        self.assertEqual(unavailable.emails, [])
        self.assertTrue(
            any("Page renderer is unavailable" in error for error in unavailable.errors)
        )
        self.assertEqual(fetcher.start_calls, 1)
        self.assertEqual(fetcher.close_calls, 1)

        with self.assertRaises(ValueError):
            crawler.crawl("other.test", root_domain="acme.test")


class OsintOfflineSourceTests(unittest.TestCase):
    """Deterministic OSINT tests for parsers, Wayback, crt.sh, and GitHub."""

    def test_build_dork_queries(self) -> None:
        queries = build_dork_queries("acme.test", "Acme Corp")
        self.assertEqual(
            [query.kind for query in queries], ["email", "linkedin", "careers"]
        )
        self.assertEqual(
            [query.query for query in queries],
            [
                '"@acme.test" -site:acme.test',
                'site:linkedin.com/in "Acme Corp"',
                '"acme.test" ("careers" OR "hiring" OR "hr@" OR "jobs@")',
            ],
        )
        derived = build_dork_queries("acme-labs.test")
        self.assertEqual(
            derived[1].query, 'site:linkedin.com/in "Acme Labs"'
        )

    def test_parse_duckduckgo_results(self) -> None:
        encoded_target = "https://acme.test/careers#openings"
        html = (
            '<div class="results">'
            '<div class="result">'
            '<a class="result__a" href="//duckduckgo.com/l/?uddg='
            + quote(encoded_target, safe="")
            + '">Careers at Acme</a>'
            '<div class="result__snippet">Email jobs@acme.test to apply</div>'
            "</div>"
            '<div class="result">'
            '<a class="result-link" href="https://www.google.com/search?q=x">'
            "Search engine link</a></div>"
            '<div class="result">'
            '<a class="result-link" href="//duckduckgo.com/y.js?ad=1">Ad</a>'
            "</div>"
            '<div class="result">'
            '<a class="result-link" href="https://acme.test/about">About Acme</a>'
            '<div class="result-snippet">Meet the team.</div>'
            "</div>"
            '<div class="result">'
            '<a class="result-link" href="https://acme.test/about#top">'
            "About duplicate</a>"
            "</div>"
            "</div>"
        )
        hits = parse_duckduckgo_results(html)
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0].url, "https://acme.test/careers")
        self.assertEqual(hits[0].title, "Careers at Acme")
        self.assertEqual(hits[0].snippet, "Email jobs@acme.test to apply")
        self.assertEqual(hits[1].url, "https://acme.test/about")
        self.assertEqual(hits[1].title, "About Acme")
        self.assertEqual(hits[1].snippet, "Meet the team.")
        self.assertEqual(parse_duckduckgo_results(""), [])

    def test_parse_google_results(self) -> None:
        html = google_html(
            [
                ("https://acme.test/about#top", "About Acme", "support@acme.test"),
                ("https://acme.test/about", "About duplicate", "dup"),
                (
                    "https://www.google.com/search?q=internal",
                    "Internal Google link",
                    "ignored",
                ),
            ]
        )
        html = html.replace(
            "</body>",
            '<div class="g"><a href="https://acme.test/team"><h3>Our Team</h3></a>'
            '<div class="VwiC3b">Meet the team.</div></div></body>',
        )
        hits = parse_google_results(html)
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0].url, "https://acme.test/about")
        self.assertEqual(hits[0].title, "About Acme")
        self.assertEqual(hits[0].snippet, "support@acme.test")
        self.assertEqual(hits[1].url, "https://acme.test/team")
        self.assertEqual(hits[1].title, "Our Team")
        self.assertEqual(hits[1].snippet, "Meet the team.")
        self.assertEqual(parse_google_results(""), [])

    def test_wayback_ranks_fetches_snapshots_and_extracts_emails(self) -> None:
        cdx_rows = [
            ["timestamp", "original"],
            ["20240101000000", "https://acme.test/careers"],
            ["20230101000000", "https://acme.test/contact"],
            ["20220101000000", "https://acme.test/about"],
            ["20200101000000", "https://acme.test/pricing"],
            ["20240102000000", "https://external.test/careers"],
            ["20240103000000", "ftp://acme.test/careers"],
            ["20240104000000", "https://acme.test/careers#dup"],
        ]
        recorded: list[httpx.Request] = []
        archive_urls: list[str] = []
        careers_html = (
            "<html><body>"
            '<a href="mailto:careers@acme.test">Email careers</a>'
            "<p>Or contact talent@acme.test. Ignore other@external.org.</p>"
            "</body></html>"
        )
        about_html = (
            "<html><body><p>Support: support@acme.test</p></body></html>"
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/cdx/search/cdx":
                return httpx.Response(200, json=cdx_rows)
            if request.url.path.startswith("/web/"):
                archive_urls.append(str(request.url))
                if str(request.url).endswith("/careers"):
                    return httpx.Response(200, text=careers_html)
                if str(request.url).endswith("/about"):
                    return httpx.Response(200, text=about_html)
                return httpx.Response(404, text="missing snapshot")
            return httpx.Response(404, text="not found")

        client = make_client(handler, recorded)
        service = OsintService(
            make_settings(osint_wayback_snapshot_limit=2),
            http_client=client,
        )
        with client:
            result = service.check_wayback("acme.test")

        self.assertEqual(result.errors, [])
        self.assertEqual(result.cdx_rows_found, 4)
        self.assertEqual(len(result.snapshots), 2)
        self.assertEqual(
            [snapshot.original_url for snapshot in result.snapshots],
            ["https://acme.test/careers", "https://acme.test/about"],
        )
        self.assertEqual(
            archive_urls,
            [
                "https://web.archive.org/web/20240101000000id_/https://acme.test/careers",
                "https://web.archive.org/web/20220101000000id_/https://acme.test/about",
            ],
        )
        self.assertEqual(
            result.snapshots[0].emails, ["talent@acme.test", "careers@acme.test"]
        )
        self.assertEqual(result.snapshots[1].emails, ["support@acme.test"])
        self.assertEqual(
            result.emails,
            ["talent@acme.test", "careers@acme.test", "support@acme.test"],
        )
        methods = {
            item.email: (item.discovery_method, item.found_on_kind, item.source_url)
            for item in result.discovered_emails
        }
        self.assertEqual(
            methods,
            {
                "talent@acme.test": (
                    "wayback_text",
                    "careers",
                    "https://acme.test/careers",
                ),
                "careers@acme.test": (
                    "wayback_mailto",
                    "careers",
                    "https://acme.test/careers",
                ),
                "support@acme.test": (
                    "wayback_text",
                    "team",
                    "https://acme.test/about",
                ),
            },
        )
        self.assertTrue(
            all(
                item.source == EmailSource.WAYBACK_MACHINE
                for item in result.discovered_emails
            )
        )
        cdx_request = recorded[0]
        self.assertEqual(cdx_request.url.host, "web.archive.org")
        self.assertEqual(cdx_request.url.params.get("url"), "*.acme.test/*")
        self.assertEqual(cdx_request.url.params.get("output"), "json")
        self.assertEqual(cdx_request.url.params.get("collapse"), "urlkey")
        filters = cdx_request.url.params.get_list("filter")
        self.assertIn("statuscode:200", filters)
        self.assertIn("mimetype:text/html", filters)
        self.assertTrue(any("careers?" in value for value in filters))

    def test_wayback_handles_http_and_json_failures(self) -> None:
        client = make_client(
            lambda request: httpx.Response(503, text="upstream unavailable")
        )
        service = OsintService(make_settings(), http_client=client)
        with client:
            result = service.check_wayback("acme.test")
        self.assertEqual(result.errors, ["Wayback CDX returned HTTP 503."])
        self.assertEqual(result.snapshots, [])
        self.assertEqual(result.emails, [])

        client = make_client(lambda request: httpx.Response(200, text="<html>oops</html>"))
        service = OsintService(make_settings(), http_client=client)
        with client:
            invalid = service.check_wayback("acme.test")
        self.assertEqual(len(invalid.errors), 1)
        self.assertTrue(invalid.errors[0].startswith("Wayback CDX returned invalid JSON"))

    def test_crt_sh_retries_then_returns_hr_subdomains(self) -> None:
        payload = [
            {
                "common_name": "acme.test",
                "name_value": "acme.test\n*.acme.test\ncareers.acme.test",
            },
            {
                "common_name": "hr.acme.test",
                "name_value": "hr.acme.test\njobs.acme.test\n*",
            },
            {
                "common_name": "api.acme.test",
                "name_value": "api.acme.test\njobs-ops.acme.test",
            },
            {
                "common_name": "other.example",
                "name_value": "other.example\nmail.acme.test",
            },
        ]
        calls: list[httpx.Request] = []
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            if len(calls) == 1:
                return httpx.Response(502, text="bad gateway")
            return httpx.Response(200, json=payload)

        client = make_client(handler)
        service = OsintService(
            make_settings(), http_client=client, sleep_fn=sleeps.append
        )
        with client:
            result = service.enumerate_subdomains("acme.test")

        self.assertEqual(result.errors, [])
        self.assertEqual(len(calls), 2)
        self.assertEqual(sleeps, [CRT_SH_RETRY_DELAY_SECONDS])
        self.assertEqual(calls[0].url.host, "crt.sh")
        self.assertEqual(calls[0].url.params.get("q"), "%.acme.test")
        self.assertEqual(calls[0].url.params.get("output"), "json")
        self.assertEqual(result.certificates_seen, 4)
        self.assertEqual(
            result.subdomains,
            [
                "api.acme.test",
                "careers.acme.test",
                "hr.acme.test",
                "jobs-ops.acme.test",
                "jobs.acme.test",
                "mail.acme.test",
            ],
        )
        self.assertEqual(
            result.hr_subdomains,
            [
                "careers.acme.test",
                "hr.acme.test",
                "jobs-ops.acme.test",
                "jobs.acme.test",
            ],
        )
        self.assertEqual(
            result.extra_urls,
            [
                "https://careers.acme.test/",
                "https://hr.acme.test/",
                "https://jobs-ops.acme.test/",
                "https://jobs.acme.test/",
            ],
        )

    def test_crt_sh_failure_modes_are_graceful(self) -> None:
        calls: list[httpx.Request] = []
        sleeps: list[float] = []

        def always_502(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            return httpx.Response(502, text="bad gateway")

        client = make_client(always_502)
        service = OsintService(
            make_settings(), http_client=client, sleep_fn=sleeps.append
        )
        with client:
            failed = service.enumerate_subdomains("acme.test")
        self.assertEqual(len(calls), 2)
        self.assertEqual(sleeps, [CRT_SH_RETRY_DELAY_SECONDS])
        self.assertEqual(failed.errors, ["crt.sh returned HTTP 502."])
        self.assertEqual(failed.subdomains, [])

        calls.clear()
        sleeps.clear()
        client = make_client(
            lambda request: httpx.Response(400, text="bad request")
        )
        service = OsintService(
            make_settings(), http_client=client, sleep_fn=sleeps.append
        )
        with client:
            bad_request = service.enumerate_subdomains("acme.test")
        self.assertEqual(bad_request.errors, ["crt.sh returned HTTP 400."])
        self.assertEqual(sleeps, [])

    def test_github_anonymous_search_merges_commits_and_issues(self) -> None:
        recorded: list[httpx.Request] = []
        commit_items = [
            {
                "html_url": "https://github.com/acme/site/commit/abc123",
                "repository": {
                    "full_name": "acme/site",
                    "html_url": "https://github.com/acme/site",
                },
                "commit": {
                    "message": "Fix careers page contact bob@acme.test",
                    "author": {"email": "alice@acme.test"},
                    "committer": {"email": "carol@sub.acme.test"},
                },
            },
            {
                "html_url": "https://github.com/acme/site/commit/def456",
                "repository": {"full_name": "acme/site"},
                "commit": {
                    "message": "Outside: external@gmail.com",
                    "author": {"email": "external@gmail.com"},
                },
            },
            "not-a-dict",
        ]
        issue_items = [
            {
                "title": "Hiring",
                "body": "Reach hr@acme.test or sales@acme.test",
                "html_url": "https://github.com/acme/site/issues/1",
                "repository_url": "https://api.github.com/repos/acme/site",
            }
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/search/commits":
                return httpx.Response(200, json={"items": commit_items})
            if request.url.path == "/search/issues":
                return httpx.Response(200, json={"items": issue_items})
            if request.url.path == "/search/code":
                return httpx.Response(200, json={"items": []})
            return httpx.Response(404, json={"message": "not found"})

        client = make_client(handler, recorded)
        service = OsintService(make_settings(github_token=None), http_client=client)
        with client:
            result = service.search_github("acme.test")

        self.assertEqual(result.errors, [])
        self.assertFalse(result.rate_limited)
        self.assertTrue(result.code_search_skipped)
        self.assertEqual(result.code_files_fetched, 0)
        self.assertEqual(result.commit_items_seen, 3)
        self.assertEqual(result.issue_items_seen, 1)
        self.assertEqual(
            [request.url.path for request in recorded],
            ["/search/commits", "/search/issues"],
        )
        for request in recorded:
            self.assertEqual(request.url.host, "api.github.com")
            self.assertEqual(request.url.params.get("q"), '"@acme.test"')
            self.assertEqual(request.url.params.get("per_page"), "30")
            self.assertIsNone(request.headers.get("authorization"))
        self.assertEqual(
            result.emails,
            [
                "alice@acme.test",
                "carol@sub.acme.test",
                "bob@acme.test",
                "hr@acme.test",
                "sales@acme.test",
            ],
        )
        by_email = {item.email: item for item in result.discovered_emails}
        for email in ("alice@acme.test", "carol@sub.acme.test", "bob@acme.test"):
            self.assertEqual(by_email[email].discovery_method, "github_commit")
            self.assertEqual(by_email[email].found_on_kind, "github_commit")
            self.assertEqual(
                by_email[email].source_url,
                "https://github.com/acme/site/commit/abc123",
            )
            self.assertEqual(by_email[email].page_title, "acme/site")
        for email in ("hr@acme.test", "sales@acme.test"):
            self.assertEqual(by_email[email].discovery_method, "github_issue")
            self.assertEqual(by_email[email].found_on_kind, "github_issue")
            self.assertEqual(
                by_email[email].source_url,
                "https://github.com/acme/site/issues/1",
            )
        self.assertTrue(
            all(
                item.source == EmailSource.GITHUB_OSINT
                for item in result.discovered_emails
            )
        )

    def test_github_code_search_runs_only_with_token(self) -> None:
        recorded: list[httpx.Request] = []
        settings = make_settings(github_token="test-token-123")
        self.assertEqual(settings.github_token_value, "test-token-123")

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path in {"/search/commits", "/search/issues"}:
                return httpx.Response(200, json={"items": []})
            if request.url.path == "/search/code":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "name": "config.py",
                                "path": "src/config.py",
                                "html_url": "https://github.com/acme/site/blob/main/src/config.py",
                                "repository": {"full_name": "acme/site"},
                            }
                        ]
                    },
                )
            if request.url.host == "raw.githubusercontent.com":
                return httpx.Response(200, text="support@acme.test\n")
            return httpx.Response(404, json={"message": "not found"})

        client = make_client(handler, recorded)
        service = OsintService(settings, http_client=client)
        with client:
            result = service.search_github("acme.test")

        self.assertEqual(result.errors, [])
        self.assertFalse(result.code_search_skipped)
        self.assertFalse(result.rate_limited)
        self.assertEqual(result.code_files_fetched, 1)
        self.assertEqual(result.emails, ["support@acme.test"])
        candidate = result.discovered_emails[0]
        self.assertEqual(candidate.discovery_method, "github_code")
        self.assertEqual(candidate.found_on_kind, "github_code")
        self.assertEqual(
            candidate.source_url,
            "https://github.com/acme/site/blob/main/src/config.py",
        )
        paths = [request.url.path for request in recorded]
        self.assertEqual(
            paths,
            [
                "/search/commits",
                "/search/issues",
                "/search/code",
                "/acme/site/HEAD/src/config.py",
            ],
        )
        for request in recorded:
            self.assertEqual(
                request.headers.get("authorization"), "Bearer test-token-123"
            )
        code_request = recorded[2]
        self.assertEqual(code_request.url.params.get("q"), '"@acme.test"')
        self.assertEqual(code_request.url.params.get("per_page"), "5")

    def test_github_rate_limit_disables_remaining_searches(self) -> None:
        recorded: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/search/commits":
                return httpx.Response(
                    403,
                    json={"message": "API rate limit exceeded"},
                    headers={
                        "x-ratelimit-remaining": "0",
                        "x-ratelimit-reset": "1700000000",
                    },
                )
            return httpx.Response(200, json={"items": []})

        client = make_client(handler, recorded)
        service = OsintService(
            make_settings(github_token="test-token-123"), http_client=client
        )
        with client:
            result = service.search_github("acme.test")

        self.assertTrue(result.rate_limited)
        self.assertEqual([request.url.path for request in recorded], ["/search/commits"])
        self.assertEqual(result.emails, [])
        self.assertEqual(result.commit_items_seen, 0)
        self.assertEqual(result.issue_items_seen, 0)
        self.assertEqual(result.code_files_fetched, 0)
        self.assertTrue(result.code_search_skipped)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("GitHub rate limit reached during /search/commits (HTTP 403).", result.errors[0])
        self.assertIn("Reset epoch: 1700000000.", result.errors[0])

    def test_github_non_rate_limit_error_continues_to_issues(self) -> None:
        recorded: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/search/commits":
                return httpx.Response(
                    403,
                    text="Forbidden",
                    headers={"x-ratelimit-remaining": "10"},
                )
            if request.url.path == "/search/issues":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "title": "Contact",
                                "body": "hr@acme.test",
                                "html_url": "https://github.com/acme/site/issues/2",
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"items": []})

        client = make_client(handler, recorded)
        service = OsintService(make_settings(github_token=None), http_client=client)
        with client:
            result = service.search_github("acme.test")

        self.assertFalse(result.rate_limited)
        self.assertEqual(result.emails, ["hr@acme.test"])
        self.assertEqual([request.url.path for request in recorded], ["/search/commits", "/search/issues"])
        self.assertEqual(len(result.errors), 1)
        self.assertIn("returned HTTP 403: Forbidden", result.errors[0])


class OsintOfflineDorkingTests(unittest.TestCase):
    """Deterministic tests for controlled dorking, delays, and isolation."""

    def test_controlled_dorking_success_extracts_snippets_pages_and_pdf(
        self,
    ) -> None:
        domain = "acme.test"
        recorded: list[httpx.Request] = []
        pdf_bytes = build_pdf(
            [
                "Hiring Brochure",
                "Questions? Email pdf.hr@acme.test",
            ],
            title="Hiring Brochure",
        )
        careers_html = (
            "<html><body><h1>Careers</h1>"
            '<a href="mailto:talent@acme.test">Email talent</a>'
            "<p>Join our team.</p></body></html>"
        )

        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host in {"html.duckduckgo.com", "lite.duckduckgo.com"}:
                query = request.url.params.get("q") or ""
                if '"@acme.test"' in query:
                    return httpx.Response(
                        200,
                        text=ddg_html(
                            [
                                (
                                    "https://acme.test/careers",
                                    "Acme Careers",
                                    "Email jobs@acme.test to apply",
                                ),
                                (
                                    "https://www.linkedin.com/in/alice-acme",
                                    "Alice - Acme",
                                    "Contact alice@acme.test or DM",
                                ),
                                (
                                    "https://directory.example/acme",
                                    "Acme Directory",
                                    "Company profile",
                                ),
                            ]
                        ),
                    )
                if "linkedin.com/in" in query:
                    return httpx.Response(
                        200,
                        text=ddg_html(
                            [
                                (
                                    "https://www.linkedin.com/in/bob-acme",
                                    "Bob - Acme",
                                    "bob@acme.test",
                                )
                            ]
                        ),
                    )
                return httpx.Response(
                    200,
                    text=ddg_html(
                        [
                            (
                                "https://acme.test/docs/hiring.pdf",
                                "Hiring PDF",
                                "Download the hiring brochure",
                            ),
                            (
                                "https://acme.test/contact",
                                "Contact Acme",
                                "Reach sales@acme.test",
                            ),
                        ]
                    ),
                )
            if request.url.path == "/docs/hiring.pdf":
                return httpx.Response(
                    200,
                    content=pdf_bytes,
                    headers={"content-type": "application/pdf"},
                )
            if request.url.path == "/careers":
                return httpx.Response(200, text=careers_html)
            return httpx.Response(404, text="not found")

        def google_handler(url: str, timeout_ms: int) -> FetchedPage:
            query = (parse_qs(urlsplit(url).query).get("q") or [""])[0]
            if '"@acme.test"' in query:
                page_html = google_html(
                    [
                        (
                            "https://acme.test/about",
                            "About Acme",
                            "Team: support@acme.test",
                        )
                    ]
                )
            elif "linkedin.com/in" in query:
                page_html = google_html(
                    [
                        (
                            "https://www.linkedin.com/in/carol-acme",
                            "Carol - Acme",
                            "carol@acme.test",
                        )
                    ]
                )
            else:
                page_html = google_html(
                    [
                        (
                            "https://acme.test/press",
                            "Press Acme",
                            "press@acme.test",
                        )
                    ]
                )
            return ok_page(url, page_html, "Google Search")

        fetcher = ScriptedFetcher(handler=google_handler)
        client = make_client(handler, recorded)
        sleeps: list[float] = []
        settings = make_settings(
            osint_dork_result_fetch_limit=2,
            dork_min_delay_seconds=1.0,
            dork_max_delay_seconds=2.0,
            osint_timeout_seconds=5.0,
        )
        service = OsintService(
            settings,
            http_client=client,
            page_fetcher_factory=lambda: fetcher,
            sleep_fn=sleeps.append,
            random_source=random.Random(7),
        )
        with client:
            report = service.controlled_dorking(domain, company_name="Acme Corp")

        self.assertEqual(report.errors, [])
        self.assertEqual(report.disabled_engines, {})
        self.assertEqual(report.search_requests, 6)
        self.assertEqual(report.fetched_results, 2)
        self.assertEqual(len(report.results), 9)
        self.assertEqual(fetcher.start_calls, 1)
        self.assertEqual(fetcher.close_calls, 1)
        self.assertEqual(fetcher.timeouts, [20000, 20000, 20000])
        self.assertEqual(len(fetcher.requests), 3)
        self.assertTrue(
            all(
                url.startswith("https://www.google.com/search?")
                for url in fetcher.requests
            )
        )

        expected_rng = random.Random(7)
        expected_delays = [expected_rng.uniform(1.0, 2.0) for _ in range(7)]
        self.assertEqual(len(report.delays_seconds), 7)
        self.assertEqual(len(sleeps), 7)
        for actual, slept, expected in zip(
            report.delays_seconds, sleeps, expected_delays
        ):
            self.assertAlmostEqual(actual, expected)
            self.assertAlmostEqual(slept, expected)

        self.assertEqual(
            report.emails,
            [
                "jobs@acme.test",
                "alice@acme.test",
                "support@acme.test",
                "bob@acme.test",
                "carol@acme.test",
                "sales@acme.test",
                "press@acme.test",
                "pdf.hr@acme.test",
                "talent@acme.test",
            ],
        )
        self.assertEqual(len(report.emails), len(set(report.emails)))
        self.assertTrue(
            all(
                item.source == EmailSource.SEARCH_DORK
                for item in report.discovered_emails
            )
        )
        by_email = {item.email: item for item in report.discovered_emails}
        self.assertEqual(by_email["jobs@acme.test"].discovery_method, "dork_snippet")
        self.assertEqual(by_email["support@acme.test"].discovery_method, "dork_snippet")
        self.assertEqual(by_email["pdf.hr@acme.test"].discovery_method, "dork_pdf")
        self.assertEqual(by_email["pdf.hr@acme.test"].found_on_kind, "dork_pdf")
        self.assertEqual(
            by_email["pdf.hr@acme.test"].source_url,
            "https://acme.test/docs/hiring.pdf",
        )
        self.assertEqual(by_email["talent@acme.test"].discovery_method, "dork_page")
        self.assertEqual(by_email["talent@acme.test"].found_on_kind, "dork_page")
        self.assertEqual(
            by_email["talent@acme.test"].source_url,
            "https://acme.test/careers",
        )

        results_by_url = {item.url: item for item in report.results}
        careers = results_by_url["https://acme.test/careers"]
        self.assertEqual(careers.engine, "duckduckgo")
        self.assertEqual(careers.dork_kind, "email")
        self.assertEqual(careers.title, "Acme Careers")
        self.assertEqual(careers.snippet, "Email jobs@acme.test to apply")
        self.assertTrue(careers.fetched)
        self.assertFalse(careers.is_pdf)
        self.assertEqual(careers.emails, ["jobs@acme.test", "talent@acme.test"])
        self.assertIsNone(careers.error)

        hiring_pdf = results_by_url["https://acme.test/docs/hiring.pdf"]
        self.assertEqual(hiring_pdf.engine, "duckduckgo")
        self.assertEqual(hiring_pdf.dork_kind, "careers")
        self.assertTrue(hiring_pdf.fetched)
        self.assertTrue(hiring_pdf.is_pdf)
        self.assertEqual(hiring_pdf.emails, ["pdf.hr@acme.test"])
        self.assertIsNone(hiring_pdf.error)

        about = results_by_url["https://acme.test/about"]
        self.assertEqual(about.engine, "google")
        self.assertEqual(about.dork_kind, "email")
        self.assertEqual(about.emails, ["support@acme.test"])
        self.assertFalse(about.fetched)

        fetched_urls = [
            str(request.url) for request in recorded if request.url.host == "acme.test"
        ]
        self.assertEqual(
            fetched_urls,
            ["https://acme.test/docs/hiring.pdf", "https://acme.test/careers"],
        )
        self.assertEqual(
            sum(1 for item in report.results if item.fetched),
            2,
        )

        self.assertEqual(
            [snippet.url for snippet in report.linkedin_snippets],
            [
                "https://www.linkedin.com/in/alice-acme",
                "https://www.linkedin.com/in/bob-acme",
                "https://www.linkedin.com/in/carol-acme",
            ],
        )
        self.assertTrue(
            all(snippet.kind == "linkedin" for snippet in report.linkedin_snippets)
        )
        self.assertIn("alice@acme.test", report.linkedin_snippets[0].text)
        self.assertIn("bob@acme.test", report.linkedin_snippets[1].text)
        self.assertIn("carol@acme.test", report.linkedin_snippets[2].text)

    def test_dorking_disables_blocked_engines_and_keeps_delay_gate(self) -> None:
        recorded: list[httpx.Request] = []
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                202,
                text="Unfortunately, bots use DuckDuckGo too. Please try again later.",
            )

        def blocked_google(url: str, timeout_ms: int) -> FetchedPage:
            html = google_blocked_html("Sorry")
            return FetchedPage(
                requested_url=url,
                final_url=url,
                status_code=429,
                title="Sorry",
                html=html,
                text=extract_clean_page_text(html),
            )

        fetcher = ScriptedFetcher(handler=blocked_google)
        client = make_client(handler, recorded)
        settings = make_settings(
            osint_dork_result_fetch_limit=0,
            dork_min_delay_seconds=0.5,
            dork_max_delay_seconds=0.5,
        )
        service = OsintService(
            settings,
            http_client=client,
            page_fetcher_factory=lambda: fetcher,
            sleep_fn=sleeps.append,
        )
        with client:
            report = service.controlled_dorking("acme.test", company_name="Acme")

        self.assertEqual(report.results, [])
        self.assertEqual(report.emails, [])
        self.assertEqual(report.search_requests, 2)
        self.assertEqual(report.fetched_results, 0)
        self.assertEqual(len(recorded), 1)
        self.assertEqual(len(fetcher.requests), 1)
        self.assertEqual(fetcher.start_calls, 1)
        self.assertEqual(fetcher.close_calls, 1)
        self.assertEqual(report.delays_seconds, [0.5])
        self.assertEqual(sleeps, [0.5])
        self.assertEqual(
            set(report.disabled_engines), {"duckduckgo", "google"}
        )
        self.assertIn("HTTP 202", report.disabled_engines["duckduckgo"])
        self.assertIn("HTTP 429", report.disabled_engines["google"])
        self.assertEqual(
            report.errors,
            [
                "DuckDuckGo blocked automated requests (HTTP 202).",
                "Google blocked automated requests (HTTP 429).",
            ],
        )
        self.assertEqual(len(report.queries), 3)

    def test_dorking_uses_ddg_lite_fallback_and_isolates_google_startup(
        self,
    ) -> None:
        recorded: list[httpx.Request] = []
        sleeps: list[float] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "html.duckduckgo.com":
                return httpx.Response(500, text="temporary error")
            if request.url.host == "lite.duckduckgo.com":
                return httpx.Response(
                    200,
                    text=ddg_html(
                        [
                            (
                                "https://acme.test/about",
                                "About Acme",
                                "support@acme.test",
                            )
                        ]
                    ),
                )
            return httpx.Response(404, text="not found")

        fetcher = ScriptedFetcher(start_error=RuntimeError("browser missing"))
        client = make_client(handler, recorded)
        settings = make_settings(
            osint_dork_result_fetch_limit=0,
            dork_min_delay_seconds=0.5,
            dork_max_delay_seconds=0.5,
        )
        service = OsintService(
            settings,
            http_client=client,
            page_fetcher_factory=lambda: fetcher,
            sleep_fn=sleeps.append,
        )
        with client:
            report = service.controlled_dorking("acme.test")

        self.assertEqual(len(recorded), 6)
        self.assertEqual(
            [request.url.host for request in recorded],
            [
                "html.duckduckgo.com",
                "lite.duckduckgo.com",
                "html.duckduckgo.com",
                "lite.duckduckgo.com",
                "html.duckduckgo.com",
                "lite.duckduckgo.com",
            ],
        )
        self.assertEqual(fetcher.start_calls, 1)
        self.assertEqual(fetcher.requests, [])
        self.assertEqual(fetcher.close_calls, 1)
        self.assertEqual(report.search_requests, 6)
        self.assertEqual(report.delays_seconds, [0.5, 0.5, 0.5, 0.5, 0.5])
        self.assertEqual(sleeps, [0.5, 0.5, 0.5, 0.5, 0.5])
        self.assertEqual(len(report.results), 3)
        self.assertEqual(report.emails, ["support@acme.test"])
        self.assertEqual(set(report.disabled_engines), {"google"})
        self.assertIn("browser missing", report.disabled_engines["google"])
        self.assertEqual(
            report.errors,
            [
                "Google search skipped: page renderer startup failed: "
                "RuntimeError: browser missing"
            ],
        )


class OsintCollectOfflineTests(unittest.TestCase):
    """Integration test for OsintService.collect aggregation and isolation."""

    def test_collect_merges_sources_dedupes_by_priority_and_survives_blocks(
        self,
    ) -> None:
        recorded: list[httpx.Request] = []
        cdx_rows = [
            ["timestamp", "original"],
            ["20240101000000", "https://acme.test/careers"],
        ]
        wayback_html = (
            "<html><body>"
            '<a href="mailto:careers@wayback.acme.test">Email</a>'
            "<p>Also github@acme.test</p>"
            "</body></html>"
        )
        crt_payload = [
            {
                "common_name": "careers.acme.test",
                "name_value": "careers.acme.test\napi.acme.test\nacme.test",
            }
        ]
        commit_payload = {
            "items": [
                {
                    "html_url": "https://github.com/acme/site/commit/abc123",
                    "repository": {"full_name": "acme/site"},
                    "commit": {
                        "message": "contact github@acme.test",
                        "author": {"email": "github@acme.test"},
                    },
                }
            ]
        }

        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host == "web.archive.org":
                if request.url.path == "/cdx/search/cdx":
                    return httpx.Response(200, json=cdx_rows)
                if request.url.path.startswith("/web/"):
                    return httpx.Response(200, text=wayback_html)
                return httpx.Response(404, text="not found")
            if host == "crt.sh":
                return httpx.Response(200, json=crt_payload)
            if host == "api.github.com":
                if request.url.path == "/search/commits":
                    return httpx.Response(200, json=commit_payload)
                if request.url.path == "/search/issues":
                    return httpx.Response(200, json={"items": []})
                return httpx.Response(404, json={"message": "not found"})
            if host in {"html.duckduckgo.com", "lite.duckduckgo.com"}:
                return httpx.Response(202, text="blocked")
            return httpx.Response(404, text="not found")

        def google_blocked(url: str, timeout_ms: int) -> FetchedPage:
            html = google_blocked_html("Sorry")
            return FetchedPage(
                requested_url=url,
                final_url=url,
                status_code=429,
                title="Sorry",
                html=html,
                text=extract_clean_page_text(html),
            )

        fetcher = ScriptedFetcher(handler=google_blocked)
        client = make_client(handler, recorded)
        settings = make_settings(
            osint_wayback_snapshot_limit=1,
            osint_dork_result_fetch_limit=0,
            dork_min_delay_seconds=0.0,
            dork_max_delay_seconds=0.0,
            osint_timeout_seconds=5.0,
            github_token=None,
        )
        service = OsintService(
            settings,
            http_client=client,
            page_fetcher_factory=lambda: fetcher,
        )
        with client:
            report = service.collect("acme.test", company_name="Acme")

        self.assertEqual(report.domain, "acme.test")
        self.assertEqual(report.root_domain, "acme.test")
        self.assertEqual(report.company_name, "Acme")
        self.assertIsNotNone(report.wayback)
        self.assertIsNotNone(report.subdomains)
        self.assertIsNotNone(report.github)
        self.assertIsNotNone(report.dorking)
        self.assertEqual(report.emails, ["github@acme.test", "careers@wayback.acme.test"])
        self.assertEqual(len(report.emails), len(set(report.emails)))
        self.assertEqual(report.extra_urls, ["https://careers.acme.test/"])
        self.assertEqual(report.subdomains.subdomains, ["api.acme.test", "careers.acme.test"])
        self.assertEqual(report.wayback.cdx_rows_found, 1)
        self.assertEqual(report.github.commit_items_seen, 1)
        self.assertEqual(fetcher.start_calls, 1)
        self.assertEqual(fetcher.close_calls, 1)

        github_candidate = next(
            item for item in report.discovered_emails if item.email == "github@acme.test"
        )
        self.assertEqual(github_candidate.source, EmailSource.WAYBACK_MACHINE)
        self.assertEqual(github_candidate.discovery_method, "wayback_text")
        careers_candidate = next(
            item
            for item in report.discovered_emails
            if item.email == "careers@wayback.acme.test"
        )
        self.assertEqual(careers_candidate.source, EmailSource.WAYBACK_MACHINE)

        self.assertEqual(report.dorking.search_requests, 2)
        self.assertEqual(
            set(report.dorking.disabled_engines), {"duckduckgo", "google"}
        )
        self.assertEqual(
            report.errors,
            [
                "DuckDuckGo blocked automated requests (HTTP 202).",
                "Google blocked automated requests (HTTP 429).",
            ],
        )
        self.assertNotIn("asyncio", "\n".join(report.errors).lower())
        self.assertEqual(report.dorking.queries, build_dork_queries("acme.test", "Acme"))


@unittest.skipUnless(RUN_LIVE_TESTS, "live discovery checks skipped (--offline)")
class LiveDiscoveryTests(unittest.TestCase):
    """Real-domain checks through Playwright, HTTP, and OSINT endpoints."""

    def _live_settings(self, **overrides: Any) -> Settings:
        values: dict[str, Any] = {
            "crawl_page_timeout_ms": 15000,
            "crawl_max_pages": 5,
            "crawl_max_pdfs": 2,
            "crawl_pdf_max_mb": 5.0,
            "osint_timeout_seconds": 20.0,
            "osint_wayback_snapshot_limit": 2,
            "osint_dork_result_fetch_limit": 1,
            "dork_min_delay_seconds": 0.5,
            "dork_max_delay_seconds": 1.0,
            "github_token": None,
        }
        values.update(overrides)
        return Settings(_env_file=None, **values)

    def test_live_playwright_worker_fetches_real_careers_page(self) -> None:
        fetcher = PlaywrightPageFetcher()
        started = time.monotonic()
        try:
            fetcher.start()
            self.assertTrue(
                fetcher.available,
                "Playwright browser could not be launched on this machine.",
            )
            page = fetcher.fetch(f"https://{LIVE_DOMAIN}/careers", 20000)
            self.assertIsNone(page.error)
            self.assertEqual(page.status_code, 200)
            self.assertIn(LIVE_DOMAIN, page.final_url)
            self.assertGreater(len(page.html), 500)
            self.assertNotIn("asyncio", (page.error or "").lower())
            emails = extract_emails_from_html(
                page.html, LIVE_DOMAIN, page_url=page.final_url
            )
            self.assertTrue(
                emails,
                "Expected at least one careers email on the live careers page.",
            )
            elapsed = time.monotonic() - started
            print(
                f"  live Playwright fetch: HTTP {page.status_code}, "
                f"html={len(page.html)} chars, emails={[item.email for item in emails]}, "
                f"elapsed={elapsed:.2f}s"
            )
        finally:
            fetcher.close()

    def test_live_crawler_real_domain(self) -> None:
        settings = self._live_settings(crawl_max_pages=5)
        crawler = DeepWebsiteCrawler(settings)
        started = time.monotonic()
        result = crawler.crawl(LIVE_DOMAIN)
        elapsed = time.monotonic() - started
        errors_text = "\n".join(result.errors).lower()

        self.assertIn(
            result.base_url,
            {f"https://{LIVE_DOMAIN}", f"http://{LIVE_DOMAIN}"},
        )
        self.assertGreaterEqual(len(result.pages), 2)
        self.assertTrue(any(page.kind == "careers" for page in result.pages))
        self.assertTrue(any(page.kind == "team" for page in result.pages))
        self.assertNotIn("asyncio", errors_text)
        self.assertNotIn("event loop", errors_text)
        self.assertNotIn("sync api", errors_text)

        careers_emails = [
            item.email
            for item in result.discovered_emails
            if item.source == EmailSource.CAREERS_PAGE
        ]
        self.assertTrue(
            careers_emails,
            "Expected at least one email sourced from the live careers page.",
        )
        self.assertTrue(
            all(email.endswith(f"@{LIVE_DOMAIN}") for email in result.emails)
        )
        snippet_kinds = {snippet.kind for snippet in result.text_snippets}
        self.assertIn("careers", snippet_kinds)
        self.assertIn("team", snippet_kinds)
        self.assertIn("PAGE:", result.team_text)
        self.assertLessEqual(len(result.team_text), 15000)

        print(
            f"  live crawler: pages={[(page.kind, page.url) for page in result.pages]}, "
            f"emails={result.emails}, careers_emails={careers_emails}, "
            f"team_text={len(result.team_text)} chars, errors={result.errors}, "
            f"elapsed={elapsed:.2f}s"
        )

    def test_live_osint_real_domain(self) -> None:
        settings = self._live_settings()
        service = OsintService(settings)
        started = time.monotonic()
        report = service.collect(LIVE_DOMAIN, company_name=LIVE_COMPANY)
        elapsed = time.monotonic() - started
        errors_text = "\n".join(report.errors).lower()

        self.assertIsNotNone(report.wayback)
        self.assertIsNotNone(report.subdomains)
        self.assertIsNotNone(report.github)
        self.assertIsNotNone(report.dorking)
        self.assertEqual(report.domain, LIVE_DOMAIN)
        self.assertEqual(len(report.dorking.queries), 3)
        self.assertGreaterEqual(report.dorking.search_requests, 1)
        for message in report.dorking.disabled_engines.values():
            self.assertIn(message, report.errors)
        self.assertNotIn("asyncio", errors_text)
        self.assertNotIn("event loop", errors_text)
        self.assertNotIn("sync api", errors_text)

        source_counts = {
            source.value: sum(
                1 for item in report.discovered_emails if item.source == source
            )
            for source in (
                EmailSource.WAYBACK_MACHINE,
                EmailSource.GITHUB_OSINT,
                EmailSource.SEARCH_DORK,
            )
        }
        print(
            f"  live OSINT: emails={report.emails}, sources={source_counts}, "
            f"extra_urls={len(report.extra_urls)}, "
            f"wayback_rows={report.wayback.cdx_rows_found}, "
            f"subdomains={len(report.subdomains.subdomains)}, "
            f"github_commits={report.github.commit_items_seen}, "
            f"github_issues={report.github.issue_items_seen}, "
            f"dork_results={len(report.dorking.results)}, "
            f"dork_disabled={report.dorking.disabled_engines}, "
            f"errors={report.errors}, elapsed={elapsed:.2f}s"
        )
        if not report.emails:
            self.skipTest(
                "Live OSINT endpoints returned no emails in this run "
                f"(elapsed={elapsed:.2f}s): {report.errors}"
            )
        self.assertTrue(
            all(email.endswith(f"@{LIVE_DOMAIN}") for email in report.emails)
        )
        self.assertGreater(sum(source_counts.values()), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
