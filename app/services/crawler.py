"""Layer 1: Playwright deep crawling, decoding, and PDF extraction.

The crawler prefers an HTTPS origin, falls back to HTTP, discovers priority
careers/team/contact pages (plus robots.txt sitemap links), renders pages in
headless Chromium, decodes Cloudflare-protected and text-obfuscated addresses,
downloads up to the configured number of PDFs, and keeps clean page text for
the Gemini layer.

Playwright's synchronous API always runs inside a dedicated single worker
thread. That design avoids conflicts with FastAPI, Uvicorn, or any caller's
asyncio event loop on Windows.
"""

from __future__ import annotations

import asyncio
import gzip
import heapq
import io
import logging
import os
import re
import sys
import warnings
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup
from pypdf import PdfReader

from app.config import Settings, get_settings
from app.models import EmailSource, normalize_domain
from app.services.verifier import parse_email

logger = logging.getLogger(__name__)

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

PRIORITY_SEEDS: tuple[tuple[str, int], ...] = (
    ("careers", 1),
    ("jobs", 1),
    ("hiring", 1),
    ("join-us", 1),
    ("team", 2),
    ("about", 2),
    ("leadership", 2),
    ("people", 2),
    ("contact", 3),
    ("press", 3),
    ("blog", 3),
)

CAREER_PATH_KEYWORDS = (
    "career",
    "careers",
    "job",
    "jobs",
    "hiring",
    "join-us",
    "join-our-team",
    "work-with-us",
    "work-with",
    "open-positions",
    "open-roles",
    "positions",
    "recruitment",
    "recruiting",
    "vacancies",
    "vacancy",
    "apply",
)
TEAM_PATH_KEYWORDS = (
    "team",
    "our-team",
    "about",
    "about-us",
    "leadership",
    "leaders",
    "people",
    "management",
    "founders",
    "founder",
    "staff",
    "employees",
    "who-we-are",
)
CONTACT_PATH_KEYWORDS = ("contact", "contact-us", "contacts")
PRESS_PATH_KEYWORDS = ("press", "media", "news", "newsroom")
BLOG_PATH_KEYWORDS = ("blog", "author", "authors", "insights", "articles")

NON_HTML_SUFFIXES = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".bmp",
    ".avif",
    ".tif",
    ".tiff",
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".json",
    ".xml",
    ".txt",
    ".pdf",
    ".zip",
    ".rar",
    ".gz",
    ".tar",
    ".7z",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".mp4",
    ".webm",
    ".mov",
    ".avi",
    ".wav",
    ".ogg",
)

ASSET_TLD_BLOCKLIST = frozenset(
    {
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "svg",
        "ico",
        "bmp",
        "avif",
        "tif",
        "tiff",
        "css",
        "js",
        "mjs",
        "map",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "eot",
        "mp4",
        "mp3",
        "webm",
        "mov",
        "avi",
        "zip",
        "rar",
        "gz",
        "tar",
        "pdf",
    }
)

AI_TEXT_MAX_CHARS = 15000
TEXT_SNIPPET_MAX_CHARS = 6000
PDF_TEXT_EXCERPT_CHARS = 5000
MAX_PDF_TEXT_CHARS = 200000
MAX_PDF_PAGES = 100
MAX_SITEMAP_BYTES = 2_000_000
MAX_SITEMAP_URLS = 1500
SITEMAP_FETCH_LIMIT = 5
MAX_CONTEXT_CHARS = 220
MAX_PDF_EXTRACTIONS = 20
PLAYWRIGHT_BLOCKED_RESOURCES = frozenset({"image", "media", "font"})
CONSECUTIVE_FAILURE_LIMIT = 5

SOURCE_PRIORITY: dict[EmailSource, int] = {
    EmailSource.CAREERS_PAGE: 3,
    EmailSource.WEBSITE_CRAWL: 2,
    EmailSource.PDF_DOCUMENT: 1,
}

BROWSER_LAUNCH_ARGS = [
    "--disable-blink-features=AutomationControlled",
    "--disable-dev-shm-usage",
    "--no-first-run",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
]

_BROWSER_CACHE_DIRS = (
    ("chrome-win64", "chrome.exe"),
    ("chrome-win", "chrome.exe"),
    ("chrome-linux64", "chrome"),
    ("chrome-linux", "chrome"),
    ("chrome-mac-arm64", "Chromium.app", "Contents", "MacOS", "Chromium"),
    ("chrome-mac", "Chromium.app", "Contents", "MacOS", "Chromium"),
)


def _playwright_browsers_root() -> Path:
    override = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if override:
        return Path(override)
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            return Path(local_app_data) / "ms-playwright"
    return Path.home() / ".cache" / "ms-playwright"


def _chromium_executable_candidates() -> list[Path]:
    """Return locally installed Chromium executables as launch fallbacks.

    The pinned Playwright package may expect a newer Chromium build than the
    one already present on disk. Launching the newest installed build via
    ``executable_path`` keeps the crawler usable without a slow download.
    """
    candidates: list[Path] = []
    override = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH", "").strip()
    if override:
        override_path = Path(override)
        if override_path.is_file():
            candidates.append(override_path)
    root = _playwright_browsers_root()
    if not root.is_dir():
        return candidates
    directories = [
        entry
        for entry in root.iterdir()
        if entry.is_dir() and entry.name.startswith("chromium-")
    ]

    def revision_key(directory: Path) -> tuple[int, str]:
        suffix = directory.name.rsplit("-", 1)[-1]
        return (int(suffix) if suffix.isdigit() else -1, directory.name)

    for directory in sorted(directories, key=revision_key, reverse=True):
        for parts in _BROWSER_CACHE_DIRS:
            candidate = directory.joinpath(*parts)
            if candidate.is_file() and candidate not in candidates:
                candidates.append(candidate)
    return candidates


def _launch_chromium(playwright: Any, headless: bool) -> Any:
    """Launch bundled Chromium, falling back to an already installed build."""
    primary_error: Exception | None = None
    try:
        return playwright.chromium.launch(
            headless=headless, args=BROWSER_LAUNCH_ARGS
        )
    except Exception as exc:
        primary_error = exc
    fallback_error: Exception | None = None
    for executable in _chromium_executable_candidates():
        try:
            return playwright.chromium.launch(
                headless=headless,
                executable_path=str(executable),
                args=BROWSER_LAUNCH_ARGS,
            )
        except Exception as exc:
            fallback_error = exc
    message = clean_message(str(primary_error), 240)
    if fallback_error is not None:
        message += (
            " Fallback Chromium launch also failed: "
            + clean_message(str(fallback_error), 200)
        )
    raise RuntimeError(message)


STEALTH_INIT_SCRIPT = """
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
Object.defineProperty(navigator, 'plugins', { get: () => [1, 2, 3, 4, 5] });
window.chrome = window.chrome || { runtime: {} };
"""

_EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+)"
    r"(?![A-Za-z0-9\-])"
)

_OBFUSCATED_LOCAL = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~.\-]+"
_OBFUSCATED_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
_OBFUSCATED_TLD = r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9\-]{2,59})"
_BRACKET_AT = r"(?:\s*[\[\(\{]\s*at\s*[\]\)\}]\s*)"
_BRACKET_DOT = r"(?:\s*[\[\(\{]\s*dot\s*[\]\)\}]\s*)"
_WORD_AT = r"(?:\s+at\s+)"
_WORD_DOT = r"(?:\s+dot\s+)"

_OBFUSCATED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        rf"(?<![A-Za-z0-9._%+\-])(?P<local>{_OBFUSCATED_LOCAL})"
        rf"{_BRACKET_AT}"
        rf"(?P<domain>{_OBFUSCATED_LABEL}"
        rf"(?:(?:{_BRACKET_DOT}|\.){_OBFUSCATED_LABEL})*"
        rf"{_BRACKET_DOT}{_OBFUSCATED_TLD})(?![A-Za-z0-9\-])",
        re.IGNORECASE,
    ),
    re.compile(
        rf"(?<![A-Za-z0-9._%+\-])(?P<local>{_OBFUSCATED_LOCAL})"
        rf"{_WORD_AT}"
        rf"(?P<domain>{_OBFUSCATED_LABEL}"
        rf"(?:{_WORD_DOT}{_OBFUSCATED_LABEL})*"
        rf"{_WORD_DOT}{_OBFUSCATED_TLD})(?![A-Za-z0-9\-])",
        re.IGNORECASE,
    ),
)

_OBFUSCATED_DOT_RE = re.compile(
    r"\s*(?:[\[\(\{]\s*dot\s*[\]\)\}]\s*|\s+dot\s+)\s*",
    re.IGNORECASE,
)

_DIMENSION_LABEL_PATTERN = re.compile(r"^\d+x$", re.IGNORECASE)
_PDF_ATTR_PATTERN = re.compile(
    r"""(?:href|src)\s*=\s*["']([^"']+?\.pdf(?:\?[^"']*)?)["']""",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExtractedEmail:
    """One normalized email extracted from text, HTML, or a PDF."""

    email: str
    method: str
    context: str = ""


@dataclass(slots=True)
class DiscoveredEmail:
    """A discovered email candidate with provenance for later enrichment."""

    email: str
    source: EmailSource | str
    source_url: str | None = None
    discovery_method: str = ""
    context: str = ""
    page_title: str | None = None
    found_on_kind: str | None = None


@dataclass(slots=True)
class FetchedPage:
    """Result of rendering one URL in a browser or test fetcher."""

    requested_url: str
    final_url: str
    status_code: int | None
    title: str = ""
    html: str = ""
    text: str = ""
    error: str | None = None


@dataclass(slots=True)
class DownloadedDocument:
    """Bounded HTTP download result used for PDFs and OSINT result pages."""

    status_code: int | None
    content_type: str
    final_url: str
    content: bytes = b""
    encoding: str | None = None
    error: str | None = None


@dataclass(slots=True)
class CrawledPage:
    """Summary of one successfully crawled HTML page."""

    url: str
    final_url: str
    status_code: int | None
    title: str
    kind: str
    priority_tier: int
    emails: list[str] = field(default_factory=list)
    text_length: int = 0


@dataclass(slots=True)
class TextSnippet:
    """Clean team/about/leadership/careers text saved for the AI layer."""

    url: str
    kind: str
    title: str
    text: str


@dataclass(slots=True)
class PdfExtraction:
    """Metadata, excerpt, and emails extracted from one PDF document."""

    url: str
    title: str
    byte_size: int = 0
    page_count: int = 0
    metadata: dict[str, str] = field(default_factory=dict)
    emails: list[str] = field(default_factory=list)
    text_excerpt: str = ""
    error: str | None = None


@dataclass(slots=True)
class CrawlResult:
    """Complete Layer 1 output for one domain."""

    domain: str
    root_domain: str
    base_url: str | None = None
    discovered_emails: list[DiscoveredEmail] = field(default_factory=list)
    pages: list[CrawledPage] = field(default_factory=list)
    pdf_documents: list[PdfExtraction] = field(default_factory=list)
    text_snippets: list[TextSnippet] = field(default_factory=list)
    team_text: str = ""
    sitemap_urls_found: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def emails(self) -> list[str]:
        """Return discovered addresses in first-seen order."""
        return [candidate.email for candidate in self.discovered_emails]

    @property
    def pages_crawled(self) -> list[CrawledPage]:
        """Alias matching the roadmap wording for crawled pages."""
        return self.pages


@dataclass(slots=True)
class PdfTextContent:
    """Raw text and metadata extracted from PDF bytes."""

    text: str
    metadata: dict[str, str]
    page_count: int


# ---------------------------------------------------------------------------
# Small text and email helpers
# ---------------------------------------------------------------------------


def clean_message(value: Any, limit: int = 300) -> str:
    """Collapse whitespace and cap a message without throwing on odd types."""
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        return text[: max(1, limit - 1)].rstrip() + "\u2026"
    return text


def _clean_context(value: Any, limit: int = MAX_CONTEXT_CHARS) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        return text[: max(1, limit - 1)].rstrip() + "\u2026"
    return text


def _context_around(
    text: str, start: int, end: int, radius: int = 90
) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return _clean_context(text[left:right], MAX_CONTEXT_CHARS)


def _normalise_root(root_domain: str | None) -> str | None:
    if not root_domain:
        return None
    cleaned = root_domain.strip().lower().rstrip(".")
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    return cleaned or None


def _domain_in_scope(domain: str, root_domain: str | None) -> bool:
    if root_domain is None:
        return True
    return domain == root_domain or domain.endswith("." + root_domain)


def _is_asset_like_email(domain: str) -> bool:
    labels = [label for label in domain.lower().split(".") if label]
    if not labels:
        return True
    if labels[-1] in ASSET_TLD_BLOCKLIST:
        return True
    return any(_DIMENSION_LABEL_PATTERN.fullmatch(label) for label in labels)


def normalise_email_candidate(
    raw: Any, root_domain: str | None = None
) -> str | None:
    """Validate and normalize one raw candidate, filtering noise and scope."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate:
        return None
    lower = candidate.lower()
    if lower.startswith("mailto:"):
        candidate = candidate[7:]
    candidate = unquote(candidate)
    candidate = candidate.strip().strip("<>()[]{}\"'.,;:")
    if not candidate or "@" not in candidate:
        return None
    parsed = parse_email(candidate)
    if parsed is None:
        return None
    if _is_asset_like_email(parsed.domain):
        return None
    root = _normalise_root(root_domain)
    if not _domain_in_scope(parsed.domain, root):
        return None
    return parsed.normalized


def decode_cloudflare_email(encoded: Any) -> str | None:
    """Decode a Cloudflare ``data-cfemail`` hex string using its XOR key."""
    if not isinstance(encoded, str):
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", encoded.strip())
    if len(cleaned) < 4 or len(cleaned) % 2 != 0:
        return None
    try:
        key = int(cleaned[:2], 16)
        decoded_bytes = bytes(
            int(cleaned[index : index + 2], 16) ^ key
            for index in range(2, len(cleaned), 2)
        )
        decoded = decoded_bytes.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    result = decoded.strip().lower()
    return result or None


def _normalise_obfuscated_domain(raw_domain: str) -> str:
    dotted = _OBFUSCATED_DOT_RE.sub(".", raw_domain)
    dotted = re.sub(r"\s+", "", dotted)
    return dotted.strip(".").lower()


def _extract_obfuscated_matches(
    text: str, root_domain: str | None = None
) -> list[ExtractedEmail]:
    if not text:
        return []
    found: list[ExtractedEmail] = []
    seen: set[str] = set()
    for pattern in _OBFUSCATED_PATTERNS:
        for match in pattern.finditer(text):
            local = match.group("local").strip(".")
            domain = _normalise_obfuscated_domain(match.group("domain"))
            candidate = normalise_email_candidate(
                f"{local}@{domain}", root_domain
            )
            if candidate is None or candidate in seen:
                continue
            seen.add(candidate)
            found.append(
                ExtractedEmail(
                    email=candidate,
                    method="obfuscated",
                    context=_context_around(text, match.start(), match.end()),
                )
            )
    return found


def decode_obfuscated_emails(
    text: str, root_domain: str | None = None
) -> list[str]:
    """Decode text obfuscations such as ``name [at] domain [dot] com``."""
    return [
        item.email for item in _extract_obfuscated_matches(text, root_domain)
    ]


def extract_emails_from_text(
    text: str,
    root_domain: str | None = None,
    *,
    source_method: str = "text",
) -> list[ExtractedEmail]:
    """Extract plain and obfuscated emails from plain text in stable order."""
    if not isinstance(text, str) or not text:
        return []
    results: list[ExtractedEmail] = []
    seen: set[str] = set()

    for match in _EMAIL_PATTERN.finditer(text):
        candidate = normalise_email_candidate(match.group(1), root_domain)
        if candidate is None or candidate in seen:
            continue
        seen.add(candidate)
        results.append(
            ExtractedEmail(
                email=candidate,
                method=source_method,
                context=_context_around(text, match.start(), match.end()),
            )
        )

    for item in _extract_obfuscated_matches(text, root_domain):
        if item.email in seen:
            continue
        seen.add(item.email)
        results.append(item)
    return results


def extract_emails_from_html(
    html: str,
    root_domain: str | None = None,
    *,
    page_url: str | None = None,
) -> list[ExtractedEmail]:
    """Extract visible, mailto, Cloudflare-protected, and obfuscated emails."""
    if not isinstance(html, str) or not html.strip():
        return []
    results: list[ExtractedEmail] = []
    seen: set[str] = set()

    def add(raw: Any, method: str, context: Any) -> str | None:
        candidate = normalise_email_candidate(raw, root_domain)
        if candidate is None or candidate in seen:
            return None
        seen.add(candidate)
        cleaned_context = _clean_context(context, MAX_CONTEXT_CHARS)
        if page_url:
            cleaned_context = _clean_context(
                f"{cleaned_context} [{page_url}]", MAX_CONTEXT_CHARS
            )
        results.append(
            ExtractedEmail(
                email=candidate, method=method, context=cleaned_context
            )
        )
        return candidate

    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    visible_text = soup.get_text(" ", strip=True)
    for item in extract_emails_from_text(
        visible_text, root_domain, source_method="text"
    ):
        add(item.email, item.method, item.context)

    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href") or "").strip()
        if not href.lower().startswith("mailto:"):
            continue
        raw_target = unquote(href[7:].split("?", 1)[0])
        anchor_text = _clean_context(anchor.get_text(" ", strip=True), 160)
        for address in re.split(r"[,;]+", raw_target):
            add(address, "mailto", anchor_text or "mailto link")

    for node in soup.find_all(attrs={"data-cfemail": True}):
        decoded = decode_cloudflare_email(node.get("data-cfemail"))
        if decoded is not None:
            add(
                decoded,
                "cloudflare",
                node.get_text(" ", strip=True)
                or "Cloudflare-protected email",
            )

    for match in re.finditer(
        r"""data-cfemail\s*=\s*["']([0-9a-fA-F]+)["']""", html, re.IGNORECASE
    ):
        decoded = decode_cloudflare_email(match.group(1))
        if decoded is not None:
            add(
                decoded,
                "cloudflare",
                _context_around(html, match.start(), match.end()),
            )

    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href") or "")
        match = re.search(
            r"/cdn-cgi/l/email-protection#([0-9a-fA-F]+)", href, re.IGNORECASE
        )
        if match is None:
            continue
        decoded = decode_cloudflare_email(match.group(1))
        if decoded is not None:
            add(
                decoded,
                "cloudflare",
                anchor.get_text(" ", strip=True)
                or "Cloudflare-protected email",
            )

    for item in extract_emails_from_text(
        html, root_domain, source_method="html"
    ):
        add(item.email, item.method, item.context)

    return results


def extract_clean_page_text(html: str) -> str:
    """Return stripped visible text, excluding scripts and styling noise."""
    if not isinstance(html, str) or not html.strip():
        return ""
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "template", "svg"]):
        tag.decompose()
    lines: list[str] = []
    for raw_line in soup.get_text("\n", strip=True).splitlines():
        line = " ".join(raw_line.split())
        if line:
            lines.append(line)
    return "\n".join(lines)


def _extract_html_title(html: str) -> str:
    if not html:
        return ""
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")
    if soup.title is None:
        return ""
    return _clean_context(soup.title.get_text(" ", strip=True), 200)


def add_discovered_email(
    discovered: list[DiscoveredEmail],
    index: dict[str, int],
    candidate: DiscoveredEmail,
    priorities: Mapping[EmailSource, int] | None = None,
) -> None:
    """Append a new email or upgrade it when a higher-priority source appears."""
    existing_position = index.get(candidate.email)
    if existing_position is None:
        index[candidate.email] = len(discovered)
        discovered.append(candidate)
        return
    if priorities is None:
        return
    current = discovered[existing_position]
    try:
        new_source = EmailSource(candidate.source)
        current_source = EmailSource(current.source)
    except ValueError:
        return
    if priorities.get(new_source, 0) > priorities.get(current_source, 0):
        discovered[existing_position] = candidate


# ---------------------------------------------------------------------------
# URL classification and canonicalization
# ---------------------------------------------------------------------------


def _contains_keyword(text: str, keywords: Sequence[str]) -> bool:
    lowered = text.lower()
    for keyword in keywords:
        if re.search(
            rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", lowered
        ):
            return True
    return False


def classify_path(url: str) -> tuple[str, int]:
    """Return ``(page_kind, priority_tier)`` for a page URL."""
    path = urlsplit(url).path.lower()
    if not path.strip("/"):
        return ("home", 3)
    if _contains_keyword(path, CAREER_PATH_KEYWORDS):
        return ("careers", 1)
    if _contains_keyword(path, TEAM_PATH_KEYWORDS):
        return ("team", 2)
    if _contains_keyword(path, CONTACT_PATH_KEYWORDS):
        return ("contact", 3)
    if _contains_keyword(path, PRESS_PATH_KEYWORDS):
        return ("press", 3)
    if _contains_keyword(path, BLOG_PATH_KEYWORDS):
        return ("blog", 3)
    return ("other", 3)


def _normalise_host_for_key(host: str) -> str:
    cleaned = host.lower().rstrip(".")
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    return cleaned


def _normalise_site_host(host: str, root_domain: str) -> str:
    cleaned = host.lower().rstrip(".")
    root = _normalise_host_for_key(root_domain)
    if cleaned == f"www.{root}":
        return cleaned
    return cleaned


def _allowed_host(host: str, root_domain: str) -> bool:
    normalised = _normalise_host_for_key(host)
    root = _normalise_host_for_key(root_domain)
    return normalised == root or normalised.endswith("." + root)


def is_allowed_site_url(url: str, root_domain: str) -> bool:
    """Return ``True`` for an HTTP(S) URL on the root domain or a subdomain."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https"}:
        return False
    if parts.username is not None or parts.password is not None:
        return False
    hostname = parts.hostname
    if not hostname:
        return False
    return _allowed_host(hostname, root_domain)


def _strip_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit(
        (
            parts.scheme.lower(),
            parts.netloc.lower(),
            parts.path or "/",
            parts.query,
            "",
        )
    )


def _url_key(url: str) -> str:
    """Build a scheme/www/query-independent key used for crawl de-duplication."""
    try:
        parts = urlsplit(url)
        host = _normalise_host_for_key(parts.hostname or "")
        port = parts.port
    except ValueError:
        return url.strip().lower()
    if port in (80, 443):
        port = None
    path = re.sub(r"/+", "/", parts.path or "/").rstrip("/") or "/"
    port_suffix = f":{port}" if port is not None else ""
    return f"{host}{port_suffix}{path.lower()}"


def _origin_from_url(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        hostname = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if scheme not in {"http", "https"} or not hostname:
        return None
    default_port = 80 if scheme == "http" else 443
    netloc = hostname
    if port is not None and port != default_port:
        netloc = f"{hostname}:{port}"
    return f"{scheme}://{netloc}"


def _is_pdf_url(url: str) -> bool:
    try:
        return urlsplit(url).path.lower().endswith(".pdf")
    except ValueError:
        return False


def _looks_like_non_html(url: str) -> bool:
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        return True
    return path.endswith(NON_HTML_SUFFIXES)


# ---------------------------------------------------------------------------
# PDF parsing and bounded downloads
# ---------------------------------------------------------------------------


def extract_pdf_text_from_bytes(data: bytes) -> PdfTextContent:
    """Extract metadata and text from PDF bytes using pypdf.

    Raises ``ValueError`` for non-PDF, empty, or encrypted documents and lets
    pypdf errors propagate for the caller to isolate per document.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("PDF data is empty.")
    raw = bytes(data)
    if b"%PDF-" not in raw[:1024]:
        raise ValueError("Downloaded data is not a PDF document.")
    reader = PdfReader(io.BytesIO(raw), strict=False)
    if reader.is_encrypted:
        try:
            decrypted = reader.decrypt("")
        except Exception as exc:
            raise ValueError("PDF is encrypted and cannot be read.") from exc
        if not decrypted:
            raise ValueError("PDF is encrypted and cannot be read.")

    metadata: dict[str, str] = {}
    info = reader.metadata
    if info is not None:
        for key in (
            "/Title",
            "/Author",
            "/Subject",
            "/Keywords",
            "/Creator",
            "/Producer",
            "/CreationDate",
            "/ModDate",
        ):
            try:
                raw_value = info.get(key)
            except Exception:
                raw_value = None
            if raw_value is None:
                continue
            clean_value = clean_message(raw_value, 500)
            if clean_value:
                metadata[key.lstrip("/").lower()] = clean_value

    pages = list(reader.pages)
    page_count = len(pages)
    parts: list[str] = []
    for page in pages[:MAX_PDF_PAGES]:
        try:
            page_text = page.extract_text() or ""
        except Exception:
            page_text = ""
        cleaned_lines = [
            " ".join(line.split())
            for line in page_text.splitlines()
            if line.strip()
        ]
        if cleaned_lines:
            parts.append("\n".join(cleaned_lines))
    text = "\n\n".join(parts)
    if len(text) > MAX_PDF_TEXT_CHARS:
        text = text[:MAX_PDF_TEXT_CHARS]
    return PdfTextContent(text=text, metadata=metadata, page_count=page_count)


def download_document(
    client: httpx.Client,
    url: str,
    *,
    max_bytes: int,
    timeout: httpx.Timeout,
    headers: Mapping[str, str] | None = None,
) -> DownloadedDocument:
    """Download an HTTP document with a strict byte ceiling and timeout."""
    if max_bytes <= 0:
        return DownloadedDocument(
            status_code=None,
            content_type="",
            final_url=url,
            content=b"",
            encoding=None,
            error="Download byte limit must be positive.",
        )
    request_headers: dict[str, str] = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "*/*",
    }
    if headers:
        request_headers.update(headers)
    try:
        with client.stream(
            "GET",
            url,
            timeout=timeout,
            follow_redirects=True,
            headers=request_headers,
        ) as response:
            status_code = int(response.status_code)
            final_url = str(response.url or url)
            content_type = str(response.headers.get("content-type", ""))
            encoding = response.encoding
            if status_code != 200:
                return DownloadedDocument(
                    status_code=status_code,
                    content_type=content_type,
                    final_url=final_url,
                    content=b"",
                    encoding=encoding,
                    error=f"HTTP {status_code}",
                )
            declared_length = response.headers.get("content-length")
            if (
                declared_length
                and declared_length.strip().isdigit()
                and int(declared_length.strip()) > max_bytes
            ):
                return DownloadedDocument(
                    status_code=status_code,
                    content_type=content_type,
                    final_url=final_url,
                    content=b"",
                    encoding=encoding,
                    error=(
                        f"Response exceeds the {max_bytes} byte download limit."
                    ),
                )
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_bytes(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    return DownloadedDocument(
                        status_code=status_code,
                        content_type=content_type,
                        final_url=final_url,
                        content=b"",
                        encoding=encoding,
                        error=(
                            f"Response exceeds the {max_bytes} byte download limit."
                        ),
                    )
                chunks.append(chunk)
            return DownloadedDocument(
                status_code=status_code,
                content_type=content_type,
                final_url=final_url,
                content=b"".join(chunks),
                encoding=encoding,
                error=None,
            )
    except httpx.HTTPError as exc:
        return DownloadedDocument(
            status_code=None,
            content_type="",
            final_url=url,
            content=b"",
            encoding=None,
            error=f"{type(exc).__name__}: {clean_message(str(exc), 200)}",
        )
    except (OSError, ValueError) as exc:
        return DownloadedDocument(
            status_code=None,
            content_type="",
            final_url=url,
            content=b"",
            encoding=None,
            error=f"{type(exc).__name__}: {clean_message(str(exc), 200)}",
        )


# ---------------------------------------------------------------------------
# Playwright page fetcher (always runs in its own worker thread)
# ---------------------------------------------------------------------------


def _configure_windows_event_loop() -> None:
    if sys.platform != "win32":
        return
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        policy_factory = getattr(asyncio, "WindowsProactorEventLoopPolicy", None)
        if policy_factory is not None:
            asyncio.set_event_loop_policy(policy_factory())


class PageFetcher(ABC):
    """Interface for a synchronous page renderer used by crawler and OSINT."""

    @property
    @abstractmethod
    def available(self) -> bool:
        """Whether the renderer is ready to accept fetch calls."""
        raise NotImplementedError

    @abstractmethod
    def start(self) -> None:
        """Start the browser or fake renderer."""
        raise NotImplementedError

    @abstractmethod
    def fetch(self, url: str, timeout_ms: int) -> FetchedPage:
        """Fetch and render one URL, returning errors inside ``FetchedPage``."""
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        """Release browser and worker resources."""
        raise NotImplementedError


class PlaywrightPageFetcher(PageFetcher):
    """Headless Chromium renderer isolated in one dedicated worker thread."""

    def __init__(
        self,
        *,
        headless: bool = True,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        self._headless = headless
        self._user_agent = user_agent
        self._executor: ThreadPoolExecutor | None = None
        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._start_error: str | None = None

    @property
    def available(self) -> bool:
        return (
            self._executor is not None
            and self._start_error is None
            and self._context is not None
        )

    def start(self) -> None:
        if self._executor is not None:
            return
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="playwright-worker"
        )
        try:
            future = self._executor.submit(self._start_in_worker)
            future.result(timeout=60.0)
        except Exception as exc:
            self._start_error = (
                f"Browser launch failed: {type(exc).__name__}: "
                f"{clean_message(str(exc), 240)}"
            )
            with suppress(Exception):
                close_future = self._executor.submit(self._close_in_worker)
                close_future.result(timeout=10.0)

    def _start_in_worker(self) -> None:
        _configure_windows_event_loop()
        from playwright.sync_api import sync_playwright

        playwright = sync_playwright().start()
        self._playwright = playwright
        browser = _launch_chromium(playwright, self._headless)
        self._browser = browser
        context = browser.new_context(
            user_agent=self._user_agent,
            viewport={"width": 1366, "height": 768},
            locale="en-US",
            timezone_id="America/New_York",
            ignore_https_errors=True,
            java_script_enabled=True,
            extra_http_headers={"Accept-Language": "en-US,en;q=0.9"},
        )
        context.add_init_script(STEALTH_INIT_SCRIPT)
        context.route("**/*", self._route_request)
        self._context = context

    @staticmethod
    def _route_request(route: Any, request: Any) -> None:
        try:
            resource_type = str(request.resource_type)
        except Exception:
            resource_type = ""
        if resource_type in PLAYWRIGHT_BLOCKED_RESOURCES:
            with suppress(Exception):
                route.abort()
        else:
            with suppress(Exception):
                route.continue_()

    def _fetch_in_worker(self, url: str, timeout_ms: int) -> FetchedPage:
        if self._context is None:
            message = self._start_error or "Playwright browser is not available."
            return FetchedPage(
                requested_url=url,
                final_url=url,
                status_code=None,
                error=message,
            )
        page: Any = None
        try:
            page = self._context.new_page()
            page.set_default_timeout(timeout_ms)
            page.set_default_navigation_timeout(timeout_ms)
            response = page.goto(
                url, wait_until="commit", timeout=timeout_ms
            )
            status_code = int(response.status) if response is not None else None
            final_url = str(page.url or url)
            if status_code is not None and status_code >= 400:
                return FetchedPage(
                    requested_url=url,
                    final_url=final_url,
                    status_code=status_code,
                    title="",
                    html="",
                    text="",
                    error=None,
                )
            with suppress(Exception):
                page.wait_for_load_state(
                    "domcontentloaded", timeout=timeout_ms
                )
            with suppress(Exception):
                page.wait_for_load_state(
                    "networkidle",
                    timeout=min(1800, max(300, timeout_ms // 4)),
                )
            try:
                title = str(page.title() or "")
            except Exception:
                title = ""
            html = str(page.content() or "")
            try:
                text = str(page.inner_text("body") or "")
            except Exception:
                text = BeautifulSoup(html, "lxml").get_text(" ", strip=True)
            return FetchedPage(
                requested_url=url,
                final_url=final_url,
                status_code=status_code,
                title=clean_message(title, 300),
                html=html,
                text=text,
                error=None,
            )
        except Exception as exc:
            return FetchedPage(
                requested_url=url,
                final_url=url,
                status_code=None,
                title="",
                html="",
                text="",
                error=f"{type(exc).__name__}: {clean_message(str(exc), 240)}",
            )
        finally:
            if page is not None:
                with suppress(Exception):
                    page.close()

    def fetch(self, url: str, timeout_ms: int) -> FetchedPage:
        executor = self._executor
        if executor is None:
            return FetchedPage(
                requested_url=url,
                final_url=url,
                status_code=None,
                error=self._start_error or "Playwright browser was not started.",
            )
        try:
            future = executor.submit(self._fetch_in_worker, url, timeout_ms)
            return future.result(timeout=(timeout_ms / 1000.0) + 15.0)
        except Exception as exc:
            return FetchedPage(
                requested_url=url,
                final_url=url,
                status_code=None,
                error=f"Page fetch failed: {type(exc).__name__}: "
                f"{clean_message(str(exc), 240)}",
            )

    def _close_in_worker(self) -> None:
        if self._context is not None:
            with suppress(Exception):
                self._context.close()
            self._context = None
        if self._browser is not None:
            with suppress(Exception):
                self._browser.close()
            self._browser = None
        if self._playwright is not None:
            with suppress(Exception):
                self._playwright.stop()
            self._playwright = None

    def close(self) -> None:
        executor = self._executor
        self._executor = None
        if executor is not None:
            with suppress(Exception):
                future = executor.submit(self._close_in_worker)
                future.result(timeout=15.0)
            with suppress(Exception):
                executor.shutdown(wait=True, cancel_futures=True)
        self._context = None
        self._browser = None
        self._playwright = None


# ---------------------------------------------------------------------------
# Deep crawler
# ---------------------------------------------------------------------------


class DeepWebsiteCrawler:
    """Layer 1 deep website crawler with injectable HTTP and page renderers."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        page_fetcher_factory: Callable[[], PageFetcher] | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._page_fetcher_factory: Callable[[], PageFetcher] = (
            page_fetcher_factory or PlaywrightPageFetcher
        )
        self._external_http_client = http_client

    def _new_http_client(self) -> httpx.Client:
        return httpx.Client(
            timeout=httpx.Timeout(
                max(3.0, self._settings.crawl_page_timeout_ms / 1000.0),
                connect=8.0,
            ),
            follow_redirects=True,
            headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept-Language": "en-US,en;q=0.9",
            },
        )

    def crawl(
        self,
        domain: str,
        *,
        root_domain: str | None = None,
        extra_urls: Sequence[str] | None = None,
        quick: bool = False,
        progress_fn: Callable[[str, float, str | None], None] | None = None,
    ) -> CrawlResult:
        """Crawl one domain and return emails, pages, PDFs, and AI text.

        ``quick`` caps pages/PDFs and skips sitemap parsing for faster runs.
        ``progress_fn`` receives ``(stage, fraction, detail)`` updates. Control
        exceptions raised by the callback (such as job cancellation) are not
        swallowed so a running job can abort promptly.
        """
        normalised_domain = normalize_domain(domain)
        root = normalize_domain(root_domain) if root_domain else normalised_domain
        if not _allowed_host(normalised_domain, root):
            raise ValueError(
                "domain must be the root domain itself or one of its subdomains."
            )

        def report(fraction: float, detail: str | None = None) -> None:
            if progress_fn is None:
                return
            clamped = max(0.0, min(1.0, float(fraction)))
            try:
                progress_fn("crawl", clamped, detail)
            except Exception:
                logger.debug("Crawler progress callback failed.", exc_info=True)

        result = CrawlResult(domain=normalised_domain, root_domain=root)
        settings = self._settings
        timeout_ms = int(settings.crawl_page_timeout_ms)
        max_pages = max(1, int(settings.crawl_max_pages))
        if quick:
            max_pages = max(
                1, min(max_pages, int(settings.quick_scan_max_pages))
            )
        max_attempts = max(max_pages * 3, 12 if quick else 30)
        pages_budget = max(1, max_pages)
        report(0.01, "Crawling home page...")

        client = self._external_http_client or self._new_http_client()
        owns_client = self._external_http_client is None
        fetcher = self._page_fetcher_factory()
        fetcher_started = False
        discovered_index: dict[str, int] = {}
        try:
            try:
                fetcher.start()
                fetcher_started = True
            except Exception as exc:
                result.errors.append(
                    "Page renderer startup failed: "
                    + clean_message(f"{type(exc).__name__}: {exc}")
                )
                return result
            if not fetcher.available:
                result.errors.append(
                    "Page renderer is unavailable; the browser could not be launched."
                )
                return result

            try:
                home = self._fetch_homepage(fetcher, normalised_domain, timeout_ms)
            except Exception as exc:
                home = FetchedPage(
                    requested_url=f"https://{normalised_domain}/",
                    final_url=f"https://{normalised_domain}/",
                    status_code=None,
                    error=f"{type(exc).__name__}: {clean_message(str(exc), 200)}",
                )
            home_usable = self._is_usable(home)
            if home.error is not None:
                result.errors.append(
                    "Homepage fetch failed: " + clean_message(home.error)
                )
            elif not home_usable:
                status_note = (
                    f"HTTP {home.status_code}"
                    if home.status_code is not None
                    else "an empty response"
                )
                result.errors.append(f"Homepage returned {status_note}.")

            if home.error is None and home.status_code is not None:
                base_origin = (
                    _origin_from_url(home.final_url)
                    or f"https://{normalised_domain}"
                )
            else:
                base_origin = f"https://{normalised_domain}"
            result.base_url = base_origin

            heap: list[tuple[int, int, int, str]] = []
            order_counter = 0
            visited_keys: set[str] = {_url_key(f"https://{normalised_domain}/")}
            queued_best: dict[str, tuple[int, int]] = {}
            pdf_candidates: dict[str, tuple[int, int, str]] = {}
            pdf_order = 0

            def enqueue(
                raw_url: str,
                *,
                origin_rank: int,
                tier_override: int | None = None,
            ) -> None:
                nonlocal order_counter
                candidate_url = _strip_fragment(urljoin(f"{base_origin}/", raw_url))
                if not is_allowed_site_url(candidate_url, root):
                    return
                if _looks_like_non_html(candidate_url):
                    return
                key = _url_key(candidate_url)
                if key in visited_keys:
                    return
                _, path_tier = classify_path(candidate_url)
                effective_tier = tier_override if tier_override is not None else path_tier
                priority = (effective_tier, origin_rank)
                existing_priority = queued_best.get(key)
                if existing_priority is not None and priority >= existing_priority:
                    return
                queued_best[key] = priority
                order_counter += 1
                heapq.heappush(
                    heap,
                    (effective_tier, origin_rank, order_counter, candidate_url),
                )

            def remember_pdf(
                raw_url: str, title: str, page_tier: int
            ) -> None:
                nonlocal pdf_order
                pdf_url = _strip_fragment(urljoin(f"{base_origin}/", raw_url))
                if not is_allowed_site_url(pdf_url, root):
                    return
                if not _is_pdf_url(pdf_url):
                    return
                clean_title = _clean_context(title, 160)
                existing = pdf_candidates.get(pdf_url)
                if existing is None:
                    pdf_order += 1
                    pdf_candidates[pdf_url] = (
                        page_tier,
                        pdf_order,
                        clean_title,
                    )
                elif not existing[2] and clean_title:
                    pdf_candidates[pdf_url] = (
                        existing[0],
                        existing[1],
                        clean_title,
                    )

            def enqueue_page_links(
                html: str, page_url: str, page_tier: int
            ) -> None:
                page_links, pdf_links = self._extract_links(html, page_url, root)
                for pdf_url, pdf_title in pdf_links:
                    remember_pdf(pdf_url, pdf_title, page_tier)
                for link in page_links:
                    enqueue(link, origin_rank=1)

            home_key = _url_key(f"{base_origin}/")
            visited_keys.add(home_key)
            if home_usable:
                home_page_url = home.final_url or f"{base_origin}/"
                visited_keys.add(_url_key(home_page_url))
                page = self._process_page(
                    result=result,
                    discovered_index=discovered_index,
                    fetched=home,
                    requested_url=f"{base_origin}/",
                    kind="home",
                    tier=3,
                    root_domain=root,
                    pdf_candidates=pdf_candidates,
                    pdf_order_box=[pdf_order],
                )
                pdf_order = page[1]
                result.pages.append(page[0])
                page_count = len(result.pages)
                report(
                    0.9 * min(1.0, page_count / pages_budget),
                    _clean_context(
                        f"Crawling page {page_count}/{pages_budget}: "
                        f"{page[0].final_url or page[0].url} ({page[0].kind})",
                        240,
                    ),
                )
                enqueue_page_links(home.html, home_page_url, 3)

            if quick:
                # Quick mode skips robots.txt/sitemap discovery for speed.
                sitemap_urls: list[str] = []
            else:
                sitemap_urls = self._discover_sitemap_urls(
                    client, base_origin, root, result.errors
                )
            result.sitemap_urls_found = len(sitemap_urls)
            for sitemap_url in sitemap_urls:
                enqueue(sitemap_url, origin_rank=2)

            for seed_path, seed_tier in PRIORITY_SEEDS:
                seed_url = urljoin(f"{base_origin}/", seed_path)
                enqueue(seed_url, origin_rank=0, tier_override=seed_tier)

            for raw_url in extra_urls or ():
                if not isinstance(raw_url, str) or not raw_url.strip():
                    continue
                url = _strip_fragment(urljoin(f"{base_origin}/", raw_url.strip()))
                if is_allowed_site_url(url, root) and not _looks_like_non_html(url):
                    enqueue(url, origin_rank=0)

            attempts = 0
            consecutive_failures = 0 if home_usable else 1
            while (
                heap
                and len(result.pages) < max_pages
                and attempts < max_attempts
                and consecutive_failures < CONSECUTIVE_FAILURE_LIMIT
            ):
                _tier, _origin_rank, _order, url = heapq.heappop(heap)
                key = _url_key(url)
                if key in visited_keys:
                    continue
                visited_keys.add(key)
                attempts += 1

                try:
                    fetched = fetcher.fetch(url, timeout_ms)
                except Exception as exc:
                    result.errors.append(
                        f"Page fetch failed for {url}: "
                        + clean_message(f"{type(exc).__name__}: {exc}", 200)
                    )
                    consecutive_failures += 1
                    continue
                if fetched.error is not None:
                    result.errors.append(
                        f"Page fetch failed for {url}: "
                        + clean_message(fetched.error)
                    )
                    consecutive_failures += 1
                    continue
                status_code = fetched.status_code
                if status_code is None or status_code >= 400:
                    if status_code is not None and status_code >= 500:
                        result.errors.append(
                            f"Page {url} returned HTTP {status_code}."
                        )
                        consecutive_failures += 1
                    elif status_code == 429:
                        result.errors.append(
                            f"Page {url} returned HTTP 429 (rate limited)."
                        )
                        consecutive_failures += 1
                    else:
                        consecutive_failures = 0
                    continue
                if not fetched.html.strip():
                    consecutive_failures = 0
                    continue
                consecutive_failures = 0

                final_url = fetched.final_url or url
                final_key = _url_key(final_url)
                requested_kind, requested_tier = classify_path(url)
                if requested_kind == "careers":
                    kind, tier = "careers", 1
                else:
                    kind, tier = classify_path(final_url)
                if final_key != key:
                    if final_key in visited_keys:
                        continue
                    visited_keys.add(final_key)

                page_result, pdf_order = self._process_page(
                    result=result,
                    discovered_index=discovered_index,
                    fetched=fetched,
                    requested_url=url,
                    kind=kind,
                    tier=tier,
                    root_domain=root,
                    pdf_candidates=pdf_candidates,
                    pdf_order_box=[pdf_order],
                )
                result.pages.append(page_result)
                page_count = len(result.pages)
                report(
                    0.9 * min(1.0, page_count / pages_budget),
                    _clean_context(
                        f"Crawling page {page_count}/{pages_budget}: "
                        f"{url} ({kind})",
                        240,
                    ),
                )
                enqueue_page_links(fetched.html, final_url, tier)

            report(0.9, f"Crawl pages finished: {len(result.pages)} page(s) read.")
            quick_pdf_limit = (
                min(int(settings.crawl_max_pdfs), int(settings.quick_scan_max_pdfs))
                if quick
                else None
            )
            self._extract_pdf_documents(
                client=client,
                result=result,
                discovered_index=discovered_index,
                pdf_candidates=pdf_candidates,
                root_domain=root,
                pdf_limit_override=quick_pdf_limit,
                progress_fn=lambda fraction, detail=None: report(
                    0.9 + 0.1 * max(0.0, min(1.0, float(fraction))), detail
                ),
            )
            report(1.0, None)
            result.team_text = self._build_team_text(result.text_snippets)
            return result
        except Exception as exc:
            logger.exception("Unexpected crawler failure for %s", normalised_domain)
            result.errors.append(
                "Crawler error: "
                + clean_message(f"{type(exc).__name__}: {exc}")
            )
            return result
        finally:
            if fetcher_started or fetcher is not None:
                with suppress(Exception):
                    fetcher.close()
            if owns_client:
                with suppress(Exception):
                    client.close()

    @staticmethod
    def _is_usable(fetched: FetchedPage) -> bool:
        return (
            fetched.error is None
            and fetched.status_code is not None
            and 200 <= fetched.status_code < 400
            and bool(fetched.html.strip())
        )

    @staticmethod
    def _fetch_homepage(
        fetcher: PageFetcher, domain: str, timeout_ms: int
    ) -> FetchedPage:
        last = FetchedPage(
            requested_url=f"https://{domain}/",
            final_url=f"https://{domain}/",
            status_code=None,
            error="Homepage was not fetched.",
        )
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}/"
            try:
                fetched = fetcher.fetch(url, timeout_ms)
            except Exception as exc:
                fetched = FetchedPage(
                    requested_url=url,
                    final_url=url,
                    status_code=None,
                    error=f"{type(exc).__name__}: {clean_message(str(exc), 200)}",
                )
            if (
                fetched.error is None
                and fetched.status_code is not None
                and fetched.status_code < 500
            ):
                return fetched
            last = fetched
        return last

    def _process_page(
        self,
        *,
        result: CrawlResult,
        discovered_index: dict[str, int],
        fetched: FetchedPage,
        requested_url: str,
        kind: str,
        tier: int,
        root_domain: str,
        pdf_candidates: dict[str, tuple[int, int, str]],
        pdf_order_box: list[int],
    ) -> tuple[CrawledPage, int]:
        page_url = fetched.final_url or requested_url
        title = fetched.title.strip() or _extract_html_title(fetched.html)
        extracted = extract_emails_from_html(
            fetched.html, root_domain=root_domain, page_url=page_url
        )
        source = (
            EmailSource.CAREERS_PAGE
            if kind == "careers"
            else EmailSource.WEBSITE_CRAWL
        )
        page_emails: list[str] = []
        for item in extracted:
            page_emails.append(item.email)
            add_discovered_email(
                result.discovered_emails,
                discovered_index,
                DiscoveredEmail(
                    email=item.email,
                    source=source,
                    source_url=page_url,
                    discovery_method=item.method,
                    context=item.context,
                    page_title=title or None,
                    found_on_kind=kind,
                ),
                SOURCE_PRIORITY,
            )

        visible_text = clean_message(fetched.text, 2_000_000)
        page = CrawledPage(
            url=requested_url,
            final_url=page_url,
            status_code=fetched.status_code,
            title=title,
            kind=kind,
            priority_tier=tier,
            emails=page_emails,
            text_length=len(visible_text),
        )

        if kind in {"careers", "team"}:
            clean_text = extract_clean_page_text(fetched.html)
            if clean_text:
                snippet_text = clean_text[:TEXT_SNIPPET_MAX_CHARS]
                if len(snippet_text) < len(clean_text):
                    snippet_text = snippet_text.rstrip() + "\u2026"
                result.text_snippets.append(
                    TextSnippet(
                        url=page_url,
                        kind=kind,
                        title=title,
                        text=snippet_text,
                    )
                )

        _page_links, pdf_links = self._extract_links(
            fetched.html, page_url, root_domain
        )
        pdf_order = pdf_order_box[0]
        for pdf_url, pdf_title in pdf_links:
            existing = pdf_candidates.get(pdf_url)
            if existing is None:
                pdf_order += 1
                pdf_candidates[pdf_url] = (tier, pdf_order, pdf_title)
            elif not existing[2] and pdf_title:
                pdf_candidates[pdf_url] = (existing[0], existing[1], pdf_title)
        return page, pdf_order

    @staticmethod
    def _extract_links(
        html: str, page_url: str, root_domain: str
    ) -> tuple[list[str], list[tuple[str, str]]]:
        """Return same-site HTML links and PDF links from one rendered page."""
        if not html:
            return ([], [])
        try:
            soup = BeautifulSoup(html, "lxml")
        except Exception:
            soup = BeautifulSoup(html, "html.parser")
        page_links: list[str] = []
        seen_pages: set[str] = set()
        pdf_links: list[tuple[str, str]] = []
        seen_pdfs: set[str] = set()

        def consider(raw_href: str, title: str) -> None:
            href = raw_href.strip()
            if not href or href.startswith(
                ("#", "mailto:", "tel:", "javascript:", "data:", "blob:")
            ):
                return
            absolute = _strip_fragment(urljoin(page_url, href))
            if not is_allowed_site_url(absolute, root_domain):
                return
            if _is_pdf_url(absolute):
                if absolute not in seen_pdfs:
                    seen_pdfs.add(absolute)
                    pdf_links.append((absolute, _clean_context(title, 160)))
                return
            if _looks_like_non_html(absolute):
                return
            key = _url_key(absolute)
            if key in seen_pages:
                return
            seen_pages.add(key)
            page_links.append(absolute)

        for anchor in soup.find_all("a", href=True):
            consider(
                str(anchor.get("href") or ""),
                anchor.get_text(" ", strip=True),
            )
        for match in _PDF_ATTR_PATTERN.finditer(html):
            consider(match.group(1), "")

        return (page_links, pdf_links)

    def _discover_sitemap_urls(
        self,
        client: httpx.Client,
        base_origin: str,
        root_domain: str,
        errors: list[str],
    ) -> list[str]:
        """Read robots.txt sitemap references and parse up to five sitemaps."""
        if not base_origin:
            return []
        timeout = httpx.Timeout(
            min(
                max(self._settings.crawl_page_timeout_ms / 1000.0, 3.0), 10.0
            ),
            connect=5.0,
        )
        sitemap_candidates: list[str] = []
        robots_url = urljoin(f"{base_origin}/", "robots.txt")
        try:
            robots_response = client.get(
                robots_url,
                timeout=timeout,
                follow_redirects=True,
                headers={
                    "User-Agent": DEFAULT_USER_AGENT,
                    "Accept": "text/plain,*/*;q=0.8",
                },
            )
        except Exception as exc:
            errors.append(
                "robots.txt fetch failed: " + clean_message(str(exc), 180)
            )
            robots_response = None
        if robots_response is not None and robots_response.status_code == 200:
            for line in robots_response.text.splitlines():
                match = re.match(
                    r"(?i)^\s*sitemap\s*:\s*(\S+)\s*$", line.strip()
                )
                if match is None:
                    continue
                candidate = urljoin(robots_url, match.group(1).strip())
                if (
                    is_allowed_site_url(candidate, root_domain)
                    and candidate not in sitemap_candidates
                ):
                    sitemap_candidates.append(candidate)
        if not sitemap_candidates:
            sitemap_candidates.append(urljoin(f"{base_origin}/", "sitemap.xml"))

        queue: list[str] = list(sitemap_candidates[:SITEMAP_FETCH_LIMIT])
        visited: set[str] = set()
        page_urls: list[str] = []
        seen_pages: set[str] = set()
        fetched_count = 0
        headers = {
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "application/xml,text/xml,*/*;q=0.8",
        }
        while (
            queue
            and fetched_count < SITEMAP_FETCH_LIMIT
            and len(page_urls) < MAX_SITEMAP_URLS
        ):
            sitemap_url = queue.pop(0)
            key = _url_key(sitemap_url)
            if key in visited:
                continue
            visited.add(key)
            fetched_count += 1
            try:
                response = client.get(
                    sitemap_url,
                    timeout=timeout,
                    follow_redirects=True,
                    headers=headers,
                )
            except Exception as exc:
                errors.append(
                    f"Sitemap fetch failed for {sitemap_url}: "
                    + clean_message(str(exc), 160)
                )
                continue
            if response.status_code != 200:
                continue
            content = response.content or b""
            if not content.strip():
                continue
            if len(content) > MAX_SITEMAP_BYTES:
                errors.append(f"Sitemap too large and skipped: {sitemap_url}")
                continue
            try:
                if content.lstrip().startswith(b"\x1f\x8b"):
                    content = gzip.decompress(content)
                    if len(content) > MAX_SITEMAP_BYTES:
                        errors.append(
                            f"Sitemap too large after decompression: {sitemap_url}"
                        )
                        continue
                root_element = ET.fromstring(content)
            except (ET.ParseError, OSError, ValueError) as exc:
                errors.append(
                    f"Sitemap parse failed for {sitemap_url}: "
                    + clean_message(str(exc), 160)
                )
                continue
            root_tag = root_element.tag.rsplit("}", 1)[-1].lower()
            locations = [
                (element.text or "").strip()
                for element in root_element.iter()
                if element.tag.rsplit("}", 1)[-1].lower() == "loc"
            ]
            if root_tag == "sitemapindex":
                for location in locations:
                    child = urljoin(sitemap_url, location)
                    if (
                        is_allowed_site_url(child, root_domain)
                        and len(queue) < SITEMAP_FETCH_LIMIT * 4
                    ):
                        child_key = _url_key(child)
                        if child_key not in visited and child not in queue:
                            queue.append(child)
                continue
            for location in locations:
                page_url = _strip_fragment(urljoin(sitemap_url, location))
                if not is_allowed_site_url(page_url, root_domain):
                    continue
                if _looks_like_non_html(page_url):
                    continue
                page_key = _url_key(page_url)
                if page_key in seen_pages:
                    continue
                seen_pages.add(page_key)
                page_urls.append(page_url)
                if len(page_urls) >= MAX_SITEMAP_URLS:
                    break
        return page_urls

    def _extract_pdf_documents(
        self,
        *,
        client: httpx.Client,
        result: CrawlResult,
        discovered_index: dict[str, int],
        pdf_candidates: dict[str, tuple[int, int, str]],
        root_domain: str,
        pdf_limit_override: int | None = None,
        progress_fn: Callable[[float, str | None], None] | None = None,
    ) -> None:
        raw_limit = (
            pdf_limit_override
            if pdf_limit_override is not None
            else int(self._settings.crawl_max_pdfs)
        )
        pdf_limit = max(0, min(int(raw_limit), MAX_PDF_EXTRACTIONS))
        if pdf_limit <= 0 or not pdf_candidates:
            return
        max_bytes = int(self._settings.crawl_pdf_max_mb * 1024 * 1024)
        timeout = httpx.Timeout(
            max(self._settings.crawl_page_timeout_ms / 1000.0, 5.0),
            connect=8.0,
        )
        ordered = sorted(
            pdf_candidates.items(), key=lambda item: (item[1][0], item[1][1])
        )
        selected_pdfs = ordered[:pdf_limit]
        for pdf_index, (pdf_url, (_tier, _order, link_title)) in enumerate(
            selected_pdfs, start=1
        ):
            if progress_fn is not None:
                progress_fn(
                    (pdf_index - 1) / max(1, len(selected_pdfs)),
                    _clean_context(
                        f"Extracting PDF {pdf_index}/{len(selected_pdfs)}: {pdf_url}",
                        240,
                    ),
                )
            fallback_title = (
                unquote(urlsplit(pdf_url).path.rsplit("/", 1)[-1])
                or "PDF document"
            )
            title = link_title or fallback_title
            try:
                document = download_document(
                    client,
                    pdf_url,
                    max_bytes=max_bytes,
                    timeout=timeout,
                    headers={"Accept": "application/pdf,*/*;q=0.8"},
                )
            except Exception as exc:
                document = DownloadedDocument(
                    status_code=None,
                    content_type="",
                    final_url=pdf_url,
                    content=b"",
                    encoding=None,
                    error=f"{type(exc).__name__}: {clean_message(str(exc), 180)}",
                )
            if document.error is not None or not document.content:
                error_message = document.error or "Empty PDF response."
                result.pdf_documents.append(
                    PdfExtraction(
                        url=pdf_url,
                        title=title,
                        error=error_message,
                    )
                )
                result.errors.append(
                    f"PDF download failed for {pdf_url}: {error_message}"
                )
                continue

            byte_size = len(document.content)
            try:
                parsed_pdf = extract_pdf_text_from_bytes(document.content)
            except Exception as exc:
                error_message = clean_message(
                    f"{type(exc).__name__}: {exc}", 220
                )
                result.pdf_documents.append(
                    PdfExtraction(
                        url=pdf_url,
                        title=title,
                        byte_size=byte_size,
                        error=error_message,
                    )
                )
                result.errors.append(
                    f"PDF extraction failed for {pdf_url}: {error_message}"
                )
                continue

            metadata_title = parsed_pdf.metadata.get("title", "").strip()
            if metadata_title:
                title = metadata_title[:160]
            extracted = extract_emails_from_text(
                parsed_pdf.text,
                root_domain=root_domain,
                source_method="pdf",
            )
            pdf_emails: list[str] = []
            for item in extracted:
                pdf_emails.append(item.email)
                add_discovered_email(
                    result.discovered_emails,
                    discovered_index,
                    DiscoveredEmail(
                        email=item.email,
                        source=EmailSource.PDF_DOCUMENT,
                        source_url=pdf_url,
                        discovery_method="pdf",
                        context=item.context,
                        page_title=title,
                        found_on_kind="pdf",
                    ),
                    SOURCE_PRIORITY,
                )
            excerpt = clean_message(parsed_pdf.text, PDF_TEXT_EXCERPT_CHARS)
            result.pdf_documents.append(
                PdfExtraction(
                    url=pdf_url,
                    title=title,
                    byte_size=byte_size,
                    page_count=parsed_pdf.page_count,
                    metadata=parsed_pdf.metadata,
                    emails=pdf_emails,
                    text_excerpt=excerpt,
                    error=None,
                )
            )

    @staticmethod
    def _build_team_text(snippets: Sequence[TextSnippet]) -> str:
        if not snippets:
            return ""
        blocks: list[str] = []
        used = 0
        for snippet in snippets:
            header = f"PAGE: {snippet.title or snippet.kind}\nURL: {snippet.url}\n"
            remaining = AI_TEXT_MAX_CHARS - used
            if remaining <= len(header) + 50:
                break
            body = snippet.text
            available = remaining - len(header)
            if len(body) > available:
                body = body[: max(1, available - 1)].rstrip() + "\u2026"
            block = header + body + "\n\n"
            blocks.append(block)
            used += len(block)
            if used >= AI_TEXT_MAX_CHARS:
                break
        combined = "".join(blocks).strip()
        if len(combined) > AI_TEXT_MAX_CHARS:
            combined = combined[: AI_TEXT_MAX_CHARS - 1].rstrip() + "\u2026"
        return combined
