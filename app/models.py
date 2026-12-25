"""Pydantic models for MongoDB documents, pipeline entities, and API payloads."""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class EmailPattern(str, Enum):
    """Supported corporate email patterns."""

    FIRST_DOT_LAST = "{first}.{last}"
    FIRST = "{first}"
    F_LAST = "{f}{last}"
    F_DOT_LAST = "{f}.{last}"
    FIRST_UNDERSCORE_LAST = "{first}_{last}"
    FIRST_LAST = "{first}{last}"
    LAST_DOT_FIRST = "{last}.{first}"
    UNKNOWN = "unknown"


class DomainScanStatus(str, Enum):
    """Scan lifecycle state stored on a domain document."""

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanJobMode(str, Enum):
    """Queue mode for a scan job."""

    SINGLE = "single"
    BULK = "bulk"


class ScanJobStatus(str, Enum):
    """Queue lifecycle state for a scan job."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class EmailSource(str, Enum):
    """Where an email address was discovered or how it was generated."""

    WEBSITE_CRAWL = "website_crawl"
    CAREERS_PAGE = "careers_page"
    PDF_DOCUMENT = "pdf_document"
    WAYBACK_MACHINE = "wayback_machine"
    GITHUB_OSINT = "github_osint"
    SEARCH_DORK = "search_dork"
    AI_PERMUTATION = "ai_permutation"


class Department(str, Enum):
    """Normalised organizational department."""

    EXECUTIVE = "Executive"
    HR_RECRUITING = "HR & Recruiting"
    MARKETING = "Marketing"
    ENGINEERING = "Engineering"
    SALES = "Sales"
    GENERAL = "General"


class DecisionMakerBadge(str, Enum):
    """Badge shown for decision-maker contacts."""

    CEO = "CEO"
    FOUNDER = "Founder"
    CO_FOUNDER = "Co-Founder"
    PRESIDENT = "President"
    CTO = "CTO"
    CMO = "CMO"
    CFO = "CFO"
    COO = "COO"
    OWNER = "Owner"
    HR_HEAD = "HR Head"
    MARKETING_HEAD = "Marketing Head"
    VP_DIRECTOR = "VP / Director"


class SmtpStatus(str, Enum):
    """Outcome of mailbox verification."""

    VALID = "valid"
    INVALID_DELETED = "invalid_deleted"
    CATCH_ALL = "catch_all"
    BLOCKED_TIMEOUT = "blocked_timeout"
    NO_MX = "no_mx"


class EmailStatusLabel(str, Enum):
    """Human-friendly verification label shown in the dashboard."""

    VERIFIED_ACTIVE = "Verified Active"
    HIGH_CONFIDENCE = "High Confidence"
    RISKY_CATCH_ALL = "Risky / Catch-All"
    INVALID_DELETED = "Invalid / Deleted"


# ---------------------------------------------------------------------------
# Domain normalization
# ---------------------------------------------------------------------------

_DOMAIN_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    """Normalise a domain or URL input to a bare lowercase hostname.

    Accepts values such as ``Example.com``, ``https://www.example.com/about``
    and ``www.example.co.uk``. Rejects IP addresses, credentials, whitespace,
    single-label hosts, and malformed labels.
    """
    if not isinstance(value, str):
        raise ValueError("Domain must be a string.")

    raw = value.strip()
    if not raw:
        raise ValueError("Domain must not be empty.")
    if any(character.isspace() for character in raw):
        raise ValueError("Domain must not contain whitespace.")

    if raw.startswith("//"):
        candidate = f"http:{raw}"
    elif "://" in raw:
        candidate = raw
    else:
        candidate = f"http://{raw}"

    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
    except ValueError as exc:
        raise ValueError("Invalid domain or URL format.") from exc

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Domain input must not contain credentials.")
    if not host:
        raise ValueError("Could not extract a hostname from the input.")

    host = host.rstrip(".").lower()
    if host.startswith("www."):
        host = host[4:]

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Domain contains invalid international characters.") from exc

    is_ip_address = False
    try:
        ipaddress.ip_address(ascii_host)
        is_ip_address = True
    except ValueError:
        is_ip_address = False
    if is_ip_address:
        raise ValueError("IP addresses are not supported; enter a domain name.")

    if len(ascii_host) > 253:
        raise ValueError("Domain must not exceed 253 characters.")

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise ValueError(
            "Domain must include a valid top-level extension (for example, example.com)."
        )
    if any(not _DOMAIN_LABEL_PATTERN.fullmatch(label) for label in labels):
        raise ValueError("Domain contains an invalid label.")
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        raise ValueError("Domain must include a valid top-level extension.")

    return ascii_host


def _blank_to_none(value: Any) -> Any:
    """Convert blank or whitespace-only strings to ``None``."""
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return value


# ---------------------------------------------------------------------------
# Base model configuration
# ---------------------------------------------------------------------------


class EngineModel(BaseModel):
    """Shared base for document models.

    ``use_enum_values`` stores enum members as plain strings so documents can
    be written directly to MongoDB and serialized cleanly by FastAPI.
    """

    model_config = ConfigDict(
        populate_by_name=True,
        str_strip_whitespace=True,
        use_enum_values=True,
        extra="ignore",
        validate_default=True,
    )


class DocumentModel(EngineModel):
    """Base for MongoDB-backed models with an ObjectId mapped to ``id``."""

    id: str | None = Field(
        default=None,
        alias="_id",
        serialization_alias="id",
        description="MongoDB ObjectId represented as a string.",
    )

    def to_mongo(self) -> dict[str, Any]:
        """Return a BSON-friendly dictionary without the Mongo ``_id`` field."""
        return self.model_dump(by_alias=False, exclude={"id"})

    def to_api(self) -> dict[str, Any]:
        """Return a JSON-friendly dictionary with ``id`` instead of ``_id``."""
        return self.model_dump(mode="json", by_alias=True)


class ApiRequestModel(BaseModel):
    """Base for strict API request payloads."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )


# ---------------------------------------------------------------------------
# Nested verification document
# ---------------------------------------------------------------------------


class VerificationResult(EngineModel):
    """Live verification outcome and deliverability score for an email."""

    syntax_valid: bool
    has_mx: bool
    is_disposable: bool
    is_role_based: bool
    is_catch_all: bool
    smtp_status: SmtpStatus
    smtp_code: int | None = Field(default=None, ge=100, le=599)
    smtp_message: str | None = None
    authenticity_score: int = Field(ge=0, le=100)
    status_label: EmailStatusLabel
    last_verified_at: datetime = Field(default_factory=utc_now)


# ---------------------------------------------------------------------------
# MongoDB document models
# ---------------------------------------------------------------------------


class DomainRecord(DocumentModel):
    """Document stored in the ``domains`` collection (Smart Cache metadata)."""

    domain: str = Field(min_length=3, max_length=253)
    company_name: str | None = Field(default=None, max_length=200)
    detected_pattern: EmailPattern = EmailPattern.UNKNOWN
    mx_records: list[str] = Field(default_factory=list)
    is_catch_all: bool = False
    total_emails: int = Field(default=0, ge=0)
    verified_80_plus_count: int = Field(default=0, ge=0)
    jobs_hr_count: int = Field(default=0, ge=0)
    decision_makers_count: int = Field(default=0, ge=0)
    last_scanned_at: datetime = Field(default_factory=utc_now)
    scan_status: DomainScanStatus = DomainScanStatus.RUNNING

    @field_validator("domain", mode="before")
    @classmethod
    def _validate_domain(cls, value: Any) -> str:
        return normalize_domain(value)

    @field_validator("company_name", mode="before")
    @classmethod
    def _validate_company_name(cls, value: Any) -> Any:
        return _blank_to_none(value)

    @field_validator("mx_records")
    @classmethod
    def _normalise_mx_records(cls, value: list[str]) -> list[str]:
        unique_records: list[str] = []
        seen: set[str] = set()
        for item in value:
            host = item.strip().rstrip(".").lower()
            if host and host not in seen:
                seen.add(host)
                unique_records.append(host)
        return unique_records


class EmailRecord(DocumentModel):
    """Document stored in the ``emails`` collection."""

    domain: str = Field(min_length=3, max_length=253)
    email: str = Field(min_length=3, max_length=320)
    first_name: str | None = Field(default=None, max_length=100)
    last_name: str | None = Field(default=None, max_length=100)
    full_name: str | None = Field(default=None, max_length=200)
    job_title: str | None = Field(default=None, max_length=200)
    department: Department = Department.GENERAL
    is_jobs_hr: bool = False
    is_decision_maker: bool = False
    decision_maker_badge: DecisionMakerBadge | None = None
    source: EmailSource
    source_url: str | None = Field(default=None, max_length=4096)
    verification: VerificationResult

    @field_validator("domain", mode="before")
    @classmethod
    def _validate_domain(cls, value: Any) -> str:
        return normalize_domain(value)

    @field_validator("email", mode="before")
    @classmethod
    def _normalise_email(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("Email must be a string.")
        normalised = value.strip().lower()
        if not normalised:
            raise ValueError("Email must not be empty.")
        return normalised

    @field_validator(
        "first_name", "last_name", "full_name", "job_title", "source_url", mode="before"
    )
    @classmethod
    def _normalise_optional_text(cls, value: Any) -> Any:
        return _blank_to_none(value)


class ScanJob(DocumentModel):
    """Document stored in the ``scan_jobs`` collection for live queue progress."""

    job_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), min_length=1, max_length=64
    )
    mode: ScanJobMode
    domains: list[str] = Field(min_length=1, max_length=100)
    total_domains: int = Field(ge=1, le=100)
    completed_domains: int = Field(default=0, ge=0)
    current_domain: str | None = None
    force_rescan: bool = False
    quick: bool = False
    status: ScanJobStatus = ScanJobStatus.QUEUED
    stage: str | None = Field(default=None, max_length=32)
    stage_index: int | None = Field(default=None, ge=0, le=20)
    stage_progress: float = Field(default=0.0, ge=0.0, le=1.0)
    progress: int = Field(default=0, ge=0, le=100)
    failed_domains: list[str] = Field(default_factory=list, max_length=100)
    cancel_requested: bool = False
    logs: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("failed_domains", mode="before")
    @classmethod
    def _normalise_failed_domains(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise ValueError("failed_domains must be a list of domain names.")
        normalised: list[str] = []
        seen: set[str] = set()
        for item in value:
            domain = normalize_domain(item)
            if domain not in seen:
                seen.add(domain)
                normalised.append(domain)
        return normalised

    @field_validator("stage", mode="before")
    @classmethod
    def _normalise_stage(cls, value: Any) -> str | None:
        cleaned = _blank_to_none(value)
        if cleaned is None:
            return None
        return str(cleaned).strip().lower()[:32] or None

    @field_validator("domains", mode="before")
    @classmethod
    def _normalise_domains(cls, value: Any) -> list[str]:
        if isinstance(value, (str, bytes)) or value is None:
            raise ValueError("domains must be a list of domain names.")
        normalised: list[str] = []
        seen: set[str] = set()
        for item in value:
            domain = normalize_domain(item)
            if domain not in seen:
                seen.add(domain)
                normalised.append(domain)
        return normalised

    @field_validator("current_domain", mode="before")
    @classmethod
    def _normalise_current_domain(cls, value: Any) -> str | None:
        cleaned = _blank_to_none(value)
        if cleaned is None:
            return None
        return normalize_domain(cleaned)

    @model_validator(mode="after")
    def _validate_job_counts(self) -> "ScanJob":
        if self.total_domains != len(self.domains):
            raise ValueError("total_domains must equal the number of queued domains.")
        if self.completed_domains > self.total_domains:
            raise ValueError("completed_domains cannot exceed total_domains.")
        return self


# ---------------------------------------------------------------------------
# API request models
# ---------------------------------------------------------------------------


class DomainScanRequest(ApiRequestModel):
    """Body for ``POST /api/scan/single``."""

    domain: str = Field(min_length=1, max_length=2048)
    force_rescan: bool = False
    quick: bool = False

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str) -> str:
        return normalize_domain(value)


class BulkScanRequest(ApiRequestModel):
    """JSON body for queueing up to 100 unique domains."""

    domains: list[str] = Field(min_length=1, max_length=100)
    force_rescan: bool = False
    quick: bool = False

    @field_validator("domains")
    @classmethod
    def _normalise_domains(cls, value: list[str]) -> list[str]:
        normalised: list[str] = []
        seen: set[str] = set()
        for item in value:
            domain = normalize_domain(item)
            if domain not in seen:
                seen.add(domain)
                normalised.append(domain)
        if not normalised:
            raise ValueError("At least one valid domain is required.")
        return normalised


# ---------------------------------------------------------------------------
# API response models
# ---------------------------------------------------------------------------


class HealthResponse(BaseModel):
    """Response for ``GET /api/health``."""

    status: Literal["ok", "degraded"]
    mongodb: Literal["connected", "disconnected"]
    gemini_api_key_configured: bool
    database: str
    version: str


class DomainDetailResponse(BaseModel):
    """Domain summary together with its matching email records."""

    domain: DomainRecord
    emails: list[EmailRecord]


class SingleScanResponse(BaseModel):
    """Response for a cached lookup or a newly queued single-domain scan."""

    cached: bool
    job_id: str | None = None
    status: str
    domain: str
    result: DomainDetailResponse | None = None


class BulkScanResponse(BaseModel):
    """Response returned after queueing a bulk scan."""

    job_id: str
    status: str
    total_domains: int
    domains: list[str]


class DomainListResponse(BaseModel):
    """Response for ``GET /api/domains``."""

    total: int = Field(ge=0)
    domains: list[DomainRecord]


class JobListResponse(BaseModel):
    """Response for ``GET /api/jobs`` (recent jobs without log bodies)."""

    total: int = Field(ge=0)
    jobs: list[ScanJob]


class DeleteDomainResponse(BaseModel):
    """Response for ``DELETE /api/domains/{domain}``."""

    domain: str
    deleted: bool
    message: str


class GeminiTestResponse(BaseModel):
    """Response for ``POST /api/gemini/test``."""

    ok: bool
    configured: bool
    model: str | None = None
    latency_ms: int | None = Field(default=None, ge=0)
    message: str
    error: str | None = None
