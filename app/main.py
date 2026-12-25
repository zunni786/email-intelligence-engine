"""FastAPI application for the Email Intelligence Engine.

Serves the local dashboard, exposes the scan, job, domain, and CSV export
REST API, and keeps all blocking MongoDB/pipeline work off the event loop.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from pymongo.errors import PyMongoError
from starlette.concurrency import run_in_threadpool

from app.config import Settings, get_settings
from app.database import MongoDatabase, close_database, get_database
from app.models import (
    BulkScanRequest,
    BulkScanResponse,
    DeleteDomainResponse,
    DomainDetailResponse,
    DomainListResponse,
    DomainScanRequest,
    EmailRecord,
    GeminiTestResponse,
    HealthResponse,
    JobListResponse,
    ScanJob,
    ScanJobStatus,
    SingleScanResponse,
    normalize_domain,
)
from app.services.orchestrator import ScanOrchestrator

logger = logging.getLogger(__name__)

MAX_BULK_UPLOAD_BYTES = 2 * 1024 * 1024
MAX_BULK_TEXT_CHARS = 200_000
BULK_ALLOWED_SUFFIXES = frozenset({".txt", ".csv"})
BULK_HEADER_TOKENS = frozenset(
    {
        "domain",
        "domains",
        "domain name",
        "website",
        "websites",
        "url",
        "urls",
        "company",
        "company name",
        "company_name",
        "name",
        "notes",
        "note",
        "description",
        "industry",
        "country",
    }
)
ExportKind = Literal["all", "verified80", "jobs-hr"]
EXPORT_SPECS: dict[str, dict[str, Any]] = {
    "all": {
        "filename": "all_emails.csv",
        "tab": "all",
        "min_score": 0,
    },
    "verified80": {
        "filename": "verified_80plus.csv",
        "tab": "all",
        "min_score": 80,
    },
    "jobs-hr": {
        "filename": "jobs_hr_emails.csv",
        "tab": "jobs_hr",
        "min_score": 0,
    },
}
CSV_COLUMNS = (
    "domain",
    "email",
    "first_name",
    "last_name",
    "full_name",
    "job_title",
    "department",
    "is_jobs_hr",
    "is_decision_maker",
    "decision_maker_badge",
    "source",
    "source_url",
    "syntax_valid",
    "has_mx",
    "is_disposable",
    "is_role_based",
    "is_catch_all",
    "smtp_status",
    "smtp_code",
    "smtp_message",
    "authenticity_score",
    "status_label",
    "last_verified_at",
)
ACTIVE_JOB_STATUSES = frozenset(
    {ScanJobStatus.QUEUED.value, ScanJobStatus.RUNNING.value}
)


# ---------------------------------------------------------------------------
# Request parsing helpers
# ---------------------------------------------------------------------------


def _validation_detail(exc: ValidationError) -> list[dict[str, Any]]:
    """Convert a Pydantic validation error into a readable API error list."""
    return [
        {
            "loc": [str(part) for part in error.get("loc", ())],
            "msg": str(error.get("msg", "Invalid value.")),
        }
        for error in exc.errors()
    ]


def _parse_bool_flag(value: object, *, name: str = "force_rescan") -> bool:
    """Parse a JSON-like or form boolean flag without accepting ambiguity."""
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    raise ValueError(f"{name} must be true or false.")


def _decode_upload(data: bytes) -> str:
    """Decode an uploaded .txt/.csv file using common spreadsheet encodings."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        pass
    try:
        return data.decode("cp1252")
    except UnicodeDecodeError as exc:
        raise ValueError(
            "The uploaded file could not be decoded. Save it as UTF-8 CSV or TXT."
        ) from exc


def parse_domains_text(text: str) -> list[str]:
    """Parse newline/comma/semicolon/tab separated domains or URLs.

    Supports plain text lists, single-column CSV files with or without a
    header row, and CSV rows where the domain is one of several columns.
    Invalid entries raise ``ValueError`` so a bad upload never starts a job.
    """
    if not isinstance(text, str):
        raise ValueError("Domain text must be a string.")
    cleaned = text.lstrip("\ufeff")
    if len(cleaned) > MAX_BULK_TEXT_CHARS:
        raise ValueError(
            f"Domain text exceeds the {MAX_BULK_TEXT_CHARS:,} character limit."
        )
    raw_lines = cleaned.splitlines()
    lines = [
        line
        for line in raw_lines
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not lines:
        return []

    sample = "\n".join(lines[:10])
    delimiter = ","
    if "," not in sample:
        if ";" in sample:
            delimiter = ";"
        elif "\t" in sample:
            delimiter = "\t"

    try:
        rows = list(
            csv.reader(
                io.StringIO("\n".join(lines)),
                delimiter=delimiter,
                skipinitialspace=True,
            )
        )
    except csv.Error as exc:
        raise ValueError(f"Could not parse the domain list: {exc}") from exc

    domains: list[str] = []
    seen: set[str] = set()
    invalid: list[str] = []
    for row in rows:
        cells = [cell.strip() for cell in row if cell and cell.strip()]
        if not cells:
            continue
        first_cell = cells[0].lstrip("\ufeff").strip()
        if first_cell.casefold() in BULK_HEADER_TOKENS:
            continue

        parsed: str | None = None
        for cell in cells:
            candidate = cell.strip().strip('"').strip("'")
            if not candidate or candidate.startswith("#"):
                continue
            try:
                parsed = normalize_domain(candidate)
            except ValueError:
                continue
            break
        if parsed is None:
            invalid.append(first_cell)
            continue
        if parsed not in seen:
            seen.add(parsed)
            domains.append(parsed)

    if invalid:
        preview = ", ".join(repr(item) for item in invalid[:5])
        remainder = (
            f" and {len(invalid) - 5} more" if len(invalid) > 5 else ""
        )
        raise ValueError(
            f"Invalid domain entries: {preview}{remainder}. Use plain domains "
            "or URLs such as example.com or https://www.example.com."
        )
    return domains


def _merge_domains(*groups: list[str]) -> list[str]:
    """Merge domain groups while keeping order and removing duplicates."""
    merged: list[str] = []
    seen: set[str] = set()
    for group in groups:
        for domain in group:
            if domain not in seen:
                seen.add(domain)
                merged.append(domain)
    return merged


def _check_bulk_limit(domains: list[str], settings: Settings) -> None:
    if not domains:
        raise ValueError("Enter or upload at least one domain.")
    limit = int(settings.bulk_max_domains)
    if len(domains) > limit:
        raise ValueError(
            f"Bulk scans support at most {limit} domains "
            f"(received {len(domains)} unique domains)."
        )


async def _read_bulk_request(
    request: Request, settings: Settings
) -> tuple[list[str], bool, bool]:
    """Read either a JSON bulk payload or a multipart/urlencoded upload.

    Returns ``(domains, force_rescan, quick)``.
    """
    content_type = request.headers.get("content-type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()

    if media_type == "application/json":
        try:
            payload = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Request body must be valid JSON.",
            ) from exc
        try:
            parsed = BulkScanRequest.model_validate(payload)
        except ValidationError as exc:
            raise HTTPException(
                status_code=422,
                detail=_validation_detail(exc),
            ) from exc
        return (
            list(parsed.domains),
            bool(parsed.force_rescan),
            bool(parsed.quick),
        )

    if media_type not in {
        "multipart/form-data",
        "application/x-www-form-urlencoded",
    }:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=(
                "Send JSON, multipart/form-data, or "
                "application/x-www-form-urlencoded."
            ),
        )

    try:
        form = await request.form(
            max_files=10,
            max_fields=20,
            max_part_size=MAX_BULK_TEXT_CHARS + 4096,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not read the submitted form data.",
        ) from exc

    try:
        flags: dict[str, bool] = {}
        for flag_name in ("force_rescan", "quick"):
            raw_value = form.get(flag_name)
            if raw_value is not None and not isinstance(raw_value, str):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"{flag_name} must be true or false.",
                )
            try:
                flags[flag_name] = _parse_bool_flag(raw_value, name=flag_name)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
                ) from exc
        force_rescan = flags["force_rescan"]
        quick = flags["quick"]

        text_parts: list[str] = []
        for key in ("domains", "text"):
            value = form.get(key)
            if isinstance(value, str) and value.strip():
                text_parts.append(value)

        uploads: list[Any] = []
        for key in ("file", "upload", "domains_file", "domains"):
            value = form.get(key)
            if value is not None and not isinstance(value, str):
                uploads.append(value)
            elif key == "domains" and isinstance(value, str) and value.strip():
                # Already captured above for the textarea field.
                continue

        groups: list[list[str]] = []
        for upload in uploads:
            filename = str(getattr(upload, "filename", "") or "")
            suffix = Path(filename).suffix.lower() if filename else ""
            if suffix and suffix not in BULK_ALLOWED_SUFFIXES:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        "Only .txt and .csv domain files are supported. "
                        "Excel workbooks are not accepted."
                    ),
                )
            try:
                data = await upload.read(MAX_BULK_UPLOAD_BYTES + 1)
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Could not read the uploaded file.",
                ) from exc
            if len(data) > MAX_BULK_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="Uploaded files must be 2 MB or smaller.",
                )
            if not data.strip():
                continue
            try:
                decoded = _decode_upload(data)
                groups.append(parse_domains_text(decoded))
            except ValueError as exc:
                label = filename or "Uploaded file"
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"{label}: {exc}",
                ) from exc

        for part in text_parts:
            try:
                groups.append(parse_domains_text(part))
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
                ) from exc

        domains = _merge_domains(*groups)
        try:
            _check_bulk_limit(domains, settings)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc
        return domains, force_rescan, quick
    finally:
        for upload in uploads if "uploads" in locals() else []:
            close = getattr(upload, "close", None)
            if close is not None:
                try:
                    await close()
                except Exception:
                    logger.debug("Could not close upload file handle.", exc_info=True)


# ---------------------------------------------------------------------------
# CSV helper functions
# ---------------------------------------------------------------------------


def _csv_safe(value: Any) -> Any:
    """Return a CSV cell value safely neutralising spreadsheet formulas."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return value.isoformat()
    text = str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def _email_record_to_row(record: EmailRecord) -> list[Any]:
    verification = record.verification
    return [
        _csv_safe(record.domain),
        _csv_safe(record.email),
        _csv_safe(record.first_name),
        _csv_safe(record.last_name),
        _csv_safe(record.full_name),
        _csv_safe(record.job_title),
        _csv_safe(record.department),
        _csv_safe(record.is_jobs_hr),
        _csv_safe(record.is_decision_maker),
        _csv_safe(record.decision_maker_badge),
        _csv_safe(record.source),
        _csv_safe(record.source_url),
        _csv_safe(verification.syntax_valid),
        _csv_safe(verification.has_mx),
        _csv_safe(verification.is_disposable),
        _csv_safe(verification.is_role_based),
        _csv_safe(verification.is_catch_all),
        _csv_safe(verification.smtp_status),
        _csv_safe(verification.smtp_code),
        _csv_safe(verification.smtp_message),
        _csv_safe(verification.authenticity_score),
        _csv_safe(verification.status_label),
        _csv_safe(verification.last_verified_at),
    ]


def _build_csv_response(records: list[EmailRecord], filename: str) -> Response:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for record in records:
        writer.writerow(_email_record_to_row(record))
    payload = ("\ufeff" + buffer.getvalue()).encode("utf-8")
    return Response(
        content=payload,
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------


def create_app(
    settings: Settings | None = None,
    *,
    database: MongoDatabase | None = None,
    orchestrator: ScanOrchestrator | None = None,
) -> FastAPI:
    """Build the FastAPI application with injectable settings/DB/orchestrator."""
    app_settings = settings or get_settings()
    owns_database = database is None and orchestrator is None
    if database is not None:
        app_database = database
    elif orchestrator is not None:
        app_database = orchestrator.database
    else:
        app_database = get_database()

    app_orchestrator = orchestrator or ScanOrchestrator(
        app_settings, database=app_database
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        """Ping MongoDB, prepare indexes, and mark interrupted jobs failed."""
        running_settings: Settings = application.state.settings
        running_database: MongoDatabase = application.state.database
        try:
            connected = await run_in_threadpool(running_database.ping)
            if connected:
                await run_in_threadpool(running_database.ensure_indexes)
                interrupted = await run_in_threadpool(
                    running_database.mark_interrupted_jobs_failed
                )
                logger.info(
                    "MongoDB connected: database=%s, interrupted_jobs_failed=%d",
                    running_settings.mongo_db_name,
                    interrupted,
                )
            else:
                logger.warning(
                    "MongoDB is not reachable at %s. The API will start and "
                    "report 'degraded' from /api/health until MongoDB is running.",
                    running_settings.mongo_uri,
                )
        except Exception:
            logger.exception(
                "MongoDB startup initialization failed. Check that the local "
                "MongoDB service is running and that MONGO_URI is correct."
            )

        try:
            yield
        finally:
            try:
                await run_in_threadpool(application.state.orchestrator.shutdown)
            except Exception:
                logger.exception("Error while stopping the scan queue worker.")
            if application.state.owns_database:
                try:
                    await run_in_threadpool(close_database)
                except Exception:
                    logger.exception("Error while closing the MongoDB connection.")

    application = FastAPI(
        title=f"{app_settings.app_name} API",
        version=app_settings.app_version,
        description=(
            "Local, free, unlimited email discovery, enrichment, and live SMTP "
            "verification engine."
        ),
        lifespan=lifespan,
    )
    application.state.settings = app_settings
    application.state.database = app_database
    application.state.orchestrator = app_orchestrator
    application.state.owns_database = owns_database

    static_dir = app_settings.static_dir
    application.mount(
        "/static",
        StaticFiles(directory=str(static_dir)),
        name="static",
    )

    @application.exception_handler(PyMongoError)
    async def mongo_error_handler(
        request: Request, exc: PyMongoError
    ) -> JSONResponse:
        logger.exception(
            "MongoDB operation failed for %s %s", request.method, request.url.path
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": (
                    "MongoDB is unavailable. Check that the local MongoDB "
                    "service is running and try again."
                )
            },
        )

    def _orchestrator(request: Request) -> ScanOrchestrator:
        return request.app.state.orchestrator

    def _database(request: Request) -> MongoDatabase:
        return request.app.state.database

    def _domain_or_400(raw_domain: str) -> str:
        try:
            return normalize_domain(raw_domain)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc

    @application.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        """Serve the local dashboard page."""
        index_path = app_settings.static_dir / "index.html"
        if not index_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Dashboard asset static/index.html is missing.",
            )
        return FileResponse(
            index_path,
            media_type="text/html",
            headers={"Cache-Control": "no-cache"},
        )

    @application.get(
        "/api/health",
        response_model=HealthResponse,
        tags=["system"],
        summary="Check API, MongoDB, and Gemini key configuration",
    )
    def health_check(request: Request) -> JSONResponse:
        """Report API liveness, local MongoDB connectivity, and Gemini key presence."""
        running_settings: Settings = request.app.state.settings
        try:
            mongodb_connected = bool(_database(request).ping())
        except Exception:
            logger.exception("MongoDB health ping failed.")
            mongodb_connected = False
        payload = HealthResponse(
            status="ok" if mongodb_connected else "degraded",
            mongodb="connected" if mongodb_connected else "disconnected",
            gemini_api_key_configured=running_settings.gemini_key_configured,
            database=running_settings.mongo_db_name,
            version=running_settings.app_version,
        )
        return JSONResponse(
            status_code=(
                status.HTTP_200_OK
                if mongodb_connected
                else status.HTTP_503_SERVICE_UNAVAILABLE
            ),
            content=payload.model_dump(mode="json"),
        )

    @application.post(
        "/api/gemini/test",
        response_model=GeminiTestResponse,
        tags=["system"],
        summary="Run a live Gemini API test and report model, latency, or error",
    )
    def gemini_test(request: Request) -> GeminiTestResponse:
        """Send a minimal live Gemini request to verify key, models, and latency."""
        result = _orchestrator(request).test_gemini_connection()
        return GeminiTestResponse(**result)

    @application.post(
        "/api/scan/single",
        response_model=SingleScanResponse,
        tags=["scan"],
        summary="Load a cached domain or queue a single-domain scan",
    )
    def scan_single(payload: DomainScanRequest, request: Request) -> SingleScanResponse:
        """Return Smart Cache data immediately, or queue a fresh scan job."""
        try:
            return _orchestrator(request).submit_single(
                payload.domain,
                force_rescan=payload.force_rescan,
                quick=payload.quick,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc

    @application.post(
        "/api/scan/bulk",
        response_model=BulkScanResponse,
        tags=["scan"],
        summary="Queue a bulk scan from JSON or a .txt/.csv upload",
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": BulkScanRequest.model_json_schema()
                    },
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "domains": {
                                    "type": "string",
                                    "description": (
                                        "Newline-separated domains, optionally "
                                        "with a header row."
                                    ),
                                },
                                "file": {
                                    "type": "string",
                                    "format": "binary",
                                    "description": (
                                        "A .txt or .csv file (maximum 2 MB) "
                                        "containing domains."
                                    ),
                                },
                                "force_rescan": {
                                    "type": "boolean",
                                    "default": False,
                                },
                                "quick": {
                                    "type": "boolean",
                                    "default": False,
                                    "description": (
                                        "Quick scan: fewer pages/PDFs and "
                                        "GitHub-only OSINT."
                                    ),
                                },
                            },
                        }
                    },
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "domains": {"type": "string"},
                                "force_rescan": {
                                    "type": "boolean",
                                    "default": False,
                                },
                                "quick": {
                                    "type": "boolean",
                                    "default": False,
                                },
                            },
                            "required": ["domains"],
                        }
                    },
                },
            }
        },
    )
    async def scan_bulk(request: Request) -> BulkScanResponse:
        """Queue a deduplicated bulk scan of up to ``BULK_MAX_DOMAINS``."""
        running_settings: Settings = request.app.state.settings
        domains, force_rescan, quick = await _read_bulk_request(
            request, running_settings
        )
        orchestrator = _orchestrator(request)
        try:
            return await run_in_threadpool(
                partial(
                    orchestrator.submit_bulk,
                    domains,
                    force_rescan=force_rescan,
                    quick=quick,
                )
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc

    @application.get(
        "/api/jobs/{job_id}",
        response_model=ScanJob,
        tags=["scan"],
        summary="Read live scan job progress and logs",
    )
    def get_job(job_id: str, request: Request) -> ScanJob:
        """Return persisted queue progress, current domain, and log lines."""
        job = _orchestrator(request).get_job(job_id)
        if job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan job not found.",
            )
        return job

    @application.get(
        "/api/jobs",
        response_model=JobListResponse,
        tags=["scan"],
        summary="List recent scan jobs with status and progress",
    )
    def list_jobs(
        request: Request,
        limit: int = Query(default=20, ge=1, le=100),
    ) -> JobListResponse:
        """List recent scan jobs newest first (log bodies omitted for speed)."""
        total, jobs = _orchestrator(request).list_jobs(limit=limit)
        return JobListResponse(total=total, jobs=jobs)

    @application.post(
        "/api/jobs/{job_id}/cancel",
        response_model=ScanJob,
        tags=["scan"],
        summary="Cancel a queued job or request cancellation of a running job",
    )
    def cancel_job(job_id: str, request: Request) -> ScanJob:
        """Cancel a queued job immediately or stop a running job after its step."""
        job, outcome = _orchestrator(request).cancel_job(job_id)
        if job is None or outcome == "not_found":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan job not found.",
            )
        if outcome == "finished":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Scan job has already finished and cannot be cancelled.",
            )
        return job

    @application.post(
        "/api/jobs/{job_id}/retry-failed",
        response_model=BulkScanResponse,
        tags=["scan"],
        summary="Queue a fresh bulk job containing only a job's failed domains",
    )
    def retry_failed_job(job_id: str, request: Request) -> BulkScanResponse:
        """Re-scan only the domains that failed in a finished job."""
        orchestrator = _orchestrator(request)
        source = orchestrator.get_job(job_id)
        if source is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan job not found.",
            )
        if source.status in ACTIVE_JOB_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Wait for the scan job to finish before retrying failed domains."
                ),
            )
        if not source.failed_domains:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This scan job has no failed domains to retry.",
            )
        try:
            return orchestrator.submit_bulk(
                list(source.failed_domains),
                force_rescan=True,
                quick=bool(source.quick),
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc

    @application.get(
        "/api/domains",
        response_model=DomainListResponse,
        tags=["domains"],
        summary="List or search cached domains",
    )
    def list_domains(
        request: Request,
        search: str | None = Query(default=None, max_length=200),
        limit: int = Query(default=100, ge=1, le=200),
        skip: int = Query(default=0, ge=0),
    ) -> DomainListResponse:
        """List scanned domains from MongoDB Smart Cache, newest first."""
        database = _database(request)
        domains = database.list_domains(search=search, limit=limit, skip=skip)
        total = database.count_domains(search=search)
        return DomainListResponse(total=total, domains=domains)

    @application.get(
        "/api/domains/{domain}",
        response_model=DomainDetailResponse,
        tags=["domains"],
        summary="Load a cached domain with filterable email records",
    )
    def domain_detail(
        domain: str,
        request: Request,
        tab: Literal["all", "jobs_hr", "decision_makers"] = Query(default="all"),
        min_score: int = Query(default=0, ge=0, le=100),
        search: str | None = Query(default=None, max_length=200),
    ) -> DomainDetailResponse:
        """Return the domain summary and emails filtered by tab, score, or text."""
        normalised = _domain_or_400(domain)
        try:
            detail = _orchestrator(request).get_cached_result(
                normalised, tab=tab, min_score=min_score, search=search
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            ) from exc
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"No cached results found for {normalised}. "
                    "Run a scan first."
                ),
            )
        return detail

    @application.delete(
        "/api/domains/{domain}",
        response_model=DeleteDomainResponse,
        tags=["domains"],
        summary="Delete a cached domain and all of its stored emails",
    )
    def delete_domain(domain: str, request: Request) -> DeleteDomainResponse:
        """Remove one domain summary and its email rows from the Smart Cache."""
        normalised = _domain_or_400(domain)
        deleted = _database(request).delete_domain(normalised)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No cached results found for {normalised}.",
            )
        return DeleteDomainResponse(
            domain=normalised,
            deleted=True,
            message=f"Deleted cached results for {normalised}.",
        )

    def _export_domain(request: Request, domain: str, kind: ExportKind) -> Response:
        spec = EXPORT_SPECS[kind]
        normalised = _domain_or_400(domain)
        database = _database(request)
        if database.get_domain(normalised) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"No cached results found for {normalised}. "
                    "Run a scan before exporting."
                ),
            )
        records = database.list_emails(
            normalised,
            tab=spec["tab"],
            min_score=spec["min_score"],
        )
        return _build_csv_response(
            records, f"{normalised}_{spec['filename']}"
        )

    @application.get(
        "/api/export/{domain}/all",
        tags=["exports"],
        summary="Download all emails for a domain as CSV",
        responses={200: {"content": {"text/csv": {}}}},
    )
    def export_domain_all(domain: str, request: Request) -> Response:
        """Download ``{domain}_all_emails.csv``."""
        return _export_domain(request, domain, "all")

    @application.get(
        "/api/export/{domain}/verified80",
        tags=["exports"],
        summary="Download only 80%+ verified emails for a domain as CSV",
        responses={200: {"content": {"text/csv": {}}}},
    )
    def export_domain_verified80(domain: str, request: Request) -> Response:
        """Download ``{domain}_verified_80plus.csv``."""
        return _export_domain(request, domain, "verified80")

    @application.get(
        "/api/export/{domain}/jobs-hr",
        tags=["exports"],
        summary="Download only Jobs/HR emails for a domain as CSV",
        responses={200: {"content": {"text/csv": {}}}},
    )
    def export_domain_jobs_hr(domain: str, request: Request) -> Response:
        """Download ``{domain}_jobs_hr_emails.csv``."""
        return _export_domain(request, domain, "jobs-hr")

    def _export_job(request: Request, job_id: str, kind: ExportKind) -> Response:
        spec = EXPORT_SPECS[kind]
        orchestrator = _orchestrator(request)
        job = orchestrator.get_job(job_id)
        if job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan job not found.",
            )
        if job.status in ACTIVE_JOB_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Bulk export becomes available after the scan job finishes."
                ),
            )
        database = _database(request)
        records: list[EmailRecord] = []
        for domain in job.domains:
            if database.get_domain(domain) is None:
                continue
            records.extend(
                database.list_emails(
                    domain,
                    tab=spec["tab"],
                    min_score=spec["min_score"],
                )
            )
        filename = f"bulk_{job.job_id[:8]}_{spec['filename']}"
        return _build_csv_response(records, filename)

    @application.get(
        "/api/export/job/{job_id}/all",
        tags=["exports"],
        summary="Download all emails across a completed scan job as CSV",
        responses={200: {"content": {"text/csv": {}}}},
    )
    def export_job_all(job_id: str, request: Request) -> Response:
        """Download all emails saved for every cached domain in a job."""
        return _export_job(request, job_id, "all")

    @application.get(
        "/api/export/job/{job_id}/verified80",
        tags=["exports"],
        summary="Download 80%+ verified emails across a scan job as CSV",
        responses={200: {"content": {"text/csv": {}}}},
    )
    def export_job_verified80(job_id: str, request: Request) -> Response:
        """Download only 80%+ verified emails across a job's cached domains."""
        return _export_job(request, job_id, "verified80")

    @application.get(
        "/api/export/job/{job_id}/jobs-hr",
        tags=["exports"],
        summary="Download Jobs/HR emails across a scan job as CSV",
        responses={200: {"content": {"text/csv": {}}}},
    )
    def export_job_jobs_hr(job_id: str, request: Request) -> Response:
        """Download only Jobs/HR emails across a job's cached domains."""
        return _export_job(request, job_id, "jobs-hr")

    return application


app = create_app()
