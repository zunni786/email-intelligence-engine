"""Local MongoDB access layer, indexes, and Smart Cache CRUD operations."""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from functools import lru_cache
from typing import Any, TypeVar

from pymongo import (
    ASCENDING,
    DESCENDING,
    IndexModel,
    MongoClient,
    ReturnDocument,
    UpdateOne,
)
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import PyMongoError

from app.config import get_settings
from app.models import (
    DomainRecord,
    DocumentModel,
    EmailRecord,
    ScanJob,
    ScanJobMode,
    ScanJobStatus,
    normalize_domain,
    utc_now,
)

DOMAINS_COLLECTION = "domains"
EMAILS_COLLECTION = "emails"
SCAN_JOBS_COLLECTION = "scan_jobs"

MAX_BULK_DOMAINS = 100
MAX_JOB_LOG_ENTRIES = 5000
EMAIL_UPSERT_CHUNK_SIZE = 500
VALID_EMAIL_TABS = frozenset({"all", "jobs_hr", "decision_makers"})
TERMINAL_JOB_STATUSES = frozenset(
    {
        ScanJobStatus.COMPLETED.value,
        ScanJobStatus.FAILED.value,
        ScanJobStatus.CANCELLED.value,
    }
)

DocumentT = TypeVar("DocumentT", bound=DocumentModel)
_UNSET = object()


def _doc_to_model(
    model_cls: type[DocumentT], document: dict[str, Any] | None
) -> DocumentT | None:
    """Convert a raw MongoDB document into a Pydantic model."""
    if document is None:
        return None
    payload = dict(document)
    if "_id" in payload:
        payload["_id"] = str(payload["_id"])
    return model_cls.model_validate(payload)


def _log_timestamp() -> str:
    """Return an ISO-8601 UTC timestamp suitable for job log lines."""
    return utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def _format_log_line(level: str, message: str) -> str:
    """Format one single-line, timestamped job log entry."""
    clean_level = (level or "INFO").strip().upper() or "INFO"
    clean_message = " ".join(
        line.strip() for line in str(message).splitlines() if line.strip()
    ).strip()
    if not clean_message:
        raise ValueError("Log message must not be empty.")
    return f"[{_log_timestamp()}] [{clean_level}] {clean_message}"


def _normalise_domain_sequence(domains: Sequence[str]) -> list[str]:
    """Normalise and de-duplicate domains while preserving their input order."""
    if isinstance(domains, (str, bytes)):
        raise ValueError(
            "domains must be a sequence of domain names, not a single string."
        )
    normalised: list[str] = []
    seen: set[str] = set()
    for item in domains:
        domain = normalize_domain(item)
        if domain not in seen:
            seen.add(domain)
            normalised.append(domain)
    if not normalised:
        raise ValueError("At least one domain is required.")
    return normalised


def _canonicalise_email(
    record: EmailRecord, *, forced_domain: str | None = None
) -> EmailRecord:
    """Return a validated email record with canonical domain/email casing."""
    payload = record.to_mongo()
    payload["domain"] = normalize_domain(forced_domain or record.domain)
    payload["email"] = record.email.strip().lower()
    return EmailRecord.model_validate(payload)


def _dedupe_email_records(
    records: Sequence[EmailRecord], *, forced_domain: str | None = None
) -> list[EmailRecord]:
    """Canonicalise records and keep the last occurrence of each domain/email pair."""
    unique: dict[tuple[str, str], EmailRecord] = {}
    for record in records:
        canonical = _canonicalise_email(record, forced_domain=forced_domain)
        unique[(canonical.domain, canonical.email)] = canonical
    return list(unique.values())


class MongoDatabase:
    """Thread-safe synchronous MongoDB wrapper for the local engine.

    PyMongo's ``MongoClient`` maintains its own connection pool and is safe to
    share across FastAPI worker threads. The client connects lazily so the web
    server can start and report a degraded health status even when MongoDB is
    temporarily unavailable.
    """

    def __init__(
        self,
        uri: str,
        db_name: str,
        *,
        connect_timeout_ms: int = 5000,
        server_selection_timeout_ms: int = 5000,
    ) -> None:
        if not uri.startswith(("mongodb://", "mongodb+srv://")):
            raise ValueError(
                "MongoDB URI must start with mongodb:// or mongodb+srv://."
            )
        if not db_name.strip():
            raise ValueError("MongoDB database name must not be empty.")

        self._client: MongoClient[dict[str, Any]] = MongoClient(
            uri,
            tz_aware=True,
            connectTimeoutMS=connect_timeout_ms,
            serverSelectionTimeoutMS=server_selection_timeout_ms,
            maxPoolSize=50,
            retryWrites=True,
            appname="email-intelligence-engine",
        )
        self._db: Database[dict[str, Any]] = self._client[db_name]
        self._domains: Collection[dict[str, Any]] = self._db[DOMAINS_COLLECTION]
        self._emails: Collection[dict[str, Any]] = self._db[EMAILS_COLLECTION]
        self._scan_jobs: Collection[dict[str, Any]] = self._db[SCAN_JOBS_COLLECTION]

    # ------------------------------------------------------------------
    # Connection helpers
    # ------------------------------------------------------------------

    @property
    def client(self) -> MongoClient[dict[str, Any]]:
        """Underlying PyMongo client."""
        return self._client

    @property
    def database(self) -> Database[dict[str, Any]]:
        """Underlying PyMongo database."""
        return self._db

    @property
    def domains(self) -> Collection[dict[str, Any]]:
        """The ``domains`` collection."""
        return self._domains

    @property
    def emails(self) -> Collection[dict[str, Any]]:
        """The ``emails`` collection."""
        return self._emails

    @property
    def scan_jobs(self) -> Collection[dict[str, Any]]:
        """The ``scan_jobs`` collection."""
        return self._scan_jobs

    def ping(self) -> bool:
        """Return ``True`` when MongoDB answers a ping within the timeout."""
        try:
            self._db.command("ping")
            return True
        except (PyMongoError, OSError):
            return False

    def ensure_indexes(self) -> dict[str, list[str]]:
        """Create all required indexes idempotently and return their names."""
        domain_indexes = self._domains.create_indexes(
            [
                IndexModel(
                    [("domain", ASCENDING)],
                    name="uq_domains_domain",
                    unique=True,
                ),
                IndexModel(
                    [("last_scanned_at", DESCENDING)],
                    name="ix_domains_last_scanned_at",
                ),
                IndexModel(
                    [("scan_status", ASCENDING)],
                    name="ix_domains_scan_status",
                ),
            ]
        )
        email_indexes = self._emails.create_indexes(
            [
                IndexModel(
                    [("domain", ASCENDING), ("email", ASCENDING)],
                    name="uq_emails_domain_email",
                    unique=True,
                ),
                IndexModel(
                    [("domain", ASCENDING), ("is_jobs_hr", ASCENDING)],
                    name="ix_emails_domain_jobs_hr",
                ),
                IndexModel(
                    [("domain", ASCENDING), ("is_decision_maker", ASCENDING)],
                    name="ix_emails_domain_decision_makers",
                ),
                IndexModel(
                    [
                        ("domain", ASCENDING),
                        ("verification.authenticity_score", DESCENDING),
                    ],
                    name="ix_emails_domain_score",
                ),
                IndexModel(
                    [("is_jobs_hr", ASCENDING)],
                    name="ix_emails_jobs_hr",
                ),
                IndexModel(
                    [("is_decision_maker", ASCENDING)],
                    name="ix_emails_decision_maker",
                ),
            ]
        )
        scan_job_indexes = self._scan_jobs.create_indexes(
            [
                IndexModel(
                    [("job_id", ASCENDING)],
                    name="uq_scan_jobs_job_id",
                    unique=True,
                ),
                IndexModel(
                    [("status", ASCENDING)],
                    name="ix_scan_jobs_status",
                ),
                IndexModel(
                    [("created_at", DESCENDING)],
                    name="ix_scan_jobs_created_at",
                ),
            ]
        )
        return {
            DOMAINS_COLLECTION: domain_indexes,
            EMAILS_COLLECTION: email_indexes,
            SCAN_JOBS_COLLECTION: scan_job_indexes,
        }

    def close(self) -> None:
        """Close all pooled MongoDB connections."""
        self._client.close()

    def __enter__(self) -> "MongoDatabase":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Domain Smart Cache CRUD
    # ------------------------------------------------------------------

    def get_domain(self, domain: str) -> DomainRecord | None:
        """Return a cached domain document, or ``None`` when it is not cached."""
        normalised = normalize_domain(domain)
        return _doc_to_model(
            DomainRecord, self._domains.find_one({"domain": normalised})
        )

    def upsert_domain(self, record: DomainRecord) -> DomainRecord:
        """Insert or replace the metadata fields of a domain document."""
        payload = record.to_mongo()
        payload["domain"] = normalize_domain(record.domain)
        stored = self._domains.find_one_and_update(
            {"domain": payload["domain"]},
            {"$set": payload},
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        result = _doc_to_model(DomainRecord, stored)
        if result is None:
            raise RuntimeError("MongoDB did not return the saved domain document.")
        return result

    def list_domains(
        self,
        *,
        search: str | None = None,
        limit: int = 200,
        skip: int = 0,
    ) -> list[DomainRecord]:
        """List cached domains, newest scan first, optionally filtered by text."""
        if limit < 1 or limit > 500:
            raise ValueError("limit must be between 1 and 500.")
        if skip < 0:
            raise ValueError("skip must be zero or greater.")

        query: dict[str, Any] = {}
        if search and search.strip():
            term = re.escape(search.strip())
            query["$or"] = [
                {"domain": {"$regex": term, "$options": "i"}},
                {"company_name": {"$regex": term, "$options": "i"}},
            ]

        cursor = (
            self._domains.find(query)
            .sort("last_scanned_at", DESCENDING)
            .skip(skip)
            .limit(limit)
        )
        domains: list[DomainRecord] = []
        for document in cursor:
            model = _doc_to_model(DomainRecord, document)
            if model is not None:
                domains.append(model)
        return domains

    def count_domains(self, *, search: str | None = None) -> int:
        """Return the total number of cached domains, optionally text-filtered."""
        query: dict[str, Any] = {}
        if search and search.strip():
            term = re.escape(search.strip())
            query["$or"] = [
                {"domain": {"$regex": term, "$options": "i"}},
                {"company_name": {"$regex": term, "$options": "i"}},
            ]
        return int(self._domains.count_documents(query))

    def delete_domain(self, domain: str) -> bool:
        """Delete a cached domain and all of its email records."""
        normalised = normalize_domain(domain)
        self._emails.delete_many({"domain": normalised})
        result = self._domains.delete_one({"domain": normalised})
        return result.deleted_count > 0

    # ------------------------------------------------------------------
    # Email CRUD
    # ------------------------------------------------------------------

    def _bulk_upsert_email_documents(self, documents: Sequence[dict[str, Any]]) -> int:
        """Upsert fully prepared email documents in unordered chunks."""
        if not documents:
            return 0
        processed = 0
        for start in range(0, len(documents), EMAIL_UPSERT_CHUNK_SIZE):
            chunk = documents[start : start + EMAIL_UPSERT_CHUNK_SIZE]
            operations = [
                UpdateOne(
                    {"domain": document["domain"], "email": document["email"]},
                    {"$set": document},
                    upsert=True,
                )
                for document in chunk
            ]
            self._emails.bulk_write(operations, ordered=False)
            processed += len(chunk)
        return processed

    def upsert_emails(self, records: Sequence[EmailRecord]) -> int:
        """Insert or update email records without deleting existing records."""
        canonical_records = _dedupe_email_records(records)
        return self._bulk_upsert_email_documents(
            [record.to_mongo() for record in canonical_records]
        )

    def get_email(self, domain: str, email: str) -> EmailRecord | None:
        """Return one email record by its scanned domain and address."""
        normalised_domain = normalize_domain(domain)
        normalised_email = email.strip().lower()
        return _doc_to_model(
            EmailRecord,
            self._emails.find_one(
                {"domain": normalised_domain, "email": normalised_email}
            ),
        )

    @staticmethod
    def _build_email_filter(
        domain: str,
        *,
        tab: str = "all",
        min_score: int = 0,
        search: str | None = None,
    ) -> dict[str, Any]:
        if tab not in VALID_EMAIL_TABS:
            allowed = ", ".join(sorted(VALID_EMAIL_TABS))
            raise ValueError(f"tab must be one of: {allowed}.")
        if min_score < 0 or min_score > 100:
            raise ValueError("min_score must be between 0 and 100.")

        query: dict[str, Any] = {"domain": domain}
        if tab == "jobs_hr":
            query["is_jobs_hr"] = True
        elif tab == "decision_makers":
            query["is_decision_maker"] = True
        if min_score > 0:
            query["verification.authenticity_score"] = {"$gte": min_score}
        if search and search.strip():
            pattern = re.escape(search.strip())
            query["$or"] = [
                {field: {"$regex": pattern, "$options": "i"}}
                for field in (
                    "email",
                    "full_name",
                    "first_name",
                    "last_name",
                    "job_title",
                )
            ]
        return query

    def list_emails(
        self,
        domain: str,
        *,
        tab: str = "all",
        min_score: int = 0,
        search: str | None = None,
        limit: int | None = None,
        skip: int = 0,
    ) -> list[EmailRecord]:
        """List email records with tab, score, text-search, and pagination filters."""
        if skip < 0:
            raise ValueError("skip must be zero or greater.")
        if limit is not None and (limit < 1 or limit > 5000):
            raise ValueError("limit must be between 1 and 5000 when provided.")

        normalised_domain = normalize_domain(domain)
        query = self._build_email_filter(
            normalised_domain, tab=tab, min_score=min_score, search=search
        )
        cursor = self._emails.find(query).sort(
            [
                ("verification.authenticity_score", DESCENDING),
                ("is_decision_maker", DESCENDING),
                ("email", ASCENDING),
            ]
        )
        if skip:
            cursor = cursor.skip(skip)
        if limit is not None:
            cursor = cursor.limit(limit)

        emails: list[EmailRecord] = []
        for document in cursor:
            model = _doc_to_model(EmailRecord, document)
            if model is not None:
                emails.append(model)
        return emails

    def count_emails(
        self,
        domain: str,
        *,
        tab: str = "all",
        min_score: int = 0,
        search: str | None = None,
    ) -> int:
        """Count email records matching the same filters used by ``list_emails``."""
        normalised_domain = normalize_domain(domain)
        query = self._build_email_filter(
            normalised_domain, tab=tab, min_score=min_score, search=search
        )
        return int(self._emails.count_documents(query))

    def delete_emails(self, domain: str) -> int:
        """Delete every email record belonging to a scanned domain."""
        normalised_domain = normalize_domain(domain)
        result = self._emails.delete_many({"domain": normalised_domain})
        return int(result.deleted_count)

    def save_domain_scan(
        self,
        domain_record: DomainRecord,
        emails: Sequence[EmailRecord],
    ) -> DomainRecord:
        """Persist a complete scan result and recompute all Smart Cache counters.

        Existing emails for the domain are replaced by ``emails`` (stale rows
        from previous scans are removed). Addresses are canonicalised to the
        scanned root ``domain_record.domain`` even when discovered on a company
        subdomain. Counters are always derived from the records being saved.
        """
        root_domain = normalize_domain(domain_record.domain)
        canonical_emails = _dedupe_email_records(emails, forced_domain=root_domain)

        domain_payload = domain_record.to_mongo()
        domain_payload["domain"] = root_domain
        domain_payload["total_emails"] = len(canonical_emails)
        domain_payload["verified_80_plus_count"] = sum(
            1
            for record in canonical_emails
            if record.verification.authenticity_score >= 80
        )
        domain_payload["jobs_hr_count"] = sum(
            1 for record in canonical_emails if record.is_jobs_hr
        )
        domain_payload["decision_makers_count"] = sum(
            1 for record in canonical_emails if record.is_decision_maker
        )
        updated_domain = DomainRecord.model_validate(domain_payload)

        # Write the new rows before removing stale rows so a transient write
        # failure cannot wipe the previous cached data.
        self._bulk_upsert_email_documents(
            [record.to_mongo() for record in canonical_emails]
        )
        if canonical_emails:
            self._emails.delete_many(
                {
                    "domain": root_domain,
                    "email": {"$nin": [record.email for record in canonical_emails]},
                }
            )
        else:
            self._emails.delete_many({"domain": root_domain})

        return self.upsert_domain(updated_domain)

    def get_domain_detail(
        self,
        domain: str,
        *,
        tab: str = "all",
        min_score: int = 0,
        search: str | None = None,
    ) -> tuple[DomainRecord, list[EmailRecord]] | None:
        """Return a cached domain summary and its filtered email records."""
        normalised_domain = normalize_domain(domain)
        domain_record = self.get_domain(normalised_domain)
        if domain_record is None:
            return None
        emails = self.list_emails(
            normalised_domain, tab=tab, min_score=min_score, search=search
        )
        return domain_record, emails

    # ------------------------------------------------------------------
    # Scan job CRUD and live logs
    # ------------------------------------------------------------------

    def create_scan_job(
        self,
        mode: ScanJobMode | str,
        domains: Sequence[str],
        *,
        force_rescan: bool = False,
        quick: bool = False,
    ) -> ScanJob:
        """Create and persist a queued single or bulk scan job."""
        try:
            job_mode = ScanJobMode(mode)
        except ValueError as exc:
            raise ValueError("mode must be either 'single' or 'bulk'.") from exc

        normalised_domains = _normalise_domain_sequence(domains)
        if job_mode == ScanJobMode.SINGLE and len(normalised_domains) != 1:
            raise ValueError("A single scan job must contain exactly one domain.")
        if len(normalised_domains) > MAX_BULK_DOMAINS:
            raise ValueError(
                f"A scan job cannot contain more than {MAX_BULK_DOMAINS} domains."
            )

        now = utc_now()
        queued_message = f"Job queued with {len(normalised_domains)} domain(s)."
        job = ScanJob(
            job_id=str(uuid.uuid4()),
            mode=job_mode,
            domains=normalised_domains,
            total_domains=len(normalised_domains),
            completed_domains=0,
            current_domain=None,
            force_rescan=bool(force_rescan),
            quick=bool(quick),
            status=ScanJobStatus.QUEUED,
            logs=[
                f"[{now.isoformat(timespec='seconds').replace('+00:00', 'Z')}] [INFO] {queued_message}"
            ],
            created_at=now,
            updated_at=now,
        )
        payload = job.to_mongo()
        inserted = self._scan_jobs.insert_one(payload)
        stored = _doc_to_model(ScanJob, {**payload, "_id": str(inserted.inserted_id)})
        if stored is None:
            raise RuntimeError("MongoDB did not return the newly created scan job.")
        return stored

    def get_scan_job(self, job_id: str) -> ScanJob | None:
        """Return a scan job by its public UUID."""
        if not isinstance(job_id, str) or not job_id.strip():
            return None
        return _doc_to_model(
            ScanJob, self._scan_jobs.find_one({"job_id": job_id.strip()})
        )

    def update_scan_job(
        self,
        job_id: str,
        *,
        status: ScanJobStatus | str | None = None,
        current_domain: str | None | object = _UNSET,
        completed_domains: int | None = None,
        stage: str | None | object = _UNSET,
        stage_index: int | None | object = _UNSET,
        stage_progress: float | None = None,
        progress: int | None = None,
        failed_domains: Sequence[str] | None = None,
        cancel_requested: bool | None = None,
    ) -> ScanJob | None:
        """Update mutable progress fields on a scan job.

        Terminal statuses automatically clear ``current_domain``, ``stage``,
        ``stage_index``, and ``stage_progress`` unless explicitly provided.
        """
        if not isinstance(job_id, str) or not job_id.strip():
            return None
        document = self._scan_jobs.find_one({"job_id": job_id.strip()})
        if document is None:
            return None

        updates: dict[str, Any] = {}
        if status is not None:
            try:
                status_value = ScanJobStatus(status).value
            except ValueError as exc:
                allowed = ", ".join(item.value for item in ScanJobStatus)
                raise ValueError(f"status must be one of: {allowed}.") from exc
            updates["status"] = status_value

        terminal_update = updates.get("status") in TERMINAL_JOB_STATUSES
        if current_domain is not _UNSET:
            if current_domain is None or not str(current_domain).strip():
                updates["current_domain"] = None
            else:
                updates["current_domain"] = normalize_domain(str(current_domain))
        elif terminal_update:
            updates["current_domain"] = None

        if completed_domains is not None:
            total_domains = int(document.get("total_domains", 0))
            if completed_domains < 0 or completed_domains > total_domains:
                raise ValueError(
                    "completed_domains must be between 0 and total_domains."
                )
            updates["completed_domains"] = int(completed_domains)

        if stage is not _UNSET:
            if stage is None or not str(stage).strip():
                updates["stage"] = None
            else:
                updates["stage"] = str(stage).strip().lower()[:32]
        elif terminal_update:
            updates["stage"] = None

        if stage_index is not _UNSET:
            if stage_index is None:
                updates["stage_index"] = None
            else:
                index_value = int(stage_index)
                if index_value < 0 or index_value > 20:
                    raise ValueError("stage_index must be between 0 and 20.")
                updates["stage_index"] = index_value
        elif terminal_update:
            updates["stage_index"] = None

        if stage_progress is not None:
            value = float(stage_progress)
            if value < 0.0 or value > 1.0:
                raise ValueError("stage_progress must be between 0 and 1.")
            updates["stage_progress"] = round(value, 4)
        elif terminal_update:
            updates["stage_progress"] = 0.0

        if progress is not None:
            value = int(progress)
            if value < 0 or value > 100:
                raise ValueError("progress must be between 0 and 100.")
            updates["progress"] = value

        if failed_domains is not None:
            normalised_failed: list[str] = []
            seen_failed: set[str] = set()
            for item in failed_domains:
                domain = normalize_domain(item)
                if domain not in seen_failed:
                    seen_failed.add(domain)
                    normalised_failed.append(domain)
            updates["failed_domains"] = normalised_failed

        if cancel_requested is not None:
            updates["cancel_requested"] = bool(cancel_requested)

        if not updates:
            return _doc_to_model(ScanJob, document)

        updates["updated_at"] = utc_now()
        stored = self._scan_jobs.find_one_and_update(
            {"job_id": job_id.strip()},
            {"$set": updates},
            return_document=ReturnDocument.AFTER,
        )
        return _doc_to_model(ScanJob, stored)

    def begin_scan_job(self, job_id: str) -> tuple[ScanJob | None, bool]:
        """Atomically move a queued job to running.

        Returns ``(job, started)``. ``started`` is ``False`` when the job was
        already started/completed/cancelled by another caller.
        """
        if not isinstance(job_id, str) or not job_id.strip():
            return None, False
        clean_id = job_id.strip()
        document = self._scan_jobs.find_one({"job_id": clean_id})
        job = _doc_to_model(ScanJob, document)
        if job is None:
            return None, False
        if job.status != ScanJobStatus.QUEUED.value:
            return job, False

        if job.quick:
            started_message = (
                f"Job started ({job.mode} mode, {job.total_domains} domain(s), "
                f"quick=True, force_rescan={bool(job.force_rescan)})."
            )
        else:
            started_message = (
                f"Job started ({job.mode} mode, {job.total_domains} domain(s), "
                f"force_rescan={bool(job.force_rescan)})."
            )
        started_entry = _format_log_line("INFO", started_message)
        stored = self._scan_jobs.find_one_and_update(
            {"job_id": job.job_id, "status": ScanJobStatus.QUEUED.value},
            {
                "$set": {
                    "status": ScanJobStatus.RUNNING.value,
                    "current_domain": job.domains[0],
                    "completed_domains": 0,
                    "stage": None,
                    "stage_index": None,
                    "stage_progress": 0.0,
                    "progress": 0,
                    "failed_domains": [],
                    "updated_at": utc_now(),
                },
                "$push": {
                    "logs": {
                        "$each": [started_entry],
                        "$slice": -MAX_JOB_LOG_ENTRIES,
                    }
                },
            },
            return_document=ReturnDocument.AFTER,
        )
        if stored is None:
            return _doc_to_model(
                ScanJob, self._scan_jobs.find_one({"job_id": clean_id})
            ), False
        return _doc_to_model(ScanJob, stored), True

    def cancel_scan_job(self, job_id: str) -> tuple[ScanJob | None, str]:
        """Cancel a queued job or request cancellation of a running one.

        Returns ``(job, outcome)`` where outcome is one of ``not_found``,
        ``cancelled`` (queued job stopped immediately), ``requested`` (running
        job will stop after the current step), or ``finished`` (terminal).
        """
        if not isinstance(job_id, str) or not job_id.strip():
            return None, "not_found"
        clean_id = job_id.strip()
        now = utc_now()

        cancelled_entry = _format_log_line(
            "WARN", "Job cancelled by user before it started."
        )
        stored = self._scan_jobs.find_one_and_update(
            {"job_id": clean_id, "status": ScanJobStatus.QUEUED.value},
            {
                "$set": {
                    "status": ScanJobStatus.CANCELLED.value,
                    "cancel_requested": True,
                    "current_domain": None,
                    "stage": None,
                    "stage_index": None,
                    "stage_progress": 0.0,
                    "updated_at": now,
                },
                "$push": {
                    "logs": {
                        "$each": [cancelled_entry],
                        "$slice": -MAX_JOB_LOG_ENTRIES,
                    }
                },
            },
            return_document=ReturnDocument.AFTER,
        )
        if stored is not None:
            return _doc_to_model(ScanJob, stored), "cancelled"

        document = self._scan_jobs.find_one({"job_id": clean_id})
        if document is None:
            return None, "not_found"
        status_value = str(document.get("status") or "")
        if status_value == ScanJobStatus.RUNNING.value:
            requested_entry = _format_log_line(
                "WARN", "Cancel requested. Stopping after the current step..."
            )
            stored = self._scan_jobs.find_one_and_update(
                {"job_id": clean_id, "status": ScanJobStatus.RUNNING.value},
                {
                    "$set": {
                        "cancel_requested": True,
                        "updated_at": now,
                    },
                    "$push": {
                        "logs": {
                            "$each": [requested_entry],
                            "$slice": -MAX_JOB_LOG_ENTRIES,
                        }
                    },
                },
                return_document=ReturnDocument.AFTER,
            )
            if stored is not None:
                return _doc_to_model(ScanJob, stored), "requested"
            document = self._scan_jobs.find_one({"job_id": clean_id})
            if document is None:
                return None, "not_found"
        return _doc_to_model(ScanJob, document), "finished"

    def append_scan_job_log(
        self,
        job_id: str,
        message: str,
        *,
        level: str = "INFO",
    ) -> ScanJob | None:
        """Append one timestamped, single-line log entry to a scan job."""
        if not isinstance(job_id, str) or not job_id.strip():
            return None
        entry = _format_log_line(level, message)
        stored = self._scan_jobs.find_one_and_update(
            {"job_id": job_id.strip()},
            {
                "$set": {"updated_at": utc_now()},
                "$push": {
                    "logs": {
                        "$each": [entry],
                        "$slice": -MAX_JOB_LOG_ENTRIES,
                    }
                },
            },
            return_document=ReturnDocument.AFTER,
        )
        return _doc_to_model(ScanJob, stored)

    def mark_interrupted_jobs_failed(self) -> int:
        """Fail queued/running jobs left behind by a previous server process."""
        now = utc_now()
        entry = _format_log_line(
            "ERROR",
            "Job interrupted because the server restarted. Start a new scan to retry.",
        )
        result = self._scan_jobs.update_many(
            {
                "status": {
                    "$in": [ScanJobStatus.QUEUED.value, ScanJobStatus.RUNNING.value]
                }
            },
            {
                "$set": {
                    "status": ScanJobStatus.FAILED.value,
                    "current_domain": None,
                    "stage": None,
                    "stage_index": None,
                    "stage_progress": 0.0,
                    "updated_at": now,
                },
                "$push": {
                    "logs": {
                        "$each": [entry],
                        "$slice": -MAX_JOB_LOG_ENTRIES,
                    }
                },
            },
        )
        return int(result.modified_count)

    def list_scan_jobs(
        self, *, limit: int = 50, include_logs: bool = True
    ) -> list[ScanJob]:
        """List recent scan jobs, newest first, optionally omitting log bodies."""
        if limit < 1 or limit > 500:
            raise ValueError("limit must be between 1 and 500.")
        cursor = (
            self._scan_jobs.find({})
            if include_logs
            else self._scan_jobs.find({}, {"logs": 0})
        )
        jobs: list[ScanJob] = []
        for document in cursor.sort("created_at", DESCENDING).limit(limit):
            model = _doc_to_model(ScanJob, document)
            if model is not None:
                jobs.append(model)
        return jobs

    def count_scan_jobs(self) -> int:
        """Return the total number of persisted scan jobs."""
        return int(self._scan_jobs.count_documents({}))


@lru_cache(maxsize=1)
def get_database() -> MongoDatabase:
    """Return the process-wide ``MongoDatabase`` configured from ``.env``."""
    settings = get_settings()
    return MongoDatabase(
        uri=settings.mongo_uri,
        db_name=settings.mongo_db_name,
        connect_timeout_ms=settings.mongo_connect_timeout_ms,
        server_selection_timeout_ms=settings.mongo_server_selection_timeout_ms,
    )


def close_database() -> None:
    """Close and clear the cached process-wide database connection."""
    if get_database.cache_info().currsize:
        database = get_database()
        database.close()
        get_database.cache_clear()
