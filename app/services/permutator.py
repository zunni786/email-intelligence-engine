"""Layer 4: smart email permutation for employees without confirmed addresses.

Known corporate patterns produce one primary address plus backups; unknown
patterns produce the six standard free-tier guesses. Names are ASCII-normalised
and stripped of titles/credentials, results are deduplicated against every
already-discovered address, and employees who already have a public address are
skipped entirely.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.models import (
    Department,
    EmailPattern,
    EmailSource,
    normalize_domain,
)
from app.services.ai_engine import (
    ALL_KNOWN_PATTERNS,
    EmployeeProfile,
    format_pattern_email,
    pattern_candidates_for_person,
    sanitize_first_name,
    sanitize_last_name,
)
from app.services.crawler import clean_message
from app.services.verifier import parse_email

UNKNOWN_DEFAULT_PATTERNS: tuple[EmailPattern, ...] = (
    EmailPattern.FIRST_DOT_LAST,
    EmailPattern.FIRST,
    EmailPattern.F_LAST,
    EmailPattern.F_DOT_LAST,
    EmailPattern.FIRST_UNDERSCORE_LAST,
    EmailPattern.FIRST_LAST,
)

_BACKUP_PATTERN_ORDER: tuple[EmailPattern, ...] = (
    EmailPattern.FIRST_DOT_LAST,
    EmailPattern.FIRST,
    EmailPattern.F_LAST,
    EmailPattern.F_DOT_LAST,
    EmailPattern.FIRST_UNDERSCORE_LAST,
    EmailPattern.FIRST_LAST,
    EmailPattern.LAST_DOT_FIRST,
)

DEFAULT_BACKUP_COUNT = 2


@dataclass(slots=True)
class EmailPermutation:
    """One generated address tied to an employee profile."""

    email: str
    first_name: str
    last_name: str
    full_name: str
    job_title: str
    department: Department
    pattern: EmailPattern
    pattern_matched: bool = False
    is_primary: bool = False
    source: EmailSource = EmailSource.AI_PERMUTATION


@dataclass(slots=True)
class PermutationResult:
    """Layer 4 output for one domain."""

    domain: str
    detected_pattern: EmailPattern = EmailPattern.UNKNOWN
    candidates: list[EmailPermutation] = field(default_factory=list)
    skipped_people: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def emails(self) -> list[str]:
        """Generated addresses in generation order."""
        return [candidate.email for candidate in self.candidates]

    @property
    def matched_emails(self) -> list[str]:
        """Generated addresses that follow the detected primary pattern."""
        return [
            candidate.email
            for candidate in self.candidates
            if candidate.pattern_matched
        ]


def _coerce_department(value: Any) -> Department:
    if isinstance(value, Department):
        return value
    text = clean_message(value, 80)
    if not text:
        return Department.GENERAL
    for department in Department:
        if department.value.casefold() == text.casefold():
            return department
    return Department.GENERAL


def _coerce_pattern(value: Any) -> EmailPattern:
    if isinstance(value, EmailPattern):
        return value
    text = clean_message(value, 80)
    if not text:
        return EmailPattern.UNKNOWN
    for pattern in EmailPattern:
        if pattern.value.casefold() == text.casefold():
            return pattern
    return EmailPattern.UNKNOWN


def _coerce_person(item: Any) -> EmployeeProfile | None:
    """Convert an EmployeeProfile, mapping, or attribute object safely."""
    if isinstance(item, EmployeeProfile):
        first = clean_message(item.first_name, 100)
        last = clean_message(item.last_name, 100)
        title = clean_message(item.job_title, 200)
        department = _coerce_department(item.department)
    elif isinstance(item, Mapping):
        first = clean_message(item.get("first_name"), 100)
        last = clean_message(item.get("last_name"), 100)
        title = clean_message(item.get("job_title"), 200)
        department = _coerce_department(item.get("department"))
    else:
        first = clean_message(getattr(item, "first_name", ""), 100)
        last = clean_message(getattr(item, "last_name", ""), 100)
        title = clean_message(getattr(item, "job_title", ""), 200)
        department = _coerce_department(getattr(item, "department", None))
    if not first or not sanitize_first_name(first):
        return None
    if last and not sanitize_last_name(last):
        last = ""
    return EmployeeProfile(
        first_name=first,
        last_name=last,
        job_title=title,
        department=department,
    )


def _normalise_existing(emails: Sequence[str]) -> tuple[set[str], set[str]]:
    """Return ``(full_addresses, local_parts)`` for dedupe checks."""
    addresses: set[str] = set()
    locals_seen: set[str] = set()
    for raw in emails:
        if not isinstance(raw, str):
            continue
        parsed = parse_email(raw)
        if parsed is None:
            continue
        addresses.add(parsed.normalized)
        locals_seen.add(parsed.local_part)
    return addresses, locals_seen


class EmailPermutator:
    """Generate pattern-based candidate addresses for extracted employees."""

    def __init__(self, *, backup_count: int = DEFAULT_BACKUP_COUNT) -> None:
        if backup_count < 0 or backup_count > 5:
            raise ValueError("backup_count must be between 0 and 5.")
        self.backup_count = int(backup_count)

    def _patterns_for(
        self, detected_pattern: EmailPattern
    ) -> tuple[EmailPattern, list[EmailPattern]]:
        if detected_pattern == EmailPattern.UNKNOWN:
            return EmailPattern.UNKNOWN, list(UNKNOWN_DEFAULT_PATTERNS)
        backups = [
            pattern
            for pattern in _BACKUP_PATTERN_ORDER
            if pattern != detected_pattern
        ][: self.backup_count]
        return detected_pattern, [detected_pattern, *backups]

    def generate(
        self,
        domain: str,
        people: Sequence[Any],
        *,
        detected_pattern: EmailPattern | str = EmailPattern.UNKNOWN,
        existing_emails: Sequence[str] = (),
    ) -> PermutationResult:
        """Generate deduplicated guesses for every employee lacking an email."""
        root = normalize_domain(domain)
        pattern = _coerce_pattern(detected_pattern)
        result = PermutationResult(domain=root, detected_pattern=pattern)
        existing_addresses, existing_locals = _normalise_existing(existing_emails)
        primary_pattern, patterns = self._patterns_for(pattern)

        if not patterns:
            result.errors.append("No permutation patterns are enabled.")
            return result

        seen_emails = set(existing_addresses)
        seen_people: set[tuple[str, str]] = set()
        for raw_person in people:
            try:
                person = _coerce_person(raw_person)
            except Exception as exc:
                result.errors.append(
                    "Could not prepare employee for permutation: "
                    + clean_message(f"{type(exc).__name__}: {exc}", 160)
                )
                continue
            if person is None:
                result.skipped_people += 1
                continue

            first_key = sanitize_first_name(person.first_name)
            last_key = sanitize_last_name(person.last_name)
            person_key = (first_key, last_key)
            if person_key in seen_people:
                result.skipped_people += 1
                continue
            seen_people.add(person_key)

            known_candidates = pattern_candidates_for_person(
                person.first_name,
                person.last_name,
                root,
                ALL_KNOWN_PATTERNS,
            )
            known_locals = {
                candidate.split("@", 1)[0] for _, candidate in known_candidates
            }
            if known_locals & existing_locals:
                result.skipped_people += 1
                continue

            generated_for_person = 0
            for candidate_pattern in patterns:
                email = format_pattern_email(
                    candidate_pattern,
                    person.first_name,
                    person.last_name,
                    root,
                )
                if email is None or email in seen_emails:
                    continue
                seen_emails.add(email)
                generated_for_person += 1
                result.candidates.append(
                    EmailPermutation(
                        email=email,
                        first_name=person.first_name,
                        last_name=person.last_name,
                        full_name=person.full_name,
                        job_title=person.job_title,
                        department=person.department,
                        pattern=candidate_pattern,
                        pattern_matched=(
                            pattern != EmailPattern.UNKNOWN
                            and candidate_pattern == pattern
                        ),
                        is_primary=(
                            pattern != EmailPattern.UNKNOWN
                            and candidate_pattern == primary_pattern
                        ),
                    )
                )
            if generated_for_person == 0:
                result.skipped_people += 1
        return result


def generate_permutations(
    domain: str,
    people: Sequence[Any],
    *,
    detected_pattern: EmailPattern | str = EmailPattern.UNKNOWN,
    existing_emails: Sequence[str] = (),
    backup_count: int = DEFAULT_BACKUP_COUNT,
) -> PermutationResult:
    """Functional wrapper around :class:`EmailPermutator`."""
    return EmailPermutator(backup_count=backup_count).generate(
        domain,
        people,
        detected_pattern=detected_pattern,
        existing_emails=existing_emails,
    )
