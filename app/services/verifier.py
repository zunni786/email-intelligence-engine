"""Layer 5: live SMTP verification, catch-all detection, and deliverability scoring.

The verifier combines pure local checks (RFC-style syntax, disposable domains,
role-account detection), DNS MX resolution, domain-level catch-all probing, and
a reused Port 25 SMTP ``RCPT TO`` session with automatic reconnect. Every result
is scored from 0 to 100 according to the project's fixed scoring rubric.
"""

from __future__ import annotations

import logging
import random
import re
import smtplib
import socket
import time
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.resolver

from app.config import Settings, get_settings
from app.models import (
    EmailSource,
    EmailStatusLabel,
    SmtpStatus,
    VerificationResult,
    normalize_domain,
    utc_now,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Public constants and data types
# ---------------------------------------------------------------------------

ACCEPTED_SMTP_CODES = frozenset({250, 251})
INVALID_SMTP_CODES = frozenset({550, 551, 553})

CATCH_ALL_PROBE_LOCAL_PART = "nonexistent_random_998877xyz"
SMTP_HELO_HOSTNAME = "localhost"
MAX_SMTP_MESSAGE_LENGTH = 500

PUBLIC_WEBSITE_SOURCES = frozenset(
    {
        EmailSource.WEBSITE_CRAWL.value,
        EmailSource.CAREERS_PAGE.value,
        EmailSource.PDF_DOCUMENT.value,
    }
)
PUBLIC_OSINT_SOURCES = frozenset(
    {
        EmailSource.WAYBACK_MACHINE.value,
        EmailSource.GITHUB_OSINT.value,
        EmailSource.SEARCH_DORK.value,
    }
)

# A curated built-in list of common disposable / temporary-mail domains.
# Matching also checks parent domains, so subdomains are covered automatically.
DISPOSABLE_EMAIL_DOMAINS = frozenset(
    {
        "0-mail.com",
        "10minutemail.com",
        "10minutemail.net",
        "20minutemail.com",
        "33mail.com",
        "anonmails.de",
        "anonymbox.com",
        "antichef.com",
        "antichef.net",
        "armyspy.com",
        "brefmail.com",
        "bsnow.net",
        "bugmenot.com",
        "burnermail.io",
        "byom.de",
        "classicmail.co.za",
        "cool.fr.nf",
        "courriel.fr.nf",
        "cuvox.de",
        "dayrep.com",
        "deadaddress.com",
        "despam.it",
        "discard.email",
        "discardmail.com",
        "discardmail.de",
        "dispostable.com",
        "dodgeit.com",
        "dodgemail.de",
        "dodgit.com",
        "dontreg.com",
        "dontsendmespam.de",
        "e4ward.com",
        "einrot.com",
        "email60.com",
        "emaildienst.de",
        "emailias.com",
        "emailinfive.com",
        "emailmiser.com",
        "emailondeck.com",
        "emailsensei.com",
        "emailtemporario.com.br",
        "emailthe.net",
        "emailto.de",
        "emailwarden.com",
        "emailx.at.hm",
        "emailxfer.com",
        "emz.net",
        "enterto.com",
        "ephemail.net",
        "etranquil.com",
        "etranquil.net",
        "etranquil.org",
        "evopo.com",
        "explodemail.com",
        "fakeinbox.com",
        "fastacura.com",
        "fasternet.biz",
        "fer-gabon.org",
        "filzmail.com",
        "fizmail.com",
        "fleckens.hu",
        "fr33mail.info",
        "frapmail.com",
        "friendlymail.co.uk",
        "get1mail.com",
        "get2mail.fr",
        "getairmail.com",
        "geteit.com",
        "getnada.com",
        "getonemail.com",
        "getsafemail.com",
        "girlsundertheinfluence.com",
        "gishpuppy.com",
        "goemailgo.com",
        "gorillaswithdirtyarmpits.com",
        "gotti.otherinbox.com",
        "grr.la",
        "guerrillamail.biz",
        "guerrillamail.com",
        "guerrillamail.de",
        "guerrillamail.info",
        "guerrillamail.net",
        "guerrillamail.org",
        "guerrillamailblock.com",
        "haltospam.com",
        "hatespam.org",
        "herp.in",
        "hidemail.de",
        "hidzz.com",
        "hotpop.com",
        "hulapla.de",
        "ieatspam.eu",
        "ieatspam.info",
        "ihateyoualot.info",
        "imails.info",
        "inboxalias.com",
        "inboxbear.com",
        "incognitomail.com",
        "incognitomail.net",
        "incognitomail.org",
        "insorg-mail.info",
        "ipoo.org",
        "irish2me.com",
        "jetable.com",
        "jetable.fr.nf",
        "jetable.net",
        "jetable.org",
        "jnxjn.com",
        "junk1e.com",
        "kasmail.com",
        "kaspop.com",
        "keepmymail.com",
        "killmail.com",
        "killmail.net",
        "kir.ch.tc",
        "klassmaster.com",
        "klassmaster.net",
        "klzlk.com",
        "kulturbetrieb.info",
        "kurzepost.de",
        "lhsdv.com",
        "lifebyfood.com",
        "link2mail.net",
        "litedrop.com",
        "lol.ovpn.to",
        "lookugly.com",
        "lopl.co.cc",
        "lortemail.dk",
        "lr78.com",
        "lroid.com",
        "lukop.dk",
        "maboard.com",
        "mail-temporaire.fr",
        "mail.by",
        "mail.mezimages.net",
        "mail4trash.com",
        "mailback.com",
        "mailbidon.com",
        "mailblocks.com",
        "mailcatch.com",
        "maildx.com",
        "maileater.com",
        "mailexpire.com",
        "mailforspam.com",
        "mailfreeonline.com",
        "mailfs.com",
        "mailguard.me",
        "mailimate.com",
        "mailin8r.com",
        "mailinater.com",
        "mailinator.com",
        "mailinator.net",
        "mailinator2.com",
        "mailincubator.com",
        "mailismagic.com",
        "mailme.lv",
        "mailmetrash.com",
        "mailmoat.com",
        "mailnator.com",
        "mailnesia.com",
        "mailnull.com",
        "mailquack.com",
        "mailrock.biz",
        "mailsac.com",
        "mailscrap.com",
        "mailshell.com",
        "mailsiphon.com",
        "mailslapping.com",
        "mailslite.com",
        "mailtemp.info",
        "mailtome.de",
        "mailtothis.com",
        "mailtrash.net",
        "mailzilla.com",
        "mailzilla.org",
        "makemetheking.com",
        "mbx.cc",
        "mega.zik.dj",
        "meltmail.com",
        "messagebeamer.de",
        "mezimages.net",
        "mintemail.com",
        "misterpinball.de",
        "moakt.com",
        "mobi.web.id",
        "moburl.com",
        "moncourrier.fr.nf",
        "monemail.fr.nf",
        "monmail.fr.nf",
        "mp-shop-5.com",
        "mt2009.com",
        "mt2014.com",
        "myphantomemail.com",
        "myspaceinc.com",
        "myspaceinc.net",
        "myspaceinc.org",
        "myspacepimpedup.com",
        "myspamless.com",
        "mytemp.email",
        "mytempemail.com",
        "mytempmail.com",
        "mytrashmail.com",
        "neomailbox.com",
        "nepwk.com",
        "nervmich.net",
        "nervtmich.net",
        "netmails.com",
        "netmails.net",
        "netzidiot.de",
        "neverbox.com",
        "no-spam.ws",
        "nobulk.com",
        "noclickemail.com",
        "nogmailspam.info",
        "nomail.pw",
        "nomail.xl.cx",
        "nomail2me.com",
        "nomorespamemails.com",
        "nospam.ze.tc",
        "nospam4.us",
        "nospamfor.us",
        "nospammail.net",
        "notmailinator.com",
        "nowmymail.com",
        "objectmail.com",
        "obobbo.com",
        "odaymail.com",
        "oneoffemail.com",
        "onewaymail.com",
        "oopi.org",
        "ordinaryamerican.net",
        "otherinbox.com",
        "ourklips.com",
        "outlawspam.com",
        "ovpn.to",
        "owlpic.com",
        "pancakemail.com",
        "pjjkp.com",
        "plexolan.de",
        "pokemail.net",
        "polypacks.com",
        "pookmail.com",
        "privacy.net",
        "proxymail.eu",
        "punkass.com",
        "putthisinyourspamdatabase.com",
        "quickinbox.com",
        "rcpt.at",
        "recursor.net",
        "recursive.rocks",
        "recyclemail.dk",
        "regbypass.com",
        "rejectmail.com",
        "rhyta.com",
        "rklips.com",
        "rmqkr.net",
        "royal.net",
        "rppkn.com",
        "rtrtr.com",
        "s0ny.net",
        "safe-mail.net",
        "sandelf.de",
        "saynotospams.com",
        "schafmail.de",
        "selfdestructingmail.com",
        "selfdestructingmail.org",
        "sendspamhere.com",
        "shiftmail.com",
        "sharklasers.com",
        "shitmail.me",
        "shortmail.net",
        "sibmail.com",
        "simpleemail.info",
        "slapsfromlastnight.com",
        "slaskpost.se",
        "smashmail.de",
        "smellrear.com",
        "smoug.net",
        "snakemail.com",
        "sneakemail.com",
        "sneakmail.de",
        "soodonims.com",
        "spam.care",
        "spam.la",
        "spam.since1997.com",
        "spam4.me",
        "spambob.com",
        "spambob.net",
        "spambob.org",
        "spambog.com",
        "spambog.de",
        "spambog.ru",
        "spambox.us",
        "spamcannon.com",
        "spamcannon.net",
        "spamcon.org",
        "spamcorptastic.com",
        "spamcowboy.com",
        "spamcowboy.net",
        "spamcowboy.org",
        "spamday.com",
        "spamex.com",
        "spamfree.eu",
        "spamfree24.com",
        "spamfree24.de",
        "spamfree24.eu",
        "spamfree24.info",
        "spamfree24.org",
        "spamgoes.in",
        "spamgourmet.com",
        "spamgourmet.net",
        "spamgourmet.org",
        "spamherelots.com",
        "spamhereplease.com",
        "spamhole.com",
        "spamify.com",
        "spaminator.de",
        "spamkill.info",
        "spaml.com",
        "spaml.de",
        "spamlot.net",
        "spammotel.com",
        "spamobox.com",
        "spamoff.de",
        "spamology.net",
        "spamom.net",
        "spamow.net",
        "spamserver.info",
        "spamthis.co.uk",
        "spamthisplease.com",
        "spamtrail.com",
        "spamtrap.ro",
        "spamtroll.net",
        "speed.1s.fr",
        "spikio.com",
        "spoofmail.de",
        "stuffmail.de",
        "super-auswahl.de",
        "supergreatmail.com",
        "supermailer.jp",
        "superrito.com",
        "superstachel.de",
        "suremail.info",
        "svk.jp",
        "teewars.org",
        "teleworm.com",
        "teleworm.us",
        "temp-mail.io",
        "temp-mail.org",
        "temp-mail.ru",
        "tempail.com",
        "tempalias.com",
        "tempemail.co",
        "tempemail.com",
        "tempemail.net",
        "tempinbox.com",
        "templmail.com",
        "tempmail.com",
        "tempmail.net",
        "tempmailaddress.com",
        "tempmailo.com",
        "tempomail.fr",
        "temporarily.de",
        "temporarioemail.com.br",
        "temporaryemail.net",
        "temporaryemail.us",
        "temporaryforwarding.com",
        "temporaryinbox.com",
        "temporarymailaddress.com",
        "tempymail.com",
        "thanksnospam.info",
        "thanxyou.com",
        "thisisnotmyrealemail.com",
        "throwawayemailaddress.com",
        "throwawaymail.com",
        "tilien.com",
        "tittbit.in",
        "tmail.ws",
        "tmailinator.com",
        "toiea.com",
        "toomail.biz",
        "topranklist.de",
        "tradermail.info",
        "trash-amil.com",
        "trash-mail.at",
        "trash-mail.com",
        "trash-mail.de",
        "trash2009.com",
        "trash2010.com",
        "trash2011.com",
        "trashbox.eu",
        "trashdevil.com",
        "trashdevil.de",
        "trashemail.de",
        "trashmail.at",
        "trashmail.com",
        "trashmail.de",
        "trashmail.me",
        "trashmail.net",
        "trashmail.org",
        "trashymail.com",
        "trashymail.net",
        "trashmailer.com",
        "trbvm.com",
        "trbvn.com",
        "trialmail.de",
        "trickmail.net",
        "trillianpro.com",
        "turual.com",
        "twinmail.de",
        "tyldd.com",
        "uggsrock.com",
        "umail.net",
        "venompen.com",
        "veryrealemail.com",
        "viditag.com",
        "viewcastmedia.com",
        "viewcastmedia.net",
        "viewcastmedia.org",
        "vomoto.com",
        "vpn.st",
        "vsimcard.com",
        "vubby.com",
        "wasteland.rfc822.org",
        "webemail.me",
        "webm4il.info",
        "wegwerfemail.com",
        "wegwerfemail.de",
        "wegwerfmail.de",
        "wegwerfmail.net",
        "wegwerfmail.org",
        "wh4f.org",
        "whyspam.me",
        "willhackforfood.biz",
        "willselfdestruct.com",
        "winemaven.info",
        "wronghead.com",
        "wuzup.net",
        "xagloo.com",
        "xemaps.com",
        "xents.com",
        "xmaily.com",
        "xoxy.net",
        "yep.it",
        "yogamaven.com",
        "yomail.info",
        "yopmail.com",
        "yopmail.fr",
        "yopmail.net",
        "ypmail.webarnak.fr.eu.org",
        "yuurok.com",
        "zehnminutenmail.de",
        "zetmail.com",
        "zippymail.info",
        "zoaxe.com",
        "zoemail.com",
        "zoemail.net",
        "zoemail.org",
        "zomg.info",
        # Additional services commonly used for one-off / temporary inboxes.
        "1secmail.com",
        "1secmail.net",
        "1secmail.org",
        "mail.tm",
        "mohmal.com",
        "tempr.email",
        "emailfake.com",
        "generator.email",
        "maildrop.cc",
        "nada.email",
        "mailpoof.com",
        "luxusmail.org",
    }
)

# Role-based mailbox local parts (prefixes) used for the "is_role_based" flag.
ROLE_BASED_LOCAL_PARTS = frozenset(
    {
        "abuse",
        "accounting",
        "accounts",
        "admin",
        "administrator",
        "advertising",
        "alerts",
        "all",
        "apply",
        "application",
        "applications",
        "billing",
        "brand",
        "career",
        "careers",
        "community",
        "compliance",
        "contact",
        "content",
        "customer-service",
        "customerservice",
        "cv",
        "dev",
        "developer",
        "developers",
        "do-not-reply",
        "donotreply",
        "editor",
        "editorial",
        "email",
        "engineering",
        "enquiries",
        "events",
        "feedback",
        "finance",
        "hello",
        "help",
        "helpdesk",
        "hi",
        "hiring",
        "hostmaster",
        "hr",
        "human-resources",
        "humanresources",
        "info",
        "information",
        "inquiries",
        "investor",
        "investors",
        "ir",
        "it",
        "job",
        "jobs",
        "legal",
        "mail",
        "marketing",
        "media",
        "news",
        "newsletter",
        "no-reply",
        "noreply",
        "notifications",
        "office",
        "operations",
        "ops",
        "orders",
        "partners",
        "partnerships",
        "payroll",
        "people",
        "personnel",
        "postmaster",
        "pr",
        "press",
        "privacy",
        "procurement",
        "product",
        "purchasing",
        "recruit",
        "recruiting",
        "recruitment",
        "resume",
        "resumes",
        "returns",
        "root",
        "sales",
        "security",
        "service",
        "services",
        "shipping",
        "social",
        "support",
        "system",
        "talent",
        "team",
        "tech",
        "webmaster",
    }
)

# Built-in helper aliases for consumers importing these names directly.
DISPOSABLE_DOMAINS = DISPOSABLE_EMAIL_DOMAINS
ROLE_BASED_PREFIXES = ROLE_BASED_LOCAL_PARTS

_LOCAL_PART_PATTERN = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$"
)
_DOMAIN_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_PATTERN = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_SMTP_CODE_PATTERN = re.compile(r"^\s*([245]\d\d)(?:[\s-]|$)")

MxLookup = Callable[[str], Sequence[str]]


@dataclass(frozen=True, slots=True)
class ParsedEmail:
    """A syntactically valid, normalised email address."""

    normalized: str
    local_part: str
    domain: str


@dataclass(frozen=True, slots=True)
class VerificationCandidate:
    """One unique email candidate to verify.

    ``pattern_matched`` only affects ``ai_permutation`` candidates: it should
    be ``True`` when the address follows the detected corporate pattern, and
    ``False`` for fallback patterns or an unknown pattern.
    """

    email: str
    source: EmailSource | str
    pattern_matched: bool = False


@dataclass(frozen=True, slots=True)
class SmtpProbeOutcome:
    """Raw result of one SMTP ``RCPT TO`` probe."""

    code: int | None
    message: str


@dataclass(slots=True)
class DomainVerificationReport:
    """Complete verification output for one scan domain.

    ``results`` contains every unique candidate, including pruned ones.
    ``kept_emails`` is the ordered list that should be shown/stored; invalid
    ``ai_permutation`` guesses are listed in ``pruned_emails`` instead.
    """

    domain: str
    mx_records: list[str]
    is_catch_all: bool
    results: dict[str, VerificationResult] = field(default_factory=dict)
    kept_emails: list[str] = field(default_factory=list)
    pruned_emails: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Pure local checks
# ---------------------------------------------------------------------------


def parse_email(email: str) -> ParsedEmail | None:
    """Validate an email with a strict dot-atom RFC 5321/5322 ruleset.

    The local part allows standard atext characters and single dots between
    atoms, up to 64 characters. The domain must contain at least two valid
    labels, use an alphabetic or punycode TLD, and keep the whole address
    within the 254-character SMTP limit.
    """
    if not isinstance(email, str):
        return None
    raw = email.strip()
    if not raw or len(raw) > 254 or raw.count("@") != 1:
        return None

    raw_local, raw_domain = raw.rsplit("@", 1)
    if not raw_local or len(raw_local) > 64:
        return None
    if not _LOCAL_PART_PATTERN.fullmatch(raw_local):
        return None

    domain = raw_domain.lower()
    if (
        not domain
        or len(domain) > 253
        or domain.startswith(".")
        or domain.endswith(".")
    ):
        return None
    labels = domain.split(".")
    if len(labels) < 2:
        return None
    if any(not _DOMAIN_LABEL_PATTERN.fullmatch(label) for label in labels):
        return None
    if not _TLD_PATTERN.fullmatch(labels[-1]):
        return None

    local_part = raw_local.lower()
    return ParsedEmail(
        normalized=f"{local_part}@{domain}",
        local_part=local_part,
        domain=domain,
    )


def is_valid_email_syntax(email: str) -> bool:
    """Return ``True`` when ``email`` passes :func:`parse_email`."""
    return parse_email(email) is not None


def is_disposable_email(email: str, parsed: ParsedEmail | None = None) -> bool:
    """Return ``True`` when the email's domain is in the built-in disposable list.

    Parent domains are checked, so ``alias.mailinator.com`` is treated as
    disposable when ``mailinator.com`` is listed.
    """
    parsed_email = parsed or parse_email(email)
    if parsed_email is None:
        return False

    labels = parsed_email.domain.split(".")
    for index in range(len(labels) - 1):
        candidate = ".".join(labels[index:])
        if candidate in DISPOSABLE_EMAIL_DOMAINS:
            return True
    return False


def is_role_based_email(email: str) -> bool:
    """Return ``True`` for role accounts such as hr@, info@, or sales.us@."""
    if not isinstance(email, str):
        return False
    stripped = email.strip().lower()
    local_part = stripped.rsplit("@", 1)[0] if "@" in stripped else stripped
    if not local_part:
        return False

    base_local = local_part.split("+", 1)[0]
    if base_local in ROLE_BASED_LOCAL_PARTS:
        return True
    first_token = re.split(r"[._-]", base_local, maxsplit=1)[0]
    return first_token in ROLE_BASED_LOCAL_PARTS


# ---------------------------------------------------------------------------
# Scoring rubric
# ---------------------------------------------------------------------------


def compute_authenticity_score(
    *,
    source: EmailSource | str,
    smtp_status: SmtpStatus | str,
    syntax_valid: bool = True,
    is_disposable: bool = False,
    has_mx: bool = True,
    is_catch_all: bool = False,
    pattern_matched: bool = False,
) -> tuple[int, EmailStatusLabel]:
    """Return the exact 0-100 authenticity score and status label.

    Scoring rubric:
      * Invalid syntax / disposable / no MX => 0, Invalid / Deleted
      * SMTP 550/551/553 => 5, Invalid / Deleted
      * Public website/careers/PDF + accepted + non-catch-all => 98, Verified Active
      * Public OSINT + accepted + non-catch-all => 95, Verified Active
      * Permutation + accepted + non-catch-all => 90 matched / 85 fallback,
        High Confidence
      * Catch-all risk or connection/response timeout => 75 public website,
        68 public OSINT, 60 permutation matched, 50 permutation fallback,
        Risky / Catch-All
    """
    try:
        source_value = EmailSource(source).value
    except ValueError as exc:
        raise ValueError(f"Unsupported email source: {source!r}.") from exc
    try:
        status_value = SmtpStatus(smtp_status).value
    except ValueError as exc:
        raise ValueError(f"Unsupported SMTP status: {smtp_status!r}.") from exc

    if not syntax_valid or is_disposable:
        return 0, EmailStatusLabel.INVALID_DELETED
    if not has_mx or status_value == SmtpStatus.NO_MX.value:
        return 0, EmailStatusLabel.INVALID_DELETED
    if status_value == SmtpStatus.INVALID_DELETED.value:
        return 5, EmailStatusLabel.INVALID_DELETED

    if status_value in {
        SmtpStatus.CATCH_ALL.value,
        SmtpStatus.BLOCKED_TIMEOUT.value,
    } or (status_value == SmtpStatus.VALID.value and is_catch_all):
        if source_value in PUBLIC_WEBSITE_SOURCES:
            return 75, EmailStatusLabel.RISKY_CATCH_ALL
        if source_value in PUBLIC_OSINT_SOURCES:
            return 68, EmailStatusLabel.RISKY_CATCH_ALL
        return (
            60 if pattern_matched else 50,
            EmailStatusLabel.RISKY_CATCH_ALL,
        )

    if status_value != SmtpStatus.VALID.value:
        # Defensive fallback; all enum values are handled above.
        return 50, EmailStatusLabel.RISKY_CATCH_ALL

    if source_value in PUBLIC_WEBSITE_SOURCES:
        return 98, EmailStatusLabel.VERIFIED_ACTIVE
    if source_value in PUBLIC_OSINT_SOURCES:
        return 95, EmailStatusLabel.VERIFIED_ACTIVE
    if pattern_matched:
        return 90, EmailStatusLabel.HIGH_CONFIDENCE
    return 85, EmailStatusLabel.HIGH_CONFIDENCE


def should_keep_verified_email(
    source: EmailSource | str, verification: VerificationResult
) -> bool:
    """Apply smart permutation pruning.

    Publicly discovered addresses are always kept, including invalid/deleted
    ones, so the user can see dead public contacts. Permutation candidates are
    kept only when SMTP could not prove them invalid (valid, catch-all, or
    blocked/timeout). No-MX, disposable, invalid-syntax, and 550 guesses are
    discarded.
    """
    source_value = EmailSource(source).value
    if source_value != EmailSource.AI_PERMUTATION.value:
        return True
    status_value = SmtpStatus(verification.smtp_status).value
    return status_value in {
        SmtpStatus.VALID.value,
        SmtpStatus.CATCH_ALL.value,
        SmtpStatus.BLOCKED_TIMEOUT.value,
    }


# ---------------------------------------------------------------------------
# DNS MX resolution
# ---------------------------------------------------------------------------


def resolve_mx(
    domain: str,
    *,
    timeout: float = 10.0,
    resolver: Any | None = None,
) -> list[str]:
    """Resolve MX hosts sorted by lowest preference, then hostname.

    Returns an empty list for NXDOMAIN, no-answer, null MX (RFC 7505), DNS
    timeouts, and any other resolver failure. Null MX records (``.``) are
    ignored rather than converted into a bogus hostname.
    """
    if not isinstance(domain, str) or not domain.strip():
        return []
    try:
        lookup_domain = normalize_domain(domain)
        lookup_timeout = max(float(timeout), 0.1)
        dns_resolver = resolver if resolver is not None else dns.resolver.Resolver()
        answer = dns_resolver.resolve(
            lookup_domain,
            "MX",
            lifetime=lookup_timeout,
            raise_on_no_answer=False,
        )
    except (dns.exception.DNSException, ValueError, TypeError, OSError):
        return []

    if answer is None:
        return []

    best_by_host: dict[str, int] = {}
    try:
        records = list(answer)
    except (TypeError, ValueError):
        return []

    for record in records:
        try:
            preference = int(record.preference)
            exchange = str(record.exchange).strip().rstrip(".").lower()
        except (AttributeError, TypeError, ValueError):
            continue
        if not exchange or exchange == ".":
            continue
        existing = best_by_host.get(exchange)
        if existing is None or preference < existing:
            best_by_host[exchange] = preference

    ordered = sorted(best_by_host.items(), key=lambda item: (item[1], item[0]))
    return [host for host, _ in ordered]


# ---------------------------------------------------------------------------
# SMTP probing
# ---------------------------------------------------------------------------


def _clean_smtp_message(raw_message: Any) -> str:
    """Decode, flatten, and bound an SMTP response or exception message."""
    if raw_message is None:
        return ""
    if isinstance(raw_message, bytes):
        text = raw_message.decode("utf-8", errors="replace")
    else:
        text = str(raw_message)
    flattened = " ".join(text.split()).strip()
    if len(flattened) > MAX_SMTP_MESSAGE_LENGTH:
        return flattened[: MAX_SMTP_MESSAGE_LENGTH - 1].rstrip() + "\u2026"
    return flattened


def _extract_smtp_code(message: str) -> int | None:
    """Extract a leading three-digit SMTP reply code, if present."""
    match = _SMTP_CODE_PATTERN.match(message)
    return int(match.group(1)) if match else None


def _summarise_smtp_exception(exc: BaseException) -> str:
    """Create a concise, safe description of an SMTP/network exception."""
    if isinstance(exc, smtplib.SMTPResponseException):
        detail = _clean_smtp_message(exc.smtp_error)
        return f"{exc.smtp_code} {detail}".strip()
    detail = _clean_smtp_message(str(exc))
    return detail or exc.__class__.__name__


class SmtpProbeSession:
    """Reusable per-domain SMTP ``RCPT TO`` session with reconnect logic.

    A session connects to the first reachable MX host (in preference order),
    completes EHLO/HELO and MAIL FROM once, and then reuses that transaction
    for the catch-all probe and all recipient probes. If a server drops the
    connection during a probe, the session reconnects once and retries. If all
    MX hosts fail, the session is disabled so a large scan does not repeatedly
    wait on an unreachable mail server.
    """

    def __init__(
        self,
        mx_hosts: Sequence[str],
        *,
        port: int = 25,
        timeout_seconds: float = 10.0,
        mail_from: str = "verify@localhost",
        helo_hostname: str = SMTP_HELO_HOSTNAME,
    ) -> None:
        self._mx_hosts = [
            str(host).strip().rstrip(".") for host in mx_hosts if str(host).strip()
        ]
        self._port = int(port)
        self._timeout_seconds = float(timeout_seconds)
        self._mail_from = mail_from
        self._helo_hostname = helo_hostname
        self._smtp: smtplib.SMTP | None = None
        self._preferred_host_index = 0
        self._disabled = False
        self._disabled_reason: str | None = None
        self._last_error: str | None = None
        self._consecutive_timeouts = 0
        self._connection_count = 0
        self._connected_host: str | None = None

    @property
    def disabled(self) -> bool:
        """True when connection or repeated timeout failure disabled the session."""
        return self._disabled

    @property
    def disabled_reason(self) -> str | None:
        """Human-readable reason for a disabled session."""
        return self._disabled_reason

    @property
    def connection_count(self) -> int:
        """Number of successful SMTP connections established by this session."""
        return self._connection_count

    @property
    def connected_host(self) -> str | None:
        """The MX host currently/previously providing the session."""
        return self._connected_host

    def __enter__(self) -> "SmtpProbeSession":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def _disable(self, reason: str) -> None:
        self._disabled = True
        self._disabled_reason = _clean_smtp_message(reason)

    def _timeout_message(self, detail: str = "") -> str:
        """Build a concise SMTP timeout message."""
        message = f"SMTP timeout after {self._timeout_seconds:g}s"
        clean_detail = _clean_smtp_message(detail)
        if clean_detail:
            message = f"{message}: {clean_detail}"
        return _clean_smtp_message(message)

    @staticmethod
    def _is_timeout_disconnect(exc: smtplib.SMTPServerDisconnected) -> bool:
        """Detect the read timeout that smtplib wraps as a disconnect."""
        if isinstance(exc.__context__, (TimeoutError, socket.timeout)):
            return True
        text = str(exc).lower()
        return "timed out" in text or "timeout" in text

    def _drop_connection(self) -> None:
        """Close a broken connection without sending QUIT."""
        smtp = self._smtp
        self._smtp = None
        if smtp is not None:
            with suppress(Exception):
                smtp.close()

    def close(self) -> None:
        """Politely close the active SMTP connection, if any."""
        smtp = self._smtp
        self._smtp = None
        if smtp is None:
            return
        with suppress(Exception):
            smtp.quit()
        with suppress(Exception):
            smtp.close()

    def _connect(self) -> bool:
        """Connect to the best available MX host and start a mail transaction."""
        if self._disabled:
            return False
        if not self._mx_hosts:
            self._disable("No MX hosts are available for SMTP verification.")
            return False

        errors: list[str] = []
        host_count = len(self._mx_hosts)
        for offset in range(host_count):
            index = (self._preferred_host_index + offset) % host_count
            host = self._mx_hosts[index]
            smtp = smtplib.SMTP(
                timeout=self._timeout_seconds,
                local_hostname=self._helo_hostname,
            )
            try:
                smtp.connect(host, self._port)
                smtp.ehlo_or_helo_if_needed()
                code, response = smtp.mail(self._mail_from)
                if code != 250:
                    raise smtplib.SMTPResponseException(code, response)
            except (smtplib.SMTPException, OSError, TimeoutError) as exc:
                errors.append(f"{host}: {_summarise_smtp_exception(exc)}")
                with suppress(Exception):
                    smtp.close()
                continue

            self._smtp = smtp
            self._preferred_host_index = index
            self._connected_host = host
            self._connection_count += 1
            self._last_error = None
            return True

        self._last_error = (
            f"SMTP connection failed on all MX hosts (port {self._port}): "
            + "; ".join(errors)
        )
        self._disable(self._last_error)
        return False

    def probe(self, recipient: str) -> SmtpProbeOutcome:
        """Send ``RCPT TO:<recipient>`` and return its raw reply outcome."""
        if self._disabled:
            return SmtpProbeOutcome(
                None, self._disabled_reason or "SMTP session disabled."
            )
        if not isinstance(recipient, str) or not recipient.strip():
            return SmtpProbeOutcome(None, "Recipient address is empty.")
        address = recipient.strip()

        last_outcome: SmtpProbeOutcome | None = None
        for attempt in range(2):
            if self._smtp is None and not self._connect():
                return SmtpProbeOutcome(
                    None, self._disabled_reason or "Unable to connect to any MX host."
                )

            smtp = self._smtp
            if smtp is None:
                return SmtpProbeOutcome(None, "SMTP session is not connected.")

            try:
                raw_code, raw_message = smtp.rcpt(address)
            except smtplib.SMTPResponseException as exc:
                code = int(exc.smtp_code)
                if code in {421, 221}:
                    # The server is closing the channel; force a fresh
                    # connection before the next RCPT probe.
                    self._drop_connection()
                return SmtpProbeOutcome(code, _clean_smtp_message(exc.smtp_error))
            except smtplib.SMTPServerDisconnected as exc:
                message = _clean_smtp_message(str(exc)) or "SMTP server disconnected."
                timed_out = self._is_timeout_disconnect(exc)
                self._drop_connection()
                if timed_out:
                    # smtplib hides socket read timeouts inside
                    # SMTPServerDisconnected. Treat them like direct timeouts
                    # instead of reconnecting immediately to a tarpit server.
                    self._consecutive_timeouts += 1
                    if self._consecutive_timeouts >= 2:
                        self._disable(
                            "SMTP verification disabled after repeated timeouts."
                        )
                    return SmtpProbeOutcome(None, self._timeout_message(message))
                last_outcome = SmtpProbeOutcome(_extract_smtp_code(message), message)
                if attempt == 0:
                    continue
                return last_outcome
            except (TimeoutError, socket.timeout) as exc:
                self._drop_connection()
                self._consecutive_timeouts += 1
                message = self._timeout_message(str(exc))
                if self._consecutive_timeouts >= 2:
                    self._disable("SMTP verification disabled after repeated timeouts.")
                return SmtpProbeOutcome(None, message)
            except (smtplib.SMTPException, OSError) as exc:
                message = _summarise_smtp_exception(exc)
                self._drop_connection()
                last_outcome = SmtpProbeOutcome(_extract_smtp_code(message), message)
                if attempt == 0:
                    continue
                return last_outcome
            except Exception as exc:
                # Defensive boundary: one malformed server interaction must
                # never abort a domain or a bulk queue.
                message = _summarise_smtp_exception(exc)
                self._drop_connection()
                return SmtpProbeOutcome(_extract_smtp_code(message), message)

            code = int(raw_code) if isinstance(raw_code, int) and raw_code > 0 else None
            message = _clean_smtp_message(raw_message)
            if code is None:
                message = message or "SMTP server returned an unreadable reply."
                self._drop_connection()
                last_outcome = SmtpProbeOutcome(None, message)
                if attempt == 0:
                    continue
                return last_outcome

            self._consecutive_timeouts = 0
            if code in {421, 221}:
                # 421 means the server is closing the channel; 221 should not
                # appear for RCPT TO, but treat it as a closed channel too.
                self._drop_connection()
            return SmtpProbeOutcome(code, message)

        return last_outcome or SmtpProbeOutcome(None, "SMTP probe failed.")


# ---------------------------------------------------------------------------
# High-level verifier
# ---------------------------------------------------------------------------


def _candidate_priority(candidate: VerificationCandidate) -> int:
    """Rank duplicate candidates so public discoveries beat permutations."""
    source_value = EmailSource(candidate.source).value
    if source_value in PUBLIC_WEBSITE_SOURCES:
        priority = 30
    elif source_value in PUBLIC_OSINT_SOURCES:
        priority = 20
    else:
        priority = 10
    if candidate.pattern_matched:
        priority += 1
    return priority


class EmailVerifier:
    """Batch verifier for all candidate emails of a scanned domain."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        mx_lookup: MxLookup | None = None,
        smtp_port: int | None = None,
        timeout_seconds: float | None = None,
        dns_timeout_seconds: float | None = None,
        mail_from: str | None = None,
        delay_min_seconds: float | None = None,
        delay_max_seconds: float | None = None,
        random_source: random.Random | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        cfg = settings or get_settings()
        self.smtp_port = int(smtp_port if smtp_port is not None else cfg.smtp_port)
        self.timeout_seconds = float(
            timeout_seconds if timeout_seconds is not None else cfg.smtp_timeout_seconds
        )
        self.dns_timeout_seconds = float(
            dns_timeout_seconds
            if dns_timeout_seconds is not None
            else self.timeout_seconds
        )
        self.mail_from = mail_from or cfg.smtp_mail_from
        self.delay_min_seconds = float(
            delay_min_seconds
            if delay_min_seconds is not None
            else cfg.smtp_delay_min_seconds
        )
        self.delay_max_seconds = float(
            delay_max_seconds
            if delay_max_seconds is not None
            else cfg.smtp_delay_max_seconds
        )

        if not 1 <= self.smtp_port <= 65535:
            raise ValueError("SMTP port must be between 1 and 65535.")
        if self.timeout_seconds <= 0 or self.dns_timeout_seconds <= 0:
            raise ValueError("SMTP and DNS timeouts must be greater than zero.")
        if (
            self.delay_min_seconds < 0
            or self.delay_max_seconds < self.delay_min_seconds
        ):
            raise ValueError(
                "Delays must satisfy 0 <= delay_min_seconds <= delay_max_seconds."
            )
        if not isinstance(self.mail_from, str) or "@" not in self.mail_from:
            raise ValueError("mail_from must be a valid sender address.")

        self._mx_lookup: MxLookup = mx_lookup or self._default_mx_lookup
        self._random = random_source or random.Random()
        self._sleep = sleep_fn or time.sleep

    def _default_mx_lookup(self, domain: str) -> list[str]:
        return resolve_mx(domain, timeout=self.dns_timeout_seconds)

    def _safe_mx_lookup(self, host: str) -> list[str]:
        """Resolve and sanitise MX hosts, never letting DNS errors escape."""
        try:
            records = self._mx_lookup(host)
        except Exception:
            return []
        if not records:
            return []
        if isinstance(records, (str, bytes)):
            return []
        unique_hosts: list[str] = []
        seen: set[str] = set()
        for record in records:
            if not isinstance(record, str):
                continue
            clean_host = record.strip().rstrip(".").lower()
            if clean_host and clean_host not in seen:
                seen.add(clean_host)
                unique_hosts.append(clean_host)
        return unique_hosts

    def _polite_delay(self, session: SmtpProbeSession) -> None:
        """Sleep a small randomised interval between recipient probes."""
        if self.delay_max_seconds <= 0 or session.disabled:
            return
        pause = self._random.uniform(self.delay_min_seconds, self.delay_max_seconds)
        if pause > 0:
            self._sleep(pause)

    @staticmethod
    def _prepare_candidates(
        candidates: Sequence[VerificationCandidate],
    ) -> list[VerificationCandidate]:
        """Normalise candidates and keep the strongest source per address."""
        chosen: dict[str, VerificationCandidate] = {}
        priorities: dict[str, int] = {}
        for candidate in candidates:
            if not isinstance(candidate, VerificationCandidate):
                raise TypeError("Each candidate must be a VerificationCandidate.")
            if not isinstance(candidate.email, str):
                raise ValueError("Candidate email must be a string.")
            normalized_email = candidate.email.strip().lower()
            if not normalized_email:
                raise ValueError("Candidate email must not be empty.")
            try:
                source = EmailSource(candidate.source)
            except ValueError as exc:
                raise ValueError(
                    f"Unsupported email source for {normalized_email!r}: {candidate.source!r}."
                ) from exc
            normalized = VerificationCandidate(
                email=normalized_email,
                source=source,
                pattern_matched=bool(candidate.pattern_matched),
            )
            priority = _candidate_priority(normalized)
            if (
                normalized_email not in chosen
                or priority > priorities[normalized_email]
            ):
                chosen[normalized_email] = normalized
                priorities[normalized_email] = priority
        return list(chosen.values())

    @staticmethod
    def _build_result(
        *,
        source: EmailSource | str,
        syntax_valid: bool,
        has_mx: bool,
        is_disposable: bool,
        is_role_based: bool,
        is_catch_all: bool,
        smtp_status: SmtpStatus,
        smtp_code: int | None,
        smtp_message: str | None,
        pattern_matched: bool = False,
    ) -> VerificationResult:
        score, label = compute_authenticity_score(
            source=source,
            smtp_status=smtp_status,
            syntax_valid=syntax_valid,
            is_disposable=is_disposable,
            has_mx=has_mx,
            is_catch_all=is_catch_all,
            pattern_matched=pattern_matched,
        )
        return VerificationResult(
            syntax_valid=syntax_valid,
            has_mx=has_mx,
            is_disposable=is_disposable,
            is_role_based=is_role_based,
            is_catch_all=is_catch_all,
            smtp_status=smtp_status,
            smtp_code=smtp_code,
            smtp_message=smtp_message,
            authenticity_score=score,
            status_label=label,
            last_verified_at=utc_now(),
        )

    @staticmethod
    def _result_for_invalid_syntax(
        candidate: VerificationCandidate,
    ) -> VerificationResult:
        return EmailVerifier._build_result(
            source=candidate.source,
            syntax_valid=False,
            has_mx=False,
            is_disposable=False,
            is_role_based=is_role_based_email(candidate.email),
            is_catch_all=False,
            smtp_status=SmtpStatus.INVALID_DELETED,
            smtp_code=None,
            smtp_message="Invalid email syntax; SMTP probe skipped.",
            pattern_matched=candidate.pattern_matched,
        )

    @staticmethod
    def _result_for_disposable(
        candidate: VerificationCandidate,
        *,
        has_mx: bool,
        is_catch_all: bool,
    ) -> VerificationResult:
        return EmailVerifier._build_result(
            source=candidate.source,
            syntax_valid=True,
            has_mx=has_mx,
            is_disposable=True,
            is_role_based=is_role_based_email(candidate.email),
            is_catch_all=is_catch_all,
            smtp_status=SmtpStatus.INVALID_DELETED,
            smtp_code=None,
            smtp_message="Disposable email domain; SMTP probe skipped.",
            pattern_matched=candidate.pattern_matched,
        )

    @staticmethod
    def _result_from_probe(
        candidate: VerificationCandidate,
        outcome: SmtpProbeOutcome,
        *,
        is_catch_all: bool,
    ) -> VerificationResult:
        code = outcome.code
        if code in ACCEPTED_SMTP_CODES:
            status = SmtpStatus.CATCH_ALL if is_catch_all else SmtpStatus.VALID
        elif code in INVALID_SMTP_CODES:
            status = SmtpStatus.INVALID_DELETED
        else:
            status = SmtpStatus.BLOCKED_TIMEOUT

        message = (
            outcome.message
            or f"SMTP response code {code if code is not None else 'unavailable'}."
        )
        return EmailVerifier._build_result(
            source=candidate.source,
            syntax_valid=True,
            has_mx=True,
            is_disposable=False,
            is_role_based=is_role_based_email(candidate.email),
            is_catch_all=is_catch_all,
            smtp_status=status,
            smtp_code=code,
            smtp_message=message,
            pattern_matched=candidate.pattern_matched,
        )

    def verify_domain(
        self,
        domain: str,
        candidates: Sequence[VerificationCandidate],
        *,
        progress_fn: Callable[[str, float, str | None], None] | None = None,
        should_cancel: Callable[[], bool] | None = None,
    ) -> DomainVerificationReport:
        """Verify every unique candidate and return domain metadata + results.

        ``progress_fn`` receives ``(stage, fraction, detail)`` progress updates
        and ``should_cancel`` is polled between SMTP probes so a cancelled scan
        job can stop promptly without exceptions crossing this boundary.
        """
        root_domain = normalize_domain(domain)
        unique_candidates = self._prepare_candidates(candidates)
        total_candidates = len(unique_candidates)

        results: dict[str, VerificationResult] = {}
        parsed_by_email: dict[str, ParsedEmail] = {}
        candidates_by_host: dict[str, list[VerificationCandidate]] = {}

        for candidate in unique_candidates:
            parsed = parse_email(candidate.email)
            if parsed is None:
                results[candidate.email] = self._result_for_invalid_syntax(candidate)
                continue
            parsed_by_email[candidate.email] = parsed
            candidates_by_host.setdefault(parsed.domain, []).append(candidate)

        def report(done: int | None = None, detail: str | None = None) -> None:
            if progress_fn is None:
                return
            completed_count = len(results) if done is None else max(0, int(done))
            fraction = (
                1.0
                if total_candidates <= 0
                else max(0.0, min(1.0, completed_count / total_candidates))
            )
            try:
                progress_fn("verify", fraction, detail)
            except Exception:
                logger.debug("Verification progress callback failed.", exc_info=True)

        def cancel_requested() -> bool:
            if should_cancel is None:
                return False
            try:
                return bool(should_cancel())
            except Exception:
                logger.debug("Verification cancel check failed.", exc_info=True)
                return False

        report(0, "Checking MX records for candidate hosts...")

        # Always inspect the scanned root first, then any email subdomains in
        # first-seen order. Each host gets one MX lookup and one catch-all probe.
        host_order = [root_domain]
        for host in candidates_by_host:
            if host not in host_order:
                host_order.append(host)

        host_meta: dict[str, tuple[list[str], bool]] = {}
        cancelled = False

        for host in host_order:
            if cancelled or cancel_requested():
                cancelled = True
                break
            host_candidates = candidates_by_host.get(host, [])
            mx_records = self._safe_mx_lookup(host)
            host_meta[host] = (mx_records, False)

            if not mx_records:
                for candidate in host_candidates:
                    parsed = parsed_by_email[candidate.email]
                    disposable = is_disposable_email(candidate.email, parsed)
                    results[candidate.email] = self._build_result(
                        source=candidate.source,
                        syntax_valid=True,
                        has_mx=False,
                        is_disposable=disposable,
                        is_role_based=is_role_based_email(candidate.email),
                        is_catch_all=False,
                        smtp_status=SmtpStatus.NO_MX,
                        smtp_code=None,
                        smtp_message=f"No MX records found for {host}.",
                        pattern_matched=candidate.pattern_matched,
                    )
                report()
                continue

            # The root host is always DNS-inspected for report metadata, but
            # SMTP is only contacted when there is an address worth probing.
            if not host_candidates:
                continue

            non_disposable = [
                candidate
                for candidate in host_candidates
                if not is_disposable_email(
                    candidate.email, parsed_by_email[candidate.email]
                )
            ]
            if not non_disposable:
                # Disposable addresses never reach SMTP; the catch-all state
                # is left False because no live probe was necessary.
                for candidate in host_candidates:
                    results[candidate.email] = self._result_for_disposable(
                        candidate, has_mx=True, is_catch_all=False
                    )
                report()
                continue

            catch_all = False
            probe_address = f"{CATCH_ALL_PROBE_LOCAL_PART}@{host}"
            with SmtpProbeSession(
                mx_records,
                port=self.smtp_port,
                timeout_seconds=self.timeout_seconds,
                mail_from=self.mail_from,
            ) as session:
                catch_probe = session.probe(probe_address)
                catch_all = catch_probe.code in ACCEPTED_SMTP_CODES
                host_meta[host] = (mx_records, catch_all)

                for candidate in host_candidates:
                    if cancel_requested():
                        cancelled = True
                        break
                    parsed = parsed_by_email[candidate.email]
                    if is_disposable_email(candidate.email, parsed):
                        results[candidate.email] = self._result_for_disposable(
                            candidate,
                            has_mx=True,
                            is_catch_all=catch_all,
                        )
                        report(
                            detail=(
                                f"Verifying {len(results)}/{total_candidates}: "
                                f"{candidate.email} (disposable, skipped)"
                            )
                        )
                        continue

                    self._polite_delay(session)
                    if cancel_requested():
                        cancelled = True
                        break
                    probe = session.probe(candidate.email)
                    results[candidate.email] = self._result_from_probe(
                        candidate,
                        probe,
                        is_catch_all=catch_all,
                    )
                    report(
                        detail=(
                            f"Verifying {len(results)}/{total_candidates}: "
                            f"{candidate.email}"
                        )
                    )

        report(
            None,
            (
                None
                if cancelled
                else f"Verified {len(results)}/{total_candidates} candidate(s)."
            ),
        )

        root_mx_records, root_is_catch_all = host_meta.get(root_domain, ([], False))
        report_obj = DomainVerificationReport(
            domain=root_domain,
            mx_records=root_mx_records,
            is_catch_all=root_is_catch_all,
        )
        for candidate in unique_candidates:
            verification = results.get(candidate.email)
            if verification is None:
                continue
            report_obj.results[candidate.email] = verification
            if should_keep_verified_email(candidate.source, verification):
                report_obj.kept_emails.append(candidate.email)
            else:
                report_obj.pruned_emails.append(candidate.email)
        return report_obj
