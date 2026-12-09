"""
Diagnostics: record integration attempts so failures are visible in one place.

Recording an event
------------------
::

    from dojo.pro.diagnostics.services import record_event

    record_event(
        source="import",              # constants.Source value (connector, jira, sso, import, system, ...)
        operation="import",           # free text verb: import, reimport, sync, login, push, recalculate ...
        status="success",             # constants.Status value (success, failed, running, queued, timeout, ...)
        summary="Import completed: 3 created, 0 closed, 0 reactivated, 0 untouched",
        provider="Semgrep JSON Report",   # optional: scan type, feed, IdP, connector name ...
        severity=None,                # optional: defaults from status (failed/timeout -> error, else info)
        trigger="ui",                 # constants.Trigger value: ui, api, scheduled, webhook, auto, cli, system
        detail={"counts": {...}},     # optional JSON-serialisable context; credentials are dropped
        detail_message="",            # optional longer text (error message, traceback tail)
        actor=user,                   # optional Dojo_User (or user id)
        product=product,              # optional Product (or id); None = instance-wide (admins only)
        related_object=finding,       # optional model instance -> object_model / object_id / object_label
        config_label="", config_id=None, external_reference="", correlation_id="",
        origin=None,                  # optional model instance that produced the event
        remote_ip=None, started_at=None, finished_at=None,
    ) -> DiagnosticEvent | None

``record_event`` never raises: diagnostics must not break the flow being diagnosed. It returns None when
the write failed (logged). Call it from Celery tasks or after the work finished; it is one INSERT.

Redaction: before anything is stored, dict keys that name credentials (password, secret, token, api key,
authorization, cookie, session, private key, credential...) are dropped, and string values that look like
credentials (bearer tokens, JWTs, AWS access keys, PEM private keys, ``user:password@`` in URLs,
``key=value`` secrets) are replaced with ``[redacted]``. ``redaction_applied`` records that it happened.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime
from itertools import pairwise

from django.db import transaction
from django.db.models import Model
from django.utils import timezone

from dojo.pro.diagnostics.constants import DEFAULT_SEVERITY_FOR_STATUS, Severity, Source, Status, Trigger
from dojo.pro.safe_logging import log_error

logger = logging.getLogger(__name__)

REDACTED = "[redacted]"
# Key names are split into words (snake, kebab and camelCase) and matched word by word, so "author" or
# "footprint" are kept while "api_key", "X-Api-Key", "accessToken" or "client_secret" are dropped.
_SENSITIVE_WORDS = frozenset({
    "password", "passwd", "passphrase", "pass", "pwd", "secret", "secrets", "token", "tokens", "apikey",
    "authorization", "auth", "cookie", "cookies", "session", "sessionid", "credential", "credentials",
    "signature", "otp", "pin", "bearer", "privatekey", "clientsecret", "accesskey", "secretkey",
})
_SENSITIVE_VALUE = (
    # A bearer token of any visible ASCII (a Cobalt.io personal API token); it covers every value the narrower
    # "bearer [a-z0-9-._~+/]+=*" rule did, which is gone
    re.compile(r"(?i)\bbearer\s+[\x21-\x7e]+"),
    # Cobalt.io organization tokens: the X-Org-Token header, and "token" in an echoed GET /orgs answer
    re.compile(r"(?i)\bx-org-token[\"']?\s*[:=]\s*[\"']?[\x21-\x7e]+"),
    # (an escaped quote inside the value does not end it, so the rest of the token is never left behind)
    re.compile(r"(?i)\"[a-z0-9_\-]*token\"\s*:\s*\"(?:[^\"\\]|\\.)*\""),
    # The Edgescan API token: the X-API-TOKEN header with a value of any visible ASCII (the generic key=value rule
    # below stops at a quote, comma or semicolon and would leave the rest)
    re.compile(r"(?i)\bx-api-token[\"']?\s*[:=]\s*[\"']?[\x21-\x7e]+"),
    # "Token <username>:<password>" (Bugcrowd), any visible ASCII on both sides, before "token <value>" below, which
    # stops at the colon and would leave the password
    re.compile(r"(?i)\btoken\s+[\x21-\x7e]*:[\x21-\x7e]*"),
    # A bare Bugcrowd-shaped token; the password must hold a character that is not hex, so sha256:<hex> or
    # commit:<sha> stay readable
    re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{6,64}:(?=[A-Za-z0-9_\-]*[G-Zg-z_\-])[A-Za-z0-9_\-]{32,256}"
               r"(?![A-Za-z0-9_\-])"),
    re.compile(r"(?i)\b(basic|token)\s+[a-z0-9+/=]{12,}"),
    re.compile(r"\beyJ[a-zA-Z0-9_\-]{8,}\.[a-zA-Z0-9_\-]{8,}\.[a-zA-Z0-9_\-]{8,}"),           # JWT
    re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),                                             # AWS key id
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"(?i)\b(gh[pousr]_[a-z0-9]{20,}|glpat-[a-z0-9\-_]{20,}|xox[abpr]-[a-z0-9\-]{10,})"),  # forge/Slack
    re.compile(r"(?i)\bsq[uap]_[a-z0-9]{20,}"),                                             # SonarQube tokens
    re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{98}==(?![A-Za-z0-9+/=])"),                  # Black Duck API token
    re.compile(r"(?i)(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),                                     # user:pass@host
    # key=value / key: value, including prefixed names (access_token, X-Auth-Token, aws_secret_access_key).
    # Name segments are bounded and separator-delimited, so matching stays linear on long messages.
    re.compile(r"(?i)\b(?:[a-z0-9]{1,32}[_\-]){0,4}(?:password|passwd|passphrase|secret|token|api[_\-]?key|"
               r"apikey|access[_\-]?key|private[_\-]?key|session[_\-]?id|credentials?)[a-z0-9]{0,16}"
               r"(?:[_\-][a-z0-9]{1,32}){0,4}\s*[=:]\s*[^\s&,;\"']+"),
)
MAX_SUMMARY = 500
MAX_DETAIL_MESSAGE = 20_000
MAX_DEPTH = 8


def is_sensitive_key(key) -> bool:
    words = [w for w in re.split(r"[^a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key)).lower()) if w]
    if any(word in _SENSITIVE_WORDS for word in words):
        return True
    return any(a + b in _SENSITIVE_WORDS for a, b in pairwise(words))


def redact_text(value: str) -> tuple[str, bool]:
    changed = False
    for pattern in _SENSITIVE_VALUE:
        new = pattern.sub(REDACTED, value)
        if new != value:
            changed = True
            value = new
    return value, changed


def redact(value, depth=0):
    """Return (clean copy, redaction_applied). Drops credential-named keys; masks credential-looking strings."""
    if depth > MAX_DEPTH:
        return "[truncated]", False
    if isinstance(value, dict):
        out, applied = {}, False
        for key, item in value.items():
            key_text = str(key)
            if is_sensitive_key(key_text):
                applied = True
                continue
            clean, child = redact(item, depth + 1)
            out[key_text] = clean
            applied = applied or child
        return out, applied
    if isinstance(value, (list, tuple, set)):
        out, applied = [], False
        for item in value:
            clean, child = redact(item, depth + 1)
            out.append(clean)
            applied = applied or child
        return out, applied
    if isinstance(value, str):
        return redact_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value, False
    if isinstance(value, datetime):
        return value.isoformat(), False
    return redact_text(str(value))


def _pk(value):
    if value is None:
        return None
    return value.pk if isinstance(value, Model) else int(value)


def _label(obj) -> str:
    try:
        return str(obj)[:255]
    except Exception:  # a broken __str__ must not lose the event
        return ""


def record_event(*, source, operation, status, summary, provider="", severity=None, trigger=Trigger.SYSTEM,
                 detail=None, detail_message="", actor=None, product=None, related_object=None,
                 config_label="", config_id=None, external_reference="", correlation_id="", origin=None,
                 remote_ip=None, started_at=None, finished_at=None):
    """Store one diagnostic event (see the module docstring). Never raises; returns the event or None."""
    from dojo.pro.diagnostics.models import DiagnosticEvent  # noqa: PLC0415 -- app registry

    try:
        source = Source(source)
        status = Status(status)
        trigger = Trigger(trigger)
        severity = Severity(severity) if severity else DEFAULT_SEVERITY_FOR_STATUS.get(status, Severity.INFO)
        clean_detail, applied_detail = redact(detail or {})
        if not isinstance(clean_detail, dict):
            clean_detail = {"value": clean_detail}
        clean_summary, applied_summary = redact_text(str(summary))
        clean_message, applied_message = redact_text(str(detail_message or ""))
        if finished_at is None and status not in {Status.RUNNING, Status.QUEUED}:
            finished_at = timezone.now()
        duration_ms = None
        if started_at and finished_at:
            duration_ms = max(0, int((finished_at - started_at).total_seconds() * 1000))
        # Its own savepoint: a failed INSERT never leaves the caller's transaction unusable
        with transaction.atomic():
            event = DiagnosticEvent.objects.create(
                source=source, provider=str(provider or "")[:255], operation=str(operation or "")[:100],
                status=status, severity=severity, trigger=trigger,
                summary=clean_summary[:MAX_SUMMARY], detail_message=clean_message[:MAX_DETAIL_MESSAGE],
                detail=clean_detail, redaction_applied=applied_detail or applied_summary or applied_message,
                actor_id=_pk(actor), product_id=_pk(product), remote_ip=remote_ip or None,
                object_model=related_object._meta.label if isinstance(related_object, Model) else "",
                object_id=related_object.pk if isinstance(related_object, Model) else None,
                object_label=_label(related_object) if isinstance(related_object, Model) else "",
                config_label=str(config_label or "")[:255], config_id=config_id,
                external_reference=str(external_reference or "")[:255], correlation_id=str(correlation_id or "")[:64],
                origin_model=origin._meta.label if isinstance(origin, Model) else "",
                origin_id=origin.pk if isinstance(origin, Model) else None,
                started_at=started_at, finished_at=finished_at, duration_ms=duration_ms,
            )
    except Exception:
        # Never the exception's text: a failed INSERT's message lists the row (summary, detail, address)
        log_error(logger, "Could not record diagnostic event %s/%s", source, operation)
        return None
    return event


def trigger_from_request(request) -> str:
    """Return ui / api for a web request, system when there is none (Celery worker, management command)."""
    if request is None:
        return Trigger.SYSTEM
    path = getattr(request, "path", "") or ""
    return Trigger.API if "/api/" in path else Trigger.UI
