"""
The login attempt ledger: one ``LoginAttempt`` row per sign-in attempt through a provider, listed on that provider's
settings page (Login Attempts card).

- ``record_login_attempt`` never raises and runs in its own savepoint, so a failed write neither breaks the sign-in
  nor poisons the transaction it runs in (SSO complete runs the pipeline in one). It is one INSERT, plus one SELECT
  of the capture state when the caller passes details, plus the Diagnostics event of a failure.
- ``details`` are stored only while a debug capture is on for the backend, and then without callback secrets
  (authorization code, state, nonce, SAML messages: ``CALLBACK_SECRETS``) and passed through Diagnostics' ``redact``.
  The daily purge (tasks.py) clears them once the capture has expired.
- ``client_ip`` is REMOTE_ADDR, the address the sign-in rate limits key on (django-ratelimit's "ip" key), and the
  only address the ledger filters on. X-Forwarded-For is the client's to set, so it is kept beside it, never in its
  place: ``forwarded_for`` is the first entry when it is an IP address (owner's decision: store both), shown and
  returned labelled client-supplied.
"""
import ipaddress
import logging
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from dojo.pro.identity import providers
from dojo.pro.identity.constants import ATTEMPT_RETENTION_DAYS, CAPTURE_MINUTES, PURGE_BATCH

logger = logging.getLogger(__name__)

# Callback parameters that are credentials although Diagnostics' redact keeps them (it drops tokens and secrets)
CALLBACK_SECRETS = frozenset({"code", "state", "nonce", "samlresponse", "samlrequest", "assertion", "ticket"})
_DIAGNOSTIC_SOURCE = {"saml": "saml", "ldap": "ldap", "scim": "scim"}  # every other provider: "sso"
FORWARDED_MAX_LENGTH = 45  # the longest IPv6 text form (IPv4-mapped)


def client_ip(request):
    """The client address the sign-in rate limits use (REMOTE_ADDR), or None when it is not an IP address."""
    address = (getattr(request, "META", None) or {}).get("REMOTE_ADDR") or ""
    try:
        return str(ipaddress.ip_address(address.strip()))
    except ValueError:
        return None


def forwarded_for(request):
    """
    The first X-Forwarded-For entry, trimmed, when it is an IP address of at most FORWARDED_MAX_LENGTH characters
    (normalised), else None. Client-supplied: for display only.
    """
    header = (getattr(request, "META", None) or {}).get("HTTP_X_FORWARDED_FOR") or ""
    first = header.split(",", 1)[0].strip()
    if not first or len(first) > FORWARDED_MAX_LENGTH or "%" in first:  # "%": an IPv6 zone, not an address
        return None
    try:
        return str(ipaddress.ip_address(first))
    except ValueError:
        return None


def _without_callback_secrets(value):
    if isinstance(value, dict):
        return {key: _without_callback_secrets(item) for key, item in value.items()
                if str(key).lower() not in CALLBACK_SECRETS}
    if isinstance(value, (list, tuple)):
        return [_without_callback_secrets(item) for item in value]
    return value


def clean_details(details):
    """``details`` without callback secrets, credential-named keys or credential-looking strings."""
    from dojo.pro.diagnostics.services import redact  # noqa: PLC0415 -- lazy import, app registry

    clean, _applied = redact(_without_callback_secrets(details))
    return clean if isinstance(clean, dict) else {"value": clean}


def _active_capture(backend):
    from dojo.pro.identity.models import DebugCapture  # noqa: PLC0415 -- lazy import, app registry

    return DebugCapture.objects.filter(backend=backend, expires_at__gt=timezone.now()).first()


def capture_state(backend):
    """``{"enabled": bool, "expires_at": datetime | None}`` of the backend's debug capture."""
    capture = _active_capture(backend)
    return {"enabled": capture is not None, "expires_at": capture.expires_at if capture is not None else None}


def set_capture(backend, enabled, user):
    """Turn the backend's capture on for CAPTURE_MINUTES from now (again, when on), or off now."""
    from dojo.pro.identity.models import DebugCapture  # noqa: PLC0415 -- lazy import, app registry

    now = timezone.now()
    if enabled:
        DebugCapture.objects.update_or_create(backend=backend, defaults={
            "expires_at": now + timedelta(minutes=CAPTURE_MINUTES), "enabled_by": user})
    else:
        DebugCapture.objects.filter(backend=backend, expires_at__gt=now).update(expires_at=now)
    return capture_state(backend)


def _record_failure_event(request, backend, error, diagnostic):
    from dojo.pro.diagnostics.constants import Status, Trigger  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- lazy import, app registry

    spec = providers.spec_for(backend)
    name = spec.name if spec is not None else backend
    addresses = {"remote_addr": client_ip(request), "forwarded_for_client_supplied": forwarded_for(request)}
    with transaction.atomic():  # record_event never raises; the savepoint keeps a failed INSERT contained
        record_event(source=_DIAGNOSTIC_SOURCE.get(backend, "sso"), operation="login", status=Status.FAILED,
                     provider=name, summary=f"Sign-in with {name} failed ({error})" if error else
                     f"Sign-in with {name} failed", trigger=Trigger.UI,
                     detail={"backend": backend, **(diagnostic or {}), **addresses},
                     remote_ip=addresses["remote_addr"])


def record_login_attempt(request, backend, outcome, user=None, username="", error="", details=None, *,
                         diagnostic=None):
    """
    Record one attempt (``outcome`` "success" or "failure"); a failure also goes to Diagnostics, with ``diagnostic``
    added to the event's detail. Never raises: returns the row, or None when it could not be written (logged).
    """
    from dojo.pro.identity.models import LoginAttempt  # noqa: PLC0415 -- lazy import, app registry

    attempt = None
    try:
        with transaction.atomic():
            stored = clean_details(details) if details is not None and _active_capture(backend) is not None else None
            attempt = LoginAttempt.objects.create(
                backend=str(backend)[:32], outcome=outcome, user=user,
                username=str(username or (user.get_username() if user is not None else ""))[:150],
                ip=client_ip(request), forwarded_for=forwarded_for(request), user_agent=str(request.META.get("HTTP_USER_AGENT", ""))[:512],
                error=str(error or ""), details=stored)
    except Exception:
        logger.exception("Could not record the %s login attempt with %s", outcome, backend)
    if outcome == LoginAttempt.FAILURE:
        try:
            _record_failure_event(request, backend, error, diagnostic)
        except Exception:
            logger.exception("Could not record the failed login with %s in Diagnostics", backend)
    return attempt


def _row(attempt):
    return {
        "id": attempt.id,
        "timestamp": attempt.timestamp.isoformat(),
        "backend": attempt.backend,
        "outcome": attempt.outcome,
        "user": {"id": attempt.user.id, "username": attempt.user.username} if attempt.user is not None else None,
        "username": attempt.username,
        "ip": attempt.ip or "",
        "forwarded_for_client_supplied": attempt.forwarded_for or "",
        "error": attempt.error,
        "details": attempt.details,
    }


def attempts_payload(backend, limit, offset, ip=None):
    """
    Pro's ``login_attempts`` contract for one backend, newest first, optionally of one REMOTE_ADDR (``ip``; the
    forwarded value is never matched). Three queries whatever the page size.
    """
    from dojo.pro.identity.models import LoginAttempt  # noqa: PLC0415 -- lazy import, app registry

    attempts = LoginAttempt.objects.filter(backend=backend)
    if ip is not None:
        attempts = attempts.filter(ip=ip)
    page = attempts.select_related("user").order_by("-timestamp", "-id")[offset:offset + limit]
    return {"results": [_row(attempt) for attempt in page], "count": attempts.count(),
            "debug_capture": capture_state(backend)}


def purge_attempts(now=None):
    """
    One batch of the daily purge: delete up to PURGE_BATCH attempts older than ATTEMPT_RETENTION_DAYS, and clear the
    details of attempts whose backend has no capture on any more. Returns ``(deleted, cleared)``.
    """
    from dojo.pro.identity.models import DebugCapture, LoginAttempt  # noqa: PLC0415 -- lazy import, app registry

    now = now or timezone.now()
    old = list(LoginAttempt.objects.filter(timestamp__lt=now - timedelta(days=ATTEMPT_RETENTION_DAYS))
               .values_list("id", flat=True)[:PURGE_BATCH])
    deleted = LoginAttempt.objects.filter(id__in=old).delete()[0] if old else 0
    capturing = DebugCapture.objects.filter(expires_at__gt=now).values_list("backend", flat=True)
    cleared = (LoginAttempt.objects.filter(details__isnull=False).exclude(backend__in=capturing)
               .update(details=None))
    return deleted, cleared
