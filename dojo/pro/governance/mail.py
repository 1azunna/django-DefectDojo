"""
Pro's Email Settings (/settings/email): the SMTP server saved in the UI, and the EMAIL_BACKEND that sends through it.

``email_backend`` is EMAIL_BACKEND (one ``Pro:`` line in dojo/settings/settings.dist.py). Every message Django sends
through ``get_connection()`` takes its configuration from it: notifications, Triage Engine emails, password-reset and
forgot-username emails, and the test email. Which configuration a connection uses:

1. DD_EMAIL_URL set (non-empty) in the deployment's environment: the deployment's backend and EMAIL_* settings,
   exactly as upstream sends mail. The page says the saved values are overridden.
2. Otherwise the saved EmailSettings row: Django's SMTP backend with the saved host, port, user, password and TLS/SSL.
3. Otherwise (nothing saved): the deployment's backend and EMAIL_* settings, exactly as upstream sends mail.

Keyword arguments a caller passes to ``get_connection()`` (other than None) still win. The saved password is decrypted only in
``saved_smtp_settings()``, for a connection; it is never rendered, logged, or recorded.
"""
import logging
import os
from dataclasses import dataclass
from datetime import datetime

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.core.mail.backends.smtp import EmailBackend as SMTPEmailBackend
from django.db import DatabaseError, transaction
from django.utils import timezone
from django.utils.module_loading import import_string
from django.utils.translation import gettext_lazy as _

from dojo.caching import dojo_settings_cache
from dojo.pro.governance.constants import (
    EMAIL_DEFAULT_TIMEOUT,
    EMAIL_SETTINGS_CACHE_KEY,
    EMAIL_SETTINGS_FIELDS,
    EMAIL_TEST_OPERATION,
    EMAIL_URL_ENV,
)

logger = logging.getLogger(__name__)

SMTP_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
# Backends that accept a message without delivering it anywhere
NON_DELIVERING_BACKENDS = {
    "django.core.mail.backends.console.EmailBackend": _("Console (written to the log)"),
    "django.core.mail.backends.locmem.EmailBackend": _("In-memory (tests)"),
    "django.core.mail.backends.dummy.EmailBackend": _("Dummy (discarded)"),
    "django.core.mail.backends.filebased.EmailBackend": _("File (written to disk)"),
}


# ---------------------------------------------------------------------------
# The configuration in force
# ---------------------------------------------------------------------------

def deployment_email_url():
    """The deployment's DD_EMAIL_URL, or "" when it is not set. Read at call time, never stored."""
    return os.environ.get(EMAIL_URL_ENV, "").strip()


def deployment_backend():
    """The backend the deployment configured (DD_EMAIL_URL's scheme, or its default), as a dotted path."""
    return (getattr(settings, "EMAIL_CONFIG", None) or {}).get("EMAIL_BACKEND") or SMTP_BACKEND


@dojo_settings_cache(key=EMAIL_SETTINGS_CACHE_KEY, cache_none=True)
def saved_email_settings():
    """
    The saved row as a plain dict (the password still encrypted), or None. Request/task-scoped (dojo.caching resets it
    at every request and task boundary, and signals.py drops it when the row is saved or deleted).
    """
    from dojo.pro.governance.models import EmailSettings  # noqa: PLC0415 -- lazy import, avoids circular dependency

    return (EmailSettings.objects.filter(pk=1)
            .values(*EMAIL_SETTINGS_FIELDS, "password", "updated_at", "updated_by__username").first())


def saved_smtp_settings():
    """
    The saved settings as SMTP backend arguments (password decrypted), or None when DD_EMAIL_URL overrides them or
    nothing is saved. Only connections call this.
    """
    from dojo.utils import prepare_for_view  # noqa: PLC0415 -- lazy import, avoids circular dependency

    if deployment_email_url():
        return None
    row = saved_email_settings()
    if row is None:
        return None
    return {
        "host": row["host"],
        "port": row["port"],
        "username": row["username"],
        "password": prepare_for_view(row["password"]) if row["password"] else "",
        "use_tls": row["use_tls"],
        "use_ssl": row["use_ssl"],
        "timeout": settings.EMAIL_TIMEOUT or EMAIL_DEFAULT_TIMEOUT,
    }


def email_backend(fail_silently=False, **kwargs):  # noqa: FBT002 -- django.core.mail.get_connection's signature
    """
    EMAIL_BACKEND: a connection with the configuration in force (see the module docstring). ``get_connection()``
    calls whatever EMAIL_BACKEND names, so this returns a real backend instance (an ``isinstance`` check on Django's
    SMTP backend still works).
    """
    try:
        saved = saved_smtp_settings()
    except DatabaseError:
        logger.warning("Email Settings could not be read; sending with the deployment's email settings")
        saved = None
    if saved is None:
        return import_string(deployment_backend())(fail_silently=fail_silently, **kwargs)
    # send_mail() passes username=None and password=None when its caller gave none: only given values win
    return SMTPEmailBackend(fail_silently=fail_silently,
                            **{**saved, **{name: value for name, value in kwargs.items() if value is not None}})


@dataclass(frozen=True)
class EmailConfiguration:

    """What the page shows about the configuration in force. Never carries the password, only whether one is set."""

    source: str  # "override" (DD_EMAIL_URL), "saved" or "deployment"
    backend: str
    backend_label: str
    host: str
    port: int | None
    security: str
    username: str
    password_set: bool
    timeout: int | None
    delivers: bool


def _security(use_tls, use_ssl):
    if use_ssl:
        return "SSL/TLS"
    return "STARTTLS" if use_tls else str(_("None"))


def email_configuration():
    """The configuration a connection made now would use."""
    override = bool(deployment_email_url())
    row = None if override else saved_email_settings()
    if row is not None:
        return EmailConfiguration(
            source="saved", backend=SMTP_BACKEND, backend_label="SMTP", host=row["host"], port=row["port"],
            security=_security(row["use_tls"], row["use_ssl"]), username=row["username"],
            password_set=bool(row["password"]), timeout=settings.EMAIL_TIMEOUT or EMAIL_DEFAULT_TIMEOUT, delivers=True)
    backend = deployment_backend()
    return EmailConfiguration(
        source="override" if override else "deployment", backend=backend,
        backend_label=str(NON_DELIVERING_BACKENDS.get(backend, "SMTP" if backend == SMTP_BACKEND else backend)),
        host=settings.EMAIL_HOST, port=settings.EMAIL_PORT,
        security=_security(settings.EMAIL_USE_TLS, settings.EMAIL_USE_SSL), username=settings.EMAIL_HOST_USER,
        password_set=bool(settings.EMAIL_HOST_PASSWORD), timeout=settings.EMAIL_TIMEOUT,
        delivers=backend not in NON_DELIVERING_BACKENDS)


# ---------------------------------------------------------------------------
# Saving
# ---------------------------------------------------------------------------

def email_settings_errors(values):
    """``{field: message}`` for values Django's SMTP backend cannot use."""
    errors = {}
    if values.get("use_tls") and values.get("use_ssl"):
        errors["use_ssl"] = str(_("Use TLS or SSL, not both."))
    return errors


def update_email_settings(values, user, *, password="", clear_password=False):
    """
    Save the singleton (pk=1). ``password`` replaces the saved one when given; ``clear_password`` removes it; neither
    keeps it. The password is stored encrypted and never returned.
    """
    from dojo.pro.governance.models import EmailSettings  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.utils import dojo_crypto_encrypt  # noqa: PLC0415 -- lazy import, avoids circular dependency

    if errors := email_settings_errors(values):
        raise ValidationError(errors)
    if password and clear_password:
        raise ValidationError({"password": str(_("Enter a new password or clear the saved one, not both."))})
    with transaction.atomic():
        row = EmailSettings.objects.select_for_update().filter(pk=1).first() or EmailSettings(pk=1)
        for name in EMAIL_SETTINGS_FIELDS:
            setattr(row, name, values[name])
        if password:
            row.password = dojo_crypto_encrypt(password)
            row.password_updated_at = timezone.now()
        elif clear_password and row.password:
            row.password = ""
            row.password_updated_at = timezone.now()
        row.updated_by = user
        row.full_clean()
        row.save()
    return row


def remove_email_settings():
    """Delete the saved settings, so mail goes out with the deployment's settings again. Returns whether a row existed."""
    from dojo.pro.governance.models import EmailSettings  # noqa: PLC0415 -- lazy import, avoids circular dependency

    deleted, _rows = EmailSettings.objects.filter(pk=1).delete()
    return bool(deleted)


# ---------------------------------------------------------------------------
# The test email (sent only by tasks.send_test_email, from Celery)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TestResult:
    status: str
    summary: str
    at: datetime


def last_test_result():
    """The newest test email's outcome (its DiagnosticEvent), or None."""
    from dojo.pro.diagnostics.constants import Source  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.diagnostics.models import DiagnosticEvent  # noqa: PLC0415 -- lazy import, avoids circular dependency

    event = (DiagnosticEvent.objects.filter(source=Source.NOTIFICATION, operation=EMAIL_TEST_OPERATION)
             .order_by("-created_at", "-id").values("status", "summary", "created_at").first())
    if event is None:
        return None
    return TestResult(status=event["status"], summary=event["summary"], at=event["created_at"])


def _passwords_in_force():
    """Every password a connection made now could carry, in the forms an error message could quote it."""
    try:
        saved = saved_smtp_settings()
    except DatabaseError:
        saved = None
    found = set()
    for password in (saved or {}).get("password"), settings.EMAIL_HOST_PASSWORD:
        if password:
            found.add(password)
            found.add(repr(password.encode())[2:-1])
    return sorted(found, key=len, reverse=True)


def failure_reason(exc):
    """A one-line reason for a failed send, with any password in force removed."""
    text = " ".join(f"{type(exc).__name__}: {exc}".split())
    for password in _passwords_in_force():
        text = text.replace(password, "[redacted]")
    return text[:500]


def send_test_email(user_id):
    """
    Send one test message to the user's own address with the configuration in force, and record the outcome as a
    DiagnosticEvent (operation ``email.test``). Called only by the Celery task. Returns the status.
    """
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.diagnostics.constants import Source, Status, Trigger  # noqa: PLC0415 -- lazy import
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- lazy import
    from dojo.utils import get_system_setting  # noqa: PLC0415 -- lazy import, avoids circular dependency

    user = Dojo_User.objects.filter(pk=user_id, is_active=True, is_superuser=True).first()
    event = {"source": Source.NOTIFICATION, "operation": EMAIL_TEST_OPERATION, "provider": "smtp",
             "trigger": Trigger.UI, "actor": user, "config_label": str(_("Email Settings"))}
    if user is None or not user.email:
        record_event(status=Status.SKIPPED, summary=str(_("Test email not sent: the requesting user is not an active "
                                                          "superuser with an email address.")), **event)
        return Status.SKIPPED
    config = email_configuration()
    detail = {"recipient": user.email, "settings": config.source, "backend": config.backend, "host": config.host,
              "port": config.port, "security": config.security}
    started_at = timezone.now()
    try:
        send_mail(
            subject=str(_("%(team)s: test email") % {"team": get_system_setting("team_name") or "DefectDojo"}),
            message=str(_("This is a test email from DefectDojo (%(site)s), sent with the email settings in force "
                          "because %(user)s asked for one on the Email Settings page.")
                        % {"site": settings.SITE_URL, "user": user.username}),
            from_email=get_system_setting("email_from"), recipient_list=[user.email], fail_silently=False)
    except Exception as exc:
        reason = failure_reason(exc)
        logger.warning("Test email to user %s failed: %s", user.pk, reason)
        record_event(status=Status.FAILED, started_at=started_at,
                     summary=str(_("Connection Test Failed: %(reason)s") % {"reason": reason}),
                     detail={**detail, "error": reason}, **event)
        return Status.FAILED
    record_event(status=Status.SUCCESS, started_at=started_at,
                 summary=str(_("Email Connection Test Passed: sent to %(to)s") % {"to": user.email}), detail=detail,
                 **event)
    return Status.SUCCESS
