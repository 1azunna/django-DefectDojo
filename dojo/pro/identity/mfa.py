"""
Multi-factor authentication (TOTP, RFC 6238): enrolment, verification, recovery codes, reset, and the per-session
state that MFAMiddleware enforces.

Secrets are stored encrypted (``dojo_crypto_encrypt``) and read only here. Recovery codes are stored as salted HMACs
and consumed with one conditional UPDATE, so a code works once even under concurrent use. A TOTP step is accepted
at most once (``last_used_step`` under ``select_for_update``). Every code check goes through ``rate_limited`` first,
keyed by the account, so the sign-in challenge, the token endpoint and the settings page share one counter.
"""
import hmac
import logging
import secrets
from time import monotonic

import pghistory
import pyotp
import qrcode
import qrcode.image.svg
from django.conf import settings
from django.db import connection, transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.utils.translation import gettext as _
from django_ratelimit import ALL
from django_ratelimit.core import is_ratelimited
from django_ratelimit.exceptions import Ratelimited

from dojo.caching import dojo_settings_cache
from dojo.notifications.helper import create_notification
from dojo.pro.identity.constants import (
    CHALLENGE,
    ISSUER,
    OK,
    RATE_LIMIT_GROUP,
    RECOVERY_ALPHABET,
    RECOVERY_CODE_COUNT,
    RECOVERY_CODE_LENGTH,
    RECOVERY_HMAC_SALT,
    SESSION_DEVICE,
    SESSION_FAILURES,
    SESSION_PENDING_SECRET,
    SESSION_STAMP,
    SESSION_STATE,
    SETTINGS_CACHE_KEY,
    SETUP,
)
from dojo.pro.identity.models import MFADevice, MFARecoveryCode, MFASettings
from dojo.utils import dojo_crypto_encrypt, prepare_for_view

logger = logging.getLogger(__name__)


class MFAError(Exception):
    pass


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

@dojo_settings_cache(key=SETTINGS_CACHE_KEY, cache_none=True)
def saved_mfa_settings():
    """The saved row as a dict, or None. Request/task-scoped; signals.py drops it when the row changes."""
    return (MFASettings.objects.filter(pk=1)
            .values("global_mfa_required", "admin_reset_enabled", "updated_at", "updated_by_id").first())


# The MFA stamp, read at most once per STAMP_TTL_SECONDS per process, so a signed-in request costs no MFA query. It
# changes when the settings row is saved and whenever any MFA device is added or removed (each writes an audit event:
# the count of MFADeviceEvent rows only grows). A save or a device change in this process drops it at once
# (signals.py); other processes see a change within the interval.
STAMP_TTL_SECONDS = 10
_stamp = {"value": None, "read_at": 0.0}


def _read_stamp():
    """One query: the settings row's updated_at and the number of MFA device audit events."""
    from django.apps import apps  # noqa: PLC0415 -- the event model is registered by pghistory at app load

    quote = connection.ops.quote_name
    settings_table = quote(MFASettings._meta.db_table)
    events_table = quote(apps.get_model("pro_identity", "MFADeviceEvent")._meta.db_table)
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT (SELECT updated_at FROM {settings_table} WHERE id = 1), "  # table names from model metadata
                       f"(SELECT COUNT(*) FROM {events_table})")
        updated_at, device_events = cursor.fetchone()
    return f"{updated_at.isoformat() if updated_at else ''}|{device_events}"


def settings_stamp(*, fresh=False):
    """
    Changes whenever the settings row is saved or any MFA device is added or removed. ``fresh`` reads it even
    inside the interval and starts a new one (sign-in does, see start_session).
    """
    now = monotonic()
    if not fresh and _stamp["value"] is not None and now - _stamp["read_at"] < STAMP_TTL_SECONDS:
        return _stamp["value"]
    value = _read_stamp()
    _stamp.update(value=value, read_at=now)
    return value


def forget_settings_stamp():
    _stamp.update(value=None, read_at=0.0)


def update_settings(*, global_mfa_required, user):
    row, _created = MFASettings.objects.get_or_create(pk=1)
    row.global_mfa_required = global_mfa_required
    row.updated_by = user
    row.save()
    return row


# ---------------------------------------------------------------------------
# Codes
# ---------------------------------------------------------------------------

def new_secret():
    return pyotp.random_base32()


def provisioning_uri(user, secret):
    return pyotp.TOTP(secret).provisioning_uri(name=user.username, issuer_name=ISSUER)


def qr_svg(user, secret):
    image = qrcode.make(provisioning_uri(user, secret), image_factory=qrcode.image.svg.SvgPathImage)
    return image.to_string(encoding="unicode")


def _six_digits(code):
    code = "".join(str(code or "").split())
    return code if len(code) == 6 and code.isdigit() else None


def _matching_step(secret, code, *, after=None):
    """The time step (now - 1, now or now + 1) whose code equals ``code`` and is later than ``after``, or None."""
    totp = pyotp.TOTP(secret)
    now = totp.timecode(timezone.now())
    for step in (now - 1, now, now + 1):
        if after is not None and step <= after:
            continue
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def verify_totp(device, code):
    """True when ``code`` is a current code not used before; the step is stored so it cannot be replayed."""
    code = _six_digits(code)
    if code is None:
        return False
    with transaction.atomic():
        locked = MFADevice.objects.select_for_update().get(pk=device.pk)
        step = _matching_step(prepare_for_view(locked.secret), code, after=locked.last_used_step)
        if step is None:
            return False
        locked.last_used_step = step
        locked.save(update_fields=["last_used_step"])
    return True


def _normalize_recovery(code):
    code = "".join(str(code or "").split()).replace("-", "").upper()
    if len(code) != RECOVERY_CODE_LENGTH or any(c not in RECOVERY_ALPHABET for c in code):
        return None
    return code


def _recovery_hash(normalized):
    return salted_hmac(RECOVERY_HMAC_SALT, normalized, algorithm="sha256").hexdigest()


def issue_recovery_codes(user):
    """Replace every recovery code of ``user`` with ten new ones. Returns the plaintext, which is never stored."""
    codes = ["".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(RECOVERY_CODE_LENGTH))
             for _ in range(RECOVERY_CODE_COUNT)]
    with transaction.atomic():
        MFARecoveryCode.objects.filter(user=user).delete()
        MFARecoveryCode.objects.bulk_create(MFARecoveryCode(user=user, code_hash=_recovery_hash(c)) for c in codes)
    half = RECOVERY_CODE_LENGTH // 2
    return [f"{c[:half]}-{c[half:]}" for c in codes]


def consume_recovery_code(user, code):
    normalized = _normalize_recovery(code)
    if normalized is None:
        return False
    return MFARecoveryCode.objects.filter(
        user=user, code_hash=_recovery_hash(normalized), used_at__isnull=True,
    ).update(used_at=timezone.now()) == 1


def factor_of(code):
    """The factor a submitted code is shaped as, for the login attempt ledger: "totp" or "recovery_code"."""
    return "totp" if _six_digits(code) is not None else "recovery_code"


def device_for(user):
    return MFADevice.objects.filter(user=user).first()


def is_enrolled(user):
    return MFADevice.objects.filter(user=user).exists()


def verify_second_factor(user, code, *, allow_recovery=True):
    """A current authenticator code, or (with ``allow_recovery``) an unused recovery code, which is consumed."""
    device = device_for(user)
    if device is None:
        return False
    if _six_digits(code) is not None:
        return verify_totp(device, code)
    return allow_recovery and consume_recovery_code(user, code)


def rate_limited(request, user):
    """
    Count one code (or re-authentication) attempt for ``user`` against DD_RATE_LIMITER_RATE. True when over the
    limit: the caller then refuses without checking the code. With DD_RATE_LIMITER_BLOCK on it raises Ratelimited
    (403), as login_view does.
    """
    limited = is_ratelimited(request=request, group=RATE_LIMIT_GROUP, key=lambda _group, _request: str(user.pk),
                             rate=settings.RATE_LIMITER_RATE, method=ALL, increment=True)
    if limited:
        logger.warning("MFA attempts rate-limited for user %s from %s", user.pk, request.META.get("REMOTE_ADDR"))
        if getattr(settings, "RATE_LIMITER_BLOCK", False):
            raise Ratelimited
    return limited


# ---------------------------------------------------------------------------
# Enrolment, removal
# ---------------------------------------------------------------------------

def enable(user, secret, code):
    """Confirm the pending ``secret`` with a code from it; returns the recovery codes (shown once)."""
    with transaction.atomic():
        if is_enrolled(user):
            raise MFAError(_("Multi-factor authentication is already set up for this account."))
        step = _matching_step(secret, _six_digits(code) or "")
        if step is None:
            raise MFAError(_("That code is not valid. Try again."))
        MFADevice.objects.create(user=user, secret=dojo_crypto_encrypt(secret), confirmed_at=timezone.now(),
                                 last_used_step=step)
        return issue_recovery_codes(user)


def _remove(user):
    with transaction.atomic():
        removed, _detail = MFADevice.objects.filter(user=user).delete()
        MFARecoveryCode.objects.filter(user=user).delete()
    return removed > 0


def _notify(user, title, description):
    create_notification(event="other", title=title, description=description, recipients=[user],
                        url=reverse("pro_mfa_settings"), icon="key")


def disable(user, code):
    """Remove the user's own MFA after a current code or an unused recovery code. False when the code is wrong."""
    if not verify_second_factor(user, code):
        return False
    with pghistory.context(mfa_disabled_by=user.username):
        _remove(user)
    logger.info("MFA disabled by user %s", user.pk)
    _notify(user, _("Multi-factor authentication disabled"),
            _("Multi-factor authentication was turned off for your account."))
    return True


def reset(target, acting_user):
    """
    Administrator reset (or the remove_mfa command when ``acting_user`` is None). Returns whether anything was
    removed; with no MFA it changes nothing and notifies no one. The removal is audited: the MFADevice delete event
    carries who reset it, and a WARNING is logged.
    """
    actor = acting_user.username if acting_user is not None else "remove_mfa command"
    with pghistory.context(mfa_reset_by=actor, mfa_reset_user=target.username):
        removed = _remove(target)
    if not removed:
        return False
    logger.warning("MFA of user %s (%s) reset by %s", target.pk, target.username, actor)
    _notify(target, _("Multi-factor authentication reset"),
            _("An administrator reset multi-factor authentication for your account. Set it up again from MFA "
              "Settings."))
    return True


def status_payload(user):
    return {
        "mfa_enabled": is_enrolled(user),
        "recovery_codes_remaining": MFARecoveryCode.objects.filter(user=user, used_at__isnull=True).count(),
    }


def settings_payload(user):
    return {"mfa_enabled": is_enrolled(user), "initial": {"global_mfa_required": MFASettings.get().global_mfa_required}}


# ---------------------------------------------------------------------------
# Session state (enforced by middleware.MFAMiddleware)
# ---------------------------------------------------------------------------

def evaluate(user):
    if is_enrolled(user):
        return CHALLENGE
    if MFASettings.get().global_mfa_required:
        return SETUP
    return OK


def current_device_id(user):
    return MFADevice.objects.filter(user=user).values_list("pk", flat=True).first()


def start_session(request, user, *, sign_in=False):
    """
    At sign-in (and for a session that has no state yet): decide what this session still owes. A sign-in reads the
    stamp afresh, so the requests that follow it start a whole interval (their query count does not depend on when
    this process last read it).
    """
    if sign_in:
        settings_stamp(fresh=True)
    state = evaluate(user)
    session = request.session
    session[SESSION_STATE] = state
    for key in (SESSION_STAMP, SESSION_DEVICE, SESSION_FAILURES, SESSION_PENDING_SECRET):
        session.pop(key, None)
    if state == OK:
        session[SESSION_STAMP] = settings_stamp()
    return state


def session_state(request):
    """
    This session's state. A session without one is evaluated now. An "ok" session is evaluated again when the MFA
    stamp changes (the settings saved, or any device added or removed): one that passed the second factor stays "ok"
    only while the user still has the device it passed it with; any other is evaluated as at sign-in. An "ok"
    session without a stamp (verified before stamps were kept) is evaluated as at sign-in.
    """
    session = request.session
    state = session.get(SESSION_STATE)
    if state is None:
        return start_session(request, request.user)
    if state == OK and session.get(SESSION_STAMP) != settings_stamp():
        device = session.get(SESSION_DEVICE)
        if device is not None and current_device_id(request.user) == device:
            session[SESSION_STAMP] = settings_stamp()
            return OK
        return start_session(request, request.user)
    return state


def mark_verified(request):
    """
    The second factor was given: the session is "ok" while the user keeps this device and the stamp it was verified
    against holds (session_state), and gets a new key (no session fixation).
    """
    session = request.session
    session[SESSION_STATE] = OK
    for key in (SESSION_FAILURES, SESSION_PENDING_SECRET):
        session.pop(key, None)
    session[SESSION_STAMP] = settings_stamp()
    session[SESSION_DEVICE] = current_device_id(request.user)
    session.cycle_key()


def store_pending_secret(request, secret):
    request.session[SESSION_PENDING_SECRET] = dojo_crypto_encrypt(secret)


def pending_secret(request):
    stored = request.session.get(SESSION_PENDING_SECRET)
    return prepare_for_view(stored) if stored else None
