"""
Service Users (P4 4.1, owner answer Q6): API-only accounts for pipelines and scanners.

A service user is a ``Dojo_User`` with a ``ServiceUser`` row: no email, no usable password, never staff or superuser
(``enforce_account_rules``, on every save), and refused by every sign-in (signals.py: ``user_logged_in``, OSS token
creation, SSO association). It is authorized like any user, through OSS ``authorized_users`` on Organizations and
Assets, or in RBAC mode through its memberships (direct or group) and global role; this module never grants access.

Its one token is ``ddsu_<lookup>_<secret>``: ``lookup`` (12 letters and digits) is stored in clear to find the row, and
only the SHA-256 of the whole token is kept, compared in constant time. A secret of 256 random bits needs no slow hash.
The token is returned once, by ``create`` and ``regenerate``, and never logged. It is sent as ``Authorization: Token
ddsu_...`` and checked by ``authentication.ServiceUserTokenAuthentication``: an inactive user, an expired or revoked
token is refused. Managed by superusers only (``can_manage``).
"""
import hashlib
import hmac
import logging
import re
import secrets
import string
from datetime import timedelta

import pghistory
from django.contrib.auth import get_user_model
from django.db import DatabaseError, transaction
from django.db.models import Q
from django.db.models.deletion import Collector, ProtectedError, RestrictedError
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.pro.identity.constants import (
    SERVICE_DEFAULT_EXPIRY_DAYS,
    SERVICE_EXPIRING_SOON_DAYS,
    SERVICE_EXPIRY_CHOICES,
    SERVICE_LAST_USED_RESOLUTION_SECONDS,
    SERVICE_LOOKUP_LENGTH,
    SERVICE_SECRET_BYTES,
    SERVICE_TOKEN_PREFIX,
    SERVICE_USERNAME_PREFIX,
)
from dojo.pro.identity.models import ServiceUser
from dojo.pro.rbac import mode as rbac_mode
from dojo.pro.safe_logging import log_error
from dojo.utils import get_system_setting

logger = logging.getLogger(__name__)

LOOKUP_ALPHABET = string.ascii_letters + string.digits
# token_urlsafe(32) is 43 characters of the URL-safe base64 alphabet
TOKEN_RE = re.compile(rf"^{SERVICE_TOKEN_PREFIX}_([A-Za-z0-9]{{{SERVICE_LOOKUP_LENGTH}}})_([A-Za-z0-9_-]{{43}})$")
USERNAME_RE = re.compile(rf"^{re.escape(SERVICE_USERNAME_PREFIX)}[a-z0-9][a-z0-9._-]*$")
EXPIRY_CHOICES = [(days, gettext_lazy("%(days)s days") % {"days": days}) for days in SERVICE_EXPIRY_CHOICES]

ACTIVE = "active"
EXPIRING_SOON = "expiring_soon"
EXPIRED = "expired"
DISABLED = "disabled"
NO_TOKEN = "no_token"  # noqa: S105 -- a status, not a token
STATUS_LABELS = {ACTIVE: gettext_lazy("Active"), EXPIRING_SOON: gettext_lazy("Expiring Soon"),
                 EXPIRED: gettext_lazy("Expired"), DISABLED: gettext_lazy("Disabled"),
                 NO_TOKEN: gettext_lazy("No Token")}


class ServiceUserError(Exception):
    pass


# ---------- who ----------

def can_manage(user) -> bool:
    """Superusers only: the fork has no Service User Add permission (Pro RBAC), and no global roles to grant."""
    return bool(user and user.is_authenticated and user.is_superuser)


def is_service_user(user_or_id) -> bool:
    user_id = getattr(user_or_id, "pk", user_or_id)
    return user_id is not None and ServiceUser.objects.filter(user_id=user_id).exists()


# ---------- tokens ----------

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _new_token() -> tuple[str, str]:
    lookup = "".join(secrets.choice(LOOKUP_ALPHABET) for _ in range(SERVICE_LOOKUP_LENGTH))
    return lookup, f"{SERVICE_TOKEN_PREFIX}_{lookup}_{secrets.token_urlsafe(SERVICE_SECRET_BYTES)}"


def lookup_of(token: str) -> str | None:
    """The lookup part of a well-formed token, or None (a malformed token never reaches the database)."""
    match = TOKEN_RE.match(token or "")
    return match[1] if match else None


def is_service_token(value: str) -> bool:
    """A value meant as a service token (well-formed or not): the ``ddsu_`` prefix."""
    return (value or "").startswith(f"{SERVICE_TOKEN_PREFIX}_")


def token_prefix(service_user: ServiceUser) -> str:
    """What the list shows of the token: the prefix and the lookup, never any of the secret."""
    return f"{SERVICE_TOKEN_PREFIX}_{service_user.lookup}" if service_user.lookup else ""


def _expiry(days, start):
    return start + timedelta(days=days) if days else None


def _issue(service_user: ServiceUser, acting_user) -> str:
    lookup, token = _new_token()
    while ServiceUser.objects.filter(lookup=lookup).exists():  # 62^12 lookups: a repeat is practically impossible
        lookup, token = _new_token()
    now = timezone.now()
    service_user.lookup, service_user.token_hash = lookup, token_hash(token)
    service_user.token_issued_at, service_user.token_issued_by = now, acting_user
    service_user.expires_at = _expiry(service_user.expires_in_days, now)
    service_user.last_used_at = service_user.last_used_ip = None
    return token


def resolve(token: str) -> ServiceUser | None:
    """The service user a well-formed token belongs to, or None (unknown, regenerated or revoked)."""
    lookup = lookup_of(token)
    if lookup is None:
        return None
    service_user = ServiceUser.objects.select_related("user").filter(lookup=lookup).first()
    if service_user is None or not hmac.compare_digest(service_user.token_hash, token_hash(token)):
        return None
    return service_user


def is_expired(service_user: ServiceUser, now=None) -> bool:
    return service_user.expires_at is not None and service_user.expires_at <= (now or timezone.now())


def record_use(service_user: ServiceUser, ip) -> None:
    """
    Set Last Used (and From) at most once a minute: no write when the loaded value is recent, else one conditional
    UPDATE (two requests racing write once). Skipped in read-only mode; a failed write is logged (without the token)
    and never fails the request. Not an audit event (models.ServiceUser excludes both fields).
    """
    now = timezone.now()
    cutoff = now - timedelta(seconds=SERVICE_LAST_USED_RESOLUTION_SECONDS)
    if (service_user.last_used_at and service_user.last_used_at >= cutoff) or get_system_setting("read_only_mode"):
        return
    stale = Q(last_used_at__isnull=True) | Q(last_used_at__lt=cutoff)
    try:
        with transaction.atomic():
            ServiceUser.objects.filter(stale, pk=service_user.pk, lookup=service_user.lookup).update(
                last_used_at=now, last_used_ip=ip or None)
    except DatabaseError:
        log_error(logger, "Service user %s: Last Used was not recorded", service_user.pk)


# ---------- status ----------

def status_of(service_user: ServiceUser, now=None) -> str:
    now = now or timezone.now()
    if not service_user.user.is_active:
        return DISABLED
    if not service_user.lookup:
        return NO_TOKEN
    if is_expired(service_user, now):
        return EXPIRED
    if service_user.expires_at and service_user.expires_at <= now + timedelta(days=SERVICE_EXPIRING_SOON_DAYS):
        return EXPIRING_SOON
    return ACTIVE


# ---------- account rules ----------

def enforce_account_rules(user) -> None:
    """A service user never has a usable password, an email, or the staff or superuser flag (pre_save, signals.py)."""
    if user.has_usable_password():
        user.set_unusable_password()
    user.email = ""
    user.is_staff = user.is_superuser = False


def clean_username(username: str) -> str:
    username = (username or "").strip()
    if not USERNAME_RE.match(username) or len(username) > 150:
        raise ServiceUserError(_("The username must start with %(prefix)s and use only lowercase letters, digits, "
                                 "dots, dashes and underscores.") % {"prefix": SERVICE_USERNAME_PREFIX})
    if get_user_model().objects.filter(username__iexact=username).exists():
        raise ServiceUserError(_("A user with that username already exists."))
    return username


def clean_expiry(days):
    if days in {None, ""}:
        return None
    days = int(days)
    if days not in SERVICE_EXPIRY_CHOICES:
        raise ServiceUserError(_("Token Expires must be 30, 60, 90 or 180 days, or No Expiration."))
    return days


# ---------- lifecycle ----------

def create(*, label, username, acting_user, description="", expires_in_days=SERVICE_DEFAULT_EXPIRY_DAYS):
    """A new service user and its token (shown once, never stored)."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry

    username = clean_username(username)
    expires_in_days = clean_expiry(expires_in_days)
    with transaction.atomic(), pghistory.context(service_user_action="create", by=acting_user.username):
        user = Dojo_User(username=username, is_active=True)
        enforce_account_rules(user)
        user.save()
        service_user = ServiceUser(user=user, label=label.strip(), description=(description or "").strip(),
                                   expires_in_days=expires_in_days, created_by=acting_user)
        token = _issue(service_user, acting_user)
        service_user.save()
    logger.info("Service user %s created by user %s", user.pk, acting_user.pk)
    return service_user, token


def update(service_user: ServiceUser, *, acting_user, **changes):
    """
    Change the label, description, token lifetime or active state. A new lifetime counts from when the current token
    was issued (Token Expires is the token's lifetime). Disabling refuses the token until enabled again.
    """
    fields = []
    with transaction.atomic(), pghistory.context(service_user_action="update", by=acting_user.username):
        if "label" in changes:
            service_user.label = changes["label"].strip()
            fields.append("label")
        if "description" in changes:
            service_user.description = (changes["description"] or "").strip()
            fields.append("description")
        if "expires_in_days" in changes:
            days = clean_expiry(changes["expires_in_days"])
            if days != service_user.expires_in_days:
                service_user.expires_in_days = days
                start = service_user.token_issued_at or timezone.now()
                service_user.expires_at = _expiry(days, start) if service_user.lookup else None
                fields += ["expires_in_days", "expires_at"]
        if fields:
            service_user.save(update_fields=[*fields, "updated_at"])
        if "is_active" in changes and bool(changes["is_active"]) != service_user.user.is_active:
            set_active(service_user, active=bool(changes["is_active"]), acting_user=acting_user)
    return service_user


def set_active(service_user: ServiceUser, *, active: bool, acting_user) -> None:
    user = service_user.user
    with pghistory.context(service_user_action="enable" if active else "disable", by=acting_user.username):
        user.is_active = active
        user.save(update_fields=["is_active"])
    logger.info("Service user %s %s by user %s", user.pk, "enabled" if active else "disabled", acting_user.pk)


def regenerate(service_user: ServiceUser, *, acting_user) -> str:
    """A new token: the old one stops working at once. Returns the new token (shown once)."""
    with transaction.atomic(), pghistory.context(service_user_action="regenerate_token", by=acting_user.username):
        token = _issue(service_user, acting_user)
        service_user.save()
    logger.info("Service user %s: token regenerated by user %s", service_user.user_id, acting_user.pk)
    return token


def revoke(service_user: ServiceUser, *, acting_user) -> None:
    """
    Remove the token: it stops working at once, and the service user has none until it is regenerated. Last Used is
    kept: when the revoked token was last used.
    """
    with transaction.atomic(), pghistory.context(service_user_action="revoke_token", by=acting_user.username):
        service_user.lookup, service_user.token_hash, service_user.expires_at = None, "", None
        service_user.save()
    logger.info("Service user %s: token revoked by user %s", service_user.user_id, acting_user.pk)


# ---------- delete ----------

def _own_rows():
    """Rows that belong to the account itself and go with it: its token, settings, memberships and sign-in records."""
    from django.apps import apps  # noqa: PLC0415 -- lazy import, app registry

    from dojo.models import Product, Product_Type  # noqa: PLC0415 -- lazy import, app registry

    user_model = get_user_model()
    labels = ("authtoken.Token", "dojo.UserContactInfo", "dojo.Notifications", "dojo.Alerts", "dojo.UserAnnouncement",
              "pro_identity.LoginAttempt")
    models = [ServiceUser, user_model, user_model.groups.through, user_model.user_permissions.through,
              Product.authorized_users.through, Product_Type.authorized_users.through,
              *(apps.get_model(label) for label in labels)]
    if rbac_mode.enabled():
        # Its memberships and global role go with it. Deleting a user collects them through the dojo shells' CASCADE
        # foreign keys (dojo.authorization.models), so those are the models the collector reports.
        models += [apps.get_model("dojo", name) for name in RBAC_OWN_ROWS]
    return {model._meta.concrete_model for model in models}


# The adopted RBAC tables that hold a user's own grants (dojo shell model names).
RBAC_OWN_ROWS = ("Product_Member", "Product_Type_Member", "Dojo_Group_Member", "Global_Role")


def member_of(model, user):
    """
    A Q on Organizations or Assets (``model``) the user is a member of: listed in ``authorized_users`` under OSS
    authorization; a direct or group membership in RBAC mode, where ``authorized_users`` is only a mirror.
    """
    if not rbac_mode.enabled():
        return Q(authorized_users=user)
    return Q(id__in=model.objects.filter(Q(pro_rbac_members__user=user)
                                         | Q(pro_rbac_groups__group__members__user=user)).values("id"))


def delete_blockers(service_user: ServiceUser) -> list[str]:
    """
    The kinds of record (verbose names) that refer to this service user, e.g. findings it reported. Deleting it would
    delete or change them, so it must be disabled instead (as in Pro). Empty when it can be deleted.
    """
    own = _own_rows()
    collector = Collector(using="default")
    try:
        collector.collect([service_user.user])
    except (ProtectedError, RestrictedError) as error:  # e.g. Finding.reporter: the records themselves block it
        objects = getattr(error, "protected_objects", None) or getattr(error, "restricted_objects", ())
        return sorted({str(obj._meta.verbose_name_plural) for obj in objects})
    found = set()
    for model, instances in collector.data.items():
        if model._meta.concrete_model not in own and instances:
            found.add(model)
    for queryset in collector.fast_deletes:
        if queryset.model._meta.concrete_model not in own and queryset.exists():
            found.add(queryset.model)
    for (field, _value), objects in collector.field_updates.items():
        model = field.model._meta.concrete_model
        if model not in own and any(obj.exists() if hasattr(obj, "exists") else True for obj in objects):
            found.add(model)
    return sorted(str(model._meta.verbose_name_plural) for model in found)


def delete(service_user: ServiceUser, *, acting_user) -> None:
    """Delete the service user with its token and memberships. Refused while other records refer to it."""
    if rbac_mode.enabled():
        from dojo.pro.rbac import owner_guard  # noqa: PLC0415 -- lazy import, app registry

        if rows := owner_guard.last_owner_rows(user=service_user.user):
            raise ServiceUserError(_("This service user is the only Owner of %(objects)s, so it cannot be deleted. "
                                     "Give those another Owner first, or disable it instead.")
                                   % {"objects": ", ".join(owner_guard.describe(row) for row in rows)})
    if blockers := delete_blockers(service_user):
        raise ServiceUserError(_("This service user is recorded on other records (%(kinds)s), so it cannot be "
                                 "deleted. Disable it instead.") % {"kinds": ", ".join(blockers)})
    user = service_user.user
    with transaction.atomic(), pghistory.context(service_user_action="delete", by=acting_user.username):
        user.delete()
    logger.info("Service user %s deleted by user %s", user.pk, acting_user.pk)
