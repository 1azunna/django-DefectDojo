"""
SCIM 2.0 provisioning (P4 4.6, BETA, owner decision 2026-11-20): tokens, which accounts a token may touch, and the
user writes. The protocol layer (requests, responses, discovery) is scim/views.py; nothing here sees a request.

Tokens. Each belongs to one identity provider (a registry key: ``okta``, ``azuread``, ``saml``, ...), is
``ddscim_<lookup>_<secret>`` and is shown once: only ``lookup`` and the SHA-256 of the whole token are stored, compared
in constant time (``resolve``). Rotating replaces both at once; revoking clears them. A secret of 256 random bits needs
no slow hash.

Ownership, the hidden-data rule. ``owned_users(provider)`` is the only queryset a SCIM read or write starts from: the
accounts with a ``ScimIdentity`` of that provider that are not superuser, staff or service users and are linked to no
other provider (no SSO association, SAML or LDAP identity, ``SSOLinkedAccount`` marker or tombstone naming another
one). Every other account answers exactly as a missing id does, so a token learns nothing about it.

Linking on create (the SSO core's rule): a new SCIM user whose email matches exactly one account (``normalize_email``)
takes over that account only when it is active, not superuser or staff, not a service user, not SCIM-provisioned
already and linked to no other provider. Any other email match, or a userName that collides with another account under
``normalize_username``, is refused (409); a username never links an account.

Writes set only the username, names, email and active flag; never ``is_superuser``, ``is_staff``, groups or
permissions. A created account gets an unusable password (it signs in through SSO); a linked one keeps its own.
Deactivation (``active`` false, DELETE) keeps the account, sets it inactive, revokes its OSS API token and MCP OAuth
tokens and deletes its sessions. Every write is recorded in Diagnostics (``Source.SCIM``) with the account's id only.
"""
import hashlib
import hmac
import logging
import re
import secrets
import string
from dataclasses import dataclass, replace
from datetime import timedelta
from importlib import import_module

import pghistory
from django.conf import settings
from django.contrib.auth import SESSION_KEY
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone

from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.identity import providers
from dojo.pro.identity.constants import (
    SCIM_LAST_USED_RESOLUTION_SECONDS,
    SCIM_LOOKUP_LENGTH,
    SCIM_SECRET_BYTES,
    SCIM_TOKEN_PREFIX,
)
from dojo.pro.identity.models import (
    LdapIdentity,
    SamlIdentity,
    ScimIdentity,
    ScimToken,
    SSOIdentityTombstone,
    SSOLinkedAccount,
)
from dojo.pro.identity.sso.pipeline import accounts_matching, accounts_with_email
from dojo.pro.safe_logging import log_error
from dojo.utils import get_system_setting

logger = logging.getLogger(__name__)

SCIM = "scim"
LOOKUP_ALPHABET = string.ascii_letters + string.digits
TOKEN_RE = re.compile(rf"^{SCIM_TOKEN_PREFIX}_([A-Za-z0-9]{{{SCIM_LOOKUP_LENGTH}}})_([A-Za-z0-9_-]{{43}})$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9@.+_-]{1,150}$")
SESSION_ENGINES = ("django.contrib.sessions.backends.db", "django.contrib.sessions.backends.cached_db")


class ScimError(Exception):

    """A refusal: the HTTP status, the SCIM ``scimType`` (RFC 7644 3.12, "" for none) and a detail without PII."""

    def __init__(self, status, detail, scim_type=""):
        super().__init__(detail)
        self.status = status
        self.detail = str(detail)
        self.scim_type = scim_type


NOT_FOUND = "Resource not found."


# ---------- the provider and its switch ----------

def token_providers():
    """``[(key, name)]`` of the identity providers a token can be issued for: every sign-in provider."""
    return [(spec.key, spec.name) for spec in providers.SPECS if spec.kind == "authentication"]


def provider_name(key):
    spec = providers.spec_for(key)
    return spec.name if spec is not None else key


def enabled():
    """Enable SCIM Provisioning on the settings page (the ``scim`` row); off, every SCIM URL answers 404."""
    row = providers.saved_rows().get(SCIM)
    return bool(row and row["enabled"])


def save_settings(*, enabled, user):
    from dojo.pro.identity.models import IdentityProviderConfig  # noqa: PLC0415 -- lazy import, app registry

    with transaction.atomic():
        row = (IdentityProviderConfig.objects.select_for_update().filter(key=SCIM).first()
               or IdentityProviderConfig(key=SCIM))
        row.enabled = bool(enabled)
        row.updated_by = user
        row.save()
    return row


# ---------- tokens ----------

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _new_token() -> tuple[str, str]:
    lookup = "".join(secrets.choice(LOOKUP_ALPHABET) for _ in range(SCIM_LOOKUP_LENGTH))
    return lookup, f"{SCIM_TOKEN_PREFIX}_{lookup}_{secrets.token_urlsafe(SCIM_SECRET_BYTES)}"


def _issue(row: ScimToken) -> str:
    lookup, token = _new_token()
    while ScimToken.objects.filter(lookup=lookup).exists():  # 62^12 lookups: a repeat is practically impossible
        lookup, token = _new_token()
    row.lookup, row.token_hash = lookup, token_hash(token)
    row.last_used_at = row.last_used_ip = None
    return token


def create_token(*, name, provider, acting_user):
    """A new token for ``provider``. Returns ``(row, token)``; the token is shown once and never stored."""
    if provider not in dict(token_providers()):
        msg = "Unknown identity provider."
        raise ValueError(msg)
    with transaction.atomic(), pghistory.context(scim_action="create_token", by=acting_user.username):
        row = ScimToken(name=name.strip()[:100], provider=provider, created_by=acting_user)
        token = _issue(row)
        row.save()
    logger.info("SCIM token %s created by user %s", row.pk, acting_user.pk)
    return row, token


def rotate_token(row: ScimToken, *, acting_user) -> str:
    """A new secret for an active token: the old one stops working at once. Returns the new token (shown once)."""
    with transaction.atomic(), pghistory.context(scim_action="rotate_token", by=acting_user.username):
        token = _issue(row)
        row.rotated_at = timezone.now()
        row.save()
    logger.info("SCIM token %s rotated by user %s", row.pk, acting_user.pk)
    return token


def revoke_token(row: ScimToken, *, acting_user) -> None:
    """The token stops working at once. The row stays, with when it was last used."""
    with transaction.atomic(), pghistory.context(scim_action="revoke_token", by=acting_user.username):
        row.lookup, row.token_hash = None, ""
        row.revoked_at, row.revoked_by = timezone.now(), acting_user
        row.save()
    logger.info("SCIM token %s revoked by user %s", row.pk, acting_user.pk)


def lookup_of(token: str) -> str | None:
    match = TOKEN_RE.match(token or "")
    return match[1] if match else None


def resolve(token: str) -> ScimToken | None:
    """The active token a well-formed bearer token is, or None (malformed, unknown, rotated or revoked)."""
    lookup = lookup_of(token)
    if lookup is None:
        return None
    row = ScimToken.objects.filter(lookup=lookup).first()
    if row is None or not hmac.compare_digest(row.token_hash, token_hash(token)):
        return None
    return row


def record_use(row: ScimToken, ip) -> None:
    """Last Used, at most once a minute (one conditional UPDATE); skipped in read-only mode; never fails the call."""
    now = timezone.now()
    cutoff = now - timedelta(seconds=SCIM_LAST_USED_RESOLUTION_SECONDS)
    if (row.last_used_at and row.last_used_at >= cutoff) or get_system_setting("read_only_mode"):
        return
    try:
        with transaction.atomic():
            ScimToken.objects.filter(Q(last_used_at__isnull=True) | Q(last_used_at__lt=cutoff), pk=row.pk,
                                     lookup=row.lookup).update(last_used_at=now, last_used_ip=ip or None)
    except DatabaseError:
        log_error(logger, "SCIM token %s: Last Used was not recorded", row.pk)


# ---------- ownership ----------

def link_names(provider):
    """The names a link to ``provider`` is recorded under: its key, and its social-core backend name."""
    spec = providers.spec_for(provider)
    return {provider, *([spec.backend_name] if spec is not None and spec.backend_name else [])}


def _linked_nowhere_else(queryset, provider):
    from social_django.models import UserSocialAuth  # noqa: PLC0415 -- lazy import, app registry

    names = link_names(provider)
    user = OuterRef("pk")
    queryset = queryset.exclude(Exists(UserSocialAuth.objects.filter(user_id=user).exclude(provider__in=names)))
    queryset = queryset.exclude(Exists(SSOLinkedAccount.objects.filter(user_id=user).exclude(provider__in=names)))
    queryset = queryset.exclude(Exists(SSOIdentityTombstone.objects.filter(user_id=user).exclude(provider__in=names)))
    if providers.SAML not in names:
        queryset = queryset.exclude(Exists(SamlIdentity.objects.filter(user_id=user)))
    if providers.LDAP not in names:
        queryset = queryset.exclude(Exists(LdapIdentity.objects.filter(user_id=user)))
    return queryset


def _unprivileged():
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry

    return Dojo_User.objects.filter(is_superuser=False, is_staff=False, pro_service_user__isnull=True)


def owned_users(provider):
    """Every account ``provider``'s tokens may see and change (the module docstring's ownership rule)."""
    return _linked_nowhere_else(_unprivileged().filter(pro_scim_identity__provider=provider),
                                provider).select_related("pro_scim_identity")


def get_owned(provider, user_id):
    """The owned account with this SCIM id, else ScimError 404, the same for a missing id and anyone else's."""
    if not isinstance(user_id, str) or not user_id.isascii() or not user_id.isdigit() or len(user_id) > 18:
        raise ScimError(404, NOT_FOUND)
    user = owned_users(provider).filter(pk=int(user_id)).first()
    if user is None:
        raise ScimError(404, NOT_FOUND)
    return user


def _link_candidate(provider, email):
    """
    The account a new SCIM user takes over by email: None when no account has the email, else that account, or
    ScimError 409 when it is several accounts or one that SCIM may not take (see the module docstring).
    """
    matches = accounts_with_email(email) if email else []
    if not matches:
        return None
    candidate = None
    if len(matches) == 1:
        candidate = _linked_nowhere_else(
            _unprivileged().filter(pk=matches[0], is_active=True, pro_scim_identity__isnull=True), provider).first()
    if candidate is None:
        raise ScimError(409, "The email is used by an account that SCIM cannot provision.", "uniqueness")
    return candidate


# ---------- values ----------

@dataclass(frozen=True)
class UserValues:

    """What SCIM may set on an account. ``active`` None: leave it as it is."""

    user_name: str
    given_name: str = ""
    family_name: str = ""
    email: str = ""
    active: bool | None = None
    external_id: str = ""


def current_values(user) -> UserValues:
    identity = user.pro_scim_identity
    return UserValues(user_name=user.username, given_name=user.first_name, family_name=user.last_name,
                      email=user.email, active=user.is_active, external_id=identity.external_id)


def validate(values: UserValues) -> UserValues:
    """The values, checked; ScimError 400 invalidValue naming the attribute otherwise."""
    if not isinstance(values.user_name, str) or not USERNAME_RE.match(values.user_name):
        raise ScimError(400, "userName is required and may contain only letters, digits and @ . + - _ (at most 150 "
                             "characters).", "invalidValue")
    for attribute, value, limit in (("name.givenName", values.given_name, 150),
                                    ("name.familyName", values.family_name, 150),
                                    ("externalId", values.external_id, 255), ("emails", values.email, 254)):
        if not isinstance(value, str):
            raise ScimError(400, f"{attribute} must be a string.", "invalidValue")
        if len(value) > limit:
            raise ScimError(400, f"{attribute} is longer than {limit} characters.", "invalidValue")
    if values.email:
        try:
            validate_email(values.email)
        except ValidationError:
            raise ScimError(400, "emails: the value is not a valid email address.", "invalidValue") from None
    if values.active is not None and not isinstance(values.active, bool):
        raise ScimError(400, "active must be a boolean.", "invalidValue")
    return values


def _check_username(values: UserValues, user_id=None):
    if any(pk != user_id for pk, _name in accounts_matching(values.user_name)):
        raise ScimError(409, "userName is already in use.", "uniqueness")


def _check_external_id(provider, values: UserValues, user_id=None):
    if values.external_id and ScimIdentity.objects.filter(provider=provider, external_id=values.external_id) \
            .exclude(user_id=user_id).exists():
        raise ScimError(409, "externalId is already in use.", "uniqueness")


# ---------- writes ----------

def _audit(token: ScimToken, operation, user_id, *, status=Status.SUCCESS, summary="", detail=None):
    record_event(source=Source.SCIM, operation=operation, status=status, provider=provider_name(token.provider),
                 summary=summary or f"SCIM {operation.replace('_', ' ')}: user {user_id}", trigger=Trigger.API,
                 config_label=token.name, config_id=token.pk,
                 detail={"user_id": user_id, "provider": token.provider, **(detail or {})})


def audit_refusal(token, operation, error: ScimError, user_id=None):
    """A refused write, in Diagnostics: the status and SCIM type, never the values sent."""
    _audit(token, operation, user_id, status=Status.FAILED,
           summary=f"SCIM {operation.replace('_', ' ')} refused ({error.status}): {error.detail}",
           detail={"status": error.status, "scim_type": error.scim_type})


def _apply(user, values: UserValues):
    user.username = values.user_name
    user.first_name = values.given_name
    user.last_name = values.family_name
    user.email = values.email
    if values.active is not None:
        user.is_active = values.active


def create_user(token: ScimToken, values: UserValues):
    """POST /Users: a new account, or a local one linked by email. Returns the account."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry

    values = validate(values)
    if values.active is None:
        values = replace(values, active=True)
    try:
        with transaction.atomic(), pghistory.context(scim_action="create_user", scim_token=token.pk):
            _check_external_id(token.provider, values)
            candidate = _link_candidate(token.provider, values.email)
            _check_username(values, candidate.pk if candidate is not None else None)
            user = candidate or Dojo_User(is_staff=False, is_superuser=False)
            if candidate is None:
                user.set_unusable_password()
            was_active = candidate is None or candidate.is_active
            _apply(user, values)
            user.save()
            ScimIdentity.objects.create(user=user, provider=token.provider, external_id=values.external_id)
            if was_active and not user.is_active and candidate is not None:
                _end_access(user)
    except IntegrityError:  # a concurrent create took the username or externalId
        raise ScimError(409, "userName or externalId is already in use.", "uniqueness") from None
    _audit(token, "link_user" if candidate is not None else "create_user", user.pk)
    return owned_users(token.provider).get(pk=user.pk)


def update_user(token: ScimToken, user, values: UserValues, operation="update_user"):
    """PUT or PATCH: the account's new values (already merged for PATCH). Returns the account."""
    values = validate(values)
    was_active = user.is_active
    try:
        with transaction.atomic(), pghistory.context(scim_action=operation, scim_token=token.pk):
            _check_username(values, user.pk)
            _check_external_id(token.provider, values, user.pk)
            _apply(user, values)
            user.save()
            identity = user.pro_scim_identity
            identity.external_id = values.external_id
            identity.save(update_fields=["external_id", "updated_at"])
            if was_active and not user.is_active:
                _end_access(user)
    except IntegrityError:
        raise ScimError(409, "userName or externalId is already in use.", "uniqueness") from None
    _audit(token, operation, user.pk, detail={"active_changed": was_active != user.is_active,
                                             "active": user.is_active})
    return owned_users(token.provider).get(pk=user.pk)


def deactivate_user(token: ScimToken, user):
    """DELETE /Users/<id>: never deletes; the account is kept, inactive, with no session and no token."""
    with transaction.atomic(), pghistory.context(scim_action="deactivate_user", scim_token=token.pk):
        user.is_active = False
        user.save(update_fields=["is_active"])
        user.pro_scim_identity.save(update_fields=["updated_at"])
        _end_access(user)
    _audit(token, "deactivate_user", user.pk)


def _end_access(user):
    """An account just deactivated: its OSS API token, MCP OAuth tokens and sessions are gone."""
    from oauth2_provider.models import AccessToken, RefreshToken  # noqa: PLC0415 -- lazy import, app registry

    from dojo.user.authentication import revoke_api_token  # noqa: PLC0415 -- lazy import, app registry

    revoke_api_token(user)
    RefreshToken.objects.filter(user_id=user.pk).delete()
    AccessToken.objects.filter(user_id=user.pk).delete()
    pk = str(user.pk)
    transaction.on_commit(lambda: end_sessions(pk))


def end_sessions(user_pk: str) -> int:
    """
    Delete every session signed in as this account (database-backed session engines; the account is inactive too, so
    Django's ModelBackend refuses its sessions with any engine). Returns how many were deleted.
    """
    if settings.SESSION_ENGINE not in SESSION_ENGINES:
        return 0
    from django.contrib.sessions.models import Session  # noqa: PLC0415 -- lazy import, app registry

    store = import_module(settings.SESSION_ENGINE).SessionStore
    keys = [session.session_key for session in Session.objects.filter(expire_date__gt=timezone.now()).iterator()
            if session.get_decoded().get(SESSION_KEY) == user_pk]
    for key in keys:
        store(session_key=key).delete()
    return len(keys)


# ---------- groups (R4, RBAC mode only) ----------
#
# A token's provider manages the groups it created (``ScimGroup``) and nothing else: every other group answers exactly
# as a missing id does. Its members are listed only when they are users this provider owns (``owned_users``), so a
# token learns nothing about anyone else. Membership changes go through ``dojo.pro.rbac.member_services`` with the
# token's creator, who must still be an active superuser, as the actor of record (403 otherwise): new members get the
# built-in Reader role, a role changed in DefectDojo is kept, members added by hand are removed when SCIM sets the
# member list, and a group's last Owner is never removed (logged and skipped). Deleting a group never deletes a user,
# and is refused while the group holds the only Owner grant of an asset or organization (``member_services``).

GROUP_NAME_MAX = 255


def groups_enabled():
    from dojo.pro.rbac import mode  # noqa: PLC0415 -- lazy import, app registry

    return mode.enabled()


@dataclass(frozen=True)
class GroupValues:

    """What SCIM may set on a group. ``members`` None: leave them as they are (a PATCH without a members operation)."""

    display_name: str
    external_id: str = ""
    members: tuple | None = None


def _actor(token: ScimToken):
    actor = token.created_by
    if actor is None or not actor.is_active or not actor.is_superuser:
        raise ScimError(403, "The token's creator is no longer an active superuser: issue a new token to manage "
                             "groups.")
    return actor


def owned_groups(provider):
    from dojo.pro.rbac.models import Dojo_Group  # noqa: PLC0415 -- lazy import, app registry

    return Dojo_Group.objects.filter(pro_scim_group__provider=provider).select_related("pro_scim_group")


def get_owned_group(provider, group_id):
    if not isinstance(group_id, str) or not group_id.isascii() or not group_id.isdigit() or len(group_id) > 18:
        raise ScimError(404, NOT_FOUND)
    group = owned_groups(provider).filter(pk=int(group_id)).first()
    if group is None:
        raise ScimError(404, NOT_FOUND)
    return group


def group_members(provider, group):
    """The members of ``group`` this provider may see (its own users)."""
    return owned_users(provider).filter(pro_rbac_group_memberships__group=group).distinct().order_by("pk")


def _member_users(provider, ids):
    """The owned users the member ids name; one that is not this provider's user is refused like a missing one."""
    users = []
    for raw in ids:
        user = owned_users(provider).filter(pk=int(raw)).first() if str(raw).isascii() and str(raw).isdigit() \
            and len(str(raw)) <= 18 else None
        if user is None:
            raise ScimError(400, "members: each value must be the id of a user this identity provider provisioned.",
                            "invalidValue")
        users.append(user)
    return list({user.pk: user for user in users}.values())


def validate_group(values: GroupValues) -> GroupValues:
    if not isinstance(values.display_name, str) or not values.display_name.strip():
        raise ScimError(400, "displayName is required.", "invalidValue")
    if len(values.display_name.strip()) > GROUP_NAME_MAX:
        raise ScimError(400, f"displayName is longer than {GROUP_NAME_MAX} characters.", "invalidValue")
    if not isinstance(values.external_id, str) or len(values.external_id) > 255:
        raise ScimError(400, "externalId must be a string of at most 255 characters.", "invalidValue")
    return replace(values, display_name=values.display_name.strip())


def _check_group_external_id(provider, external_id, group_id=None):
    from dojo.pro.identity.models import ScimGroup  # noqa: PLC0415 -- lazy import, app registry

    if external_id and ScimGroup.objects.filter(provider=provider, external_id=external_id) \
            .exclude(group_id=group_id).exists():
        raise ScimError(409, "externalId is already in use.", "uniqueness")


def _reader():
    from dojo.pro.rbac.models import Role  # noqa: PLC0415 -- lazy import, app registry

    return Role.objects.filter(name="Reader", detail__is_system=True).first()


def _membership_error(error):
    from dojo.pro.rbac import member_services  # noqa: PLC0415 -- lazy import, app registry

    if isinstance(error, member_services.MembershipNotFoundError):
        return ScimError(404, NOT_FOUND)
    if isinstance(error, member_services.MembershipForbiddenError):
        return ScimError(403, str(error))
    if "already exists" in str(error):
        return ScimError(409, str(error), "uniqueness")
    return ScimError(400, str(error), "invalidValue")


def _add_members(actor, group, users):
    from dojo.pro.rbac import member_services  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.rbac.models import Dojo_Group_Member  # noqa: PLC0415 -- lazy import, app registry

    present = set(Dojo_Group_Member.objects.filter(group=group).values_list("user_id", flat=True))
    reader = _reader()
    for user in users:
        if user.pk not in present:
            member_services.add_membership(actor, Dojo_Group_Member, group, user, reader)


def _remove_members(actor, group, user_ids):
    """Remove these members; a removal the last-Owner guard refuses is logged and skipped."""
    from dojo.pro.rbac import member_services  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.rbac.models import Dojo_Group_Member  # noqa: PLC0415 -- lazy import, app registry

    for row in Dojo_Group_Member.objects.filter(group=group, user_id__in=list(user_ids)).select_related("role"):
        try:
            with transaction.atomic():
                member_services.remove_membership(actor, row)
        except member_services.MembershipError as error:
            logger.warning("SCIM: user %s kept in group %s: %s", row.user_id, group.pk, error)


def _set_members(actor, group, users):
    """Make ``users`` exactly the group's members (added by hand ones go; the last Owner stays)."""
    from dojo.pro.rbac.models import Dojo_Group_Member  # noqa: PLC0415 -- lazy import, app registry

    wanted = {user.pk for user in users}
    _remove_members(actor, group, set(Dojo_Group_Member.objects.filter(group=group).values_list("user_id", flat=True))
                    - wanted)
    _add_members(actor, group, users)


def _group_write(token, operation, func):
    from dojo.pro.rbac import member_services  # noqa: PLC0415 -- lazy import, app registry

    try:
        with transaction.atomic(), pghistory.context(scim_action=operation, scim_token=token.pk):
            return func()
    except member_services.MembershipError as error:
        raise _membership_error(error) from None
    except IntegrityError:
        raise ScimError(409, "displayName or externalId is already in use.", "uniqueness") from None


def create_group(token: ScimToken, values: GroupValues):
    """POST /Groups: a new group owned by this provider, with its members. Returns the group."""
    from dojo.pro.identity.models import ScimGroup  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.rbac import member_services  # noqa: PLC0415 -- lazy import, app registry

    actor = _actor(token)
    values = validate_group(values)
    users = _member_users(token.provider, values.members or ())

    def run():
        _check_group_external_id(token.provider, values.external_id)
        group = member_services.create_provisioned_group(actor, name=values.display_name)
        ScimGroup.objects.create(group=group, provider=token.provider, external_id=values.external_id)
        _add_members(actor, group, users)
        return group

    group = _group_write(token, "create_group", run)
    _audit_group(token, "create_group", group.pk)
    return owned_groups(token.provider).get(pk=group.pk)


def update_group(token: ScimToken, group, values: GroupValues, operation="replace_group"):
    """PUT or PATCH: the group's new name, externalId and (when given) exact member list. Returns the group."""
    from dojo.pro.rbac import member_services  # noqa: PLC0415 -- lazy import, app registry

    actor = _actor(token)
    values = validate_group(values)
    users = _member_users(token.provider, values.members) if values.members is not None else None

    def run():
        _check_group_external_id(token.provider, values.external_id, group.pk)
        if values.display_name != group.name:
            member_services.update_group(actor, group, name=values.display_name)
        identity = group.pro_scim_group
        identity.external_id = values.external_id
        identity.save(update_fields=["external_id", "updated_at"])
        if users is not None:
            _set_members(actor, group, users)

    _group_write(token, operation, run)
    _audit_group(token, operation, group.pk)
    return owned_groups(token.provider).get(pk=group.pk)


def change_members(token: ScimToken, group, *, add=(), remove=()):
    """PATCH add / remove of members by id (ids that are not this provider's users are refused)."""
    actor = _actor(token)
    adding = _member_users(token.provider, add)
    removing = {user.pk for user in _member_users(token.provider, remove)}

    def run():
        _remove_members(actor, group, removing)
        _add_members(actor, group, adding)

    _group_write(token, "patch_group", run)


def delete_group(token: ScimToken, group):
    """DELETE /Groups/<id>: the group goes, its users stay; refused while it holds an asset's only Owner grant."""
    from dojo.pro.rbac import member_services  # noqa: PLC0415 -- lazy import, app registry

    actor = _actor(token)
    _group_write(token, "delete_group", lambda: member_services.delete_group(actor, group))
    _audit_group(token, "delete_group", group.pk)


def _audit_group(token, operation, group_id):
    record_event(source=Source.SCIM, operation=operation, status=Status.SUCCESS, provider=provider_name(token.provider),
                 summary=f"SCIM {operation.replace('_', ' ')}: group {group_id}", trigger=Trigger.API,
                 config_label=token.name, config_id=token.pk, detail={"group_id": group_id, "provider": token.provider})


def audit_group_refusal(token, operation, error: ScimError, group_id=None):
    record_event(source=Source.SCIM, operation=operation, status=Status.FAILED, provider=provider_name(token.provider),
                 summary=f"SCIM {operation.replace('_', ' ')} refused ({error.status}): {error.detail}",
                 trigger=Trigger.API, config_label=token.name, config_id=token.pk,
                 detail={"group_id": group_id, "provider": token.provider, "status": error.status,
                         "scim_type": error.scim_type})
