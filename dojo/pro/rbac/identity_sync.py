"""
Identity integrations (R4): sign-in providers' group mapping and the default group of new users.

Group mapping (``sync_groups``; identity.md "SSO core", "SAML 2.0 provider", "LDAP provider"). Each sign-in through
OIDC, an OAuth 2.0 provider, SAML or LDAP reports the groups the identity provider puts the user in. A superuser lists,
on the provider's settings page, which of those make the user a member of which Dojo group, with which role
(``GroupMapping``). On every sign-in, with RBAC mode on and the provider's Enable Group Mapping ticked:

- Only groups the provider's mapping lists are touched. A reported group no row lists is ignored, and so is one the
  Group Limiter Regex Expression does not match.
- The user joins each mapped group they are reported in and do not belong to yet, with the row's role, through
  ``member_services.add_membership`` (the one place membership rules live) with the superuser who saved the row as the
  actor of record. Never the Owner role (refused when the row is saved, and skipped here). A row is inert while its
  actor is no longer an active superuser, or while its group holds a grant the actor did not approve when saving it
  (``approved_grants``: a global role, asset and organization grants, configuration permissions), so a group given
  more access later never hands that access to a user through the sync.
- The membership is recorded as the sync's own (``SyncedMembership``). A membership that already exists, added by hand
  or by another provider, is left as it is, role included, and is never the sync's.
- With Remove Stale Group Memberships ticked, a membership the sync created in a mapped group the provider no longer
  reports is removed through ``member_services.remove_membership``; one it did not create is never removed. A removal
  the last-Owner guard refuses (an administrator made the user the group's only Owner since) is logged and skipped.
- A provider that sends no group claim at all leaves every membership as it is.

Every membership write records a pghistory context (``identity_sync`` with the provider) on top of the services' own,
so Group History and the Audit Log show where it came from. Nothing here ever fails a sign-in: a refusal is logged.

Default group (``apply_default_group``): upstream's System Settings ``default_group``, ``default_group_role`` and
``default_group_email_pattern`` (migration 0268 dropped those columns; this fork had no Pro app to copy them to, so
they start empty here, in ``DefaultGroupSettings``). With RBAC mode on, a user created by any path (the OSS user form or
API, an SSO, SAML or LDAP first sign-in, SCIM) joins the default group with the default role when the pattern is empty
or fully matches their email, under the same actor-of-record and approval rule as a mapping row. Never the Owner role.
"""
import logging
import re

import pghistory
from django.db import transaction

from dojo.pro.rbac import member_services, mode
from dojo.pro.rbac.models import (
    DefaultGroupSettings,
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    GroupMapping,
    Product_Group,
    Product_Type_Group,
    Role,
    SyncedMembership,
)

logger = logging.getLogger(__name__)

IDP_GROUP_MAX_LENGTH = 512
EMAIL_PATTERN_MAX_LENGTH = 200
MAX_MAPPINGS = 200
# The providers with a group mapping: OIDC, the OAuth 2.0 providers, SAML and LDAP (not SCIM, which provisions groups)
MAPPING_PROVIDERS = ("oidc", "google", "azuread", "okta", "keycloak", "auth0", "gitlab", "github_enterprise", "saml",
                     "ldap")
LDAP_GROUP_TYPES = ("", "groupOfNames", "groupOfUniqueNames", "posixGroup")


class IdentitySyncError(ValueError):

    """A mapping or default-group change was refused; ``field`` names the form field it belongs to, if any."""

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


# --- What a group holds, and what a superuser approved ---


def group_grants(group):
    """Everything a member of ``group`` gains: its global role, asset and organization grants, configuration ids."""
    global_role = Global_Role.objects.filter(group=group, role__isnull=False).values_list("role_id", flat=True).first()
    return {
        "global_role": global_role,
        "products": sorted([product, role] for product, role in
                           Product_Group.objects.filter(group=group).values_list("product_id", "role_id")),
        "product_types": sorted([product_type, role] for product_type, role in
                                Product_Type_Group.objects.filter(group=group).values_list("product_type_id",
                                                                                           "role_id")),
        "configuration": member_services.group_configuration_permission_ids(group),
    }


def grants_within(current, approved):
    """True when ``current`` holds nothing ``approved`` did not: the same global role or none, and subsets otherwise."""
    approved = approved or {}
    if current["global_role"] is not None and current["global_role"] != approved.get("global_role"):
        return False
    for key in ("products", "product_types"):
        if not {tuple(pair) for pair in current[key]} <= {tuple(pair) for pair in approved.get(key) or ()}:
            return False
    return set(current["configuration"]) <= set(approved.get("configuration") or ())


def _active_superuser(user):
    return user is not None and user.is_active and user.is_superuser


def _usable(row, group):
    """Why ``row`` (a GroupMapping or the DefaultGroupSettings) may not add a member to ``group`` now, else ""."""
    if not _active_superuser(row.configured_by):
        return "the superuser who configured it is no longer an active superuser"
    if row.role is None or row.role.is_owner:
        return "the Owner role is never given by a sync"
    if not grants_within(group_grants(group), row.approved_grants):
        return "the group now holds grants that were not approved when it was configured"
    return ""


def _check_superuser(actor):
    if not _active_superuser(actor):
        msg = "Only a superuser can change this."
        raise IdentitySyncError(msg)


def _check_enabled():
    if not mode.enabled():
        msg = "Groups grant no access while this instance runs legacy authorization."
        raise IdentitySyncError(msg)


def _clean_role(role_id, field):
    role = Role.objects.filter(pk=role_id).first() if str(role_id or "").isdigit() else None
    if role is None:
        msg = "Choose a role."
        raise IdentitySyncError(msg, field=field)
    if role.is_owner:
        msg = "The Owner role is never given by a sync or to new users."
        raise IdentitySyncError(msg, field=field)
    return role


def _clean_group(group_id, field):
    group = Dojo_Group.objects.filter(pk=group_id).first() if str(group_id or "").isdigit() else None
    if group is None:
        msg = "Choose a group."
        raise IdentitySyncError(msg, field=field)
    return group


def clean_regex(value, field="group_filter_regex", max_length=1024):
    value = (value or "").strip()
    if len(value) > max_length:
        msg = f"Use at most {max_length} characters."
        raise IdentitySyncError(msg, field=field)
    if value:
        try:
            re.compile(value)
        except re.error:
            msg = "Not a valid regular expression."
            raise IdentitySyncError(msg, field=field) from None
    return value


# --- Group mapping: configuration (superusers, on the provider's settings page) ---


def mappings(provider):
    return list(GroupMapping.objects.filter(provider=provider).select_related("group", "role", "configured_by")
                .order_by("idp_group", "group__name", "pk"))


def save_group_mapping(actor, provider, *, enabled, claim, filter_regex, remove_stale, rows, group_type=""):
    """
    Replace ``provider``'s group mapping. ``rows`` is ``[(idp_group, group id, role id)]``; each row is approved for
    what its group holds now, with ``actor`` as its actor of record. The switches (and, for LDAP, the Group Type) are
    saved on the provider's row.
    """
    from dojo.pro.identity.models import IdentityProviderConfig  # noqa: PLC0415 -- lazy import, app registry

    _check_enabled()
    _check_superuser(actor)
    if provider not in MAPPING_PROVIDERS:
        msg = "This provider has no group mapping."
        raise IdentitySyncError(msg)
    claim = (claim or "").strip()
    if len(claim) > 255:
        msg = "Use at most 255 characters."
        raise IdentitySyncError(msg, field="group_claim")
    if enabled and not claim:
        msg = "Name where the provider sends the user's groups."
        raise IdentitySyncError(msg, field="group_claim")
    filter_regex = clean_regex(filter_regex)
    group_type = (group_type or "") if provider == "ldap" else ""
    if group_type not in LDAP_GROUP_TYPES:
        msg = "Unknown group type."
        raise IdentitySyncError(msg, field="group_type")
    if len(rows) > MAX_MAPPINGS:
        msg = f"Map at most {MAX_MAPPINGS} groups."
        raise IdentitySyncError(msg, field="mappings")
    cleaned, seen = [], set()
    for raw_idp_group, group_id, role_id in rows:
        idp_group = (raw_idp_group or "").strip()
        if not idp_group:
            msg = "Each mapping needs the identity provider's group."
            raise IdentitySyncError(msg, field="mappings")
        if len(idp_group) > IDP_GROUP_MAX_LENGTH:
            msg = f"Use at most {IDP_GROUP_MAX_LENGTH} characters."
            raise IdentitySyncError(msg, field="mappings")
        group = _clean_group(group_id, "mappings")
        role = _clean_role(role_id, "mappings")
        if (idp_group, group.pk) in seen:
            msg = f'"{idp_group}" is mapped to the group "{group.name}" twice.'
            raise IdentitySyncError(msg, field="mappings")
        seen.add((idp_group, group.pk))
        cleaned.append((idp_group, group, role))
    with transaction.atomic(), pghistory.context(user=actor.pk, identity_sync="save_group_mapping",
                                                 provider=provider):
        config = (IdentityProviderConfig.objects.select_for_update().filter(key=provider).first()
                  or IdentityProviderConfig(key=provider))
        config.group_mapping_enabled = bool(enabled)
        config.group_claim = claim
        config.group_filter_regex = filter_regex
        config.remove_stale_groups = bool(remove_stale)
        config.group_type = group_type
        config.updated_by = actor
        config.save()
        GroupMapping.objects.filter(provider=provider).delete()
        GroupMapping.objects.bulk_create([
            GroupMapping(provider=provider, idp_group=idp_group, group=group, role=role,
                         approved_grants=group_grants(group), configured_by=actor)
            for idp_group, group, role in cleaned])
    logger.info("Group mapping of %s saved by user %s (%d rows, enabled=%s)", provider, actor.pk, len(cleaned),
                bool(enabled))


# --- Group mapping: the sync (on sign-in) ---


def reported_groups(value):
    """The group names a claim or attribute carries: a list of strings, or one string; None when it is absent."""
    if value is None:
        return None
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list | tuple | set):
        return []
    return {str(item).strip() for item in value if isinstance(item, str | int) and str(item).strip()}


def sync_groups(provider, user, idp_groups):
    """
    Apply ``provider``'s group mapping to ``user`` signing in, reported in ``idp_groups`` (``reported_groups``; None
    when the provider sent no group claim). Returns ``{"added": [group ids], "removed": [...], "skipped": [...]}``.
    """
    from dojo.pro.identity import providers  # noqa: PLC0415 -- lazy import, app registry

    result = {"added": [], "removed": [], "skipped": []}
    if not mode.enabled() or user is None or not user.pk:
        return result
    row = providers.saved_rows().get(provider)
    if not row or not row["group_mapping_enabled"]:
        return result
    if idp_groups is None:
        logger.info("Group mapping of %s: the provider sent no groups; memberships left as they are", provider)
        return result
    pattern = row["group_filter_regex"] or ""
    reported = {name for name in idp_groups if not pattern or re.search(pattern, name)}
    rows = list(GroupMapping.objects.filter(provider=provider).select_related("group", "role", "configured_by")
                .order_by("pk"))
    wanted = {}
    for mapping in rows:
        if mapping.idp_group in reported:
            wanted.setdefault(mapping.group_id, mapping)
    with pghistory.context(identity_sync=provider):
        for mapping in wanted.values():
            _add(provider, user, mapping, result)
        if row["remove_stale_groups"]:
            mapped = {mapping.group_id: mapping for mapping in rows}
            stale = SyncedMembership.objects.filter(provider=provider, user=user,
                                                    group_id__in=set(mapped) - set(wanted))
            for synced in stale:
                _remove(provider, user, synced, [m for m in rows if m.group_id == synced.group_id], result)
    return result


def _add(provider, user, mapping, result):
    group = mapping.group
    if Dojo_Group_Member.objects.filter(group=group, user=user).exists():
        return
    reason = _usable(mapping, group)
    if reason:
        logger.warning("Group mapping of %s: user %s not added to group %s: %s", provider, user.pk, group.pk, reason)
        result["skipped"].append(group.pk)
        return
    try:
        with transaction.atomic():
            member_services.add_membership(mapping.configured_by, Dojo_Group_Member, group, user, mapping.role)
            SyncedMembership.objects.get_or_create(provider=provider, group=group, user=user)
    except member_services.MembershipError as error:
        logger.warning("Group mapping of %s: user %s not added to group %s: %s", provider, user.pk, group.pk, error)
        result["skipped"].append(group.pk)
        return
    logger.info("Group mapping of %s: user %s added to group %s", provider, user.pk, group.pk)
    result["added"].append(group.pk)


def _remove(provider, user, synced, group_rows, result):
    membership = Dojo_Group_Member.objects.filter(group_id=synced.group_id, user=user).select_related("role").first()
    if membership is None:
        synced.delete()
        return
    actor = next((m.configured_by for m in group_rows if _active_superuser(m.configured_by)), None)
    if actor is None:
        logger.warning("Group mapping of %s: user %s kept in group %s: no active superuser configured it", provider,
                       user.pk, synced.group_id)
        result["skipped"].append(synced.group_id)
        return
    try:
        with transaction.atomic():
            member_services.remove_membership(actor, membership)
            synced.delete()
    except member_services.MembershipError as error:
        logger.warning("Group mapping of %s: user %s kept in group %s: %s", provider, user.pk, synced.group_id, error)
        result["skipped"].append(synced.group_id)
        return
    logger.info("Group mapping of %s: user %s removed from group %s", provider, user.pk, synced.group_id)
    result["removed"].append(synced.group_id)


# --- Default group of new users ---


def default_group_settings():
    return (DefaultGroupSettings.objects.select_related("group", "role", "configured_by")
            .filter(pk=DefaultGroupSettings.SINGLETON_ID).first())


def save_default_group(actor, *, group_id, role_id, email_pattern):
    """Set (or, with neither a group nor a role, clear) the default group of new users. Superusers, RBAC mode."""
    _check_enabled()
    _check_superuser(actor)
    if bool(group_id) != bool(role_id):
        msg = "Choose both a default group and a default group role, or neither."
        raise IdentitySyncError(msg, field="role" if group_id else "group")
    group = _clean_group(group_id, "group") if group_id else None
    role = _clean_role(role_id, "role") if role_id else None
    pattern = clean_regex(email_pattern, field="email_pattern", max_length=EMAIL_PATTERN_MAX_LENGTH)
    with transaction.atomic(), pghistory.context(user=actor.pk, identity_sync="save_default_group"):
        row = (DefaultGroupSettings.objects.select_for_update().filter(pk=DefaultGroupSettings.SINGLETON_ID).first()
               or DefaultGroupSettings(pk=DefaultGroupSettings.SINGLETON_ID))
        row.group, row.role, row.email_pattern = group, role, pattern
        row.approved_grants = group_grants(group) if group is not None else {}
        row.configured_by = actor
        row.save()
    logger.info("Default group of new users set by user %s (group %s)", actor.pk, getattr(group, "pk", None))
    return row


def apply_default_group(user):
    """Put a just-created ``user`` in the default group, when one is set and their email matches the pattern."""
    if not mode.enabled():
        return False
    row = default_group_settings()
    if row is None or row.group is None or row.role is None:
        return False
    if row.email_pattern and not re.fullmatch(row.email_pattern, user.email or ""):
        return False
    # A local user is saved twice on creation (User, then Dojo_User): the second save finds the membership made
    if Dojo_Group_Member.objects.filter(group=row.group, user=user).exists():
        return False
    reason = _usable(row, row.group)
    if reason:
        logger.warning("Default group: user %s not added to group %s: %s", user.pk, row.group_id, reason)
        return False
    try:
        with transaction.atomic(), pghistory.context(identity_sync="default_group"):
            member_services.add_membership(row.configured_by, Dojo_Group_Member, row.group, user, row.role)
    except member_services.MembershipError as error:
        logger.warning("Default group: user %s not added to group %s: %s", user.pk, row.group_id, error)
        return False
    logger.info("Default group: user %s added to group %s", user.pk, row.group_id)
    return True
