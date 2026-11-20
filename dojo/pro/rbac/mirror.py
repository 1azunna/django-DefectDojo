"""
While RBAC is on, ``authorized_users`` follows the memberships one way (build plan §3.3), so unsetting
``DD_PRO_RBAC_ENABLED`` falls back to matching access under OSS semantics.

- **Mirror.** Saving or deleting a membership (direct or group, on an asset or an organization) or a
  ``Dojo_Group_Member`` recomputes each affected (object, user) pair: the user is in the object's
  ``authorized_users`` exactly when a direct or group membership on that object names them. Updates recompute the
  pair the row held before as well as the new one. Global roles are never mirrored, to ``authorized_users`` or to
  ``is_staff``/``is_superuser``.
- **Guard.** Any other write to ``authorized_users`` (the OSS add/remove pages, the user page's authorize/revoke
  pages, the API field, Pro code) is refused with ``AuthorizedUsersManagedByRbacError`` before a row changes, instead
  of succeeding and being overwritten by the next recompute. The hook is ``m2m_changed`` pre_add/pre_remove/pre_clear
  on the two through tables; the mirror bypasses it with ``mirroring()``. The API refuses earlier, at validation
  (``guard_serializer_validation``), so no other field of the request is saved; the UI turns the error into a message
  and a redirect (``dojo.pro.rbac.middleware``). Until the member pages arrive (R3), only the switch-over and this
  mirror change access while RBAC is on.
- **Cache eviction.** The same saves and deletes, and ``Global_Role`` ones, drop the cached access of the current
  request or task (``resolver.invalidate_effective_access``). Saves and deletes of a ``Role``, its ``RoleDetail`` or a
  ``RolePermission`` drop the cached role map too (``resolver.invalidate_role_map``).

- **History (R3).** Every save and delete of an adopted membership, group or global-role row records a manual
  pghistory event (``models._recorded``; no trigger on the ``dojo_*`` tables), under the current pghistory context.
- **Last-Owner guard (R3).** No delete may leave an asset, organization or group without an Owner
  (``owner_guard.refuse_last_owner``, a pre_delete receiver on this app's membership models and the dojo shells).
- **Creator becomes Owner (R3).** A ``Product_Type`` created by a signed-in user who is not a superuser gives that user
  an Owner ``Product_Type_Member``, as upstream did before 0268; otherwise a creator who holds only the global
  Organization Add permission could not see the organization they created.
- **Default group (R4).** A user created by any path joins the default group of new users, when one is set
  (``identity_sync.apply_default_group``).
- **Group content (R5a).** Deleting a group turns off the rules, report schedules and webhook receivers transferred to
  it, which become Unowned Content (``ownership.turn_off_group_content``).

``connect()``/``disconnect()`` are called by ``shadow.install()``/``uninstall()``, so nothing is connected while RBAC
is off. Writes through the dojo shell models (``dojo.authorization.models``) are not watched: no OSS code writes
memberships since 0268, and Pro code uses this app's models.
"""
from contextlib import contextmanager
from contextvars import ContextVar

import pghistory
from crum import get_current_user
from django.contrib.auth.models import User
from django.db.models.signals import m2m_changed, post_delete, post_save, pre_delete, pre_save
from django.utils.translation import gettext_lazy as _
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.rbac import owner_guard, ownership
from dojo.pro.rbac.models import (
    DELETE,
    INSERT,
    UPDATE,
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
    Role,
    RoleDetail,
    RolePermission,
)
from dojo.pro.rbac.resolver import invalidate_effective_access, invalidate_role_map

MANAGED_BY_RBAC_MESSAGE = _(
    "Authorized users are managed by roles while RBAC mode is on: this list follows the asset's and organization's "
    "memberships and cannot be edited directly. Change access from the Members pages (added with the RBAC member "
    "pages); until then only the RBAC switch-over changes access.",
)


class AuthorizedUsersManagedByRbacError(PermissionDenied):

    """A write to ``authorized_users`` outside the mirror while RBAC is on. DRF answers it 403 with the message."""

    default_detail = MANAGED_BY_RBAC_MESSAGE


_mirroring = ContextVar("pro_rbac_mirroring", default=False)
_suspended = ContextVar("pro_rbac_mirror_suspended", default=False)


@contextmanager
def _set(var):
    token = var.set(True)
    try:
        yield
    finally:
        var.reset(token)


def mirroring():
    """Writes to ``authorized_users`` inside this block are the mirror's own and pass the guard."""
    return _set(_mirroring)


def suspended():
    """The mirror does nothing inside this block (the switch-over rewrites memberships and the list together)."""
    return _set(_suspended)


def is_suspended():
    return _suspended.get()


# --- Mirror ---


def _member_ids(group_id):
    return list(Dojo_Group_Member.objects.filter(group_id=group_id).values_list("user_id", flat=True))


def _wanted(member_model, group_model, parent_field, parent_id, user_id):
    return (member_model.objects.filter(**{f"{parent_field}_id": parent_id, "user_id": user_id}).exists()
            or group_model.objects.filter(**{f"{parent_field}_id": parent_id,
                                             "group__members__user_id": user_id}).exists())


_KINDS = {
    # kind -> (dojo model owning authorized_users, through column, member model, group model, parent field)
    "product": (Product, "product_id", Product_Member, Product_Group, "product"),
    "product_type": (Product_Type, "product_type_id", Product_Type_Member, Product_Type_Group, "product_type"),
}


def sync_pairs(kind, pairs):
    """Make ``authorized_users`` match the memberships for each (object id, user id) in ``pairs``."""
    owner, column, member_model, group_model, parent_field = _KINDS[kind]
    through = owner.authorized_users.through
    with mirroring():
        for parent_id, user_id in sorted(set(pairs)):
            wanted = _wanted(member_model, group_model, parent_field, parent_id, user_id)
            present = through.objects.filter(**{column: parent_id, "dojo_user_id": user_id}).exists()
            if wanted and not present:
                owner(pk=parent_id).authorized_users.add(user_id)
            elif present and not wanted:
                owner(pk=parent_id).authorized_users.remove(user_id)


def _pairs(row_values):
    """{kind: pairs} that a membership or group-member row (as a dict of its column values) grants or granted."""
    model = row_values["model"]
    if model is Product_Member:
        return {"product": [(row_values["product_id"], row_values["user_id"])]}
    if model is Product_Type_Member:
        return {"product_type": [(row_values["product_type_id"], row_values["user_id"])]}
    if model is Product_Group:
        return {"product": [(row_values["product_id"], u) for u in _member_ids(row_values["group_id"])]}
    if model is Product_Type_Group:
        return {"product_type": [(row_values["product_type_id"], u) for u in _member_ids(row_values["group_id"])]}
    # Dojo_Group_Member: every object the group holds a membership on, for this user.
    group_id, user_id = row_values["group_id"], row_values["user_id"]
    return {
        "product": [(p, user_id) for p in Product_Group.objects.filter(group_id=group_id).values_list(
            "product_id", flat=True)],
        "product_type": [(pt, user_id) for pt in Product_Type_Group.objects.filter(group_id=group_id).values_list(
            "product_type_id", flat=True)],
    }


_COLUMNS = {
    Product_Member: ("product_id", "user_id"),
    Product_Type_Member: ("product_type_id", "user_id"),
    Product_Group: ("product_id", "group_id"),
    Product_Type_Group: ("product_type_id", "group_id"),
    Dojo_Group_Member: ("group_id", "user_id"),
}
MIRRORED_MODELS = tuple(_COLUMNS)


def _values(model, source):
    return {"model": model, **{c: getattr(source, c) for c in _COLUMNS[model]}}


def _merge(*pair_maps):
    merged = {}
    for pair_map in pair_maps:
        for kind, pairs in pair_map.items():
            merged.setdefault(kind, []).extend(pairs)
    return merged


def _on_pre_save(sender, instance, *, raw=False, **kwargs):
    if _suspended.get() or raw or instance.pk is None:
        return
    before = sender.objects.filter(pk=instance.pk).values(*_COLUMNS[sender]).first()
    # The pairs the row granted before this save, read while the row (and a group's members) still hold them.
    instance._pro_rbac_before = _pairs({"model": sender, **before}) if before else {}


def _on_post_save(sender, instance, *, raw=False, **kwargs):
    if _suspended.get() or raw:
        return
    for kind, pairs in _merge(getattr(instance, "_pro_rbac_before", {}), _pairs(_values(sender, instance))).items():
        sync_pairs(kind, pairs)
    instance._pro_rbac_before = {}


def _on_pre_delete(sender, instance, **kwargs):
    if _suspended.get():
        return
    # A cascade (deleting a group) sends every pre_delete before any row is deleted: read the pairs now, while the
    # group's members and memberships still exist.
    instance._pro_rbac_before = _pairs(_values(sender, instance))


def _on_post_delete(sender, instance, **kwargs):
    if _suspended.get():
        return
    for kind, pairs in getattr(instance, "_pro_rbac_before", {}).items():
        sync_pairs(kind, pairs)


# --- Guard ---


def _guard_authorized_users(sender, action, pk_set=None, **kwargs):
    if _mirroring.get() or action not in {"pre_add", "pre_remove", "pre_clear"}:
        return
    if action != "pre_clear" and not pk_set:
        return
    raise AuthorizedUsersManagedByRbacError


def guard_serializer_validation(original):
    """
    The RBAC version of ``AuthorizedUsersMemberGuardMixin._validate_authorized_users_change``: a request that changes
    ``authorized_users`` is a 400 on that field before anything is saved; one that leaves it unchanged (a PUT echoing
    the list) goes on to the OSS check.
    """
    def _validate_authorized_users_change(self, data):
        if "authorized_users" in data:
            new_ids = sorted(user.pk for user in (data.get("authorized_users") or []))
            current_ids = (sorted(self.instance.authorized_users.values_list("pk", flat=True))
                           if self.instance is not None else [])
            if new_ids != current_ids:
                raise serializers.ValidationError({"authorized_users": [MANAGED_BY_RBAC_MESSAGE]})
        return original(self, data)
    _validate_authorized_users_change.pro_rbac_original = original
    return _validate_authorized_users_change


# --- Cache eviction ---
# A direct membership, a group membership or a user's own global role changes that user's access. A group's grant or
# global role (no user_id) reaches every member, and an update may have moved the row from another user: evict all.


def _evict_on_save(sender, instance, *, created=False, **kwargs):
    invalidate_effective_access(getattr(instance, "user_id", None) if created else None)


def _evict_on_delete(sender, instance, **kwargs):
    invalidate_effective_access(getattr(instance, "user_id", None))


def _evict_role_map(sender, instance, **kwargs):
    invalidate_role_map()


# --- History (R3) ---

RECORDED_MODELS = (Product_Member, Product_Type_Member, Product_Group, Product_Type_Group, Dojo_Group_Member,
                   Dojo_Group, Global_Role)


def _record_save(sender, instance, *, created=False, raw=False, **kwargs):
    if raw:
        return
    pghistory.create_event(instance, label=INSERT if created else UPDATE)


def _record_delete(sender, instance, **kwargs):
    # post_delete runs before Django clears the instance's primary key, so the event keeps the row's id.
    pghistory.create_event(instance, label=DELETE)


# --- Creator becomes Owner (R3) ---


def _creator_becomes_owner(sender, instance, *, created=False, raw=False, **kwargs):
    if not created or raw:
        return
    user = get_current_user()
    if user is None or getattr(user, "is_anonymous", True) or user.is_superuser:
        return
    owner = Role.objects.filter(is_owner=True, detail__is_system=True).first()
    if owner is None:
        return
    with pghistory.context(rbac_action="creator_owner"):
        Product_Type_Member.objects.create(product_type=instance, user_id=user.pk, role=owner)


# --- Default group of new users (R4) ---


def _default_group_for_new_user(sender, instance, *, created=False, raw=False, **kwargs):
    if not created or raw:
        return
    from dojo.pro.rbac import identity_sync  # noqa: PLC0415 -- lazy import, identity_sync imports member_services

    identity_sync.apply_default_group(instance)


# --- Wiring ---

ROLE_MODELS = (Role, RoleDetail, RolePermission)


def _receivers():
    yield pre_save, _on_pre_save, MIRRORED_MODELS
    yield post_save, _on_post_save, MIRRORED_MODELS
    yield pre_delete, _on_pre_delete, MIRRORED_MODELS
    yield post_delete, _on_post_delete, MIRRORED_MODELS
    yield m2m_changed, _guard_authorized_users, (Product.authorized_users.through,
                                                 Product_Type.authorized_users.through)
    yield post_save, _evict_on_save, (*MIRRORED_MODELS, Global_Role)
    yield post_delete, _evict_on_delete, (*MIRRORED_MODELS, Global_Role)
    yield post_save, _evict_role_map, ROLE_MODELS
    yield post_delete, _evict_role_map, ROLE_MODELS
    yield post_save, _record_save, RECORDED_MODELS
    yield post_delete, _record_delete, RECORDED_MODELS
    yield post_save, _creator_becomes_owner, (Product_Type,)
    yield post_save, _default_group_for_new_user, (User, Dojo_User)
    yield pre_delete, owner_guard.refuse_last_owner, owner_guard.guarded_models()
    yield pre_delete, ownership.turn_off_group_content, (Dojo_Group,)


_UID_PREFIX = "pro_rbac:"


def _uid(receiver, sender):
    return f"{_UID_PREFIX}{receiver.__name__}:{sender._meta.label}"


def connected_receivers():
    """The dispatch uids of the receivers ``connect()`` connected that are connected now."""
    signals = {signal for signal, _receiver, _senders in _receivers()}
    return sorted(uid for signal in signals for (uid, _sender_key), *_rest in signal.receivers
                  if isinstance(uid, str) and uid.startswith(_UID_PREFIX))


def connect():
    for signal, receiver, senders in _receivers():
        for sender in senders:
            signal.connect(receiver, sender=sender, weak=False, dispatch_uid=_uid(receiver, sender))


def disconnect():
    for signal, receiver, senders in _receivers():
        for sender in senders:
            signal.disconnect(sender=sender, dispatch_uid=_uid(receiver, sender))
