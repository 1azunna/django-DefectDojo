"""
"Specific Groups" sharing and Transfer Ownership for saved page layouts and table views (P5 5.5 with RBAC R4).

Both exist only in RBAC mode (``available``); while it is off they are shown unavailable as before, and the stored
group fields are ignored: an item is visible to its owner, or to everyone when ``shared``.

* Visible To: Only Me (``shared`` false, no groups), Specific Groups (``shared_groups``: members of those groups may
  use it) or Everyone (``shared``, which still needs the publish permission of the item's kind). An author may name
  only groups they can see (``member_services.visible_groups``).
* Transfer Ownership: ``owner_group`` takes the item over. Its members may use it, and only the group's Owners and
  Maintainers (Group_Edit on the group, or a superuser) may change, share or delete it from then on; the user who
  created it no longer may unless they hold that role. Transferring needs the right to manage the item and Group_Edit
  on the target group.
* Hidden data: a viewer sees an item only when it is theirs, shared with everyone, or shared with or owned by a group
  they are a member of; and its description names only the groups the viewer can see.
"""
from __future__ import annotations

import contextlib

from django.db.models import Q
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions

ME, GROUPS, EVERYONE = "me", "groups", "everyone"
VISIBILITIES = (ME, GROUPS, EVERYONE)
MAX_SHARED_GROUPS = 50
_CACHE_ATTR = "_pro_member_group_ids"


def available() -> bool:
    from dojo.pro.rbac import mode  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return mode.enabled()


def member_group_ids(user) -> frozenset:
    """The groups ``user`` is a member of (cached on the user object for the request)."""
    cached = getattr(user, _CACHE_ATTR, None)
    if cached is not None:
        return cached
    from dojo.pro.rbac.models import Dojo_Group_Member  # noqa: PLC0415 -- lazy import, avoids circular dependency
    ids = frozenset(Dojo_Group_Member.objects.filter(user_id=user.pk).values_list("group_id", flat=True))
    with contextlib.suppress(AttributeError):
        setattr(user, _CACHE_ATTR, ids)
    return ids


def group_q(model, user) -> Q:
    """Items of ``model`` shared with, or owned by, a group ``user`` belongs to; nothing while RBAC mode is off."""
    if not available() or not getattr(user, "pk", None):
        return Q(pk__in=[])
    ids = member_group_ids(user)
    if not ids:
        return Q(pk__in=[])
    through = model.shared_groups.through
    owner_field = f"{model._meta.model_name}_id"
    shared = through.objects.filter(dojo_group_id__in=ids).values(owner_field)
    return Q(pk__in=shared) | Q(owner_group_id__in=ids)


def visible_group_ids(user):
    """Ids of the groups ``user`` can see (None for a superuser: all), cached on the user object for the request."""
    if user.is_superuser:
        return None
    cached = getattr(user, "_pro_visible_group_ids", None)
    if cached is None:
        cached = frozenset(_visible_groups(user).values_list("pk", flat=True))
        with contextlib.suppress(AttributeError):
            user._pro_visible_group_ids = cached
    return cached


def _visible_groups(user):
    from dojo.pro.rbac import member_services  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return member_services.visible_groups(user)


def can_edit_group(user, group_id) -> bool:
    """Group Owners and Maintainers (Group_Edit on the group, including through a global role) and superusers."""
    if getattr(user, "is_superuser", False):
        return True
    from dojo.pro.rbac.authorization import user_has_permission  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.rbac.models import Dojo_Group  # noqa: PLC0415 -- lazy import, avoids circular dependency
    group = Dojo_Group.objects.filter(pk=group_id).first()
    return group is not None and user_has_permission(user, group, int(Permissions.Group_Edit))


def group_managed(obj) -> bool:
    return available() and obj.owner_group_id is not None


def transfer_choices(user) -> list:
    """The groups ``user`` may transfer an item to: groups they can see and edit."""
    if not available() or not getattr(user, "pk", None):
        return []
    return [group for group in _visible_groups(user) if can_edit_group(user, group.pk)]


def share_choices(user) -> list:
    if not available() or not getattr(user, "pk", None):
        return []
    return list(_visible_groups(user))


def clean_groups(user, raw, error) -> list:
    """The groups named by id in ``raw``; each must be one ``user`` can see (else ``error``, as for a missing one)."""
    if not isinstance(raw, list) or not raw or len(raw) > MAX_SHARED_GROUPS:
        raise error(_("Choose between 1 and %(max)d groups.") % {"max": MAX_SHARED_GROUPS})
    if any(isinstance(item, bool) or not str(item).isdigit() for item in raw):
        raise error(_("Unknown group."))
    ids = {int(item) for item in raw}
    groups = list(_visible_groups(user).filter(pk__in=ids))
    if len(groups) != len(ids):
        raise error(_("Unknown group."), status=404)
    return groups


def apply_visibility(user, obj, visible, groups, error, check_share) -> list:
    """
    Set Visible To on ``obj`` (unsaved) and return the groups it is to be shared with (empty for Only Me and
    Everyone); ``check_share(user, shared=True)`` guards Everyone.
    """
    if visible not in VISIBILITIES:
        raise error(_("Visible To must be me, groups or everyone."))
    if visible == GROUPS and not available():
        raise error(_("Sharing with groups waits for the Roles and Groups programme."))
    if visible == EVERYONE:
        check_share(user, shared=True)
        obj.shared = True
        return []
    obj.shared = False
    return clean_groups(user, groups, error) if visible == GROUPS else []


def transfer(user, obj, group_id, error) -> None:
    """Give ``obj`` to the group ``group_id``: the caller must be able to edit that group."""
    if not available():
        raise error(_("Transferring ownership waits for the Roles and Groups programme."))
    if isinstance(group_id, bool) or not str(group_id or "").isdigit():
        raise error(_("Unknown group."))
    group = _visible_groups(user).filter(pk=int(group_id)).first()
    if group is None:
        raise error(_("Unknown group."), status=404)
    if not can_edit_group(user, group.pk):
        raise error(_("Only the group's Owners and Maintainers can take ownership for it."), status=403)
    obj.owner_group = group


def shared_with_member(obj, user) -> bool:
    """True when ``obj`` is shared with, or owned by, a group ``user`` belongs to (RBAC mode only)."""
    if not available() or not getattr(user, "pk", None):
        return False
    ids = member_group_ids(user)
    if obj.owner_group_id in ids:
        return True
    return obj.shared_groups.filter(pk__in=ids).exists() if ids else False


def describe(obj, user) -> dict:
    """``{visible, groups, owner_group}`` for ``user``: only groups they can see are named."""
    if obj.shared:
        visible = EVERYONE
    elif available() and obj.shared_groups.all():
        visible = GROUPS
    else:
        visible = ME
    groups, owner = [], None
    if available():
        seen = visible_group_ids(user)
        groups = [{"id": g.pk, "name": g.name} for g in obj.shared_groups.all() if seen is None or g.pk in seen]
        if obj.owner_group_id and (seen is None or obj.owner_group_id in seen):
            owner = {"id": obj.owner_group_id, "name": obj.owner_group.name}
    return {"visible": visible, "groups": groups, "owner_group": owner}
