"""
Roles (R2): create, edit, clone and delete custom roles, and read a role's history. The Roles page and
``/api/v2/roles/`` both call these; they take the acting user and primitives, never a request.

Rules (identity.md "RBAC mode with Roles and Groups pages"; owner answers 2026-11-20):

- Writes are for superusers and holders of the built-in Owner role as a global role (``can_manage_roles``); anyone
  signed in may read. Built-in roles are read-only: edit and delete raise ``RoleForbiddenError`` (403); clone is allowed.
- Names are unique case-insensitively; a clone is "<name> (copy)", then "<name> (copy 2)", ... until free.
- Permissions come from the catalog with their own scope, and a row's permissions need its gate (``catalog.validate``).
- Escalation guard: a non-superuser may only put into a role (create, edit or clone) permissions they hold globally
  themselves. Editing a role the actor holds is therefore allowed, but can never give them anything they lack: a
  global Owner holds every catalog id already, and every other user is refused before any check of the role. Nothing
  here assigns roles to users (that is R3), so a staff user or a global Maintainer cannot create a role and take it.
- Deleting a role that is in use (a global role, a membership on an organization or asset, directly or through a
  group, or a group member's role) needs ``reassign_to``: every such row moves to that role, then the role is deleted.
  The target must exist, differ from the role, and be one the actor may grant (``may_grant``).
- Every write records a pghistory context with the actor and the action, read back by ``history``, and drops the
  cached role map (``resolver.invalidate_role_map``), so later checks in the same request see the change.
"""
from operator import itemgetter

import pghistory
from django.apps import apps
from django.db import connection, transaction
from django.db.models import Q

from dojo.models import Dojo_User
from dojo.pro.rbac import catalog, owner_guard, tiers
from dojo.pro.rbac.models import (
    UPDATE,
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
from dojo.pro.rbac.resolver import effective_access, invalidate_role_map

NAME_MAX_LENGTH = 255
# Rows that reference a role; deleting a role cascades to them, so a role in use is only deleted after a reassign.
ROLE_HOLDERS = (Global_Role, Product_Member, Product_Group, Product_Type_Member, Product_Type_Group, Dojo_Group_Member)
HOLDER_LABELS = {
    "Global_Role": "global role", "Product_Member": "asset membership", "Product_Group": "asset group grant",
    "Product_Type_Member": "organization membership", "Product_Type_Group": "organization group grant",
    "Dojo_Group_Member": "group member",
}


class RoleError(Exception):
    status = 400


class RoleForbiddenError(RoleError):
    status = 403


class RoleInUseError(RoleError):
    status = 409


def _is_user(user):
    return bool(user) and not getattr(user, "is_anonymous", False) and getattr(user, "is_active", True)


def can_manage_roles(user):
    """Superusers and built-in global Owners (owner answer); before the switch-over, superusers only."""
    if not _is_user(user):
        return False
    if user.is_superuser:
        return True
    access = effective_access(user)
    return access is not None and access.is_global_owner()


def is_builtin(role):
    detail = RoleDetail.objects.filter(role=role).first()
    return bool(detail and detail.is_system)


def role_pairs(role):
    return set(RolePermission.objects.filter(role=role).values_list("permission", "scope"))


def _unheld(actor, pairs):
    """The permissions in ``pairs`` the actor does not hold globally (empty for a superuser)."""
    if actor.is_superuser:
        return set()
    access = effective_access(actor)
    return {permission for permission, _scope in pairs if access is None or not access.global_grants(permission)}


def may_grant(actor, role):
    """
    True when the actor may hand ``role`` to others (as the target of a reassign): a superuser always; anyone else
    only when they hold every permission of the role globally, and, for an Owner-tier role, are a global Owner.
    """
    if not _is_user(actor):
        return False
    if actor.is_superuser:
        return True
    pairs = role_pairs(role)
    if _unheld(actor, pairs):
        return False
    if tiers.tier_of(role.name, pairs, is_system=is_builtin(role)) == tiers.OWNER:
        access = effective_access(actor)
        return access is not None and access.is_global_owner()
    return True


def _require_manager(actor):
    if not can_manage_roles(actor):
        msg = "Only superusers and global Owners may create, edit, clone or delete roles."
        raise RoleForbiddenError(msg)


def _lock_names():
    # Serializes the case-insensitive name check with the insert or rename that follows it (the table's own unique
    # constraint is case-sensitive, and no DDL may run on dojo_role).
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(hashtext('pro_rbac_role_names'))")


def _clean_name(name, exclude_pk=None):
    name = (name or "").strip()
    if not name:
        msg = "Name is required."
        raise RoleError(msg)
    if len(name) > NAME_MAX_LENGTH:
        msg = f"Name must be at most {NAME_MAX_LENGTH} characters."
        raise RoleError(msg)
    if Role.objects.filter(name__iexact=name).exclude(pk=exclude_pk).exists():
        msg = f'A role named "{name}" already exists.'
        raise RoleError(msg)
    return name


def _clean_permissions(actor, items):
    try:
        pairs = catalog.normalize(items)
    except (KeyError, TypeError, ValueError) as error:
        msg = "Each permission needs an integer permission id and an optional scope."
        raise RoleError(msg) from error
    problems = catalog.validate(pairs)
    if problems:
        raise RoleError(" ".join(problems))
    unheld = _unheld(actor, pairs)
    if unheld:
        msg = ("You can only grant permissions you hold yourself as a global role. Not held: "
               + ", ".join(str(p) for p in sorted(unheld)) + ".")
        raise RoleForbiddenError(msg)
    return pairs


def _set_permissions(role, pairs):
    have = {(rp.permission, rp.scope): rp.pk for rp in RolePermission.objects.filter(role=role)}
    stale = [pk for key, pk in have.items() if key not in pairs]
    if stale:
        RolePermission.objects.filter(pk__in=stale).delete()
    for permission, scope in sorted(pairs - have.keys()):
        # One save per row (not bulk_create) so each gets its pghistory insert event and the post_save eviction.
        RolePermission.objects.create(role=role, permission=permission, scope=scope)


def _context(actor, action, role=None):
    return pghistory.context(user=actor.pk, rbac_action=action, **({"role_id": role.pk} if role else {}))


def _done():
    invalidate_role_map()


def create_role(actor, *, name, description="", permissions=(), cloned_from=None):
    _require_manager(actor)
    with transaction.atomic():
        _lock_names()
        name = _clean_name(name)
        pairs = _clean_permissions(actor, permissions)
        role = Role.objects.create(name=name, is_owner=False)
        with _context(actor, "clone" if cloned_from else "create", role):
            RoleDetail.objects.create(role=role, name=name, description=(description or "").strip(), is_system=False,
                                      cloned_from=cloned_from, revision=1)
            _set_permissions(role, pairs)
    _done()
    return role


def update_role(actor, role, *, name=None, description=None, permissions=None):
    _require_manager(actor)
    if is_builtin(role):
        msg = "Built-in roles cannot be edited. Clone the role to change a copy."
        raise RoleForbiddenError(msg)
    with transaction.atomic():
        _lock_names()
        role = Role.objects.select_for_update().get(pk=role.pk)
        detail, _created = RoleDetail.objects.get_or_create(role=role, defaults={"name": role.name})
        if name is not None:
            role.name = _clean_name(name, exclude_pk=role.pk)
        pairs = _clean_permissions(actor, permissions) if permissions is not None else None
        with _context(actor, "update", role):
            if name is not None:
                role.save(update_fields=["name"])
            detail.name = role.name
            detail.revision += 1
            if description is not None:
                detail.description = description.strip()
            detail.save()
            if pairs is not None:
                _set_permissions(role, pairs)
    _done()
    return role


def clone_name(name):
    base = f"{name} (copy)"[:NAME_MAX_LENGTH]
    candidate, n = base, 2
    while Role.objects.filter(name__iexact=candidate).exists():
        suffix = f" (copy {n})"
        candidate = f"{name[:NAME_MAX_LENGTH - len(suffix)]}{suffix}"
        n += 1
    return candidate


def clone_role(actor, role):
    _require_manager(actor)
    detail = RoleDetail.objects.filter(role=role).first()
    items = [{"permission": p, "scope": s} for p, s in sorted(role_pairs(role))]
    with transaction.atomic():
        _lock_names()
        return create_role(actor, name=clone_name(role.name), description=detail.description if detail else "",
                           permissions=items, cloned_from=role)


def usage(role):
    """{model name: rows referencing ``role``}, only the non-zero ones."""
    counts = {model.__name__: model.objects.filter(role=role).count() for model in ROLE_HOLDERS}
    return {name: count for name, count in counts.items() if count}


def delete_role(actor, role, *, reassign_to=None):
    """Delete a custom role; one in use needs ``reassign_to`` (a Role or its id). Returns the rows reassigned."""
    _require_manager(actor)
    if is_builtin(role):
        msg = "Built-in roles cannot be deleted."
        raise RoleForbiddenError(msg)
    target = None
    if reassign_to is not None:
        target = reassign_to if isinstance(reassign_to, Role) else Role.objects.filter(pk=reassign_to).first()
        if target is None:
            msg = "reassign_to is not a role."
            raise RoleError(msg)
        if target.pk == role.pk:
            msg = "A role cannot be reassigned to itself."
            raise RoleError(msg)
        if not may_grant(actor, target):
            msg = f'You may not grant the role "{target.name}".'
            raise RoleForbiddenError(msg)
    with transaction.atomic():
        role = Role.objects.select_for_update().get(pk=role.pk)
        in_use = usage(role)
        if in_use and target is None:
            held = ", ".join(f"{n} {HOLDER_LABELS[k]}{'' if n == 1 else 's'}" for k, n in sorted(in_use.items()))
            msg = f'The role "{role.name}" is in use ({held}). Choose a role to reassign them to.'
            raise RoleInUseError(msg)
        moved = {}
        with _context(actor, "delete", role), owner_guard.bypassed():
            if target is not None:
                for model in ROLE_HOLDERS:
                    # The (object, user) pairs do not change, so authorized_users needs no recompute. A queryset
                    # update sends no signal, so each moved row's history event is recorded here.
                    rows = list(model.objects.filter(role=role))
                    moved[model.__name__] = model.objects.filter(pk__in=[r.pk for r in rows]).update(role=target)
                    for row in rows:
                        row.role = target
                        pghistory.create_event(row, label=UPDATE)
            role.delete()
    _done()
    return {name: count for name, count in moved.items() if count}


def global_user_counts(role_ids=None):
    """
    {role_id: users holding it as a global role}, directly or through a group's global role, each user counted once.
    A count, never the users: Pro shows it to every reader of the Roles page.
    """
    holders = Global_Role.objects.filter(role__isnull=False)
    if role_ids is not None:
        holders = holders.filter(role_id__in=role_ids)
    members = {}
    group_roles = list(holders.filter(group__isnull=False).values_list("group_id", "role_id"))
    for group_id, user_id in Dojo_Group_Member.objects.filter(
            group_id__in=[g for g, _r in group_roles]).values_list("group_id", "user_id"):
        members.setdefault(group_id, set()).add(user_id)
    users = {}
    for role_id, user_id in holders.filter(user__isnull=False).values_list("role_id", "user_id"):
        users.setdefault(role_id, set()).add(user_id)
    for group_id, role_id in group_roles:
        users.setdefault(role_id, set()).update(members.get(group_id, ()))
    return {role_id: len(user_ids) for role_id, user_ids in users.items()}


def roles_queryset(search=""):
    queryset = Role.objects.select_related("detail").prefetch_related("role_permissions").order_by("id")
    search = (search or "").strip()
    if search:
        queryset = queryset.filter(Q(name__icontains=search) | Q(detail__description__icontains=search))
    return queryset


def describe(role, user_counts, tier=None):
    """The API and page representation of a role (Pro's contract)."""
    try:
        detail = role.detail
    except RoleDetail.DoesNotExist:
        detail = None
    pairs = sorted({(rp.permission, rp.scope) for rp in role.role_permissions.all()})
    is_system = bool(detail and detail.is_system)
    if tier is None:
        tier = tiers.tier_of(role.name, pairs, is_system=is_system)
    return {
        "id": role.pk,
        "name": role.name,
        "description": (detail.description if detail and detail.description else None),
        "is_owner": bool(role.is_owner),
        "is_owner_tier": tier == tiers.OWNER,
        "is_system": is_system,
        "cloned_from": detail.cloned_from_id if detail else None,
        "global_user_count": user_counts.get(role.pk, 0),
        "permissions": [{"permission": p, "scope": s} for p, s in pairs],
    }


def _event_models():
    return apps.get_model("pro_rbac", "RoleDetailEvent"), apps.get_model("pro_rbac", "RolePermissionEvent")


def history(role):
    """
    The role's changes, newest first, one entry per write (pghistory context): when, who, the action, the name and
    description after it, and the permissions it added and removed.
    """
    detail_events, permission_events = _event_models()
    entries = {}

    def entry(event):
        key = event.pgh_context_id or f"event-{type(event).__name__}-{event.pgh_id}"
        metadata = (event.pgh_context.metadata if event.pgh_context_id and event.pgh_context else {}) or {}
        return entries.setdefault(key, {
            "at": event.pgh_created_at,
            "revision": 0,
            "user_id": metadata.get("user"),
            "action": metadata.get("rbac_action") or event.pgh_label,
            "name": None,
            "description": None,
            "added": [],
            "removed": [],
        })

    for event in detail_events.objects.filter(role_id=role.pk).select_related("pgh_context").order_by("pgh_id"):
        item = entry(event)
        item["name"] = event.name or role.name
        item["description"] = event.description
        item["revision"] = max(item["revision"], event.revision)
    for event in permission_events.objects.filter(role_id=role.pk).select_related("pgh_context").order_by("pgh_id"):
        item = entry(event)
        target = item["removed"] if event.pgh_label == "delete" else item["added"]
        target.append({"permission": event.permission, "scope": event.scope})
    ordered = sorted(entries.values(), key=itemgetter("at", "revision"), reverse=True)
    for item in ordered:
        del item["revision"]
    return ordered


def history_for_display(role):
    """``history`` with each user id replaced by ``{id, username}`` (None when unknown or deleted)."""
    entries = history(role)
    names = dict(Dojo_User.objects.filter(pk__in={e["user_id"] for e in entries if e["user_id"]}).values_list(
        "id", "username"))
    for entry in entries:
        user_id = entry.pop("user_id")
        entry["user"] = {"id": user_id, "username": names[user_id]} if user_id in names else None
    return entries
