"""
Memberships, groups and global roles (R3a): create, change and delete them, and the lists each user may see. The
member and group APIs (``api/member_views.py``) and the R3b pages call these; they take the acting user and model
instances or primitives, never a request.

Who may do what (identity.md "RBAC mode with Roles and Groups pages", build plan §2.1 and §5 R3; upstream's
pre-0268 serializers and permission classes):

- A membership (``Product_Member``, ``Product_Type_Member``, ``Product_Group``, ``Product_Type_Group``,
  ``Dojo_Group_Member``) is checked on its parent with the OSS ``Permissions`` ids of its kind (``KINDS``): add, edit
  (change the role), delete, and Add_Owner for giving the built-in Owner role. A user may always remove their own
  membership, except the last Owner. An actor who cannot view the parent gets ``MembershipNotFoundError`` (404), never
  a 403 that would confirm it exists.
- Last Owner: the only Owner row of an asset or organization (direct or group, ``authorization.is_last_owner``) or of a
  group cannot be removed or demoted, by anyone.
- No escalation: a non-superuser may only give a role whose object permissions they hold themselves on the same
  object (``may_grant_on``), so nobody, themselves included, gains a permission through them. Adding a user to a group
  hands that user every grant of the group (its global role, asset and organization grants and Django configuration
  permissions), so the actor must be able to give each of those too (``_group_grants_grantable``).
- Global roles are written by superusers and built-in global Owners only, and only roles the actor may grant
  (``services.may_grant``, the R2 rule).
- Groups: creating one needs the configuration permission ``auth.add_group`` (superusers and staff hold it, as in
  OSS); the creator becomes its Owner. Editing needs Group_Edit, deleting Group_Delete. A group's Django
  configuration permissions (on its ``auth_group``, as upstream kept them) may only be changed by an actor who holds
  each permission changed. Members are added to and removed from the ``auth_group`` with their membership.
- Superusers are exempt from everything except the last-Owner rule and the 404 for an unknown object.

Every write runs in a transaction holding an advisory lock on its parent, so the duplicate and last-Owner checks
cannot race (no unique constraint may be added to a ``dojo_*`` table). It records a pghistory context with the actor
and the action (read by the history events the RBAC receivers write), goes through the one-way ``authorized_users``
mirror (model signals) and drops the cached access of the current request or task.
"""
from dataclasses import dataclass

import pghistory
from django.contrib.auth.models import Group, Permission
from django.db import connection, transaction
from django.db.models import Q

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.rbac import owner_guard, queries, services
from dojo.pro.rbac.authorization import (
    is_last_owner,
    object_permission,
    user_has_configuration_permission,
    user_has_permission,
)
from dojo.pro.rbac.builtins import OBJECT
from dojo.pro.rbac.models import (
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    GroupDetail,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
    Role,
    RolePermission,
)
from dojo.pro.rbac.resolver import effective_access, invalidate_effective_access

P = Permissions
GROUP_NAME_MAX_LENGTH = 255


class MembershipError(Exception):
    status = 400


class MembershipForbiddenError(MembershipError):
    status = 403


class MembershipNotFoundError(MembershipError):
    status = 404


@dataclass(frozen=True)
class Kind:
    model: type
    parent_attr: str      # "product", "product_type" or "group"
    principal_attr: str   # "user" or "group"
    view: int             # who sees the rows (the list)
    add: int
    edit: int
    delete: int
    add_owner: int
    label: str


KINDS = {
    Product_Member: Kind(Product_Member, "product", "user", P.Product_View, P.Product_Manage_Members,
                         P.Product_Manage_Members, P.Product_Member_Delete, P.Product_Member_Add_Owner,
                         "member of this asset"),
    Product_Type_Member: Kind(Product_Type_Member, "product_type", "user", P.Product_Type_View,
                              P.Product_Type_Manage_Members, P.Product_Type_Manage_Members,
                              P.Product_Type_Member_Delete, P.Product_Type_Member_Add_Owner,
                              "member of this organization"),
    Product_Group: Kind(Product_Group, "product", "group", P.Product_Group_View, P.Product_Group_Add,
                        P.Product_Group_Edit, P.Product_Group_Delete, P.Product_Group_Add_Owner,
                        "group of this asset"),
    Product_Type_Group: Kind(Product_Type_Group, "product_type", "group", P.Product_Type_Group_View,
                             P.Product_Type_Group_Add, P.Product_Type_Group_Edit, P.Product_Type_Group_Delete,
                             P.Product_Type_Group_Add_Owner, "group of this organization"),
    Dojo_Group_Member: Kind(Dojo_Group_Member, "group", "user", P.Group_View, P.Group_Manage_Members,
                            P.Group_Manage_Members, P.Group_Member_Delete, P.Group_Add_Owner,
                            "member of this group"),
}
# The permission that lets an actor see a parent at all; without it every write is a 404.
PARENT_VIEW = {"product": P.Product_View, "product_type": P.Product_Type_View, "group": P.Group_View}
PARENT_MODELS = {"product": Product, "product_type": Product_Type, "group": Dojo_Group}


def _is_user(user):
    return bool(user) and not getattr(user, "is_anonymous", False) and getattr(user, "is_active", True)


def _require_user(actor):
    if not _is_user(actor):
        msg = "Sign in to change memberships."
        raise MembershipForbiddenError(msg)


def _can(actor, obj, permission):
    return user_has_permission(actor, obj, int(permission))


def _not_found(what):
    return MembershipNotFoundError(f"No such {what}.")


def _group_not_found():
    return _not_found("group")


def _context(actor, action, **extra):
    return pghistory.context(user=actor.pk, rbac_action=action, **extra)


def _lock(*parts):
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", [":".join(("pro_rbac", *map(str, parts)))])


def _done():
    # The receivers evict the changed user's entry; a group change reaches several users, so drop everyone's.
    invalidate_effective_access()


# --- Escalation guards ---


def role_object_permissions(role):
    return frozenset(RolePermission.objects.filter(role=role, scope=OBJECT).values_list("permission", flat=True))


def may_grant_on(actor, role, parent, permissions=None):
    """
    True when ``actor`` may give ``role`` on ``parent`` (an asset, organization or group): a superuser always; anyone
    else only when they hold every object permission of the role on that object themselves. ``permissions`` is the
    role's object permissions when the caller has read them already (``role_catalogue``).
    """
    if not _is_user(actor):
        return False
    if actor.is_superuser:
        return True
    access = effective_access(actor)
    if access is None:
        return False
    if permissions is None:
        permissions = role_object_permissions(role)
    return all(object_permission(access, parent, permission) for permission in permissions)


def role_catalogue():
    """Every role with its object permissions, read once for a page's role pickers: [(role, frozenset of ids)]."""
    permissions = {}
    for role_id, permission in RolePermission.objects.filter(scope=OBJECT).values_list("role_id", "permission"):
        permissions.setdefault(role_id, set()).add(permission)
    return [(role, frozenset(permissions.get(role.pk, ()))) for role in Role.objects.order_by("name")]


def grantable_roles(actor, model, parent, catalogue=None):
    """
    The roles ``actor`` may give in a ``model`` membership on ``parent`` (the pages' role pickers): the rule
    ``add_membership`` and ``change_membership_role`` apply (``_check_role``), Owner only with the kind's Add_Owner.
    """
    if not _is_user(actor):
        return []
    kind = _kind(model)
    if catalogue is None:
        catalogue = role_catalogue()
    owner_allowed = _can(actor, parent, kind.add_owner)
    return [role for role, permissions in catalogue
            if (owner_allowed or not role.is_owner) and may_grant_on(actor, role, parent, permissions)]


def grantable_global_roles(actor):
    """The roles ``actor`` may give as a global role (empty unless they may manage global roles)."""
    if not can_manage_global_roles(actor):
        return []
    return [role for role in Role.objects.order_by("name") if services.may_grant(actor, role)]


def can_manage_global_roles(actor):
    """Superusers and holders of the built-in Owner role as a global role (owner answer)."""
    return services.can_manage_roles(actor)


def _check_global_grant(actor, role):
    if not can_manage_global_roles(actor):
        msg = "Only superusers and global Owners may assign global roles."
        raise MembershipForbiddenError(msg)
    if not services.may_grant(actor, role):
        msg = f'You may not grant the role "{role.name}" as a global role.'
        raise MembershipForbiddenError(msg)


def _config_permissions(group):
    if group.auth_group_id is None:
        return Permission.objects.none()
    return group.auth_group.permissions.filter(id__in=configuration_permission_queryset().values("id"))


def _holds_configuration_permission(actor, permission):
    return user_has_configuration_permission(actor, f"{permission.content_type.app_label}.{permission.codename}")


def _group_grants_grantable(actor, group):
    """Raise unless ``actor`` may give a new member of ``group`` everything the group holds."""
    if actor.is_superuser:
        return
    global_role = Global_Role.objects.filter(group=group, role__isnull=False).select_related("role").first()
    if global_role is not None:
        _check_global_grant(actor, global_role.role)
    for model in (Product_Group, Product_Type_Group):
        parent_attr = KINDS[model].parent_attr
        for grant in model.objects.filter(group=group).select_related("role", parent_attr):
            if not may_grant_on(actor, grant.role, getattr(grant, parent_attr)):
                msg = (f'The group "{group.name}" holds the role "{grant.role.name}" on something you cannot grant '
                       "it on, so you cannot add members to it.")
                raise MembershipForbiddenError(msg)
    for permission in _config_permissions(group).select_related("content_type"):
        if not _holds_configuration_permission(actor, permission):
            msg = (f'The group "{group.name}" holds configuration permissions you do not hold, so you cannot add '
                   "members to it.")
            raise MembershipForbiddenError(msg)


# --- Memberships ---


def _kind(model_or_row):
    model = model_or_row if isinstance(model_or_row, type) else type(model_or_row)
    try:
        return KINDS[model]
    except KeyError:
        msg = f"{model.__name__} is not a membership."
        raise TypeError(msg) from None


def _check_parent_visible(actor, parent, parent_attr):
    if not actor.is_superuser and not _can(actor, parent, PARENT_VIEW[parent_attr]):
        raise _not_found(parent_attr.replace("_", " "))


def _check_role(actor, kind, role, parent):
    if role.is_owner and not _can(actor, parent, kind.add_owner):
        msg = f"You are not permitted to make an Owner the {kind.label}."
        raise MembershipForbiddenError(msg)
    if not may_grant_on(actor, role, parent):
        msg = f'You may not grant the role "{role.name}" here: it holds permissions you do not hold.'
        raise MembershipForbiddenError(msg)


def _principal_ok(actor, kind, principal):
    if kind.principal_attr == "group":
        if not actor.is_superuser and not visible_groups(actor).filter(pk=principal.pk).exists():
            raise _group_not_found()
    elif not principal.is_active:
        msg = "An inactive user cannot be given a membership."
        raise MembershipError(msg)


def add_membership(actor, model, parent, principal, role):
    """Create a membership of ``model`` on ``parent`` for ``principal`` (a user or a group) with ``role``."""
    _require_user(actor)
    kind = _kind(model)
    _check_parent_visible(actor, parent, kind.parent_attr)
    _principal_ok(actor, kind, principal)
    if not _can(actor, parent, kind.add):
        msg = f"You are not permitted to add a {kind.label}."
        raise MembershipForbiddenError(msg)
    _check_role(actor, kind, role, parent)
    if kind.model is Dojo_Group_Member:
        _group_grants_grantable(actor, parent)
    with transaction.atomic():
        _lock(kind.parent_attr, parent.pk)
        lookup = {kind.parent_attr: parent, kind.principal_attr: principal}
        if model.objects.filter(**lookup).exists():
            msg = f"{model.__name__} already exists."
            raise MembershipError(msg)
        with _context(actor, "add_membership", membership=model.__name__):
            row = model.objects.create(role=role, **lookup)
            if kind.model is Dojo_Group_Member:
                _sync_auth_group(parent, principal)
    _done()
    return row


def _visible_row_or_404(actor, row):
    kind = _kind(row)
    if not actor.is_superuser and not visible_memberships(actor, type(row)).filter(pk=row.pk).exists():
        raise _not_found(kind.label)
    return kind


def change_membership_role(actor, row, role):
    """Give an existing membership another role."""
    _require_user(actor)
    kind = _visible_row_or_404(actor, row)
    parent = getattr(row, kind.parent_attr)
    if not _can(actor, parent, kind.edit):
        msg = f"You are not permitted to change a {kind.label}."
        raise MembershipForbiddenError(msg)
    _check_role(actor, kind, role, parent)
    with transaction.atomic():
        _lock(kind.parent_attr, parent.pk)
        row = type(row).objects.select_related("role").get(pk=row.pk)
        if row.role_id == role.pk:
            return row
        if not role.is_owner and is_last_owner(row):
            msg = "There must be at least one owner."
            raise MembershipError(msg)
        with _context(actor, "change_membership", membership=type(row).__name__):
            row.role = role
            row.save()
    _done()
    return row


def remove_membership(actor, row):
    """Delete a membership; a user may remove their own, except the last Owner."""
    _require_user(actor)
    kind = _visible_row_or_404(actor, row)
    parent = getattr(row, kind.parent_attr)
    own = kind.principal_attr == "user" and row.user_id == actor.pk
    if not own and not _can(actor, parent, kind.delete):
        msg = f"You are not permitted to remove a {kind.label}."
        raise MembershipForbiddenError(msg)
    with transaction.atomic():
        _lock(kind.parent_attr, parent.pk)
        row = type(row).objects.select_related("role").filter(pk=row.pk).first()
        if row is None:
            raise _not_found(kind.label)
        if is_last_owner(row):
            msg = "There must be at least one owner."
            raise MembershipError(msg)
        with _context(actor, "remove_membership", membership=type(row).__name__):
            user = row.user if kind.model is Dojo_Group_Member else None
            row.delete()
            if user is not None:
                _sync_auth_group(parent, user)
    _done()


# --- Global roles ---


def set_global_role(actor, role, *, user=None, group=None):
    """Create or change the global role of exactly one of ``user`` or ``group``."""
    _require_user(actor)
    if (user is None) == (group is None):
        msg = "Global_Role must have either user or group."
        raise MembershipError(msg)
    if group is not None and not actor.is_superuser and not visible_groups(actor).filter(pk=group.pk).exists():
        raise _group_not_found()
    _check_global_grant(actor, role)
    with transaction.atomic():
        _lock("global_role", "user" if user is not None else "group", (user or group).pk)
        row = Global_Role.objects.filter(user=user) if user is not None else Global_Role.objects.filter(group=group)
        row = row.first()
        if row is not None and row.role_id == role.pk:
            return row
        if row is not None and row.role_id is not None and not services.may_grant(actor, row.role):
            msg = f'You may not change the global role "{row.role.name}".'
            raise MembershipForbiddenError(msg)
        with _context(actor, "set_global_role"):
            if row is None:
                row = Global_Role.objects.create(user=user, group=group, role=role)
            else:
                row.role = role
                row.save()
    _done()
    return row


def remove_global_role(actor, row):
    _require_user(actor)
    if not can_manage_global_roles(actor):
        msg = "Only superusers and global Owners may remove global roles."
        raise MembershipForbiddenError(msg)
    if row.role_id is not None and not services.may_grant(actor, row.role):
        msg = f'You may not remove the global role "{row.role.name}".'
        raise MembershipForbiddenError(msg)
    with transaction.atomic(), _context(actor, "remove_global_role"):
        row.delete()
    _done()


# --- Groups ---


def configuration_permission_queryset():
    """The Django permissions a group may hold as configuration permissions (upstream's list)."""
    from dojo.user.utils import get_configuration_permissions_codenames  # noqa: PLC0415 -- lazy import, app registry

    return Permission.objects.filter(codename__in=get_configuration_permissions_codenames())


def _auth_group_name(name):
    candidate, attempt = name, 0
    while Group.objects.filter(name=candidate).exists():
        attempt += 1
        candidate = f"{name}_{attempt}"
    return candidate


def _sync_auth_group(group, user):
    """Keep the group's Django group (which carries its configuration permissions) in step with its members."""
    if group.auth_group_id is None:
        return
    if Dojo_Group_Member.objects.filter(group=group, user=user).exists():
        group.auth_group.user_set.add(user)
    else:
        group.auth_group.user_set.remove(user)


def _clean_group_name(name, exclude_pk=None):
    name = (name or "").strip()
    if not name:
        msg = "Name is required."
        raise MembershipError(msg)
    if len(name) > GROUP_NAME_MAX_LENGTH:
        msg = f"Name must be at most {GROUP_NAME_MAX_LENGTH} characters."
        raise MembershipError(msg)
    if Dojo_Group.objects.filter(name__iexact=name).exclude(pk=exclude_pk).exists():
        msg = f'A group named "{name}" already exists.'
        raise MembershipError(msg)
    return name


def _clean_configuration_permissions(actor, group, permission_ids):
    allowed = configuration_permission_queryset()
    wanted = set(allowed.filter(id__in=permission_ids).values_list("id", flat=True))
    unknown = set(permission_ids) - wanted
    if unknown:
        msg = "Not configuration permissions: " + ", ".join(str(p) for p in sorted(unknown)) + "."
        raise MembershipError(msg)
    current = set(_config_permissions(group).values_list("id", flat=True)) if group is not None else set()
    changed = wanted ^ current
    if not actor.is_superuser:
        for permission in Permission.objects.filter(id__in=changed).select_related("content_type"):
            if not _holds_configuration_permission(actor, permission):
                msg = "You can only give or take configuration permissions you hold yourself."
                raise MembershipForbiddenError(msg)
    return wanted


def _set_configuration_permissions(group, wanted):
    if group.auth_group_id is None:
        return
    allowed = set(configuration_permission_queryset().values_list("id", flat=True))
    keep = set(group.auth_group.permissions.exclude(id__in=allowed).values_list("id", flat=True))
    group.auth_group.permissions.set(keep | set(wanted))


def can_create_groups(actor):
    return _is_user(actor) and user_has_configuration_permission(actor, "auth.add_group")


def create_group(actor, *, name, description="", email="", global_role=None, configuration_permissions=None):
    """Create a group; the creator becomes its Owner."""
    _require_user(actor)
    if not can_create_groups(actor):
        msg = "You are not permitted to create groups."
        raise MembershipForbiddenError(msg)
    if global_role is not None:
        _check_global_grant(actor, global_role)
    wanted = (_clean_configuration_permissions(actor, None, configuration_permissions)
              if configuration_permissions else set())
    owner = Role.objects.filter(is_owner=True, detail__is_system=True).first()
    with transaction.atomic():
        _lock("group_names")
        name = _clean_group_name(name)
        with _context(actor, "create_group"):
            auth_group = Group.objects.create(name=_auth_group_name(name))
            group = Dojo_Group.objects.create(name=name, description=(description or "").strip() or None,
                                              auth_group=auth_group)
            GroupDetail.objects.create(group=group, email=(email or "").strip(), created_by=actor)
            Dojo_Group_Member.objects.create(group=group, user=actor, role=owner)
            auth_group.user_set.add(actor)
            if global_role is not None:
                Global_Role.objects.create(group=group, role=global_role)
            _set_configuration_permissions(group, wanted)
    _done()
    return group


def create_provisioned_group(actor, *, name, description=""):
    """
    A group an identity provider provisions (SCIM, R4): as ``create_group``, but nobody becomes its Owner, so only
    superusers and holders of a global Group_Edit manage it in DefectDojo. ``actor`` is the provider's actor of record.
    """
    _require_user(actor)
    if not can_create_groups(actor):
        msg = "You are not permitted to create groups."
        raise MembershipForbiddenError(msg)
    with transaction.atomic():
        _lock("group_names")
        name = _clean_group_name(name)
        with _context(actor, "create_provisioned_group"):
            auth_group = Group.objects.create(name=_auth_group_name(name))
            group = Dojo_Group.objects.create(name=name, description=(description or "").strip() or None,
                                              auth_group=auth_group)
            GroupDetail.objects.create(group=group, created_by=actor)
    _done()
    return group


def _group_or_404(actor, group):
    if not actor.is_superuser and not visible_groups(actor).filter(pk=group.pk).exists():
        raise _group_not_found()


def update_group(actor, group, *, name=None, description=None, email=None, configuration_permissions=None):
    _require_user(actor)
    _group_or_404(actor, group)
    if not _can(actor, group, P.Group_Edit):
        msg = "You are not permitted to edit this group."
        raise MembershipForbiddenError(msg)
    with transaction.atomic():
        _lock("group_names")
        group = Dojo_Group.objects.select_for_update().get(pk=group.pk)
        wanted = (_clean_configuration_permissions(actor, group, configuration_permissions)
                  if configuration_permissions is not None else None)
        fields = []
        if name is not None:
            group.name = _clean_group_name(name, exclude_pk=group.pk)
            fields.append("name")
        if description is not None:
            group.description = description.strip() or None
            fields.append("description")
        with _context(actor, "update_group"):
            if fields:
                group.save(update_fields=fields)
            if email is not None:
                detail, _created = GroupDetail.objects.get_or_create(group=group)
                detail.email = email.strip()
                detail.save()
            if wanted is not None:
                if group.auth_group_id is None:
                    group.auth_group = Group.objects.create(name=_auth_group_name(group.name))
                    group.save(update_fields=["auth_group"])
                    group.auth_group.user_set.add(*Dojo_User.objects.filter(
                        pro_rbac_group_memberships__group=group))
                _set_configuration_permissions(group, wanted)
    _done()
    return group


def group_delete_blockers(group, viewer=None):
    """
    Why ``group`` cannot be deleted: one message per asset or organization whose only Owner grant it holds. With a
    ``viewer``, an object they cannot view is not named.
    """
    rows = owner_guard.last_owner_rows(("Product_Group", "Product_Type_Group"), group=group)
    messages = []
    for row in rows:
        parent_attr = _kind(row).parent_attr
        if viewer is None or viewer.is_superuser or _can(viewer, getattr(row, parent_attr), PARENT_VIEW[parent_attr]):
            what = owner_guard.describe(row)
        else:
            what = f"an {'asset' if parent_attr == 'product' else 'organization'} you cannot view"
        messages.append(f"The group is the only Owner of {what}. Give it another Owner first.")
    return messages


def delete_group(actor, group):
    """Delete a group, refused while it holds the last Owner grant of an asset or organization."""
    _require_user(actor)
    _group_or_404(actor, group)
    if not _can(actor, group, P.Group_Delete):
        msg = "You are not permitted to delete this group."
        raise MembershipForbiddenError(msg)
    with transaction.atomic(), _context(actor, "delete_group"):
        # The group's own lock and its grants' parents' locks (sorted, as every writer takes them one at a time), so
        # no membership write on those objects can race the last-Owner check.
        _lock("group", group.pk)
        parents = sorted({(attr, pk) for model, attr in ((Product_Group, "product"), (Product_Type_Group,
                                                                                        "product_type"))
                          for pk in model.objects.filter(group=group).values_list(f"{attr}_id", flat=True)})
        for attr, pk in parents:
            _lock(attr, pk)
        blockers = group_delete_blockers(group, viewer=actor)
        if blockers:
            raise MembershipError(" ".join(blockers))
        auth_group_id = group.auth_group_id
        group.delete()
        # The adopted foreign key does not cascade to the Django group (upstream deleted it in a receiver).
        if auth_group_id is not None:
            Group.objects.filter(pk=auth_group_id).delete()
    _done()


def group_configuration_permission_ids(group):
    return sorted(_config_permissions(group).values_list("id", flat=True))


# --- What each user may see (the hidden-data rule) ---


def visible_groups(actor):
    """
    Groups ``actor`` belongs to or may view: every group for a superuser, a holder of the configuration permission
    ``auth.view_group`` (upstream's rule; staff hold it) or of Group_View through a global role; otherwise the groups
    they are a member of.
    """
    if not _is_user(actor):
        return Dojo_Group.objects.none()
    if actor.is_superuser or user_has_configuration_permission(actor, "auth.view_group"):
        return Dojo_Group.objects.all().order_by("name")
    access = effective_access(actor)
    if access.global_grants(P.Group_View):
        return Dojo_Group.objects.all().order_by("name")
    return Dojo_Group.objects.filter(id__in=list(access.group_roles)).order_by("name")


def visible_memberships(actor, model):
    """The ``model`` rows ``actor`` may see: those on an object they may view with the kind's view permission."""
    kind = _kind(model)
    rows = model.objects.select_related("role").order_by("id")
    if not _is_user(actor):
        return rows.none()
    if actor.is_superuser:
        return rows
    if kind.parent_attr == "product":
        parents = queries.get_authorized_products(kind.view, user=actor)
    elif kind.parent_attr == "product_type":
        parents = queries.get_authorized_product_types(kind.view, user=actor)
    else:
        parents = visible_groups(actor)
    return rows.filter(**{f"{kind.parent_attr}__in": parents.order_by().values("id")})


def visible_global_roles(actor):
    """Every global role for superusers and global Owners; anyone else sees their own and their groups'."""
    rows = Global_Role.objects.select_related("role").order_by("id")
    if not _is_user(actor):
        return rows.none()
    if can_manage_global_roles(actor):
        return rows
    return rows.filter(Q(user=actor) | Q(group__members__user=actor)).distinct()


def parent_queryset(actor, parent_attr):
    """The objects ``actor`` may name as a membership's parent: the ones they may view (others look unknown)."""
    model = PARENT_MODELS[parent_attr]
    if _is_user(actor) and actor.is_superuser:
        return model.objects.all()
    if parent_attr == "product":
        return queries.get_authorized_products(P.Product_View, user=actor)
    if parent_attr == "product_type":
        return queries.get_authorized_product_types(P.Product_Type_View, user=actor)
    return visible_groups(actor)


# --- Several users at once (Access Administration's Add To / Remove From, R5a) ---

# Pro's three targets of Add To / Remove From: the direct membership each one makes or removes.
BULK_KINDS = {"group": Dojo_Group_Member, "organization": Product_Type_Member, "asset": Product_Member}
MAX_BULK_USERS = 100
MAX_BULK_TARGETS = 50


def _bulk_pairs(users, parents):
    if not users or not parents or len(users) > MAX_BULK_USERS or len(parents) > MAX_BULK_TARGETS:
        msg = (f"Choose between 1 and {MAX_BULK_USERS} users and between 1 and {MAX_BULK_TARGETS} targets.")
        raise MembershipError(msg)
    return [(user, parent) for parent in parents for user in users]


def bulk_add(actor, kind, users, parents, role):
    """
    Give each of ``users`` ``role`` on each of ``parents`` (``kind`` a ``BULK_KINDS`` key). Each pair is its own
    ``add_membership``, with every rule it checks; returns (added, [(user, parent, reason)] for each refused pair).
    """
    model = BULK_KINDS[kind]
    added, refused = 0, []
    for user, parent in _bulk_pairs(users, parents):
        try:
            add_membership(actor, model, parent, user, role)
        except MembershipError as error:
            refused.append((user, parent, str(error)))
        else:
            added += 1
    return added, refused


def bulk_remove(actor, kind, users, parents):
    """
    Remove each of ``users``' direct membership of each of ``parents``. Each pair is its own ``remove_membership`` (the
    last Owner stays); a user with no such membership is refused as "not a member". Returns (removed, refused pairs).
    """
    model = BULK_KINDS[kind]
    parent_attr = KINDS[model].parent_attr
    removed, refused = 0, []
    for user, parent in _bulk_pairs(users, parents):
        row = model.objects.filter(**{parent_attr: parent, "user": user}).first()
        if row is None:
            refused.append((user, parent, "Not a member."))
            continue
        try:
            remove_membership(actor, row)
        except MembershipError as error:
            refused.append((user, parent, str(error)))
        else:
            removed += 1
    return removed, refused
