"""
What the R3b pages show: the All Groups rows, a group's page, the asset and organization access cards, the user page's
global role and a role's global holders. Read-only; every write goes through ``member_services``.

The hidden-data rule: every row, name and count comes from ``member_services.visible_*`` (the lists the APIs return)
or the ``get_authorized_*`` queries, so nothing the viewer cannot see is named, linked or counted. A group grant on an
asset or organization is shown only when the group itself is visible to the viewer. Each page reads a fixed number of
queries whatever its row count: counts are aggregated per page, and the role pickers read the roles once
(``member_services.role_catalogue``) and decide in memory from the viewer's cached access.
"""
from operator import itemgetter

from django.apps import apps
from django.db.models import Count
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.rbac import member_services, queries
from dojo.pro.rbac.authorization import user_has_configuration_permission, user_has_permission
from dojo.pro.rbac.models import (
    Dojo_Group_Member,
    GroupDetail,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
)

P = Permissions

# URL slug of each membership kind (the pages' POST routes).
KIND_SLUGS = {
    "product_member": Product_Member,
    "product_group": Product_Group,
    "product_type_member": Product_Type_Member,
    "product_type_group": Product_Type_Group,
    "group_member": Dojo_Group_Member,
}
SLUG_OF = {model: slug for slug, model in KIND_SLUGS.items()}


def _roles_json(roles):
    return [{"id": role.pk, "name": role.name} for role in roles]


def candidate_users(actor, exclude_ids=()):
    """Active users ``actor`` may see (``get_authorized_users``), for the Add Member pickers."""
    users = queries.get_authorized_users(P.Product_View, user=actor).filter(is_active=True)
    return list(users.exclude(id__in=list(exclude_ids)).only("id", "username", "first_name", "last_name"))


def user_label(user):
    full = f"{user.first_name} {user.last_name}".strip()
    return f"{full} ({user.username})" if full else user.username


# --- All Groups ---


def group_rows(actor, groups):
    """The All Groups columns for ``groups`` (visible to ``actor``): counts of what ``actor`` may see only."""
    ids = [group.pk for group in groups]

    def counts(model):
        # Rows on assets and organizations the viewer cannot view are not in visible_memberships, so not counted.
        rows = member_services.visible_memberships(actor, model).filter(group_id__in=ids)
        return dict(rows.order_by().values_list("group_id").annotate(n=Count("id")))

    members, organizations, assets = counts(Dojo_Group_Member), counts(Product_Type_Group), counts(Product_Group)
    global_roles = dict(member_services.visible_global_roles(actor).filter(group_id__in=ids).values_list(
        "group_id", "role__name"))
    emails = dict(GroupDetail.objects.filter(group_id__in=ids).values_list("group_id", "email"))
    can_view_permissions = _can_view_configuration(actor)
    return [{
        "group": group,
        "email": emails.get(group.pk, ""),
        "global_role": global_roles.get(group.pk),
        "members": members.get(group.pk, 0),
        "organizations": organizations.get(group.pk, 0),
        "assets": assets.get(group.pk, 0),
        "can_edit": user_has_permission(actor, group, P.Group_Edit),
        "can_delete": user_has_permission(actor, group, P.Group_Delete),
        "can_view_permissions": can_view_permissions,
    } for group in groups]


def _can_view_configuration(actor):
    return actor.is_superuser or user_has_configuration_permission(actor, "auth.view_group")


# --- One group ---


def configuration_grid(actor, group):
    """
    The Configuration Permissions grid of ``group``: one row per upstream configuration-permission model, each cell
    {id, checked, editable} or None. A cell is editable only for a permission the actor holds and only with Group_Edit
    (``member_services`` refuses anything else).
    """
    from dojo.user.utils import get_configuration_permissions_fields  # noqa: PLC0415 -- lazy import, app registry

    by_key = {(p.content_type.app_label, p.codename): p
              for p in member_services.configuration_permission_queryset().select_related("content_type")}
    held = set(member_services.group_configuration_permission_ids(group)) if group is not None else set()
    can_edit = group is None or user_has_permission(actor, group, P.Group_Edit)
    rows = []
    for field in get_configuration_permissions_fields():
        cells = []
        for label, codename in ((_("View"), field.view_codename()), (_("Add"), field.add_codename()),
                                (_("Edit"), field.change_codename()), (_("Delete"), field.delete_codename())):
            permission = by_key.get((field.app, codename)) if codename else None
            if permission is None:
                cells.append({"id": None, "label": label})
                continue
            cells.append({
                "label": label,
                "id": permission.pk,
                "checked": permission.pk in held,
                "editable": can_edit and (actor.is_superuser or user_has_configuration_permission(
                    actor, f"{field.app}.{codename}")),
            })
        rows.append({"name": field.display_name(), "cells": cells})
    return rows


def wanted_configuration_permissions(actor, group, submitted_ids):
    """
    The full set to store from a submitted grid: the ticked editable cells, plus the current state of every cell the
    actor may not change (a disabled checkbox is never submitted, so leaving it out must not clear it).
    """
    wanted = set()
    for row in configuration_grid(actor, group):
        for cell in row["cells"]:
            if cell["id"] is None:
                continue
            if cell["editable"]:
                if cell["id"] in submitted_ids:
                    wanted.add(cell["id"])
            elif cell["checked"]:
                wanted.add(cell["id"])
    return wanted


def group_context(actor, group):
    """Everything the group page shows (``group`` is visible to ``actor``)."""
    catalogue = member_services.role_catalogue()
    members = list(member_services.visible_memberships(actor, Dojo_Group_Member).filter(group=group)
                   .select_related("user").order_by("user__username"))
    organizations = list(member_services.visible_memberships(actor, Product_Type_Group).filter(group=group)
                         .select_related("product_type").order_by("product_type__name"))
    assets = list(member_services.visible_memberships(actor, Product_Group).filter(group=group)
                  .select_related("product__prod_type").order_by("product__name"))
    global_role = member_services.visible_global_roles(actor).filter(group=group).first()
    detail = GroupDetail.objects.filter(group=group).first()
    can = {
        "edit": user_has_permission(actor, group, P.Group_Edit),
        "delete": user_has_permission(actor, group, P.Group_Delete),
        "add_member": user_has_permission(actor, group, P.Group_Manage_Members),
        "remove_member": user_has_permission(actor, group, P.Group_Member_Delete),
        "global_role": member_services.can_manage_global_roles(actor),
    }
    member_roles = member_services.grantable_roles(actor, Dojo_Group_Member, group, catalogue)
    member_rows = [{
        "row": row,
        "label": user_label(row.user),
        "can_edit": can["add_member"],
        "can_remove": can["remove_member"] or row.user_id == actor.pk,
    } for row in members]
    grant_rows = {"organizations": [], "assets": []}
    for key, rows, model, parent_attr, edit, delete in (
            ("organizations", organizations, Product_Type_Group, "product_type", P.Product_Type_Group_Edit,
             P.Product_Type_Group_Delete),
            ("assets", assets, Product_Group, "product", P.Product_Group_Edit, P.Product_Group_Delete)):
        for row in rows:
            parent = getattr(row, parent_attr)
            can_edit = user_has_permission(actor, parent, edit)
            grant_rows[key].append({
                "row": row,
                "parent": parent,
                "can_edit": can_edit,
                "can_remove": user_has_permission(actor, parent, delete),
                "roles": _roles_json(member_services.grantable_roles(actor, model, parent, catalogue))
                if can_edit else [],
                "roles_id": f"pro-group-{key}-roles-{row.pk}",
            })
    granted_pt = [row.product_type_id for row in organizations]
    granted_products = [row.product_id for row in assets]

    def choices(model, parents):
        # Only objects the group may still be given a role on, each with the roles the actor may give there.
        found = []
        for parent in parents:
            roles = [r.pk for r in member_services.grantable_roles(actor, model, parent, catalogue)]
            if roles:
                found.append({"id": parent.pk, "name": parent.name, "roles": roles})
        return found

    add_organizations = choices(Product_Type_Group, queries.get_authorized_product_types(
        P.Product_Type_Group_Add, user=actor).exclude(id__in=granted_pt).order_by("name"))
    add_assets = choices(Product_Group, queries.get_authorized_products(P.Product_Group_Add, user=actor).exclude(
        id__in=granted_products).select_related("prod_type").order_by("name"))
    return {
        "group": group,
        "email": detail.email if detail else "",
        "global_role": global_role,
        "global_role_choices": global_role_choices(actor, global_role) if can["global_role"] else [],
        "can": can,
        "members": member_rows,
        "member_roles": member_roles,
        "add_users": candidate_users(actor, [row.user_id for row in members]) if can["add_member"] else [],
        "member_roles_json": _roles_json(member_roles),
        "organizations": grant_rows["organizations"],
        "assets": grant_rows["assets"],
        "grant_sections": [
            {"key": "organizations", "slug": SLUG_OF[Product_Type_Group], "icon": "fa-briefcase",
             "title": _("Organizations"), "add_label": _("Add to Organization"), "parent_label": _("Organization"),
             "empty": _("The group has no role on an organization you can view."),
             "rows": grant_rows["organizations"], "choices": add_organizations},
            {"key": "assets", "slug": SLUG_OF[Product_Group], "icon": "fa-cubes",
             "title": _("Assets"), "add_label": _("Add to Asset"), "parent_label": _("Asset"),
             "empty": _("The group has no role on an asset you can view."),
             "rows": grant_rows["assets"], "choices": add_assets},
        ],
        "all_roles": _roles_json(role for role, _permissions in catalogue),
        "configuration": configuration_grid(actor, group) if _can_view_configuration(actor) or can["edit"] else None,
    }


# --- Group History ---

_HISTORY_MODELS = (
    ("Dojo_GroupEvent", "pgh_obj_id", "group"),
    ("GroupDetailEvent", "group_id", "details"),
    ("Dojo_Group_MemberEvent", "group_id", "member"),
    ("Product_Type_GroupEvent", "group_id", "organization"),
    ("Product_GroupEvent", "group_id", "asset"),
    ("Global_RoleEvent", "group_id", "global_role"),
)

_HISTORY_KINDS = {
    "group": gettext_lazy("Group"),
    "details": gettext_lazy("Details"),
    "member": gettext_lazy("Member"),
    "organization": gettext_lazy("Organization"),
    "asset": gettext_lazy("Asset"),
    "global_role": gettext_lazy("Global role"),
}
_HISTORY_LABELS = {"insert": gettext_lazy("added"), "update": gettext_lazy("changed"), "delete": gettext_lazy("removed")}


def group_history(actor, group):
    """
    The group's recorded changes, newest first (the manual pghistory events R3a writes): when, who, the action and
    what changed. Events about an asset or organization ``actor`` cannot view are left out, so their names never
    show.
    """
    events = []
    for model_name, field, kind in _HISTORY_MODELS:
        model = apps.get_model("pro_rbac", model_name)
        events += [(kind, event) for event in model.objects.filter(**{field: group.pk}).select_related(
            "pgh_context").order_by("-pgh_id")[:500]]
    product_ids = {e.product_id for kind, e in events if kind == "asset"}
    pt_ids = {e.product_type_id for kind, e in events if kind == "organization"}
    visible_products = (set(product_ids) if actor.is_superuser else set(
        queries.get_authorized_products(P.Product_Group_View, user=actor).filter(id__in=product_ids)
        .values_list("id", flat=True)))
    visible_pts = (set(pt_ids) if actor.is_superuser else set(
        queries.get_authorized_product_types(P.Product_Type_Group_View, user=actor).filter(id__in=pt_ids)
        .values_list("id", flat=True)))
    role_names = dict(apps.get_model("pro_rbac", "Role").objects.values_list("id", "name"))
    product_names = dict(Product.objects.filter(id__in=visible_products).values_list("id", "name"))
    pt_names = dict(Product_Type.objects.filter(id__in=visible_pts).values_list("id", "name"))
    user_ids = {e.user_id for kind, e in events if kind == "member"}
    user_ids |= {(e.pgh_context.metadata or {}).get("user") for _kind, e in events if e.pgh_context_id}
    users = {u.pk: u for u in Dojo_User.objects.filter(id__in={u for u in user_ids if u})}
    entries = []
    for kind, event in events:
        if kind == "asset" and event.product_id not in visible_products:
            continue
        if kind == "organization" and event.product_type_id not in visible_pts:
            continue
        metadata = (event.pgh_context.metadata if event.pgh_context_id and event.pgh_context else {}) or {}
        by = users.get(metadata.get("user"))
        if kind == "group":
            what = f'name "{event.name}"' + (f', description "{event.description}"' if event.description else "")
        elif kind == "details":
            what = f'email "{event.email}"' if event.email else "no email"
        elif kind == "member":
            member = users.get(event.user_id)
            what = f"{user_label(member) if member else 'a deleted user'}: {role_names.get(event.role_id, '?')}"
        elif kind == "organization":
            what = f"{pt_names.get(event.product_type_id)}: {role_names.get(event.role_id, '?')}"
        elif kind == "asset":
            what = f"{product_names.get(event.product_id)}: {role_names.get(event.role_id, '?')}"
        else:
            what = role_names.get(event.role_id, "none") if event.role_id else "none"
        entries.append({
            "at": event.pgh_created_at,
            "by": user_label(by) if by else None,
            "kind": kind,
            "label": event.pgh_label,
            "change": f"{_HISTORY_KINDS[kind]} {_HISTORY_LABELS.get(event.pgh_label, event.pgh_label)}",
            "action": metadata.get("rbac_action") or event.pgh_label,
            "what": what,
        })
    entries.sort(key=itemgetter("at"), reverse=True)
    return entries


# --- Asset and organization access cards ---


def access_card(actor, parent):
    """The Members and Groups cards of an asset or organization page (``parent`` is visible to ``actor``)."""
    if isinstance(parent, Product):
        member_model, group_model = Product_Member, Product_Group
    else:
        member_model, group_model = Product_Type_Member, Product_Type_Group
    member_kind, group_kind = member_services.KINDS[member_model], member_services.KINDS[group_model]
    parent_attr = member_kind.parent_attr
    catalogue = member_services.role_catalogue()
    visible_groups = member_services.visible_groups(actor)
    members = list(member_services.visible_memberships(actor, member_model).filter(**{parent_attr: parent})
                   .select_related("user").order_by("user__username"))
    groups = list(member_services.visible_memberships(actor, group_model).filter(**{parent_attr: parent}).filter(
        group_id__in=visible_groups.order_by().values("id")).select_related("group").order_by("group__name"))

    def can(permission):
        return user_has_permission(actor, parent, permission)

    member_can = {"add": can(member_kind.add), "edit": can(member_kind.edit), "delete": can(member_kind.delete)}
    group_can = {"add": can(group_kind.add), "edit": can(group_kind.edit), "delete": can(group_kind.delete)}
    member_roles = (member_services.grantable_roles(actor, member_model, parent, catalogue)
                    if member_can["add"] or member_can["edit"] else [])
    group_roles = (member_services.grantable_roles(actor, group_model, parent, catalogue)
                   if group_can["add"] or group_can["edit"] else [])
    return {
        "parent": parent,
        "noun": "asset" if isinstance(parent, Product) else "organization",
        "member_slug": SLUG_OF[member_model],
        "group_slug": SLUG_OF[group_model],
        "members": [{"row": row, "label": user_label(row.user),
                     "can_remove": member_can["delete"] or row.user_id == actor.pk} for row in members],
        "groups": [{"row": row, "can_remove": group_can["delete"]} for row in groups],
        "member_can": member_can,
        "group_can": group_can,
        "member_roles": member_roles,
        "group_roles": group_roles,
        "member_roles_json": _roles_json(member_roles),
        "group_roles_json": _roles_json(group_roles),
        "add_users": candidate_users(actor, [row.user_id for row in members]) if member_can["add"] else [],
        "add_groups": list(visible_groups.exclude(id__in=[row.group_id for row in groups]))
        if group_can["add"] else [],
    }


# --- User page and Roles page ---


def global_role_choices(actor, row):
    """The roles ``actor`` may give as a global role, plus the current one (saving it unchanged is a no-op)."""
    choices = member_services.grantable_global_roles(actor)
    if row is not None and row.role is not None and row.role not in choices:
        choices = [row.role, *choices]
    return choices


def user_global_role(actor, user):
    """The user page's Global Role card: the role (when ``actor`` may see it) and the choices for a manager."""
    row = member_services.visible_global_roles(actor).filter(user=user).first()
    can_manage = member_services.can_manage_global_roles(actor)
    return {
        "user": user,
        "row": row,
        "can_manage": can_manage,
        "choices": global_role_choices(actor, row) if can_manage else [],
    }


def role_holders(actor, role):
    """The global holders of ``role`` that ``actor`` may see: users directly, and groups with their members."""
    rows = list(member_services.visible_global_roles(actor).filter(role=role).select_related("user", "group"))
    group_ids = [row.group_id for row in rows if row.group_id]
    members = {}
    for member in Dojo_Group_Member.objects.filter(group_id__in=group_ids).select_related("user").order_by(
            "user__username"):
        members.setdefault(member.group_id, []).append(user_label(member.user))
    users = sorted((row.user for row in rows if row.user_id), key=lambda u: u.username)
    groups = sorted((row.group for row in rows if row.group_id), key=lambda g: g.name)
    return {
        "users": [{"user": user, "label": user_label(user)} for user in users],
        "groups": [{"group": group, "members": members.get(group.pk, [])} for group in groups],
    }
