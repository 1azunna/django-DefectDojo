"""
Access Administration, read-only (PRO-FEATURE-MAP.md P4 4.4; owner answer Q7): what a user can reach under OSS
authorization, and why, for the user Access page and the Permission Audit. Nothing here writes.

What OSS 3.5 enforces (dojo/authorization/authorization.py and query_registrations.py), and so all this shows:

* a superuser reaches every object and action;
* a staff user reaches every Organization and Asset and every action but the superuser-only ones;
* any other user reaches the Organizations (Product_Type) and Assets (Product) whose ``authorized_users`` list them,
  an Organization membership reaching every Asset in it; membership allows view, edit, add and import, delete needs
  staff;
* configuration permissions are the user's Django permissions, their own and their Django groups' (Django refuses
  them to an inactive account); superusers and staff hold every one.

OSS 3.5 has no roles, global roles or groups (RBAC was released to Pro, dojo/db_migrations/0268), so the Role
column, Global Roles and the Groups table are shown as unavailable rather than invented.

Rows come from the OSS functions themselves: the Organizations and Assets ``get_authorized_*`` returns for the user,
split by how each is reached (Direct: the user is on its own ``authorized_users``; Organization: the user is on its
Organization's). For a superuser or staff user they reach everything, and the tables list their explicit grants.

Who may look (Pro's documented rule, docs admin/user_management/pro__permission_audit): every user may open their
own Access page; superusers and users with permission to view users (OSS ``auth.view_user``, which staff hold) may
open anyone's and the Permission Audit; anyone else gets 404. Every row and every number is limited to what the
viewer can reach: an Organization or Asset outside the viewer's own access is never named or counted (Pro tallies
them as "And N more you cannot see"; the fork shows no count, only a note that the view is limited), and the No
Access flag, which only the user's whole access could decide, is not shown to such a viewer.

RBAC mode (``DD_PRO_RBAC_ENABLED``, dojo/pro/rbac): roles replace ``authorized_users`` as the source of access, so the
membership tables are read instead (``_reached``): an Organization or Asset is reached Directly through a direct or a
group membership on it, and through its Organization by one on the Organization; ``authorized_users`` is only a mirror
there. ``reaches_everything`` already follows the RBAC global roles (the shadow replaces the OSS function), staff no
longer reach everything (they hold a global role instead), and the audit's "All" ordering follows the same rule. The
Role column, Via Group and Global Roles wait for RBAC slice R5.

Archived Organizations and Assets are shown, marked Archived: OSS authorization still grants access to them (its
lists show them), so hiding them would under-report what a user can reach. This departs from the Pro-page Archive
rule (dojo/pro/archived.py) on purpose.
"""
from dataclasses import dataclass, field
from datetime import timedelta

from django.contrib.auth.models import Permission
from django.db.models import (
    BooleanField,
    Case,
    CharField,
    Count,
    Exists,
    ExpressionWrapper,
    F,
    Func,
    IntegerField,
    OuterRef,
    Q,
    Subquery,
    Value,
    When,
)
from django.db.models.functions import Cast
from django.utils import timezone

from dojo.authorization.authorization import user_has_configuration_permission, user_has_global_permission
from dojo.authorization.query_filters import get_auth_filter
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.archived import live_q
from dojo.pro.rbac import mode as rbac_mode
from dojo.product.queries import get_authorized_products

VIA_DIRECT = "direct"
VIA_ORGANIZATION = "organization"
ASSET_VIAS = (VIA_DIRECT, VIA_ORGANIZATION)
# Pro's Inactive flag: no sign-in for 90 days, or never
INACTIVE_AFTER = timedelta(days=90)
PAGE_SIZE = 25
# Configuration permissions listed on the Access page; the count is always exact
MAX_PERMISSIONS_LISTED = 200

ELEVATED = "elevated"
NO_ACCESS = "no_access"
INACTIVE = "inactive"


def can_audit(viewer) -> bool:
    """Superusers and users with permission to view users (OSS ``auth.view_user``; staff hold it)."""
    if not viewer or not viewer.is_authenticated:
        return False
    return user_has_configuration_permission(viewer, "auth.view_user")


def can_view(viewer, target_id) -> bool:
    """A user's own Access page, or anyone's for an auditor."""
    if not viewer or not viewer.is_authenticated:
        return False
    return viewer.pk == target_id or can_audit(viewer)


def authorized_products(user):
    """The Assets OSS authorization lets ``user`` view (the function every OSS list uses)."""
    return get_authorized_products(Permissions.Product_View, user=user)


def authorized_organizations(user):
    """The Organizations OSS authorization lets ``user`` view (the registered OSS product-type filter)."""
    return get_auth_filter("product_type.get_authorized_product_types")(Permissions.Product_Type_View, user=user)


def reaches_everything(user) -> bool:
    """Whether OSS lets ``user`` view every Organization and Asset whatever their memberships (superuser or staff)."""
    return user_has_global_permission(user, Permissions.Product_View)


def is_limited(viewer, target) -> bool:
    """Whether ``viewer`` sees only part of ``target``'s access: another user's page, viewed without reaching everything."""
    return viewer.pk != target.pk and not reaches_everything(viewer)


def is_inactive(last_login, now=None) -> bool:
    return last_login is None or last_login < (now or timezone.now()) - INACTIVE_AFTER


def _ids(queryset):
    return queryset.order_by().values("id")


def _reached(member, prefix=""):
    """
    A Q on Organizations or Assets (``prefix`` "prod_type__" for an Asset's Organization) that ``member`` is a member
    of: ``authorized_users`` under OSS authorization; a direct or group membership in RBAC mode. ``member`` may be an
    ``OuterRef``. A row joins once per matching membership, so callers count distinct ids or filter by ``id__in``.
    """
    if not rbac_mode.enabled():
        return Q(**{f"{prefix}authorized_users": member})
    return (Q(**{f"{prefix}pro_rbac_members__user": member})
            | Q(**{f"{prefix}pro_rbac_groups__group__members__user": member}))


def _member_of(model, member, prefix=""):
    """``_reached`` as a filter with no duplicate rows (``member`` must not be an ``OuterRef``)."""
    if not rbac_mode.enabled():
        return Q(**{f"{prefix}authorized_users": member})
    return Q(id__in=model.objects.filter(_reached(member, prefix)).values("id"))


_ARCHIVED_PRODUCT = ExpressionWrapper(~live_q(Product), output_field=BooleanField())
_ARCHIVED_ORGANIZATION = ExpressionWrapper(~live_q(Product_Type), output_field=BooleanField())


def _asset_branches(target):
    """The target's Assets as OSS authorizes them, one queryset per way they are reached."""
    base = authorized_products(target).order_by()
    return {VIA_DIRECT: base.filter(_member_of(Product, target)),
            VIA_ORGANIZATION: base.filter(_member_of(Product, target, "prod_type__"))}


def _organizations(target):
    return authorized_organizations(target).order_by().filter(_member_of(Product_Type, target))


@dataclass
class Table:
    rows: list
    count: int  # rows matching the search and Via filter that the viewer can see
    total: int  # distinct Organizations or Assets the viewer can see, unfiltered
    page: int = 1
    num_pages: int = 1
    vias: dict = field(default_factory=dict)  # visible rows per Via, unfiltered

    @property
    def start(self):
        return (self.page - 1) * PAGE_SIZE + 1 if self.count else 0

    @property
    def end(self):
        return (self.page - 1) * PAGE_SIZE + len(self.rows)


def _page_number(page, count):
    num_pages = max(1, -(-count // PAGE_SIZE))
    try:
        page = int(page)
    except (TypeError, ValueError):
        page = 1
    return min(max(page, 1), num_pages), num_pages


def organization_table(target, viewer, *, query="", page=1):
    """The target's Organizations that the viewer can see; nothing is counted outside them."""
    visible = _organizations(target).filter(id__in=_ids(authorized_organizations(viewer)))
    total = visible.count()
    if query:
        visible = visible.filter(name__icontains=query)
    count = visible.count() if query else total
    page, num_pages = _page_number(page, count)
    start = (page - 1) * PAGE_SIZE
    listed = list(visible.annotate(archived=_ARCHIVED_ORGANIZATION).order_by("name", "id")
                  .values("id", "name", "archived")[start:start + PAGE_SIZE])
    for row in listed:
        row["via"] = VIA_DIRECT
    return Table(rows=listed, count=count, total=total, page=page, num_pages=num_pages,
                 vias={VIA_DIRECT: total} if total else {})


def asset_table(target, viewer, *, query="", via="", page=1):
    """
    One row per Asset and way it is reached (an Asset reached directly and through its Organization is listed
    twice, as on Pro); ``total`` counts each Asset once. Only Assets the viewer can see are listed or counted, and an
    Organization named in Via that the viewer cannot see is not named.
    """
    branches = _asset_branches(target)
    visible_ids = _ids(authorized_products(viewer))
    vias, parts = {}, []
    for name, rows in branches.items():
        visible = rows.filter(id__in=visible_ids)
        reached = visible.count()
        if reached:
            vias[name] = reached
        if via and via != name:
            continue
        if query:
            visible = visible.filter(name__icontains=query)
        if name == VIA_DIRECT:
            # A bare NULL would be typed text in the UNION's first branch
            visible = visible.annotate(via=Value(VIA_DIRECT, CharField()), via_id=Cast(Value(None), IntegerField()),
                                       via_name=Value("", CharField()))
        else:
            visible = visible.annotate(via=Value(VIA_ORGANIZATION, CharField()), via_id=F("prod_type_id"),
                                       via_name=F("prod_type__name"))
        parts.append(visible.annotate(archived=_ARCHIVED_PRODUCT)
                     .values("id", "name", "via", "via_id", "via_name", "archived"))
    total = authorized_products(target).order_by().filter(
        _reached(target) | _reached(target, "prod_type__"), id__in=visible_ids,
    ).aggregate(n=Count("id", distinct=True))["n"]
    if not parts:
        return Table(rows=[], count=0, total=total, vias=vias)
    combined = parts[0].union(*parts[1:], all=True) if len(parts) > 1 else parts[0]
    count = sum(vias.values()) if not query and not via else combined.count()
    page, num_pages = _page_number(page, count)
    start = (page - 1) * PAGE_SIZE
    listed = list(combined.order_by("name", "id", "via")[start:start + PAGE_SIZE])
    via_ids = {row["via_id"] for row in listed if row["via_id"]}
    named = set(_ids(authorized_organizations(viewer)).filter(id__in=via_ids).values_list("id", flat=True)) \
        if via_ids else set()
    for row in listed:
        if row["via"] == VIA_ORGANIZATION and row["via_id"] not in named:
            row["via_id"], row["via_name"] = None, ""
    return Table(rows=listed, count=count, total=total, page=page, num_pages=num_pages, vias=vias)


def configuration_permissions(target):
    """
    ``(rows, count)``: the Django permissions OSS's configuration checks consult for ``target``, each with where it
    comes from (Direct, or a named Django group); ``None`` rows for superusers and staff, who hold every one.
    """
    if target.is_superuser or target.is_staff:
        return None, None
    direct = Permission.objects.filter(user=target).annotate(via=Value(VIA_DIRECT, CharField()),
                                                             via_name=Value("", CharField()))
    grouped = Permission.objects.filter(group__user=target).annotate(via=Value("group", CharField()),
                                                                     via_name=F("group__name"))
    columns = ("id", "content_type__app_label", "codename", "name", "via", "via_name")
    rows = direct.values(*columns).union(grouped.values(*columns), all=True)
    count = Permission.objects.filter(Q(user=target) | Q(group__user=target)).distinct().count()
    return list(rows.order_by("content_type__app_label", "codename", "via")[:MAX_PERMISSIONS_LISTED]), count


@dataclass
class Summary:
    target: Dojo_User
    superuser: bool
    staff: bool
    reaches_everything: bool
    service_user: bool
    flags: list
    permissions: list | None
    permission_count: int | None


def summary(target, *, limited=False):
    """
    The Access Summary. ``limited`` (``is_limited``): the viewer sees only part of the target's access, so the No
    Access flag, which needs all of it, is neither computed nor shown.
    """
    from dojo.pro.identity.service_users import is_service_user  # noqa: PLC0415 -- lazy import, avoids circular dependency

    everything = reaches_everything(target)
    permissions, permission_count = configuration_permissions(target)
    flags = []
    if target.is_superuser or target.is_staff or permission_count:
        flags.append(ELEVATED)
    if not limited and not (everything or _organizations(target).exists() or authorized_products(target).exists()):
        flags.append(NO_ACCESS)
    if is_inactive(target.last_login):
        flags.append(INACTIVE)
    return Summary(target=target, superuser=target.is_superuser, staff=target.is_staff, reaches_everything=everything,
                   service_user=is_service_user(target), flags=flags, permissions=permissions,
                   permission_count=permission_count)


# Permission Audit -------------------------------------------------------------------------------------------------

AUDIT_STATUSES = ("active", "disabled", "all")
AUDIT_ORDERING = {"username": "username", "organizations": "audit_organizations", "assets": "audit_assets",
                  "configuration": "audit_configuration", "last_login": "last_login"}


class _CountDistinct(Func):
    function = "COUNT"
    template = "COUNT(DISTINCT %(expressions)s)"
    output_field = IntegerField()


def _count(queryset):
    """A correlated subquery counting ``queryset``'s distinct ids (0 for none)."""
    return Subquery(queryset.order_by().values(n=_CountDistinct("id")), output_field=IntegerField())


def audit_users(viewer, *, status="active", query=""):
    """
    The users on the Permission Audit, each annotated with what ``viewer`` may see of their access: Organization and
    Asset counts limited to the viewer's own access, the configuration permission count, and, only for a viewer who
    reaches everything, whether they have any access at all (the No Access flag). Every count is a subquery, so a
    page costs the same whatever its users hold. The Asset count uses OSS's authorized-products condition (direct or
    through the Organization), checked against ``authorized_products`` by the parity tests. ``audit_everything``
    (superuser or staff, OSS's unrestricted users) only orders the rows; what a row shows comes from
    ``reaches_everything``, and the tests check the two agree.
    """
    from dojo.pro.identity.models import ServiceUser  # noqa: PLC0415 -- lazy import, avoids circular dependency

    users = Dojo_User.objects.all()
    if status == "active":
        users = users.filter(is_active=True)
    elif status == "disabled":
        users = users.filter(is_active=False)
    if query:
        users = users.filter(Q(username__icontains=query) | Q(first_name__icontains=query)
                             | Q(last_name__icontains=query) | Q(email__icontains=query))
    visible_products = _ids(authorized_products(viewer))
    visible_organizations = _ids(authorized_organizations(viewer))
    member = OuterRef("pk")
    reached = _reached(member) | _reached(member, "prod_type__")
    users = users.annotate(
        audit_organizations=_count(Product_Type.objects.filter(_reached(member), id__in=visible_organizations)),
        audit_assets=_count(Product.objects.filter(reached, id__in=visible_products)),
        audit_configuration=_count(Permission.objects.filter(Q(user=member) | Q(group__user=member))),
        audit_service_user=Exists(ServiceUser.objects.filter(user=member)),
        audit_everything=ExpressionWrapper(_everything_q(), output_field=BooleanField()),
    )
    if reaches_everything(viewer):
        users = users.annotate(
            audit_organization_member=Exists(Product_Type.objects.filter(_reached(member))),
            audit_asset_member=Exists(Product.objects.filter(_reached(member))),
        )
    return users


def _everything_q():
    """
    Users ``reaches_everything`` is true for, as a Q on users: superusers and staff under OSS authorization; in RBAC
    mode superusers and holders (directly or through a group) of a global role granting Asset view.
    """
    if not rbac_mode.enabled():
        return Q(is_superuser=True) | Q(is_staff=True)
    from dojo.pro.rbac.models import Dojo_Group_Member, Global_Role  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.rbac.resolver import rbac_role_map  # noqa: PLC0415 -- lazy import, app registry

    roles = rbac_role_map().roles_with(Permissions.Product_View, as_global=True)
    groups = Global_Role.objects.filter(group__isnull=False, role__in=roles).values("group_id")
    return (Q(is_superuser=True)
            | Q(id__in=Global_Role.objects.filter(user__isnull=False, role__in=roles).values("user_id"))
            | Q(id__in=Dojo_Group_Member.objects.filter(group_id__in=groups).values("user_id")))


# Columns showing "All" for superusers and staff: those rows sort as one group, by username
AUDIT_ALL_COLUMNS = ("organizations", "assets", "configuration")


def audit_order(users, order):
    """
    ``users`` sorted by the audit column ``order`` (``-`` for descending). On a column that shows "All" for superusers
    and staff, those rows come first descending and last ascending, by username, rather than by their explicit grants.
    """
    name = order.lstrip("-")
    descending = order.startswith("-")
    key = AUDIT_ORDERING.get(name, "username")
    if name not in AUDIT_ALL_COLUMNS:
        column = F(key).desc(nulls_last=True) if descending else F(key).asc(nulls_last=True)
        return users.order_by(column, "username", "id")
    value = Case(When(audit_everything=True, then=None), default=F(key), output_field=IntegerField())
    users = users.annotate(audit_sort=value)
    if descending:
        return users.order_by(F("audit_everything").desc(), F("audit_sort").desc(nulls_last=True), "username", "id")
    return users.order_by(F("audit_everything").asc(), F("audit_sort").asc(nulls_last=True), "username", "id")


def audit_flags(user, now=None):
    """Pro's flags for one ``audit_users`` row (no query); No Access only when the viewer reaches everything."""
    everything = reaches_everything(user)
    flags = []
    if user.is_superuser or user.is_staff or user.audit_configuration:
        flags.append(ELEVATED)
    if hasattr(user, "audit_asset_member") and not everything and not user.audit_organization_member \
            and not user.audit_asset_member:
        flags.append(NO_ACCESS)
    if is_inactive(user.last_login, now):
        flags.append(INACTIVE)
    return flags
