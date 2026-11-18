"""The asset table on the hierarchy page (Pro's All Assets columns, with row checkboxes)."""
from crum import impersonate
from django.db.models import Count, DateTimeField, F, IntegerField, OuterRef, Q, Subquery, Value
from django.db.models.functions import Coalesce
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Product, Test
from dojo.pro.archived import live, live_q
from dojo.pro.explorer.filtering import Column, apply_conditions
from dojo.pro.explorer.queries import order_expressions
from dojo.pro.hierarchy import queries
from dojo.product_type.queries import get_authorized_product_types
from dojo.test.queries import get_authorized_test_imports

FIELDS = {
    "id": "id",
    "name": "name",
    "parent": "has_parent",
    "children": "has_children",
    "organization": "prod_type_id",
    "business_criticality": "business_criticality",
    "active_findings": "active_findings",
    "last_scanned": "last_scanned__date",
}
ORDERING = {
    "id": ("id", False),
    "name": ("name", False),
    "parent": ("parent_name", True),
    "children": ("child_count", False),
    "organization": ("prod_type__name", False),
    "business_criticality": ("business_criticality", True),
    "active_findings": ("active_findings", False),
    "last_scanned": ("last_scanned", True),
}
DEFAULT_ORDER = "name"
NAME_FIRST = {"name", "parent", "organization", "business_criticality"}


def columns(organizations):
    criticality = tuple((value, label) for value, label in Product.BUSINESS_CRITICALITY_CHOICES)
    return [
        Column("id", _("ID"), sort="id", kind="number"),
        Column("name", _("Asset"), sort="name", kind="text", placeholder=_("Asset name contains"),
               css="min-w-[10rem]"),
        Column("tags", _("Tags"), kind="text", placeholder=_("Tag contains")),
        Column("parent", _("Parent Asset"), sort="parent", kind="bool", filter_label=_("Has Parent Asset")),
        Column("children", _("Child Assets"), sort="children", kind="bool", filter_label=_("Has Child Assets")),
        Column("organization", _("Organization"), sort="organization", kind="multi", options=tuple(organizations)),
        Column("metadata", _("Metadata")),
        Column("business_criticality", _("Business Criticality"), sort="business_criticality", kind="multi",
               options=criticality),
        Column("active_findings", _("Active Findings"), sort="active_findings", kind="number"),
        Column("team_manager", _("Team Manager"), default_hidden=True),
        Column("product_manager", _("Asset Manager"), default_hidden=True),
        Column("technical_contact", _("Technical Contact"), default_hidden=True),
        Column("last_scanned", _("Last Scanned"), sort="last_scanned", kind="date"),
    ]


def organization_options(user):
    with impersonate(user):  # the OSS query reads the user from crum
        orgs = live(get_authorized_product_types(Permissions.Product_Type_View)).order_by("name").values_list("id", "name")
        return [(str(i), name) for i, name in orgs]


def rows(user, *, search="", conditions=(), order=None):
    # Active Findings and Last Scanned read only what the user may see (the counts, the sort and the filter alike),
    # as the roll-ups do: an authorized asset does not imply authorized findings or tests.
    findings = (live(get_authorized_findings(Permissions.Finding_View, user))
                .filter(active=True, test__engagement__product_id=OuterRef("pk")).order_by()
                .values("test__engagement__product_id").annotate(n=Count("id", distinct=True)).values("n")[:1])
    with impersonate(user):  # the OSS query reads the user from crum
        imports = get_authorized_test_imports(Permissions.Test_View).filter(live_q(Test, "test__"))
    last_import = (imports.filter(test__engagement__product_id=OuterRef("pk")).order_by("-created")
                   .values("created")[:1])
    products = (queries.viewable_products(user).order_by()
                .select_related("prod_type", "team_manager", "product_manager", "technical_contact",
                                "platform", "lifecycle", "origin")
                .prefetch_related("tags")
                .annotate(has_parent=queries.visible_parent_exists(user),
                          has_children=queries.visible_child_exists(user),
                          parent_name=queries.parent_name_subquery(user),
                          child_count=queries.child_count_subquery(user),
                          active_findings=Coalesce(Subquery(findings, output_field=IntegerField()), Value(0)),
                          last_scanned=Subquery(last_import, output_field=DateTimeField())))
    if search:
        products = products.filter(Q(name__icontains=search) | Q(prod_type__name__icontains=search))
    tags = next((c for c in conditions if c.field == "tags"), None)
    if tags is not None:
        products = products.filter(id__in=Product.objects.filter(tags__name__icontains=tags.value).values("id"))
    products = apply_conditions(products, [c for c in conditions if c.field != "tags"], FIELDS)
    order, expressions = order_expressions(order, ORDERING, DEFAULT_ORDER, F("id").asc())
    return products.order_by(*expressions), order
