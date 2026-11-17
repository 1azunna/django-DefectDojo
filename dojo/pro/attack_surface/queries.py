"""
Reads behind the attack surface pages, every one scoped to what the user may see.

A Location row is shared by every asset that records the same value, so nothing here reads a Location's own
references directly: counts, statuses and seen dates come from the user's references (OSS
``authorized_finding_references`` / ``authorized_product_references``), tags only when the whole row is the user's
(``readable_tag_match`` / ``mark_tags_readable``), and custom fields only from assets the user can see.

Every list is paginated by its view and runs a fixed number of queries per page, whatever its length. The pages run
under the hierarchy statement timeout (``statement_timeout``), which bounds what no cap can: sorting or filtering
on the per-location counts walks every visible location.
"""
from django.contrib.postgres.aggregates import StringAgg
from django.db.models import Count, F, Max, Min, Q, Value
from django.db.models.functions import TruncMonth
from django.shortcuts import get_object_or_404

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.location.models import Location
from dojo.location.queries import (
    annotate_location_counts_and_status,
    authorized_finding_references,
    authorized_product_references,
    fully_authorized_locations,
    get_authorized_locations,
    mark_tags_readable,
    readable_tag_match,
)
from dojo.models import DojoMeta, Product
from dojo.pro.attack_surface.constants import MAX_FORM_OPTIONS, MAX_MONTHS, SEVERITIES
from dojo.pro.explorer.filtering import apply_conditions
from dojo.pro.explorer.queries import order_expressions
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout  # noqa: F401 -- the pages' bound
from dojo.product.queries import get_authorized_products
from dojo.url.models import URL

# --------------------------------------------------------------------------------------------------
# Locations and URLs lists
# --------------------------------------------------------------------------------------------------

# Public column key -> ORM lookup on the annotated location queryset. Only these can be filtered; ``tags`` goes
# through readable_tag_match (a join on the tag table would repeat rows, and a shared row's tags are not the user's).
LOCATION_FIELDS = {
    "id": "id",
    "url_id": "url__id",
    "type": "location_type",
    "value": "location_value",
    "overall_status": "overall_status",
    "active_findings": "active_findings",
    "total_findings": "total_findings",
    "mitigated_findings": "mitigated_findings",
    "active_assets": "active_products",
    "total_assets": "total_products",
    "created": "created__date",
    "updated": "updated__date",
    "protocol": "url__protocol",
    "host": "url__host",
    "port": "url__port",
    "path": "url__path",
    "query": "url__query",
    "fragment": "url__fragment",
    "user_info": "url__user_info",
}
# Public sort key -> (ORM field, nullable).
LOCATION_ORDERING = {
    "id": ("id", False),
    "url_id": ("url__id", False),
    "type": ("location_type", False),
    "value": ("location_value", False),
    "overall_status": ("overall_status", False),
    "active_findings": ("active_findings", False),
    "total_findings": ("total_findings", False),
    "mitigated_findings": ("mitigated_findings", False),
    "active_assets": ("active_products", False),
    "total_assets": ("total_products", False),
    "created": ("created", False),
    "updated": ("updated", False),
    "protocol": ("url__protocol", False),
    "host": ("url__host", False),
    "port": ("url__port", True),
    "path": ("url__path", False),
    "query": ("url__query", False),
    "fragment": ("url__fragment", False),
    "user_info": ("url__user_info", False),
}
DEFAULT_LOCATION_ORDER = "id"
DEFAULT_URL_ORDER = "url_id"


def visible_locations(user, permission=Permissions.Location_View):
    """Locations the user holds ``permission`` on, as an id filter (no DISTINCT for the annotations to sit behind)."""
    return Location.objects.filter(pk__in=get_authorized_locations(permission, Location.objects.all(), user).values("pk"))


def location_rows(user, *, search="", conditions=(), order=None, urls_only=False):
    """
    The Locations list (or, with ``urls_only``, the URLs list): the user's locations with the counts and overall
    status of their own references. Returns ``(queryset, effective_order)``.
    """
    locations = visible_locations(user)
    if urls_only:
        locations = locations.filter(location_type=URL.LOCATION_TYPE)
    locations = annotate_location_counts_and_status(locations.select_related("url").prefetch_related("tags"),
                                                    user=user)
    if search:
        locations = locations.filter(location_value__icontains=search)
    tags = next((c for c in conditions if c.field == "tags"), None)
    if tags is not None:
        locations = locations.filter(readable_tag_match("pk", user=user, tags__name__icontains=tags.value))
    locations = apply_conditions(locations, [c for c in conditions if c.field != "tags"], LOCATION_FIELDS)
    default = DEFAULT_URL_ORDER if urls_only else DEFAULT_LOCATION_ORDER
    order, expressions = order_expressions(order, LOCATION_ORDERING, default, F("id").asc())
    return locations.order_by(*expressions), order


def decorate_page(user, locations):
    """A page of locations with their readable tags marked (one query for the page, not one per row)."""
    return mark_tags_readable(locations, user=user)


def permitted_location_ids(user, permission, location_ids):
    """The subset of ``location_ids`` the user holds ``permission`` on (one query; none for staff-only actions)."""
    if not location_ids:
        return set()
    return set(get_authorized_locations(permission, Location.objects.filter(id__in=location_ids), user)
               .values_list("id", flat=True))


def can_add_locations(user):
    """Whether the user may record a location on any asset (the New URL and New Location buttons)."""
    return get_authorized_products(Permissions.Location_Add, user).exists()


# --------------------------------------------------------------------------------------------------
# Location detail
# --------------------------------------------------------------------------------------------------

def location_or_404(user, location_id, permission=Permissions.Location_View):
    """The location with the user's counts and overall status; 404 unless the user holds ``permission`` on it."""
    return get_object_or_404(
        annotate_location_counts_and_status(visible_locations(user, permission).select_related("url"), user=user),
        pk=location_id,
    )


def seen_dates(user, location):
    """
    First and last seen: the earliest creation and latest update among the user's own asset and finding references
    to ``location`` (two aggregates). ``None`` when the user has none: the row's own timestamps are global (another
    asset may have recorded it), so they are never shown in their place.
    """
    spans = [references.filter(location=location).aggregate(first=Min("created"), last=Max("updated"))
             for references in (authorized_product_references(user), authorized_finding_references(user))]
    firsts = [span["first"] for span in spans if span["first"]]
    lasts = [span["last"] for span in spans if span["last"]]
    return (min(firsts) if firsts else None), (max(lasts) if lasts else None)


# Assets table ("Referenced By").
ASSET_FIELDS = {
    "asset": "product__name",
    "status": "status",
    "relationship": "relationship",
    "created": "created__date",
    "updated": "updated__date",
}
ASSET_ORDERING = {
    "asset": ("product__name", False),
    "status": ("status", False),
    "relationship": ("relationship", False),
    "created": ("created", False),
    "updated": ("updated", False),
}
DEFAULT_ASSET_ORDER = "asset"


def asset_reference_rows(user, location, *, search="", conditions=(), order=None):
    """The user's asset references to ``location``. Returns ``(queryset, effective_order)``."""
    references = authorized_product_references(user).filter(location=location).select_related("product")
    if search:
        references = references.filter(product__name__icontains=search)
    references = apply_conditions(references, conditions, {**ASSET_FIELDS, "asset": "product__name"})
    order, expressions = order_expressions(order, ASSET_ORDERING, DEFAULT_ASSET_ORDER, F("id").asc())
    return references.order_by(*expressions), order


# Affected Open Findings table.
FINDING_FIELDS = {
    "severity": "severity",
    "risk": "pro_priority__risk",
    "finding": "title",
    "product": "test__engagement__product_id",
}
FINDING_ORDERING = {
    "severity": ("numerical_severity", False),
    "risk": ("pro_priority__risk_score", True),
    "finding": ("title", False),
    "product": ("test__engagement__product__name", False),
    "sla": ("sla_expiration_date", True),
}
DEFAULT_FINDING_ORDER = "-severity"


def open_findings(user, location):
    """The user's active findings with a reference to ``location`` (an id filter: one finding, one row)."""
    return get_authorized_findings(Permissions.Finding_View, user=user).filter(
        active=True,
        id__in=authorized_finding_references(user).filter(location=location).values("finding_id"),
    )


def open_finding_rows(user, location, *, search="", conditions=(), order=None):
    """The Affected Open Findings table. Returns ``(queryset, effective_order)``."""
    findings = open_findings(user, location).select_related("test__engagement__product")
    if search:
        findings = findings.filter(title__icontains=search)
    findings = apply_conditions(findings, conditions, FINDING_FIELDS)
    order, expressions = order_expressions(order, FINDING_ORDERING, DEFAULT_FINDING_ORDER, F("id").desc())
    return findings.order_by(*expressions), order


def finding_asset_options(user, location):
    """The ASSET filter's choices: the assets of the user's open findings at ``location``."""
    return list(Product.objects.filter(id__in=open_findings(user, location).values("test__engagement__product_id"))
                .order_by("name").values_list("id", "name"))


def permitted_finding_ids(user, permission, finding_ids):
    """The subset of ``finding_ids`` the user holds ``permission`` on (one query)."""
    if not finding_ids:
        return set()
    return set(get_authorized_findings(permission, user=user).filter(id__in=finding_ids)
               .values_list("id", flat=True))


def severity_breakdown(user, location):
    """Open Findings Severity Breakdown: the user's open findings at ``location`` per severity (one GROUP BY)."""
    counts = dict(open_findings(user, location).order_by().values_list("severity").annotate(n=Count("id")))
    rows = [{"severity": severity, "count": counts.get(severity, 0)} for severity in SEVERITIES]
    return {"total": sum(row["count"] for row in rows), "rows": rows}


def open_monthly(user, location):
    """
    Open Findings Monthly: the user's open findings at ``location`` per month of their date and severity, for the
    MAX_MONTHS most recent months that have any (one GROUP BY). Months without findings are left out, as in Pro.
    """
    rows = (open_findings(user, location).order_by()
            .annotate(month=TruncMonth("date")).values("month", "severity").annotate(n=Count("id")))
    months = {}
    for row in rows:
        if row["month"] is None:
            continue
        months.setdefault(row["month"], dict.fromkeys(SEVERITIES, 0))[row["severity"]] = row["n"]
    recent = sorted(months)[-MAX_MONTHS:]
    return {
        "labels": [month.isoformat() for month in recent],
        "series": {severity: [months[month].get(severity, 0) for month in recent] for severity in SEVERITIES},
    }


# Custom fields shown at most on one location (Pro's card has no pager).
MAX_CUSTOM_FIELDS = 100


def custom_fields(user, location):
    """
    The location's custom fields the user may read: those tied to an asset the user can see, plus the unscoped ones
    when every reference of the row is the user's (``fully_authorized_locations``). At most MAX_CUSTOM_FIELDS.
    """
    products = get_authorized_products(Permissions.Product_View, user)
    readable = Q(location_product__in=products)
    if fully_authorized_locations(user).filter(pk=location.pk).exists():
        readable |= Q(location_product__isnull=True)
    return list(DojoMeta.objects.filter(readable, location=location).select_related("location_product")
                .order_by("name", "id")[:MAX_CUSTOM_FIELDS])


# --------------------------------------------------------------------------------------------------
# URL form
# --------------------------------------------------------------------------------------------------

def addable_products(user):
    """Assets the user may record a URL on (OSS add_endpoint_to_product checks Add on the asset)."""
    return get_authorized_products(Permissions.Location_Add, user)


def editable_products(user):
    """Assets whose references to a URL the user may change (OSS edit_endpoint checks Location_Edit)."""
    return get_authorized_products(Permissions.Location_Edit, user)


def editable_findings(user):
    """Findings the user may tie a URL to or untie it from."""
    return get_authorized_findings(Permissions.Finding_Edit, user=user)


def finding_label(finding):
    """Pro's finding label: "<vulnerability id> | <title>", or the title when the finding has no identifier."""
    prefix = finding.cve or finding.vuln_id_from_tool
    return f"{prefix} | {finding.title}" if prefix else finding.title


def product_options(user, choosable, selected=()):
    """
    The Assets multi-select: up to MAX_FORM_OPTIONS assets the user may add to, plus the chosen ones that are in
    ``choosable`` (the form field's queryset, scoped to the user). A chosen id outside it, such as one posted back
    from another asset, is dropped: rendered nowhere. Returns ``(options, selected ids kept)``.
    """
    options = list(addable_products(user).order_by("name", "id").values_list("id", "name")[:MAX_FORM_OPTIONS])
    known = {pid for pid, _name in options}
    missing = [pid for pid in selected if pid not in known]
    if missing:
        options += list(choosable.filter(id__in=missing).order_by("name").values_list("id", "name"))
    kept = {pid for pid, _name in options} & set(selected)
    return options, kept


def finding_options(user, choosable, selected=()):
    """
    The Findings multi-select: the MAX_FORM_OPTIONS newest findings the user may edit, plus the chosen ones that are
    in ``choosable`` (the form field's queryset, scoped to the user); any other chosen id is dropped. Returns
    ``(options, selected ids kept)``.
    """
    fields = ("id", "title", "cve", "vuln_id_from_tool")
    findings = list(editable_findings(user).order_by("-id").only(*fields)[:MAX_FORM_OPTIONS])
    known = {finding.id for finding in findings}
    missing = [fid for fid in selected if fid not in known]
    if missing:
        findings += list(choosable.filter(id__in=missing).order_by("-id").only(*fields))
    kept = {finding.id for finding in findings} & set(selected)
    return [(finding.id, finding_label(finding)) for finding in findings], kept


def url_or_404(user, url_id, permission=Permissions.Location_Edit):
    """A URL whose location the user holds ``permission`` on; 404 otherwise."""
    return get_object_or_404(URL.objects.select_related("location").filter(location__in=visible_locations(user, permission)),
                             pk=url_id)


def current_associations(user, location):
    """The asset and finding ids of the user's own references to ``location`` (the edit form's initial choices)."""
    product_ids = list(authorized_product_references(user).filter(location=location)
                       .order_by("product__name").values_list("product_id", flat=True))
    finding_ids = list(authorized_finding_references(user).filter(location=location).order_by("-finding_id")
                       .values_list("finding_id", flat=True).distinct())
    return product_ids, finding_ids


# --------------------------------------------------------------------------------------------------
# Components
# --------------------------------------------------------------------------------------------------

COMPONENT_FIELDS = {
    "component": "component_name",
    "version": "component_version",
    "active": "active",
    "duplicate": "duplicate",
    "total": "total",
}
COMPONENT_ORDERING = {
    "component": ("component_name", True),
    "version": ("component_version", False),
    "active": ("active", False),
    "duplicate": ("duplicate", False),
    "total": ("total", False),
}
DEFAULT_COMPONENT_ORDER = "-total"


def component_rows(user, *, search="", conditions=(), order=None):
    """
    All Components: the user's findings grouped by component name, with every version they report and the active,
    duplicate and total counts (one GROUP BY; filters on the aggregates become HAVING). Returns
    ``(values queryset, effective_order)``.
    """
    rows = (get_authorized_findings(Permissions.Finding_View, user=user).order_by()
            .values("component_name")
            .annotate(component_version=StringAgg("component_version", delimiter=", ", distinct=True,
                                                  default=Value("")),
                      total=Count("id"),
                      active=Count("id", filter=Q(active=True)),
                      duplicate=Count("id", filter=Q(duplicate=True))))
    if search:
        rows = rows.filter(Q(component_name__icontains=search) | Q(component_version__icontains=search))
    rows = apply_conditions(rows, conditions, COMPONENT_FIELDS)
    order, expressions = order_expressions(order, COMPONENT_ORDERING, DEFAULT_COMPONENT_ORDER,
                                           F("component_name").asc(nulls_first=True))
    return rows.order_by(*expressions), order
