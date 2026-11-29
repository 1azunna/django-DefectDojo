"""
Reads behind the attack surface pages, every one scoped to what the user may see.

A Location row is shared by every asset that records the same value, so nothing here reads a Location's own
references directly: counts, statuses and seen dates come from the user's references (OSS
``authorized_finding_references`` / ``authorized_product_references``), tags only when the whole row is the user's
(``readable_tag_match`` / ``mark_tags_readable``), and custom fields only from assets the user can see.

Dependencies and Source Code are read from the user's findings (component name and version; file path and line),
the Dependencies list merged with the Pro ``Dependency`` records of the user's Organizations (one record per
Organization and package; see its section below). Container Images are the Pro ``ContainerImage`` records whose Runs
In assets the user may view (see their section below), and Certificates the ``Certificate`` records the same way.
Domains and IP Addresses are the hosts of the user's URL locations, Cloud Resources the Google Cloud projects the
Google connectors mapped to the user's assets and the cloud resources connectors reported for them, and the AI Inventory the user's findings on a catalog AI package (each
in its section below).

Every list is paginated by its view and runs a fixed number of queries per page, whatever its length. The pages run
under the hierarchy statement timeout (``statement_timeout``), which bounds what no cap can: sorting or filtering
on the per-location counts walks every visible location, and the dependency and code aggregates every visible
finding.
"""
import json

from django.contrib.postgres.aggregates import ArrayAgg, StringAgg
from django.core.exceptions import EmptyResultSet
from django.db import connection
from django.db.models import (
    Case,
    CharField,
    Count,
    Exists,
    F,
    Func,
    IntegerField,
    Max,
    Min,
    OuterRef,
    Q,
    Subquery,
    Value,
    When,
)
from django.db.models.fields.json import KeyTextTransform
from django.db.models.functions import Coalesce, Concat, Lower, NullIf, Trim, TruncMonth
from django.http import Http404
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
from dojo.location.status import FindingLocationStatus, ProductLocationStatus
from dojo.models import DojoMeta, Finding, Product, Product_Type
from dojo.pro.archived import live
from dojo.pro.attack_surface import ai
from dojo.pro.attack_surface.constants import MAX_FORM_OPTIONS, MAX_MONTHS, SEVERITIES, SUPPORT_LEVEL_NOT_SET
from dojo.pro.attack_surface.models import (
    AIComponentVerdict,
    Certificate,
    CertificateAsset,
    CertificateFinding,
    ContainerImage,
    ContainerImageAsset,
    ContainerImageFinding,
    Dependency,
    DependencyAsset,
    DependencyFinding,
)
from dojo.pro.attack_surface.purl import GENERIC, finding_component_name
from dojo.pro.connectors.constants import LocationStatus, RecordKind, RecordState
from dojo.pro.connectors.models import ConnectorLocation, UpstreamRecord, UpstreamRecordTest
from dojo.pro.explorer.constants import NUMERICAL_SEVERITY
from dojo.pro.explorer.filtering import Condition, apply_conditions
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
    return live(get_authorized_products(Permissions.Location_Add, user)).exists()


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
    return live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(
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
    return set(live(get_authorized_findings(permission, user=user)).filter(id__in=finding_ids)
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
    products = live(get_authorized_products(Permissions.Product_View, user))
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
    return live(get_authorized_products(Permissions.Location_Add, user))


def editable_products(user):
    """Assets whose references to a URL the user may change (OSS edit_endpoint checks Location_Edit)."""
    return live(get_authorized_products(Permissions.Location_Edit, user))


def editable_findings(user):
    """Findings the user may tie a URL to or untie it from."""
    return live(get_authorized_findings(Permissions.Finding_Edit, user=user))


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
    rows = (live(get_authorized_findings(Permissions.Finding_View, user=user)).order_by()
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


# --------------------------------------------------------------------------------------------------
# Dependencies (hybrid: derived from findings, merged with the Organization's Dependency records)
# --------------------------------------------------------------------------------------------------
# One row per (Organization, package identity), the identity being the six pURL parts, from four sources:
#   - the user's findings with a component: pkg:generic/<component_name>@<component_version> in the finding's own
#     Organization (nothing is stored for it);
#   - Dependency records' ties to the user's findings and to assets the user may view, in the record's Organization;
#   - every Dependency record of an Organization the user reaches (an asset there the user may view), tied or not;
#     superusers reach every record.
# A record with a derived identity in the same Organization is that row, never a second one; the same package in two
# Organizations is two rows. Every count comes from the user's findings and assets only (get_authorized_findings /
# get_authorized_products), and a record is only ever joined within its own Organization, so another Organization's
# findings, records or ties never add to, hide or change a row (Pro keeps one global record per pURL: see models).
#
# The aggregate runs in the database (one GROUP BY over a UNION ALL); filters, sort and pagination apply to its
# output, so a page costs a count and a page query whatever the number of findings, under the statement timeout.

DEPENDENCIES = Dependency._meta.db_table
ASSET_TIES = DependencyAsset._meta.db_table
FINDING_TIES = DependencyFinding._meta.db_table
ORGANIZATIONS = Product_Type._meta.db_table
FOUND_NONE = ("SELECT NULL::integer, NULL::boolean, NULL::varchar, NULL::integer, NULL::integer, NULL::varchar, "
              "NULL::varchar WHERE false")
VISIBLE_NONE = "SELECT NULL::integer, NULL::integer WHERE false"
KEY_SEPARATOR = "\x1f"
SEVERITY_SQL = ("CASE worst " + " ".join(f"WHEN '{code}' THEN '{name}'" for name, code in NUMERICAL_SEVERITY.items())
                + " END")
PURL_SQL = ("'pkg:' || p_type || '/' || CASE WHEN p_ns <> '' THEN p_ns || '/' ELSE '' END || p_name"
            " || CASE WHEN p_version <> '' THEN '@' || p_version ELSE '' END"
            " || CASE WHEN p_qualifiers <> '' THEN '?' || p_qualifiers ELSE '' END"
            " || CASE WHEN p_subpath <> '' THEN '#' || p_subpath ELSE '' END")
ROW_KEY_SQL = ("p_org::text || chr(31) || p_type || chr(31) || p_ns || chr(31) || p_name || chr(31) || p_version"
               " || chr(31) || p_qualifiers || chr(31) || p_subpath")

# Public column key -> SQL over the merged rows. Only these can be filtered or sorted.
DEPENDENCY_FIELDS = {
    "id": "dependency_id",
    "dependency": "purl",
    "organization": "organization_name",
    "package_type": "p_type",
    "namespace": "p_ns",
    "name": "p_name",
    "version": "p_version",
    "overall_status": "overall_status",
    "active_findings": "active_findings",
    "total_findings": "total_findings",
    "mitigated_findings": "mitigated_findings",
    "active_assets": "active_assets",
    "total_assets": "total_assets",
    "supplier": "supplier_name",
    "author": "author",
    "support_level": f"COALESCE(NULLIF(support_level, ''), '{SUPPORT_LEVEL_NOT_SET}')",
    "end_of_support": "end_of_support_date",
    "severity": SEVERITY_SQL,
    "created": "created::date",
    "updated": "updated::date",
}
DEPENDENCY_ORDERING = {**{key: sql for key, sql in DEPENDENCY_FIELDS.items() if key != "severity"},
                       "support_level": "support_level", "severity": "worst", "created": "created",
                       "updated": "updated"}
DEFAULT_DEPENDENCY_ORDER = "name"
DEPENDENCY_TIEBREAK = ("p_name ASC, p_version ASC, p_type ASC, p_ns ASC, p_qualifiers ASC, p_subpath ASC, "
                       "organization_name ASC, p_org ASC")
SQL_OPERATORS = {"eq": "=", "on": "=", "is": "=", "gt": ">", "after": ">", "gte": ">=", "lt": "<", "before": "<",
                 "lte": "<="}


def _sql(queryset, empty):
    """``queryset`` as SQL and parameters; ``empty`` (no rows, same columns) when it is none()."""
    try:
        return queryset.query.sql_with_params()
    except EmptyResultSet:
        return empty, ()


def _like(value):
    return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _condition_sql(expression, condition):
    op, value = condition.op, condition.value
    if op == "contains":
        return f"{expression} ILIKE %s", [_like(value)]
    if op == "ne":
        return f"{expression} IS DISTINCT FROM %s", [value]
    if op == "in":
        return f"{expression} = ANY(%s)", [list(value)]
    if op == "not_in":
        return f"({expression} IS NULL OR NOT ({expression} = ANY(%s)))", [list(value)]
    operator = SQL_OPERATORS.get(op)
    if operator is None:
        msg = f"Unsupported filter operator: {op!r}"
        raise ValueError(msg)
    return f"{expression} {operator} %s", [value]


def row_key(organization_id, identity):
    """A merged row's key: its Organization and six pURL parts, as the one string the row selection posts back."""
    return KEY_SEPARATOR.join((str(organization_id), *identity))


class DependencyRows:

    """
    The merged Dependencies rows for one user, filtered and sorted, as Paginator wants them: ``count()`` and slices
    run one statement each (LIMIT/OFFSET); nothing is materialised beyond the page.
    """

    def __init__(self, user, *, search="", conditions=(), order=None, keys=None):
        self.user = user
        found_sql, found_params = _sql(
            live(get_authorized_findings(Permissions.Finding_View, user=user)).order_by().values_list(
                "id", "active", "numerical_severity", "test__engagement__product_id",
                "test__engagement__product__prod_type_id", "component_name", "component_version"),
            FOUND_NONE)
        visible_sql, visible_params = _sql(
            live(get_authorized_products(Permissions.Location_View, user)).order_by().values_list("id", "prod_type_id"),
            VISIBLE_NONE)
        reached = "TRUE" if user.is_superuser else "d.organization_id IN (SELECT org FROM visible)"
        self.base = f"""
            WITH found(fid, active, severity, pid, org, cname, cversion) AS ({found_sql}),
            visible(id, org) AS ({visible_sql}),
            pairs AS (
                SELECT f.org AS p_org, '{GENERIC}'::varchar AS p_type, ''::varchar AS p_ns,
                       f.cname::varchar AS p_name, COALESCE(f.cversion, '')::varchar AS p_version,
                       ''::varchar AS p_qualifiers, ''::varchar AS p_subpath, f.fid AS p_finding, f.active AS p_active,
                       f.severity AS p_severity, f.pid AS p_product
                FROM found f WHERE f.cname IS NOT NULL AND f.cname <> ''
                UNION ALL
                SELECT d.organization_id, d.purl_type, d.namespace, d.name, d.version, d.qualifiers, d.subpath, f.fid,
                       f.active, f.severity, f.pid
                FROM {FINDING_TIES} t JOIN {DEPENDENCIES} d ON d.id = t.dependency_id
                JOIN found f ON f.fid = t.finding_id AND f.org = d.organization_id
                UNION ALL
                SELECT d.organization_id, d.purl_type, d.namespace, d.name, d.version, d.qualifiers, d.subpath, NULL,
                       NULL, NULL, t.product_id
                FROM {ASSET_TIES} t JOIN {DEPENDENCIES} d ON d.id = t.dependency_id
                JOIN visible v ON v.id = t.product_id AND v.org = d.organization_id
                UNION ALL
                SELECT d.organization_id, d.purl_type, d.namespace, d.name, d.version, d.qualifiers, d.subpath, NULL,
                       NULL, NULL, NULL
                FROM {DEPENDENCIES} d WHERE {reached}
            ),
            grouped AS (
                SELECT p_org, p_type, p_ns, p_name, p_version, p_qualifiers, p_subpath,
                       COUNT(DISTINCT p_finding) AS total_findings,
                       COUNT(DISTINCT p_finding) FILTER (WHERE p_active) AS active_findings,
                       COUNT(DISTINCT p_product) AS total_assets,
                       COUNT(DISTINCT p_product) FILTER (WHERE p_active OR p_finding IS NULL) AS active_assets,
                       MIN(p_severity) FILTER (WHERE p_active) AS worst
                FROM pairs GROUP BY p_org, p_type, p_ns, p_name, p_version, p_qualifiers, p_subpath
            ),
            merged AS (
                SELECT g.*, g.total_findings - g.active_findings AS mitigated_findings,
                       CASE WHEN g.active_findings > 0 OR g.active_assets > 0 THEN 'Active' ELSE 'Mitigated' END
                           AS overall_status,
                       o.name AS organization_name, d.id AS dependency_id, d.tags, d.supplier_name, d.supplier_url,
                       d.support_level, d.end_of_support_date, d.created, d.updated, d.author, d.sbom_fields,
                       d.sbom_recorded_at, d.support_updated_at
                FROM grouped g JOIN {ORGANIZATIONS} o ON o.id = g.p_org
                LEFT JOIN {DEPENDENCIES} d
                    ON d.organization_id = g.p_org AND d.purl_type = g.p_type AND d.namespace = g.p_ns
                    AND d.name = g.p_name AND d.version = g.p_version AND d.qualifiers = g.p_qualifiers
                    AND d.subpath = g.p_subpath
            ),
            rows AS (SELECT merged.*, {PURL_SQL} AS purl FROM merged)
        """
        self.params = [*found_params, *visible_params]
        where, where_params = [], []
        if keys is not None:
            where.append(f"({ROW_KEY_SQL}) = ANY(%s)")
            where_params.append(list(keys))
        if search:
            where.append("purl ILIKE %s")
            where_params.append(_like(search))
        for condition in conditions:
            if condition.field == "tags":
                where.append("EXISTS (SELECT 1 FROM unnest(tags) AS tag(name) WHERE tag.name ILIKE %s)")
                where_params.append(_like(condition.value))
            elif condition.field in DEPENDENCY_FIELDS:
                sql, params = _condition_sql(DEPENDENCY_FIELDS[condition.field], condition)
                where.append(sql)
                where_params += params
        self.where = (" WHERE " + " AND ".join(where)) if where else ""
        self.params += where_params
        self.order = order if (order or "").lstrip("-") in DEPENDENCY_ORDERING else DEFAULT_DEPENDENCY_ORDER
        key = self.order.lstrip("-")
        descending = self.order.startswith("-")
        if key == "severity":  # numerical severity runs the other way (S0 = Critical)
            descending = not descending
        self.order_by = (f"{DEPENDENCY_ORDERING[key]} {'DESC' if descending else 'ASC'} NULLS LAST, "
                         f"{DEPENDENCY_TIEBREAK}")

    def count(self):
        with connection.cursor() as cursor:
            cursor.execute(f"{self.base} SELECT COUNT(*) FROM rows{self.where}", self.params)
            return cursor.fetchone()[0]

    def __getitem__(self, window):
        if not isinstance(window, slice):
            raise TypeError
        start, stop = window.start or 0, window.stop
        if stop is not None and stop <= start:
            return []
        limit = "" if stop is None else " LIMIT %s"
        params = [*self.params, *([stop - start] if stop is not None else []), start]
        with connection.cursor() as cursor:
            cursor.execute(f"{self.base} SELECT * FROM rows{self.where} ORDER BY {self.order_by}{limit} OFFSET %s",
                           params)
            names = [column.name for column in cursor.description]
            rows = [dict(zip(names, values, strict=True)) for values in cursor.fetchall()]
        for row in rows:
            row["identity"] = (row["p_type"], row["p_ns"], row["p_name"], row["p_version"], row["p_qualifiers"],
                               row["p_subpath"])
            row["key"] = row_key(row["p_org"], row["identity"])
            row["token"] = json.dumps([row["p_org"], *row["identity"]])
            row["generic"] = row["identity"][:2] == (GENERIC, "") and row["identity"][4:] == ("", "")
            row["component_name"] = finding_component_name(row["p_type"], row["p_ns"], row["p_name"])
        return rows


def dependency_rows(user, *, search="", conditions=(), order=None):
    """The Dependencies list. Returns ``(rows, effective_order)``; ``rows`` paginates in the database."""
    rows = DependencyRows(user, search=search, conditions=conditions, order=order)
    return rows, rows.order


def dependency_rows_for(user, keys):
    """The user's merged rows for ``keys`` (``row_key`` strings, at most a page of them), by key."""
    keys = list(keys)
    if not keys:
        return {}
    return {row["key"]: row for row in DependencyRows(user, keys=keys)[:len(keys)]}


def permitted_organization_ids(user, permission, organization_ids):
    """The subset of ``organization_ids`` where the user holds ``permission`` on at least one asset (one query)."""
    organization_ids = set(organization_ids)
    if not organization_ids or user.is_superuser:
        return organization_ids
    return set(live(get_authorized_products(permission, user)).filter(prod_type_id__in=organization_ids).order_by()
               .values_list("prod_type_id", flat=True).distinct())


def permitted_dependency_keys(user, permission, rows):
    """The keys of ``rows`` (merged rows) in an Organization where the user holds ``permission`` on an asset."""
    organizations = permitted_organization_ids(user, permission, {row["p_org"] for row in rows})
    return {row["key"] for row in rows if row["p_org"] in organizations}


def deletable_dependency_ids(user, records):
    """
    Ids of ``records`` (``(id, organization id)`` pairs) the user may delete: in an Organization where the user holds
    Location_Delete on an asset, with every tie on an asset (or a finding of an asset) the user holds it on.
    """
    organizations = permitted_organization_ids(user, Permissions.Location_Delete, {org for _id, org in records})
    ids = {record_id for record_id, org in records if org in organizations}
    if not ids or user.is_superuser:
        return ids
    products = live(get_authorized_products(Permissions.Location_Delete, user))
    blocked = set(Dependency.objects.filter(id__in=ids).filter(
        Exists(DependencyAsset.objects.filter(dependency=OuterRef("pk")).exclude(product__in=products))
        | Exists(DependencyFinding.objects.filter(dependency=OuterRef("pk"))
                 .exclude(finding__test__engagement__product__in=products)),
    ).values_list("id", flat=True))
    return ids - blocked


def dependency_or_404(user, dependency_id, permission=Permissions.Location_Edit):
    """A Dependency record in an Organization where the user holds ``permission`` on an asset; 404 otherwise."""
    record = Dependency.objects.select_related("organization").filter(pk=dependency_id).first()
    if record is None or not permitted_organization_ids(user, permission, {record.organization_id}):
        raise Http404
    return record


def dependency_organizations(user, permission=Permissions.Location_Add):
    """The Organizations the New Dependency form offers: where the user holds ``permission`` on an asset."""
    return Product_Type.objects.filter(
        id__in=live(get_authorized_products(permission, user)).order_by().values("prod_type_id")).order_by("name", "id")


def current_dependency_ties(user, record):
    """The asset and finding ids of ``record``'s ties the user may see (the edit form's initial choices)."""
    product_ids = list(DependencyAsset.objects.filter(
        dependency=record, product__in=live(get_authorized_products(Permissions.Location_View, user)))
        .order_by("product__name").values_list("product_id", flat=True))
    finding_ids = list(DependencyFinding.objects.filter(
        dependency=record, finding__in=live(get_authorized_findings(Permissions.Finding_View, user=user)))
        .order_by("-finding_id").values_list("finding_id", flat=True))
    return product_ids, finding_ids


def reporting_findings(user, organization_id, identity):
    """The user's findings in the Organization that report a generic identity's component (for derived rows)."""
    purl_type, namespace, name, version, qualifiers, subpath = identity
    if (purl_type, namespace, qualifiers, subpath) != (GENERIC, "", "", ""):
        return Finding.objects.none()
    findings = live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(
        test__engagement__product__prod_type_id=organization_id, component_name=name)
    if version:
        return findings.filter(component_version=version)
    return findings.filter(Q(component_version__isnull=True) | Q(component_version=""))


# --------------------------------------------------------------------------------------------------
# Source Code (derived from findings: OSS has no code location type)
# --------------------------------------------------------------------------------------------------

CODE_FIELDS = {
    "value": "file_path",
    "line": "line",
    "overall_status": "overall_status",
    "active_findings": "active_findings",
    "total_findings": "total_findings",
    "mitigated_findings": "mitigated_findings",
    "active_assets": "active_assets",
    "total_assets": "total_assets",
    "severity": "worst",
}
CODE_ORDERING = {
    "value": ("file_path", False),
    "line": ("line", True),
    "overall_status": ("overall_status", False),
    "active_findings": ("active_findings", False),
    "total_findings": ("total_findings", False),
    "mitigated_findings": ("mitigated_findings", False),
    "active_assets": ("active_assets", False),
    "total_assets": ("total_assets", False),
    "severity": ("worst", True),
}
DEFAULT_CODE_ORDER = "-active_findings"


def code_rows(user, *, search="", conditions=(), order=None):
    """
    All Source Code: the user's findings grouped by file path and line (one GROUP BY; filters on the counts become
    HAVING), with the counts, overall status and worst open severity of those findings. ``value`` is Pro's
    ``path:line`` (the path alone without a line). Returns ``(values queryset, effective_order)``.
    """
    rows = (live(get_authorized_findings(Permissions.Finding_View, user=user)).order_by()
            .exclude(file_path__isnull=True).exclude(file_path="")
            .values("file_path", "line")
            .annotate(total_findings=Count("id"),
                      active_findings=Count("id", filter=Q(active=True)),
                      total_assets=Count("test__engagement__product_id", distinct=True),
                      active_assets=Count("test__engagement__product_id", distinct=True, filter=Q(active=True)),
                      worst=Min("numerical_severity", filter=Q(active=True)))
            .annotate(mitigated_findings=F("total_findings") - F("active_findings"),
                      overall_status=Case(When(Q(active_findings__gt=0) | Q(active_assets__gt=0),
                                               then=Value("Active")),
                                          default=Value("Mitigated"), output_field=CharField())))
    if search:
        rows = rows.filter(file_path__icontains=search)
    conditions = [Condition(c.field, c.op, [NUMERICAL_SEVERITY[v] for v in c.value]) if c.field == "severity" else c
                  for c in conditions]
    rows = apply_conditions(rows, conditions, CODE_FIELDS)
    order, expressions = order_expressions(order, CODE_ORDERING, DEFAULT_CODE_ORDER, F("file_path").asc())
    return rows.order_by(*expressions, F("line").asc(nulls_first=True)), order


# --------------------------------------------------------------------------------------------------
# Container Images (the ContainerImage records; Pro's Container Image Locations)
# --------------------------------------------------------------------------------------------------
# An image is seen by the users who may view one of its Runs In assets (the assets whose scans reported it), and by
# superusers. Its facts come from those scans, so an asset that only the Built From link names grants nothing. Every
# count, name and row on the pages comes from the user's own findings (get_authorized_findings) and assets
# (get_authorized_products): another asset's ties never add to, hide or name anything.

IMAGE_FIELDS = {
    "id": "id",
    "value": "value_text",
    "organization": "organization__name",
    "registry": "registry",
    "repository": "repository",
    "tag": "tag",
    "digest": "digest",
    "digest_known": "digest_known",
    "built_from": "built_from_name",
    "overall_status": "overall_status",
    "active_findings": "active_findings",
    "total_findings": "total_findings",
    "mitigated_findings": "mitigated_findings",
    "active_assets": "active_assets",
    "total_assets": "total_assets",
    "created": "created__date",
    "updated": "updated__date",
}
IMAGE_ORDERING = {
    "id": ("id", False),
    "value": ("value_text", False),
    "organization": ("organization__name", False),
    "registry": ("registry", False),
    "repository": ("repository", False),
    "tag": ("tag", False),
    "digest": ("digest", False),
    "digest_known": ("digest_known", False),
    "built_from": ("built_from_name", True),
    "overall_status": ("overall_status", False),
    "active_findings": ("active_findings", False),
    "total_findings": ("total_findings", False),
    "mitigated_findings": ("mitigated_findings", False),
    "active_assets": ("active_assets", False),
    "total_assets": ("total_assets", False),
    "created": ("created", False),
    "updated": ("updated", False),
}
DEFAULT_IMAGE_ORDER = "-id"


def image_products(user, permission=Permissions.Location_View):
    """The assets whose image ties the user may see (``permission``) as an id subquery."""
    return live(get_authorized_products(permission, user)).order_by().values("id")


def visible_images(user):
    """Images with a Runs In asset the user may view (every image for a superuser), as an id filter."""
    if user.is_superuser:
        return ContainerImage.objects.all()
    return ContainerImage.objects.filter(
        pk__in=ContainerImageAsset.objects.filter(product__in=image_products(user)).values("image_id"))


def _image_count(ties):
    """A correlated COUNT over ``ties`` (already filtered on ``image=OuterRef("pk")``), 0 when there are none."""
    return Coalesce(Subquery(ties.order_by().values("image").annotate(n=Count("pk")).values("n")[:1],
                             output_field=IntegerField()), 0)


def annotate_images(user, images):
    """
    The user's counts and names on each image: findings from the user's findings tied to it, assets from the user's
    Runs In assets (Active: with an active finding in the image), Built From only when the user may view that asset.
    Correlated subqueries: a fixed number of queries per page, whatever its length.
    """
    findings = live(get_authorized_findings(Permissions.Finding_View, user=user)).order_by().values("id")
    products = image_products(user)
    viewable = live(get_authorized_products(Permissions.Product_View, user)).order_by().values("id")
    mine = ContainerImageFinding.objects.filter(image=OuterRef("pk"), finding__in=findings)
    runs_in = ContainerImageAsset.objects.filter(image=OuterRef("pk"), product__in=products)
    active_in = runs_in.filter(Exists(ContainerImageFinding.objects.filter(
        image=OuterRef("image"), finding__in=findings, finding__active=True,
        finding__test__engagement__product=OuterRef("product"))))
    return images.annotate(
        total_findings=_image_count(mine),
        active_findings=_image_count(mine.filter(finding__active=True)),
        total_assets=_image_count(runs_in),
        active_assets=_image_count(active_in),
        built_from_name=Case(When(built_from_id__in=viewable, then=F("built_from__name")), default=Value(None),
                             output_field=CharField()),
        value_text=Case(
            When(digest_known=True, then=Concat("registry", Value("/"), "repository", Value("@"), "digest")),
            When(~Q(tag=""), then=Concat("registry", Value("/"), "repository", Value(":"), "tag")),
            default=Concat("registry", Value("/"), "repository"), output_field=CharField()),
    ).annotate(
        mitigated_findings=F("total_findings") - F("active_findings"),
        overall_status=Case(When(active_findings__gt=0, then=Value("Active")), default=Value("Mitigated"),
                            output_field=CharField()),
    )


def image_rows(user, *, search="", conditions=(), order=None):
    """All Images. Returns ``(queryset, effective_order)``."""
    images = annotate_images(user, visible_images(user).select_related("organization"))
    if search:
        images = images.filter(value_text__icontains=search)
    images = apply_conditions(images, conditions, IMAGE_FIELDS)
    order, expressions = order_expressions(order, IMAGE_ORDERING, DEFAULT_IMAGE_ORDER, F("id").desc())
    return images.order_by(*expressions), order


def image_or_404(user, image_id):
    """An image the user sees, with the user's counts; 404 otherwise (never told apart from one that does not exist)."""
    return get_object_or_404(annotate_images(user, visible_images(user).select_related("organization")), pk=image_id)


def editable_image_ids(user, image_ids):
    """
    The subset of ``image_ids`` the user may change (Link Repository): Location_Edit on one of its Runs In assets
    (one query; every image for a superuser).
    """
    if not image_ids:
        return set()
    images = ContainerImage.objects.filter(id__in=list(image_ids))
    if not user.is_superuser:
        images = images.filter(pk__in=ContainerImageAsset.objects.filter(
            product__in=image_products(user, Permissions.Location_Edit)).values("image_id"))
    return set(images.values_list("id", flat=True))


def image_runs_in(user, image):
    """Runs In: the image's assets the user may view, by name (at most MAX_FORM_OPTIONS)."""
    return list(Product.objects.filter(
        id__in=ContainerImageAsset.objects.filter(image=image, product__in=image_products(user)).values("product_id"))
        .order_by("name", "id").values("id", "name")[:MAX_FORM_OPTIONS])


def visible_built_from(user, image):
    """The Built From asset as ``{"id", "name"}`` when the user may view it, else None (a hidden one reads as none)."""
    if image.built_from_id is None:
        return None
    return (live(get_authorized_products(Permissions.Product_View, user)).filter(id=image.built_from_id)
            .values("id", "name").first())


def built_from_hidden(user, image):
    """Whether the image has a Built From asset the user may not view (then the user may neither see nor change it)."""
    return image.built_from_id is not None and visible_built_from(user, image) is None


def repository_options(user, image):
    """
    The Link Repository picker: assets of the image's Organization the user may edit (Product_Edit: the link draws
    hierarchy links from them), by name, at most MAX_FORM_OPTIONS.
    """
    return list(repository_choices(user, image).order_by("name", "id").values_list("id", "name")[:MAX_FORM_OPTIONS])


def repository_choices(user, image):
    """The assets Link Repository accepts (the picker's queryset; a posted id outside it is refused)."""
    return live(get_authorized_products(Permissions.Product_Edit, user)).filter(prod_type_id=image.organization_id)


IMAGE_FINDING_FIELDS = FINDING_FIELDS


def image_findings(user, image):
    """The user's findings a scan reported in ``image`` (an id filter: one finding, one row)."""
    return live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(
        id__in=ContainerImageFinding.objects.filter(image=image).values("finding_id"))


def image_finding_rows(user, image, *, search="", conditions=(), order=None):
    """Findings in This Image (open and closed). Returns ``(queryset, effective_order)``."""
    findings = image_findings(user, image).select_related("test__engagement__product")
    if search:
        findings = findings.filter(title__icontains=search)
    findings = apply_conditions(findings, conditions, IMAGE_FINDING_FIELDS)
    order, expressions = order_expressions(order, FINDING_ORDERING, DEFAULT_FINDING_ORDER, F("id").desc())
    return findings.order_by(*expressions), order


def image_finding_asset_options(user, image):
    """The ASSET filter's choices on Findings in This Image."""
    return list(Product.objects.filter(id__in=image_findings(user, image).values("test__engagement__product_id"))
                .order_by("name").values_list("id", "name"))


def image_severity_breakdown(user, image):
    """The user's open findings in ``image`` per severity (one GROUP BY)."""
    counts = dict(image_findings(user, image).filter(active=True).order_by().values_list("severity")
                  .annotate(n=Count("id")))
    rows = [{"severity": severity, "count": counts.get(severity, 0)} for severity in SEVERITIES]
    return {"total": sum(row["count"] for row in rows), "rows": rows}


def _tie_count(ties, field):
    """A correlated COUNT over ``ties`` (already filtered on ``<field>=OuterRef("pk")``), 0 when there are none."""
    return Coalesce(Subquery(ties.order_by().values(field).annotate(n=Count("pk")).values("n")[:1],
                             output_field=IntegerField()), 0)


def _status(active_findings="active_findings", active_assets="active_assets"):
    """Overall Status: Active while any of the user's findings or asset references is active."""
    return Case(When(Q(**{f"{active_findings}__gt": 0}) | Q(**{f"{active_assets}__gt": 0}), then=Value("Active")),
                default=Value("Mitigated"), output_field=CharField())


def _count_of(queryset, condition=None):
    """
    COUNT(*) of ``queryset`` as a scalar subquery (``condition``: count only the rows it matches). The queryset may be
    correlated to the outer query; one row comes back whatever its size.
    """
    counted = Case(When(condition, then=Value(1))) if condition is not None else Value(1)
    return Coalesce(Subquery(queryset.order_by().annotate(n=Func(counted, function="COUNT")).values("n")[:1],
                             output_field=IntegerField()), 0)


# --------------------------------------------------------------------------------------------------
# Domains and IP Addresses (derived from the hosts of the user's URL locations)
# --------------------------------------------------------------------------------------------------
# One row per host of the URL locations the user may view (the All URLs rows): an IP address when the host is one,
# a domain otherwise, so every visible host is on exactly one of the two pages. OSS stores an IP host in its compressed
# form (URL.clean_host) and a name that failed IDNA validation lower-cased with host_validation_failure set, so the
# address patterns below only have to match canonical text. Counts come from the user's references to those URLs
# (authorized_finding_references / authorized_product_references), distinct across the host's URLs.

IPV4_RE = r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$"
IPV6_RE = r"^[0-9a-f.]*:[0-9a-f:.]*(%.+)?$"
DOMAIN, IP = "domain", "ip"
IS_IP = Q(host_validation_failure=False) & (Q(host__regex=IPV4_RE) | Q(host__regex=IPV6_RE))

HOST_FIELDS = {
    "value": "host",
    "urls": "urls",
    "overall_status": "overall_status",
    "active_findings": "active_findings",
    "total_findings": "total_findings",
    "mitigated_findings": "mitigated_findings",
    "active_assets": "active_assets",
    "total_assets": "total_assets",
}
HOST_ORDERING = {key: (field, False) for key, field in HOST_FIELDS.items()}
DEFAULT_HOST_ORDER = "value"


def host_urls(user, kind):
    """The user's URL locations whose host is a domain (``kind`` DOMAIN) or an IP address (``kind`` IP)."""
    urls = URL.objects.filter(location_id__in=visible_locations(user).values("pk")).exclude(host="").order_by()
    return urls.filter(IS_IP) if kind == IP else urls.exclude(IS_IP)


def host_rows(user, kind, *, search="", conditions=(), order=None):
    """
    All Domains (``kind`` DOMAIN) or All IP Addresses (``kind`` IP): one row per host with its URL count and the
    user's finding and asset counts (one GROUP BY with correlated counts). Returns ``(values queryset, order)``.
    """
    visible = visible_locations(user).values("pk")
    findings = authorized_finding_references(user).filter(location_id__in=visible, location__url__host=OuterRef("host"))
    assets = authorized_product_references(user).filter(location_id__in=visible, location__url__host=OuterRef("host"))
    active_finding, active_asset = Q(status=FindingLocationStatus.Active), Q(status=ProductLocationStatus.Active)
    rows = host_urls(user, kind)
    if search:
        rows = rows.filter(host__icontains=search)
    rows = (rows.values("host")
            .annotate(urls=Count("id"),
                      total_findings=_distinct_count(findings, "finding_id"),
                      active_findings=_distinct_count(findings.filter(active_finding), "finding_id"),
                      total_assets=_distinct_count(assets, "product_id"),
                      active_assets=_distinct_count(assets.filter(active_asset), "product_id"))
            .annotate(mitigated_findings=F("total_findings") - F("active_findings"), overall_status=_status()))
    rows = apply_conditions(rows, conditions, HOST_FIELDS)
    order, expressions = order_expressions(order, HOST_ORDERING, DEFAULT_HOST_ORDER, F("host").asc())
    return rows.order_by(*expressions), order


def _distinct_count(queryset, field):
    """COUNT(DISTINCT ``field``) over ``queryset`` (correlated to the outer row) as a scalar subquery."""
    return Coalesce(Subquery(queryset.order_by().annotate(n=Func(F(field), function="COUNT",
                                                                  template="%(function)s(DISTINCT %(expressions)s)"))
                             .values("n")[:1], output_field=IntegerField()), 0)


# --------------------------------------------------------------------------------------------------
# Cloud Resources (the Google Cloud projects the Google connectors found, and the cloud resources connectors
# reported, on the user's assets)
# --------------------------------------------------------------------------------------------------
# Pro's cloud locations are "the cloud accounts and services findings were reported against". Two kinds of row:
#
# - A Google Cloud project. Google Cloud maps each project to an asset, and Google Cloud SCC and Artifact Analysis
#   import each project's findings into an asset. A row is one project (its PROJECT_ID attribute) on the user's
#   assets: only records mapped to an asset the user may view count, so a project mapped only to hidden assets has no
#   row, and its sources, seen dates, assets and findings come from the user's records only. Findings are the user's
#   findings in the tests those records imported; an asset reference is active while discovery still finds the
#   project there (the record is not Missing).
# - A connector location (Connector Location Inventory, P8 8.5): a provider resource ID a connector reported for a
#   record mapped to an asset the user may view. Its asset references are the user's records' locations, Active or
#   Mitigated as the last complete sync left them. The fork does not tie a finding to the resource it was reported
#   against, so its finding counts are NULL (shown as unavailable), never 0.
#
# Unmapped records are connector triage, not attack surface. Both kinds are filtered and searched on their own, then
# unioned into one list, sorted and paginated as one.

CLOUD_CONNECTORS = ("google-cloud", "google-scc", "gcp-artifact-analysis")
CLOUD_RECORD_KINDS = (RecordKind.PROJECT, RecordKind.ASSET)
CLOUD_PROVIDER = "Google Cloud"
CLOUD_PROJECT_TYPE = "Project"

CLOUD_FIELDS = {
    "value": "project",
    "assets": "asset_names",
    "overall_status": "overall_status",
    "active_findings": "active_findings",
    "total_findings": "total_findings",
    "mitigated_findings": "mitigated_findings",
    "active_assets": "active_assets",
    "total_assets": "total_assets",
    "first_seen": "first_seen__date",
    "last_seen": "last_seen__date",
}
CLOUD_ORDERING = {**{key: (field, False) for key, field in CLOUD_FIELDS.items() if key not in {"first_seen", "last_seen"}},
                  "first_seen": ("first_seen", False), "last_seen": ("last_seen", True)}
DEFAULT_CLOUD_ORDER = "value"
# The columns of both kinds of row, in one order (a union matches columns by position).
CLOUD_COLUMNS = ("project", "provider", "resource_type", "sources", "asset_names", "total_assets", "active_assets",
                 "first_seen", "last_seen", "total_findings", "active_findings", "mitigated_findings",
                 "overall_status")


def _project(prefix=""):
    """A record's Google Cloud project id: its PROJECT_ID attribute, else its vendor name."""
    return Coalesce(NullIf(KeyTextTransform("PROJECT_ID", f"{prefix}attributes"), Value("")),
                    F(f"{prefix}vendor_name"), output_field=CharField())


def _viewable_assets(user):
    return live(get_authorized_products(Permissions.Location_View, user)).order_by().values("id")


def cloud_records(user):
    """The Google connector records of a project mapped to an asset the user may view."""
    return (UpstreamRecord.objects.order_by()
            .filter(connector__connector_key__in=CLOUD_CONNECTORS, kind__in=CLOUD_RECORD_KINDS,
                    product__in=_viewable_assets(user))
            .annotate(project=_project()).exclude(project=""))


def _project_rows(user, search, conditions):
    tests = (UpstreamRecordTest.objects.order_by()
             .filter(test__isnull=False, record__connector__connector_key__in=CLOUD_CONNECTORS,
                     record__kind__in=CLOUD_RECORD_KINDS, record__product__in=_viewable_assets(user))
             .annotate(project=_project("record__")).filter(project=OuterRef(OuterRef("project"))).values("test_id"))
    findings = live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(test_id__in=tests)
    rows = cloud_records(user)
    if search:
        rows = rows.filter(project__icontains=search)
    rows = (rows.values("project")
            .annotate(provider=Value(CLOUD_PROVIDER, output_field=CharField()),
                      resource_type=Value(CLOUD_PROJECT_TYPE, output_field=CharField()),
                      sources=StringAgg("connector__connector_key", delimiter=",", distinct=True, default=Value("")),
                      asset_names=StringAgg("product__name", delimiter=", ", distinct=True, default=Value("")),
                      total_assets=Count("product_id", distinct=True),
                      active_assets=Count("product_id", distinct=True, filter=~Q(state=RecordState.MISSING)),
                      first_seen=Min("first_seen"),
                      last_seen=Max("last_seen"),
                      total_findings=_count_of(findings),
                      active_findings=_count_of(findings, Q(active=True)))
            .annotate(mitigated_findings=F("total_findings") - F("active_findings"), overall_status=_status()))
    return apply_conditions(rows, conditions, CLOUD_FIELDS)


def _location_rows(user, search, conditions):
    unknown = Value(None, output_field=IntegerField())
    rows = (ConnectorLocation.objects.order_by()
            .filter(record__product__in=_viewable_assets(user))
            .annotate(project=F("value")))
    if search:
        rows = rows.filter(value__icontains=search)
    rows = (rows.values("project")
            .annotate(provider=Max("provider"),
                      resource_type=Max("resource_type"),
                      sources=StringAgg("record__connector__connector_key", delimiter=",", distinct=True,
                                        default=Value("")),
                      asset_names=StringAgg("record__product__name", delimiter=", ", distinct=True, default=Value("")),
                      total_assets=Count("record__product_id", distinct=True),
                      active_assets=Count("record__product_id", distinct=True,
                                          filter=Q(status=LocationStatus.ACTIVE)),
                      first_seen=Min("first_seen"),
                      last_seen=Max("last_seen"),
                      total_findings=unknown,
                      active_findings=unknown,
                      mitigated_findings=unknown)
            .annotate(overall_status=_status()))
    return apply_conditions(rows, conditions, CLOUD_FIELDS)


def cloud_rows(user, *, search="", conditions=(), order=None):
    """All Cloud Resources. Returns ``(values queryset, effective_order)``."""
    rows = (_project_rows(user, search, conditions).values(*CLOUD_COLUMNS)
            .union(_location_rows(user, search, conditions).values(*CLOUD_COLUMNS), all=True))
    order, expressions = order_expressions(order, CLOUD_ORDERING, DEFAULT_CLOUD_ORDER, F("project").asc())
    return rows.order_by(*expressions, F("provider").asc()), order


# --------------------------------------------------------------------------------------------------
# Certificates (the Certificate records; nothing writes them yet, see models)
# --------------------------------------------------------------------------------------------------
# Visibility and counts follow Container Images: a certificate is seen by the users who may view one of its Seen On
# assets (every certificate for a superuser), and every count comes from the user's own findings and assets.

CERTIFICATE_FIELDS = {
    "id": "id",
    "value": "value_text",
    "organization": "organization__name",
    "common_name": "common_name",
    "subject": "subject",
    "issuer": "issuer",
    "fingerprint": "sha256_fingerprint",
    "serial_number": "serial_number",
    "not_before": "not_before__date",
    "not_after": "not_after__date",
    "overall_status": "overall_status",
    "active_findings": "active_findings",
    "total_findings": "total_findings",
    "mitigated_findings": "mitigated_findings",
    "active_assets": "active_assets",
    "total_assets": "total_assets",
    "created": "created__date",
    "updated": "updated__date",
}
CERTIFICATE_ORDERING = {**{key: (field, False) for key, field in CERTIFICATE_FIELDS.items()},
                        "not_before": ("not_before", True), "not_after": ("not_after", True),
                        "created": ("created", False), "updated": ("updated", False)}
DEFAULT_CERTIFICATE_ORDER = "-id"


def visible_certificates(user):
    """Certificates with a Seen On asset the user may view (every certificate for a superuser), as an id filter."""
    if user.is_superuser:
        return Certificate.objects.all()
    return Certificate.objects.filter(
        pk__in=CertificateAsset.objects.filter(product__in=image_products(user)).values("certificate_id"))


def certificate_rows(user, *, search="", conditions=(), order=None):
    """All Certificates. Returns ``(queryset, effective_order)``."""
    findings = live(get_authorized_findings(Permissions.Finding_View, user=user)).order_by().values("id")
    mine = CertificateFinding.objects.filter(certificate=OuterRef("pk"), finding__in=findings)
    seen_on = CertificateAsset.objects.filter(certificate=OuterRef("pk"), product__in=image_products(user))
    active_on = seen_on.filter(Exists(CertificateFinding.objects.filter(
        certificate=OuterRef("certificate"), finding__in=findings, finding__active=True,
        finding__test__engagement__product=OuterRef("product"))))
    certificates = visible_certificates(user).select_related("organization").annotate(
        total_findings=_tie_count(mine, "certificate"),
        active_findings=_tie_count(mine.filter(finding__active=True), "certificate"),
        total_assets=_tie_count(seen_on, "certificate"),
        active_assets=_tie_count(active_on, "certificate"),
        value_text=Coalesce(NullIf("common_name", Value("")), "sha256_fingerprint", output_field=CharField()),
    ).annotate(mitigated_findings=F("total_findings") - F("active_findings"),
               overall_status=Case(When(active_findings__gt=0, then=Value("Active")), default=Value("Mitigated"),
                                   output_field=CharField()))
    if search:
        certificates = certificates.filter(Q(value_text__icontains=search) | Q(sha256_fingerprint__icontains=search)
                                           | Q(subject__icontains=search))
    certificates = apply_conditions(certificates, conditions, CERTIFICATE_FIELDS)
    order, expressions = order_expressions(order, CERTIFICATE_ORDERING, DEFAULT_CERTIFICATE_ORDER, F("id").desc())
    return certificates.order_by(*expressions), order


# --------------------------------------------------------------------------------------------------
# AI Inventory (the user's findings whose component is a package of the AI catalog)
# --------------------------------------------------------------------------------------------------
# One row per (asset, catalog package): the user's findings on that asset whose component name, normalized as
# ai.normalize does, is a catalog key. Kind is always AI Package (the only kind this edition can detect). The
# authorization is the asset's AIComponentVerdict for the package (P7 7.4), or Needs Review when it has none yet (Pro
# treats a component no policy has evaluated the same way). Source Ref is the branch or commit of the newest such finding's test (else its
# engagement's) that has one.

AI_FIELDS = {
    "name": "name",
    "kind": "kind",
    "category": "category",
    "provider": "provider",
    "authorization": "authorization",
    "asset": "test__engagement__product__name",
    "organization": "test__engagement__product__prod_type__name",
    "versions": "versions",
    "findings": "findings",
    "active_findings": "active_findings",
    "last_seen": "last_seen",
    "source_ref": "source_ref",
}
AI_ORDERING = {**{key: (field, False) for key, field in AI_FIELDS.items()},
               "name": ("ai_name", False), "last_seen": ("last_seen", True), "source_ref": ("source_ref", True)}
DEFAULT_AI_ORDER = "name"


def _catalog_case(index):
    """CASE over the normalized name: the catalog's provider (``index`` 0) or category (``index`` 1)."""
    return Case(*[When(ai_name=name, then=Value(entry[index])) for name, entry in ai.CATALOG.items()],
                default=Value(""), output_field=CharField())


def with_ai_name(findings):
    """``findings`` whose normalized component name is a catalog package, annotated with it as ``ai_name``."""
    normalized = Lower(Func(Trim("component_name"), Value(ai.SEPARATORS_SQL), Value("-"), Value("g"),
                            function="regexp_replace", output_field=CharField()))
    return findings.order_by().annotate(ai_name=normalized).filter(ai_name__in=list(ai.CATALOG))


def ai_findings(user):
    """The user's findings whose normalized component name is a catalog package."""
    return with_ai_name(live(get_authorized_findings(Permissions.Finding_View, user=user)))


def ai_rows(user, *, search="", conditions=(), order=None, shadow=False):
    """The AI Inventory table. Returns ``(values queryset, effective_order)``."""
    source_ref = Coalesce(NullIf("test__commit_hash", Value("")), NullIf("test__branch_tag", Value("")),
                          NullIf("test__engagement__commit_hash", Value("")),
                          NullIf("test__engagement__branch_tag", Value("")), output_field=CharField())
    verdict = AIComponentVerdict.objects.filter(product_id=OuterRef("test__engagement__product_id"),
                                                name=OuterRef("ai_name")).values("decision")[:1]
    rows = (ai_findings(user)
            .annotate(kind=Value(ai.AI_PACKAGE),
                      authorization=Coalesce(Subquery(verdict), Value(ai.NEEDS_REVIEW), output_field=CharField()),
                      provider=_catalog_case(0), category=_catalog_case(1), ref=source_ref)
            .values("ai_name", "kind", "authorization", "provider", "category", "test__engagement__product_id",
                    "test__engagement__product__name", "test__engagement__product__prod_type__name")
            .annotate(name=Min("component_name"),
                      versions=StringAgg("component_version", delimiter=", ", distinct=True, default=Value("")),
                      findings=Count("id"),
                      active_findings=Count("id", filter=Q(active=True)),
                      last_seen=Max("date"),
                      source_ref=Func(ArrayAgg("ref", filter=Q(ref__isnull=False), order_by=("-id",)),
                                      template="(%(expressions)s)[1]", output_field=CharField())))
    if search:
        rows = rows.filter(Q(ai_name__icontains=search) | Q(provider__icontains=search))
    if shadow:
        rows = rows.filter(authorization__in=ai.SHADOW)
    rows = apply_conditions(rows, conditions, AI_FIELDS)
    order, expressions = order_expressions(order, AI_ORDERING, DEFAULT_AI_ORDER, F("ai_name").asc())
    return rows.order_by(*expressions, F("test__engagement__product__name").asc(),
                         F("test__engagement__product_id").asc()), order


def ai_summary(user):
    """
    The summary tiles: the user's AI packages per authorization, and the AI Provider Keys (the user's active findings
    tagged ai-secret). Kinds this edition cannot detect are not counted here: the page shows them unavailable.
    """
    counts = ai_rows(user)[0].order_by().aggregate(
        packages=Count("ai_name"),
        **{decision: Count("ai_name", filter=Q(authorization=decision)) for decision, _label in ai.AUTHORIZATIONS})
    keys = (live(get_authorized_findings(Permissions.Finding_View, user=user))
            .filter(active=True, tags__name=ai.AI_SECRET_TAG).count())
    return {
        "packages": counts["packages"],
        "authorization": {decision: counts[decision] for decision, _label in ai.AUTHORIZATIONS},
        "ai_keys": keys,
    }


def ai_verdicts(rows):
    """{(product id, package): verdict} for the given inventory rows, in one query (the decision panel)."""
    pairs = Q()
    for row in rows:
        pairs |= Q(product_id=row["test__engagement__product_id"], name=row["ai_name"])
    if not pairs:
        return {}
    return {(verdict.product_id, verdict.name): verdict
            for verdict in AIComponentVerdict.objects.filter(pairs).select_related("policy")}
