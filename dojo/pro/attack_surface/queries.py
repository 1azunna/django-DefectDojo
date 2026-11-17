"""
Reads behind the attack surface pages, every one scoped to what the user may see.

A Location row is shared by every asset that records the same value, so nothing here reads a Location's own
references directly: counts, statuses and seen dates come from the user's references (OSS
``authorized_finding_references`` / ``authorized_product_references``), tags only when the whole row is the user's
(``readable_tag_match`` / ``mark_tags_readable``), and custom fields only from assets the user can see.

Dependencies and Source Code are read from the user's findings (component name and version; file path and line),
the Dependencies list merged with the Pro ``Dependency`` side table (see its section below for who reads a
record's fields).

Every list is paginated by its view and runs a fixed number of queries per page, whatever its length. The pages run
under the hierarchy statement timeout (``statement_timeout``), which bounds what no cap can: sorting or filtering
on the per-location counts walks every visible location, and the dependency and code aggregates every visible
finding.
"""
import json

from django.contrib.postgres.aggregates import StringAgg
from django.core.exceptions import EmptyResultSet
from django.db import connection
from django.db.models import Case, CharField, Count, Exists, F, Max, Min, OuterRef, Q, Value, When
from django.db.models.functions import TruncMonth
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
from dojo.models import DojoMeta, Finding, Product
from dojo.pro.attack_surface.constants import MAX_FORM_OPTIONS, MAX_MONTHS, SEVERITIES, SUPPORT_LEVEL_NOT_SET
from dojo.pro.attack_surface.models import Dependency, DependencyAsset, DependencyFinding
from dojo.pro.attack_surface.purl import GENERIC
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


# --------------------------------------------------------------------------------------------------
# Dependencies (hybrid: derived from findings, merged with the Dependency side table)
# --------------------------------------------------------------------------------------------------
# One row per package identity (type, namespace, name, version, qualifiers, subpath), from three sources:
#   - the user's findings with a component: pkg:generic/<component_name>@<component_version> (nothing is stored);
#   - Dependency rows tied to the user's findings (DependencyFinding) or to assets the user may view (DependencyAsset);
#   - for superusers, every Dependency row, tied or not.
# A Dependency row with a derived identity is that derived row, never a second one. Every count comes from the
# user's findings and assets only (get_authorized_findings / get_authorized_products), so a hidden finding or asset
# never adds to a count, a version list or a severity.
#
# A row's own fields (ID aside: tags, supplier, support, created/updated) are the user's to read and change only when
# nothing the user cannot see records that dependency: no tie to an asset or finding outside the user's view, and,
# for a generic identity, no hidden finding reporting that component. Otherwise they read as unavailable and filter
# as unset, so another team's notes on a package never show through a package the user also uses.
#
# The aggregate runs in the database (one GROUP BY over a UNION ALL); filters, sort and pagination apply to its
# output, so a page costs a count and a page query whatever the number of findings, under the statement timeout.

DEPENDENCIES = Dependency._meta.db_table
ASSET_TIES = DependencyAsset._meta.db_table
FINDING_TIES = DependencyFinding._meta.db_table
FINDINGS = Finding._meta.db_table
FOUND_NONE = ("SELECT NULL::integer, NULL::boolean, NULL::varchar, NULL::integer, NULL::varchar, NULL::varchar "
              "WHERE false")
VISIBLE_NONE = "SELECT NULL::integer WHERE false"
KEY_SEPARATOR = "\x1f"
GENERIC_SQL = (f"(g.p_type = '{GENERIC}' AND g.p_ns = '' AND g.p_qualifiers = '' AND g.p_subpath = '')")
SEVERITY_SQL = ("CASE worst " + " ".join(f"WHEN '{code}' THEN '{name}'" for name, code in NUMERICAL_SEVERITY.items())
                + " END")
PURL_SQL = ("'pkg:' || p_type || '/' || CASE WHEN p_ns <> '' THEN p_ns || '/' ELSE '' END || p_name"
            " || CASE WHEN p_version <> '' THEN '@' || p_version ELSE '' END"
            " || CASE WHEN p_qualifiers <> '' THEN '?' || p_qualifiers ELSE '' END"
            " || CASE WHEN p_subpath <> '' THEN '#' || p_subpath ELSE '' END")
IDENTITY_KEY_SQL = ("p_type || chr(31) || p_ns || chr(31) || p_name || chr(31) || p_version || chr(31) || p_qualifiers"
                    " || chr(31) || p_subpath")

# Public column key -> SQL over the merged rows. Only these can be filtered or sorted.
DEPENDENCY_FIELDS = {
    "id": "dependency_id",
    "dependency": "purl",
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
DEPENDENCY_TIEBREAK = "p_name ASC, p_version ASC, p_type ASC, p_ns ASC, p_qualifiers ASC, p_subpath ASC"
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
    return f"{expression} {SQL_OPERATORS[op]} %s", [value]


def identity_key(identity):
    """A dependency identity (six pURL parts) as the one string the list's row selection posts back."""
    return KEY_SEPARATOR.join(identity)


class DependencyRows:

    """
    The merged Dependencies rows for one user, filtered and sorted, as Paginator wants them: ``count()`` and slices
    run one statement each (LIMIT/OFFSET); nothing is materialised beyond the page.
    """

    def __init__(self, user, *, search="", conditions=(), order=None, keys=None):
        self.user = user
        found_sql, found_params = _sql(
            get_authorized_findings(Permissions.Finding_View, user=user).order_by().values_list(
                "id", "active", "numerical_severity", "test__engagement__product_id", "component_name",
                "component_version"),
            FOUND_NONE)
        visible_sql, visible_params = _sql(
            get_authorized_products(Permissions.Location_View, user).order_by().values("id"), VISIBLE_NONE)
        everything = (f"UNION ALL SELECT d.purl_type, d.namespace, d.name, d.version, d.qualifiers, d.subpath, NULL, "
                      f"NULL, NULL, NULL FROM {DEPENDENCIES} d" if user.is_superuser else "")
        owned = "TRUE" if user.is_superuser else f"""(
                NOT EXISTS (SELECT 1 FROM {ASSET_TIES} t WHERE t.dependency_id = d.id
                            AND t.product_id NOT IN (SELECT id FROM visible))
                AND NOT EXISTS (SELECT 1 FROM {FINDING_TIES} t WHERE t.dependency_id = d.id
                                AND t.finding_id NOT IN (SELECT fid FROM found))
                AND NOT ({GENERIC_SQL} AND EXISTS (
                    SELECT 1 FROM {FINDINGS} x WHERE x.component_name = g.p_name
                    AND COALESCE(x.component_version, '') = g.p_version AND x.id NOT IN (SELECT fid FROM found))))"""
        readable = f"(d.id IS NOT NULL AND {owned})"
        self.base = f"""
            WITH found(fid, active, severity, pid, cname, cversion) AS ({found_sql}),
            visible(id) AS ({visible_sql}),
            pairs AS (
                SELECT '{GENERIC}'::varchar AS p_type, ''::varchar AS p_ns, f.cname::varchar AS p_name,
                       COALESCE(f.cversion, '')::varchar AS p_version, ''::varchar AS p_qualifiers,
                       ''::varchar AS p_subpath, f.fid AS p_finding, f.active AS p_active, f.severity AS p_severity,
                       f.pid AS p_product
                FROM found f WHERE f.cname IS NOT NULL AND f.cname <> ''
                UNION ALL
                SELECT d.purl_type, d.namespace, d.name, d.version, d.qualifiers, d.subpath, f.fid, f.active,
                       f.severity, f.pid
                FROM {FINDING_TIES} t JOIN {DEPENDENCIES} d ON d.id = t.dependency_id JOIN found f ON f.fid = t.finding_id
                UNION ALL
                SELECT d.purl_type, d.namespace, d.name, d.version, d.qualifiers, d.subpath, NULL, NULL, NULL,
                       t.product_id
                FROM {ASSET_TIES} t JOIN {DEPENDENCIES} d ON d.id = t.dependency_id
                WHERE t.product_id IN (SELECT id FROM visible)
                {everything}
            ),
            grouped AS (
                SELECT p_type, p_ns, p_name, p_version, p_qualifiers, p_subpath,
                       COUNT(DISTINCT p_finding) AS total_findings,
                       COUNT(DISTINCT p_finding) FILTER (WHERE p_active) AS active_findings,
                       COUNT(DISTINCT p_product) AS total_assets,
                       COUNT(DISTINCT p_product) FILTER (WHERE p_active OR p_finding IS NULL) AS active_assets,
                       MIN(p_severity) FILTER (WHERE p_active) AS worst
                FROM pairs GROUP BY p_type, p_ns, p_name, p_version, p_qualifiers, p_subpath
            ),
            merged AS (
                SELECT g.*, g.total_findings - g.active_findings AS mitigated_findings,
                       CASE WHEN g.active_findings > 0 OR g.active_assets > 0 THEN 'Active' ELSE 'Mitigated' END
                           AS overall_status,
                       d.id AS dependency_id, {owned} AS owned,
                       CASE WHEN {readable} THEN d.tags END AS tags,
                       CASE WHEN {readable} THEN d.supplier_name END AS supplier_name,
                       CASE WHEN {readable} THEN d.supplier_url END AS supplier_url,
                       CASE WHEN {readable} THEN d.support_level END AS support_level,
                       CASE WHEN {readable} THEN d.end_of_support_date END AS end_of_support_date,
                       CASE WHEN {readable} THEN d.created END AS created,
                       CASE WHEN {readable} THEN d.updated END AS updated
                FROM grouped g LEFT JOIN {DEPENDENCIES} d
                    ON d.purl_type = g.p_type AND d.namespace = g.p_ns AND d.name = g.p_name
                    AND d.version = g.p_version AND d.qualifiers = g.p_qualifiers AND d.subpath = g.p_subpath
            ),
            rows AS (SELECT merged.*, {PURL_SQL} AS purl FROM merged)
        """
        self.params = [*found_params, *visible_params]
        where, where_params = [], []
        if keys is not None:
            where.append(f"({IDENTITY_KEY_SQL}) = ANY(%s)")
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
            row["key"] = identity_key(row["identity"])
            row["token"] = json.dumps(list(row["identity"]))
            row["generic"] = row["identity"][:2] == (GENERIC, "") and row["identity"][4:] == ("", "")
        return rows


def dependency_rows(user, *, search="", conditions=(), order=None):
    """The Dependencies list. Returns ``(rows, effective_order)``; ``rows`` paginates in the database."""
    rows = DependencyRows(user, search=search, conditions=conditions, order=order)
    return rows, rows.order


def dependency_rows_for(user, identities):
    """The user's merged rows of ``identities`` (at most a page of them): those the user sees, by identity key."""
    keys = [identity_key(identity) for identity in identities]
    if not keys:
        return {}
    return {row["key"]: row for row in DependencyRows(user, keys=keys)[:len(keys)]}


def permitted_dependency_keys(user, permission, rows):
    """
    The keys of ``rows`` (merged rows) the user holds ``permission`` on: through an asset the dependency is tied to,
    the asset of a finding tied to it, or, for a generic identity, the asset of one of the user's findings reporting
    that component (two queries; none for superusers).
    """
    if not rows:
        return set()
    if user.is_superuser:
        return {row["key"] for row in rows}
    products = get_authorized_products(permission, user)
    record_ids = [row["dependency_id"] for row in rows if row["dependency_id"]]
    tied = set()
    if record_ids:
        tied = set(Dependency.objects.filter(id__in=record_ids).filter(
            Exists(DependencyAsset.objects.filter(dependency=OuterRef("pk"), product__in=products))
            | Exists(DependencyFinding.objects.filter(dependency=OuterRef("pk"),
                                                      finding__test__engagement__product__in=products)),
        ).values_list("id", flat=True))
    generic = [row for row in rows if row["generic"]]
    reported = set()
    if generic:
        reported = {(name, version or "") for name, version in
                    get_authorized_findings(Permissions.Finding_View, user=user)
                    .filter(test__engagement__product__in=products,
                            component_name__in={row["p_name"] for row in generic})
                    .order_by().values_list("component_name", "component_version").distinct()}
    return {row["key"] for row in rows
            if row["dependency_id"] in tied or (row["generic"] and (row["p_name"], row["p_version"]) in reported)}


def deletable_dependency_ids(user, rows):
    """
    Record ids of ``rows`` the user may delete: rows whose fields are the user's, reached through Location_Delete, and
    whose every tie is to an asset (or a finding of an asset) the user holds Location_Delete on.
    """
    candidates = [row for row in rows if row["dependency_id"] and row["owned"]]
    permitted = permitted_dependency_keys(user, Permissions.Location_Delete, candidates)
    ids = [row["dependency_id"] for row in candidates if row["key"] in permitted]
    if not ids or user.is_superuser:
        return set(ids)
    products = get_authorized_products(Permissions.Location_Delete, user)
    blocked = set(Dependency.objects.filter(id__in=ids).filter(
        Exists(DependencyAsset.objects.filter(dependency=OuterRef("pk")).exclude(product__in=products))
        | Exists(DependencyFinding.objects.filter(dependency=OuterRef("pk"))
                 .exclude(finding__test__engagement__product__in=products)),
    ).values_list("id", flat=True))
    return set(ids) - blocked


def dependency_or_404(user, dependency_id, permission=Permissions.Location_Edit):
    """A Dependency record the user sees and holds ``permission`` on, with its merged row; 404 otherwise."""
    record = get_object_or_404(Dependency, pk=dependency_id)
    row = dependency_rows_for(user, [record.identity]).get(identity_key(record.identity))
    if row is None or row["dependency_id"] != record.pk or row["key"] not in permitted_dependency_keys(user, permission,
                                                                                                         [row]):
        raise Http404
    return record, row


def current_dependency_ties(user, record):
    """The asset and finding ids of ``record``'s ties the user may see (the edit form's initial choices)."""
    product_ids = list(DependencyAsset.objects.filter(
        dependency=record, product__in=get_authorized_products(Permissions.Location_View, user))
        .order_by("product__name").values_list("product_id", flat=True))
    finding_ids = list(DependencyFinding.objects.filter(
        dependency=record, finding__in=get_authorized_findings(Permissions.Finding_View, user=user))
        .order_by("-finding_id").values_list("finding_id", flat=True))
    return product_ids, finding_ids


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
    rows = (get_authorized_findings(Permissions.Finding_View, user=user).order_by()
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
