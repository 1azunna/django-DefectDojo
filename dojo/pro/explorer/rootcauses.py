"""
Root causes: clusters of the user's *active* findings that one fix would explain (Pro's root causes).

Two kinds, both computed on every request from authorization-scoped findings (nothing derived is stored):

``component``  every active finding on the same component and version (name compared case-insensitively).
               A component is a root cause when it explains at least two findings or carries a CVE.
               Identity key ``component:<lower name>@<version>``; ``canonical_purl`` is synthesised as
               ``pkg:generic/<name>@<version>`` (OSS findings carry no package URL).
``cve``        every active finding that references the same CVE. Identity key ``cve:<id>``.

A CVE root cause is *covered* (Pro's "subsumed") when every one of its findings sits on the same component
root cause: upgrading that component fixes the CVE everywhere, so the list hides it unless "Show Covered CVEs"
is on.

Each finding's membership is an edge with Match "heuristic" (it is a grouping by reported fields, not a proven
correlation). People confirm or reject edges (``RootCauseFeedback``); rejected edges leave the cluster's counts.
Priority is the highest member priority from the prioritization engine and Risk the band of that finding. When
no member is scored, the score falls back to the worst member severity on a 0-100 scale (``score_basis``
"severity") and the page says the engine has not scored these findings.

Every cluster query is a single GROUP BY; ``root_causes()`` merges the two kinds, then filters, sorts and pages
the merged rows in Python (one row per cluster, bounded by distinct components + CVEs in the user's scope).
"""
from __future__ import annotations

from operator import itemgetter

from django.contrib.postgres.aggregates import ArrayAgg
from django.db.models import Case, Count, Exists, IntegerField, Max, Min, OuterRef, Q, Value, When
from django.db.models.functions import Coalesce, Concat, Lower
from packaging.version import InvalidVersion, Version

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Finding
from dojo.pro.archived import live
from dojo.pro.explorer.constants import (
    CAUSE_COMPONENT,
    CAUSE_CVE,
    FEEDBACK_PROPOSED,
    FEEDBACK_REJECTED,
    SEVERITY_BY_NUMERICAL,
    SEVERITY_SCORE,
)
from dojo.pro.explorer.models import RootCauseFeedback, RootCauseState
from dojo.pro.prioritization.constants import BAND_ORDER
from dojo.vulnerability.models import FindingVulnerabilityReference

RISK_RANK = {band: rank for rank, band in enumerate(BAND_ORDER)}
BAND_BY_RANK = dict(enumerate(BAND_ORDER))
DEFAULT_ORDER = "-max_priority"
# Public sort key -> row field. ``risk`` sorts by band rank.
ORDERING = {
    "display_name": "display_name",
    "cause_type": "cause_type",
    "fixed_version": "fixed_version",
    "cve_count": "cve_count",
    "active_member_count": "active_member_count",
    "product_count": "product_count",
    "organization_count": "organization_count",
    "max_priority": "max_priority",
    "risk_rank": "risk_rank",
}


# --------------------------------------------------------------------------------------------------
# Identity keys (pure)
# --------------------------------------------------------------------------------------------------

def component_key(name, version) -> str:
    return f"{CAUSE_COMPONENT}:{(name or '').lower()}@{version or ''}"


def cve_key(vulnerability_id) -> str:
    return f"{CAUSE_CVE}:{vulnerability_id}"


def parse_key(identity_key):
    """``(cause_type, value)``: ``("component", (name, version))`` or ``("cve", id)``; ``(None, None)`` if invalid."""
    kind, sep, rest = (identity_key or "").partition(":")
    if not sep or not rest:
        return None, None
    if kind == CAUSE_COMPONENT:
        name, at, version = rest.rpartition("@")
        if not at or not name:
            return None, None
        return CAUSE_COMPONENT, (name, version)
    if kind == CAUSE_CVE:
        return CAUSE_CVE, rest
    return None, None


def purl(name, version) -> str:
    return f"pkg:generic/{name}" + (f"@{version}" if version else "")


def severity_score(numerical_severity):
    return SEVERITY_SCORE.get(numerical_severity)


# --------------------------------------------------------------------------------------------------
# SQL building blocks
# --------------------------------------------------------------------------------------------------

def _risk_rank_expression(prefix=""):
    return Case(*[When(**{f"{prefix}pro_priority__risk": band}, then=Value(rank)) for band, rank in RISK_RANK.items()],
                default=None, output_field=IntegerField())


def _component_key_expression(prefix=""):
    return Concat(Value(f"{CAUSE_COMPONENT}:"), Lower(f"{prefix}component_name"), Value("@"),
                  Coalesce(f"{prefix}component_version", Value("")))


def _outer_component_key_expression():
    """The component identity key of the outer finding, for correlated subqueries."""
    return Concat(Value(f"{CAUSE_COMPONENT}:"), Lower(OuterRef("component_name")), Value("@"),
                  Coalesce(OuterRef("component_version"), Value("")))


def _no_component_q(prefix=""):
    return Q(**{f"{prefix}component_name__isnull": True}) | Q(**{f"{prefix}component_name": ""})


def _fixed_versions(prefix=""):
    """Every distinct fix version the members report (the highest is picked in Python: SQL MAX compares text)."""
    field = f"{prefix}fix_version"
    return ArrayAgg(field, distinct=True, filter=Q(**{f"{field}__isnull": False}) & ~Q(**{field: ""}))


def _version(text):
    try:
        return Version(str(text).strip())
    except (InvalidVersion, TypeError):
        return None


def highest_version(values):
    """The highest of the reported fix versions in version order (``4.17.21`` above ``4.17.9``), or None."""
    values = [v for v in (values or []) if v]
    parsed = [(version, raw) for raw in values if (version := _version(raw)) is not None]
    if parsed:
        return max(parsed, key=itemgetter(0))[1]
    return max(values) if values else None


def active_findings(user):
    """The user's active findings (the population root causes explain)."""
    return live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(active=True).order_by()


def _rejected(identity_key_expression, finding_ref):
    return Exists(RootCauseFeedback.objects.filter(finding_id=finding_ref, status=FEEDBACK_REJECTED,
                                                   identity_key=identity_key_expression))


def _scope_annotations(prefix, products=None, organizations=None):
    """HAVING helpers for the Assets / Organizations column filters (a cluster touching any selected one)."""
    extra = {}
    if products:
        extra["in_products"] = Count(f"{prefix}id" if prefix else "id", distinct=True,
                                     filter=Q(**{f"{prefix}test__engagement__product_id__in": products}))
    if organizations:
        extra["in_organizations"] = Count(f"{prefix}id" if prefix else "id", distinct=True,
                                          filter=Q(**{f"{prefix}test__engagement__product__prod_type_id__in":
                                                      organizations}))
    return extra


def _apply_scope(rows, products, organizations):
    if products:
        rows = rows.filter(in_products__gt=0)
    if organizations:
        rows = rows.filter(in_organizations__gt=0)
    return rows


def component_groups(findings, *, products=None, organizations=None):
    """One row per component root cause (values queryset)."""
    members = (findings.exclude(_no_component_q())
               .exclude(_rejected(_outer_component_key_expression(), OuterRef("pk"))))
    rows = (members.annotate(identity_key=_component_key_expression())
            .values("identity_key")
            .annotate(
                display_name=Min("component_name"),
                component_version=Min("component_version"),
                active_member_count=Count("id", distinct=True),
                product_count=Count("test__engagement__product_id", distinct=True),
                organization_count=Count("test__engagement__product__prod_type_id", distinct=True),
                max_priority=Max("pro_priority__priority"),
                risk_score=Max("pro_priority__risk_score"),
                risk_rank=Max(_risk_rank_expression()),
                worst=Min("numerical_severity"),
                fixed_versions=_fixed_versions(""),
                cve_count=Count("vulnerability_references__vulnerability_id", distinct=True,
                                filter=Q(vulnerability_references__vulnerability__vulnerability_id_type="CVE")),
                **_scope_annotations("", products, organizations),
            )
            .filter(Q(active_member_count__gte=2) | Q(cve_count__gte=1)))
    return _apply_scope(rows, products, organizations).order_by()


def cve_groups(findings, *, products=None, organizations=None):
    """One row per CVE root cause, with what the coverage rule needs (values queryset over references)."""
    refs = (FindingVulnerabilityReference.objects
            .filter(finding__in=findings, vulnerability__vulnerability_id_type="CVE")
            .exclude(_rejected(Concat(Value(f"{CAUSE_CVE}:"), OuterRef("vulnerability__vulnerability_id")),
                               OuterRef("finding_id"))))
    rows = (refs.values("vulnerability_id")
            .annotate(
                display_name=Min("vulnerability__vulnerability_id"),
                active_member_count=Count("finding_id", distinct=True),
                product_count=Count("finding__test__engagement__product_id", distinct=True),
                organization_count=Count("finding__test__engagement__product__prod_type_id", distinct=True),
                max_priority=Max("finding__pro_priority__priority"),
                risk_score=Max("finding__pro_priority__risk_score"),
                risk_rank=Max(_risk_rank_expression("finding__")),
                worst=Min("finding__numerical_severity"),
                fixed_versions=_fixed_versions("finding__"),
                without_component=Count("finding_id", distinct=True, filter=_no_component_q("finding__")),
                component_keys=Count(_component_key_expression("finding__"), distinct=True,
                                     filter=~_no_component_q("finding__")),
                covering_key=Max(_component_key_expression("finding__"), filter=~_no_component_q("finding__")),
                covering_name=Min(Concat("finding__component_name", Value("@"),
                                         Coalesce("finding__component_version", Value(""))),
                                  filter=~_no_component_q("finding__")),
                **_scope_annotations("finding__", products, organizations),
            ))
    return _apply_scope(rows, products, organizations).order_by()


# --------------------------------------------------------------------------------------------------
# Rows
# --------------------------------------------------------------------------------------------------

def _finish(row):
    """Shared derived fields (pure): risk band, score basis, severity."""
    row["risk"] = BAND_BY_RANK.get(row.get("risk_rank"))
    row["severity"] = SEVERITY_BY_NUMERICAL.get(row.get("worst"))
    row["severity_score"] = severity_score(row.get("worst"))
    row["score_basis"] = "priority" if row.get("max_priority") is not None else "severity"
    if "fixed_versions" in row:
        row["fixed_version"] = highest_version(row.pop("fixed_versions"))
    return row


def component_row(row):
    name, version = row["display_name"], row.get("component_version") or ""
    row.update({"cause_type": CAUSE_COMPONENT, "display_name": f"{name}@{version}" if version else name,
                "component_name": name, "canonical_purl": purl(name, version),
                "subsumed_by_key": None, "subsumed_by_name": None})
    return _finish(row)


def cve_row(row, component_keys):
    """A CVE row; covered when all its findings sit on one component root cause present in ``component_keys``."""
    covered = (row["without_component"] == 0 and row["component_keys"] == 1
               and row["covering_key"] in component_keys)
    row.update({"cause_type": CAUSE_CVE, "identity_key": cve_key(row["display_name"]), "cve_count": 1,
                "canonical_purl": None,
                "subsumed_by_key": row["covering_key"] if covered else None,
                "subsumed_by_name": row["covering_name"] if covered else None})
    return _finish(row)


def _attach_state(rows):
    keys = [row["identity_key"] for row in rows]
    states = {state.identity_key: state for state in
              RootCauseState.objects.filter(identity_key__in=keys, muted=True)} if keys else {}
    for row in rows:
        state = states.get(row["identity_key"])
        row["muted"] = state is not None
        row["mute_reason"] = state.mute_reason if state else ""
    return rows


def _matches(row, condition):
    """Python-side column conditions on merged rows (the filter popovers)."""
    field, op, value = condition.field, condition.op, condition.value
    if field == "name":
        return value.lower() in (row["display_name"] or "").lower()
    if field == "cause_type":
        return (row["cause_type"] in value) != (op == "not_in")
    if field == "risk":
        return (row["risk"] in value) != (op == "not_in")
    if field == "muted":
        return row["muted"] is value
    if field in {"active_member_count", "max_priority"}:
        actual = row.get(field)
        if actual is None:
            return op == "ne"
        return {"eq": actual == value, "ne": actual != value, "gt": actual > value, "gte": actual >= value,
                "lt": actual < value, "lte": actual <= value}[op]
    return True


def _sort(rows, order):
    order = order or DEFAULT_ORDER
    key = order.lstrip("-")
    if key not in ORDERING:
        order, key = DEFAULT_ORDER, DEFAULT_ORDER.lstrip("-")
    field = ORDERING[key]
    descending = order.startswith("-")
    present = [row for row in rows if row.get(field) is not None]
    missing = [row for row in rows if row.get(field) is None]

    def value(row):
        v = row[field]
        if field == "fixed_version":  # version order; unparsable versions below parsable ones, by text
            version = _version(v)
            return (1, version, "") if version is not None else (0, None, v.lower())
        return v.lower() if isinstance(v, str) else v

    # Stable tie-breaks: most active findings, then name.
    present.sort(key=lambda row: (row["display_name"] or "").lower())
    present.sort(key=itemgetter("active_member_count"), reverse=True)
    present.sort(key=value, reverse=descending)
    missing.sort(key=lambda row: (-row["active_member_count"], (row["display_name"] or "").lower()))
    return present + missing, order


def root_causes(user, *, conditions=(), include_subsumed=False, search="", order=DEFAULT_ORDER):
    """The user's root causes, filtered and sorted (a list of row dicts) and the effective order."""
    products = next((c.value for c in conditions if c.field == "product" and c.op == "in"), None)
    organizations = next((c.value for c in conditions if c.field == "prod_type" and c.op == "in"), None)
    findings = active_findings(user)
    components = [component_row(row) for row in
                  component_groups(findings, products=products, organizations=organizations)]
    # Coverage looks at every component root cause in the user's scope, not only the filtered ones.
    all_component_keys = {row["identity_key"] for row in components} if not (products or organizations) else set(
        component_groups(findings).values_list("identity_key", flat=True))
    cves = [cve_row(row, all_component_keys) for row in
            cve_groups(findings, products=products, organizations=organizations)]
    rows = _attach_state(components + cves)
    if not include_subsumed:
        rows = [row for row in rows if not row["subsumed_by_key"]]
    if search:
        needle = search.lower()
        rows = [row for row in rows if needle in (row["display_name"] or "").lower()]
    for condition in conditions:
        if condition.field not in {"product", "prod_type"}:
            rows = [row for row in rows if _matches(row, condition)]
    return _sort(rows, order)


# --------------------------------------------------------------------------------------------------
# One root cause (drawer)
# --------------------------------------------------------------------------------------------------

def member_findings(findings, identity_key):
    """Every active finding on the root cause's edges, rejected ones included (a Finding queryset)."""
    kind, value = parse_key(identity_key)
    if kind == CAUSE_COMPONENT:
        name, version = value
        members = findings.filter(component_name__iexact=name)
        return (members.filter(Q(component_version="") | Q(component_version__isnull=True)) if not version
                else members.filter(component_version=version))
    if kind == CAUSE_CVE:
        return findings.filter(vulnerability_references__vulnerability__vulnerability_id=value,
                               vulnerability_references__vulnerability__vulnerability_id_type="CVE")
    return findings.none()


def rejected_ids(identity_key, finding_ids_queryset):
    return set(RootCauseFeedback.objects.filter(identity_key=identity_key, status=FEEDBACK_REJECTED,
                                                finding_id__in=finding_ids_queryset)
               .values_list("finding_id", flat=True))


def root_cause(user, identity_key):
    """One root cause's facts, or None when the user can see no member (no existence oracle)."""
    kind, value = parse_key(identity_key)
    if kind is None:
        return None
    findings = active_findings(user)
    if kind == CAUSE_COMPONENT:
        rows = [component_row(row) for row in component_groups(member_findings(findings, identity_key))
                if row["identity_key"] == identity_key]
        if not rows:
            return None
        row = rows[0]
        members = member_findings(findings, identity_key).exclude(
            id__in=rejected_ids(identity_key, member_findings(findings, identity_key).values("id")))
        row["cve_list"] = list(FindingVulnerabilityReference.objects
                               .filter(finding__in=members, vulnerability__vulnerability_id_type="CVE")
                               .values_list("vulnerability__vulnerability_id", flat=True).distinct()
                               .order_by("vulnerability__vulnerability_id"))
    else:
        rows = list(cve_groups(member_findings(findings, identity_key)))
        rows = [row for row in rows if row["display_name"] == value]
        if not rows:
            return None
        covering = rows[0]["covering_key"]
        component_keys = set()
        if covering:
            component_keys = set(component_groups(member_findings(findings, covering))
                                 .values_list("identity_key", flat=True))
        row = cve_row(rows[0], component_keys)
        row["cve_list"] = [value]
    row["identity_key"] = identity_key
    return _attach_state([row])[0]


def _breakdown_rows(rows, prefix):
    result = []
    for row in rows:
        row["risk"] = BAND_BY_RANK.get(row.get("risk_rank"))
        row["id"] = row.pop(f"{prefix}_id")
        row["name"] = row.pop(f"{prefix}__name")
        result.append(row)
    return result


def _counted_members(user, identity_key):
    findings = active_findings(user)
    members = member_findings(findings, identity_key)
    return members.exclude(id__in=rejected_ids(identity_key, members.values("id")))


def product_breakdown(user, identity_key, search=""):
    """Assets affected by the root cause: finding count, highest priority and risk (one grouped query)."""
    members = _counted_members(user, identity_key)
    if search:
        members = members.filter(test__engagement__product__name__icontains=search)
    rows = (members.values("test__engagement__product_id", "test__engagement__product__name")
            .annotate(finding_count=Count("id", distinct=True), max_priority=Max("pro_priority__priority"),
                      risk_rank=Max(_risk_rank_expression()))
            .order_by(Coalesce("max_priority", Value(-1.0)).desc(), "-finding_count", "test__engagement__product__name"))
    return _breakdown_rows(list(rows), "test__engagement__product")


def organization_breakdown(user, identity_key, search=""):
    members = _counted_members(user, identity_key)
    if search:
        members = members.filter(test__engagement__product__prod_type__name__icontains=search)
    rows = (members.values("test__engagement__product__prod_type_id", "test__engagement__product__prod_type__name")
            .annotate(finding_count=Count("id", distinct=True),
                      product_count=Count("test__engagement__product_id", distinct=True),
                      max_priority=Max("pro_priority__priority"), risk_rank=Max(_risk_rank_expression()))
            .order_by(Coalesce("max_priority", Value(-1.0)).desc(), "-finding_count",
                      "test__engagement__product__prod_type__name"))
    return _breakdown_rows(list(rows), "test__engagement__product__prod_type")


def explained_findings(user, identity_key, product_id=None):
    """The member findings with their edge status (rejected ones included so they can be re-confirmed)."""
    members = member_findings(active_findings(user), identity_key)
    if product_id:
        members = members.filter(test__engagement__product_id=product_id)
    return (Finding.objects.filter(id__in=members.values("id"))
            .select_related("test__engagement__product", "pro_priority")
            .order_by(Coalesce("pro_priority__priority", Value(-1.0)).desc(), "numerical_severity", "id"))


def edge_statuses(identity_key, finding_ids):
    """{finding_id: confirmed | rejected} for the given findings; others are proposed."""
    return dict(RootCauseFeedback.objects.filter(identity_key=identity_key, finding_id__in=finding_ids)
                .values_list("finding_id", "status"))


def edge_status(statuses, finding_id):
    return statuses.get(finding_id, FEEDBACK_PROPOSED)


def all_member_ids(identity_key):
    """Every active member finding across the instance (unscoped): used only to authorize an instance-wide mute."""
    return member_findings(live(Finding.objects.filter(active=True)).order_by(), identity_key).values("id")


def can_manage(user, identity_key) -> bool:
    """
    Mute is instance-wide, so it needs Finding_Edit on every active member finding in the instance, not only on
    the ones the user can see: a user scoped to one asset cannot hide a root cause from other teams.
    """
    members = all_member_ids(identity_key)
    total = Finding.objects.filter(id__in=members).count()
    if not total:
        return False
    editable = live(get_authorized_findings(Permissions.Finding_Edit, user=user)).filter(id__in=members).count()
    return editable == total


def editable_finding_ids(user, finding_ids):
    return set(live(get_authorized_findings(Permissions.Finding_Edit, user=user)).filter(id__in=finding_ids)
               .values_list("id", flat=True))


def default_bands():
    """The default engine's risk bands (gauge chunk boundaries) for aggregated rows."""
    from dojo.pro.prioritization.services import get_default_engine, risk_bands, thresholds_of  # noqa: PLC0415

    engine = get_default_engine()
    return risk_bands(thresholds_of(engine)) if engine else [10, 47, 66, 100]


def finding_root_causes(user, finding, limit=10):
    """The root causes one finding belongs to (Pro's finding-correlations panel); rejected edges are hidden."""
    if not finding.active:
        return []
    keys = []
    if finding.component_name:
        keys.append(component_key(finding.component_name, finding.component_version))
    keys += [cve_key(vid) for vid in FindingVulnerabilityReference.objects
             .filter(finding=finding, vulnerability__vulnerability_id_type="CVE")
             .order_by("order").values_list("vulnerability__vulnerability_id", flat=True)[:limit]]
    statuses = dict(RootCauseFeedback.objects.filter(finding=finding, identity_key__in=keys)
                    .values_list("identity_key", "status"))
    causes = []
    for key in keys:
        if statuses.get(key) == FEEDBACK_REJECTED:
            continue
        cause = root_cause(user, key)
        if cause is not None:
            cause["edge_status"] = statuses.get(key, FEEDBACK_PROPOSED)
            causes.append(cause)
    return causes
