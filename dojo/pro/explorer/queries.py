"""
Authorized aggregations for the Vulnerability Explorer, Assets Needs Attention and the Tests and Risk Acceptances
lists (root causes: ``rootcauses``).

Every function takes the requesting user and starts from an authorization-scoped queryset
(``get_authorized_finding_vulnerability_references`` / ``get_authorized_findings`` /
``get_authorized_products``), so a user only ever counts what they may see. Each block is one grouped
query; nothing here loops over rows to query again.

Vulnerability Explorer
----------------------
One row per vulnerability identifier (upstream ``Vulnerability`` entity) over the user's findings, grouped
from ``FindingVulnerabilityReference``. ``findings_total`` counts every finding that references the ID,
``findings_active`` the active ones. By default IDs whose findings are all inactive are hidden (Pro's default;
``include_inactive`` shows them). SEVERITY shows the worst severity of the ID's findings; the severity filter
matches IDs with *any* finding of a chosen severity, as Pro does (so per-severity counts overlap, and an ID
listed under "High" may show "Critical").
"""
from __future__ import annotations

from operator import itemgetter

from crum import impersonate
from django.db.models import BooleanField, Count, ExpressionWrapper, F, Max, Min, Q, Value
from django.db.models.functions import Coalesce, NullIf
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.engagement.queries import get_authorized_engagements
from dojo.location.models import LocationFindingReference
from dojo.models import Development_Environment, Dojo_User, Finding, Test, Test_Type
from dojo.pro.archived import live, live_q, live_risk_acceptances
from dojo.pro.attack_surface.purl import GENERIC, component_purl
from dojo.pro.explorer.constants import (
    BREAKDOWN_CAP,
    ID_URL_TEMPLATES,
    PRIORITY_FIELDS,
    PRO_ID_TYPES,
    REASON_MISSING,
    SEVERITY_BY_NUMERICAL,
)
from dojo.pro.explorer.filtering import apply_conditions
from dojo.product.queries import get_authorized_products
from dojo.risk_acceptance.queries import get_authorized_risk_acceptances
from dojo.test.queries import get_authorized_tests
from dojo.vulnerability.models import Vulnerability
from dojo.vulnerability.queries import get_authorized_finding_vulnerability_references

# --------------------------------------------------------------------------------------------------
# Vulnerability Explorer list
# --------------------------------------------------------------------------------------------------

# Public column key -> annotation of vulnerability_rows(). Only these can be filtered.
VULNERABILITY_FIELDS = {
    "type": "vulnerability_id_type",
    "severity": "severity_worst",
    "epss_score": "epss_score",
    "epss_percentile": "epss_percentile",
    "known_exploited": "known_exploited",
    "ransomware_used": "ransomware_used",
    "kev_date": "kev_date",
    "findings_total": "findings_total",
    "findings_active": "findings_active",
    "products_impacted": "products_impacted",
    "engagements_impacted": "engagements_impacted",
    "first_seen": "first_seen",
    "last_seen": "last_seen",
}
# Public sort key -> (annotation, nullable). ``severity`` ascending is Info first (S4 first).
VULNERABILITY_ORDERING = {
    "vulnerability_id": ("vulnerability_id_str", False),
    "type": ("vulnerability_id_type", True),
    "severity": ("severity_worst", False),
    "epss_score": ("epss_score", True),
    "epss_percentile": ("epss_percentile", True),
    "known_exploited": ("known_exploited", True),
    "kev_date": ("kev_date", True),
    "findings_total": ("findings_total", False),
    "findings_active": ("findings_active", False),
    "products_impacted": ("products_impacted", False),
    "engagements_impacted": ("engagements_impacted", False),
    "first_seen": ("first_seen", True),
    "last_seen": ("last_seen", True),
}
DEFAULT_VULNERABILITY_ORDER = "-findings_total"


def authorized_references(user):
    # The authorization helper orders by id; drop it so it never joins a GROUP BY.
    return (get_authorized_finding_vulnerability_references(Permissions.Finding_View, user=user)
            .filter(live_q(Finding, "finding__")).order_by())


def advisory_url(vulnerability_id, id_type):
    template = ID_URL_TEMPLATES.get((id_type or "").upper())
    return template.format(id=vulnerability_id) if template else None


def order_expressions(order, ordering, default, tiebreak):
    """ORDER BY for a whitelisted public sort key; NULLs always sort last."""
    order = order or default
    key = order.lstrip("-")
    if key not in ordering:
        order, key = default, default.lstrip("-")
    descending = order.startswith("-")
    field, _nullable = ordering[key]
    if key == "severity":  # numerical severity runs the other way (S0 = Critical)
        descending = not descending
    expression = F(field).desc(nulls_last=True) if descending else F(field).asc(nulls_last=True)
    return order, [expression, tiebreak]


def vulnerability_rows(user, *, search="", conditions=(), include_inactive=False, order=DEFAULT_VULNERABILITY_ORDER):
    """
    The explorer's grouped rows (a values queryset; one GROUP BY over the user's references).

    Returns ``(queryset, effective_order)``. Rows carry Pro's field names (``vulnerability_id`` is exposed as
    ``vulnerability_id_str`` because the reference model's FK attname is ``vulnerability_id``).
    """
    refs = authorized_references(user)
    if search:
        refs = refs.filter(vulnerability__vulnerability_id__icontains=search)
    rows = refs.values(
        vulnerability_id_str=F("vulnerability__vulnerability_id"),
        vulnerability_id_type=F("vulnerability__vulnerability_id_type"),
        epss_score=F("vulnerability__epss_score"),
        epss_percentile=F("vulnerability__epss_percentile"),
        known_exploited=F("vulnerability__known_exploited"),
        ransomware_used=F("vulnerability__ransomware_used"),
        kev_date=F("vulnerability__kev_date"),
        enrichment_updated=F("vulnerability__enrichment_updated"),
    ).annotate(
        # One reference per (finding, vulnerability): counting findings needs no DISTINCT.
        findings_total=Count("finding_id"),
        findings_active=Count("finding_id", filter=Q(finding__active=True)),
        products_impacted=Count("finding__test__engagement__product_id", distinct=True),
        engagements_impacted=Count("finding__test__engagement_id", distinct=True),
        first_seen=Min("finding__date"),
        last_seen=Max("finding__date"),
        severity_worst=Min("finding__numerical_severity"),
    )
    severity = next((c for c in conditions if c.field == "severity"), None)
    if severity is not None:
        # Pro's semantics: the ID has at least one finding of a chosen severity (Exclude: none).
        rows = rows.annotate(severity_match=Count("finding_id", filter=Q(finding__severity__in=list(severity.value))))
        rows = rows.filter(severity_match=0) if severity.op == "not_in" else rows.filter(severity_match__gt=0)
    rows = apply_conditions(rows, [c for c in conditions if c.field != "severity"], VULNERABILITY_FIELDS)
    if not include_inactive:
        rows = rows.filter(findings_active__gt=0)
    order, expressions = order_expressions(order, VULNERABILITY_ORDERING, DEFAULT_VULNERABILITY_ORDER,
                                           F("vulnerability_id_str").asc())
    return rows.order_by(*expressions), order


def decorate_vulnerability_row(row):
    """Template-facing fields for one grouped row (pure)."""
    row["vulnerability_id"] = row["vulnerability_id_str"]
    row["severity"] = SEVERITY_BY_NUMERICAL.get(row.get("severity_worst"))
    row["url"] = advisory_url(row["vulnerability_id"], row.get("vulnerability_id_type"))
    return row


def id_type_options(user):
    """Pro's TYPE options followed by any other type among the identifiers the user can see."""
    known = list(PRO_ID_TYPES)
    extra = (authorized_references(user).exclude(vulnerability__vulnerability_id_type__isnull=True)
             .exclude(vulnerability__vulnerability_id_type="")
             .exclude(vulnerability__vulnerability_id_type__in=known)
             .values_list("vulnerability__vulnerability_id_type", flat=True)
             .distinct().order_by("vulnerability__vulnerability_id_type")[:50])
    return known + list(extra)


# --------------------------------------------------------------------------------------------------
# Vulnerability detail
# --------------------------------------------------------------------------------------------------

def find_vulnerability(vulnerability_id):
    """The registry entity for an ID string (stored exactly as supplied; falls back to a case-insensitive match)."""
    vulnerability = Vulnerability.objects.filter(vulnerability_id=vulnerability_id).first()
    if vulnerability is None:
        vulnerability = Vulnerability.objects.filter(vulnerability_id__iexact=vulnerability_id).order_by("id").first()
    return vulnerability


def vulnerability_findings(user, vulnerability):
    """The user's findings that reference ``vulnerability`` (a Finding queryset)."""
    finding_ids = authorized_references(user).filter(vulnerability=vulnerability).values("finding_id")
    return live(Finding.objects.filter(id__in=finding_ids)).order_by()


def vulnerability_summary(findings):
    """KPIs, worst CVSS and the status breakdown in one aggregate."""
    return findings.aggregate(
        findings_total=Count("id"),
        findings_active=Count("id", filter=Q(active=True)),
        products_impacted=Count("test__engagement__product_id", distinct=True),
        engagements_impacted=Count("test__engagement_id", distinct=True),
        first_seen=Min("date"),
        last_seen=Max("date"),
        severity_worst=Min("numerical_severity"),
        cvssv3_score_max=Max("cvssv3_score"),
        cvssv4_score_max=Max("cvssv4_score"),
        count_mitigated=Count("id", filter=Q(is_mitigated=True)),
        count_risk_accepted=Count("id", filter=Q(risk_accepted=True)),
        count_false_positive=Count("id", filter=Q(false_p=True)),
        count_out_of_scope=Count("id", filter=Q(out_of_scope=True)),
        count_duplicate=Count("id", filter=Q(duplicate=True)),
    )


def cvss_vectors(findings, limit=20):
    """Distinct CVSS vectors with their highest score, per version (one grouped query each)."""
    vectors = {}
    for version in ("cvssv3", "cvssv4"):
        rows = (findings.exclude(**{f"{version}__isnull": True}).exclude(**{version: ""})
                .values(version).annotate(score=Max(f"{version}_score"))
                .order_by(F("score").desc(nulls_last=True), version)[:limit])
        vectors[version] = [{"vector": row[version], "score": row["score"]} for row in rows]
    return vectors


def related_identifiers(user, vulnerability, findings, limit=50):
    """Other IDs on the same findings (Pro's "Co-occurring" rows), most shared first."""
    rows = (authorized_references(user).filter(finding_id__in=findings.values("id"))
            .exclude(vulnerability=vulnerability)
            .values(vulnerability_id_str=F("vulnerability__vulnerability_id"),
                    vulnerability_id_type=F("vulnerability__vulnerability_id_type"))
            .annotate(shared=Count("finding_id"))
            .order_by("-shared", "vulnerability_id_str")[:limit])
    return [{"vulnerability_id": row["vulnerability_id_str"], "vulnerability_id_type": row["vulnerability_id_type"],
             "shared": row["shared"], "url": advisory_url(row["vulnerability_id_str"], row["vulnerability_id_type"])}
            for row in rows]


def representative_finding(findings):
    """The finding whose description stands for the vulnerability: worst severity, most recent."""
    return findings.order_by("numerical_severity", "-date", "-id").only("id", "title", "description").first()


def _breakdown(findings, *group, order=("-findings_total",)):
    return (findings.values(*group).annotate(
        findings_total=Count("id"),
        findings_active=Count("id", filter=Q(active=True)),
        severity_worst=Min("numerical_severity"),
    ).order_by(*order))


def products_breakdown(findings):
    return _breakdown(findings, "test__engagement__product_id", "test__engagement__product__name",
                      order=("-findings_total", "test__engagement__product__name"))


def parsers_breakdown(findings):
    return _breakdown(findings, "test__test_type_id", "test__test_type__name",
                      order=("-findings_total", "test__test_type__name"))


def dependencies_breakdown(findings, cap=BREAKDOWN_CAP):
    """
    Affected packages (component name + version), capped like Pro.

    OSS findings carry no PURL, so it is synthesised as ``pkg:generic/<name>@<version>`` exactly as Pro does
    when the scanner gave none (``attack_surface.purl``, shared with the Dependencies list). Returns
    ``(rows, truncated)``.
    """
    rows = list(
        findings.exclude(component_name__isnull=True).exclude(component_name="")
        .values("component_name", "component_version")
        .annotate(findings_total=Count("id"), findings_active=Count("id", filter=Q(active=True)),
                  products_impacted=Count("test__engagement__product_id", distinct=True),
                  severity_worst=Min("numerical_severity"))
        .order_by("-findings_total", "component_name", "component_version")[:cap + 1],
    )
    truncated = len(rows) > cap
    for row in rows:
        row["purl"] = component_purl(row["component_name"], row["component_version"])
        row["purl_type"] = GENERIC
    return rows[:cap], truncated


def panel_findings(findings, *, active_only=True):
    """The detail page's Findings panel: worst severity first, with what the row renders in the same query."""
    if active_only:
        findings = findings.filter(active=True)
    return (findings.select_related("test__engagement__product", "test__test_type", "pro_priority")
            .prefetch_related("tags")
            .order_by("numerical_severity", F("pro_priority__priority").desc(nulls_last=True), "-date", "-id"))


# --------------------------------------------------------------------------------------------------
# Assets Needs Attention
# --------------------------------------------------------------------------------------------------
# An asset needs attention when the prioritization engine cannot score it well: one of its priority inputs is
# not set (Pro's "Missing Priority Data"). OSS stores external_audience / internet_accessible as non-null
# booleans, so they can never be missing (Pro shows 0 for both too). Pro's second reason, "Unplaced" (still in
# the organization a connector created by default), has no signal here: connectors map into existing assets and
# never create a default organization, so that reason is never reported. Plain column checks, no finding joins.

MISSING_Q = {
    "business_criticality": Q(business_criticality__isnull=True) | Q(business_criticality=""),
    "user_records": Q(user_records__isnull=True),
    "revenue": Q(revenue__isnull=True),
}
NEEDS_ATTENTION_ORDERING = {"name": "name", "organization": "prod_type__name"}


def _any_missing_q():
    q = Q()
    for field_q in MISSING_Q.values():
        q |= field_q
    return q


def _connector_record_model():
    """The connectors app's asset mapping, when that app is installed (it is optional to this page)."""
    from django.apps import apps  # noqa: PLC0415 -- optional app

    try:
        return apps.get_model("pro_connectors", "UpstreamRecord")
    except LookupError:
        return None


def assets_needing_attention(user, *, missing_field="", organization=None, connector=None, search="",
                             order="name"):
    """The user's assets with at least one missing priority input (a Product queryset, ordered)."""
    products = live(get_authorized_products(Permissions.Product_View, user)).filter(_any_missing_q())
    if missing_field in MISSING_Q:
        products = products.filter(MISSING_Q[missing_field])
    if organization:
        products = products.filter(prod_type_id=organization)
    if connector:
        record = _connector_record_model()
        products = products.filter(id__in=record.objects.filter(connector_id=connector).values("product_id")) \
            if record else products.none()
    if search:
        products = products.filter(name__icontains=search)
    key = (order or "name").lstrip("-")
    field = NEEDS_ATTENTION_ORDERING.get(key, "name")
    descending = (order or "").startswith("-") and key in NEEDS_ATTENTION_ORDERING
    return products.select_related("prod_type").order_by(f"-{field}" if descending else field, "id")


def connectors_by_product(product_ids):
    """{product_id: [connector label, ...]} for the given assets (one query; empty without the connectors app)."""
    record = _connector_record_model()
    result = {}
    if record is None or not product_ids:
        return result
    rows = (record.objects.filter(product_id__in=product_ids)
            .values_list("product_id", "connector__tool_configuration__name").distinct().order_by("product_id", "connector__tool_configuration__name"))
    for product_id, name in rows:
        result.setdefault(product_id, []).append(name)
    return result


def needs_attention_summary(user):
    """Pro's summary: totals, per-reason, per-field, per-organization and per-connector counts (3 queries)."""
    authorized = live(get_authorized_products(Permissions.Product_View, user)).order_by()
    flagged = authorized.filter(_any_missing_q())
    counts = authorized.aggregate(
        total_assets=Count("id"),
        total=Count("id", filter=_any_missing_q()),
        **{f"missing_{field}": Count("id", filter=q) for field, q in MISSING_Q.items()},
    )
    by_organization = list(flagged.values("prod_type_id", "prod_type__name").annotate(count=Count("id"))
                           .order_by("prod_type__name"))
    by_connector = []
    record = _connector_record_model()
    if record is not None:
        by_connector = list(record.objects.filter(product__in=flagged.values("id"))
                            .values("connector_id", "connector__tool_configuration__name")
                            .annotate(count=Count("product_id", distinct=True))
                            .order_by("connector__tool_configuration__name"))
    by_field = {field: counts.get(f"missing_{field}", 0) for field in PRIORITY_FIELDS}
    return {
        "total": counts["total"],
        "total_assets": counts["total_assets"],
        "onboarding_complete": counts["total_assets"] > 0 and counts["total"] == 0,
        "by_reason": {REASON_MISSING: counts["total"]},
        "by_field": by_field,
        "by_organization": [{"id": row["prod_type_id"], "name": row["prod_type__name"], "count": row["count"]}
                            for row in by_organization],
        "by_connector": [{"id": row["connector_id"], "name": row["connector__tool_configuration__name"],
                          "count": row["count"]} for row in by_connector],
    }


def missing_fields_of(product):
    """The priority inputs ``product`` lacks, in Pro's order (pure)."""
    missing = []
    if not product.business_criticality:
        missing.append("business_criticality")
    if product.user_records is None:
        missing.append("user_records")
    if product.revenue is None:
        missing.append("revenue")
    return missing


def editable_product_ids(user, product_ids):
    """The subset of ``product_ids`` the user may edit (one query)."""
    return set(live(get_authorized_products(Permissions.Product_Edit, user))
               .filter(id__in=product_ids).values_list("id", flat=True))


def visible_product_ids(user, product_ids):
    return list(live(get_authorized_products(Permissions.Product_View, user))
                .filter(id__in=product_ids).values_list("id", flat=True))


def products_for_update(product_ids):
    from dojo.models import Product  # noqa: PLC0415 -- keep the module's model imports minimal

    return Product.objects.filter(id__in=product_ids).order_by("id")


def asset_and_organization_options(user):
    """(asset options, organization options) for the root cause filters: what the user can view, by name."""
    products = list(live(get_authorized_products(Permissions.Product_View, user)).order_by("name")
                    .values_list("id", "name", "prod_type_id", "prod_type__name"))
    organizations = sorted({(org_id, org_name) for _pid, _name, org_id, org_name in products}, key=itemgetter(1))
    return [(pid, name) for pid, name, _org, _org_name in products], organizations


# --------------------------------------------------------------------------------------------------
# Tests list
# --------------------------------------------------------------------------------------------------

# Public column key -> ORM lookup on the annotated test queryset. Only these can be filtered; ``tags`` is matched
# through a subquery (a join on the tag table would repeat rows and inflate the counts).
TEST_FIELDS = {
    "test_type": "test_type_id",
    "asset": "engagement__product_id",
    "environment": "environment_id",
    "lead": "lead_id",
    "engagement": "engagement__name",
    "target_start": "target_start__date",
    "target_end": "target_end__date",
    "active_findings": "active_findings",
    "tags": "tags__name",
}
# Public sort key -> (ORM field, nullable). Every column but TAGS sorts.
TEST_ORDERING = {
    "id": ("id", False),
    "title": ("display_title", False),
    "test_type": ("test_type__name", False),
    "engagement": ("engagement__name", True),
    "asset": ("engagement__product__name", False),
    "environment": ("environment__name", True),
    "lead": ("lead__username", True),
    "target_start": ("target_start", False),
    "target_end": ("target_end", False),
    "active_findings": ("active_findings", False),
    "created": ("created", True),
    "updated": ("updated", True),
}
DEFAULT_TEST_ORDER = "-target_start"


def _authorized_tests(user, permission):
    """``get_authorized_tests`` for ``user``: it reads the user from crum, so impersonate outside a request too."""
    with impersonate(user):
        return live(get_authorized_tests(permission))


def all_test_rows(user, *, search="", conditions=(), order=None):
    """The Tests list: the user's tests with their related rows and the exact active-finding count."""
    tests = (_authorized_tests(user, Permissions.Test_View).order_by()
             .select_related("engagement__product", "test_type", "lead", "environment")
             .prefetch_related("tags")
             .annotate(active_findings=Count("finding", filter=Q(finding__active=True) & live_q(Finding, "finding__"),
                                             distinct=True),
                       display_title=Coalesce(NullIf("title", Value("")), "test_type__name")))
    if search:
        tests = tests.filter(Q(title__icontains=search) | Q(test_type__name__icontains=search)
                             | Q(engagement__name__icontains=search)
                             | Q(engagement__product__name__icontains=search))
    tags = next((c for c in conditions if c.field == "tags"), None)
    if tags is not None:
        tests = tests.filter(id__in=Test.objects.filter(tags__name__icontains=tags.value).values("id"))
    tests = apply_conditions(tests, [c for c in conditions if c.field != "tags"], TEST_FIELDS)
    order, expressions = order_expressions(order, TEST_ORDERING, DEFAULT_TEST_ORDER, F("id").desc())
    return tests.order_by(*expressions), order


def permitted_test_ids(user, permission, test_ids):
    """The subset of ``test_ids`` the user holds ``permission`` on (one query, none for staff-only actions)."""
    return set(_authorized_tests(user, permission).filter(id__in=test_ids).values_list("id", flat=True))


def all_test_filter_options(user):
    """Filter choices: test types, assets, environments and leads that occur in the user's tests (one query each)."""
    tests = _authorized_tests(user, Permissions.Test_View).order_by()
    test_types = (Test_Type.objects.filter(id__in=tests.values("test_type_id")).order_by("name")
                  .values_list("id", "name"))
    assets = live(get_authorized_products(Permissions.Product_View, user)).order_by("name").values_list("id", "name")
    environments = (Development_Environment.objects.filter(id__in=tests.values("environment_id")).order_by("name")
                    .values_list("id", "name"))
    leads = (Dojo_User.objects.filter(id__in=tests.values("lead_id")).order_by("username")
             .values_list("id", "username"))
    return {"test_type": list(test_types), "asset": list(assets), "environment": list(environments),
            "lead": list(leads)}


def _new_test_engagement_queryset(user):
    with impersonate(user):
        return live(get_authorized_engagements(Permissions.Test_Add))


def new_test_engagements(user, search="", limit=50):
    """Engagements the user may add tests to (the New Test dialog): active first, then by name."""
    engagements = _new_test_engagement_queryset(user).order_by("-active", "name", "id").select_related("product")
    if search:
        engagements = engagements.filter(Q(name__icontains=search) | Q(product__name__icontains=search))
    return list(engagements[:limit])


def can_add_tests(user):
    """Whether the user may add a test to any engagement (the New Test button)."""
    return _new_test_engagement_queryset(user).exists()


# --------------------------------------------------------------------------------------------------
# Risk Acceptances list
# --------------------------------------------------------------------------------------------------

# Public column key -> ORM lookup on the annotated risk acceptance queryset. ``host`` is matched through a subquery.
# ``pro_expired`` (the expiration date has passed) and ``pro_handled`` (expiration_date_handled is set) are named so
# they never shadow ``Risk_Acceptance.is_expired``, the OSS property (handled) that the row menu and My Work read.
# The Command Center outcome drills link here with decision, expiration, expired and expiration_handled.
RISK_ACCEPTANCE_FIELDS = {
    "recommendation": "recommendation",
    "decision": "decision",
    "owner": "owner_id",
    "accepted_by": "accepted_by",
    "expiration": "expiration_date__date",
    "expired": "pro_expired",
    "expiration_handled": "pro_handled",
    "accepted_findings": "accepted_count",
    "notes": "notes_count",
    "host": "host",
}
RISK_ACCEPTANCE_ORDERING = {
    "id": ("id", False),
    "name": ("name", False),
    "recommendation": ("recommendation", False),
    "decision": ("decision", False),
    "owner": ("owner__username", False),
    "accepted_by": ("accepted_by", True),
    "expiration": ("expiration_date", True),
    "accepted_findings": ("accepted_count", False),
    "notes": ("notes_count", False),
    "created": ("created", False),
}
DEFAULT_RISK_ACCEPTANCE_ORDER = "-created"


def authorized_risk_acceptances(user):
    """``get_authorized_risk_acceptances`` for ``user`` (it reads the user from crum)."""
    with impersonate(user):
        return live_risk_acceptances(get_authorized_risk_acceptances(Permissions.Risk_Acceptance))


def risk_acceptance_rows(user, *, search="", conditions=(), order=None):
    """
    The Risk Acceptances list: the user's records with exact accepted-finding and note counts, the engagement id
    (a reverse M2M, so ``Min`` rather than a per-row join) and Pro's expired flag (the expiration date has passed).
    """
    now = timezone.now()
    rows = (authorized_risk_acceptances(user).order_by()
            .select_related("owner")
            .annotate(accepted_count=Count("accepted_findings", distinct=True, filter=live_q(Finding, "accepted_findings__")),
                      notes_count=Count("notes", distinct=True),
                      eid=Min("engagement__id"),
                      # isnull=False keeps "Never" rows FALSE rather than NULL, so expired=false matches them.
                      pro_expired=ExpressionWrapper(Q(expiration_date__isnull=False, expiration_date__lte=now),
                                                    output_field=BooleanField()),
                      pro_handled=ExpressionWrapper(Q(expiration_date_handled__isnull=False),
                                                    output_field=BooleanField())))
    if search:
        rows = rows.filter(Q(name__icontains=search) | Q(accepted_by__icontains=search)
                           | Q(owner__username__icontains=search))
    host = next((c for c in conditions if c.field == "host"), None)
    if host is not None:
        rows = rows.filter(id__in=LocationFindingReference.objects
                           .filter(location__url__host__icontains=host.value)
                           .values("finding__risk_acceptance"))
    rows = apply_conditions(rows, [c for c in conditions if c.field != "host"], RISK_ACCEPTANCE_FIELDS)
    order, expressions = order_expressions(order, RISK_ACCEPTANCE_ORDERING, DEFAULT_RISK_ACCEPTANCE_ORDER,
                                           F("id").desc())
    return rows.order_by(*expressions), order


def risk_acceptance_hosts(ra_ids):
    """``{risk acceptance id: [host, ...]}`` for a page: each URL host of the accepted findings once (one query)."""
    hosts = {}
    pairs = (LocationFindingReference.objects
             .filter(finding__risk_acceptance__in=ra_ids, location__url__isnull=False)
             .values_list("finding__risk_acceptance", "location__url__host").distinct()
             .order_by("finding__risk_acceptance", "location__url__host"))
    for ra_id, host in pairs:
        if host:
            hosts.setdefault(ra_id, []).append(host)
    return hosts


def risk_acceptance_engagements(user, engagement_ids):
    """``{engagement id: full risk acceptance enabled}`` for the engagements on a page the user may edit (one query)."""
    with impersonate(user):
        engagements = live(get_authorized_engagements(Permissions.Engagement_Edit))
    return dict(engagements.filter(id__in=engagement_ids).order_by()
                .values_list("id", "product__enable_full_risk_acceptance"))


def risk_acceptance_owner_options(user):
    """Owners of the risk acceptances the user can see (one query)."""
    owners = authorized_risk_acceptances(user).order_by().values("owner_id")
    return list(Dojo_User.objects.filter(id__in=owners).order_by("username").values_list("id", "username"))


def _risk_acceptance_add_engagement_queryset(user):
    with impersonate(user):
        engagements = live(get_authorized_engagements(Permissions.Engagement_Edit))
    return engagements.filter(product__enable_full_risk_acceptance=True)


def risk_acceptance_add_engagements(user, search="", limit=50):
    """Engagements the user may add a full risk acceptance to (the New Risk Acceptance dialog)."""
    engagements = (_risk_acceptance_add_engagement_queryset(user).order_by("-active", "name", "id")
                   .select_related("product"))
    if search:
        engagements = engagements.filter(Q(name__icontains=search) | Q(product__name__icontains=search))
    return list(engagements[:limit])


def can_add_risk_acceptances(user):
    return _risk_acceptance_add_engagement_queryset(user).exists()
