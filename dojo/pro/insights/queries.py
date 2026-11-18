"""
Insights query layer: every number on the five Insights pages, computed in the database.

Rules this module keeps:

* **Fail closed.** Everything starts from ``get_authorized_findings(Permissions.Finding_View, user=user)``
  (or the authorized products for tests). No user, or an anonymous one, sees nothing.
* **Filters narrow, never widen.** ``InsightFilters`` is validated by ``ui.forms.InsightsFilterForm``
  against what the user may see; the scope intersects it with the authorized set anyway.
* **One grouped query per series.** Series rows are buckets, never findings: nothing here returns or
  iterates finding rows. Buckets are sparse (empty buckets are omitted, as in Pro).
* **Pro's data contracts.** Row keys are Pro's short keys (``t``, ``c``, ``ur``, ...). Risk keys are
  ``None`` when risk scoring is not available, never a default band.

Definitions:

* *Active* is OSS's open-findings query (``active=True``), so counts match the linked finding lists.
* *Within / outside SLA* (open findings): ``sla_expiration_date`` today or later / before today; findings
  without an SLA date are in neither.
* *Mitigated within SLA*: mitigated on or before ``sla_expiration_date``; no SLA date = "SLA Not Enforced".
* *Risk accepted on*: the earliest risk acceptance holding the finding; a simple risk acceptance has no
  record, so its last status update is used.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import date, timedelta
from functools import cached_property

from crum import impersonate
from django.db.models import (
    Avg,
    Count,
    DateField,
    DurationField,
    Exists,
    ExpressionWrapper,
    F,
    FloatField,
    Max,
    OuterRef,
    Q,
    Subquery,
    Value,
)
from django.db.models.functions import Ceil, Coalesce, Trunc, TruncDate
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import (
    IMPORT_CLOSED_FINDING,
    Finding,
    Product,
    Product_Type,
    Risk_Acceptance,
    Test,
    Test_Import_Finding_Action,
)
from dojo.pro.archived import live
from dojo.pro.insights.constants import (
    HIGH_EPSS,
    NOISE_ACTIONABLE,
    NOISE_DUPLICATE,
    NOISE_FALSE_POSITIVE,
    NOISE_REIMPORT,
    PRIORITY_BINS,
    PRIORITY_RISK_KEYS,
    RISK_BANDS,
    RISK_KEYS,
    SERIES_ROW_LIMIT,
    SEVERITIES,
    SEVERITY_KEYS,
    SUMMARY_ROW_LIMIT,
    TOP_N,
    bucket_for,
)
from dojo.pro.prioritization.constants import ACTIONABLE_BANDS
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types

ACTIVE = Q(active=True)
ALL = Q()
PRODUCT = "test__engagement__product"
PRODUCT_TYPE = "test__engagement__product__prod_type"
TOOL = "test__test_type__name"


# --------------------------------------------------------------------------------------------------
# Filters and scope
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class InsightFilters:

    """Validated filter bar values. Build it with ``ui.forms.InsightsFilterForm``, never from raw input."""

    date_range: int | None = None
    product_type_ids: tuple[int, ...] = ()
    product_ids: tuple[int, ...] = ()
    tags: tuple[str, ...] = ()
    # "Include Child Assets" (off by default): the selected assets' visible descendants over parent / contains links.
    include_child_assets: bool = False
    child_product_ids: tuple[int, ...] = ()
    # Set when the child assets could not be read (too many, or the read timed out): the numbers are unavailable.
    child_assets_unavailable: str = ""
    child_assets_unavailable_code: str = ""

    @property
    def scoped_product_ids(self) -> tuple[int, ...]:
        """The assets the numbers cover: the selection, plus its child assets when the switch is on."""
        return tuple(sorted({*self.product_ids, *self.child_product_ids}))

    @property
    def bucket(self) -> str:
        return bucket_for(self.date_range)

    def start_date(self, today: date) -> date | None:
        return today - timedelta(days=self.date_range) if self.date_range else None

    def as_params(self) -> dict[str, str]:
        """The canonical querystring values (Pro's names: comma-separated ids and tags)."""
        params = {}
        if self.date_range:
            params["date_range"] = str(self.date_range)
        if self.product_type_ids:
            params["product_types"] = ",".join(map(str, self.product_type_ids))
        if self.product_ids:
            params["products"] = ",".join(map(str, self.product_ids))
        if self.tags:
            params["tags"] = ",".join(self.tags)
        if self.include_child_assets:
            params["include_child_assets"] = "true"
        return params


def _is_authenticated(user) -> bool:
    return bool(user is not None and getattr(user, "is_authenticated", False))


def authorized_products(user):
    if not _is_authenticated(user):
        return Product.objects.none()
    return live(get_authorized_products(Permissions.Product_View, user=user))


def authorized_product_types(user):
    """Organizations the user can filter by: those holding at least one asset the user can view."""
    if not _is_authenticated(user):
        return Product_Type.objects.none()
    return Product_Type.objects.filter(id__in=authorized_products(user).values("prod_type_id")).order_by("name")


def authorized_findings(user):
    if not _is_authenticated(user):
        return Finding.objects.none()
    return live(get_authorized_findings(Permissions.Finding_View, user=user))


@dataclass
class InsightScope:

    """The authorized, filtered universe every Insights query reads from."""

    user: object
    filters: InsightFilters = field(default_factory=InsightFilters)
    today: date = field(default_factory=timezone.localdate)

    @property
    def bucket(self) -> str:
        return self.filters.bucket

    @property
    def start_date(self) -> date | None:
        return self.filters.start_date(self.today)

    @cached_property
    def risk_enabled(self) -> bool:
        from dojo.pro.prioritization.services import risk_scoring_available  # noqa: PLC0415 -- lazy import, avoids circular dependency

        return risk_scoring_available()

    @cached_property
    def unlisted_org_assets(self) -> dict[int, tuple[int, ...]]:
        """
        The assets the user may view, per organization the user may not view itself.

        Viewing an asset does not grant its organization: the organization page answers 403 and the OSS finding
        list rejects (and so silently drops) that organization as a filter. Drill links narrow such an
        organization by these assets instead. One query; empty for users who may view every organization.
        """
        if not _is_authenticated(self.user):
            return {}
        with impersonate(self.user):  # the OSS organization query reads the current user
            listable = live(get_authorized_product_types(Permissions.Product_Type_View)).order_by().values("id")
            rows = (authorized_products(self.user).exclude(prod_type_id__in=listable).order_by()
                    .values_list("prod_type_id", "id"))
            assets: dict[int, list[int]] = {}
            for org_id, asset_id in rows:
                assets.setdefault(org_id, []).append(asset_id)
        return {org_id: tuple(sorted(set(ids))) for org_id, ids in assets.items()}

    def assets_in_orgs(self, org_ids, limit: int, within=None) -> tuple[int, ...]:
        """
        The user's assets in ``org_ids`` (and in ``within`` when given), at most ``limit`` + 1 of them.
        Memoised per arguments: summary rows ask for the same organizations many times.
        """
        orgs = tuple(sorted({int(i) for i in org_ids}))
        only = None if within is None else tuple(sorted({int(i) for i in within}))
        key = (orgs, only, limit)
        memo = self.__dict__.setdefault("_assets_in_orgs", {})
        if key not in memo:
            unlisted = self.unlisted_org_assets
            if all(org_id in unlisted for org_id in orgs):
                ids = sorted({a for org_id in orgs for a in unlisted[org_id] if only is None or a in only})
            else:
                qs = authorized_products(self.user).filter(prod_type_id__in=orgs)
                if only is not None:
                    qs = qs.filter(id__in=only)
                ids = sorted(qs.order_by().values_list("id", flat=True)[:limit + 1])
            memo[key] = tuple(ids[:limit + 1])
        return memo[key]

    def _tagged_finding_ids(self):
        return Finding.objects.filter(tags__name__in=self.filters.tags).values("pk")

    @cached_property
    def findings(self):
        qs = authorized_findings(self.user)
        if self.start_date:
            qs = qs.filter(date__gte=self.start_date)
        if self.filters.product_type_ids:
            qs = qs.filter(**{f"{PRODUCT_TYPE}_id__in": self.filters.product_type_ids})
        if self.filters.product_ids:
            qs = qs.filter(**{f"{PRODUCT}_id__in": self.filters.scoped_product_ids})
        if self.filters.tags:
            # A subquery, not a join: a finding with two matching tags is still one finding.
            qs = qs.filter(pk__in=self._tagged_finding_ids())
        return qs

    @cached_property
    def tests(self):
        """Tests on authorized assets, dated by when they were performed (``target_start``)."""
        qs = live(Test.objects.filter(engagement__product__in=authorized_products(self.user)))
        if self.start_date:
            qs = qs.filter(target_start__date__gte=self.start_date)
        if self.filters.product_type_ids:
            qs = qs.filter(engagement__product__prod_type_id__in=self.filters.product_type_ids)
        if self.filters.product_ids:
            qs = qs.filter(engagement__product_id__in=self.filters.scoped_product_ids)
        if self.filters.tags:
            qs = qs.filter(pk__in=Finding.objects.filter(tags__name__in=self.filters.tags).values("test_id"))
        return qs

    def trunc(self, expression):
        """Bucket start (a date) of a date, datetime or expression, in the active time zone."""
        return Trunc(expression, self.bucket, output_field=DateField())

    def current_bucket(self) -> date:
        """Start of the bucket that contains today (the "most recent period")."""
        today = self.today
        if self.bucket == "week":
            return today - timedelta(days=today.weekday())
        if self.bucket == "month":
            return today.replace(day=1)
        if self.bucket == "year":
            return today.replace(month=1, day=1)
        return today


# --------------------------------------------------------------------------------------------------
# Building blocks
# --------------------------------------------------------------------------------------------------


def _iso(value) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _days(value) -> float | None:
    """A database duration (timedelta) as fractional days."""
    if value is None:
        return None
    return round(value.total_seconds() / 86400.0, 4)


def _round(value, digits=4):
    return None if value is None else round(float(value), digits)


def severity_counts(base=ALL, keys=SEVERITY_KEYS, severities=SEVERITIES) -> dict:
    return {keys[s]: Count("id", filter=base & Q(severity=s)) for s in severities}


def risk_counts(scope: InsightScope, base=ALL, keys=RISK_KEYS) -> dict:
    if not scope.risk_enabled:
        return {}
    return {keys[band]: Count("id", filter=base & Q(pro_priority__risk=band)) for band in RISK_BANDS}


def _with_null_risk(scope: InsightScope, row: dict, keys=RISK_KEYS) -> dict:
    """Risk keys are present in every row; ``None`` means risk scoring is not available."""
    if not scope.risk_enabled:
        for key in keys.values():
            row[key] = None
    return row


def series(scope: InsightScope, queryset, date_expression, aggregates: dict, *, risk_keys=None) -> list[dict]:
    """One GROUP BY: ``[{d: bucket start, **aggregates}]`` ordered by bucket, empty buckets omitted."""
    rows = (queryset.annotate(_bucket=scope.trunc(date_expression))
            .exclude(_bucket__isnull=True)
            .values("_bucket").annotate(**aggregates).order_by("_bucket")[:SERIES_ROW_LIMIT])
    result = []
    for row in rows:
        out = {"d": _iso(row.pop("_bucket"))}
        out.update(row)
        if risk_keys is not None:
            _with_null_risk(scope, out, risk_keys)
        result.append(out)
    return result


def _age(today: date):
    return ExpressionWrapper(Value(today, output_field=DateField()) - F("date"), output_field=DurationField())


def _time_to_remediation():
    return ExpressionWrapper(TruncDate("mitigated") - F("date"), output_field=DurationField())


def _mitigated(scope: InsightScope):
    return scope.findings.filter(is_mitigated=True, mitigated__isnull=False)


def _risk_accepted_on():
    """When the finding was risk accepted: its earliest risk acceptance, else its last status update."""
    first_acceptance = (Risk_Acceptance.objects.filter(accepted_findings=OuterRef("pk"))
                        .order_by("created").values("created")[:1])
    return Coalesce(Subquery(first_acceptance), F("last_status_update"))


def _risk_accepted(scope: InsightScope):
    return scope.findings.filter(risk_accepted=True)


def _sla_split():
    """Mitigated within / outside SLA / SLA not enforced, for findings annotated with ``_md`` (mitigated date)."""
    return {
        "mws": Count("id", filter=Q(sla_expiration_date__isnull=False, _md__lte=F("sla_expiration_date"))),
        "mos": Count("id", filter=Q(sla_expiration_date__isnull=False, _md__gt=F("sla_expiration_date"))),
        "mns": Count("id", filter=Q(sla_expiration_date__isnull=True)),
    }


# --------------------------------------------------------------------------------------------------
# Shared series (Executive, Program, Remediation, Tool)
# --------------------------------------------------------------------------------------------------


def findings_fixed(scope: InsightScope) -> list[dict]:
    return series(scope, _mitigated(scope), "mitigated", {"t": Count("id")})


def products_tested(scope: InsightScope) -> list[dict]:
    return series(scope, scope.tests, "target_start", {"t": Count("engagement__product", distinct=True)})


def tests_performed(scope: InsightScope) -> list[dict]:
    return series(scope, scope.tests, "target_start", {"t": Count("id")})


def average_time_to_remediation(scope: InsightScope) -> list[dict]:
    rows = series(scope, _mitigated(scope), "mitigated", {"a": Avg(_time_to_remediation())})
    for row in rows:
        row["a"] = _days(row["a"])
    return rows


def epss_score_by_tool(scope: InsightScope) -> list[dict]:
    rows = (scope.findings.filter(epss_score__isnull=False).values(TOOL)
            .annotate(avg=Avg("epss_score"), t=Count("id")).order_by("-avg", TOOL)[:SUMMARY_ROW_LIMIT])
    return [{"dtt": row[TOOL], "avg": _round(row["avg"]), "t": row["t"]} for row in rows]


def latest(rows: list[dict], scope: InsightScope, key="t"):
    """Value in the current period. Buckets are sparse, so a missing current bucket is a true zero."""
    current = scope.current_bucket().isoformat()
    for row in rows:
        if row["d"] == current:
            return row[key]
    return 0


# --------------------------------------------------------------------------------------------------
# Executive Insights
# --------------------------------------------------------------------------------------------------


def summary_aggregates(scope: InsightScope) -> dict:
    """The 14 columns of Pro's summary tables (risk columns only when risk scoring is available)."""
    today = scope.today
    return {
        "t": Count("id", filter=ACTIVE),
        "v": Count("id", filter=ACTIVE & Q(verified=True)),
        **severity_counts(ACTIVE, severities=SEVERITIES[:4]),
        **risk_counts(scope, ACTIVE),
        "ra": Count("id", filter=Q(risk_accepted=True)),
        "fp": Count("id", filter=Q(false_p=True)),
        "ws": Count("id", filter=ACTIVE & Q(sla_expiration_date__gte=today)),
        "os": Count("id", filter=ACTIVE & Q(sla_expiration_date__lt=today)),
    }


def executive_summary(scope: InsightScope) -> dict:
    aggregates = summary_aggregates(scope)
    overall = _with_null_risk(scope, scope.findings.aggregate(**aggregates))

    by_type = (scope.findings.values(f"{PRODUCT_TYPE}_id", f"{PRODUCT_TYPE}__name").annotate(**aggregates)
               .order_by("-t", f"{PRODUCT_TYPE}__name")[:SUMMARY_ROW_LIMIT])
    product_type_rows = []
    for row in by_type:
        out = {"dptid": row.pop(f"{PRODUCT_TYPE}_id"), "dpt": row.pop(f"{PRODUCT_TYPE}__name")}
        out.update(row)
        product_type_rows.append(_with_null_risk(scope, out))

    by_product = (scope.findings.values(f"{PRODUCT}_id", f"{PRODUCT}__name").annotate(**aggregates)
                  .order_by("-t", f"{PRODUCT}__name")[:SUMMARY_ROW_LIMIT])
    product_rows = []
    for row in by_product:
        out = {"dpid": row.pop(f"{PRODUCT}_id"), "dp": row.pop(f"{PRODUCT}__name")}
        out.update(row)
        product_rows.append(_with_null_risk(scope, out))

    counts = scope.findings.aggregate(pt=Count(f"{PRODUCT_TYPE}_id", distinct=True),
                                      p=Count(f"{PRODUCT}_id", distinct=True))
    return {
        "overall_summary": [overall],
        "product_types_count": counts["pt"],
        "product_type_summary": product_type_rows,
        "products_count": counts["p"],
        "product_summary": product_rows,
    }


def status_over_time(scope: InsightScope) -> list[dict]:
    """Active findings by discovery date, mitigated by mitigation date, risk accepted by acceptance date."""
    merged: dict[str, dict] = {}
    parts = (
        ("a", series(scope, scope.findings.filter(ACTIVE), "date", {"n": Count("id")})),
        ("m", series(scope, _mitigated(scope), "mitigated", {"n": Count("id")})),
        ("r", series(scope, _risk_accepted(scope), _risk_accepted_on(), {"n": Count("id")})),
    )
    for key, rows in parts:
        for row in rows:
            merged.setdefault(row["d"], {"d": row["d"], "a": 0, "m": 0, "r": 0})[key] = row["n"]
    return [merged[d] for d in sorted(merged)]


def severity_over_time(scope: InsightScope) -> list[dict]:
    """Active findings by discovery bucket, by severity and (when scored) by risk."""
    aggregates = {**severity_counts(), **risk_counts(scope)}
    return series(scope, scope.findings.filter(ACTIVE), "date", aggregates, risk_keys=RISK_KEYS)


def active_age_by_severity(scope: InsightScope) -> list[dict]:
    rows = {row["severity"]: row["avg"] for row in
            scope.findings.filter(ACTIVE).values("severity").annotate(avg=Avg(_age(scope.today))).order_by()}
    return [{"severity": s, "avg": _days(rows[s])} for s in SEVERITIES if s in rows]


def active_age_by_risk(scope: InsightScope) -> list[dict]:
    if not scope.risk_enabled:
        return []
    rows = {row["pro_priority__risk"]: row["avg"] for row in
            scope.findings.filter(ACTIVE, pro_priority__risk__isnull=False).values("pro_priority__risk")
            .annotate(avg=Avg(_age(scope.today))).order_by()}
    return [{"risk": str(band), "avg": _days(rows[band])} for band in RISK_BANDS if band in rows]


def mitigated_over_time(scope: InsightScope) -> list[dict]:
    return series(scope, _mitigated(scope).annotate(_md=TruncDate("mitigated")), "mitigated", _sla_split())


# --------------------------------------------------------------------------------------------------
# Priority Insights (every function returns empty data when risk scoring is not available)
# --------------------------------------------------------------------------------------------------


def _scored_active(scope: InsightScope):
    return scope.findings.filter(ACTIVE, pro_priority__isnull=False)


def priority_summary(scope: InsightScope) -> dict:
    if not scope.risk_enabled:
        return {"u": None, "na": None, "m": None, "l": None, "avg": None}
    row = _scored_active(scope).aggregate(**risk_counts(scope, keys=PRIORITY_RISK_KEYS),
                                          avg=Avg("pro_priority__priority"))
    row["avg"] = _round(row["avg"], 2)
    return row


def average_risk_over_time(scope: InsightScope) -> list[dict]:
    if not scope.risk_enabled:
        return []
    rows = series(scope, _scored_active(scope), "date", {"ar": Avg("pro_priority__risk_score")})
    for row in rows:
        row["ar"] = _round(row["ar"], 2)
    return rows


def _actionable_counts(scope: InsightScope) -> dict:
    return {
        "u": Count("id", filter=Q(pro_priority__risk=ACTIONABLE_BANDS[0])),
        "na": Count("id", filter=Q(pro_priority__risk=ACTIONABLE_BANDS[1])),
    }


def products_by_risk_category(scope: InsightScope) -> list[dict]:
    if not scope.risk_enabled:
        return []
    rows = (scope.findings.filter(ACTIVE, pro_priority__risk__in=ACTIONABLE_BANDS)
            .values(f"{PRODUCT}_id", f"{PRODUCT}__name").annotate(**_actionable_counts(scope))
            .order_by("-u", "-na", f"{PRODUCT}__name")[:TOP_N])
    return [{"l": r[f"{PRODUCT}__name"], "pid": r[f"{PRODUCT}_id"], "u": r["u"], "na": r["na"]} for r in rows]


def components_by_risk_category(scope: InsightScope) -> list[dict]:
    if not scope.risk_enabled:
        return []
    rows = (scope.findings.filter(ACTIVE, pro_priority__risk__in=ACTIONABLE_BANDS)
            .exclude(component_name__isnull=True).exclude(component_name="")
            .values("component_name").annotate(**_actionable_counts(scope))
            .order_by("-u", "-na", "component_name")[:TOP_N])
    return [{"l": r["component_name"], "u": r["u"], "na": r["na"]} for r in rows]


def total_by_risk_category(scope: InsightScope) -> list[dict]:
    if not scope.risk_enabled:
        return []
    counts = dict(scope.findings.filter(ACTIVE, pro_priority__risk__isnull=False).values("pro_priority__risk")
                  .annotate(t=Count("id")).order_by().values_list("pro_priority__risk", "t"))
    return [{"risk": str(band), "t": counts.get(band, 0)} for band in RISK_BANDS]


def risk_accepted_over_time_by_risk(scope: InsightScope) -> list[dict]:
    if not scope.risk_enabled:
        return []
    return series(scope, _risk_accepted(scope), _risk_accepted_on(), risk_counts(scope, keys=PRIORITY_RISK_KEYS))


def _priority_scale(scope: InsightScope) -> float:
    """Top of the histogram: the highest Urgent threshold of any engine, or the highest priority seen."""
    from dojo.pro.prioritization.models import PrioritizationEngine  # noqa: PLC0415 -- lazy import, avoids circular dependency

    top_threshold = PrioritizationEngine.objects.aggregate(m=Max("urgent_risk_threshold"))["m"] or 0
    top_priority = _scored_active(scope).aggregate(m=Max("pro_priority__priority"))["m"] or 0
    return max(float(top_threshold), float(top_priority), 1.0)


def _nice_step(raw: float) -> float:
    exponent = math.floor(math.log10(raw)) if raw > 0 else 0
    for factor in (1, 2, 2.5, 5, 10):
        step = factor * 10 ** exponent
        if step >= raw:
            return step
    return 10 ** (exponent + 1)


def priority_distribution(scope: InsightScope) -> dict:
    """Active findings in 12 equal priority bands (label = band upper bound), highest band first."""
    if not scope.risk_enabled:
        return {"step": None, "bands": []}
    step = _nice_step(_priority_scale(scope) / PRIORITY_BINS)
    band = Ceil(ExpressionWrapper(F("pro_priority__priority") / Value(float(step)), output_field=FloatField()))
    counts = dict(_scored_active(scope).annotate(_band=band).values("_band").annotate(t=Count("id"))
                  .order_by().values_list("_band", "t"))
    bins = [0] * PRIORITY_BINS
    for band, total in counts.items():
        index = min(max(int(band or 0), 1), PRIORITY_BINS) - 1
        bins[index] += total
    labels = [step * (i + 1) for i in range(PRIORITY_BINS)]
    bands = [{"band": f"{label:g}", "t": bins[i]} for i, label in enumerate(labels)]
    return {"step": step, "bands": list(reversed(bands))}


def active_age_by_risk_category(scope: InsightScope) -> list[dict]:
    """Pro's client averaged one row per finding; here the database returns one average per band."""
    return [{"r": row["risk"], "age": row["avg"]} for row in active_age_by_risk(scope)]


def _mitigated_actionable(scope: InsightScope):
    return _mitigated(scope).filter(pro_priority__risk__in=ACTIONABLE_BANDS, sla_expiration_date__isnull=False)\
        .annotate(_md=TruncDate("mitigated"))


def mitigated_within_sla_by_risk(scope: InsightScope) -> list[dict]:
    if not scope.risk_enabled:
        return []
    return series(scope, _mitigated_actionable(scope).filter(_md__lte=F("sla_expiration_date")), "mitigated",
                  {"c": Count("id")})


def mitigated_outside_of_sla_by_risk(scope: InsightScope) -> list[dict]:
    if not scope.risk_enabled:
        return []
    return series(scope, _mitigated_actionable(scope).filter(_md__gt=F("sla_expiration_date")), "mitigated",
                  {"c": Count("id")})


def prioritized_findings(scope: InsightScope):
    """Active findings, highest priority first (unscored last), for the Prioritized Findings table."""
    return (scope.findings.filter(ACTIVE)
            .select_related("test__engagement__product", "test__test_type", "pro_priority")
            .order_by(F("pro_priority__priority").desc(nulls_last=True), "id"))


# --------------------------------------------------------------------------------------------------
# Program Insights
# --------------------------------------------------------------------------------------------------

_DUPLICATE = Q(duplicate=True)
_FALSE_POSITIVE = Q(duplicate=False, false_p=True)
_REIMPORT = Q(duplicate=False, false_p=False, _closed_by_reimport=True)
_ACTIONABLE = Q(duplicate=False, false_p=False, _closed_by_reimport=False)


def noise_annotated(findings):
    closed_by_reimport = Test_Import_Finding_Action.objects.filter(finding=OuterRef("pk"), action=IMPORT_CLOSED_FINDING)
    return findings.annotate(_closed_by_reimport=Exists(closed_by_reimport))


def _noise_findings(scope: InsightScope):
    return noise_annotated(scope.findings)


def _noise_aggregates() -> dict:
    return {
        "act": Count("id", filter=_ACTIONABLE),
        "dup": Count("id", filter=_DUPLICATE),
        "fp": Count("id", filter=_FALSE_POSITIVE),
        "ria": Count("id", filter=_REIMPORT),
    }


def noise_totals(scope: InsightScope) -> dict:
    return _noise_findings(scope).aggregate(**_noise_aggregates())


def efficiency_increase(scope: InsightScope, totals: dict | None = None) -> dict:
    """Share of findings suppressed as noise (duplicate, false positive, closed by reimport), in percent."""
    totals = totals or noise_totals(scope)
    total = sum(totals.values())
    suppressed = totals["dup"] + totals["fp"] + totals["ria"]
    return {"efficiency_increase": round(100.0 * suppressed / total, 4) if total else None}


def noise_reduction_by_category(scope: InsightScope, totals: dict | None = None) -> list[dict]:
    totals = totals or noise_totals(scope)
    return [
        {"category": NOISE_ACTIONABLE, "t": totals["act"]},
        {"category": NOISE_DUPLICATE, "t": totals["dup"]},
        {"category": NOISE_FALSE_POSITIVE, "t": totals["fp"]},
        {"category": NOISE_REIMPORT, "t": totals["ria"]},
    ]


def _estimates():
    from dojo.pro.insights.models import InsightsSettings  # noqa: PLC0415 -- lazy import, avoids circular dependency

    return InsightsSettings.load()


def noise_reduction_categories_over_time(scope: InsightScope) -> list[dict]:
    """Noise by discovery bucket, plus ``s``: estimated analyst hours saved on the suppressed findings."""
    hours = _estimates().hours_per_finding
    rows = series(scope, _noise_findings(scope), "date", _noise_aggregates())
    for row in rows:
        row["s"] = round(hours * (row["dup"] + row["fp"] + row["ria"]), 4)
    return rows


def cumulative_cost_savings(scope: InsightScope) -> list[dict]:
    """Running estimated cost saved per category (cost per suppressed finding x cumulative count)."""
    cost = float(_estimates().cost_saved_per_finding)
    running = {"dup": 0, "fp": 0, "ria": 0}
    result = []
    for row in series(scope, _noise_findings(scope), "date", _noise_aggregates()):
        for key in running:
            running[key] += row[key]
        result.append({"d": row["d"], **{key: round(cost * value, 2) for key, value in running.items()}})
    return result


# --------------------------------------------------------------------------------------------------
# Remediation Insights
# --------------------------------------------------------------------------------------------------


def remediation_summary(scope: InsightScope) -> dict:
    row = scope.findings.annotate(_md=TruncDate("mitigated")).aggregate(
        open_count=Count("id", filter=ACTIVE),
        open_critical_high_count=Count("id", filter=ACTIVE & Q(severity__in=("Critical", "High"))),
        epss_score_count=Count("id", filter=ACTIVE & Q(epss_score__gte=HIGH_EPSS)),
        mitigated_with_sla=Count("id", filter=Q(is_mitigated=True, mitigated__isnull=False,
                                                 sla_expiration_date__isnull=False)),
        mitigated_in_sla=Count("id", filter=Q(is_mitigated=True, mitigated__isnull=False,
                                               sla_expiration_date__isnull=False, _md__lte=F("sla_expiration_date"))),
    )
    with_sla = row.pop("mitigated_with_sla")
    in_sla = row.pop("mitigated_in_sla")
    row["mitigated_within_sla"] = round(100.0 * in_sla / with_sla, 2) if with_sla else None
    row["mitigated_with_sla_count"] = with_sla
    return row


def open_over_time(scope: InsightScope) -> list[dict]:
    """
    Running total of open findings at the end of each bucket: opened (by discovery date) minus fixed
    (by mitigation date), over findings that are open now or were fixed. O(buckets), two grouped queries.
    """
    population = scope.findings.filter(ACTIVE | Q(is_mitigated=True, mitigated__isnull=False))
    opened = {row["d"]: row["n"] for row in series(scope, population, "date", {"n": Count("id")})}
    fixed = {row["d"]: row["n"] for row in series(scope, _mitigated(scope), "mitigated", {"n": Count("id")})}
    running = 0
    result = []
    for bucket in sorted(set(opened) | set(fixed)):
        running += opened.get(bucket, 0) - fixed.get(bucket, 0)
        result.append({"d": bucket, "rt": running})
    return result


def risk_accepted_over_time(scope: InsightScope) -> list[dict]:
    aggregates = {**severity_counts(), **risk_counts(scope)}
    return series(scope, _risk_accepted(scope), _risk_accepted_on(), aggregates, risk_keys=RISK_KEYS)


def _past_sla(scope: InsightScope):
    return scope.findings.filter(ACTIVE, sla_expiration_date__lt=scope.today)


def _manager_label(first, last, username) -> str:
    if first or last:
        return ", ".join(part for part in (last, first) if part)
    return username or ""


def past_sla_by_product(scope: InsightScope) -> list[dict]:
    manager = f"{PRODUCT}__product_manager"
    rows = (_past_sla(scope).values(f"{PRODUCT}_id", f"{PRODUCT}__name", f"{manager}__first_name",
                                    f"{manager}__last_name", f"{manager}__username")
            .annotate(t=Count("id")).order_by("-t", f"{PRODUCT}__name")[:SUMMARY_ROW_LIMIT])
    return [{"dp": r[f"{PRODUCT}__name"], "pid": r[f"{PRODUCT}_id"],
             "pm": _manager_label(r[f"{manager}__first_name"], r[f"{manager}__last_name"], r[f"{manager}__username"]),
             "t": r["t"]} for r in rows]


def past_sla_by_product_type(scope: InsightScope) -> list[dict]:
    rows = (_past_sla(scope).values(f"{PRODUCT_TYPE}_id", f"{PRODUCT_TYPE}__name", f"{PRODUCT}_id", f"{PRODUCT}__name")
            .annotate(t=Count("id")).order_by(f"{PRODUCT_TYPE}__name", "-t")[:SUMMARY_ROW_LIMIT])
    return [{"dpt": r[f"{PRODUCT_TYPE}__name"], "dptid": r[f"{PRODUCT_TYPE}_id"], "dp": r[f"{PRODUCT}__name"],
             "pid": r[f"{PRODUCT}_id"], "t": r["t"]} for r in rows]


def past_sla_by_severity_by_product(scope: InsightScope) -> list[dict]:
    aggregates = {"t": Count("id"), **severity_counts(), **risk_counts(scope)}
    rows = (_past_sla(scope).values(f"{PRODUCT}_id", f"{PRODUCT}__name").annotate(**aggregates)
            .order_by("-t", f"{PRODUCT}__name")[:TOP_N])
    result = []
    for row in rows:
        out = {"dp": row.pop(f"{PRODUCT}__name"), "pid": row.pop(f"{PRODUCT}_id")}
        out.update(row)
        result.append(_with_null_risk(scope, out))
    return result


# --------------------------------------------------------------------------------------------------
# Tool Insights
# --------------------------------------------------------------------------------------------------


def tools_in_use_count(scope: InsightScope) -> dict:
    return scope.findings.aggregate(tools_in_use_count=Count("test__test_type", distinct=True))


def false_positive_by_tool(scope: InsightScope) -> list[dict]:
    rows = (scope.findings.filter(false_p=True).values("test__test_type_id", TOOL).annotate(t=Count("id"))
            .order_by("-t", TOOL)[:SUMMARY_ROW_LIMIT])
    return [{"dtt": r[TOOL], "ttid": r["test__test_type_id"], "t": r["t"]} for r in rows]


def top_ten_tools_by_severity(scope: InsightScope) -> list[dict]:
    rows = (scope.findings.values("test__test_type_id", TOOL).annotate(t=Count("id"), **severity_counts())
            .order_by("-t", TOOL)[:TOP_N])
    result = []
    for row in rows:
        out = {"dtt": row.pop(TOOL), "ttid": row.pop("test__test_type_id")}
        out.update(row)
        result.append(out)
    return result


def severity_by_tool_over_time(scope: InsightScope) -> list[dict]:
    aggregates = {"t": Count("id"), **severity_counts(), **risk_counts(scope)}
    rows = (scope.findings.annotate(_bucket=scope.trunc("date")).values("_bucket", "test__test_type_id", TOOL)
            .annotate(**aggregates).order_by("-_bucket", "-t", TOOL)[:SERIES_ROW_LIMIT])
    result = []
    for row in rows:
        out = {"d": _iso(row.pop("_bucket")), "dtt": row.pop(TOOL), "ttid": row.pop("test__test_type_id")}
        out.update(row)
        result.append(_with_null_risk(scope, out))
    return result


def severity_by_tool_over_time_counts(scope: InsightScope) -> dict:
    aggregates = {"t": Count("id"), **severity_counts(), **risk_counts(scope)}
    return _with_null_risk(scope, scope.findings.aggregate(**aggregates))


# --------------------------------------------------------------------------------------------------
# Chart registry: page -> chart key -> function(scope). The JSON endpoint serves exactly these.
# --------------------------------------------------------------------------------------------------

CHARTS = {
    "executive": {
        "summary": lambda scope: {"summary": executive_summary(scope)},
        "status_over_time": status_over_time,
        "severity_over_time": severity_over_time,
        "findings_fixed": findings_fixed,
        "products_tested": products_tested,
        "tests_performed": tests_performed,
        "average_time_to_remediation": average_time_to_remediation,
        "active_age_by_severity": active_age_by_severity,
        "active_age_by_risk": active_age_by_risk,
        "epss_score_by_tool": epss_score_by_tool,
        "mitigated_over_time": mitigated_over_time,
    },
    "priority": {
        "summary": lambda scope: {"summary": priority_summary(scope)},
        "average_risk_over_time": average_risk_over_time,
        "products_by_risk_category": products_by_risk_category,
        "components_by_risk_category": components_by_risk_category,
        "total_by_risk_category": total_by_risk_category,
        "risk_accepted_over_time": risk_accepted_over_time_by_risk,
        "priority_distribution": priority_distribution,
        "active_age_by_risk_category": active_age_by_risk_category,
        "mitigated_within_sla_by_risk": mitigated_within_sla_by_risk,
        "mitigated_outside_of_sla_by_risk": mitigated_outside_of_sla_by_risk,
    },
    "program": {
        "findings_fixed": findings_fixed,
        "products_tested": products_tested,
        "tests_performed": tests_performed,
        "efficiency_increase": efficiency_increase,
        "noise_reduction_by_category": noise_reduction_by_category,
        "noise_reduction_categories_over_time": noise_reduction_categories_over_time,
        "cumulative_cost_savings": cumulative_cost_savings,
    },
    "remediation": {
        "summary": lambda scope: {"summary": remediation_summary(scope)},
        "open_over_time": open_over_time,
        "average_time_to_remediation": average_time_to_remediation,
        "risk_accepted_over_time": risk_accepted_over_time,
        "past_sla_by_product": past_sla_by_product,
        "past_sla_by_product_type": past_sla_by_product_type,
        "past_sla_by_severity_by_product": past_sla_by_severity_by_product,
    },
    "tool": {
        "tools_in_use_count": tools_in_use_count,
        "false_positive_by_tool": false_positive_by_tool,
        "top_ten_tools_by_severity": top_ten_tools_by_severity,
        "severity_by_tool_over_time": severity_by_tool_over_time,
        "severity_by_tool_over_time_counts": severity_by_tool_over_time_counts,
        "epss_score_by_tool": epss_score_by_tool,
    },
}
