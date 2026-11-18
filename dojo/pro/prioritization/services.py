"""
Finding Priority and Risk: the prioritization engine.

DefectDojo Pro's scoring formula is proprietary. This module reproduces its *structure* (per-factor
multipliers, a severity min/medium/max table, risk bands at 10/47/66/100 % of the Urgent threshold,
and floors/ceilings applied in Pro's order) with a formula of our own, documented here and on the
engine view page. Numbers will not match Pro's; the semantics do.

Formula
-------
For finding ``f`` on asset ``a`` scored by engine ``e``. Every ``s_*`` is one of the engine's
multipliers (0.00x-2.00x; 0.00x excludes the term). ``W`` is the severity weight
(Critical 5, High 4, Medium 3, Low 2, Info 1)::

    S  severity        = s_severity       x BASE[severity]          BASE: Critical 35, High 25, Medium 15, Low 5, Info 0
    E  exploitability  = s_exploitability x 15 x W x X              X = 1.0 when CISA KEV lists one of f's CVEs,
                                                                         else sqrt(EPSS probability), else 0 (no data)
    P  endpoints       = s_endpoints      x 10 x min(n, 24) / 24    n = f's active endpoints / locations
    R  reachability    = s_reachability   x 8 x W x r               r = Reachable (Runtime) 1.0, Reachable (Static) 0.75,
                                                                         Potentially Reachable 0.5, Unknown / Unreachable 0
    A  asset factor    = 1 + s_criticality x 0.50 x c               c = very high 1.0, high 0.75, medium 0.5, low 0.25,
                           + s_records     x 0.25 x u                    very low 0.1, none / not set 0
                           + s_revenue     x 0.25 x v               u = log10(1 + user records) / 7     (10M records = 1)
                           + s_external    x 0.25 x [external]      v = log10(1 + revenue) / 9          (1B revenue = 1)
                           + s_internet    x 0.50 x [internet]      [x] = 1 when the asset flag is set, else 0

    priority = (S + E + P + R) x A

EPSS is a skewed probability (most CVEs score below 1 %), so its square root spreads it across the
term. Asset attributes that are not set add nothing: the engine never boosts on data it does not have.

Rules, applied after the formula in Pro's order:

1. **Manual override**: a finding whose priority was set by hand is not recalculated.
2. **Actively-exploited floor**: when CISA KEV lists one of the finding's CVEs, priority is raised to the
   floor band's threshold if it is below it (never lowered).
3. **Reachable floor**: when reachability is confirmed (runtime or static), priority is raised to the floor
   band's threshold if it is below it.
4. **Unreachable ceiling**: when the finding is reported unreachable with at least the engine's minimum
   confidence, priority is capped at the ceiling band's threshold. Never applied to actively-exploited findings.

Bands and score: Low <= low threshold < Medium <= medium threshold < Needs Action <= needs-action threshold
< Urgent. ``risk_score = round(100 x priority / urgent threshold)``, capped at 100.

Normalization table (the engine edit preview): *Minimum* is the severity term alone on an asset with no
attributes; *Medium* puts every evidence term and asset attribute at half strength; *Maximum* puts them all
at full strength. Recommended thresholds are the Critical maximum x 0.10 / 0.47 / 0.66 / 1.00.
"""
from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from django.db import transaction
from django.db.models import Count
from django.utils import timezone

from dojo.pro import hooks
from dojo.pro.archived import live
from dojo.pro.prioritization.constants import (
    BAND_ORDER,
    CONFIRMED_REACHABLE,
    DEFAULT_ENGINE_NAME,
    SCALAR_FIELDS,
    SEVERITIES,
    SEVERITY_BASE,
    SEVERITY_WEIGHT,
    THRESHOLD_RATIOS,
    Reachability,
    RiskBand,
)

if TYPE_CHECKING:
    from datetime import date

logger = logging.getLogger(__name__)

EXPLOIT_MAGNITUDE = 15.0
REACHABILITY_MAGNITUDE = 8.0
ENDPOINT_MAGNITUDE = 10.0
ENDPOINT_CAP = 24
USER_RECORDS_REFERENCE_LOG10 = 7.0   # 10,000,000 records
REVENUE_REFERENCE_LOG10 = 9.0        # 1,000,000,000 revenue

ASSET_WEIGHTS = {
    "business_criticality": ("product_business_criticality_scalar", 0.50),
    "user_records": ("product_user_records_ratio_scalar", 0.25),
    "revenue": ("product_revenue_ratio_scalar", 0.25),
    "external_audience": ("product_external_audience_scalar", 0.25),
    "internet_accessible": ("product_internet_accessible_scalar", 0.50),
}
CRITICALITY_VALUE = {"very high": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "very low": 0.1, "none": 0.0}
REACHABILITY_VALUE = {
    Reachability.REACHABLE_RUNTIME: 1.0,
    Reachability.REACHABLE_STATIC: 0.75,
    Reachability.POTENTIALLY_REACHABLE: 0.5,
    Reachability.UNKNOWN: 0.0,
    Reachability.UNREACHABLE: 0.0,
}
FACTORS_VERSION = 1
RECALC_CHUNK_SIZE = 1000


# --------------------------------------------------------------------------------------------------
# Pure scoring
# --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class FindingInputs:
    severity: str
    epss_score: float | None = None
    known_exploited: bool = False
    kev_date: date | None = None
    endpoint_count: int = 0
    reachability: str = Reachability.UNKNOWN
    reachability_confidence: float | None = None


@dataclass(frozen=True)
class AssetInputs:
    business_criticality: str | None = None
    user_records: int | None = None
    revenue: float | None = None
    external_audience: bool = False
    internet_accessible: bool = False


@dataclass
class PriorityResult:
    priority: float
    risk: str
    risk_score: int
    bands: list[int]
    factors: dict = field(default_factory=dict)


def _r(value, digits=4):
    return round(float(value), digits)


def thresholds_of(engine) -> list[float]:
    return [float(engine.low_risk_threshold), float(engine.medium_risk_threshold),
            float(engine.needs_action_risk_threshold), float(engine.urgent_risk_threshold)]


def band_threshold(engine, band) -> float:
    return thresholds_of(engine)[BAND_ORDER.index(band)]


def band_for(priority: float, thresholds: list[float]) -> str:
    """Low <= t0 < Medium <= t1 < Needs Action <= t2 < Urgent (a threshold belongs to the band below it)."""
    for band, threshold in zip(BAND_ORDER[:3], thresholds[:3], strict=True):
        if priority <= threshold:
            return band
    return RiskBand.URGENT


def _half_up(value: float) -> int:
    return math.floor(value + 0.5)


def risk_score_for(priority: float, urgent_threshold: float) -> int:
    if urgent_threshold <= 0:
        return 0
    return max(0, min(100, _half_up(100.0 * priority / urgent_threshold)))


def risk_bands(thresholds: list[float]) -> list[int]:
    """Each threshold as a % of Urgent, e.g. [10, 47, 66, 100] (the gauge's chunk boundaries)."""
    urgent = thresholds[3]
    if urgent <= 0:
        return [10, 47, 66, 100]
    return [risk_score_for(t, urgent) for t in thresholds[:3]] + [100]


def finite_or_none(value) -> float | None:
    """A float, or None for a missing, non-numeric, NaN or infinite input: garbage is "no data", never a maximum."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def exploit_evidence(epss_score: float | None, *, known_exploited: bool) -> tuple[float, str]:
    if known_exploited:
        return 1.0, "kev"
    score = finite_or_none(epss_score)
    if score is not None:
        return math.sqrt(max(0.0, min(1.0, score))), "epss"
    return 0.0, "none"


def user_records_ratio(user_records) -> float | None:
    if user_records is None:
        return None
    return min(1.0, math.log10(1 + max(0, user_records)) / USER_RECORDS_REFERENCE_LOG10)


def revenue_ratio(revenue) -> float | None:
    if revenue is None:
        return None
    return min(1.0, math.log10(1 + max(0.0, float(revenue))) / REVENUE_REFERENCE_LOG10)


def asset_factor(asset: AssetInputs, engine) -> tuple[float, dict]:
    revenue = finite_or_none(asset.revenue)
    values = {
        "business_criticality": (CRITICALITY_VALUE.get((asset.business_criticality or "").lower())
                                 if asset.business_criticality else None),
        "user_records": user_records_ratio(asset.user_records),
        "revenue": revenue_ratio(revenue),
        "external_audience": 1.0 if asset.external_audience else 0.0,
        "internet_accessible": 1.0 if asset.internet_accessible else 0.0,
    }
    raw = {
        "business_criticality": asset.business_criticality,
        "user_records": asset.user_records,
        "revenue": revenue,
        "external_audience": bool(asset.external_audience),
        "internet_accessible": bool(asset.internet_accessible),
    }
    factor = 1.0
    terms = {}
    for key, (scalar_field, weight) in ASSET_WEIGHTS.items():
        scalar = float(getattr(engine, scalar_field))
        evidence = values[key]
        points = scalar * weight * (evidence or 0.0)
        factor += points
        terms[key] = {"value": raw[key], "evidence": None if evidence is None else _r(evidence),
                      "weight": weight, "scalar": _r(scalar, 2), "points": _r(points)}
    return factor, terms


def _apply_floor(priority, engine, band, rule, reason, adjustments):
    target = band_threshold(engine, band)
    if priority < target:
        adjustments.append({"rule": rule, "band": str(band), "from": _r(priority, 2), "to": _r(target, 2),
                            "reason": reason})
        return target
    return priority


def compute_priority(finding: FindingInputs, asset: AssetInputs, engine) -> PriorityResult:
    """
    Score one finding. Pure: no database access; ``engine`` is any object with the engine's fields.

    Returns the priority (2 dp), its risk band, the 0-100 risk score, the band boundaries in % and a
    ``factors`` dict that explains every term (rendered as the "Why this priority" breakdown).
    """
    severity = finding.severity if finding.severity in SEVERITY_BASE else "Info"
    weight = SEVERITY_WEIGHT[severity]
    s_sev = float(engine.finding_severity_scalar)
    s_exp = float(engine.finding_external_score_scalar)
    s_end = float(engine.finding_endpoints_ratio_scalar)
    s_reach = float(engine.finding_reachability_scalar)

    severity_points = s_sev * SEVERITY_BASE[severity]
    epss = finite_or_none(finding.epss_score)
    x, x_source = exploit_evidence(epss, known_exploited=finding.known_exploited)
    exploit_points = s_exp * EXPLOIT_MAGNITUDE * weight * x
    endpoint_count = max(0, int(finding.endpoint_count or 0))
    endpoint_ratio = min(endpoint_count, ENDPOINT_CAP) / ENDPOINT_CAP
    endpoint_points = s_end * ENDPOINT_MAGNITUDE * endpoint_ratio
    reachability = finding.reachability or Reachability.UNKNOWN
    r = REACHABILITY_VALUE.get(reachability, 0.0)
    reach_points = s_reach * REACHABILITY_MAGNITUDE * weight * r

    base_points = severity_points + exploit_points + endpoint_points + reach_points
    factor, asset_terms = asset_factor(asset, engine)
    computed = base_points * factor
    priority = computed

    adjustments: list[dict] = []
    thresholds = thresholds_of(engine)
    actively_exploited = bool(finding.known_exploited)
    if actively_exploited and engine.actively_exploited_risk_floor:
        reason = "Listed in the CISA Known Exploited Vulnerabilities catalog"
        if finding.kev_date:
            reason += f" (added {finding.kev_date.isoformat()})"
        priority = _apply_floor(priority, engine, engine.actively_exploited_risk_floor,
                                "actively_exploited_floor", reason, adjustments)
    if reachability in CONFIRMED_REACHABLE and engine.reachable_risk_floor:
        priority = _apply_floor(priority, engine, engine.reachable_risk_floor, "reachable_floor",
                                f"Vulnerable code is {Reachability(reachability).label}", adjustments)
    confidence = finding.reachability_confidence
    if (reachability == Reachability.UNREACHABLE and engine.unreachable_risk_ceiling and not actively_exploited
            and confidence is not None and confidence >= float(engine.unreachable_ceiling_min_confidence)):
        ceiling = band_threshold(engine, engine.unreachable_risk_ceiling)
        if priority > ceiling:
            adjustments.append({"rule": "unreachable_ceiling", "band": str(engine.unreachable_risk_ceiling),
                                "from": _r(priority, 2), "to": _r(ceiling, 2),
                                "reason": f"Reported unreachable with {confidence:.0%} confidence"})
            priority = ceiling

    priority = round(priority, 2)
    band = band_for(priority, thresholds)
    bands = risk_bands(thresholds)
    factors = {
        "v": FACTORS_VERSION,
        "severity": {"value": severity, "base": SEVERITY_BASE[severity], "scalar": _r(s_sev, 2),
                     "points": _r(severity_points)},
        "exploitability": {"source": x_source, "epss": epss, "kev": actively_exploited,
                           "kev_date": finding.kev_date.isoformat() if finding.kev_date else None,
                           "evidence": _r(x), "weight": weight, "scalar": _r(s_exp, 2),
                           "points": _r(exploit_points)},
        "endpoints": {"count": endpoint_count, "evidence": _r(endpoint_ratio), "scalar": _r(s_end, 2),
                      "points": _r(endpoint_points)},
        "reachability": {"value": str(reachability), "evidence": _r(r), "weight": weight, "scalar": _r(s_reach, 2),
                         "points": _r(reach_points)},
        "base_points": _r(base_points),
        "asset": {"factor": _r(factor), "terms": asset_terms},
        "computed_priority": _r(computed, 2),
        "adjustments": adjustments,
        "thresholds": [_r(t, 2) for t in thresholds],
        "bands": bands,
    }
    return PriorityResult(priority=priority, risk=str(band), risk_score=risk_score_for(priority, thresholds[3]),
                          bands=bands, factors=factors)


def normalization_table(engine) -> dict:
    """
    Pro's ``calculate_normalization_thresholds`` contract: min/medium/max priority per severity plus the
    recommended thresholds (Critical maximum x 0.10 / 0.47 / 0.66 / 1.00).
    """
    s_sev = float(engine.finding_severity_scalar)
    s_exp = float(engine.finding_external_score_scalar)
    s_end = float(engine.finding_endpoints_ratio_scalar)
    s_reach = float(engine.finding_reachability_scalar)
    asset_span = sum(float(getattr(engine, f)) * w for f, w in ASSET_WEIGHTS.values())
    table = {}
    for severity in SEVERITIES:
        weight = SEVERITY_WEIGHT[severity]
        sev = s_sev * SEVERITY_BASE[severity]
        full = s_exp * EXPLOIT_MAGNITUDE * weight + s_end * ENDPOINT_MAGNITUDE + s_reach * REACHABILITY_MAGNITUDE * weight
        table[severity.lower()] = {
            "min_priority": round(sev, 2),
            "mid_priority": round((sev + 0.5 * full) * (1 + 0.5 * asset_span), 2),
            "max_priority": round((sev + full) * (1 + asset_span), 2),
        }
    top = table["critical"]["max_priority"]
    table["risk_thresholds"] = {name: round(top * ratio, 2) for name, ratio in THRESHOLD_RATIOS.items()}
    return table


def recommended_thresholds(engine) -> dict:
    return normalization_table(engine)["risk_thresholds"]


# --------------------------------------------------------------------------------------------------
# Engine lookups
# --------------------------------------------------------------------------------------------------

def get_default_engine():
    from dojo.pro.prioritization.models import PrioritizationEngine  # noqa: PLC0415 -- app registry

    return (PrioritizationEngine.objects.filter(is_default=True).first()
            or PrioritizationEngine.objects.filter(name=DEFAULT_ENGINE_NAME).first())


def engine_for_product(product):
    from dojo.pro.prioritization.models import ProductPrioritization  # noqa: PLC0415 -- app registry

    assignment = ProductPrioritization.objects.select_related("engine").filter(product_id=product.id).first()
    return assignment.engine if assignment else get_default_engine()


def risk_scoring_available() -> bool:
    """False when nothing has been scored yet: callers show "Risk scoring is not configured", never a band."""
    from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- app registry

    return FindingPriority.objects.exists()


# --------------------------------------------------------------------------------------------------
# Recalculation (Celery tasks call these; never call from a request for more than one finding)
# --------------------------------------------------------------------------------------------------

_FINDING_VALUES = (
    "id", "severity", "epss_score", "known_exploited", "kev_date",
    "test__engagement__product_id",
    "test__engagement__product__business_criticality",
    "test__engagement__product__user_records",
    "test__engagement__product__revenue",
    "test__engagement__product__external_audience",
    "test__engagement__product__internet_accessible",
    "pro_risk_inputs__reachability",
    "pro_risk_inputs__reachability_confidence",
)


def _endpoint_counts(finding_ids) -> dict[int, int]:
    from dojo.location.feature import locations_enabled  # noqa: PLC0415 -- app registry

    if locations_enabled():
        from dojo.location.models import LocationFindingReference  # noqa: PLC0415 -- app registry
        from dojo.location.status import FindingLocationStatus  # noqa: PLC0415 -- app registry

        rows = (LocationFindingReference.objects
                .filter(finding_id__in=finding_ids, status=FindingLocationStatus.Active)
                .values("finding_id").annotate(n=Count("id")).values_list("finding_id", "n"))
    else:
        from dojo.models import Endpoint_Status  # noqa: PLC0415 -- app registry

        rows = (Endpoint_Status.objects
                .filter(finding_id__in=finding_ids, mitigated=False, false_positive=False, out_of_scope=False,
                        risk_accepted=False)
                .values("finding_id").annotate(n=Count("id")).values_list("finding_id", "n"))
    return dict(rows)


def inputs_from_values(row: dict, endpoint_count: int) -> tuple[FindingInputs, AssetInputs]:
    finding = FindingInputs(
        severity=row["severity"],
        epss_score=row["epss_score"],
        known_exploited=bool(row["known_exploited"]),
        kev_date=row["kev_date"],
        endpoint_count=endpoint_count,
        reachability=row.get("pro_risk_inputs__reachability") or Reachability.UNKNOWN,
        reachability_confidence=row.get("pro_risk_inputs__reachability_confidence"),
    )
    asset = AssetInputs(
        business_criticality=row["test__engagement__product__business_criticality"],
        user_records=row["test__engagement__product__user_records"],
        revenue=row["test__engagement__product__revenue"],
        external_audience=bool(row["test__engagement__product__external_audience"]),
        internet_accessible=bool(row["test__engagement__product__internet_accessible"]),
    )
    return finding, asset


def _engines_and_assignments(product_ids):
    from dojo.pro.prioritization.models import PrioritizationEngine, ProductPrioritization  # noqa: PLC0415

    engines = {engine.id: engine for engine in PrioritizationEngine.objects.all()}
    default = next((e for e in engines.values() if e.is_default), None)
    assigned = dict(ProductPrioritization.objects.filter(product_id__in=product_ids)
                    .values_list("product_id", "engine_id"))
    return engines, default, assigned


def recalculate_finding_ids(finding_ids, *, chunk_size=RECALC_CHUNK_SIZE, changed_products: set[int] | None = None) -> dict:
    """
    Score active findings by id, in chunks: 4 queries to read a chunk, 1 upsert to write it.

    Overridden findings are skipped; rows whose result did not change are not rewritten. Inactive
    findings keep their last score (frozen when they were closed). Returns counts; ``changed_products``, when
    given, collects the asset of every rewritten row.
    """
    ids = sorted({int(i) for i in finding_ids})
    stats = {"scored": 0, "changed": 0, "overridden": 0, "unscored_no_engine": 0}
    for start in range(0, len(ids), chunk_size):
        _recalculate_chunk(ids[start:start + chunk_size], stats, changed_products=changed_products)
    return stats


def _recalculate_chunk(chunk, stats, *, changed_products: set[int] | None = None):
    from dojo.models import Finding  # noqa: PLC0415 -- app registry
    from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- app registry

    # Archived findings keep their last score (P3 3.7: archiving only hides); the nightly recalculation scores them
    # again once they are restored.
    rows = list(live(Finding.objects.filter(id__in=chunk, active=True)).values(*_FINDING_VALUES))
    if not rows:
        return
    row_ids = [row["id"] for row in rows]
    product_ids = {row["test__engagement__product_id"] for row in rows}
    engines, default, assigned = _engines_and_assignments(product_ids)
    endpoint_counts = _endpoint_counts(row_ids)
    existing = {fp.finding_id: fp for fp in FindingPriority.objects.filter(finding_id__in=row_ids)}
    now = timezone.now()
    upserts = []
    band_changed = []
    for row in rows:
        engine = engines.get(assigned.get(row["test__engagement__product_id"])) or default
        if engine is None:
            stats["unscored_no_engine"] += 1
            continue
        current = existing.get(row["id"])
        if current is not None and current.overridden:
            stats["overridden"] += 1
            continue
        finding_inputs, asset_inputs = inputs_from_values(row, endpoint_counts.get(row["id"], 0))
        result = compute_priority(finding_inputs, asset_inputs, engine)
        stats["scored"] += 1
        if (current is not None and current.engine_id == engine.id and current.priority == result.priority
                and current.risk == result.risk and current.risk_score == result.risk_score
                and current.factors == result.factors):
            continue
        stats["changed"] += 1
        if current is None or current.risk != result.risk:
            band_changed.append(row["id"])
        if changed_products is not None:
            changed_products.add(row["test__engagement__product_id"])
        upserts.append(FindingPriority(
            finding_id=row["id"], priority=result.priority, risk=result.risk, risk_score=result.risk_score,
            factors=result.factors, engine_id=engine.id, overridden=False, calculated_at=now,
        ))
    if upserts:
        FindingPriority.objects.bulk_create(
            upserts, batch_size=500, update_conflicts=True, unique_fields=["finding"],
            update_fields=["priority", "risk", "risk_score", "factors", "engine", "calculated_at"],
        )
    if band_changed:
        # Risk-based SLAs: a new band moves the deadline (no-op while the setting is off).
        from dojo.pro.prioritization import sla  # noqa: PLC0415 -- circular import

        sla.rewrite_findings_safely(band_changed, reason="rescored")


def iter_id_chunks(queryset, size=RECALC_CHUNK_SIZE):
    """Keyset-paginate a Finding queryset's ids so a full backfill never holds every id in memory."""
    last = 0
    while True:
        ids = list(queryset.filter(id__gt=last).order_by("id").values_list("id", flat=True)[:size])
        if not ids:
            return
        yield ids
        last = ids[-1]


def products_for_engine(engine):
    """Product ids scored by ``engine`` (the Default engine scores every asset without an assignment)."""
    from dojo.models import Product  # noqa: PLC0415 -- app registry
    from dojo.pro.prioritization.models import ProductPrioritization  # noqa: PLC0415 -- app registry

    if engine.is_default:
        others = ProductPrioritization.objects.exclude(engine=engine).values("product_id")
        return Product.objects.exclude(id__in=others).values("id")
    return ProductPrioritization.objects.filter(engine=engine).values("product_id")


def recalculate_queryset(queryset, *, changed_products: set[int] | None = None) -> dict:
    stats = {"scored": 0, "changed": 0, "overridden": 0, "unscored_no_engine": 0}
    for ids in iter_id_chunks(queryset.filter(active=True)):
        _recalculate_chunk(ids, stats, changed_products=changed_products)
    return stats


def recalculate_engine(engine, *, changed_products: set[int] | None = None) -> dict:
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    return recalculate_queryset(live(Finding.objects.filter(test__engagement__product_id__in=products_for_engine(engine))),
                                changed_products=changed_products)


def recalculate_product(product_id, *, changed_products: set[int] | None = None) -> dict:
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    return recalculate_queryset(live(Finding.objects.filter(test__engagement__product_id=product_id)),
                                changed_products=changed_products)


def recalculate_all() -> dict:
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    return recalculate_queryset(live(Finding.objects.all()))


# --------------------------------------------------------------------------------------------------
# Manual override (Pro: "Override Priority/Risk Calculation")
# --------------------------------------------------------------------------------------------------

def set_override(finding, *, priority: float, risk: str | None, user=None):
    """Pin a finding's priority (and optionally its band); recalculation then skips it."""
    from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- app registry

    engine = engine_for_product(finding.test.engagement.product)
    thresholds = thresholds_of(engine) if engine else [1.0, 2.0, 3.0, 4.0]
    band = risk or band_for(priority, thresholds)
    factors = {"v": FACTORS_VERSION, "override": {"by": getattr(user, "username", None),
                                                  "at": timezone.now().isoformat()},
               "thresholds": [_r(t, 2) for t in thresholds], "bands": risk_bands(thresholds)}
    with transaction.atomic():
        FindingPriority.objects.update_or_create(
            finding=finding,
            defaults={"priority": round(float(priority), 2), "risk": band,
                      "risk_score": risk_score_for(float(priority), thresholds[3]), "factors": factors,
                      "engine": engine, "overridden": True, "calculated_at": timezone.now()},
        )
    from dojo.pro.prioritization import sla  # noqa: PLC0415 -- circular import

    sla.rewrite_findings_safely([finding.id], reason="priority set by hand")
    hooks.run_risk_recalculated([finding.test.engagement.product_id])


def clear_override(finding):
    from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- app registry

    FindingPriority.objects.filter(finding=finding).update(overridden=False)
    changed_products: set[int] = set()
    recalculate_finding_ids([finding.id], changed_products=changed_products)
    hooks.run_risk_recalculated(changed_products)


def formula_terms(engine) -> list[dict]:
    """The formula with this engine's multipliers, for the engine view page (same constants as compute_priority)."""
    times, div = "\u00d7", "\u00f7"

    def m(name):
        return f"{float(getattr(engine, name)):.2f}"

    asset = " + ".join(
        f"{m(scalar)} {times} {weight:.2f} {times} {label}"
        for (scalar, weight), label in zip(ASSET_WEIGHTS.values(),
                                           ("criticality", "user records", "revenue", "external audience",
                                            "internet accessible"), strict=True)
    )
    return [
        {"term": "Severity", "expression": f"{m('finding_severity_scalar')} {times} base",
         "note": "Base: Critical 35, High 25, Medium 15, Low 5, Info 0."},
        {"term": "Exploitability",
         "expression": f"{m('finding_external_score_scalar')} {times} {EXPLOIT_MAGNITUDE:g} {times} severity weight {times} evidence",
         "note": "Evidence: 1 when CISA KEV lists one of the finding's CVEs, otherwise the square root of its EPSS "
                 "probability, 0 without EPSS data."},
        {"term": "Endpoints",
         "expression": f"{m('finding_endpoints_ratio_scalar')} {times} {ENDPOINT_MAGNITUDE:g} {times} min(active endpoints, "
                       f"{ENDPOINT_CAP}) {div} {ENDPOINT_CAP}",
         "note": "Active endpoints or locations of the finding."},
        {"term": "Reachability",
         "expression": f"{m('finding_reachability_scalar')} {times} {REACHABILITY_MAGNITUDE:g} {times} severity weight {times} evidence",
         "note": "Evidence: Reachable (Runtime) 1, Reachable (Static) 0.75, Potentially Reachable 0.5, "
                 "Unknown or Unreachable 0."},
        {"term": "Asset context", "expression": f"1 + {asset}",
         "note": "Criticality: very high 1, high 0.75, medium 0.5, low 0.25, very low 0.1. User records and revenue "
                 "are log-scaled (10M records, 1B revenue = 1). Attributes that are not set add nothing."},
    ]


def engine_scalar_rows(engine, scalars) -> list[dict]:
    """View-model rows for a multiplier card: Pro's "1.00x the base value", plus "(excluded)" at 0."""
    rows = []
    for name, label in scalars:
        value = float(getattr(engine, name))
        rows.append({"name": name, "label": label, "value": value, "excluded": abs(value) < 1e-9})
    return rows


def scalar_values(engine) -> dict:
    return {name: float(getattr(engine, name)) for name in SCALAR_FIELDS}
