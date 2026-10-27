"""
Posture score, formula v1: Pro's published model, ported as pure functions (no database access).

The score runs from 0 to 1000 and is the rounded sum of five weighted components. Each component's
``value`` is a 0..1 ratio and its ``points`` are ``weight * value``:

========================  ======  ===================================================================
component                 weight  value
========================  ======  ===================================================================
severity_burden           300     hyperbolic: 25 / (25 + density), density = sum(weight * open by
                                  severity) / assets assessed (Critical 10, High 5, Medium 2, Low 1)
sla_posture               200     ratio: (SLA-tracked open - breached) / SLA-tracked open; 1.0 when
                                  nothing is tracked
coverage_confidence       200     ratio: assets scanned in the last 90 days / all assets
exploit_pressure          150     exponential decay: 0.5 ** (open KEV findings / 4), sharpened by the
                                  EPSS p90 of the rest of the open backlog at share 0.5
automation_health         150     ratio: rule actions / (rule actions + manual closures) in the
                                  90-day window; 0.5 when idle
========================  ======  ===================================================================

Bands: strong >= 800, needs attention >= 600, at risk below.

The weights, constants and the first four components reproduce Pro's demo numbers exactly (see the
unit tests). Two details are not observable on Pro and are documented assumptions:

* EPSS sharpening: ``value = 0.5 ** (kev_open / 4) * (1 - 0.5 * epss_p90)``, where ``epss_p90`` is the
  90th percentile EPSS score of the open, non-KEV findings that have an EPSS score. With no EPSS data
  the basis is ``no_epss_data`` and only the KEV term applies (as on Pro).
* Automation without a rules ledger: DefectDojo OSS keeps no ledger of rule actions, so
  ``rule_actions_window`` is ``None`` and the component takes the published neutral value (0.5) with
  basis ``no_rules_ledger`` instead of claiming zero automation.

Inputs are additive per asset (see ``merge_inputs``), so the score of any scope is computed from the sum of
its assets' rows; the EPSS p90 is therefore taken from a 100-bin histogram (``epss_hist``), which merges by
addition.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

FORMULA_VERSION = 1
PUBLISHED_AT = "2026-09-01"
SUMMARY = "Initial published model: severity burden, SLA posture, coverage, exploit pressure, automation."

SCALE_MIN = 0
SCALE_MAX = 1000

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_WEIGHTS = {"Critical": 10, "High": 5, "Medium": 2, "Low": 1, "Info": 0}
BURDEN_HALF_DENSITY = 25
KEV_HALF_LIFE = 4
EPSS_PRESSURE_SHARE = 0.5
COVERAGE_WINDOW_DAYS = 90
MTTR_WINDOW_DAYS = 90
SLA_NEUTRAL_VALUE = 1.0
AUTOMATION_NEUTRAL_VALUE = 0.5
EPSS_P90 = 0.9
EPSS_BINS = 100  # histogram resolution for the additive EPSS percentile (0.01)

CONSTANTS = {
    "severity_weights": SEVERITY_WEIGHTS,
    "burden_half_density": BURDEN_HALF_DENSITY,
    "kev_half_life": KEV_HALF_LIFE,
    "epss_pressure_share": EPSS_PRESSURE_SHARE,
    "coverage_window_days": COVERAGE_WINDOW_DAYS,
    "mttr_window_days": MTTR_WINDOW_DAYS,
    "sla_neutral_value": SLA_NEUTRAL_VALUE,
    "automation_neutral_value": AUTOMATION_NEUTRAL_VALUE,
}


@dataclass(frozen=True)
class Band:
    key: str
    min: int
    color: str
    label: str


BANDS = (
    Band("strong", 800, "success", "Strong"),
    Band("needs_attention", 600, "warning", "Needs Attention"),
    Band("at_risk", 0, "danger", "At Risk"),
)


@dataclass(frozen=True)
class Component:
    key: str
    label: str
    weight: int
    sentence: str
    normalization: str
    params: Mapping


COMPONENTS = (
    Component(
        "severity_burden", "Open severity burden", 300,
        "Open findings, weighted by severity and sized against the assets you actually assess. "
        "Fixing criticals and highs raises this fastest.",
        "hyperbolic", {"weights": SEVERITY_WEIGHTS, "half_density": BURDEN_HALF_DENSITY},
    ),
    Component(
        "sla_posture", "SLA posture", 200,
        "The share of SLA-tracked open findings still inside their SLA. Clearing breaches raises it.",
        "ratio", {"neutral_when_untracked": SLA_NEUTRAL_VALUE},
    ),
    Component(
        "coverage_confidence", "Coverage confidence", 200,
        "The share of assets scanned in the last 90 days. Any asset that has never been scanned counts "
        "against you here, not as zero findings.",
        "ratio", {"window_days": COVERAGE_WINDOW_DAYS},
    ),
    Component(
        "exploit_pressure", "Exploit pressure", 150,
        "Open findings on known-exploited vulnerabilities, sharpened by how exploitable the rest of the open "
        "backlog looks (EPSS). Each KEV finding is an absolute penalty, no matter how large your estate is.",
        "exponential_decay", {"kev_half_life": KEV_HALF_LIFE, "epss_pressure_share": EPSS_PRESSURE_SHARE},
    ),
    Component(
        "automation_health", "Automation health", 150,
        "How much of the day's triage never needed a human: rule actions as a share of all handled findings "
        "in the window.",
        "ratio", {"neutral_when_idle": AUTOMATION_NEUTRAL_VALUE},
    ),
)
COMPONENT_BY_KEY = {component.key: component for component in COMPONENTS}

# Inputs. Every value is additive across assets: ints sum, dicts sum per key, None means "not recorded".
INT_INPUTS = (
    "sla_breached_total", "sla_tracked_open", "past_sla_critical_high", "kev_open", "epss_scored_open",
    "prioritized_open", "actionable_open", "products_total", "products_assessed", "scanned_90d", "scanned_30d",
    "vulnerable_assets", "mitigated_in_window", "mttr_seconds_sum_window", "manual_closures_window",
    "resolved_on_day",
)
DICT_INPUTS = ("open_by_severity", "epss_hist")
NULLABLE_INPUTS = ("rule_actions_window",)

BASIS_LABELS = {
    "no_epss_data": "No EPSS Data",
    "no_rules_ledger": "No Rules Ledger",
    "idle": "Idle",
    "untracked": "Nothing SLA-Tracked",
    "no_assets": "No Assets",
}


def empty_inputs() -> dict:
    inputs = dict.fromkeys(INT_INPUTS, 0)
    inputs["open_by_severity"] = dict.fromkeys(SEVERITIES, 0)
    inputs["epss_hist"] = {}
    inputs["rule_actions_window"] = None
    return inputs


def merge_inputs(rows: Iterable[Mapping]) -> dict:
    """Sum per-asset input rows into one scope. ``rule_actions_window`` stays None only if no row recorded it."""
    total = empty_inputs()
    for row in rows:
        for key in INT_INPUTS:
            total[key] += int(row.get(key) or 0)
        for key in DICT_INPUTS:
            for sub, count in (row.get(key) or {}).items():
                total[key][sub] = total[key].get(sub, 0) + int(count or 0)
        rule_actions = row.get("rule_actions_window")
        if rule_actions is not None:
            total["rule_actions_window"] = (total["rule_actions_window"] or 0) + int(rule_actions)
    return total


def epss_bin(score: float) -> int:
    """Histogram bin (0..99) of an EPSS score."""
    return min(EPSS_BINS - 1, max(0, math.floor(float(score) * EPSS_BINS)))


def epss_p90(hist: Mapping) -> float | None:
    """90th percentile of an EPSS histogram, rounded up to the bin's upper edge (None when empty)."""
    counts = {int(key): int(value) for key, value in (hist or {}).items() if int(value or 0) > 0}
    total = sum(counts.values())
    if not total:
        return None
    rank = math.ceil(EPSS_P90 * total)
    running = 0
    for bucket in sorted(counts):
        running += counts[bucket]
        if running >= rank:
            return round(min(1.0, (bucket + 1) / EPSS_BINS), 2)
    return 1.0  # pragma: no cover - unreachable, the loop always reaches the rank


def burden_density(inputs: Mapping) -> float:
    weighted = sum(SEVERITY_WEIGHTS[sev] * int((inputs.get("open_by_severity") or {}).get(sev) or 0)
                   for sev in SEVERITIES)
    assessed = int(inputs.get("products_assessed") or 0)
    if not weighted:
        return 0.0
    return weighted / max(assessed, 1)


def component_value(key: str, inputs: Mapping) -> tuple[float, str]:
    """(value 0..1, basis) of one component."""
    if key == "severity_burden":
        return BURDEN_HALF_DENSITY / (BURDEN_HALF_DENSITY + burden_density(inputs)), "normal"
    if key == "sla_posture":
        tracked = int(inputs.get("sla_tracked_open") or 0)
        if tracked <= 0:
            return SLA_NEUTRAL_VALUE, "untracked"
        breached = min(int(inputs.get("sla_breached_total") or 0), tracked)
        return (tracked - breached) / tracked, "normal"
    if key == "coverage_confidence":
        total = int(inputs.get("products_total") or 0)
        if total <= 0:
            return 0.0, "no_assets"
        return min(int(inputs.get("scanned_90d") or 0), total) / total, "normal"
    if key == "exploit_pressure":
        kev_term = 0.5 ** (int(inputs.get("kev_open") or 0) / KEV_HALF_LIFE)
        p90 = epss_p90(inputs.get("epss_hist") or {})
        if p90 is None:
            return kev_term, "no_epss_data"
        return kev_term * (1 - EPSS_PRESSURE_SHARE * p90), "normal"
    if key == "automation_health":
        rule_actions = inputs.get("rule_actions_window")
        if rule_actions is None:
            return AUTOMATION_NEUTRAL_VALUE, "no_rules_ledger"
        manual = int(inputs.get("manual_closures_window") or 0)
        if rule_actions + manual <= 0:
            return AUTOMATION_NEUTRAL_VALUE, "idle"
        return rule_actions / (rule_actions + manual), "normal"
    msg = f"unknown component {key!r}"
    raise KeyError(msg)


def band_for(score: int) -> Band:
    for band in BANDS:
        if score >= band.min:
            return band
    return BANDS[-1]  # pragma: no cover - the last band starts at 0


def score_of(inputs: Mapping) -> int:
    return round(sum(c.weight * component_value(c.key, inputs)[0] for c in COMPONENTS))


# ----------------------------------------------------------------------------------------------------
# Levers: recompute the score with one input changed ("at least", because fixing things also tends to
# improve other components).
# ----------------------------------------------------------------------------------------------------

def _clear_sla(inputs):
    inputs["sla_breached_total"] = 0
    inputs["past_sla_critical_high"] = 0


def _scan_never_scanned(inputs):
    inputs["products_assessed"] = inputs["products_total"]
    inputs["scanned_90d"] = inputs["products_total"]


def _rescan_stale(inputs):
    inputs["scanned_90d"] = max(inputs["scanned_90d"], inputs["products_assessed"])


def _fix_criticals(inputs):
    inputs["open_by_severity"] = {**inputs["open_by_severity"], "Critical": 0}


def _fix_kev(inputs):
    inputs["kev_open"] = 0


@dataclass(frozen=True)
class Lever:
    key: str
    component: str
    template: str  # str.format with {count} and {assets}
    count: callable
    apply: callable


LEVERS = (
    Lever("clear_sla_breaches", "sla_posture", "Clear the {count} SLA breaches",
          lambda i: int(i.get("sla_breached_total") or 0), _clear_sla),
    Lever("scan_never_scanned", "coverage_confidence", "Scan the {count} never-scanned {assets}",
          lambda i: max(0, int(i.get("products_total") or 0) - int(i.get("products_assessed") or 0)),
          _scan_never_scanned),
    Lever("rescan_stale", "coverage_confidence", "Rescan the {count} {assets} not scanned in 90 days",
          lambda i: max(0, int(i.get("products_assessed") or 0) - int(i.get("scanned_90d") or 0)), _rescan_stale),
    Lever("fix_criticals", "severity_burden", "Fix the {count} open Criticals",
          lambda i: int((i.get("open_by_severity") or {}).get("Critical") or 0), _fix_criticals),
    Lever("fix_known_exploited", "exploit_pressure", "Fix the {count} known exploited findings",
          lambda i: int(i.get("kev_open") or 0), _fix_kev),
)
MAX_LEVERS = 3


def _copy(inputs: Mapping) -> dict:
    merged = merge_inputs([inputs])
    merged["rule_actions_window"] = inputs.get("rule_actions_window")
    return merged


def levers(inputs: Mapping, score: int | None = None) -> list[dict]:
    """Every lever that would raise the score, best first: {key, component, count, delta, projected_score}."""
    current = score_of(inputs) if score is None else score
    found = []
    for lever in LEVERS:
        count = lever.count(inputs)
        if count <= 0:
            continue
        changed = _copy(inputs)
        lever.apply(changed)
        projected = score_of(changed)
        if projected > current:
            found.append({"key": lever.key, "component": lever.component, "count": count,
                          "delta": projected - current, "projected_score": projected})
    found.sort(key=lambda row: (-row["delta"], row["key"]))
    return found


def lever_text(lever: Mapping, *, assets: str = "assets", thousands: bool = True) -> str:
    template = next(item.template for item in LEVERS if item.key == lever["key"])
    count = f"{lever['count']:,}" if thousands else str(lever["count"])
    return template.format(count=count, assets=assets)


def compute(inputs: Mapping) -> dict:
    """The full posture for one scope: score, band, components (with their best lever) and top levers."""
    components = []
    total = 0.0
    for component in COMPONENTS:
        value, basis = component_value(component.key, inputs)
        points = component.weight * value
        total += points
        components.append({
            "key": component.key, "label": component.label, "weight": component.weight,
            "value": round(value, 4), "points": round(points, 1), "contribution": round(points, 1),
            "max_contribution": component.weight, "direction": "higher_is_better", "basis": basis,
            "sentence": component.sentence, "lever": None,
        })
    score = round(total)
    all_levers = levers(inputs, score)
    for component in components:
        best = next((lever for lever in all_levers if lever["component"] == component["key"]), None)
        if best:
            component["lever"] = {k: best[k] for k in ("key", "count", "delta", "projected_score")}
    band = band_for(score)
    worst = max(components, key=lambda c: (c["weight"] - c["points"], c["weight"]))
    return {
        "score": score, "band": band.key, "band_label": band.label, "band_color": band.color,
        "components": components, "levers": all_levers[:MAX_LEVERS],
        "most_lost": {"key": worst["key"], "label": worst["label"], "weight": worst["weight"],
                      "lost": round(worst["weight"] - worst["points"])},
    }


def display_inputs(inputs: Mapping) -> dict:
    """Pro's receipt shape: the histogram is replaced by the percentile it yields."""
    shown = {key: value for key, value in inputs.items() if key not in {"epss_hist", "resolved_on_day"}}
    shown["epss_p90_open"] = epss_p90(inputs.get("epss_hist") or {})
    return shown


def formula_document() -> dict:
    """The published formula (same shape as Pro's posture_formula endpoint)."""
    summary = {"version": FORMULA_VERSION, "published_at": PUBLISHED_AT, "summary": SUMMARY}
    return {
        **summary,
        "scale": {"min": SCALE_MIN, "max": SCALE_MAX,
                  "bands": [{"key": band.key, "min": band.min, "color": band.color} for band in BANDS]},
        "constants": CONSTANTS,
        "components": [
            {"key": c.key, "label": c.label, "weight": c.weight, "direction": "higher_is_better",
             "sentence": c.sentence, "normalization": {"type": c.normalization, "params": dict(c.params)}}
            for c in COMPONENTS
        ],
        "assumptions": [
            ("exploit_pressure: value = 0.5 ** (kev_open / kev_half_life) * (1 - epss_pressure_share * epss_p90), "
             "where epss_p90 is the 90th percentile EPSS score of open non-KEV findings with an EPSS score."),
            "automation_health: without a rules ledger the published neutral value applies (basis no_rules_ledger).",
        ],
        "current_version": FORMULA_VERSION,
        "versions": [summary],
    }
