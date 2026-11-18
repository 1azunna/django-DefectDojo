"""
Risk display for templates.

    {% load pro_prioritization %}
    {% pro_prefetch_risk findings %}     once before a finding loop: 1 query for the whole page
    {% risk_gauge finding %}             Pro's band label + 4-chunk gauge with the "Risk Score of N" tooltip
    {% risk_tag finding %}               a band tag (dd-tag--urgent / --needs-action / --risk-medium / --risk-low)

An unscored finding renders an em dash with the reason, never a default band.
"""
import logging
from datetime import date

from django import template
from django.db.models import Prefetch, prefetch_related_objects
from django.utils.translation import gettext as _

from dojo.pro.prioritization.constants import BAND_ORDER, BAND_SLUG, Reachability, RiskBand

register = template.Library()
logger = logging.getLogger(__name__)

DEFAULT_BANDS = [10, 47, 66, 100]
TAG_CLASS = {
    RiskBand.URGENT: "dd-tag--urgent",
    RiskBand.NEEDS_ACTION: "dd-tag--needs-action",
    RiskBand.MEDIUM: "dd-tag--risk-medium",
    RiskBand.LOW: "dd-tag--risk-low",
}
FALLBACK_COLOR = {"low": "#62A744", "medium": "#EAB308", "needs-action": "#F97316", "urgent": "#E5484D"}
REACHABILITY_TAG_CLASS = {
    Reachability.REACHABLE_RUNTIME: "dd-tag--critical",
    Reachability.REACHABLE_STATIC: "dd-tag--high",
    Reachability.POTENTIALLY_REACHABLE: "dd-tag--medium",
    Reachability.UNREACHABLE: "dd-tag--ok",
}


def priority_of(finding):
    """The finding's FindingPriority or None, without a query when it was prefetched."""
    try:
        return finding.pro_priority
    except Exception:  # RelatedObjectDoesNotExist (unscored) or a non-finding object
        return None


def gauge_context(score, risk, bands):
    """Chunk geometry for the gauge: widths from the band boundaries, fills from the score."""
    bands = bands if isinstance(bands, list) and len(bands) == 4 else DEFAULT_BANDS
    chunks = []
    start = 0
    for band, end in zip(BAND_ORDER, bands, strict=True):
        share = max(0, end - start)
        if score >= end:
            filled = 100
        elif score <= start or share == 0:
            filled = 0
        else:
            filled = round(100 * (score - start) / share)
        slug = BAND_SLUG[band]
        chunks.append({"band": band, "slug": slug, "share": share, "start": start, "end": end,
                       "filled": filled, "pad_right": 100 - end, "color": f"var(--dd-risk-{slug}, {FALLBACK_COLOR[slug]})",
                       "last": band == RiskBand.URGENT})
        start = end
    current = next((c for c in chunks if c["band"] == risk), chunks[0])
    return {"chunks": chunks, "current": current, "score": score, "risk": risk}


@register.simple_tag
def pro_prefetch_risk(findings):
    """Attach every finding's FindingPriority with one query (call before looping over a page)."""
    from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- app registry

    try:
        items = [f for f in findings if hasattr(f, "_meta")]
        unloaded = [f for f in items if "pro_priority" not in f._state.fields_cache]
        if unloaded:
            prefetch_related_objects(unloaded, Prefetch("pro_priority", queryset=FindingPriority.objects.all()))
    except Exception:  # display helper: never break the list
        return ""
    return ""


@register.inclusion_tag("pro/prioritization/_risk_gauge.html")
def risk_gauge(finding, size="sm"):
    fp = priority_of(finding)
    if fp is None or not fp.risk:
        return {"unscored": True, "size": size,
                "reason": _("Not scored yet: priority is calculated in the background after imports and edits.")}
    bands = (fp.factors or {}).get("bands") or DEFAULT_BANDS
    context = gauge_context(int(fp.risk_score), fp.risk, bands)
    context.update({"unscored": False, "size": size, "priority": fp.priority, "overridden": fp.overridden})
    return context


@register.inclusion_tag("pro/prioritization/_risk_tag.html")
def risk_tag(finding):
    fp = priority_of(finding)
    if fp is None or not fp.risk:
        return {"risk": None}
    return {"risk": fp.risk, "css": TAG_CLASS.get(fp.risk, "dd-tag--neutral"), "score": fp.risk_score}


@register.filter
def risk_tag_class(risk):
    return TAG_CLASS.get(risk, "dd-tag--neutral")


@register.filter
def multiplier(value):
    """Pro's engine view wording: "1.00x the base value"; 0 is shown as excluded."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "—"
    if number == 0:
        return _("0.00x (excluded)")
    return _("%(value).2fx the base value") % {"value": number}


@register.filter
def pct(value, digits=2):
    try:
        return f"{float(value) * 100:.{int(digits)}f}%"
    except (TypeError, ValueError):
        return ""


# --------------------------------------------------------------------------------------------------
# Finding detail: Risk and Priority + Threat Intelligence cards
# --------------------------------------------------------------------------------------------------

def _fmt(value, digits=2):
    return f"{float(value):,.{digits}f}"


def _why_rows(factors):
    """The "Why this priority" breakdown from FindingPriority.factors (see services.compute_priority)."""
    if not factors or "severity" not in factors:
        return []
    sev = factors["severity"]
    exp = factors["exploitability"]
    end = factors["endpoints"]
    reach = factors["reachability"]
    if exp["source"] == "kev":
        exp_input = _("CISA KEV lists a CVE of this finding (evidence 1.00)")
    elif exp["source"] == "epss":
        exp_input = _("EPSS %(epss)s, square root %(evidence)s") % {"epss": f"{float(exp['epss']):.2%}",
                                                                   "evidence": _fmt(exp["evidence"])}
    else:
        exp_input = _("No EPSS or KEV data")
    labels = {"business_criticality": _("criticality"), "user_records": _("user records"), "revenue": _("revenue"),
              "external_audience": _("external audience"), "internet_accessible": _("internet accessible")}
    asset_bits = [f"{labels.get(key, key)} +{_fmt(term['points'], 3)}"
                  for key, term in factors["asset"]["terms"].items() if term["points"]]
    rows = [
        {"factor": _("Severity"), "input": _("%(sev)s (base %(base)s)") % {"sev": sev["value"], "base": _fmt(sev["base"], 0)},
         "scalar": sev["scalar"], "points": sev["points"]},
        {"factor": _("Exploitability"), "input": exp_input, "scalar": exp["scalar"], "points": exp["points"]},
        {"factor": _("Endpoints"), "input": _("%(n)s active") % {"n": end["count"]}, "scalar": end["scalar"],
         "points": end["points"]},
        {"factor": _("Reachability"), "input": str(dict(Reachability.choices).get(reach["value"], reach["value"])),
         "scalar": reach["scalar"], "points": reach["points"]},
        {"factor": _("Subtotal"), "input": "", "scalar": None, "points": factors["base_points"], "strong": True},
        {"factor": _("Asset context"),
         "input": (_("\u00d7 %(factor)s (%(bits)s)") % {"factor": _fmt(factors["asset"]["factor"], 3),
                                                          "bits": ", ".join(asset_bits)}
                   if asset_bits else _("\u00d7 1.000 (no asset attributes set)")),
         "scalar": None, "points": None},
        {"factor": _("Calculated priority"), "input": "", "scalar": None, "points": factors["computed_priority"],
         "strong": True},
    ]
    rule_labels = {"actively_exploited_floor": _("Actively-exploited floor"), "reachable_floor": _("Reachable floor"),
                   "unreachable_ceiling": _("Unreachable ceiling")}
    rows.extend(
        {"factor": rule_labels.get(adjustment["rule"], adjustment["rule"]),
         "input": _("%(reason)s: set to the %(band)s threshold") % {"reason": adjustment["reason"],
                                                                   "band": adjustment["band"]},
         "scalar": None, "points": adjustment["to"], "strong": True}
        for adjustment in factors.get("adjustments", [])
    )
    return rows


def _threat_intel(finding):
    """Single source of truth: the finding's projected EPSS/KEV columns, plus registry freshness."""
    from dojo.pro.prioritization.enrichment import CVE_REGEX  # noqa: PLC0415
    from dojo.pro.prioritization.services import finite_or_none  # noqa: PLC0415
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415

    refs = (FindingVulnerabilityReference.objects
            .filter(finding=finding, vulnerability__vulnerability_id__iregex=CVE_REGEX)
            .select_related("vulnerability").order_by("order"))
    refs = list(refs[:50])
    vulns = [ref.vulnerability for ref in refs]
    listed = [v for v in vulns if v.known_exploited]
    scored = [v for v in vulns if v.epss_score is not None]
    top = (min(listed, key=lambda v: v.kev_date or date.max) if listed
           else max(scored, key=lambda v: v.epss_score) if scored else None)
    updated = max((v.enrichment_updated for v in vulns if v.enrichment_updated), default=None)
    kev_due = min((v.kev_due_date for v in listed if v.kev_due_date), default=None)
    epss_score = finite_or_none(finding.epss_score)  # a scanner's NaN / Infinity is no data, not "nan%"
    return {
        "cves": [v.vulnerability_id for v in vulns], "top": top.vulnerability_id if top else None,
        "known_exploited": bool(finding.known_exploited), "kev_date": finding.kev_date, "kev_due_date": kev_due,
        "ransomware_used": bool(finding.ransomware_used), "epss_score": epss_score,
        "epss_percentile": finite_or_none(finding.epss_percentile), "updated": updated,
        "has_signal": bool(finding.known_exploited or epss_score is not None),
    }


def _reachability(finding):
    """The resolved row (as Celery last wrote it) and the cluster's sources: one query each, never a write."""
    from dojo.pro.prioritization.constants import SCANNER_UNREACHABLE_CONFIDENCE, VerdictSourceKind  # noqa: PLC0415
    from dojo.pro.prioritization.models import FindingRiskInputs  # noqa: PLC0415
    from dojo.pro.prioritization.reachability import cluster_verdicts_query, winner  # noqa: PLC0415

    inputs = FindingRiskInputs.objects.filter(finding_id=finding.id).first()
    verdicts = list(cluster_verdicts_query(finding).defer("detail"))
    best = winner(verdicts)
    resolved = inputs.reachability if inputs is not None else Reachability.UNKNOWN
    # The check marks the winning source once the background resolution has caught up with it.
    applied = best if (best is not None and inputs is not None and inputs.reachability == best.verdict
                       and inputs.reachability_source == best.source) else None
    labels = dict(Reachability.choices)
    rows = [{
        "source": verdict.source, "kind": verdict.source_kind, "verdict": verdict.verdict,
        "label": labels.get(verdict.verdict, verdict.verdict), "tag": REACHABILITY_TAG_CLASS.get(verdict.verdict, ""),
        "confidence": verdict.confidence,
        "default_confidence": (verdict.source_kind == VerdictSourceKind.SCANNER
                               and verdict.confidence == SCANNER_UNREACHABLE_CONFIDENCE),
        "observed_at": verdict.observed_at, "analyzed_commit": verdict.analyzed_commit,
        "other_finding": verdict.finding_id != finding.id, "applies": verdict is applied,
    } for verdict in verdicts]
    return {
        "resolved": resolved, "label": labels.get(resolved, resolved), "tag": REACHABILITY_TAG_CLASS.get(resolved, ""),
        "unknown": resolved == Reachability.UNKNOWN, "rows": rows, "pending": bool(verdicts) and applied is None,
    }


@register.inclusion_tag("pro/prioritization/_finding_risk_panel.html", takes_context=True)
def finding_risk_panel(context, finding):
    from dojo.authorization.authorization import (  # noqa: PLC0415
        user_has_configuration_permission,
        user_has_permission,
    )
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415
    from dojo.pro.prioritization.models import FindingEnrichmentSettings, FindingPriority  # noqa: PLC0415
    from dojo.pro.prioritization.services import engine_for_product, risk_scoring_available  # noqa: PLC0415

    request = context.get("request")
    user = getattr(request, "user", None)
    fp = FindingPriority.objects.select_related("engine").filter(finding=finding).first()
    engine = fp.engine if fp and fp.engine_id else engine_for_product(finding.test.engagement.product)
    gauge = None
    if fp and fp.risk:
        gauge = gauge_context(int(fp.risk_score), fp.risk, (fp.factors or {}).get("bands") or DEFAULT_BANDS)
        gauge.update({"unscored": False, "size": "lg", "priority": fp.priority, "overridden": fp.overridden})
    config = FindingEnrichmentSettings.load()
    raised = [a for a in ((fp.factors or {}).get("adjustments", []) if fp else [])
              if a["rule"] == "actively_exploited_floor"]
    return {
        "request": request, "finding": finding, "fp": fp, "engine": engine, "gauge": gauge,
        "why": _why_rows(fp.factors) if fp and not fp.overridden else [],
        "override": (fp.factors or {}).get("override") if fp and fp.overridden else None,
        "scoring_available": fp is not None or risk_scoring_available(),
        "ti": _threat_intel(finding), "enrichment_enabled": config.any_enabled,
        "reach": _reachability(finding),
        "raised_by_kev": bool(raised),
        "can_edit": bool(user and user_has_permission(user, finding, Permissions.Finding_Edit)),
        "can_view_engine": bool(user and user_has_configuration_permission(
            user, "pro_prioritization.view_prioritizationengine")),
        "is_superuser": bool(user and user.is_superuser),
        "is_active": finding.active,
        "sla_follows_risk": _sla_follows_risk(finding),
    }


def _sla_follows_risk(finding):
    """The SLA configuration's name when this finding's deadline follows its Risk band (risk-based SLAs on)."""
    from dojo.pro.prioritization import sla  # noqa: PLC0415

    product = finding.test.engagement.product
    try:
        if not sla.follows_risk(product.sla_configuration_id):
            return None
    except Exception:  # the finding page renders without the line rather than fail over it
        logger.exception("Risk-based SLA state could not be read for finding %s", finding.id)
        return None
    return product.sla_configuration.name


@register.inclusion_tag("pro/prioritization/_asset_engine_row.html", takes_context=True)
def asset_engine_row(context, product):
    from dojo.authorization.authorization import (  # noqa: PLC0415
        user_has_configuration_permission,
        user_has_permission,
    )
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415
    from dojo.pro.prioritization.services import engine_for_product  # noqa: PLC0415

    request = context.get("request")
    user = getattr(request, "user", None)
    return {
        "product": product, "engine": engine_for_product(product),
        "can_view_engine": bool(user and user_has_configuration_permission(
            user, "pro_prioritization.view_prioritizationengine")),
        "can_change": bool(user and user_has_permission(user, product, Permissions.Product_Edit)),
    }
