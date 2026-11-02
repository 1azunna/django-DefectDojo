"""
Explorer display helpers.

    {% load pro_explorer %}
    {% severity_tag "Critical" %}          Pro's severity tag (dd-tag--critical ...); empty input renders an em dash
    {{ row.epss_score|epss_pct }}          0.94358 -> "94.358%" (None -> "")
    {% tri_state row.known_exploited %}    Pro's check / x icons; None (not enriched) renders an em dash
    {% root_cause_risk row bands %}        the risk gauge of an aggregated row (highest member risk)
"""
from django import template
from django.utils.translation import gettext as _

from dojo.pro.explorer.constants import SEVERITY_BY_NUMERICAL, SEVERITY_TAG

register = template.Library()


@register.inclusion_tag("pro/explorer/_severity_tag.html")
def severity_tag(severity):
    name = SEVERITY_BY_NUMERICAL.get(severity, severity)
    return {"severity": name, "css": SEVERITY_TAG.get(name, "dd-tag--neutral")}


@register.filter
def severity_name(code):
    return SEVERITY_BY_NUMERICAL.get(code, code or "")


@register.filter
def epss_pct(value, digits=3):
    """EPSS probability or percentile (0..1) as a percentage, like Pro's 0-100 EPSS filter scale."""
    if value is None:
        return ""
    try:
        return f"{float(value) * 100:.{int(digits)}f}%"
    except (TypeError, ValueError):
        return ""


@register.inclusion_tag("pro/explorer/_tri_state.html")
def tri_state(value, reason=None):
    return {"value": value, "reason": reason or _("Not enriched: no KEV data for this identifier")}


@register.inclusion_tag("pro/prioritization/_risk_gauge.html")
def root_cause_risk(row, bands=None, size="sm"):
    from dojo.pro.prioritization.templatetags.pro_prioritization import gauge_context  # noqa: PLC0415

    risk = row.get("risk") if isinstance(row, dict) else None
    score = row.get("risk_score") if isinstance(row, dict) else None
    if not risk or score is None:
        return {"unscored": True, "size": size, "reason": _("Prioritization engine has not scored these findings.")}
    context = gauge_context(int(score), risk, bands)
    context.update({"unscored": False, "size": size, "priority": row.get("max_priority"), "overridden": False})
    return context


@register.filter
def rounded(value):
    try:
        return round(float(value))
    except (TypeError, ValueError):
        return ""


@register.inclusion_tag("pro/explorer/_finding_root_causes.html", takes_context=True)
def finding_root_causes(context, finding):
    """The "Root Causes" card for the finding page: {% load pro_explorer %}{% finding_root_causes finding %}."""
    from dojo.pro.explorer.rootcauses import finding_root_causes as causes_for  # noqa: PLC0415

    request = context.get("request")
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {"causes": []}
    return {"causes": causes_for(user, finding), "finding": finding}
