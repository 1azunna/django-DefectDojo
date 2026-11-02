"""
Remediation Center display helpers.

    {% load pro_remediation %}
    {% sla_tag state %}                  Pro's SLA chip (Overdue / At risk / Due soon / On Track / No due date)
    {% action_risk action %}             the action's risk gauge (max risk of its open findings), or its
                                         severity labelled as such when risk scoring is not configured
    {{ action.source_category|source_tag }}   inline CSS variables for the source chip tint
"""
from django import template
from django.utils.html import format_html_join
from django.utils.translation import gettext as _
from django.utils.translation import ngettext

from dojo.pro.prioritization.templatetags.pro_prioritization import DEFAULT_BANDS, gauge_context
from dojo.pro.remediation.constants import SEVERITY_TAG, SLA_TAG, SOURCE_TINT, ActionStatus, SlaState

register = template.Library()

STATUS_TAG = {
    ActionStatus.NEW: "dd-tag--neutral",
    ActionStatus.PLANNED: "dd-tag--low",
    ActionStatus.IN_PROGRESS: "dd-tag--accent",
    ActionStatus.BLOCKED: "dd-tag--danger",
    ActionStatus.CHANGE_SCHEDULED: "dd-tag--low",
    ActionStatus.AWAITING_VALIDATION: "dd-tag--warn",
    ActionStatus.COMPLETE: "dd-tag--ok",
    ActionStatus.EXCEPTION_REQUESTED: "dd-tag--warn",
}
SLA_LABEL = {
    SlaState.OVERDUE: _("Overdue"),
    SlaState.AT_RISK: _("At Risk"),
    SlaState.DUE_SOON: _("Due Soon"),
    SlaState.ON_TRACK: _("On Track"),
    SlaState.NO_DUE_DATE: _("No Due Date"),
}


@register.inclusion_tag("pro/remediation/_sla_tag.html")
def sla_tag(state):
    return {"state": state, "css": SLA_TAG.get(state, "dd-tag--neutral"), "label": SLA_LABEL.get(state, state)}


@register.filter
def status_tag(status):
    return STATUS_TAG.get(status, "dd-tag--neutral")


@register.filter
def severity_tag(severity):
    return SEVERITY_TAG.get(severity, "dd-tag--neutral")


@register.filter
def source_tag(source):
    tint = SOURCE_TINT.get(source, "neutral")
    return f"--dd-tag-bg: var(--dd-tint-{tint}-bg); --dd-tag-fg: var(--dd-tint-{tint}-text);"


@register.inclusion_tag("pro/remediation/_action_risk.html")
def action_risk(action, size="sm"):
    if action.max_risk and action.max_risk_score is not None:
        bands = action.risk_bands if isinstance(action.risk_bands, list) and len(action.risk_bands) == 4 else DEFAULT_BANDS
        context = gauge_context(int(action.max_risk_score), action.max_risk, bands)
        context.update({"unscored": False, "size": size, "priority": action.max_priority, "overridden": False})
        return context
    return {"unscored": True, "size": size, "severity": action.max_severity,
            "reason": _("Not scored yet: risk comes from the prioritization engine, which scores findings in the "
                        "background after imports and edits.")}


@register.filter
def days_phrase(days):
    """'442 days overdue', 'Due today', '3 days left'."""
    if days is None:
        return ""
    if days < 0:
        return ngettext("%(n)s day overdue", "%(n)s days overdue", -days) % {"n": -days}
    if days == 0:
        return _("Due today")
    return ngettext("%(n)s day left", "%(n)s days left", days) % {"n": days}


@register.filter
def compact(value):
    """Pro's KPI numbers: 2.1K for values of 1,000 or more."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "—"
    if abs(number) >= 1_000_000:
        return f"{number / 1_000_000:.1f}M".replace(".0M", "M")
    if abs(number) >= 1000:
        return f"{number / 1000:.1f}K".replace(".0K", "K")
    return f"{int(number):,}" if number == int(number) else f"{number:,.1f}"


@register.simple_tag(takes_context=True)
def hidden_params(context, exclude=""):
    """Hidden inputs for the current query string, minus ``exclude`` (comma-separated) and the page number."""
    request = context.get("request")
    if request is None:
        return ""
    skip = {name.strip() for name in exclude.split(",") if name.strip()} | {"page"}
    pairs = [(key, value) for key, values in request.GET.lists() if key not in skip for value in values]
    return format_html_join("", '<input type="hidden" name="{}" value="{}">', pairs)


@register.filter
def user_label(user):
    """'First Last (username)' or the username (``get_full_name()`` would repeat the username)."""
    from dojo.pro.remediation.services import user_label as label  # noqa: PLC0415 -- keep tag loading light

    return label(user)


@register.filter
def get_item(mapping, key):
    try:
        return mapping.get(key)
    except AttributeError:
        return None


@register.filter
def label_for(choices, value):
    """The label of ``value`` in a list of (value, label) pairs."""
    for key, label in choices or ():
        if str(key) == str(value):
            return label
    return value
