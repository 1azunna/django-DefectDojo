from urllib.parse import urlencode

from django import template
from django.urls import reverse

register = template.Library()

# A select lists at most this many policies (Pro instances ship about ten).
MAX_CHOICES = 500


@register.inclusion_tag("pro/workflow/_finding_policy_card.html", takes_context=True)
def finding_mitigation_policy(context, finding):
    """The finding's Mitigation Policy card: its policy and, for users who may edit the finding, a picker."""
    from dojo.authorization.authorization import user_has_permission  # noqa: PLC0415
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415
    from dojo.pro.workflow.models import FindingMitigationPolicy, MitigationPolicy  # noqa: PLC0415

    request = context.get("request")
    user = getattr(request, "user", None)
    row = FindingMitigationPolicy.objects.select_related("policy").filter(finding_id=finding.id).first()
    can_edit = bool(user and user_has_permission(user, finding, Permissions.Finding_Edit))
    choices = list(MitigationPolicy.objects.order_by("title").values("id", "title")[:MAX_CHOICES]) if can_edit else []
    return {"request": request, "finding": finding, "policy": row.policy if row else None, "can_edit": can_edit,
            "choices": choices}


@register.inclusion_tag("pro/workflow/_findings_triage_button.html", takes_context=True)
def findings_triage_button(context):
    """
    The Triage button on an OSS findings list: it opens Keyboard Triage on this list, its filters and its sort.

    Shown on the lists Triage can walk, to the users the list offers Bulk Edit to (on an asset's or engagement's list,
    those who may edit that asset).
    """
    from dojo.authorization.authorization import user_has_permission  # noqa: PLC0415
    from dojo.pro.workflow.triage import LIST_FILTERS  # noqa: PLC0415

    request = context.get("request")
    match = getattr(request, "resolver_match", None)
    if match is None or getattr(match.func, "view_class", None) not in LIST_FILTERS:
        return {"show": False}
    product_tab = context.get("product_tab")
    if product_tab and not user_has_permission(request.user, product_tab.product, "edit"):
        return {"show": False}
    return {"show": True, "href": reverse("pro_finding_triage") + "?" + urlencode({"from": request.get_full_path()})}


@register.inclusion_tag("pro/workflow/_finding_inline_edit.html", takes_context=True)
def finding_inline_edit(context, finding):
    """
    Inline Editing on the OSS finding page: the editable values, the version they were read at, and the script.

    Rendered only for users the OSS API lets PATCH the finding (edit), and only while no archive hides it (the PATCH
    answers 404 for an archived finding); others get the page unchanged.
    """
    from dojo.authorization.authorization import user_has_permission  # noqa: PLC0415
    from dojo.pro.archived import is_live  # noqa: PLC0415
    from dojo.pro.workflow import inline  # noqa: PLC0415

    request = context.get("request")
    user = getattr(request, "user", None)
    if not user or not user_has_permission(user, finding, "edit") or not is_live(finding):
        return {"show": False}
    return {"show": True, "config": {
        "url": reverse("pro_finding_inline_edit", args=(finding.id,)),
        "version": inline.version_token(finding),
        "values": inline.current_values(finding),
        "severities": list(inline.SEVERITY_ORDER),
    }}
