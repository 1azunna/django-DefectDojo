from django import template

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
