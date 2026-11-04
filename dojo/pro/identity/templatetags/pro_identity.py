from django import template

from dojo.pro.identity.ui.views import reset_allowed

register = template.Library()


@register.simple_tag(takes_context=True)
def mfa_reset_allowed(context, target):
    """Reset MFA is offered to superusers, for another user, while Administrator MFA Reset is on. No per-row query."""
    request = context.get("request")
    return request is not None and reset_allowed(request.user, target.pk)
