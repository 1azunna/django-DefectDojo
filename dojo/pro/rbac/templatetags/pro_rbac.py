"""
Tags for the RBAC template overlay (``dojo/pro/rbac/overlay_templates``): the Members and Groups cards of an asset or
organization page and the Global Role card of a user page. They read through ``pages`` (the hidden-data rule) and
render only while RBAC mode is on; the overlay is on the template path only then (``overlay``).
"""
from django import template

from dojo.pro.rbac import mode, pages

register = template.Library()


@register.simple_tag
def pro_rbac_on():
    return mode.enabled()


def _base(context):
    request = context.get("request")
    return {"request": request, "csrf_token": context.get("csrf_token"),
            "next_url": request.get_full_path() if request is not None else ""}


@register.inclusion_tag("pro/rbac/_access_cards.html", takes_context=True)
def pro_rbac_access_cards(context, parent):
    data = _base(context)
    data["card"] = pages.access_card(data["request"].user, parent)
    return data


@register.inclusion_tag("pro/rbac/_global_role_card.html", takes_context=True)
def pro_rbac_global_role_card(context, user):
    data = _base(context)
    data["card"] = pages.user_global_role(data["request"].user, user)
    return data
