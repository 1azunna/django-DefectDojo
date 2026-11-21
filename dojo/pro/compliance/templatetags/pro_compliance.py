from django import template

register = template.Library()


@register.inclusion_tag("pro/compliance/_regulatory_profile_card.html", takes_context=True)
def regulatory_profile_card(context, product):
    """
    The Regulatory Profile card of an asset page: the profile read-only, with Edit for people who may edit the asset
    (View otherwise). Rendered only while regulatory profiles are enabled and the asset is live. The page has already
    checked that the user may view the asset. Three queries: the setting, the profile and the edit permission.
    """
    from dojo.pro.archived import is_live  # noqa: PLC0415 -- imports models
    from dojo.pro.compliance import regulatory  # noqa: PLC0415 -- imports models

    request = context.get("request")
    user = getattr(request, "user", None)
    if not user or not user.is_authenticated or not regulatory.profiles_enabled() or not is_live(product):
        return {"show": False}
    return {"show": True, "product": product, "profile": regulatory.profile_of(product),
            "can_edit": regulatory.can_edit(user, product)}
