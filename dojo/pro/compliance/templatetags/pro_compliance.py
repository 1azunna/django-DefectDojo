from django import template

register = template.Library()


@register.inclusion_tag("pro/compliance/_regulatory_profile_card.html", takes_context=True)
def regulatory_profile_card(context, product):
    """
    The Regulatory Profile card of an asset page: the profile read-only, with Edit for people who may edit the asset
    (View otherwise). Rendered only while Regulatory Profiles or PCI DSS is enabled and the asset is live, with the
    fields of the switches that are on. The page has already checked that the user may view the asset. Up to three
    queries: the setting (read once per request, shared with the shell's nav), the profile and the edit permission;
    while off, at most the setting.
    """
    from dojo.pro.archived import is_live  # noqa: PLC0415 -- imports models
    from dojo.pro.compliance import regulatory  # noqa: PLC0415 -- imports models
    from dojo.pro.compliance.models import ComplianceSettings  # noqa: PLC0415 -- imports models

    request = context.get("request")
    user = getattr(request, "user", None)
    if not user or not user.is_authenticated:
        return {"show": False}
    settings = ComplianceSettings.for_request(request)
    if not regulatory.available(settings) or not is_live(product):
        return {"show": False}
    profile = regulatory.profile_of(product)
    return {"show": True, "product": product, "profile": profile, "can_edit": regulatory.can_edit(user, product),
            "show_regulatory": settings.regulatory_profiles_enabled, "show_pci": settings.pci_dss_enabled,
            "show_fda": regulatory.fda_fields_enabled(settings),
            "scope_confirmation_due": regulatory.scope_confirmation_due(profile)}
