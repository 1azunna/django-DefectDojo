"""
Regulatory Profile reads and writes (Pro's per-asset profile; PRO-FEATURE-MAP 6.1).

The whole feature is off until a superuser enables it (``ComplianceSettings.regulatory_profiles_enabled``, standing in
for Pro's ``regulatory_profile`` BETA flag): while it is off the asset card is not rendered, the profile page is a 404,
the API answers 403 and Scan Cadence keeps its business-criticality fallback.

A profile is read wherever its asset can be viewed (``get_authorized_products(Product_View)``) and written where the
asset can be edited (``user_has_permission(Product_Edit)``), so OSS mode and RBAC mode both decide. An asset without a
profile reads as the defaults; a GET never creates one.
"""
from django.db import transaction
from django.http import Http404

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.compliance import queries
from dojo.pro.compliance.models import ComplianceSettings, RegulatoryProfile
from dojo.pro.compliance.queries import profiles_enabled  # noqa: F401 -- the switch, read here by the profile's callers

EDITABLE_FIELDS = ("supports_critical_or_important_function", "cra_product_class", "support_period_end",
                   "security_contact", "cvd_policy_url", "sla_locked", "notes")


def set_profiles_enabled(enabled, user):
    """Save the switch on the settings singleton (pk=1). Superusers only: the caller checks, pghistory audits."""
    with transaction.atomic():
        row = ComplianceSettings.objects.select_for_update().filter(pk=1).first() or ComplianceSettings(pk=1)
        row.regulatory_profiles_enabled = bool(enabled)
        row.updated_by = user
        row.save()
    return row


def viewable_product_or_404(user, product_id):
    product = queries.viewable_products(user).filter(id=product_id).first()
    if product is None:
        raise Http404
    return product


def can_edit(user, product) -> bool:
    return bool(user) and user_has_permission(user, product, Permissions.Product_Edit)


def visible_profiles(user):
    """Saved profiles of the assets ``user`` may view."""
    return RegulatoryProfile.objects.filter(product__in=queries.viewable_products(user).order_by().values("id"))


def profile_of(product):
    """The asset's saved profile, or an unsaved one holding the defaults."""
    return RegulatoryProfile.objects.filter(product=product).first() or RegulatoryProfile(product=product)


def save_profile(product, values, user):
    """Create or update the asset's profile from ``values`` (validated EDITABLE_FIELDS). The caller checks edit."""
    with transaction.atomic():
        profile = (RegulatoryProfile.objects.select_for_update().filter(product=product).first()
                   or RegulatoryProfile(product=product))
        for name in EDITABLE_FIELDS:
            if name in values:
                setattr(profile, name, values[name])
        profile.updated_by = user
        profile.full_clean()
        profile.save()
    return profile


def critical_function_product_ids():
    """Assets whose profile says they support a critical or important function (an id subquery)."""
    return (RegulatoryProfile.objects.filter(supports_critical_or_important_function=True)
            .order_by().values("product_id"))


def sla_locked_product_ids():
    """Assets whose profile locks their SLA configuration (an id subquery)."""
    return RegulatoryProfile.objects.filter(sla_locked=True).order_by().values("product_id")
