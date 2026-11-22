"""
Regulatory Profile reads and writes (Pro's per-asset profile; PRO-FEATURE-MAP 6.1).

The whole feature is off until a superuser enables it (``ComplianceSettings.regulatory_profiles_enabled``, standing in
for Pro's ``regulatory_profile`` BETA flag): while it is off the asset card is not rendered, the profile page is a 404,
the API answers 403 and Scan Cadence keeps its business-criticality fallback.

A profile is read wherever its asset can be viewed (``get_authorized_products(Product_View)``) and written where the
asset can be edited (``user_has_permission(Product_Edit)``), so OSS mode and RBAC mode both decide. An asset without a
profile reads as the defaults; a GET never creates one.

The PCI DSS fields follow their own switch (``ComplianceSettings.pci_dss_enabled``): the profile is available while
either switch is on, and shows and accepts only the fields of the switches that are on (``editable_fields``). The FDA
section 524B fields follow the FDA Cyber Device Pack, which is in effect only with Regulatory Profiles on
(``fda_fields_enabled``).
"""
from dateutil.relativedelta import relativedelta
from django.db import transaction
from django.http import Http404
from django.utils import timezone

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.compliance import queries
from dojo.pro.compliance.constants import PCI_IN_SCOPE, PCI_SCOPE_CONFIRM_MONTHS
from dojo.pro.compliance.models import ComplianceSettings, RegulatoryProfile
from dojo.pro.compliance.queries import profiles_enabled  # noqa: F401 -- the switch, read here by the profile's callers

EDITABLE_FIELDS = ("supports_critical_or_important_function", "cra_product_class", "support_period_end",
                   "security_contact", "cvd_policy_url", "sla_locked", "notes")
PCI_FIELDS = ("pci_scope", "pci_component_kind", "pci_public_facing_web_app", "pci_assessment_anchor")
FDA_FIELDS = ("is_cyber_device", "device_identifier", "submission_stage", "patch_cycle_days", "patch_cycle_rationale")
# A change to these means the scope must be confirmed again (Requirement 12.5.2).
PCI_SCOPE_FIELDS = ("pci_scope", "pci_component_kind")


def available(settings=None) -> bool:
    """The profile page, card and API exist while Regulatory Profiles or PCI DSS is on."""
    settings = settings or ComplianceSettings.load()
    return settings.regulatory_profiles_enabled or settings.pci_dss_enabled


def fda_fields_enabled(settings=None) -> bool:
    """The FDA Cyber Device Pack is in effect: its own switch and Regulatory Profiles are both on."""
    settings = settings or ComplianceSettings.load()
    return settings.regulatory_profiles_enabled and settings.fda_cyber_device_pack_enabled


def editable_fields(settings=None) -> tuple:
    """The profile fields shown and accepted now: those of each switch that is on (FDA only with profiles on)."""
    settings = settings or ComplianceSettings.load()
    return ((EDITABLE_FIELDS if settings.regulatory_profiles_enabled else ())
            + (PCI_FIELDS if settings.pci_dss_enabled else ())
            + (FDA_FIELDS if fda_fields_enabled(settings) else ()))


def set_profiles_enabled(enabled, user):
    """Save the switch on the settings singleton (pk=1). Superusers only: the caller checks, pghistory audits."""
    return save_settings(user, regulatory_profiles_enabled=enabled)


def save_settings(user, **switches):
    """
    Save switches (``regulatory_profiles_enabled``, ``pci_dss_enabled``, ``eu_evidence_packs_enabled``,
    ``certification_catalogs_enabled``, ``fda_cyber_device_pack_enabled``, ``federal_compliance_enabled``). Superusers
    only.
    """
    with transaction.atomic():
        row = ComplianceSettings.objects.select_for_update().filter(pk=1).first() or ComplianceSettings(pk=1)
        for name, value in switches.items():
            setattr(row, name, bool(value))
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
    """
    Create or update the asset's profile from ``values`` (validated EDITABLE_FIELDS, PCI_FIELDS and FDA_FIELDS; the callers pass
    only ``editable_fields()``). The caller checks edit. A changed PCI scope or component kind clears the scope
    confirmation.
    """
    with transaction.atomic():
        profile = (RegulatoryProfile.objects.select_for_update().filter(product=product).first()
                   or RegulatoryProfile(product=product))
        before = {name: getattr(profile, name) for name in PCI_SCOPE_FIELDS}
        for name in (*EDITABLE_FIELDS, *PCI_FIELDS, *FDA_FIELDS):
            if name in values:
                setattr(profile, name, values[name])
        if any(getattr(profile, name) != value for name, value in before.items()):
            profile.pci_scope_confirmed_at = None
            profile.pci_scope_confirmed_by = None
        profile.updated_by = user
        profile.full_clean()
        profile.save()
    return profile


def confirm_scope(product, user, now=None):
    """Record that ``user`` confirmed the asset's PCI DSS scope now (Requirement 12.5.2). The caller checks edit."""
    with transaction.atomic():
        profile = (RegulatoryProfile.objects.select_for_update().filter(product=product).first()
                   or RegulatoryProfile(product=product))
        profile.pci_scope_confirmed_at = now or timezone.now()
        profile.pci_scope_confirmed_by = user
        profile.updated_by = user
        profile.full_clean()
        profile.save()
    return profile


def scope_confirmation_due(profile):
    """When the scope must be confirmed again: 12 calendar months after the last confirmation (None if never)."""
    if profile.pci_scope_confirmed_at is None:
        return None
    return profile.pci_scope_confirmed_at + relativedelta(months=PCI_SCOPE_CONFIRM_MONTHS)


def pci_scope_product_ids():
    """Assets whose profile puts them in PCI DSS scope (an id subquery)."""
    return RegulatoryProfile.objects.filter(pci_scope__in=PCI_IN_SCOPE).order_by().values("product_id")


def critical_function_product_ids():
    """Assets whose profile says they support a critical or important function (an id subquery)."""
    return (RegulatoryProfile.objects.filter(supports_critical_or_important_function=True)
            .order_by().values("product_id"))


def sla_locked_product_ids():
    """Assets whose profile locks their SLA configuration (an id subquery)."""
    return RegulatoryProfile.objects.filter(sla_locked=True).order_by().values("product_id")
