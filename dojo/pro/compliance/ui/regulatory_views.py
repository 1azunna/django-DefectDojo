"""
Regulatory Profile pages: the asset's profile (Pro's ``regulatory/profile/<product_id>``) and the superuser-only switch
that turns profiles on.

The profile page is a 404 while both Regulatory Profiles and PCI DSS are off and for an asset the user cannot view;
it shows the fields of the switches that are on. Anyone who can view the asset
reads it; saving is POST-only, CSRF-protected and needs edit permission on the asset (403 otherwise). GET handlers
write nothing (no breadcrumb, no message).
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods, require_POST

from dojo.pro.compliance import queries, regulatory
from dojo.pro.compliance.models import ComplianceSettings
from dojo.pro.compliance.ui.forms import ComplianceSettingsForm, RegulatoryProfileForm


@login_required
@require_http_methods(["GET", "POST"])
def regulatory_profile(request, product_id):
    settings = ComplianceSettings.load()
    if not regulatory.available(settings):
        raise Http404
    product = regulatory.viewable_product_or_404(request.user, product_id)
    editable = regulatory.can_edit(request.user, product)
    profile = regulatory.profile_of(product)
    fields = regulatory.editable_fields(settings)
    form = None
    if request.method == "POST":
        if not editable:
            raise PermissionDenied
        form = RegulatoryProfileForm(request.POST, instance=regulatory.profile_of(product), fields=fields)
        if form.is_valid():
            regulatory.save_profile(product, form.cleaned_data, request.user)
            messages.success(request, _("Regulatory Profile saved."))
            return redirect("pro_regulatory_profile", product.id)
    elif editable:
        form = RegulatoryProfileForm(instance=profile, fields=fields)
    return render(request, "pro/compliance/regulatory_profile.html", {
        "product": product, "profile": profile, "form": form, "editable": editable,
        "show_regulatory": settings.regulatory_profiles_enabled, "show_pci": settings.pci_dss_enabled,
        "show_fda": regulatory.fda_fields_enabled(settings),
        "scope_confirmation_due": regulatory.scope_confirmation_due(profile),
    })


@login_required
@require_POST
def regulatory_profile_confirm_scope(request, product_id):
    """Confirm Scope (Requirement 12.5.2): records who confirmed the asset's PCI DSS scope, and when."""
    if not queries.pci_enabled():
        raise Http404
    product = regulatory.viewable_product_or_404(request.user, product_id)
    if not regulatory.can_edit(request.user, product):
        raise PermissionDenied
    regulatory.confirm_scope(product, request.user)
    messages.success(request, _("PCI DSS scope confirmed."))
    return redirect("pro_regulatory_profile", product.id)


@login_required
@require_http_methods(["GET", "POST"])
def regulatory_settings(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    form = ComplianceSettingsForm(request.POST if request.method == "POST" else None,
                                  instance=ComplianceSettings.load())
    if request.method == "POST" and form.is_valid():
        regulatory.save_settings(request.user, regulatory_profiles_enabled=form.cleaned_data["regulatory_profiles_enabled"],
                                 pci_dss_enabled=form.cleaned_data["pci_dss_enabled"],
                                 eu_evidence_packs_enabled=form.cleaned_data["eu_evidence_packs_enabled"],
                                 certification_catalogs_enabled=form.cleaned_data["certification_catalogs_enabled"],
                                 fda_cyber_device_pack_enabled=form.cleaned_data["fda_cyber_device_pack_enabled"],
                                 federal_compliance_enabled=form.cleaned_data["federal_compliance_enabled"])
        messages.success(request, _("Regulatory Profile settings saved."))
        return redirect("pro_regulatory_settings")
    return render(request, "pro/compliance/regulatory_settings.html", {
        "form": form, "saved": ComplianceSettings.objects.filter(pk=1).select_related("updated_by").first(),
    })
