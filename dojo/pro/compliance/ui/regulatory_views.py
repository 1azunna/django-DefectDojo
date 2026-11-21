"""
Regulatory Profile pages: the asset's profile (Pro's ``regulatory/profile/<product_id>``) and the superuser-only switch
that turns profiles on.

The profile page is a 404 while profiles are off and for an asset the user cannot view. Anyone who can view the asset
reads it; saving is POST-only, CSRF-protected and needs edit permission on the asset (403 otherwise). GET handlers
write nothing (no breadcrumb, no message).
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods

from dojo.pro.compliance import regulatory
from dojo.pro.compliance.models import ComplianceSettings
from dojo.pro.compliance.ui.forms import ComplianceSettingsForm, RegulatoryProfileForm


@login_required
@require_http_methods(["GET", "POST"])
def regulatory_profile(request, product_id):
    if not regulatory.profiles_enabled():
        raise Http404
    product = regulatory.viewable_product_or_404(request.user, product_id)
    editable = regulatory.can_edit(request.user, product)
    profile = regulatory.profile_of(product)
    form = None
    if request.method == "POST":
        if not editable:
            raise PermissionDenied
        form = RegulatoryProfileForm(request.POST, instance=regulatory.profile_of(product))
        if form.is_valid():
            regulatory.save_profile(product, form.cleaned_data, request.user)
            messages.success(request, _("Regulatory Profile saved."))
            return redirect("pro_regulatory_profile", product.id)
    elif editable:
        form = RegulatoryProfileForm(instance=profile)
    return render(request, "pro/compliance/regulatory_profile.html", {
        "product": product, "profile": profile, "form": form, "editable": editable,
    })


@login_required
@require_http_methods(["GET", "POST"])
def regulatory_settings(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    form = ComplianceSettingsForm(request.POST if request.method == "POST" else None,
                                  instance=ComplianceSettings.load())
    if request.method == "POST" and form.is_valid():
        regulatory.set_profiles_enabled(form.cleaned_data["regulatory_profiles_enabled"], request.user)
        messages.success(request, _("Regulatory Profile settings saved."))
        return redirect("pro_regulatory_settings")
    return render(request, "pro/compliance/regulatory_settings.html", {
        "form": form, "saved": ComplianceSettings.objects.filter(pk=1).select_related("updated_by").first(),
    })
