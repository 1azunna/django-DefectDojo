"""
Federal Compliance part B pages (PRO-FEATURE-MAP 6.8; Pro's asset compliance tabs CMMC and Coverage): one asset's
evidence against the CMMC Level 2 catalog with its estimated score, assessor overrides and dated packs, the override
form, a pack's printable page and its workbook, and the asset's NIST SP 800-53 coverage.

Every page is a 404 while Federal Compliance is off (dojo.pro.compliance.fedramp.federal_enabled), for an asset the
user cannot view, for an unknown requirement, and for a pack of another feature. The pages apply to any viewable live
asset, tracked for POA&M or not. Anyone who can view the asset reads its evidence, coverage and packs; overrides and
packs are written and deleted by people who can edit it (403 otherwise). Writes are POST-only and CSRF-protected. GET
handlers, the workbook included, write nothing.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.pro.compliance import cmmc, cmmc_catalog, eu, fedramp, regulatory
from dojo.pro.compliance.models import EuEvidenceOverride
from dojo.pro.compliance.ui.eu_views import XLSX
from dojo.pro.compliance.ui.fedramp_views import federal_only
from dojo.pro.compliance.ui.forms import EuEvidenceOverrideForm

CATALOG = cmmc_catalog.CMMC_L2


def _asset_or_404(user, product_id):
    """(product, FedRAMP profile): the asset must be viewable; the profile (saved or not) drives the tabs."""
    product = regulatory.viewable_product_or_404(user, product_id)
    return product, fedramp.profile_of(product)


def _editor_or_403(user, product):
    if not regulatory.can_edit(user, product):
        raise PermissionDenied


def _requirement_or_404(control_id):
    control = CATALOG.control(control_id)
    if control is None:
        raise Http404
    return control


def _tabs(product, profile, tab):
    return {"product": product, "profile": profile, "tracked": fedramp.tracked(profile), "tab": tab}


@login_required
@federal_only
@require_GET
def cmmc_asset(request, product_id):
    product, profile = _asset_or_404(request.user, product_id)
    data = eu.with_tags(cmmc.with_results(eu.evidence(request.user, product, CATALOG, timezone.now())))
    return render(request, "pro/compliance/cmmc_asset.html", {
        **_tabs(product, profile, "cmmc"), "catalog": CATALOG, "evidence": data, "score": data["score"],
        "result_rows": data["result_rows"],
        "packs": eu.packs(product, CATALOG.key), "can_edit": regulatory.can_edit(request.user, product),
    })


@login_required
@federal_only
@require_GET
def fedramp_coverage(request, product_id):
    product, profile = _asset_or_404(request.user, product_id)
    return render(request, "pro/compliance/fedramp_coverage.html", {
        **_tabs(product, profile, "coverage"), "coverage": cmmc.coverage(request.user, product, timezone.now()),
    })


@login_required
@federal_only
@require_http_methods(["GET", "POST"])
def cmmc_override(request, product_id, control_id):
    product, _profile = _asset_or_404(request.user, product_id)
    control = _requirement_or_404(control_id)
    _editor_or_403(request.user, product)
    existing = EuEvidenceOverride.objects.filter(product=product, catalog=CATALOG.key, control_id=control.id).first()
    form = EuEvidenceOverrideForm(request.POST or None, instance=existing or EuEvidenceOverride())
    if request.method == "POST" and form.is_valid():
        eu.save_override(product, CATALOG, control, form.cleaned_data, request.user)
        messages.success(request, _("Assessor status recorded for %(control)s.") % {"control": control.id})
        return redirect("pro_cmmc_asset", product.id)
    return render(request, "pro/compliance/cmmc_override.html", {
        "product": product, "catalog": CATALOG, "control": control, "form": form, "existing": existing,
        "points": cmmc_catalog.points(control.id),
    })


@login_required
@federal_only
@require_POST
def cmmc_override_clear(request, product_id, control_id):
    product, _profile = _asset_or_404(request.user, product_id)
    control = _requirement_or_404(control_id)
    _editor_or_403(request.user, product)
    eu.clear_override(product, CATALOG, control)
    messages.success(request, _("Assessor status cleared for %(control)s. Its history stays in the Audit Log.")
                     % {"control": control.id})
    return redirect("pro_cmmc_asset", product.id)


@login_required
@federal_only
@require_POST
def cmmc_pack_generate(request, product_id):
    product, _profile = _asset_or_404(request.user, product_id)
    _editor_or_403(request.user, product)
    pack = eu.generate_pack(request.user, product, CATALOG)
    messages.success(request, _("Evidence pack generated."))
    return redirect("pro_cmmc_pack", pack.id)


def _pack_or_404(user, pack_id):
    pack = eu.visible_pack_or_none(user, pack_id, keys=cmmc.CMMC_KEYS)
    if pack is None:
        raise Http404
    return pack


@login_required
@federal_only
@require_GET
def cmmc_pack(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    data = eu.with_tags(cmmc.with_results(pack.data))
    return render(request, "pro/compliance/cmmc_pack.html", {
        "pack": pack, "data": data, "score": data["score"], "result_rows": data["result_rows"],
        "can_edit": regulatory.can_edit(request.user, pack.product),
    })


@login_required
@federal_only
@require_GET
def cmmc_pack_workbook(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    response = HttpResponse(eu.build_workbook(pack), content_type=XLSX)
    response["Content-Disposition"] = f'attachment; filename="{eu.pack_filename(pack)}"'
    return response


@login_required
@federal_only
@require_POST
def cmmc_pack_delete(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    _editor_or_403(request.user, pack.product)
    product_id = pack.product_id
    pack.delete()
    messages.success(request, _("Evidence pack deleted. Its history stays in the Audit Log."))
    return redirect("pro_cmmc_asset", product_id)
