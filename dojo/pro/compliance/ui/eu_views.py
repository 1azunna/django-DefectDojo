"""
EU Evidence Packs pages (PRO-FEATURE-MAP 6.5; Pro's asset compliance tab "EU Evidence"): the assets a CRA or DORA
catalog applies to, one asset's evidence against one catalog with assessor overrides and its dated packs, the
override form, a pack's printable page and its workbook.

Every page is a 404 while EU Evidence Packs is not in effect (dojo.pro.compliance.eu.packs_enabled), for an asset the
user cannot view, and for a catalog that does not apply to the asset. Anyone who can view the asset reads its evidence
and packs; overrides and packs are written and deleted by people who can edit it (403 otherwise). Writes are POST-only
and CSRF-protected. GET handlers, the workbook included, write nothing (no breadcrumb, no message).
"""
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.labels import get_labels
from dojo.pro.compliance import eu, eu_catalogs, regulatory
from dojo.pro.compliance.constants import EU_ASSETS_PER_PAGE, EuCatalog
from dojo.pro.compliance.models import EuEvidenceOverride
from dojo.pro.compliance.ui.forms import EuEvidenceOverrideForm

XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def eu_only(view):
    """A 404 while EU Evidence Packs is not in effect (the nav item is hidden then too)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not eu.packs_enabled():
            raise Http404
        return view(request, *args, **kwargs)
    return wrapper


def _asset_and_catalog(user, product_id, catalog_key):
    """(product, profile, catalog): the asset must be viewable and the catalog must apply to it (404 otherwise)."""
    product = regulatory.viewable_product_or_404(user, product_id)
    profile = regulatory.profile_of(product)
    try:
        catalog = eu.check_catalog(catalog_key, profile)
    except ValidationError as error:
        raise Http404 from error
    return product, profile, catalog


def _editor_or_403(user, product):
    if not regulatory.can_edit(user, product):
        raise PermissionDenied


def _control_or_404(catalog, control_id):
    control = catalog.control(control_id)
    if control is None:
        raise Http404
    return control


@login_required
@eu_only
@require_GET
def eu_evidence(request):
    page = Paginator(eu.asset_rows(request.user), EU_ASSETS_PER_PAGE).get_page(request.GET.get("page"))
    rows = []
    for product in page.object_list:
        profile = getattr(product, "pro_regulatory_profile", None) or regulatory.profile_of(product)
        rows.append({"product": product, "catalogs": [eu_catalogs.get(key) for key in eu.catalogs_for(profile)],
                     "latest_pack": product.latest_pack})
    return render(request, "pro/compliance/eu_evidence_list.html", {"page": page, "rows": rows, "labels": get_labels()})


@login_required
@eu_only
@require_GET
def eu_evidence_asset_default(request, product_id):
    """The asset's first applicable catalog (CRA, then DORA)."""
    product = regulatory.viewable_product_or_404(request.user, product_id)
    keys = eu.catalogs_for(regulatory.profile_of(product))
    if not keys:
        raise Http404
    return redirect("pro_eu_evidence_asset", product.id, keys[0])


@login_required
@eu_only
@require_GET
def eu_evidence_asset(request, product_id, catalog):
    product, profile, catalog = _asset_and_catalog(request.user, product_id, catalog)
    data = eu.with_tags(eu.evidence(request.user, product, catalog, timezone.now()))
    return render(request, "pro/compliance/eu_evidence_asset.html", {
        "product": product, "catalog": catalog, "evidence": data,
        "tabs": [eu_catalogs.get(key) for key in eu.catalogs_for(profile)],
        "packs": eu.packs(product, catalog.key), "can_edit": regulatory.can_edit(request.user, product),
    })


@login_required
@eu_only
@require_http_methods(["GET", "POST"])
def eu_evidence_override(request, product_id, catalog, control_id):
    product, _profile, catalog = _asset_and_catalog(request.user, product_id, catalog)
    control = _control_or_404(catalog, control_id)
    _editor_or_403(request.user, product)
    existing = EuEvidenceOverride.objects.filter(product=product, catalog=catalog.key, control_id=control.id).first()
    form = EuEvidenceOverrideForm(request.POST or None, instance=existing or EuEvidenceOverride())
    if request.method == "POST" and form.is_valid():
        eu.save_override(product, catalog, control, form.cleaned_data, request.user)
        messages.success(request, _("Assessor status recorded for %(control)s.") % {"control": control.id})
        return redirect("pro_eu_evidence_asset", product.id, catalog.key)
    return render(request, "pro/compliance/eu_evidence_override.html", {
        "product": product, "catalog": catalog, "control": control, "form": form, "existing": existing,
    })


@login_required
@eu_only
@require_POST
def eu_evidence_override_clear(request, product_id, catalog, control_id):
    product, _profile, catalog = _asset_and_catalog(request.user, product_id, catalog)
    control = _control_or_404(catalog, control_id)
    _editor_or_403(request.user, product)
    eu.clear_override(product, catalog, control)
    messages.success(request, _("Assessor status cleared for %(control)s. Its history stays in the Audit Log.")
                     % {"control": control.id})
    return redirect("pro_eu_evidence_asset", product.id, catalog.key)


@login_required
@eu_only
@require_POST
def eu_evidence_pack_generate(request, product_id, catalog):
    product, _profile, catalog = _asset_and_catalog(request.user, product_id, catalog)
    _editor_or_403(request.user, product)
    pack = eu.generate_pack(request.user, product, catalog)
    messages.success(request, _("Evidence pack generated."))
    return redirect("pro_eu_evidence_pack", pack.id)


def _pack_or_404(user, pack_id):
    pack = eu.visible_pack_or_none(user, pack_id)
    if pack is None:
        raise Http404
    return pack


@login_required
@eu_only
@require_GET
def eu_evidence_pack(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    return render(request, "pro/compliance/eu_evidence_pack.html", {
        "pack": pack, "data": eu.with_tags(pack.data), "can_edit": regulatory.can_edit(request.user, pack.product),
        "catalog_label": EuCatalog(pack.catalog).label,
    })


@login_required
@eu_only
@require_GET
def eu_evidence_pack_workbook(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    response = HttpResponse(eu.build_workbook(pack), content_type=XLSX)
    response["Content-Disposition"] = f'attachment; filename="{eu.pack_filename(pack)}"'
    return response


@login_required
@eu_only
@require_POST
def eu_evidence_pack_delete(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    _editor_or_403(request.user, pack.product)
    product, catalog = pack.product, pack.catalog
    pack.delete()
    messages.success(request, _("Evidence pack deleted. Its history stays in the Audit Log."))
    if catalog in eu.catalogs_for(regulatory.profile_of(product)):
        return redirect("pro_eu_evidence_asset", product.id, catalog)
    return redirect("pro_eu_evidence")
