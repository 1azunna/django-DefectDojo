"""
Certification Catalogs pages (PRO-FEATURE-MAP 6.6; Pro's asset compliance tab "Shared Evidence"): the assets the viewer
may see, one asset's Shared Evidence, its evidence against one certification catalog with assessor overrides and its
dated packs, the override form, a pack's printable page and its workbook.

Every page is a 404 while Certification Catalogs is not in effect (dojo.pro.compliance.certification.catalogs_enabled),
for an asset the user cannot view, for an unknown catalog or control, and for an EU pack. Anyone who can view the asset
reads its evidence and packs; overrides and packs are written and deleted by people who can edit it (403 otherwise).
Writes are POST-only and CSRF-protected. GET handlers, the workbook included, write nothing (no breadcrumb, no message).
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
from dojo.pro.compliance import certification, eu, regulatory
from dojo.pro.compliance.constants import EU_ASSETS_PER_PAGE, CertCatalog
from dojo.pro.compliance.models import EuEvidenceOverride
from dojo.pro.compliance.ui.eu_views import XLSX
from dojo.pro.compliance.ui.forms import EuEvidenceOverrideForm


def cert_only(view):
    """A 404 while Certification Catalogs is not in effect (the nav item is hidden then too)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not certification.catalogs_enabled():
            raise Http404
        return view(request, *args, **kwargs)
    return wrapper


def _asset_and_catalog(user, product_id, catalog_key):
    """(product, catalog): the asset must be viewable and the catalog must exist (404 otherwise)."""
    product = regulatory.viewable_product_or_404(user, product_id)
    try:
        catalog = certification.check_catalog(catalog_key)
    except ValidationError as error:
        raise Http404 from error
    return product, catalog


def _editor_or_403(user, product):
    if not regulatory.can_edit(user, product):
        raise PermissionDenied


def _control_or_404(catalog, control_id):
    control = catalog.control(control_id)
    if control is None:
        raise Http404
    return control


@login_required
@cert_only
@require_GET
def cert_catalogs(request):
    page = Paginator(certification.asset_rows(request.user), EU_ASSETS_PER_PAGE).get_page(request.GET.get("page"))
    return render(request, "pro/compliance/cert_list.html", {
        "page": page, "rows": page.object_list, "catalogs": certification.catalogs(), "labels": get_labels(),
    })


@login_required
@cert_only
@require_GET
def cert_shared_evidence(request, product_id):
    product = regulatory.viewable_product_or_404(request.user, product_id)
    data = certification.shared_evidence(request.user, product, timezone.now())
    selected = request.GET.get("catalog", "")
    rows = data["rows"]
    if selected in {catalog["key"] for catalog in data["catalogs"]}:
        rows = [{**row, "controls": [c for c in row["controls"] if c["catalog"] == selected]} for row in rows]
        rows = [row for row in rows if row["controls"]]
    else:
        selected = ""
    return render(request, "pro/compliance/cert_shared_evidence.html", {
        "product": product, "data": data, "rows": rows, "selected": selected, "tabs": certification.catalogs(),
    })


@login_required
@cert_only
@require_GET
def cert_catalog_asset(request, product_id, catalog):
    product, catalog = _asset_and_catalog(request.user, product_id, catalog)
    data = eu.with_tags(eu.evidence(request.user, product, catalog, timezone.now()))
    return render(request, "pro/compliance/cert_catalog_asset.html", {
        "product": product, "catalog": catalog, "evidence": data, "tabs": certification.catalogs(),
        "packs": eu.packs(product, catalog.key), "can_edit": regulatory.can_edit(request.user, product),
    })


@login_required
@cert_only
@require_http_methods(["GET", "POST"])
def cert_override(request, product_id, catalog, control_id):
    product, catalog = _asset_and_catalog(request.user, product_id, catalog)
    control = _control_or_404(catalog, control_id)
    _editor_or_403(request.user, product)
    existing = EuEvidenceOverride.objects.filter(product=product, catalog=catalog.key, control_id=control.id).first()
    form = EuEvidenceOverrideForm(request.POST or None, instance=existing or EuEvidenceOverride())
    if request.method == "POST" and form.is_valid():
        eu.save_override(product, catalog, control, form.cleaned_data, request.user)
        messages.success(request, _("Assessor status recorded for %(control)s.") % {"control": control.id})
        return redirect("pro_cert_catalog_asset", product.id, catalog.key)
    return render(request, "pro/compliance/cert_override.html", {
        "product": product, "catalog": catalog, "control": control, "form": form, "existing": existing,
    })


@login_required
@cert_only
@require_POST
def cert_override_clear(request, product_id, catalog, control_id):
    product, catalog = _asset_and_catalog(request.user, product_id, catalog)
    control = _control_or_404(catalog, control_id)
    _editor_or_403(request.user, product)
    eu.clear_override(product, catalog, control)
    messages.success(request, _("Assessor status cleared for %(control)s. Its history stays in the Audit Log.")
                     % {"control": control.id})
    return redirect("pro_cert_catalog_asset", product.id, catalog.key)


@login_required
@cert_only
@require_POST
def cert_pack_generate(request, product_id, catalog):
    product, catalog = _asset_and_catalog(request.user, product_id, catalog)
    _editor_or_403(request.user, product)
    pack = eu.generate_pack(request.user, product, catalog)
    messages.success(request, _("Evidence pack generated."))
    return redirect("pro_cert_pack", pack.id)


def _pack_or_404(user, pack_id):
    pack = eu.visible_pack_or_none(user, pack_id, keys=certification.CERT_KEYS)
    if pack is None:
        raise Http404
    return pack


@login_required
@cert_only
@require_GET
def cert_pack(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    return render(request, "pro/compliance/cert_pack.html", {
        "pack": pack, "data": eu.with_tags(pack.data), "can_edit": regulatory.can_edit(request.user, pack.product),
        "catalog_label": CertCatalog(pack.catalog).label,
    })


@login_required
@cert_only
@require_GET
def cert_pack_workbook(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    response = HttpResponse(eu.build_workbook(pack), content_type=XLSX)
    response["Content-Disposition"] = f'attachment; filename="{eu.pack_filename(pack)}"'
    return response


@login_required
@cert_only
@require_POST
def cert_pack_delete(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    _editor_or_403(request.user, pack.product)
    product, catalog = pack.product, pack.catalog
    pack.delete()
    messages.success(request, _("Evidence pack deleted. Its history stays in the Audit Log."))
    return redirect("pro_cert_catalog_asset", product.id, catalog)
