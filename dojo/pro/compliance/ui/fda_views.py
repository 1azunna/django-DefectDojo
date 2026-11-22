"""
FDA Cyber Device Pack pages (PRO-FEATURE-MAP 6.7; Pro assesses the "FDA Section 524B Cyber Device" catalog in the
asset compliance view): the cyber devices the viewer may see, one device's evidence against the section 524B catalog
with assessor overrides and dated packs, its component inventory and the CycloneDX export of it, the override form, a
pack's printable page and its workbook.

Every page is a 404 while the FDA Cyber Device Pack is not in effect (dojo.pro.compliance.fda.fda_enabled), for an
asset the user cannot view or that its profile does not mark a cyber device, for an unknown catalog or control, and
for a pack of another feature. Anyone who can view the asset reads its evidence, inventory, export and packs;
overrides and packs are written and deleted by people who can edit it (403 otherwise). Writes are POST-only and
CSRF-protected. GET handlers, the workbook and the export included, write nothing (no breadcrumb, no message).
"""
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.text import slugify
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.labels import get_labels
from dojo.pro.compliance import eu, fda, fda_catalog, regulatory
from dojo.pro.compliance.constants import EU_ASSETS_PER_PAGE, MAX_INVENTORY_COMPONENTS, FdaCatalog
from dojo.pro.compliance.models import EuEvidenceOverride
from dojo.pro.compliance.ui.eu_views import XLSX
from dojo.pro.compliance.ui.forms import EuEvidenceOverrideForm

CYCLONEDX_JSON = "application/vnd.cyclonedx+json"


def fda_only(view):
    """A 404 while the FDA Cyber Device Pack is not in effect (the nav item is hidden then too)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not fda.fda_enabled():
            raise Http404
        return view(request, *args, **kwargs)
    return wrapper


def _device_or_404(user, product_id):
    """(product, profile): the asset must be viewable and its profile must mark it a cyber device (404 otherwise)."""
    product = regulatory.viewable_product_or_404(user, product_id)
    profile = regulatory.profile_of(product)
    if not fda.applies(profile):
        raise Http404
    return product, profile


def _device_and_catalog(user, product_id, catalog_key):
    product, profile = _device_or_404(user, product_id)
    try:
        catalog = fda.check_catalog(catalog_key, profile)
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
@fda_only
@require_GET
def fda_devices(request):
    page = Paginator(fda.asset_rows(request.user), EU_ASSETS_PER_PAGE).get_page(request.GET.get("page"))
    return render(request, "pro/compliance/fda_list.html", {
        "page": page, "rows": page.object_list, "catalog": fda_catalog.FDA524B, "labels": get_labels(),
    })


@login_required
@fda_only
@require_GET
def fda_device_default(request, product_id):
    _device_or_404(request.user, product_id)
    return redirect("pro_fda_asset", product_id, FdaCatalog.FDA524B)


@login_required
@fda_only
@require_GET
def fda_asset(request, product_id, catalog):
    product, catalog = _device_and_catalog(request.user, product_id, catalog)
    data = eu.with_tags(eu.evidence(request.user, product, catalog, timezone.now()))
    return render(request, "pro/compliance/fda_asset.html", {
        "product": product, "catalog": catalog, "evidence": data, "inventory": data["facts"]["inventory"],
        "packs": eu.packs(product, catalog.key), "can_edit": regulatory.can_edit(request.user, product),
    })


@login_required
@fda_only
@require_GET
def fda_inventory(request, product_id):
    product, profile = _device_or_404(request.user, product_id)
    data = fda.inventory(request.user, product)
    return render(request, "pro/compliance/fda_inventory.html", {
        "product": product, "profile": profile, "components": data["components"], "truncated": data["truncated"],
        "counts": fda.inventory_counts(data), "limit": MAX_INVENTORY_COMPONENTS, "catalog": fda_catalog.FDA524B,
    })


@login_required
@fda_only
@require_GET
def fda_sbom(request, product_id):
    product, profile = _device_or_404(request.user, product_id)
    now = timezone.now()
    document = fda.sbom(product, profile, fda.inventory(request.user, product), now)
    response = HttpResponse(fda.sbom_bytes(document), content_type=CYCLONEDX_JSON)
    name = slugify(product.name)[:60] or product.id
    response["Content-Disposition"] = f'attachment; filename="sbom-{name}-{now:%Y%m%d-%H%M%S}.cdx.json"'
    return response


@login_required
@fda_only
@require_http_methods(["GET", "POST"])
def fda_override(request, product_id, catalog, control_id):
    product, catalog = _device_and_catalog(request.user, product_id, catalog)
    control = _control_or_404(catalog, control_id)
    _editor_or_403(request.user, product)
    existing = EuEvidenceOverride.objects.filter(product=product, catalog=catalog.key, control_id=control.id).first()
    form = EuEvidenceOverrideForm(request.POST or None, instance=existing or EuEvidenceOverride())
    if request.method == "POST" and form.is_valid():
        eu.save_override(product, catalog, control, form.cleaned_data, request.user)
        messages.success(request, _("Assessor status recorded for %(control)s.") % {"control": control.id})
        return redirect("pro_fda_asset", product.id, catalog.key)
    return render(request, "pro/compliance/fda_override.html", {
        "product": product, "catalog": catalog, "control": control, "form": form, "existing": existing,
    })


@login_required
@fda_only
@require_POST
def fda_override_clear(request, product_id, catalog, control_id):
    product, catalog = _device_and_catalog(request.user, product_id, catalog)
    control = _control_or_404(catalog, control_id)
    _editor_or_403(request.user, product)
    eu.clear_override(product, catalog, control)
    messages.success(request, _("Assessor status cleared for %(control)s. Its history stays in the Audit Log.")
                     % {"control": control.id})
    return redirect("pro_fda_asset", product.id, catalog.key)


@login_required
@fda_only
@require_POST
def fda_pack_generate(request, product_id, catalog):
    product, catalog = _device_and_catalog(request.user, product_id, catalog)
    _editor_or_403(request.user, product)
    pack = eu.generate_pack(request.user, product, catalog)
    messages.success(request, _("Evidence pack generated."))
    return redirect("pro_fda_pack", pack.id)


def _pack_or_404(user, pack_id):
    pack = eu.visible_pack_or_none(user, pack_id, keys=fda.FDA_KEYS)
    if pack is None:
        raise Http404
    return pack


@login_required
@fda_only
@require_GET
def fda_pack(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    return render(request, "pro/compliance/fda_pack.html", {
        "pack": pack, "data": eu.with_tags(pack.data), "can_edit": regulatory.can_edit(request.user, pack.product),
    })


@login_required
@fda_only
@require_GET
def fda_pack_workbook(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    response = HttpResponse(eu.build_workbook(pack), content_type=XLSX)
    response["Content-Disposition"] = f'attachment; filename="{eu.pack_filename(pack)}"'
    return response


@login_required
@fda_only
@require_POST
def fda_pack_delete(request, pack_id):
    pack = _pack_or_404(request.user, pack_id)
    _editor_or_403(request.user, pack.product)
    product, catalog = pack.product, pack.catalog
    pack.delete()
    messages.success(request, _("Evidence pack deleted. Its history stays in the Audit Log."))
    return redirect("pro_fda_asset", product.id, catalog)
