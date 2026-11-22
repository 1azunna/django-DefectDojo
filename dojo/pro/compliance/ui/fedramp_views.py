"""
Federal Compliance pages (PRO-FEATURE-MAP 6.8 part A; Pro's asset compliance tabs POA&M Items, Snapshots and
Profile): the tracked assets the viewer may see, one asset's POA&M items with their details, its FedRAMP profile, its
ConMon snapshots with their workbook and OSCAL POA&M, and the live OSCAL export.

Every page is a 404 while Federal Compliance is off (dojo.pro.compliance.fedramp.federal_enabled), for an asset the
user cannot view, for an asset not tracked (except its profile, where tracking is turned on), for a finding that is
not one of the asset's POA&M items as the viewer sees them, and for a snapshot of an asset the user cannot view.
Anyone who can view the asset reads; the profile, item details and snapshots are written and deleted by people who
can edit it (403 otherwise). Writes are POST-only and CSRF-protected; GET handlers, the exports included, write
nothing.
"""
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.labels import get_labels
from dojo.pro.compliance import fedramp, regulatory
from dojo.pro.compliance.constants import EU_ASSETS_PER_PAGE, POAM_ITEMS_PER_PAGE
from dojo.pro.compliance.ui.eu_views import XLSX
from dojo.pro.compliance.ui.forms import FedrampProfileForm, PoamItemDetailForm, PoamSnapshotForm

OSCAL_JSON = "application/json"


def federal_only(view):
    """A 404 while Federal Compliance is off (the nav item is hidden then too)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not fedramp.federal_enabled():
            raise Http404
        return view(request, *args, **kwargs)
    return wrapper


def _tracked_or_404(user, product_id):
    """(product, profile): the asset must be viewable and tracked."""
    product = regulatory.viewable_product_or_404(user, product_id)
    profile = fedramp.profile_of(product)
    if not fedramp.tracked(profile):
        raise Http404
    return product, profile


def _editor_or_403(user, product):
    if not regulatory.can_edit(user, product):
        raise PermissionDenied


def _attachment(response, name):
    response["Content-Disposition"] = f'attachment; filename="{name}"'
    return response


@login_required
@federal_only
@require_GET
def fedramp_assets(request):
    page = Paginator(fedramp.asset_rows(request.user), EU_ASSETS_PER_PAGE).get_page(request.GET.get("page"))
    rows = list(page.object_list)
    measured = fedramp.counts(request.user, [product.id for product in rows], timezone.localdate())
    for product in rows:
        product.poam = measured.get(product.id, {"open": 0, "overdue": 0, "closed": 0})
    search = request.GET.get("q", "")
    return render(request, "pro/compliance/fedramp_list.html", {
        "page": page, "rows": rows, "labels": get_labels(), "search": search,
        "matches": fedramp.untracked_matches(request.user, search), "notice": fedramp.NOTICE,
    })


@login_required
@federal_only
@require_GET
def fedramp_items(request, product_id):
    product, profile = _tracked_or_404(request.user, product_id)
    today = timezone.localdate()
    status = request.GET.get("status") if request.GET.get("status") in fedramp.STATUSES else fedramp.OPEN
    page = Paginator(fedramp.findings_for(request.user, product, status, today),
                     POAM_ITEMS_PER_PAGE).get_page(request.GET.get("page"))
    return render(request, "pro/compliance/fedramp_items.html", {
        "product": product, "profile": profile, "page": page, "status": status, "tab": "items",
        "items": fedramp.items(list(page.object_list), product, profile, today),
        "counts": fedramp.counts(request.user, [product.id], today).get(product.id, {"open": 0, "overdue": 0,
                                                                                       "closed": 0}),
        "can_edit": regulatory.can_edit(request.user, product), "notice": fedramp.NOTICE,
    })


@login_required
@federal_only
@require_http_methods(["GET", "POST"])
def fedramp_item(request, product_id, finding_id):
    product, profile = _tracked_or_404(request.user, product_id)
    finding, item = fedramp.item_or_none(request.user, product, profile, finding_id, timezone.localdate())
    if finding is None:
        raise Http404
    can_edit = regulatory.can_edit(request.user, product)
    form = None
    if request.method == "POST":
        _editor_or_403(request.user, product)
        form = PoamItemDetailForm(request.POST, instance=fedramp.detail_of(finding))
        if form.is_valid():
            fedramp.save_detail(finding, form.cleaned_data, request.user)
            messages.success(request, _("POA&M item %(id)s saved.") % {"id": item["poam_id"]})
            return redirect("pro_fedramp_items", product.id)
    elif can_edit:
        form = PoamItemDetailForm(instance=fedramp.detail_of(finding))
    return render(request, "pro/compliance/fedramp_item.html", {
        "product": product, "profile": profile, "finding": finding, "item": item, "form": form,
        "can_edit": can_edit, "tab": "items",
    })


@login_required
@federal_only
@require_http_methods(["GET", "POST"])
def fedramp_profile(request, product_id):
    product = regulatory.viewable_product_or_404(request.user, product_id)
    profile = fedramp.profile_of(product)
    can_edit = regulatory.can_edit(request.user, product)
    form = None
    if request.method == "POST":
        _editor_or_403(request.user, product)
        form = FedrampProfileForm(request.POST, instance=fedramp.profile_of(product))
        if form.is_valid():
            fedramp.save_profile(product, form.cleaned_data, request.user)
            messages.success(request, _("FedRAMP profile saved."))
            return redirect("pro_fedramp_profile", product.id)
    elif can_edit:
        form = FedrampProfileForm(instance=profile)
    return render(request, "pro/compliance/fedramp_profile.html", {
        "product": product, "profile": profile, "form": form, "can_edit": can_edit, "tab": "profile",
        "tracked": fedramp.tracked(profile),
    })


@login_required
@federal_only
@require_GET
def fedramp_oscal(request, product_id):
    product, profile = _tracked_or_404(request.user, product_id)
    now = timezone.now()
    try:
        document = fedramp.oscal_document(fedramp.poam_data(request.user, product, profile, now))
    except fedramp.EmptyPoamError:
        return HttpResponse(_("There is no POA&M item to export: an OSCAL POA&M needs at least one."), status=409,
                            content_type="text/plain; charset=utf-8")
    return _attachment(HttpResponse(fedramp.oscal_bytes(document), content_type=OSCAL_JSON),
                       f"poam-{product.id}-{now:%Y%m%d-%H%M%S}.oscal.json")


@login_required
@federal_only
@require_GET
def fedramp_snapshots(request, product_id):
    product, profile = _tracked_or_404(request.user, product_id)
    return render(request, "pro/compliance/fedramp_snapshots.html", {
        "product": product, "profile": profile, "snapshots": fedramp.snapshots(product), "tab": "snapshots",
        "form": PoamSnapshotForm(initial={"period": timezone.localdate().strftime("%Y-%m")}),
        "can_edit": regulatory.can_edit(request.user, product),
    })


@login_required
@federal_only
@require_POST
def fedramp_snapshot_generate(request, product_id):
    product, profile = _tracked_or_404(request.user, product_id)
    _editor_or_403(request.user, product)
    form = PoamSnapshotForm(request.POST)
    if not form.is_valid():
        return render(request, "pro/compliance/fedramp_snapshots.html", {
            "product": product, "profile": profile, "snapshots": fedramp.snapshots(product), "tab": "snapshots",
            "form": form, "can_edit": True,
        }, status=400)
    snapshot = fedramp.generate_snapshot(request.user, product, profile, form.cleaned_data["period"])
    messages.success(request, _("POA&M snapshot generated."))
    return redirect("pro_fedramp_snapshot", snapshot.id)


def _snapshot_or_404(user, snapshot_id):
    snapshot = fedramp.visible_snapshot_or_none(user, snapshot_id)
    if snapshot is None:
        raise Http404
    return snapshot


@login_required
@federal_only
@require_GET
def fedramp_snapshot(request, snapshot_id):
    snapshot = _snapshot_or_404(request.user, snapshot_id)
    return render(request, "pro/compliance/fedramp_snapshot.html", {
        "snapshot": snapshot, "data": snapshot.data, "product": snapshot.product,
        "can_edit": regulatory.can_edit(request.user, snapshot.product), "blank_columns": fedramp.BLANK_COLUMNS,
    })


@login_required
@federal_only
@require_GET
def fedramp_snapshot_workbook(request, snapshot_id):
    snapshot = _snapshot_or_404(request.user, snapshot_id)
    return _attachment(HttpResponse(fedramp.build_workbook(snapshot.data), content_type=XLSX),
                       fedramp.snapshot_filename(snapshot, "xlsx"))


@login_required
@federal_only
@require_GET
def fedramp_snapshot_oscal(request, snapshot_id):
    snapshot = _snapshot_or_404(request.user, snapshot_id)
    try:
        document = fedramp.oscal_document(snapshot.data)
    except fedramp.EmptyPoamError:
        return HttpResponse(_("This snapshot holds no POA&M item: an OSCAL POA&M needs at least one."), status=409,
                            content_type="text/plain; charset=utf-8")
    return _attachment(HttpResponse(fedramp.oscal_bytes(document), content_type=OSCAL_JSON),
                       fedramp.snapshot_filename(snapshot, "oscal.json"))


@login_required
@federal_only
@require_POST
def fedramp_snapshot_delete(request, snapshot_id):
    snapshot = _snapshot_or_404(request.user, snapshot_id)
    _editor_or_403(request.user, snapshot.product)
    product_id = snapshot.product_id
    snapshot.delete()
    messages.success(request, _("POA&M snapshot deleted. Its history stays in the Audit Log."))
    return redirect("pro_fedramp_snapshots", product_id)
