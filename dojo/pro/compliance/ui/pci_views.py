"""
PCI DSS pages (Pro's ``/ui/regulatory/targeted-risk-analyses`` and ``/ui/pci/scan-evidence``): Targeted Risk Analyses
(list, record, new, edit, approve, delete), the quarterly scan evidence of an in-scope asset with its ASV scan records,
and the evidence workbook.

Every page is a 404 while PCI DSS is off. Analyses are instance-wide: every signed-in user reads them, and superusers
and holders of the global Product_Edit permission write and approve them (403 otherwise). Evidence is read for an asset
the user may view (404 otherwise); ASV scans are recorded by people who may edit the asset. Writes are POST-only and
CSRF-protected. GET handlers, the workbook included, write nothing (no breadcrumb, no message).
"""
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.labels import get_labels
from dojo.pro.compliance import pci, queries, regulatory
from dojo.pro.compliance.constants import MAX_FORM_OPTIONS
from dojo.pro.compliance.models import PciAsvScan, TargetedRiskAnalysis
from dojo.pro.compliance.ui.forms import PciAsvScanForm, TargetedRiskAnalysisForm
from dojo.pro.compliance.ui.views import _int

XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def pci_only(view):
    """A 404 while PCI DSS is off (the nav items are hidden then too)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not queries.pci_enabled():
            raise Http404
        return view(request, *args, **kwargs)
    return wrapper


def _manager_or_403(user):
    if not pci.can_manage(user):
        raise PermissionDenied


def _tra_or_404(tra_id):
    tra = TargetedRiskAnalysis.objects.select_related("owner", "approved_by").filter(id=tra_id).first()
    if tra is None:
        raise Http404
    return tra


# ---------------------------------------------------------------------------
# Targeted Risk Analyses
# ---------------------------------------------------------------------------

@login_required
@pci_only
@require_GET
def targeted_risk_analyses(request):
    now = timezone.now()
    analyses = TargetedRiskAnalysis.objects.select_related("owner", "approved_by").order_by("requirement", "title", "id")
    return render(request, "pro/compliance/tra_list.html", {
        "rows": [pci.tra_row(tra, now) for tra in analyses], "can_manage": pci.can_manage(request.user),
    })


@login_required
@pci_only
@require_GET
def targeted_risk_analysis(request, tra_id):
    tra = _tra_or_404(tra_id)
    return render(request, "pro/compliance/tra.html", {
        "row": pci.tra_row(tra), "tra": tra, "can_manage": pci.can_manage(request.user),
    })


def _tra_form_page(request, tra):
    _manager_or_403(request.user)
    form = TargetedRiskAnalysisForm(request.POST or None, instance=tra)
    if request.method == "POST" and form.is_valid():
        try:
            saved = pci.save_tra(tra, form.cleaned_data, request.user)
        except ValidationError as error:
            for name, errors in error.message_dict.items():
                form.add_error(name if name in form.fields else None, errors)
        else:
            messages.success(request, _("Targeted risk analysis saved."))
            return redirect("pro_targeted_risk_analysis", saved.id)
    return render(request, "pro/compliance/tra_form.html", {"form": form, "tra": tra if tra.pk else None})


@login_required
@pci_only
@require_http_methods(["GET", "POST"])
def targeted_risk_analysis_add(request):
    return _tra_form_page(request, TargetedRiskAnalysis())


@login_required
@pci_only
@require_http_methods(["GET", "POST"])
def targeted_risk_analysis_edit(request, tra_id):
    return _tra_form_page(request, _tra_or_404(tra_id))


@login_required
@pci_only
@require_POST
def targeted_risk_analysis_approve(request, tra_id):
    tra = _tra_or_404(tra_id)
    _manager_or_403(request.user)
    try:
        pci.approve_tra(tra, request.user)
    except ValidationError as error:
        for message in error.messages:
            messages.error(request, message)
    else:
        messages.success(request, _("Approval recorded. The next review is due in 12 months."))
    return redirect("pro_targeted_risk_analysis", tra.id)


@login_required
@pci_only
@require_POST
def targeted_risk_analysis_delete(request, tra_id):
    tra = _tra_or_404(tra_id)
    _manager_or_403(request.user)
    tra.delete()
    messages.success(request, _("Targeted risk analysis deleted. Its history stays in the Audit Log."))
    return redirect("pro_targeted_risk_analyses")


# ---------------------------------------------------------------------------
# PCI Scan Evidence
# ---------------------------------------------------------------------------

def _in_scope_or_404(user, product_id):
    product = pci.in_scope_products(user).filter(id=product_id).first()
    if product is None:
        raise Http404
    return product


def _selection(request, now):
    """(asset or None, year, years offered, asset options) from ?asset= and ?year=; a hidden asset is a 404."""
    options = list(pci.in_scope_products(request.user).order_by("name", "id")[:MAX_FORM_OPTIONS])
    asset_id = _int(request.GET.get("asset"))
    product = None
    if asset_id is not None:
        product = next((option for option in options if option.id == asset_id), None) or _in_scope_or_404(
            request.user, asset_id)
        if product not in options:
            options.append(product)
    today = pci.local_today(now)
    anchor = (regulatory.profile_of(product).pci_assessment_anchor if product else None) or today.replace(month=1,
                                                                                                          day=1)
    years = pci.years_offered(anchor, today)
    year = _int(request.GET.get("year"), years[0], years)
    return product, year, years, options


@login_required
@pci_only
@require_GET
def pci_scan_evidence(request):
    now = timezone.now()
    product, year, years, options = _selection(request, now)
    context = {"options": options, "product": product, "year": year, "years": years, "labels": get_labels()}
    if product is not None:
        evidence = pci.quarterly_evidence(request.user, product, year, now)
        clock_rows, clock_total = pci.critical_clock(request.user, product, now)
        profile = evidence["profile"]
        context.update({
            "evidence": evidence, "profile": profile, "clock_rows": clock_rows, "clock_total": clock_total,
            "asv_scans": list(pci.asv_scans(product).filter(completed_on__gte=evidence["quarters"][0].start,
                                                           completed_on__lte=evidence["quarters"][-1].end)),
            "can_edit": regulatory.can_edit(request.user, product),
            "confirmation_due": regulatory.scope_confirmation_due(profile),
            "today": pci.local_today(now),
        })
    return render(request, "pro/compliance/pci_scan_evidence.html", context)


@login_required
@pci_only
@require_GET
def pci_scan_evidence_workbook(request):
    now = timezone.now()
    product, year, _years, _options = _selection(request, now)
    if product is None:
        raise Http404
    response = HttpResponse(pci.build_workbook(request.user, product, year, now), content_type=XLSX)
    response["Content-Disposition"] = f'attachment; filename="{pci.workbook_filename(product, year)}"'
    return response


def _asv_page(request, product, scan):
    if not regulatory.can_edit(request.user, product):
        raise PermissionDenied
    form = PciAsvScanForm(request.POST or None, instance=scan)
    back = _evidence_url(product)
    if request.method == "POST" and form.is_valid():
        try:
            pci.save_asv_scan(scan, form.cleaned_data, request.user)
        except ValidationError as error:
            for name, errors in error.message_dict.items():
                form.add_error(name if name in form.fields else None, errors)
        else:
            messages.success(request, _("ASV scan recorded."))
            return redirect(back)
    return render(request, "pro/compliance/pci_asv_form.html", {"form": form, "product": product,
                                                                 "scan": scan if scan.pk else None, "back": back})


def _evidence_url(product):
    return f"{reverse('pro_pci_scan_evidence')}?asset={product.id}"


def _scan_or_404(user, scan_id):
    scan = PciAsvScan.objects.filter(id=scan_id, product__in=pci.in_scope_products(user).order_by().values("id")).first()
    if scan is None:
        raise Http404
    return scan


@login_required
@pci_only
@require_http_methods(["GET", "POST"])
def pci_asv_scan_add(request, product_id):
    product = _in_scope_or_404(request.user, product_id)
    return _asv_page(request, product, PciAsvScan(product=product))


@login_required
@pci_only
@require_http_methods(["GET", "POST"])
def pci_asv_scan_edit(request, scan_id):
    scan = _scan_or_404(request.user, scan_id)
    return _asv_page(request, scan.product, scan)


@login_required
@pci_only
@require_POST
def pci_asv_scan_delete(request, scan_id):
    scan = _scan_or_404(request.user, scan_id)
    if not regulatory.can_edit(request.user, scan.product):
        raise PermissionDenied
    product = scan.product
    scan.delete()
    messages.success(request, _("ASV scan record deleted. Its history stays in the Audit Log."))
    return redirect(_evidence_url(product))
