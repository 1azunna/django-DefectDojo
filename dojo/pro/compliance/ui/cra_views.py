"""
CRA Article 14 Reports (Pro's ``/ui/regulatory/reports``): the list with its Suggested card, the report page with the
Mark ... Submitted actions, and the report form.

Every page is a 404 while regulatory profiles are off, and a report on an asset the user cannot view is a 404. Writes
are POST-only, CSRF-protected and need edit permission on the asset (403 otherwise). GET handlers write nothing (no
breadcrumb, no message). The pages record what people submitted and when; DefectDojo sends nothing to any authority.
"""
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.labels import get_labels
from dojo.pro.compliance import cra, queries, regulatory
from dojo.pro.compliance.constants import PAGE_SIZES, CraStage
from dojo.pro.compliance.ui.forms import CraMarkForm, CraReportForm
from dojo.pro.compliance.ui.views import _int, _pager


def enabled_only(view):
    """A 404 while regulatory profiles are off (the nav item is hidden then too)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not queries.profiles_enabled():
            raise Http404
        return view(request, *args, **kwargs)
    return wrapper


def _report_or_404(user, report_id):
    report = cra.visible_report_or_none(user, report_id)
    if report is None:
        raise Http404
    return report


def _editor_or_403(user, product):
    if not regulatory.can_edit(user, product):
        raise PermissionDenied


def _row(report, now):
    stages = cra.stages(report, now)
    return {"report": report, "stages": stages, "next_deadline": cra.next_deadline(report, now)}


@login_required
@enabled_only
@require_GET
def cra_reports(request):
    now = timezone.now()
    page_size = _int(request.GET.get("page_size"), 25, PAGE_SIZES)
    reports = cra.visible_reports(request.user).select_related("product", "owner").order_by("-aware_at", "-id")
    page = Paginator(reports, page_size).get_page(request.GET.get("page"))
    suggestion_rows, suggestion_total = cra.suggestions(request.user)
    product_ids = {finding.test.engagement.product_id for finding in suggestion_rows}
    editable = set(cra.editable_products(request.user).filter(id__in=product_ids).values_list("id", flat=True))
    return render(request, "pro/compliance/cra_reports.html", {
        "rows": [_row(report, now) for report in page.object_list],
        "pager": _pager(request, page, param="page", size_param="page_size", page_size=page_size,
                        total=page.paginator.count),
        "can_create": cra.editable_products(request.user).exists(),
        "suggestions": [{"finding": finding, "can_edit": finding.test.engagement.product_id in editable}
                        for finding in suggestion_rows],
        "suggestion_total": suggestion_total,
        "labels": get_labels(),
    })


@login_required
@enabled_only
@require_GET
def cra_report(request, report_id):
    report = _report_or_404(request.user, report_id)
    now = timezone.now()
    editable = regulatory.can_edit(request.user, report.product)
    stages = cra.stages(report, now)
    markable = next((stage for stage in stages if stage.submitted_at is None), None)
    return render(request, "pro/compliance/cra_report.html", {
        "report": report, "stages": stages, "next_deadline": cra.next_deadline(report, now),
        "final_waits_for": cra.final_report_waits_for(report), "editable": editable,
        "markable": markable, "mark_form": CraMarkForm() if editable and markable else None,
        "findings": cra.linked_findings(request.user, report), "labels": get_labels(),
    })


def _save(request, form, report):
    """Validate and save ``form``; on a refusal the errors go onto the form and None is returned."""
    if not form.is_valid():
        return None
    values = {name: value for name, value in form.cleaned_data.items() if name != "findings"}
    findings = form.cleaned_data.get("findings") if "findings" in form.fields else None
    visible = list(form.fields["findings"].queryset.values_list("id", flat=True)) if findings is not None else None
    try:
        return cra.save_report(report, values, request.user, findings=findings, visible=visible)
    except ValidationError as error:
        for field, errors in error.message_dict.items():
            form.add_error(field if field in form.fields else None, errors)
        return None


@login_required
@enabled_only
@require_http_methods(["GET", "POST"])
def cra_report_add(request):
    if not cra.editable_products(request.user).exists():
        raise PermissionDenied
    form = CraReportForm(request.POST or None, user=request.user)
    if request.method == "POST":
        report = _save(request, form, form.instance)
        if report is not None:
            messages.success(request, _("Report recorded."))
            return redirect("pro_cra_report", report.id)
    return render(request, "pro/compliance/cra_report_form.html", {"form": form, "report": None})


@login_required
@enabled_only
@require_http_methods(["GET", "POST"])
def cra_report_edit(request, report_id):
    report = _report_or_404(request.user, report_id)
    _editor_or_403(request.user, report.product)
    form = CraReportForm(request.POST or None, instance=report, user=request.user)
    if request.method == "POST" and _save(request, form, report) is not None:
        messages.success(request, _("Report saved."))
        return redirect("pro_cra_report", report.id)
    return render(request, "pro/compliance/cra_report_form.html", {"form": form, "report": report})


@login_required
@enabled_only
@require_POST
def cra_report_mark(request, report_id, stage):
    report = _report_or_404(request.user, report_id)
    _editor_or_403(request.user, report.product)
    if stage not in CraStage.values:
        raise Http404
    form = CraMarkForm(request.POST)
    try:
        if not form.is_valid():
            raise ValidationError(form.errors["submitted_at"])
        cra.mark_submitted(report, stage, request.user, at=form.cleaned_data["submitted_at"])
    except ValidationError as error:
        for message in error.messages:
            messages.error(request, message)
    else:
        messages.success(request, _("%(stage)s marked submitted.") % {"stage": CraStage(stage).label})
    return redirect("pro_cra_report", report.id)


@login_required
@enabled_only
@require_POST
def cra_report_delete(request, report_id):
    report = _report_or_404(request.user, report_id)
    _editor_or_403(request.user, report.product)
    report.delete()
    messages.success(request, _("Report deleted. Its history stays in the Audit Log."))
    return redirect("pro_cra_reports")


def _suggested_or_404(request, finding_id):
    finding = cra.suggestion_findings(request.user).select_related("test__engagement__product").filter(
        id=finding_id).first()
    if finding is None:
        raise Http404
    _editor_or_403(request.user, finding.test.engagement.product)
    return finding


@login_required
@enabled_only
@require_POST
def cra_suggestion_start(request, finding_id):
    finding = _suggested_or_404(request, finding_id)
    report = cra.start_report(request.user, finding)
    messages.success(request, _("Report started from the finding. Check the time of awareness."))
    return redirect("pro_cra_report", report.id)


@login_required
@enabled_only
@require_POST
def cra_suggestion_dismiss(request, finding_id):
    finding = _suggested_or_404(request, finding_id)
    cra.dismiss_suggestion(request.user, finding)
    messages.success(request, _("Suggestion dismissed."))
    return redirect("pro_cra_reports")
