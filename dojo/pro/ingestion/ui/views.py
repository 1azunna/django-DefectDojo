"""
Ingestion Health (Pro's /ui/settings/ingestion-health): the sources grid, a source's anomalies (an htmx fragment in a
dialog; a full page without JavaScript), Acknowledge, Thresholds and the on/off switch.

Opening the page needs the connector view permission (Pro: Connector View); each row kind needs its own permission
and API import streams the asset (``queries``). A source the user may not see answers 404 everywhere, so its existence
is never confirmed. Acknowledging needs edit access to the connector, the rule or the asset; Thresholds and the switch
are for superusers. Writes are POST-only and CSRF-protected. GET handlers write nothing (no breadcrumb, no message, no
check: Pro's GET queues one, the fork's hourly beat does it) and run under the hierarchy statement timeout.
"""
from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods

from dojo.labels import get_labels
from dojo.pro.explorer.filtering import Column
from dojo.pro.ingestion import queries, services
from dojo.pro.ingestion.constants import (
    ANOMALY_STATUS_TAG,
    DOCUMENTATION_URL,
    KIND_TAG,
    PAGE_SIZES,
    REASON_PREVIEW_LENGTH,
    SEARCH_MAX_LENGTH,
    STATUS_TAG,
    AnomalyKind,
    AnomalyStatus,
    SourceKind,
    SourceStatus,
)
from dojo.pro.ingestion.models import IngestionHealthSettings
from dojo.pro.ingestion.ui.forms import AcknowledgeForm, SettingsForm, ThresholdsForm

TIMEOUT_DETAIL = _("The page took too long to load and was stopped. Narrow the sources with a filter.")
DIALOG_ID = "pro-ih-dialog"
# Sort keys Pro sorts ascending on the first click; the others sort descending first.
ASCENDING_FIRST = {"source", "kind", "status", "scan_type"}
RUN_STATUS_LABELS = {"success": _("Success"), "error": _("Error"), "timeout": _("Timeout"), "pending": _("Pending"),
                     "running": _("Running")}
RUN_STATUS_TAGS = {"success": "dd-tag--ok", "error": "dd-tag--danger", "timeout": "dd-tag--danger",
                   "pending": "dd-tag--low", "running": "dd-tag--low"}


def bounded(view):
    """The read under the statement timeout: rendered whole inside it, or a 503 page saying it ran out."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        try:
            with queries.statement_timeout():
                return view(request, *args, **kwargs)
        except queries.ReadTimeoutError:
            response = render(request, "pro/ingestion/timeout.html",
                              {"detail": TIMEOUT_DETAIL, "documentation_url": DOCUMENTATION_URL}, status=503)
            response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
            return response
    return wrapper


def _open_or_403(user):
    if not queries.can_open(user):
        raise PermissionDenied


def _manager_or_403(user):
    if not queries.can_manage(user):
        raise PermissionDenied


def _visible_source_or_404(user, pk):
    """The source, only through what ``user`` may see: a hidden or unknown id is the same 404."""
    source = (queries.visible_sources(user).select_related("connector__tool_configuration", "rule", "product")
              .filter(pk=pk).first())
    if source is None:
        raise Http404
    return source


def _int(value, default=None, allowed=None):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    if allowed is not None and value not in allowed:
        return default
    return value


def _in_dialog(request):
    return request.headers.get("HX-Request") == "true"


def _pager(request, page, *, page_size, total):
    def url(number):
        query = request.GET.copy()
        query["page"] = number
        return "?" + query.urlencode()

    paginator = page.paginator
    links = [{"gap": True} if number == paginator.ELLIPSIS else
             {"number": number, "url": url(number), "current": number == page.number}
             for number in paginator.get_elided_page_range(page.number, on_each_side=2, on_ends=1)]
    return {
        "page": page, "total": total, "page_size": page_size, "page_sizes": PAGE_SIZES, "size_param": "page_size",
        "links": links, "id": "page",
        "previous": url(page.previous_page_number()) if page.has_previous() else "",
        "next": url(page.next_page_number()) if page.has_next() else "",
        "hidden": [(key, value) for key in request.GET for value in request.GET.getlist(key)
                   if key not in {"page", "page_size"}],
    }


def _columns(order):
    columns = [
        Column("source", _("Source"), sort="source", css="min-w-[18rem]"),
        Column("scan_type", _("Scan Type"), sort="scan_type"),
        Column("kind", _("Kind"), sort="kind"),
        Column("status", _("Status"), sort="status"),
        Column("last_run", _("Last Run (UTC)"), sort="last_run"),
        Column("last_run_status", _("Last Run Status")),
        Column("last_result", _("Last Result"), sort="last_result"),
        Column("baseline", _("Baseline"), sort="baseline"),
        Column("next_expected", _("Next Expected (UTC)"), sort="next_expected"),
        Column("open_anomalies", _("Open Anomalies"), sort="open_anomalies"),
    ]
    current, descending = order.lstrip("-"), order.startswith("-")
    for column in columns:
        if column.sort == current:
            column.state["sorted"] = "desc" if descending else "asc"
            column.state["next_order"] = column.sort if descending else f"-{column.sort}"
        else:
            column.state["sorted"] = None
            column.state["next_order"] = column.sort if column.sort in ASCENDING_FIRST else f"-{column.sort}"
    return columns


def _filters(request):
    kind = request.GET.get("kind") or ""
    status = request.GET.get("status") or ""
    return {
        "search": (request.GET.get("q") or "").strip()[:SEARCH_MAX_LENGTH],
        "kind": kind if kind in SourceKind.values else "",
        "status": status if status in SourceStatus.values else "",
    }


def source_url(source):
    """Where View Source leads: the connector's records, the rule, or the asset."""
    if source.kind == SourceKind.CONNECTOR:
        return reverse("pro_connectors_upstream_records", args=[source.connector_id])
    if source.kind == SourceKind.SCHEDULED_RULE:
        return reverse("pro_rule", args=[source.rule_id])
    return reverse("view_product", args=[source.product_id])


def _row(source):
    return {
        "source": source,
        "url": source_url(source),
        "kind_label": SourceKind(source.kind).label,
        "kind_tag": KIND_TAG[source.kind],
        "status_label": SourceStatus(source.status).label,
        "status_tag": STATUS_TAG[source.status],
        "run_status_label": RUN_STATUS_LABELS.get(source.last_run_status, ""),
        "run_status_tag": RUN_STATUS_TAGS.get(source.last_run_status, "dd-tag--neutral"),
        "counts_findings": source.kind != SourceKind.SCHEDULED_RULE,
        "baseline": round(source.baseline_median) if source.baseline_median is not None else None,
    }


@login_required
@require_GET
@bounded
def ingestion_health(request):
    user = request.user
    _open_or_403(user)
    filters = _filters(request)
    sources = queries.with_names(queries.visible_sources(user))
    rows, order = queries.order_sources(queries.filter_sources(sources, **filters), request.GET.get("o"))
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0], PAGE_SIZES)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    return render(request, "pro/ingestion/ingestion_health.html", {
        "documentation_url": DOCUMENTATION_URL,
        "enabled": IngestionHealthSettings.load().enabled,
        "can_manage": queries.can_manage(user),
        "columns": _columns(order),
        "rows": [_row(source) for source in page.object_list],
        "pager": _pager(request, page, page_size=page_size, total=page.paginator.count),
        "filters": filters,
        "filtered": any(filters.values()),
        "kind_choices": SourceKind.choices,
        "status_choices": SourceStatus.choices,
        "keep": [(key, value) for key in ("o", "page_size") for value in request.GET.getlist(key)],
        "asset_label": get_labels().ASSET_LABEL,
        "dialog_id": DIALOG_ID,
    })


def _anomaly_rows(anomalies):
    rows = []
    for anomaly in anomalies:
        reason = anomaly.reason or ""
        rows.append({
            "anomaly": anomaly,
            "kind_label": AnomalyKind(anomaly.kind).label,
            "kind_tag": STATUS_TAG[SourceStatus(anomaly.kind)],
            "status_label": AnomalyStatus(anomaly.status).label,
            "status_tag": ANOMALY_STATUS_TAG[anomaly.status],
            "baseline": round(anomaly.baseline_value) if anomaly.baseline_value is not None else None,
            "reason_preview": reason if len(reason) <= REASON_PREVIEW_LENGTH else reason[:REASON_PREVIEW_LENGTH] + "…",
            "acknowledged_by": anomaly.acknowledged_by.username if anomaly.acknowledged_by_id else "",
            "message": services.anomaly_message(anomaly),
        })
    return rows


def _anomalies_page(request, source, *, form=None, form_anomaly=None, notice=None):
    in_dialog = _in_dialog(request)
    return render(request, "pro/ingestion/_anomalies.html" if in_dialog else "pro/ingestion/anomalies.html", {
        "source": source,
        "source_name": services.source_name(source),
        "source_url": source_url(source),
        "rows": _anomaly_rows(queries.source_anomalies(source)),
        "can_edit": queries.can_edit(request.user, source),
        "form": form,
        "form_anomaly": form_anomaly,
        "notice": notice,
        "in_dialog": in_dialog,
        "dialog_id": DIALOG_ID,
    })


@login_required
@require_GET
@bounded
def source_anomalies(request, pk):
    _open_or_403(request.user)
    return _anomalies_page(request, _visible_source_or_404(request.user, pk))


@login_required
@require_http_methods(["GET", "POST"])
def anomaly_acknowledge(request, pk, anomaly_id):
    """GET shows the reason form for one open anomaly; POST acknowledges it (edit access to the source required)."""
    _open_or_403(request.user)
    source = _visible_source_or_404(request.user, pk)
    if not queries.can_edit(request.user, source):
        raise PermissionDenied
    anomaly = source.anomalies.filter(id=anomaly_id).first()
    if anomaly is None:
        raise Http404
    if request.method == "GET":
        if anomaly.status != AnomalyStatus.OPEN:
            return _anomalies_page(request, source)
        return _anomalies_page(request, source, form=AcknowledgeForm(), form_anomaly=anomaly)
    form = AcknowledgeForm(request.POST)
    if not form.is_valid():
        return _anomalies_page(request, source, form=form, form_anomaly=anomaly)  # 200: htmx swaps only 2xx
    saved = services.acknowledge(anomaly.id, source=source, user=request.user, reason=form.cleaned_data["reason"])
    notice = ({"level": "success", "text": _("Anomaly acknowledged.")} if saved else
              {"level": "warn", "text": _("This anomaly was already acknowledged or resolved. Nothing was saved.")})
    if _in_dialog(request):
        return _anomalies_page(request, source, notice=notice)
    (messages.success if saved else messages.warning)(request, notice["text"])
    return redirect("pro_ingestion_anomalies", pk=source.id)


def _thresholds_page(request, source, form):
    in_dialog = _in_dialog(request)
    return render(request, "pro/ingestion/_thresholds.html" if in_dialog else "pro/ingestion/thresholds.html", {
        "source": source,
        "source_name": services.source_name(source),
        "form": form,
        "in_dialog": in_dialog,
        "dialog_id": DIALOG_ID,
        "action": reverse("pro_ingestion_thresholds", args=[source.id]),
    })


@login_required
@require_http_methods(["GET", "POST"])
def source_thresholds(request, pk):
    _manager_or_403(request.user)
    source = _visible_source_or_404(request.user, pk)
    if request.method == "GET":
        return _thresholds_page(request, source, ThresholdsForm(instance=source))
    form = ThresholdsForm(request.POST, instance=source)
    if not form.is_valid():
        return _thresholds_page(request, source, form)
    form.save()
    messages.success(request, _("Thresholds saved. They apply from the next check."))
    return _done(request)


def _done(request):
    if _in_dialog(request):
        response = HttpResponse(status=204)
        response["HX-Redirect"] = reverse("pro_ingestion_health")
        return response
    return redirect("pro_ingestion_health")


@login_required
@require_http_methods(["GET", "POST"])
def health_settings(request):
    _manager_or_403(request.user)
    if request.method == "POST":
        form = SettingsForm(request.POST)
        if form.is_valid():
            services.save_settings(enabled=form.cleaned_data["enabled"], user=request.user)
            messages.success(request, _("Ingestion Health settings saved."))
            return _done(request)
    else:
        form = SettingsForm(initial={"enabled": IngestionHealthSettings.load().enabled})
    in_dialog = _in_dialog(request)
    return render(request, "pro/ingestion/_settings.html" if in_dialog else "pro/ingestion/settings.html", {
        "form": form, "in_dialog": in_dialog, "dialog_id": DIALOG_ID,
        "action": reverse("pro_ingestion_settings"),
    })
