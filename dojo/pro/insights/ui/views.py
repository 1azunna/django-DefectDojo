"""Insights pages, their JSON chart endpoints, the estimates form and My Work. Views stay thin: queries.py computes."""
import csv
from urllib.parse import urlencode

from django.contrib import messages
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.http import require_GET, require_http_methods

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.pro.explorer.queries import risk_acceptance_rows
from dojo.pro.insights import queries
from dojo.pro.insights.constants import (
    DATE_RANGE_LABELS,
    DATE_RANGES,
    HIGH_EPSS,
    MY_WORK_PAGE_SIZE,
    MY_WORK_TABS,
    PAGES,
)
from dojo.pro.insights.links import PRODUCT_PARAM, PRODUCT_TYPE_PARAM, decorate, findings_url, summary_links
from dojo.pro.insights.models import InsightsSettings
from dojo.pro.insights.ui.forms import InsightsFilterForm, InsightsSettingsForm

OPTION_LIMIT = 1000
PRIORITY_TABLE_SIZE = 10
ESTIMATES_PERMISSION = "pro_insights.change_insightssettings"
CSV_CHARTS = {("tool", "severity_by_tool_over_time")}


SUMMARY_COLUMNS = (
    ("t", gettext_lazy("Active")), ("v", gettext_lazy("Verified")), ("c", gettext_lazy("Critical Severity")), ("h", gettext_lazy("High Severity")),
    ("m", gettext_lazy("Medium Severity")), ("l", gettext_lazy("Low Severity")), ("ur", gettext_lazy("Urgent Risk")), ("nr", gettext_lazy("Needs Action Risk")),
    ("mr", gettext_lazy("Medium Risk")), ("lr", gettext_lazy("Low Risk")), ("ra", gettext_lazy("Risk Accepted")), ("fp", gettext_lazy("False Positive")),
    ("ws", gettext_lazy("Within SLA")), ("os", gettext_lazy("Outside of SLA")),
)


def _i18n():
    """Strings the page script shows (it builds its DOM with textContent)."""
    return {
        "noData": _("No data to display."), "loadError": _("This chart could not be loaded."),
        "days": _("days"), "riskOff": _("Risk scoring is not configured"), "totals": _("Finding Totals"),
        "keyword": _("Keyword Search"), "csv": _("Export as CSV"), "clear": _("Clear Filters"),
        "selected": _("selected"), "noPlot": _("There is no plot to download."),
        "loading": _("This chart is still loading."),
    }


def _risk_bands():
    """The default engine's band boundaries on the 0-100 risk score scale (Pro's [10, 47, 66, 100])."""
    from dojo.pro.prioritization import services  # noqa: PLC0415 -- lazy import, avoids circular dependency

    engine = services.get_default_engine()
    return services.risk_bands(services.thresholds_of(engine)) if engine else [10, 47, 66, 100]


def _validated(request):
    form = InsightsFilterForm(request.GET, user=request.user)
    return form, form.is_valid()


def _filter_bar(request, form, valid):
    """Options and current values for Pro's filter bar (options limited to what the user may see)."""
    user = request.user
    selected = form.cleaned_data if valid else {}
    product_types = queries.authorized_product_types(user).values("id", "name")
    products = queries.authorized_products(user).values("id", "name")
    return {
        "date_ranges": [(days, DATE_RANGE_LABELS[days]) for days in DATE_RANGES],
        "selected_date_range": selected.get("date_range"),
        "org_options": list(product_types[:OPTION_LIMIT]),
        "asset_options": list(products[:OPTION_LIMIT]),
        "options_truncated": product_types.count() > OPTION_LIMIT or products.count() > OPTION_LIMIT,
        "selected_orgs": list(selected.get("product_types", ())),
        "selected_assets": list(selected.get("products", ())),
        "selected_tags": list(selected.get("tags", ())),
        "include_child_assets": bool(selected.get("include_child_assets")),
    }


def _unavailable_status(filters):
    """503 when the child assets' read timed out, 400 when the selection has too many child assets."""
    return 503 if filters.child_assets_unavailable_code == "timeout" else 400


def _render_page(request, page, build_context=None):
    form, valid = _validated(request)
    url_name, title = PAGES[page]
    context = {
        "page": page,
        "page_title": title,
        "page_url": reverse(url_name),
        "filter_errors": [] if valid else form.error_list(),
        "ins_i18n": _i18n(),
        **_filter_bar(request, form, valid),
    }
    if valid and form.filters.child_assets_unavailable:
        # Include Child Assets could not be read: the numbers are unavailable, never the selection's alone.
        context["unavailable"] = form.filters.child_assets_unavailable
        response = render(request, f"pro/insights/{page}.html", context, status=_unavailable_status(form.filters))
        response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
        return response
    if valid:
        scope = queries.InsightScope(user=request.user, filters=form.filters)
        params = form.filters.as_params()
        context.update({
            "scope": scope,
            "filters": form.filters,
            "querystring": urlencode(params, safe=","),
            "risk_enabled": scope.risk_enabled,
            "date_range_label": DATE_RANGE_LABELS.get(form.filters.date_range),
            "open_findings_url": findings_url(scope, "open"),
        })
        if build_context:
            context.update(build_context(request, scope))
    return render(request, f"pro/insights/{page}.html", context, status=200 if valid else 400)


# --------------------------------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------------------------------


def _executive_context(request, scope):
    summary = queries.executive_summary(scope)
    for row in summary["overall_summary"]:
        row["links"] = summary_links(scope, row)
    for row in summary["product_type_summary"]:
        row["links"] = summary_links(scope, row, **{PRODUCT_TYPE_PARAM: row["dptid"]})
        # Seeing an asset does not grant its organization's page (403): link only organizations the user may view.
        row["can_open"] = row["dptid"] not in scope.unlisted_org_assets
    for row in summary["product_summary"]:
        row["links"] = summary_links(scope, row, **{PRODUCT_PARAM: row["dpid"]})
    return {"summary": summary, "columns": SUMMARY_COLUMNS}


def _priority_context(request, scope):
    soc = request.GET.get("soc") == "true"
    summary = queries.priority_summary(scope)
    context = {
        "summary": summary,
        "soc": soc,
        "kpis": [
            ("Urgent", "urgent", _("Total Urgent Risk Findings"), summary.get("u")),
            ("Needs Action", "needs-action", _("Total Needs Action Risk Findings"), summary.get("na")),
            ("Medium", "medium", _("Total Medium Risk Findings"), summary.get("m")),
        ],
        "risk_links": {band: findings_url(scope, risk=band) for band in ("Urgent", "Needs Action", "Medium")},
        "prioritized_url": findings_url(scope, "open", o="-priority"),
        "risk_bands": _risk_bands() if scope.risk_enabled else None,
    }
    if not soc:
        paginator = Paginator(queries.prioritized_findings(scope).prefetch_related(
            "tags", "found_by", "vulnerability_references__vulnerability"),
                              PRIORITY_TABLE_SIZE)
        context["findings_page"] = paginator.get_page(request.GET.get("page"))
    return context


def _program_context(request, scope):
    totals = queries.noise_totals(scope)
    estimates = InsightsSettings.load()
    return {
        "efficiency": queries.efficiency_increase(scope, totals)["efficiency_increase"],
        "estimates": estimates,
        "can_edit_estimates": user_has_configuration_permission(request.user, ESTIMATES_PERMISSION),
    }


def _remediation_context(request, scope):
    return {
        "summary": queries.remediation_summary(scope),
        "high_epss_pct": int(HIGH_EPSS * 100),
        "critical_high_url": findings_url(scope, "open", severity=["Critical", "High"]),
        "high_epss_url": findings_url(scope, "open", epss_score_range_min=int(HIGH_EPSS * 100)),
    }


BUCKET_ADJECTIVES = {"day": gettext_lazy("Daily"), "week": gettext_lazy("Weekly"), "month": gettext_lazy("Monthly"),
                     "year": gettext_lazy("Yearly")}


def _tool_context(request, scope):
    return {
        "tools_in_use": queries.tools_in_use_count(scope)["tools_in_use_count"],
        # Pro titles this table "Monthly" whatever the bucket; the title here names the real bucket.
        "tool_table_title": _("Severity by Tool %(period)s") % {"period": BUCKET_ADJECTIVES[scope.bucket]},
    }


@require_GET
def executive_insights(request):
    return _render_page(request, "executive", _executive_context)


@require_GET
def priority_insights(request):
    return _render_page(request, "priority", _priority_context)


@require_GET
def program_insights(request):
    return _render_page(request, "program", _program_context)


@require_GET
def remediation_insights(request):
    return _render_page(request, "remediation", _remediation_context)


@require_GET
def tool_insights(request):
    return _render_page(request, "tool", _tool_context)


# --------------------------------------------------------------------------------------------------
# JSON chart endpoints (GET only; the same filters as the page, validated the same way)
# --------------------------------------------------------------------------------------------------


def _csv_cell(value):
    text = "" if value is None else str(value)
    # Spreadsheet formula injection: a cell must never start with a formula trigger.
    return f"'{text}" if text[:1] in {"=", "+", "-", "@", "\t", "\r"} else text


def _severity_by_tool_csv(data, totals):
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="severity_by_tool.csv"'
    columns = [("dtt", "Test Type"), ("d", "Date"), ("t", "Total"), ("c", "Critical Severity"),
               ("h", "High Severity"), ("m", "Medium Severity"), ("l", "Low Severity"), ("i", "Info Severity"),
               ("ur", "Urgent Risk"), ("nr", "Needs Action Risk"), ("mr", "Medium Risk"), ("lr", "Low Risk")]
    writer = csv.writer(response)
    writer.writerow([label for _key, label in columns])
    for row in data:
        writer.writerow([_csv_cell(row.get(key)) for key, _label in columns])
    writer.writerow(["Finding Totals", ""] + [_csv_cell(totals.get(key)) for key, _label in columns[2:]])
    return response


@require_GET
def insights_data(request, page, chart):
    function = queries.CHARTS.get(page, {}).get(chart)
    if function is None:
        raise Http404
    form, valid = _validated(request)
    if not valid:
        return JsonResponse({"errors": form.errors.get_json_data()}, status=400)
    if form.filters.child_assets_unavailable:
        response = JsonResponse({"detail": form.filters.child_assets_unavailable,
                                 "code": form.filters.child_assets_unavailable_code},
                                status=_unavailable_status(form.filters))
        response._has_been_logged = True
        return response
    scope = queries.InsightScope(user=request.user, filters=form.filters)
    data = decorate(page, chart, function(scope), scope)
    if request.GET.get("format") == "csv" and (page, chart) in CSV_CHARTS:
        return _severity_by_tool_csv(data, queries.severity_by_tool_over_time_counts(scope))
    response = JsonResponse({
        "page": page,
        "chart": chart,
        "bucket": scope.bucket,
        "date_range": scope.filters.date_range,
        "current_bucket": scope.current_bucket().isoformat(),
        "risk_enabled": scope.risk_enabled,
        "data": data,
    })
    response["Cache-Control"] = "private, no-store"
    return response


# --------------------------------------------------------------------------------------------------
# Estimates (instance-wide configuration)
# --------------------------------------------------------------------------------------------------


@user_is_configuration_authorized(ESTIMATES_PERMISSION)
@require_http_methods(["GET", "POST"])
def insights_estimates(request):
    instance = InsightsSettings.load()
    form = InsightsSettingsForm(request.POST or None, instance=instance)
    if request.method == "POST" and form.is_valid():
        settings_row = form.save(commit=False)
        settings_row.updated_by = request.user
        settings_row.save()
        messages.success(request, _("Estimates saved."))
        return redirect(f"{reverse('pro_insights_program')}?date_range=90")
    return render(request, "pro/insights/estimates.html", {"form": form, "estimates": instance})


# --------------------------------------------------------------------------------------------------
# My Work
# --------------------------------------------------------------------------------------------------


def _my_findings(user, tab):
    findings = queries.authorized_findings(user)
    if tab == "team":
        contacts = (Q(test__engagement__product__product_manager=user)
                    | Q(test__engagement__product__technical_contact=user)
                    | Q(test__engagement__product__team_manager=user))
        return findings.filter(Q(active=True) & (Q(reporter=user) | contacts)).order_by("numerical_severity", "-date", "id")
    if tab == "review":
        return findings.filter(under_review=True, reviewers=user).distinct().order_by("numerical_severity", "-date", "id")
    if tab == "requested":
        return findings.filter(under_review=True, review_requested_by=user).order_by("numerical_severity", "-date", "id")
    return findings.none()


def _my_risk_acceptances(user):
    # The same scoped rows as the Risk Acceptances list, so the two pages cannot disagree.
    records, _order = risk_acceptance_rows(user)
    return records.filter(owner=user).order_by("expiration_date", "-created", "id")


@require_GET
def my_work(request):
    keys = [key for key, _label, _icon in MY_WORK_TABS]
    tab = request.GET.get("tab") if request.GET.get("tab") in keys else keys[0]
    context = {"tabs": MY_WORK_TABS, "tab": tab}
    if tab == "risk":
        context["page"] = Paginator(_my_risk_acceptances(request.user), MY_WORK_PAGE_SIZE).get_page(request.GET.get("page"))
    elif tab != "assigned":
        findings = (_my_findings(request.user, tab)
                    .select_related("test__engagement__product", "test__test_type")
                    .prefetch_related("tags", "found_by"))
        context["page"] = Paginator(findings, MY_WORK_PAGE_SIZE).get_page(request.GET.get("page"))
    return render(request, "pro/insights/my_work.html", context)
