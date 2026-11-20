"""
Reporting pages: Generated reports, Templates, Blocks and Themes (Pro's four-page model).

Who can do what:
* Any signed-in user lists templates, blocks and themes, previews them and generates reports. Every block
  reads only the user's authorized data, and the object a report is about must be viewable by the user.
* Creating, editing, duplicating and deleting templates, blocks and themes is instance-wide configuration:
  ``pro_reporting.<action>_<model>`` configuration permission (superusers and staff in this edition). With RBAC
  mode on, one transferred to a group from Unowned Content is edited and deleted only by the group's Owners and
  Maintainers (``dojo.pro.rbac.ownership``).
* Generated reports are private to their requester (superusers see all). Downloads re-check that the
  requester may still view the report's object.
* Calendar Feeds & Exports (shown while the calendar is enabled): any signed-in user exports their own events and
  manages their own iCal feeds; another user's feed answers 404 like a missing one. The feed URL itself is
  login-exempt and authenticated only by its token (see ``calendar_feeds.py``).
* Report schedules: any signed-in user schedules reports that run as themselves. A schedule is seen and managed by
  its owner and by superusers (with RBAC mode on, a transferred one by its group's Owners and Maintainers, or by
  superusers only); anyone else gets the same 404 as for a missing one. A run's file is also served to
  its recipients, re-checked as they download it (see ``schedules.can_download_run``).
"""
from datetime import timedelta
from functools import reduce
from operator import or_

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.http import FileResponse, Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST, require_safe
from django_ratelimit import ALL
from django_ratelimit.core import is_ratelimited

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout
from dojo.pro.rbac import ownership
from dojo.pro.reporting import calendar_feeds, charts, registry, schedules, services, writers
from dojo.pro.reporting.constants import (
    CALENDAR_FEED_RATE,
    DEFAULT_FEED_DAYS,
    FORMAT_FILE,
    MAX_CALENDAR_EVENTS,
    MAX_CALENDAR_FEEDS_PER_USER,
    MAX_SCHEDULES_PER_OWNER,
    PAGE_SIZES,
    PDF_HELP,
    UNFINISHED_STATUSES,
    BlockType,
    OutputFormat,
    ReportStatus,
    StockType,
    Variable,
)
from dojo.pro.reporting.models import (
    CalendarFeed,
    GeneratedReport,
    ReportBlock,
    ReportSchedule,
    ReportScheduleRun,
    ReportTemplate,
    ReportTheme,
)
from dojo.pro.reporting.ui.forms import (
    COLOR_FIELDS,
    CalendarExportForm,
    CalendarFeedForm,
    GenerateReportForm,
    ReportBlockForm,
    ReportScheduleForm,
    ReportTemplateForm,
    ReportThemeForm,
)
from dojo.utils import add_breadcrumb, get_system_setting

# Reports are standalone documents: no script, no remote loads; images are inlined.
REPORT_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"


def _crumbs(request, list_title, list_url_name, title=None):
    """Breadcrumbs: Home > <list page> [> <this page>] (the list crumb resets any stale session trail)."""
    add_breadcrumb(title=list_title, top_level=True, request=request, url=reverse(list_url_name))
    if title:
        add_breadcrumb(title=title, top_level=False, request=request)


def _perm(user, action, model):
    return user_has_configuration_permission(user, f"pro_reporting.{action}_{model}")


def _listing(request, queryset, *, ordering, default, search):
    query = request.GET.get("q", "").strip()[:200]
    if query:
        queryset = queryset.filter(reduce(or_, [Q(**{f"{field}__icontains": query}) for field in search]))
    order = request.GET.get("o") or default
    key = order.lstrip("-")
    if key not in ordering:
        order, key = default, default.lstrip("-")
    prefix = "-" if order.startswith("-") else ""
    queryset = queryset.order_by(prefix + ordering[key], prefix + "id")
    try:
        page_size = int(request.GET.get("page_size", PAGE_SIZES[0]))
    except (TypeError, ValueError):
        page_size = PAGE_SIZES[0]
    if page_size not in PAGE_SIZES:
        page_size = PAGE_SIZES[0]
    paginator = Paginator(queryset, page_size)
    page = paginator.get_page(request.GET.get("page"))
    return {"page": page, "total": paginator.count, "query": query, "order": order, "page_size": page_size,
            "page_sizes": PAGE_SIZES}


def _report_response(html, *, status=200):
    response = HttpResponse(html, content_type="text/html; charset=utf-8", status=status)
    response["Content-Security-Policy"] = REPORT_CSP
    response["X-Content-Type-Options"] = "nosniff"
    return response


# ---- generated -----------------------------------------------------------------------------------------

GENERATED_ORDERING = {
    "id": "id", "name": "name", "requested_at": "requested_at", "requested_by": "requested_by__username",
    "status": "status", "file_format": "file_format", "completed_at": "completed_at",
}
GENERATED_COLUMNS = (("id", _("ID")), ("name", _("Report Name")), ("requested_at", _("Requested At")),
                     ("requested_by", _("Requested By")), ("status", _("Status")),
                     ("file_format", _("File Format")), ("completed_at", _("Completed At")))


@login_required
@require_GET
def generated_list(request):
    queryset = services.visible_reports(request.user)
    status = request.GET.get("status", "")
    if status in ReportStatus.values:
        queryset = queryset.filter(status=status)
    file_format = request.GET.get("format", "")
    if file_format in OutputFormat.values:
        queryset = queryset.filter(file_format=file_format)
    context = _listing(request, queryset, ordering=GENERATED_ORDERING, default="-id",
                       search=("name", "template_name", "scope_label"))
    context.update({
        "columns": GENERATED_COLUMNS,
        "status_filter": status,
        "format_filter": file_format,
        "statuses": ReportStatus.choices,
        "formats": OutputFormat.choices,
        "unfinished_ids": [r.id for r in context["page"] if r.status in UNFINISHED_STATUSES],
        "pdf_help": PDF_HELP,
    })
    _crumbs(request, _("All Generated Reports"), "pro_reporting_generated")
    return render(request, "pro/reporting/generated_list.html", context)


@login_required
@require_GET
def generated_status(request):
    """Status of the user's reports (JSON) for the list page's refresh while reports are pending or running."""
    try:
        ids = [int(v) for v in request.GET.get("ids", "").split(",") if v][:100]
    except ValueError:
        ids = []
    rows = services.visible_reports(request.user).filter(id__in=ids).values_list("id", "status")
    return JsonResponse({"reports": {str(pk): status for pk, status in rows}})


def _accessible_report(request, report_id):
    report = get_object_or_404(GeneratedReport.objects.select_related("requested_by"), pk=report_id)
    if not services.can_access_report(request.user, report):
        raise PermissionDenied
    return report


@login_required
@require_GET
def generated_download(request, report_id):
    report = _accessible_report(request, report_id)
    if report.status != ReportStatus.COMPLETED or not report.file:
        raise Http404
    services.report_scope(report, request.user)  # PermissionDenied when the object is no longer viewable
    try:
        handle = report.file.open("rb")
    except (FileNotFoundError, OSError):
        raise Http404 from None
    content_type = FORMAT_FILE[report.file_format][1]
    response = FileResponse(handle, as_attachment=True, filename=services.file_name(report),
                            content_type=content_type)
    response["X-Content-Type-Options"] = "nosniff"
    response["Content-Security-Policy"] = REPORT_CSP
    return response


@login_required
@require_POST
def generated_delete(request, report_id):
    report = _accessible_report(request, report_id)
    name = report.name
    services.delete_report(report)
    messages.success(request, _("Report %(name)s was deleted.") % {"name": name})
    return redirect("pro_reporting_generated")


# ---- templates ---------------------------------------------------------------------------------------------

TEMPLATE_ORDERING = {"id": "id", "name": "name", "description": "description", "blocks": "block_count"}
TEMPLATE_COLUMNS = (("id", _("ID")), ("name", _("Report Template")), ("description", _("Description")),
                    ("blocks", _("Total Blocks")))


@login_required
@require_GET
def template_list(request):
    queryset = ReportTemplate.objects.annotate(block_count=Count("template_blocks"))
    context = _listing(request, queryset, ordering=TEMPLATE_ORDERING, default="-id", search=("name", "description"))
    user = request.user
    context.update({
        "columns": TEMPLATE_COLUMNS,
        "can_add": _perm(user, "add", "reporttemplate"),
        "can_change": _perm(user, "change", "reporttemplate"),
        "can_delete": _perm(user, "delete", "reporttemplate"),
    })
    _crumbs(request, _("All Report Templates"), "pro_reporting_templates")
    return render(request, "pro/reporting/template_list.html", context)


def _block_summary(block):
    config = block.config or {}
    if block.block_type in {BlockType.TABULAR, BlockType.DETAIL}:
        spec = registry.MODELS.get(config.get("model"))
        detail = spec.plural if spec else ""
    elif block.block_type == BlockType.CHART:
        spec = charts.CHARTS.get(config.get("chart_key"))
        detail = spec.label if spec else ""
    else:
        detail = StockType(config["stock_type"]).label if config.get("stock_type") in StockType.values else ""
    return f"{block.get_block_type_display()}: {detail}" if detail else block.get_block_type_display()


def _block_catalog():
    return [{"id": b.id, "name": b.name, "type": b.block_type, "type_label": str(b.get_block_type_display()),
             "summary": str(_block_summary(b))} for b in ReportBlock.objects.order_by("name", "id")]


def _template_form_page(request, form, template):
    if form.is_bound:
        ids = form.block_ids or [int(v) for v in request.POST.getlist("blocks") if v.isdigit()]
        by_id = {b.id: b for b in ReportBlock.objects.filter(id__in=ids)}
        selected = [by_id[i] for i in ids if i in by_id]
    elif template is not None:
        selected = services.template_blocks(template)
    else:
        selected = []
    _crumbs(request, _("All Report Templates"), "pro_reporting_templates",
            _("Edit Report Template") if template else _("New Report Template"))
    return render(request, "pro/reporting/template_form.html", {
        "form": form,
        "template": template,
        "selected_blocks": [{"block": b, "summary": _block_summary(b)} for b in selected],
        "catalog": _block_catalog(),
        "can_add_block": _perm(request.user, "add", "reportblock"),
    })


@user_is_configuration_authorized("pro_reporting.add_reporttemplate")
@require_http_methods(["GET", "POST"])
def template_add(request):
    form = ReportTemplateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        template = form.save(commit=False)
        template.created_by = request.user
        template.save()
        services.set_template_blocks(template, form.block_ids)
        messages.success(request, _("Report template %(name)s was created.") % {"name": template.name})
        return redirect("pro_reporting_templates")
    return _template_form_page(request, form, None)


@user_is_configuration_authorized("pro_reporting.change_reporttemplate")
@require_http_methods(["GET", "POST"])
def template_edit(request, template_id):
    template = get_object_or_404(ReportTemplate, pk=template_id)
    ownership.check_manage(request.user, "template", template)
    form = ReportTemplateForm(request.POST or None, instance=template)
    if request.method == "POST" and form.is_valid():
        form.save()
        services.set_template_blocks(template, form.block_ids)
        messages.success(request, _("Report template %(name)s was updated.") % {"name": template.name})
        return redirect("pro_reporting_templates")
    return _template_form_page(request, form, template)


@user_is_configuration_authorized("pro_reporting.add_reporttemplate")
@require_POST
def template_duplicate(request, template_id):
    template = get_object_or_404(ReportTemplate, pk=template_id)
    copy = services.duplicate_template(template, request.user)
    messages.success(request, _("Report template %(name)s was created.") % {"name": copy.name})
    return redirect("pro_reporting_templates")


@user_is_configuration_authorized("pro_reporting.delete_reporttemplate")
@require_POST
def template_delete(request, template_id):
    template = get_object_or_404(ReportTemplate, pk=template_id)
    ownership.check_manage(request.user, "template", template)
    name = template.name
    template.delete()
    messages.success(request, _("Report template %(name)s was deleted.") % {"name": name})
    return redirect("pro_reporting_templates")


def _scope_from_request(request, variable):
    """The Scope chosen in a GET (preview) or POST (generate); None when it is still to be chosen."""
    if not variable:
        return services.Scope()
    raw = (request.POST if request.method == "POST" else request.GET).get("scope_id")
    if not raw:
        return None
    return services.resolve_scope(request.user, variable, raw)


def _generate_context(request, template, form, variable, *, preview_url):
    return {
        "template": template,
        "form": form,
        "variable": variable,
        "variable_label": Variable(variable).label if variable else "",
        "preview_url": preview_url,
        "pdf_help": PDF_HELP,
        "fragment": request.headers.get("x-requested-with") == "XMLHttpRequest",
    }


@login_required
@require_http_methods(["GET", "POST"])
def template_generate(request, template_id):
    template = get_object_or_404(ReportTemplate.objects.select_related("theme"), pk=template_id)
    blocks = services.template_blocks(template)
    variable = services.scope_variable(services.template_variables(blocks))
    scope_qs = services.scope_queryset(request.user, variable) if variable else None
    form = GenerateReportForm(request.POST or None, variable=variable, scope_queryset=scope_qs,
                              initial={"name": template.name})
    if request.method == "POST" and form.is_valid():
        scope = _scope_from_request(request, variable)
        report = services.request_report(template=template, user=request.user,
                                         file_format=form.cleaned_data["file_format"], scope=scope,
                                         name=form.cleaned_data.get("name") or template.name)
        messages.success(request, _("Report %(name)s was queued. It appears below when it is ready.")
                         % {"name": report.name})
        return redirect("pro_reporting_generated")
    context = _generate_context(request, template, form, variable,
                                preview_url=reverse("pro_reporting_template_preview", args=[template.id]))
    if context["fragment"]:
        return render(request, "pro/reporting/_generate_form.html", context)
    _crumbs(request, _("All Report Templates"), "pro_reporting_templates", _("Generate Report"))
    return render(request, "pro/reporting/generate.html", context)


@login_required
@require_http_methods(["GET", "POST"])
def template_preview(request, template_id):
    # POST is the Generate dialog's Preview button: it shares the dialog's form, so posting keeps that form's
    # CSRF token out of the URL (a GET submission would put it in the address bar, history and access logs).
    template = get_object_or_404(ReportTemplate.objects.select_related("theme"), pk=template_id)
    blocks = services.template_blocks(template)
    variable = services.scope_variable(services.template_variables(blocks))
    scope = _scope_from_request(request, variable)
    if scope is None:
        form = GenerateReportForm(variable=variable, scope_queryset=services.scope_queryset(request.user, variable))
        context = _generate_context(request, template, form, variable,
                                    preview_url=reverse("pro_reporting_template_preview", args=[template.id]))
        context["preview_only"] = True
        _crumbs(request, _("All Report Templates"), "pro_reporting_templates", _("Preview Template"))
        return render(request, "pro/reporting/generate.html", context)
    document = services.build_document(name=template.name, blocks=blocks, user=request.user, scope=scope,
                                       theme=template.theme, template_name=template.name, preview=True)
    return _report_response(writers.write_html(document))


# ---- blocks ------------------------------------------------------------------------------------------------

BLOCK_ORDERING = {"id": "id", "name": "name", "block_type": "block_type", "description": "description"}
BLOCK_COLUMNS = (("id", _("ID")), ("name", _("Report Block")), ("block_type", _("Block Type")),
                 ("description", _("Description")))


@login_required
@require_GET
def block_list(request):
    queryset = ReportBlock.objects.annotate(template_count=Count("template_blocks__template", distinct=True))
    block_type = request.GET.get("type", "")
    if block_type in BlockType.values:
        queryset = queryset.filter(block_type=block_type)
    context = _listing(request, queryset, ordering=BLOCK_ORDERING, default="-id",
                       search=("name", "description", "header"))
    user = request.user
    context.update({
        "columns": BLOCK_COLUMNS,
        "type_filter": block_type,
        "block_types": BlockType.choices,
        "can_add": _perm(user, "add", "reportblock"),
        "can_change": _perm(user, "change", "reportblock"),
        "can_delete": _perm(user, "delete", "reportblock"),
    })
    _crumbs(request, _("All Report Blocks"), "pro_reporting_blocks")
    return render(request, "pro/reporting/block_list.html", context)


def _target_template(request):
    raw = request.GET.get("template") or request.POST.get("template")
    if raw and str(raw).isdigit() and _perm(request.user, "change", "reporttemplate"):
        return ReportTemplate.objects.filter(pk=int(raw)).first()
    return None


def _block_form_page(request, form, block, target_template):
    from dojo.pro.dashboards.forms import get_widget_schemas  # noqa: PLC0415 -- lazy import avoids circular dependency

    _crumbs(request, _("All Report Blocks"), "pro_reporting_blocks",
            _("Edit Report Block") if block else _("New Report Block"))
    return render(request, "pro/reporting/block_form.html", {
        "form": form,
        "report_block": block,
        "target_template": target_template,
        "options": registry.options_payload(),
        "operators": {key: str(label) for key, label in registry.OPERATORS.items()},
        "filter_rows": form.filter_rows,
        "field_order": form.fields_order or list(form.initial.get("field_keys") or []),
        "no_value_operators": list(registry.NO_VALUE_OPERATORS),
        "variable_help": {v.value: str(v.label) for v in Variable},
        "widget_schemas": get_widget_schemas(),
    })


@user_is_configuration_authorized("pro_reporting.add_reportblock")
@require_http_methods(["GET", "POST"])
def block_add(request):
    target = _target_template(request)
    form = ReportBlockForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        block = form.save(commit=False)
        block.created_by = request.user
        block.save()
        messages.success(request, _("Report block %(name)s was created.") % {"name": block.name})
        if target is not None:
            if services.append_block(target, block) is None:
                messages.warning(request, _("The template already has the maximum number of blocks."))
            return redirect("pro_reporting_template_edit", target.id)
        return redirect("pro_reporting_blocks")
    return _block_form_page(request, form, None, target)


@user_is_configuration_authorized("pro_reporting.change_reportblock")
@require_http_methods(["GET", "POST"])
def block_edit(request, block_id):
    block = get_object_or_404(ReportBlock, pk=block_id)
    ownership.check_manage(request.user, "block", block)
    target = _target_template(request)
    form = ReportBlockForm(request.POST or None, request.FILES or None, instance=block)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, _("Report block %(name)s was updated.") % {"name": block.name})
        if target is not None:
            return redirect("pro_reporting_template_edit", target.id)
        return redirect("pro_reporting_blocks")
    return _block_form_page(request, form, block, target)


@user_is_configuration_authorized("pro_reporting.add_reportblock")
@require_POST
def block_duplicate(request, block_id):
    block = get_object_or_404(ReportBlock, pk=block_id)
    copy = services.duplicate_block(block, request.user)
    messages.success(request, _("Report block %(name)s was created.") % {"name": copy.name})
    return redirect("pro_reporting_blocks")


@user_is_configuration_authorized("pro_reporting.delete_reportblock")
@require_POST
def block_delete(request, block_id):
    block = get_object_or_404(ReportBlock, pk=block_id)
    ownership.check_manage(request.user, "block", block)
    name = block.name
    if block.image:
        block.image.delete(save=False)
    block.delete()
    messages.success(request, _("Report block %(name)s was deleted.") % {"name": name})
    return redirect("pro_reporting_blocks")


@login_required
@require_GET
def block_preview(request, block_id):
    block = get_object_or_404(ReportBlock, pk=block_id)
    variable = services.scope_variable(services.block_variables(block))
    scope = _scope_from_request(request, variable)
    if scope is None:
        form = GenerateReportForm(variable=variable, scope_queryset=services.scope_queryset(request.user, variable))
        _crumbs(request, _("All Report Blocks"), "pro_reporting_blocks", _("Preview Block"))
        return render(request, "pro/reporting/block_preview_scope.html", {
            "report_block": block, "form": form, "variable_label": Variable(variable).label})
    document = services.preview_block(block, request.user, scope)
    return _report_response(writers.write_html(document))


# ---- themes ------------------------------------------------------------------------------------------------

THEME_ORDERING = {"id": "id", "name": "name", "primary_color": "primary_color", "footer_text": "footer_text",
                  "page_numbers": "show_page_numbers"}
THEME_COLUMNS = (("id", _("ID")), ("name", _("Name")), ("primary_color", _("Primary Color")),
                 ("footer_text", _("Footer Text")), ("page_numbers", _("Page Numbers")))


@login_required
@require_GET
def theme_list(request):
    queryset = ReportTheme.objects.annotate(template_count=Count("templates"))
    context = _listing(request, queryset, ordering=THEME_ORDERING, default="-id", search=("name", "footer_text"))
    user = request.user
    context.update({
        "columns": THEME_COLUMNS,
        "can_add": _perm(user, "add", "reporttheme"),
        "can_change": _perm(user, "change", "reporttheme"),
        "can_delete": _perm(user, "delete", "reporttheme"),
    })
    _crumbs(request, _("All Report Themes"), "pro_reporting_themes")
    return render(request, "pro/reporting/theme_list.html", context)


def _theme_form_page(request, form, theme):
    _crumbs(request, _("All Report Themes"), "pro_reporting_themes",
            _("Edit Report Theme") if theme else _("New Report Theme"))
    return render(request, "pro/reporting/theme_form.html", {
        "form": form, "theme": theme, "color_fields": [form[name] for name in COLOR_FIELDS]})


@user_is_configuration_authorized("pro_reporting.add_reporttheme")
@require_http_methods(["GET", "POST"])
def theme_add(request):
    form = ReportThemeForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        theme = form.save(commit=False)
        theme.created_by = request.user
        theme.save()
        messages.success(request, _("Report theme %(name)s was created.") % {"name": theme.name})
        return redirect("pro_reporting_themes")
    return _theme_form_page(request, form, None)


@user_is_configuration_authorized("pro_reporting.change_reporttheme")
@require_http_methods(["GET", "POST"])
def theme_edit(request, theme_id):
    theme = get_object_or_404(ReportTheme, pk=theme_id)
    ownership.check_manage(request.user, "theme", theme)
    form = ReportThemeForm(request.POST or None, request.FILES or None, instance=theme)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, _("Report theme %(name)s was updated.") % {"name": theme.name})
        return redirect("pro_reporting_themes")
    return _theme_form_page(request, form, theme)


@user_is_configuration_authorized("pro_reporting.delete_reporttheme")
@require_POST
def theme_delete(request, theme_id):
    theme = get_object_or_404(ReportTheme, pk=theme_id)
    ownership.check_manage(request.user, "theme", theme)
    name = theme.name
    for attr in ("header_image", "footer_image"):
        if getattr(theme, attr):
            getattr(theme, attr).delete(save=False)
    theme.delete()
    messages.success(request, _("Report theme %(name)s was deleted.") % {"name": name})
    return redirect("pro_reporting_themes")


# ---- schedules ---------------------------------------------------------------------------------------------

SCHEDULE_ORDERING = {"id": "id", "name": "name", "template": "template__name", "file_format": "file_format",
                     "next_run": "next_run", "created_by": "created_by__username"}
# (key, label, sortable): Pro's columns, then Recipients and Status (email delivery and runs are the fork's)
SCHEDULE_COLUMNS = (("name", _("Name"), True), ("owner", _("Owner"), False), ("template", _("Report Template"), True),
                    ("file_format", _("Format"), True), ("cadence", _("Cadence"), False),
                    ("next_run", _("Next Run"), True), ("created_by", _("Created By"), True),
                    ("recipients", _("Recipients"), False), ("status", _("Status"), False))
RUN_ORDERING = {"id": "id", "slot": "slot", "status": "status", "finished_at": "finished_at"}


def _timed(request, build):
    """Run a page's reads under the statement timeout; on a timeout, say so and render the page empty."""
    try:
        with statement_timeout():
            return build()
    except ReadTimeoutError:
        messages.error(request, _("The list took too long to load. Narrow the search and try again."))
        return None


@login_required
@require_GET
def schedule_list(request):
    def build():
        context = _listing(request, schedules.visible_schedules(request.user), ordering=SCHEDULE_ORDERING,
                           default="-id", search=("name", "template__name"))
        context["rows"] = [{"schedule": s, "cadence": schedules.readable(s.trigger_expression, s.timezone),
                            "recipients": len(s.recipients or [])} for s in context["page"]]
        return context

    context = _timed(request, build) or {"rows": [], "page": [], "total": 0, "page_sizes": PAGE_SIZES,
                                         "page_size": PAGE_SIZES[0], "query": "", "order": "-id"}
    context["columns"] = SCHEDULE_COLUMNS
    _crumbs(request, _("All Report Schedules"), "pro_reporting_schedules")
    return render(request, "pro/reporting/schedule_list.html", context)


def _visible_schedule(request, schedule_id):
    """The schedule, if the user may see it; 404 otherwise, the same for a missing one (no existence leak)."""
    return get_object_or_404(schedules.visible_schedules(request.user), pk=schedule_id)


def _schedule_initial(schedule):
    parts = schedules.cadence_parts(schedule.trigger_expression)
    return {"name": schedule.name, "scope_id": schedule.scope_id, "file_format": schedule.file_format,
            "cadence": parts["cadence"], "minute": parts.get("minute", 0), "hour": parts.get("hour", 6),
            "weekday": parts.get("weekday", 1), "day": parts.get("day", 1), "expression": parts.get("expression", ""),
            "timezone": schedule.timezone, "recipients": "\n".join(schedule.recipients or []),
            "enabled": schedule.enabled}


def _schedule_form(request, schedule):
    editor = request.user
    raw = request.POST.get("template") if request.method == "POST" else request.GET.get("template")
    if raw:
        template = get_object_or_404(ReportTemplate.objects.select_related("theme"), pk=raw if str(raw).isdigit()
                                     else 0)
    else:
        template = schedule.template if schedule else None
    owner = schedules.runs_as(schedule, editor)
    title = _("Edit Report Schedule") if schedule else _("New Report Schedule")
    context = {"schedule": schedule, "template": template, "title": title, "pdf_help": PDF_HELP,
               "templates": ReportTemplate.objects.order_by("name", "id").values_list("id", "name")[:500],
               "owner": owner}
    _crumbs(request, _("All Report Schedules"), "pro_reporting_schedules", title)
    if template is None:
        return render(request, "pro/reporting/schedule_form.html", context)
    variable = services.scope_variable(services.template_variables(services.template_blocks(template)))
    scope_qs = services.scope_queryset(editor, variable) if variable else None
    initial = _schedule_initial(schedule) if schedule else {}
    if schedule and template.id != schedule.template_id:
        initial.pop("scope_id")  # another template: its object is chosen again
    form = ReportScheduleForm(request.POST or None, variable=variable, scope_queryset=scope_qs, editor=editor,
                              owner=owner, initial=initial)
    if request.method == "POST" and form.is_valid():
        if schedule is None and ReportSchedule.objects.filter(created_by=editor).count() >= MAX_SCHEDULES_PER_OWNER:
            form.add_error(None, _("You have %(n)s schedules, the most one user may own. Delete one first.")
                           % {"n": MAX_SCHEDULES_PER_OWNER})
        else:
            data = form.cleaned_data
            saved = schedules.save_schedule(
                editor=editor, schedule=schedule, template=template, scope=form.scope, name=data["name"],
                file_format=data["file_format"], trigger_expression=data["trigger_expression"],
                tz_name=data["timezone"], recipients=data["recipients"], enabled=data["enabled"])
            messages.success(request, (_("Report schedule %(name)s was updated.") if schedule else
                                       _("Report schedule %(name)s was created.")) % {"name": saved.display_name})
            return redirect("pro_reporting_schedules")
    context.update({"form": form, "variable": variable, "variable_label": Variable(variable).label if variable
                    else ""})
    return render(request, "pro/reporting/schedule_form.html", context)


@login_required
@require_http_methods(["GET", "POST"])
def schedule_add(request):
    return _schedule_form(request, None)


@login_required
@require_http_methods(["GET", "POST"])
def schedule_edit(request, schedule_id):
    return _schedule_form(request, _visible_schedule(request, schedule_id))


@login_required
@require_POST
def schedule_delete(request, schedule_id):
    schedule = _visible_schedule(request, schedule_id)
    name = schedule.display_name
    schedule.delete()
    messages.success(request, _("Report schedule %(name)s was deleted. Reports it already generated are kept.")
                     % {"name": name})
    return redirect("pro_reporting_schedules")


@login_required
@require_POST
def schedule_toggle(request, schedule_id):
    schedule = _visible_schedule(request, schedule_id)
    schedules.set_enabled(schedule, enabled=not schedule.enabled)
    messages.success(request, (_("Report schedule %(name)s was resumed.") if schedule.enabled else
                               _("Report schedule %(name)s was paused.")) % {"name": schedule.display_name})
    return redirect("pro_reporting_schedules")


@login_required
@require_POST
def schedule_run_now(request, schedule_id):
    schedule = _visible_schedule(request, schedule_id)
    try:
        schedules.run_now(schedule)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(request, _("A run of %(name)s was queued. Its result appears under Runs.")
                         % {"name": schedule.display_name})
    return redirect("pro_reporting_schedule_runs", schedule.id)


@login_required
@require_GET
def schedule_runs(request, schedule_id):
    schedule = _visible_schedule(request, schedule_id)

    def build():
        queryset = schedule.runs.select_related("report")
        return _listing(request, queryset, ordering=RUN_ORDERING, default="-id", search=())

    context = _timed(request, build) or {"page": [], "total": 0, "page_sizes": PAGE_SIZES,
                                         "page_size": PAGE_SIZES[0], "order": "-id"}
    context.update({"schedule": schedule, "cadence": schedules.readable(schedule.trigger_expression,
                                                                        schedule.timezone)})
    _crumbs(request, _("All Report Schedules"), "pro_reporting_schedules", _("Schedule Runs"))
    return render(request, "pro/reporting/schedule_runs.html", context)


@login_required
@require_GET
def schedule_run_download(request, run_id):
    """A run's file, for its owner, superusers, and its recipients who can still see everything it covers."""
    run = get_object_or_404(ReportScheduleRun.objects.select_related("report__requested_by", "schedule"), pk=run_id)
    if not schedules.can_download_run(request.user, run):
        raise Http404
    report = run.report
    try:
        handle = report.file.open("rb")
    except (FileNotFoundError, OSError):
        raise Http404 from None
    response = FileResponse(handle, as_attachment=True, filename=services.file_name(report),
                            content_type=FORMAT_FILE[report.file_format][1])
    response["X-Content-Type-Options"] = "nosniff"
    response["Content-Security-Policy"] = REPORT_CSP
    return response


# ---------- Calendar Feeds & Exports ----------

FEED_REFRESH_HOURS = 1
NO_STORE = "private, no-store, max-age=0"


def _no_store(response):
    """Neither a shared proxy nor the browser keeps a copy (a feed body and a shown token are private)."""
    response["Cache-Control"] = NO_STORE
    response["Pragma"] = "no-cache"
    return response


def _calendar_file(response):
    """A calendar body: not cached, never sniffed, and a link opened from it carries no referrer."""
    response["X-Content-Type-Options"] = "nosniff"
    response["Referrer-Policy"] = "no-referrer"
    return _no_store(response)


def _calendar_on():
    if not get_system_setting("enable_calendar"):
        raise Http404


def _export_initial():
    today = timezone.localdate()
    return {"include_engagements": True, "include_tests": True, "engagement_types": ["Interactive"],
            "start_date": today - timedelta(days=DEFAULT_FEED_DAYS), "end_date": today + timedelta(days=DEFAULT_FEED_DAYS)}


def _calendar_page(request, export_form, *, status=200):
    feeds = list(CalendarFeed.objects.filter(user=request.user).order_by("-id")[:MAX_CALENDAR_FEEDS_PER_USER])
    _crumbs(request, _("Calendar Feeds & Exports"), "pro_calendar_exports")
    return _no_store(render(request, "pro/reporting/calendar_exports.html", {
        "export_form": export_form, "feeds": feeds, "feed_cap": MAX_CALENDAR_FEEDS_PER_USER,
        "at_cap": len(feeds) >= MAX_CALENDAR_FEEDS_PER_USER, "max_events": MAX_CALENDAR_EVENTS,
        "feed_path": reverse("pro_calendar_feed")}, status=status))


@login_required
@require_GET
def calendar_exports(request):
    _calendar_on()
    return _calendar_page(request, CalendarExportForm(initial=_export_initial(), user=request.user))


@login_required
@require_GET
def calendar_export_download(request):
    """Pro's Export as ICS: the signed-in user's events between Start Date and End Date, as a file."""
    _calendar_on()
    form = CalendarExportForm(request.GET, user=request.user)
    if not form.is_valid():
        return _calendar_page(request, form, status=400)
    data = form.cleaned_data
    try:
        with statement_timeout():
            events, truncated = calendar_feeds.collect_events(request.user, calendar_feeds.CalendarFilter(**form.filter_values()),
                                                        data["start_date"], data["end_date"])
    except ReadTimeoutError:
        messages.error(request, _("The export took too long. Choose a shorter date range or narrow the filters."))
        return _calendar_page(request, form, status=503)
    body = calendar_feeds.render_ics(events, name=_("DefectDojo Calendar"))
    response = HttpResponse(body, content_type="text/calendar; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="ics-export-{timezone.localdate():%Y-%m-%d}.ics"'
    if truncated:
        response["X-Calendar-Truncated"] = str(MAX_CALENDAR_EVENTS)
    return _calendar_file(response)


def _own_feed(request, feed_id):
    """The user's own feed; 404 for anyone else's and for a missing one alike."""
    return get_object_or_404(CalendarFeed, pk=feed_id, user=request.user)


def _token_page(request, feed, token, *, rotated):
    _crumbs(request, _("Calendar Feeds & Exports"), "pro_calendar_exports", feed.name)
    return _no_store(render(request, "pro/reporting/calendar_feed_token.html", {
        "feed": feed, "feed_url": calendar_feeds.feed_url(token), "rotated": rotated}))


@login_required
@require_http_methods(["GET", "POST"])
def calendar_feed_add(request):
    _calendar_on()
    form = CalendarFeedForm(request.POST or None, user=request.user)
    if request.method == "POST" and form.is_valid():
        if CalendarFeed.objects.filter(user=request.user).count() >= MAX_CALENDAR_FEEDS_PER_USER:
            form.add_error(None, _("You have %(n)s calendar feeds, the most one user may have. Revoke one first.")
                           % {"n": MAX_CALENDAR_FEEDS_PER_USER})
        else:
            data = form.cleaned_data
            feed, token = calendar_feeds.issue_feed(request.user, name=data["name"], days_before=data["days_before"],
                                              days_after=data["days_after"], **form.filter_values())
            return _token_page(request, feed, token, rotated=False)
    _crumbs(request, _("Calendar Feeds & Exports"), "pro_calendar_exports", _("New Calendar Feed"))
    return _no_store(render(request, "pro/reporting/calendar_feed_form.html", {"form": form}))


@login_required
@require_POST
def calendar_feed_rotate(request, feed_id):
    _calendar_on()
    feed = _own_feed(request, feed_id)
    return _token_page(request, feed, calendar_feeds.rotate_feed(feed), rotated=True)


@login_required
@require_POST
def calendar_feed_revoke(request, feed_id):
    _calendar_on()
    feed = _own_feed(request, feed_id)
    name = feed.name
    feed.delete()
    messages.success(request, _("Calendar feed %(name)s was revoked. Its URL no longer works.") % {"name": name})
    return redirect("pro_calendar_exports")


def _feed_not_found():
    """One answer for a malformed, unknown, rotated or revoked token, an inactive user and a disabled calendar."""
    return _calendar_file(HttpResponse(_("Not found."), status=404, content_type="text/plain; charset=utf-8"))


@require_safe
def calendar_feed(request):
    """
    The iCal subscription (login-exempt, no session or CSRF): the token in ``?token=`` is the only credential.

    The token is in the query string, never the path: Django's request logger records only ``request.path``, and nothing
    here logs the token. Requests are rate-limited per token lookup before the database is read, so an unknown token
    costs the same as a known one. A missing ``enable_calendar`` answers the same 404.
    """
    token = request.GET.get("token", "")
    lookup = calendar_feeds.lookup_of(token)
    if lookup is None or not get_system_setting("enable_calendar"):
        return _feed_not_found()
    if is_ratelimited(request=request, group="pro_calendar_feed", key=lambda _group, _request: lookup,
                      rate=getattr(settings, "PRO_CALENDAR_FEED_RATE", CALENDAR_FEED_RATE), method=ALL,
                      increment=True):
        response = HttpResponse(_("Too many requests for this feed. Try again later."), status=429,
                                content_type="text/plain; charset=utf-8")
        response["Retry-After"] = "3600"
        return _calendar_file(response)
    try:
        with statement_timeout():
            feed = calendar_feeds.resolve_feed(token)
            if feed is None:
                return _feed_not_found()
            start, end = calendar_feeds.feed_window(feed)
            events, truncated = calendar_feeds.collect_events(feed.user, calendar_feeds.CalendarFilter.of_feed(feed), start, end)
    except ReadTimeoutError:
        response = HttpResponse(_("The feed took too long to build. Try again later."), status=503,
                                content_type="text/plain; charset=utf-8")
        response["Retry-After"] = "900"
        return _calendar_file(response)
    calendar_feeds.record_use(feed)
    response = HttpResponse(calendar_feeds.render_ics(events, name=feed.name, refresh_hours=FEED_REFRESH_HOURS),
                            content_type="text/calendar; charset=utf-8")
    response["Content-Disposition"] = 'inline; filename="defectdojo.ics"'
    response["X-Robots-Tag"] = "noindex"
    if truncated:
        response["X-Calendar-Truncated"] = str(MAX_CALENDAR_EVENTS)
    return _calendar_file(response)
