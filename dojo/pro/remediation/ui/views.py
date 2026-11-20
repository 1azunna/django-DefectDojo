"""
Remediation Center pages: Overview, Action Queue, action detail, Campaigns, campaign detail, Settings.

Reads go through ``queries`` (authorized actions only); writes go through ``services`` and are POST-only,
CSRF-protected and need Edit permission on the action's asset. GET handlers never write to these tables.
"""
import io
import json

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.core.serializers.json import DjangoJSONEncoder
from django.db.models import Prefetch, Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.utils.translation import ngettext
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import user_has_configuration_permission, user_has_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.finding.queries import get_authorized_findings
from dojo.pro.archived import live
from dojo.pro.diagnostics.constants import Trigger
from dojo.pro.prioritization.constants import BAND_ORDER
from dojo.pro.prioritization.services import risk_scoring_available
from dojo.pro.remediation import queries, services, tasks
from dojo.pro.remediation.constants import (
    EXPORT_FORMATS,
    MANUAL_STATUSES,
    SLA_COLOR,
    ActionStatus,
    ActionType,
    Scope,
    ScopeType,
    SlaState,
    SourceCategory,
    View,
)
from dojo.pro.remediation.models import RemediationAction, RemediationSettings
from dojo.pro.remediation.ui.forms import (
    AssignForm,
    BulkForm,
    CommentForm,
    MergeForm,
    RemediationSettingsForm,
    StatusForm,
    SuppressForm,
    TicketForm,
)
from dojo.pro.shell.table_views import with_table_views
from dojo.product.queries import get_authorized_products
from dojo.user.queries import get_authorized_users
from dojo.utils import add_breadcrumb
from dojo.utils_spreadsheet import TextCellWriter, store_cells_as_text

PAGE_SIZES = (10, 25, 50, 100)
FINDING_PAGE_SIZE = 10
ACTIVITY_LIMIT = 100
EXPORT_LIMIT = 50_000
SETTINGS_PERMISSION = "pro_remediation.change_remediationsettings"

# (key, label, on by default, sort key)
COLUMNS = (
    ("due", _("Due"), True, "due"),
    ("sla", _("SLA"), True, None),
    ("risk", _("Risk"), True, "risk"),
    ("source", _("Source"), True, "source"),
    ("action", _("Action"), True, "title"),
    ("location", _("Location"), True, None),
    ("asset", _("Asset"), True, "asset"),
    ("findings", _("Findings Closed If Done"), True, "findings"),
    ("campaign", _("Campaign"), True, None),
    ("assignee", _("Assignee"), True, None),
    ("status", _("Status"), True, "status"),
    ("team", _("Team"), False, None),
    ("severity", _("Severity"), False, "severity"),
    ("risk_score", _("Risk Score"), False, "risk"),
    ("priority", _("Priority"), False, "risk"),
    ("type", _("Type"), False, "type"),
    ("ticket", _("Ticket"), False, None),
)
SANKEY_TARGET_LABELS = (("sla_state", _("SLA State")), ("risk", _("Risk")), ("team", _("Team")),
                        ("status", _("Status")), ("asset", _("Asset")), ("organization", _("Organization")))


# --------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------

def _page_size(request, default=10):
    try:
        size = int(request.GET.get("page_size", default))
    except ValueError:
        size = default
    return size if size in PAGE_SIZES else default


def _safe_next(request, fallback):
    target = request.POST.get("next") or request.GET.get("next")
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()):
        return target
    return fallback


def _can_regroup_all(user):
    return bool(user.is_superuser or user.is_staff)


def _can_work(user, action):
    return user_has_permission(user, action.product, Permissions.Product_Edit)


def _user_label(user):
    return services.user_label(user)


def _assignable_users(request):
    return get_authorized_users(Permissions.Product_View, user=request.user).filter(is_active=True)


def _summary_kpis(request, params, config, day):
    scoped = queries.apply_scope(queries.authorized_actions(request.user), request.user, queries.parse_scope(params))
    scoped, _applied = queries.apply_filters(scoped, params, day=day, config=config)
    return queries.kpis(queries.apply_view(scoped, View.OPEN), request.user, day=day, config=config)


def _decorate(actions, request, config, day):
    """Attach display values computed in Python (no per-row queries)."""
    sizes = queries.campaign_sizes(request.user, [a.campaign_id for a in actions])
    for action in actions:
        action.sla_state = queries.sla_state_of(action.due_date, day, config) if action.is_open else None
        action.days_left = (action.due_date - day).days if action.due_date else None
        action.campaign_size = sizes.get(action.campaign_id, 0)
        action.assignee_label = _user_label(action.assignee)
    return actions


def _scope_context(request, params):
    scope = queries.parse_scope(params)
    has_teams = queries.user_has_teams(request.user)
    return {
        "scope": scope,
        "scopes": [(s.value, s.label) for s in Scope],
        "has_teams": has_teams,
        "teams_hint": (_("Actions on assets that a group you belong to is a member of. Actions have no owning team "
                         "in this edition.") if has_teams else
                       _("You are not a member of any group, so no actions belong to your teams.")),
    }


def _filter_options(request):
    products = live(get_authorized_products(Permissions.Product_View, request.user)).order_by("name").values("id", "name")
    return {
        "sla_states": [(s.value, s.label) for s in SlaState],
        "statuses": [(s.value, s.label) for s in ActionStatus],
        "manual_statuses": [(s.value, s.label) for s in ActionStatus if s in MANUAL_STATUSES],
        "action_types": [(t.value, t.label) for t in ActionType],
        "source_categories": [(s.value, s.label) for s in SourceCategory],
        "scope_types": [(s.value, s.label) for s in ScopeType],
        "risk_bands": [(b.value, b.label) for b in reversed(BAND_ORDER)],
        "severities": [(s, s) for s in ("Critical", "High", "Medium", "Low", "Info")],
        "products": list(products[:500]),
    }


FILTER_PARAMS = ("source_category", "action_type", "status", "scope_type", "max_severity", "max_risk", "sla_state",
                 "product", "assignee", "unassigned", "known_exploited", "search", "due_date_after")
FILTER_LABELS = {
    "source_category": _("Source"), "action_type": _("Type"), "status": _("Status"), "scope_type": _("Location"),
    "max_severity": _("Severity"), "max_risk": _("Risk"), "sla_state": _("SLA"), "product": _("Asset"),
    "assignee": _("Assignee"), "unassigned": _("Assignee"), "known_exploited": _("Known Exploited"),
    "search": _("Search"), "due_date_after": _("Due on or after"),
}


def _url_without(request, *names):
    params = request.GET.copy()
    for name in (*names, "page"):
        params.pop(name, None)
    encoded = params.urlencode()
    return f"?{encoded}" if encoded else request.path


def _clear_urls(request):
    urls = {name: _url_without(request, name) for name in FILTER_PARAMS}
    urls["assignee"] = _url_without(request, "assignee", "unassigned")
    urls["all"] = _url_without(request, *FILTER_PARAMS, "o")
    return urls


def _filter_chips(applied, options, request):
    """Active filters as removable chips: (label, value label, url without it)."""
    lookups = {
        "action_type": dict(options["action_types"]), "status": dict(options["statuses"]),
        "scope_type": dict(options["scope_types"]), "sla_state": dict(options["sla_states"]),
        "max_risk": dict(options["risk_bands"]), "source_category": dict(options["source_categories"]),
        "product": {p["id"]: p["name"] for p in options["products"]},
    }
    chips = []
    for name, value in applied.items():
        if name == "source_category":
            shown = ", ".join(str(lookups[name].get(v, v)) for v in str(value).split(","))
        elif name == "assignee":
            # Only name users the viewer may see: the chip must not become a lookup of any account by id.
            user = (get_authorized_users(Permissions.Product_View, user=request.user).filter(id=value)
                    .only("username", "first_name", "last_name").first())
            shown = _user_label(user) if user else value
        elif name in {"unassigned", "known_exploited"}:
            shown = _("Unassigned") if name == "unassigned" else _("Yes")
        else:
            shown = lookups.get(name, {}).get(value, value)
        chips.append({"label": FILTER_LABELS.get(name, name), "value": str(shown), "url": _url_without(request, name)})
    return chips


def _queue_context(request, *, campaign=None):
    """Everything the shared action table needs: rows, pager, filters, columns."""
    config = RemediationSettings.load()
    day = queries.today()
    params = request.GET.copy()
    if campaign is not None:
        params["campaign"] = str(campaign.id)
    view = queries.parse_view(params)
    qs, applied = queries.action_queryset(request.user, params, day=day, config=config)
    qs, order = queries.order_actions(qs, params.get("o"))
    page_size = _page_size(request)
    paginator = Paginator(queries.with_row_data(qs), page_size)
    page = paginator.get_page(request.GET.get("page"))
    rows = _decorate(list(page.object_list), request, config, day)
    if campaign is not None:
        applied.pop("campaign", None)
    sources_selected = (applied.get("source_category") or "").split(",") if applied.get("source_category") else []
    options = _filter_options(request)
    return {
        "clear_urls": _clear_urls(request), "chips": _filter_chips(applied, options, request), "options": options,
        "view": view, "views": [(v.value, v.label) for v in View], "rows": rows, "page": page,
        "total": paginator.count, "page_size": page_size, "page_sizes": PAGE_SIZES, "order": order,
        "applied": applied, "sources_selected": sources_selected,
        "columns": [{"key": k, "label": label, "default": on, "sort": s} for k, label, on, s in COLUMNS],
        "config": config, "risk_available": risk_scoring_available(),
        "assignable_users": _assignable_users(request).order_by("first_name", "last_name", "username")[:500],
        "export_formats": EXPORT_FORMATS, "campaign": campaign, **_scope_context(request, params),
    }


def _get_action(request, action_id):
    action = get_object_or_404(queries.live_actions(RemediationAction.objects.select_related(
        "product", "product__prod_type", "assignee", "campaign", "driving_finding")), id=action_id)
    if not user_has_permission(request.user, action.product, Permissions.Product_View):
        raise PermissionDenied
    return action


# --------------------------------------------------------------------------------------------------
# Overview
# --------------------------------------------------------------------------------------------------

@require_GET
def overview(request):
    config = RemediationSettings.load()
    day = queries.today()
    params = request.GET.copy()
    risk_available = risk_scoring_available()
    data = queries.summary(request.user, params, day=day, config=config, risk_available=risk_available)
    add_breadcrumb(title=_("Remediation Center"), top_level=True, request=request)
    chart_data = {
        "funnel": data["funnel"], "sankey": data["sankey"], "pareto": data["pareto"], "throughput": data["throughput"],
        "colors": {str(k): v for k, v in SLA_COLOR.items()},
        "urls": {"actions": reverse("pro_remediation_actions"), "summary": reverse("pro_remediation_summary"),
                 "action": reverse("pro_remediation_action", args=[0])},
        "scope": queries.parse_scope(params),
        "labels": {"findings": _("findings"), "actions": _("actions"), "in": _("in"), "share": _("of open findings"),
                   "newActions": _("New Actions"), "completedActions": _("Completed Actions"),
                   "findingsClosed": _("Findings Closed"), "findingsPerAction": _("Findings"),
                   "cumulative": _("Cumulative share"), "noData": _("No open actions")},
    }
    return render(request, "pro/remediation/overview.html", {
        "data": data, "kpi": data["kpis"], "chart_data": chart_data, "config": config,
        "sankey_targets": [(k, _("Severity") if k == "risk" and not risk_available else label)
                           for k, label in SANKEY_TARGET_LABELS],
        "risk_available": risk_available, "can_regroup": _can_regroup_all(request.user),
        **_scope_context(request, params),
    })


@require_GET
def summary(request):
    """Pro's summary JSON for the overview charts (``?sankey_target=&sections=`` plus any list filter)."""
    sections = [s for s in (request.GET.get("sections") or "").split(",") if s] or None
    data = queries.summary(request.user, request.GET, sections=sections, risk_available=risk_scoring_available())
    return JsonResponse(data)


@require_POST
def regroup_now(request):
    if not _can_regroup_all(request.user):
        raise PermissionDenied
    dojo_dispatch_task(tasks.regroup_all, trigger=str(Trigger.UI), force_async=True)
    messages.add_message(request, messages.SUCCESS,
                         _("Regrouping started. Actions update when it finishes; the run is recorded in Diagnostics."),
                         extra_tags="alert-success")
    return redirect(_safe_next(request, reverse("pro_remediation_overview")))


# --------------------------------------------------------------------------------------------------
# Action Queue
# --------------------------------------------------------------------------------------------------

@require_GET
@with_table_views("remediation_actions")
def action_queue(request):
    context = _queue_context(request)
    config, day = context["config"], queries.today()
    params = request.GET.copy()
    context["kpi"] = _summary_kpis(request, params, config, day)
    return render(request, "pro/remediation/actions.html", context)


EXPORT_COLUMNS = (
    ("id", _("ID")), ("due_date", _("Due")), ("sla_state", _("SLA")), ("days_left", _("Days Left")),
    ("max_risk", _("Risk")), ("max_risk_score", _("Risk Score")), ("max_priority", _("Priority")),
    ("max_severity", _("Severity")), ("source_category", _("Source")), ("action_type", _("Type")),
    ("title", _("Action")), ("scope_label", _("Location")), ("scope_detail", _("Location Detail")),
    ("product", _("Asset")), ("organization", _("Organization")), ("open_findings", _("Findings Closed If Done")),
    ("total_findings", _("Total Findings")), ("cve_count", _("CVEs")), ("kev_count", _("Known Exploited")),
    ("campaign", _("Campaign")), ("assignee", _("Assignee")), ("status", _("Status")), ("suppressed", _("Suppressed")),
    ("ticket_url", _("Ticket")), ("created_at", _("Created")), ("updated_at", _("Updated")),
)


def _json_row(action, user=None):
    """One action in Pro's list-row field names (values plus labels), for the JSON export."""
    def ref(obj, label):
        return {"id": obj.id, "name": label} if obj is not None else None

    can_work = getattr(action, "can_work", None)
    if can_work is None and user is not None:
        can_work = _can_work(user, action)
    elif can_work is None:
        can_work = False

    return {
        "id": action.id, "title": action.title, "risk_bands": action.risk_bands,
        "action_type": action.action_type, "action_type_label": action.get_action_type_display(),
        "source_category": action.source_category, "source_category_label": action.get_source_category_display(),
        "status": action.status, "status_label": action.get_status_display(), "sla_state": action.sla_state,
        "due_date": action.due_date, "days_left": action.days_left, "driving_finding_id": action.driving_finding_id,
        "open_findings": action.open_findings, "total_findings": action.total_findings, "cve_count": action.cve_count,
        "kev_count": action.kev_count, "max_severity": action.max_severity, "max_priority": action.max_priority,
        "max_risk": action.max_risk, "max_risk_score": action.max_risk_score, "scope_type": action.scope_type,
        "scope_type_label": action.get_scope_type_display(), "scope_label": action.scope_label,
        "scope_detail": action.scope_detail, "component_name": action.component_name,
        "current_version": ", ".join(action.current_versions or []), "target_version": action.target_version,
        "major_upgrade": action.major_upgrade, "confidence": action.confidence,
        "product": ref(action.product, action.product.name),
        "organization": ref(action.product.prod_type, action.product.prod_type.name) if action.product.prod_type_id else None,
        "assignee": ({"id": action.assignee.id, "username": action.assignee.username, "name": action.assignee_label}
                     if action.assignee_id else None),
        "owner_team": None,
        "campaign": ({"id": action.campaign.id, "title": action.campaign.title, "short_title": action.campaign.short_title}
                     if action.campaign_id else None),
        "ticket": {"url": action.ticket_url} if action.ticket_url else None, "suppressed": action.suppressed,
        "is_manual": action.is_manual, "overridden_fields": action.overridden_fields, "reopen_count": action.reopen_count,
        "permissions": {"work": bool(can_work), "regroup": bool(can_work)},
        "status_changed_at": action.status_changed_at, "created_at": action.created_at, "updated_at": action.updated_at,
    }


def _export_row(action):
    return {
        "id": action.id, "due_date": action.due_date.isoformat() if action.due_date else "",
        "sla_state": action.sla_state or "", "days_left": "" if action.days_left is None else action.days_left,
        "max_risk": action.max_risk or "", "max_risk_score": "" if action.max_risk_score is None else action.max_risk_score,
        "max_priority": "" if action.max_priority is None else round(action.max_priority, 2),
        "max_severity": action.max_severity, "source_category": action.get_source_category_display(),
        "action_type": action.get_action_type_display(), "title": action.title, "scope_label": action.scope_label,
        "scope_detail": action.scope_detail, "product": action.product.name,
        "organization": action.product.prod_type.name if action.product.prod_type_id else "",
        "open_findings": action.open_findings, "total_findings": action.total_findings, "cve_count": action.cve_count,
        "kev_count": action.kev_count, "campaign": action.campaign.title if action.campaign_id else "",
        "assignee": action.assignee_label, "status": action.get_status_display(), "suppressed": action.suppressed,
        "ticket_url": action.ticket_url, "created_at": action.created_at.isoformat(), "updated_at": action.updated_at.isoformat(),
    }


@require_GET
def action_export(request):
    fmt = request.GET.get("format")
    if fmt not in EXPORT_FORMATS:
        raise Http404
    config, day = RemediationSettings.load(), queries.today()
    qs, _applied = queries.action_queryset(request.user, request.GET, day=day, config=config)
    qs, _order = queries.order_actions(qs, request.GET.get("o"))
    actions = list(queries.with_row_data(qs)[:EXPORT_LIMIT])
    for action in actions:
        action.sla_state = queries.sla_state_of(action.due_date, day, config) if action.is_open else None
        action.days_left = (action.due_date - day).days if action.due_date else None
        action.assignee_label = _user_label(action.assignee)
    rows = [_export_row(a) for a in actions]
    stamp = timezone.now().strftime("%Y%m%d-%H%M")
    filename = f"remediation-actions-{stamp}.{fmt}"
    if fmt == "json":
        payload = [_json_row(a, user=request.user) for a in actions]
        response = HttpResponse(json.dumps(payload, indent=2, cls=DjangoJSONEncoder), content_type="application/json")
    elif fmt == "csv":
        buffer = io.StringIO()
        writer = TextCellWriter(buffer)
        writer.writerow([str(label) for _key, label in EXPORT_COLUMNS])
        writer.writerows([[row[key] for key, _label in EXPORT_COLUMNS] for row in rows])
        response = HttpResponse(buffer.getvalue(), content_type="text/csv")
    else:
        from openpyxl import Workbook  # noqa: PLC0415 -- only needed for this export
        from openpyxl.styles import Font  # noqa: PLC0415

        workbook = Workbook()
        sheet = workbook.active
        sheet.title = "Actions"
        sheet.append([str(label) for _key, label in EXPORT_COLUMNS])
        for cell in sheet[1]:
            cell.font = Font(bold=True)
        for row in rows:
            sheet.append([row[key] for key, _label in EXPORT_COLUMNS])
        store_cells_as_text(workbook)
        buffer = io.BytesIO()
        workbook.save(buffer)
        response = HttpResponse(buffer.getvalue(),
                                content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@require_POST
def action_bulk(request):
    form = BulkForm(request.POST)
    fallback = reverse("pro_remediation_actions")
    if not form.is_valid():
        messages.add_message(request, messages.ERROR, _("Select at least one action."), extra_tags="alert-danger")
        return redirect(_safe_next(request, fallback))
    op, ids = form.cleaned_data["op"], form.cleaned_data["ids"]
    actions = list(queries.authorized_actions(request.user).filter(id__in=ids).select_related("product", "assignee"))
    allowed = [a for a in actions if _can_work(request.user, a)]
    skipped = len(ids) - len(allowed)
    changed = 0
    if op == "status":
        sub = StatusForm(request.POST)
        if not sub.is_valid():
            messages.add_message(request, messages.ERROR, " ".join(str(e) for errs in sub.errors.values() for e in errs),
                                 extra_tags="alert-danger")
            return redirect(_safe_next(request, fallback))
        for action in allowed:
            if action.status == ActionStatus.COMPLETE:
                skipped += 1
                continue
            changed += services.set_status(action, sub.cleaned_data["status"], user=request.user,
                                           reason=sub.cleaned_data["reason"])
    elif op == "assign":
        sub = AssignForm(request.POST, users=_assignable_users(request))
        if not sub.is_valid():
            messages.add_message(request, messages.ERROR, _("Choose a valid assignee."), extra_tags="alert-danger")
            return redirect(_safe_next(request, fallback))
        assignee = sub.cleaned_data["assignee"]
        for action in allowed:
            if assignee is not None and not user_has_permission(assignee, action.product, Permissions.Product_View):
                skipped += 1
                continue
            changed += services.assign(action, assignee, user=request.user)
    elif op == "suppress":
        reason = SuppressForm(request.POST).data.get("reason", "")[:2000]
        changed = sum(services.suppress(a, reason, user=request.user) for a in allowed)
    else:
        changed = sum(services.unsuppress(a, user=request.user) for a in allowed)
    text = ngettext("Updated %(n)s action.", "Updated %(n)s actions.", changed) % {"n": changed}
    if skipped:
        text += " " + ngettext("%(n)s action was skipped (no permission or not applicable).",
                               "%(n)s actions were skipped (no permission or not applicable).", skipped) % {"n": skipped}
    messages.add_message(request, messages.SUCCESS if changed or not skipped else messages.WARNING, text,
                         extra_tags="alert-success" if changed or not skipped else "alert-warning")
    return redirect(_safe_next(request, fallback))


# --------------------------------------------------------------------------------------------------
# Action detail
# --------------------------------------------------------------------------------------------------

FINDING_STATES = (("open", _("Open")), ("resolved", _("Resolved")), ("all", _("All")))


@require_GET
def action_detail(request, action_id):
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415 -- app registry

    action = _get_action(request, action_id)
    config, day = RemediationSettings.load(), queries.today()
    _decorate([action], request, config, day)
    state = request.GET.get("findings") if request.GET.get("findings") in dict(FINDING_STATES) else "open"
    members = (live(get_authorized_findings(Permissions.Finding_View, request.user))
               .filter(pro_remediation_membership__action=action))
    if state == "open":
        members = members.filter(services.OPEN_FINDING_Q)
    elif state == "resolved":
        members = members.exclude(services.OPEN_FINDING_Q)
    members = (members.select_related("test__test_type", "pro_remediation_membership")
               .prefetch_related(Prefetch("vulnerability_references",
                                          queryset=FindingVulnerabilityReference.objects.select_related("vulnerability")))
               .order_by("sla_expiration_date", "numerical_severity", "id"))
    finding_page = Paginator(members, FINDING_PAGE_SIZE).get_page(request.GET.get("fpage"))
    findings = list(finding_page.object_list)
    for finding in findings:
        finding.days_left = (finding.sla_expiration_date - day).days if finding.sla_expiration_date else None
        finding.is_open_member = (finding.active and not finding.duplicate and not finding.false_p
                                  and not finding.out_of_scope and not finding.risk_accepted and not finding.is_mitigated)
    activities = list(action.activities.select_related("actor")[:ACTIVITY_LIMIT])
    driving = action.driving_finding
    if driving is not None and not (live(get_authorized_findings(Permissions.Finding_View, request.user))
                                    .filter(id=driving.id).exists()):
        driving = None  # cached by the engine; it can sit on another asset until the next regroup
    driving_label = ""
    if driving is not None:
        vuln_ids = driving.vulnerability_ids
        driving_label = vuln_ids[0] if vuln_ids else driving.title
        if driving.component_name:
            driving_label = _("%(id)s in %(component)s") % {
                "id": driving_label,
                "component": f"{driving.component_name}-{driving.component_version}" if driving.component_version
                else driving.component_name}
    can_work = _can_work(request.user, action)
    ticket_findings = list(live(get_authorized_findings(Permissions.Finding_View, request.user))
                           .filter(pro_remediation_membership__action=action).filter(services.OPEN_FINDING_Q)
                           .only("id", "title", "severity").order_by("numerical_severity", "id")[:50])
    add_breadcrumb(title=_("Action Queue"), top_level=True, url=reverse("pro_remediation_actions"), request=request)
    add_breadcrumb(title=action.title, top_level=False, request=request)
    return render(request, "pro/remediation/action.html", {
        "action": action, "findings": findings, "finding_page": finding_page, "finding_state": state,
        "finding_states": FINDING_STATES, "finding_total": finding_page.paginator.count,
        "activities": activities, "driving_label": driving_label, "can_work": can_work,
        "validation_step": services_validation_step(action), "config": config,
        "ticket_description": services.ticket_description(action, ticket_findings),
        "options": _filter_options(request) if can_work else {},
        "assignable_users": (_assignable_users(request).order_by("first_name", "last_name", "username")[:500]
                             if can_work else []),
        "risk_available": risk_scoring_available(),
        "comment_form": CommentForm(), "ticket_form": TicketForm(initial={"ticket_url": action.ticket_url}),
    })


def services_validation_step(action):
    from dojo.pro.remediation.constants import DEFAULT_VALIDATION_STEP, VALIDATION_STEPS  # noqa: PLC0415

    return VALIDATION_STEPS.get(action.action_type, DEFAULT_VALIDATION_STEP)


ACTION_OPS = ("status", "assign", "comment", "suppress", "unsuppress", "ticket", "merge", "handback")


@require_POST
def action_update(request, action_id, op):
    if op not in ACTION_OPS:
        raise Http404
    action = _get_action(request, action_id)
    if not _can_work(request.user, action):
        raise PermissionDenied
    detail = reverse("pro_remediation_action", args=[action.id])
    target = _safe_next(request, detail)
    errors = None
    if op == "status":
        if action.status == ActionStatus.COMPLETE:
            errors = _("A complete action reopens on its own when one of its findings reopens.")
        else:
            form = StatusForm(request.POST)
            if form.is_valid():
                services.set_status(action, form.cleaned_data["status"], user=request.user,
                                    reason=form.cleaned_data["reason"])
            else:
                errors = form.errors
    elif op == "assign":
        form = AssignForm(request.POST, users=_assignable_users(request))
        if form.is_valid():
            assignee = form.cleaned_data["assignee"]
            if assignee is not None and not user_has_permission(assignee, action.product, Permissions.Product_View):
                errors = _("That user cannot view this asset.")
            else:
                services.assign(action, assignee, user=request.user)
        else:
            errors = form.errors
    elif op == "comment":
        form = CommentForm(request.POST)
        if form.is_valid():
            services.add_comment(action, form.cleaned_data["body"], user=request.user)
        else:
            errors = form.errors
    elif op == "suppress":
        form = SuppressForm(request.POST)
        if form.is_valid():
            services.suppress(action, form.cleaned_data["reason"], user=request.user)
        else:
            errors = form.errors
    elif op == "unsuppress":
        services.unsuppress(action, user=request.user)
    elif op == "ticket":
        form = TicketForm(request.POST)
        if form.is_valid():
            services.set_ticket(action, form.cleaned_data["ticket_url"], user=request.user)
        else:
            errors = form.errors
    elif op == "merge":
        form = MergeForm(request.POST)
        if form.is_valid():
            ids = form.cleaned_data["ids"]
            candidate_actions = list(RemediationAction.objects.filter(id__in=ids).select_related("product"))
            if len(candidate_actions) != len(ids) or any(c.product_id != action.product_id for c in candidate_actions):
                raise Http404
            authorized = list(queries.authorized_actions(request.user).filter(id__in=ids))
            if len(authorized) != len(ids):
                raise Http404
            if any(not _can_work(request.user, c) for c in candidate_actions):
                raise PermissionDenied
            if any(c.id == action.id or c.status == ActionStatus.COMPLETE for c in candidate_actions):
                errors = _("Cannot merge complete actions or an action into itself.")
            else:
                try:
                    services.merge(action, candidate_actions, user=request.user)
                except services.ActionConflictError as exc:
                    errors = str(exc)
        else:
            errors = form.errors
    elif op == "handback":
        try:
            surviving = services.hand_back(action, user=request.user)
            # A hand back can merge the action into its automatic twin and delete it: follow the survivor.
            if surviving.id != action.id and target == detail:
                target = reverse("pro_remediation_action", args=[surviving.id])
        except services.ActionConflictError as exc:
            # The action may be gone: return to the queue, not to its page.
            errors = str(exc)
            target = reverse("pro_remediation_actions")
    if errors:
        text = errors if isinstance(errors, str) else " ".join(str(e) for errs in errors.values() for e in errs)
        messages.add_message(request, messages.ERROR, text, extra_tags="alert-danger")
    else:
        messages.add_message(request, messages.SUCCESS, _("Action updated."), extra_tags="alert-success")
    return redirect(target)


@require_POST
def action_membership(request, action_id, finding_id, op):
    if op not in {"move", "release"}:
        raise Http404
    action = _get_action(request, action_id)
    if not _can_work(request.user, action):
        raise PermissionDenied
    finding = (live(get_authorized_findings(Permissions.Finding_View, request.user))
               .filter(id=finding_id, pro_remediation_membership__action=action).first())
    if finding is None:
        raise Http404

    detail = reverse("pro_remediation_action", args=[action.id])
    target_url = _safe_next(request, detail)

    if op == "move":
        target_id = request.POST.get("target")
        try:
            target_id = int(target_id)
        except (TypeError, ValueError):
            raise Http404
        target_action = RemediationAction.objects.filter(id=target_id).first()
        if target_action is None or target_action.product_id != action.product_id:
            raise Http404
        if not queries.authorized_actions(request.user).filter(id=target_id).exists():
            raise Http404
        if not _can_work(request.user, target_action):
            raise PermissionDenied
        if not target_action.is_open:
            messages.add_message(request, messages.ERROR, _("Target action is not open."), extra_tags="alert-danger")
            return redirect(target_url)
        try:
            services.move_finding(finding, target_action, user=request.user)
        except services.ActionConflictError as exc:
            messages.add_message(request, messages.ERROR, str(exc), extra_tags="alert-danger")
            return redirect(target_url)
    elif op == "release":
        services.release_finding(finding, user=request.user)

    messages.add_message(request, messages.SUCCESS, _("Action updated."), extra_tags="alert-success")
    return redirect(target_url)


@require_GET
def merge_candidates(request, action_id):
    action = queries.authorized_actions(request.user).filter(id=action_id).first()
    if action is None:
        raise Http404
    qs = (queries.authorized_actions(request.user)
          .filter(product_id=action.product_id, suppressed=False)
          .exclude(status=ActionStatus.COMPLETE)
          .exclude(id=action.id))
    search = (request.GET.get("search") or "").strip()
    if search:
        qs = qs.filter(Q(title__icontains=search) | Q(scope_label__icontains=search))
    candidates = list(qs.order_by("-open_findings", "title")[:50])
    results = [
        {
            "id": c.id,
            "title": c.title,
            "scope_label": c.scope_label,
            "open_findings": c.open_findings,
            "due_date": c.due_date.isoformat() if c.due_date else None,
        }
        for c in candidates
    ]
    return JsonResponse({"results": results})


# --------------------------------------------------------------------------------------------------
# Campaigns
# --------------------------------------------------------------------------------------------------

def _campaign_display(campaign, day):
    campaign.max_risk = queries.band_for_rank(campaign.max_risk_rank)
    campaign.sla_state = queries.sla_state_of(campaign.due_date, day) if campaign.open_action_count else None
    campaign.progress = round(100 * campaign.completed_action_count / campaign.action_count) if campaign.action_count else 0
    return campaign


@require_GET
def campaign_list(request):
    day = queries.today()
    qs, include_all = queries.campaigns(request.user, request.GET, day=day)
    qs, order = queries.order_campaigns(qs, request.GET.get("o"))
    page_size = _page_size(request)
    paginator = Paginator(qs, page_size)
    page = paginator.get_page(request.GET.get("page"))
    rows = [_campaign_display(c, day) for c in page.object_list]
    return render(request, "pro/remediation/campaigns.html", {
        "rows": rows, "page": page, "total": paginator.count, "page_size": page_size, "page_sizes": PAGE_SIZES,
        "order": order, "include_all": include_all, "search": (request.GET.get("search") or "").strip(),
        "action_types": [(t.value, t.label) for t in ActionType], "action_type": request.GET.get("action_type") or "",
        "columns": [("title", _("Campaign"), "title"), ("risk", _("Risk"), "risk"), ("type", _("Type"), None),
                    ("actions", _("Open Actions"), "actions"), ("assets", _("Assets"), "assets"),
                    ("findings", _("Findings Closed If Done"), "findings"), ("due", _("Next Due"), "due"),
                    ("progress", _("Progress"), "progress")],
    })


@require_GET
@with_table_views("remediation_campaign_actions")
def campaign_detail(request, campaign_id):
    day = queries.today()
    qs, _include_all = queries.campaigns(request.user, {"include_all": "true"}, day=day)
    campaign = qs.filter(id=campaign_id).first()
    if campaign is None:
        # Campaigns span assets: one with no action the viewer can see answers like one that does not exist.
        raise Http404
    _campaign_display(campaign, day)
    context = _queue_context(request, campaign=campaign)
    params = request.GET.copy()
    params["campaign"] = str(campaign.id)
    context["kpi"] = _summary_kpis(request, params, context["config"], day)
    context["campaign"] = campaign
    add_breadcrumb(title=_("Campaigns"), top_level=True, url=reverse("pro_remediation_campaigns"), request=request)
    add_breadcrumb(title=campaign.title, top_level=False, request=request)
    return render(request, "pro/remediation/campaign.html", context)


# --------------------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------------------

@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(SETTINGS_PERMISSION)
def settings_view(request):
    instance = RemediationSettings.load()
    form = RemediationSettingsForm(request.POST or None, instance=instance)
    if request.method == "POST":
        if form.is_valid():
            form.save()
            messages.add_message(request, messages.SUCCESS, _("Remediation Center settings saved."),
                                 extra_tags="alert-success")
            return redirect("pro_remediation_settings")
        messages.add_message(request, messages.ERROR, _("Please correct the errors below."), extra_tags="alert-danger")
    return render(request, "pro/remediation/settings.html", {
        "form": form, "can_change": user_has_configuration_permission(request.user, SETTINGS_PERMISSION),
    })
