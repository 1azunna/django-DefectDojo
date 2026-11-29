"""
Triage Engine pages: Rules, the rule builder, Rule History, Runs, Deliveries, Settings and the OpenVEX export.

Rules are instance configuration: every page needs the ``pro_rules.*_rule`` configuration permission
(superuser / staff in OSS legacy authorization), and a rule scoped to assets also needs edit access to each
of them (``services.check_scope_permission``); switching a rule on or off, running it and deleting it need the
same reach (``services.check_control_permission``). Triage Engine Settings are for superusers only. GET handlers
never write; every change is a CSRF-protected POST.
"""
import json
import logging
from urllib.parse import urlparse

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.finding.queries import get_authorized_findings
from dojo.models import Dojo_User, System_Settings
from dojo.notifications.models import Notification_Webhooks
from dojo.pro.archived import live
from dojo.pro.reporting.models import ReportTemplate
from dojo.pro.rules import nodes, recipients, services, vex, webhooks
from dojo.pro.rules.constants import (
    IMPORT_GROUP_TRIGGER,
    MANUAL_TRIGGER,
    PREVIEW_DEFAULT_LIMIT,
    PREVIEW_MAX_LIMIT,
    RETENTION_DAYS,
    WEBHOOK_TRIGGER,
    Channel,
    DeliveryStatus,
    Mode,
    RunStatus,
)
from dojo.pro.rules.graph import GraphError, is_linear, validate_graph
from dojo.pro.rules.models import Rule, RuleDelivery, RuleRun, RuleRunNode, RuleVersion, TriageEngineSettings
from dojo.pro.rules.tasks import run_rule_task
from dojo.pro.rules.templates_library import BY_SLUG, gallery
from dojo.pro.rules.ui.forms import TriageEngineSettingsForm
from dojo.product.queries import get_authorized_products
from dojo.utils import add_breadcrumb

logger = logging.getLogger(__name__)
PAGE_SIZES = (10, 25, 50, 100)
MAX_BODY_BYTES = 512 * 1024


def _perm(user, action):
    return user_has_configuration_permission(user, f"pro_rules.{action}_rule")


def _require(request, action):
    if not _perm(request.user, action):
        raise PermissionDenied


def _perms(user):
    return {f"can_{a}": _perm(user, a) for a in ("view", "add", "change", "delete")}


def _page(request, items):
    try:
        size = int(request.GET.get("page_size", 10))
    except ValueError:
        size = 10
    size = size if size in PAGE_SIZES else 10
    paginator = Paginator(items, size)
    return paginator.get_page(request.GET.get("page")), size, paginator.count


def _safe_next(request, fallback):
    target = request.POST.get("next")
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()):
        return target
    return fallback


def _json_body(request):
    if len(request.body) > MAX_BODY_BYTES:
        raise PermissionDenied
    try:
        body = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return None
    return body if isinstance(body, dict) else None


# --------------------------------------------------------------------------------------------------
# Rules list
# --------------------------------------------------------------------------------------------------

LIST_ORDER = {
    "enabled": lambda r: r.enabled, "id": lambda r: r.id, "name": lambda r: r.name.lower(),
    "trigger": lambda r: r.trigger_label, "nodes": lambda r: r.node_count, "version": lambda r: r.version,
    "last_run": lambda r: r.last_run_id or 0, "next_run": lambda r: r.next_run_at or timezone.now().replace(year=9999),
    "changed": lambda r: r.last_run.changed if r.last_run else -1,
    "left_alone": lambda r: r.last_run.left_alone if r.last_run else -1, "updated": lambda r: r.updated,
}
LIST_COLUMNS = (
    ("enabled", _("Enabled")), ("id", _("ID")), ("name", _("Rule")), ("trigger", _("Trigger")), ("nodes", _("Nodes")),
    ("version", _("Version")), ("last_run", _("Last Run")), ("next_run", _("Expected Next Run")),
    ("changed", _("Findings Changed")), ("left_alone", _("Findings Left Alone")), ("updated", _("Updated")),
)


@login_required
@require_GET
def rule_list(request):
    _require(request, "view")
    query = (request.GET.get("q") or "").strip()
    rules = Rule.objects.select_related("owner", "last_run")
    if query:
        rules = rules.filter(Q(name__icontains=query) | Q(description__icontains=query))
    rules = list(rules)
    order = request.GET.get("o") or "-id"
    key = LIST_ORDER.get(order.lstrip("-"), LIST_ORDER["id"])
    rules.sort(key=key, reverse=order.startswith("-"))
    page, page_size, total = _page(request, rules)
    add_breadcrumb(title=_("Rules"), top_level=True, request=request)
    return render(request, "pro/rules/rule_list.html", {
        "page": page, "page_size": page_size, "page_sizes": PAGE_SIZES, "total": total, "query": query,
        "order": order, "columns": LIST_COLUMNS, "gallery": gallery(), **_perms(request.user),
    })


# --------------------------------------------------------------------------------------------------
# Builder
# --------------------------------------------------------------------------------------------------

def _builder_context(request, rule):
    user = request.user
    products = live(get_authorized_products(Permissions.Product_Edit, user)).order_by("name").values("id", "name")[:1000]
    users = Dojo_User.objects.filter(is_active=True).order_by("username").values("id", "username")[:1000]
    endpoints = Notification_Webhooks.objects.order_by("name").values("id", "name", "status")
    trace = {}
    last_run = None
    if rule is not None and rule.last_run_id:
        last_run = RuleRun.objects.filter(id=rule.last_run_id).prefetch_related("nodes").first()
        if last_run is not None:
            trace = {n.node_id: {"input_count": n.input_count, "output_counts": n.output_counts,
                                 "summary": n.summary, "status": n.status} for n in last_run.nodes.all()}
    graph = rule.graph if rule is not None else {"nodes": [], "edges": []}
    try:
        linear = is_linear(graph) if graph.get("nodes") else True
    except GraphError:
        linear = False
    can_save = _perm(user, "change") if rule is not None else _perm(user, "add")
    system_settings = System_Settings.objects.get()
    slack_conns = []
    if system_settings.enable_slack_notifications and system_settings.slack_token:
        label = f"Slack - {system_settings.slack_channel}" if system_settings.slack_channel else "Slack - Workspace"
        slack_conns.append({"value": "system", "label": label})
    teams_conns = []
    if system_settings.enable_msteams_notifications and system_settings.msteams_url:
        host = urlparse(system_settings.msteams_url).netloc
        teams_conns.append({"value": "system", "label": f"Microsoft Teams - {host}" if host else "Microsoft Teams"})
    from dojo.pro.connectors import services_downstream  # noqa: PLC0415 -- lazy import, avoids circular dependency

    ticket_conns = [{"value": str(c.id), "label": f"{c.integration_type} - {c.label}"}
                    for c in services_downstream.ticket_connectors()]
    sns_conns = [{"value": str(c.id), "label": f"Amazon SNS - {c.label}"}
                 for c in services_downstream.message_connectors()]
    connections = {"notify.slack": slack_conns, "notify.msteams": teams_conns, "ticket.downstream": ticket_conns,
                   "notify.sns": sns_conns}

    data = {
        "rule": None if rule is None else {
            "id": rule.id, "name": rule.name, "description": rule.description, "enabled": rule.enabled,
            "mode": rule.mode, "version": rule.version, "owner": rule.owner.username if rule.owner else None,
        },
        "graph": graph, "linear": linear, "catalogue": nodes.catalogue(system_settings),
        "options": {
            "assets": list(products),
            "users": list(users),
            "endpoints": list(endpoints),
            "connections": connections,
            "webhook_receivers": list(webhooks.visible_receivers(user).order_by("name").values("id", "name")[:500]),
            # Report templates are shared configuration, as on the Report Templates page.
            "report_templates": list(ReportTemplate.objects.order_by("name").values("id", "name")[:500]),
        },
        "trace": trace, "last_run": None if last_run is None else {
            "id": last_run.id, "status": last_run.get_status_display(), "status_code": last_run.status,
            "trigger": last_run.trigger},
        # A webhook rule has no Run Now (Pro): it runs when its receiver records a delivery.
        "can_save": can_save, "can_run": rule is not None and _perm(user, "change") and rule.trigger_type != WEBHOOK_TRIGGER,
        "preview": {"default": PREVIEW_DEFAULT_LIMIT, "max": PREVIEW_MAX_LIMIT},
        "urls": {
            "save": reverse("pro_rule", args=(rule.id,)) if rule else reverse("pro_rule_add"),
            "preview": reverse("pro_rule_preview"), "validate": reverse("pro_rule_validate"),
            "run": reverse("pro_rule_run_now", args=(rule.id,)) if rule else "",
            "runs": reverse("pro_rule_runs") + (f"?rule={rule.id}" if rule else ""),
            "list": reverse("pro_rules"),
        },
    }
    return {"rule": rule, "builder": data, "last_run": last_run, **_perms(user)}


@login_required
@require_http_methods(["GET", "POST"])
def rule_add(request):
    _require(request, "add")
    if request.method == "POST":
        return _save(request, None)
    add_breadcrumb(title=_("Rules"), top_level=True, request=request, url=reverse("pro_rules"))
    add_breadcrumb(title=_("New Rule"), top_level=False, request=request)
    return render(request, "pro/rules/rule_builder.html", _builder_context(request, None))


@login_required
@require_http_methods(["GET", "POST"])
def rule_detail(request, rule_id):
    _require(request, "view")
    rule = get_object_or_404(Rule.objects.select_related("owner"), id=rule_id)
    if request.method == "POST":
        _require(request, "change")
        return _save(request, rule)
    add_breadcrumb(title=_("Rules"), top_level=True, request=request, url=reverse("pro_rules"))
    add_breadcrumb(title=rule.name, top_level=False, request=request)
    return render(request, "pro/rules/rule_builder.html", _builder_context(request, rule))


@login_required
@require_GET
def rule_edit_alias(request, rule_id):
    return redirect("pro_rule", rule_id=rule_id)


def _save(request, rule):
    body = _json_body(request)
    if body is None:
        return JsonResponse({"ok": False, "errors": [_("The request was not valid JSON.")]}, status=400)
    try:
        saved = services.save_rule(
            user=request.user, rule=rule, name=body.get("name", ""), description=body.get("description", ""),
            mode=body.get("mode", Mode.SIMULATE), enabled=bool(body.get("enabled")),
            graph=body.get("graph") or {},
        )
    except services.RuleValidationError as exc:
        return JsonResponse({"ok": False, "errors": exc.errors}, status=400)
    except PermissionDenied:
        return JsonResponse({"ok": False, "errors": [
            _("You need edit access to every asset this rule is scoped to.")]}, status=403)
    if rule is None:
        messages.success(request, _("Rule created. It is disabled and in simulate mode until you change that."))
    return JsonResponse({"ok": True, "id": saved.id, "version": saved.version,
                         "url": reverse("pro_rule", args=(saved.id,)), "graph": saved.graph})


@login_required
@require_POST
def rule_validate(request):
    if not (_perm(request.user, "add") or _perm(request.user, "change")):
        raise PermissionDenied
    body = _json_body(request)
    if body is None:
        return JsonResponse({"errors": [_("The request was not valid JSON.")]}, status=400)
    services._extract_secrets(body.get("graph"))  # secrets never reach validation output
    _clean, errors = validate_graph(body.get("graph") or {},
                                    unavailable=nodes.unavailable_nodes() if body.get("enabled") else None)
    return JsonResponse({"errors": errors})


@login_required
@require_POST
def rule_preview(request):
    if not (_perm(request.user, "add") or _perm(request.user, "change")):
        raise PermissionDenied
    body = _json_body(request)
    if body is None:
        return JsonResponse({"errors": [_("The request was not valid JSON.")]}, status=400)
    try:
        limit = int(body.get("limit") or PREVIEW_DEFAULT_LIMIT)
    except (TypeError, ValueError):
        limit = PREVIEW_DEFAULT_LIMIT
    try:
        result = services.preview(graph=body.get("graph") or {}, user=request.user, name=body.get("name", ""),
                                  mode=body.get("mode", Mode.SIMULATE), limit=limit)
    except PermissionDenied:
        return JsonResponse({"errors": [_("You need edit access to every asset this rule is scoped to.")]},
                            status=403)
    return JsonResponse(result, status=400 if result.get("errors") else 200)


@login_required
@require_POST
def rule_toggle(request, rule_id):
    _require(request, "change")
    rule = get_object_or_404(Rule, id=rule_id)
    services.check_control_permission(request.user, rule)
    enable = request.POST.get("enabled") == "true"
    try:
        services.set_enabled(rule, enable)
    except services.RuleValidationError as exc:
        messages.error(request, _("The rule cannot be enabled: %(reasons)s") % {"reasons": " ".join(exc.errors)})
    else:
        messages.success(request, _("Rule enabled.") if enable else _("Rule disabled."))
    return redirect(_safe_next(request, reverse("pro_rules")))


@login_required
@require_POST
def rule_run_now(request, rule_id):
    _require(request, "change")
    rule = get_object_or_404(Rule, id=rule_id)
    services.check_control_permission(request.user, rule)
    if rule.trigger_type == WEBHOOK_TRIGGER:
        # Pro: a webhook rule has no Run Now; it runs when its receiver records a delivery (Replay re-sends one).
        text = _("A webhook rule runs when its receiver records a delivery. Replay a receipt to run it again.")
        if request.headers.get("Accept", "").startswith("application/json"):
            return JsonResponse({"ok": False, "message": text}, status=400)
        messages.error(request, text)
        return redirect(_safe_next(request, reverse("pro_rules")))
    if rule.trigger_type == IMPORT_GROUP_TRIGGER:
        # Run Now closes the rule's open groups (complete when every expected scan arrived, else incomplete); each
        # closure queues one run.
        from dojo.pro.rules import import_groups  # noqa: PLC0415 -- import_groups imports the task module

        closed = import_groups.close(rule_ids=[rule.id], force=True)
        text = (_("%(n)s open group(s) of %(rule)s closed. Their runs appear under Runs.") % {"n": closed, "rule": rule.name}
                if closed else _("No group of %(rule)s is open, so there is nothing to run.") % {"rule": rule.name})
        if request.headers.get("Accept", "").startswith("application/json"):
            return JsonResponse({"ok": bool(closed), "message": text,
                                 "runs_url": reverse("pro_rule_runs") + f"?rule={rule.id}"})
        (messages.success if closed else messages.info)(request, text)
        return redirect(_safe_next(request, reverse("pro_rules")))
    event = {"type": "manual", "source": "manual", "hand_started": True, "actor_user_id": request.user.id,
             "occurred_at": timezone.now().isoformat(), "depth": 0, "rule_path": []}
    if rule.trigger_type not in {MANUAL_TRIGGER, "trigger.schedule"}:
        # Event rules only see the findings of an event; a hand-started run sweeps their scope instead.
        event["sweep"] = True
    dojo_dispatch_task(run_rule_task, rule.id, trigger="manual", event=event, triggered_by_id=request.user.id,
                       force_async=True)
    text = _("Run queued for %(rule)s. It appears under Runs when it starts.") % {"rule": rule.name}
    if request.headers.get("Accept", "").startswith("application/json"):
        return JsonResponse({"ok": True, "message": text, "runs_url": reverse("pro_rule_runs") + f"?rule={rule.id}"})
    messages.success(request, text)
    return redirect(_safe_next(request, reverse("pro_rules")))


@login_required
@require_POST
def rule_delete(request, rule_id):
    _require(request, "delete")
    rule = get_object_or_404(Rule, id=rule_id)
    services.check_control_permission(request.user, rule)
    name = rule.name
    rule.delete()
    messages.success(request, _("Rule %(rule)s deleted. Its runs and deliveries are kept until they expire.")
                     % {"rule": name})
    return redirect("pro_rules")


@login_required
@require_POST
def rule_from_template(request, slug):
    _require(request, "add")
    template = BY_SLUG.get(slug)
    if template is None:
        raise Http404
    try:
        rule = services.create_from_template(template, request.user)
    except services.RuleValidationError as exc:
        messages.error(request, "; ".join(exc.errors))
        return redirect("pro_rules")
    messages.success(request, _("Rule created from the template. It is disabled and in simulate mode."))
    return redirect("pro_rule", rule_id=rule.id)


# --------------------------------------------------------------------------------------------------
# History
# --------------------------------------------------------------------------------------------------

@login_required
@require_GET
def rule_history(request, rule_id):
    _require(request, "view")
    rule = get_object_or_404(Rule, id=rule_id)
    versions = list(RuleVersion.objects.filter(rule=rule).select_related("saved_by"))
    previous = None
    for version in reversed(versions):
        version.diff = _version_diff(previous, version)
        previous = version
    add_breadcrumb(title=_("Rules"), top_level=True, request=request, url=reverse("pro_rules"))
    add_breadcrumb(title=rule.name, top_level=False, request=request, url=reverse("pro_rule", args=(rule.id,)))
    add_breadcrumb(title=_("Rule History"), top_level=False, request=request)
    return render(request, "pro/rules/rule_history.html", {"rule": rule, "versions": versions,
                                                           **_perms(request.user)})


def _version_diff(previous, version):
    if previous is None:
        return [_("First version")]
    changes = []
    if previous.name != version.name:
        changes.append(_("Renamed"))
    if previous.description != version.description:
        changes.append(_("Description changed"))
    if previous.mode != version.mode:
        changes.append(_("Mode: %(mode)s") % {"mode": version.get_mode_display()})
    old = {n["id"]: n for n in previous.graph.get("nodes", [])}
    new = {n["id"]: n for n in version.graph.get("nodes", [])}
    if added := len(new.keys() - old.keys()):
        changes.append(_("%(n)s node(s) added") % {"n": added})
    if removed := len(old.keys() - new.keys()):
        changes.append(_("%(n)s node(s) removed") % {"n": removed})
    if edited := sum(1 for k in new.keys() & old.keys() if new[k]["config"] != old[k]["config"]):
        changes.append(_("%(n)s node(s) reconfigured") % {"n": edited})
    if previous.graph.get("edges") != version.graph.get("edges"):
        changes.append(_("Connections changed"))
    return changes or [_("No graph change")]


@login_required
@require_POST
def rule_restore(request, rule_id, version):
    _require(request, "change")
    rule = get_object_or_404(Rule, id=rule_id)
    get_object_or_404(RuleVersion, rule=rule, version=version)
    try:
        services.restore_version(rule, int(version), request.user)
    except services.RuleValidationError as exc:
        messages.error(request, _("This version cannot be restored: %(errors)s") % {"errors": "; ".join(exc.errors)})
        return redirect("pro_rule_history", rule_id=rule.id)
    messages.success(request, _("Version %(v)s restored as a new version.") % {"v": version})
    return redirect("pro_rule", rule_id=rule.id)


# --------------------------------------------------------------------------------------------------
# Runs and deliveries
# --------------------------------------------------------------------------------------------------

def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@login_required
@require_GET
def run_list(request):
    _require(request, "view")
    runs = RuleRun.objects.select_related("triggered_by", "rule", "source_run").order_by("-started", "-id")

    rule_id, run_id = _int(request.GET.get("rule")), _int(request.GET.get("run"))
    status = request.GET.get("status") if request.GET.get("status") in RunStatus.values else ""
    if rule_id:
        runs = runs.filter(rule_id=rule_id)
    if run_id:
        runs = runs.filter(id=run_id)
    if status:
        runs = runs.filter(status=status)
    page, page_size, total = _page(request, runs)
    rows = list(page.object_list)
    traces = {}
    for node in RuleRunNode.objects.filter(run__in=rows).order_by("run_id", "order"):
        traces.setdefault(node.run_id, []).append(node)
    changed_ids = {i for run in rows for i in (run.stats or {}).get("changed_ids", [])[:20]}
    visible = dict(live(get_authorized_findings(Permissions.Finding_View, user=request.user))
                   .filter(id__in=changed_ids).values_list("id", "title")) if changed_ids else {}
    for run in rows:
        run.trace = traces.get(run.id, [])
        ids = (run.stats or {}).get("changed_ids", [])
        run.changed_sample = [(i, visible[i]) for i in ids[:20] if i in visible]
        run.changed_more = max(0, run.changed - len(run.changed_sample))
    filtered_rule = Rule.objects.filter(id=rule_id).first() if rule_id else None
    add_breadcrumb(title=_("Rule Runs"), top_level=True, request=request)
    return render(request, "pro/rules/run_list.html", {
        "page": page, "rows": rows, "page_size": page_size, "page_sizes": PAGE_SIZES, "total": total,
        "filtered_rule": filtered_rule, "run_id": run_id, "status": status, "statuses": RunStatus.choices,
        "retention_days": RETENTION_DAYS, **_perms(request.user),
    })


@login_required
@require_GET
def delivery_list(request):
    _require(request, "view")
    deliveries = RuleDelivery.objects.select_related("run", "rule", "replayed_by").order_by("-created_at", "-id")
    rule_id, run_id = _int(request.GET.get("rule")), _int(request.GET.get("run"))
    status = request.GET.get("status") if request.GET.get("status") in DeliveryStatus.values else ""
    channel = request.GET.get("channel") if request.GET.get("channel") in Channel.values else ""
    if rule_id:
        deliveries = deliveries.filter(rule_id=rule_id)
    if run_id:
        deliveries = deliveries.filter(run_id=run_id)
    if status:
        deliveries = deliveries.filter(status=status)
    if channel:
        deliveries = deliveries.filter(channel=channel)
    page, page_size, total = _page(request, deliveries)
    rows = list(page.object_list)
    sees_all = request.user.is_superuser or request.user.is_staff
    if not sees_all:
        # A delivery can list findings of any asset its rule owner could edit: show its content only when the
        # viewer may see that asset.
        allowed = set(live(get_authorized_products(Permissions.Product_View, request.user))
                      .filter(id__in={d.product_id for d in rows if d.product_id}).values_list("id", flat=True))
        for delivery in rows:
            delivery.redacted = delivery.product_id not in allowed
    for delivery in rows:
        delivery.payload_text = json.dumps(delivery.payload, indent=2, sort_keys=True)
    add_breadcrumb(title=_("Deliveries"), top_level=True, request=request)
    return render(request, "pro/rules/delivery_list.html", {
        "page": page, "rows": rows, "page_size": page_size, "page_sizes": PAGE_SIZES, "total": total,
        "status": status, "channel": channel, "statuses": DeliveryStatus.choices, "channels": Channel.choices,
        "filtered_rule": Rule.objects.filter(id=rule_id).first() if rule_id else None, "run_id": run_id,
        "retention_days": RETENTION_DAYS, **_perms(request.user),
    })


@login_required
@require_POST
def delivery_replay(request, delivery_id):
    _require(request, "change")
    delivery = get_object_or_404(RuleDelivery, id=delivery_id)
    if not delivery.can_replay:
        messages.error(request, _("Only failed or dead live deliveries can be replayed."))
    else:
        services.replay_delivery(delivery, request.user)
        messages.success(request, _("Delivery #%(id)s queued again.") % {"id": delivery.id})
    return redirect(_safe_next(request, reverse("pro_rule_deliveries")))


# --------------------------------------------------------------------------------------------------
# OpenVEX
# --------------------------------------------------------------------------------------------------

# --------------------------------------------------------------------------------------------------
# Triage Engine Settings (superusers only)
# --------------------------------------------------------------------------------------------------

@login_required
@require_http_methods(["GET", "POST"])
def triage_settings(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    form = TriageEngineSettingsForm(request.POST if request.method == "POST" else None, instance=TriageEngineSettings.load())
    if request.method == "POST" and form.is_valid():
        services.update_settings(restrict_email_to_users=form.cleaned_data["restrict_email_to_users"], user=request.user,
                                 webhook_receivers_enabled=form.cleaned_data["webhook_receivers_enabled"])
        messages.success(request, _("Triage Engine Settings saved."))
        return redirect("pro_rule_settings")
    add_breadcrumb(title=_("Rules"), top_level=True, request=request, url=reverse("pro_rules"))
    add_breadcrumb(title=_("Triage Engine Settings"), top_level=False, request=request)
    return render(request, "pro/rules/settings.html", {
        "form": form, "saved": TriageEngineSettings.objects.filter(pk=1).select_related("updated_by").first(),
        "outside": recipients.rules_with_outside_addresses(),
    })


@login_required
@require_GET
def openvex_export(request):
    products = live(get_authorized_products(Permissions.Product_View, request.user)).order_by("name")
    findings = live(get_authorized_findings(Permissions.Finding_View, user=request.user))
    product = None
    product_id = _int(request.GET.get("product"))
    if product_id:
        product = products.filter(id=product_id).first()
        if product is None:
            raise Http404
        findings = findings.filter(test__engagement__product=product)
    if request.GET.get("download") == "1":
        document, _counts = vex.build_document(findings)
        slug = f"-{product.id}" if product else ""
        response = HttpResponse(json.dumps(document, indent=2), content_type="application/json")
        response["Content-Disposition"] = f'attachment; filename="openvex{slug}-{timezone.now():%Y%m%d}.json"'
        return response
    add_breadcrumb(title=_("Export OpenVEX"), top_level=True, request=request)
    return render(request, "pro/rules/openvex_export.html", {
        "products": products.values("id", "name")[:2000], "product": product, "counts": vex.status_counts(findings),
    })
