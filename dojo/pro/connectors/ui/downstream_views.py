"""
Downstream integrator pages (Pro's ``connections/downstream/<type>/...`` routes) and the Push to Connector action.

Viewing needs the downstream connector view permission and changing needs its change permission (staff or superuser
in OSS legacy mode, as the Jira tiles); an assignment also needs the edit permission on its asset or engagement.
Pushing needs Finding_Edit on every finding. No view contacts a vendor: Test Connection and pushes queue Celery
tasks. GET handlers never write. The token is write-only: no page or response carries it.
"""
from __future__ import annotations

import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Count, ProtectedError, Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.utils.translation import ngettext
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import user_has_configuration_permission, user_has_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.models import Finding
from dojo.pro.archived import live
from dojo.pro.connectors import services_downstream
from dojo.pro.connectors.constants import (
    DOWNSTREAM_ADD_PERMISSION,
    DOWNSTREAM_CHANGE_PERMISSION,
    DOWNSTREAM_DELETE_PERMISSION,
    DOWNSTREAM_VIEW_PERMISSION,
    DownstreamErrorType,
)
from dojo.pro.connectors.downstream_registry import get_integrator
from dojo.pro.connectors.models import (
    DownstreamConnector,
    DownstreamError,
    DownstreamTicket,
    IssueTrackerAssignment,
    IssueTrackerMapping,
)
from dojo.pro.connectors.ui.downstream_forms import (
    IssueTrackerAssignmentForm,
    IssueTrackerMappingForm,
    connector_form_class,
)
from dojo.utils import add_breadcrumb

ERRORS_SHOWN = 100
MAX_PUSH_FINDINGS = 500


def _spec_or_404(type_):
    spec = get_integrator(type_)
    if spec is None:
        raise Http404
    return spec


def _ticket_spec_or_404(type_):
    """Mappings and assignments exist only for ticketing integrators (a messaging connector has neither)."""
    spec = _spec_or_404(type_)
    if not spec.accepts_tickets:
        raise Http404
    return spec


def _connector_or_404(spec, iid) -> DownstreamConnector:
    return get_object_or_404(DownstreamConnector, pk=iid, integration_type=spec.integration_type)


def _crumbs(request, spec, title=None, connector=None):
    add_breadcrumb(title=_("Downstream Connectors"), url=reverse("pro_connectors_downstream"), top_level=True,
                   request=request)
    add_breadcrumb(title=spec.display_name, url=reverse("pro_connectors_downstream_instances", args=[spec.key]),
                   request=request)
    if connector is not None and title:
        add_breadcrumb(title=connector.label, url=reverse("pro_connectors_downstream_mappings",
                                                          args=[spec.key, connector.id]), request=request)
    if title:
        add_breadcrumb(title=title, request=request)


def _can_edit_target(user, product=None, engagement=None) -> bool:
    if engagement is not None:
        return user_has_permission(user, engagement, Permissions.Engagement_Edit)
    if product is not None:
        return user_has_permission(user, product, Permissions.Product_Edit)
    return False


# --------------------------------------------------------------------------------------------------
# Connectors (instances)
# --------------------------------------------------------------------------------------------------

@require_GET
@user_is_configuration_authorized(DOWNSTREAM_VIEW_PERMISSION)
def instances(request, type_):
    spec = _spec_or_404(type_)
    connectors = (DownstreamConnector.objects.filter(integration_type=spec.integration_type)
                  .annotate(n_mappings=Count("mappings", distinct=True),
                            n_assignments=Count("mappings__assignments", distinct=True))
                  .order_by("label", "id"))
    _crumbs(request, spec)
    return render(request, "pro/connectors/downstream_instances.html", {
        "spec": spec, "connectors": connectors, "enabled": services_downstream.downstream_enabled(),
        "can_add": user_has_configuration_permission(request.user, DOWNSTREAM_ADD_PERMISSION),
        "can_change": user_has_configuration_permission(request.user, DOWNSTREAM_CHANGE_PERMISSION),
        "can_delete": user_has_configuration_permission(request.user, DOWNSTREAM_DELETE_PERMISSION),
    })


def _connector_form(request, spec, connector=None):
    form = connector_form_class(spec)(request.POST or None, spec=spec, connector=connector)
    if request.method == "POST" and form.is_valid():
        saved = services_downstream.save_connector(spec, form.cleaned_data, user=request.user, connector=connector)
        if connector is None:
            messages.success(request, _("New Connector Created"))
        else:
            messages.success(request, _('Connector "%(label)s" was updated successfully.') % {"label": saved.label})
        return redirect("pro_connectors_downstream_mappings", spec.key, saved.id)
    if request.method == "POST":
        messages.error(request, _("Some form data may be incorrect or incomplete."))
    _crumbs(request, spec, _("New Connector") if connector is None else _("Edit Connector"), connector)
    template = ("pro/connectors/downstream_message_connector_form.html" if spec.accepts_messages
                else "pro/connectors/downstream_connector_form.html")
    return render(request, template, {
        "spec": spec, "form": form, "connector": connector,
        "has_token": bool(connector and connector.has_token),
        "stored_auth": connector.auth_type if connector else "",
    })


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(DOWNSTREAM_ADD_PERMISSION)
def connector_new(request, type_):
    return _connector_form(request, _spec_or_404(type_))


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def connector_edit(request, type_, iid):
    spec = _spec_or_404(type_)
    return _connector_form(request, spec, _connector_or_404(spec, iid))


@require_POST
@user_is_configuration_authorized(DOWNSTREAM_DELETE_PERMISSION)
def connector_delete(request, type_, iid):
    spec = _spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    try:
        connector.delete()
    except ProtectedError:
        messages.error(request, _("This connector has linked tickets, so it cannot be deleted. Disable it instead."))
        return redirect("pro_connectors_downstream_instances", spec.key)
    messages.success(request, _("Connector Deleted"))
    return redirect("pro_connectors_downstream_instances", spec.key)


@require_POST
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def connector_toggle(request, type_, iid):
    spec = _spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    connector.enabled = request.POST.get("enabled") == "true"
    connector.save(update_fields=["enabled", "updated"])
    messages.success(request, _("Connector Enabled") if connector.enabled else _("Connector Disabled"))
    return redirect("pro_connectors_downstream_mappings", spec.key, connector.id)


@require_POST
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def connector_test(request, type_, iid):
    from dojo.pro.connectors.tasks import test_downstream_connection  # noqa: PLC0415 -- celery app import order

    spec = _spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    transaction.on_commit(lambda: dojo_dispatch_task(test_downstream_connection, connector.id, force_async=True))
    messages.info(request, _("The connection test was queued. Reload this page in a moment to see the result."))
    return redirect("pro_connectors_downstream_mappings", spec.key, connector.id)


# --------------------------------------------------------------------------------------------------
# Mappings, assignments and errors
# --------------------------------------------------------------------------------------------------

@require_GET
@user_is_configuration_authorized(DOWNSTREAM_VIEW_PERMISSION)
def mappings(request, type_, iid):
    spec = _spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    if spec.accepts_messages:
        _crumbs(request, spec, connector.label)
        return render(request, "pro/connectors/downstream_message_connector.html", {
            "spec": spec, "connector": connector, "enabled": services_downstream.downstream_enabled(),
            "access_key_id": (connector.vendor_details or {}).get("access_key_id", ""),
            "last_test": (connector.vendor_details or {}).get("last_test"),
            "can_change": user_has_configuration_permission(request.user, DOWNSTREAM_CHANGE_PERMISSION),
            "can_delete": user_has_configuration_permission(request.user, DOWNSTREAM_DELETE_PERMISSION),
        })
    rows = (connector.mappings.annotate(
        n_assignments=Count("assignments", distinct=True),
        n_assets=Count("assignments", filter=Q(assignments__product__isnull=False), distinct=True),
        n_engagements=Count("assignments", filter=Q(assignments__engagement__isnull=False), distinct=True),
        n_errors=Count("errors", distinct=True),
        n_tickets=Count("tickets", filter=~Q(tickets__external_id=""), distinct=True))
        .order_by("label", "id"))
    assignments = (IssueTrackerAssignment.objects.filter(mapping__connector=connector)
                   .select_related("mapping", "product", "engagement__product").order_by("mapping__label", "id"))
    search = (request.GET.get("q") or "").strip()[:200]
    errors = (DownstreamError.objects.filter(mapping__connector=connector)
              .select_related("finding", "finding_group").order_by("-timestamp", "-id"))
    if search:
        errors = errors.filter(user_message__icontains=search)
    _crumbs(request, spec, connector.label)
    return render(request, "pro/connectors/downstream_mappings.html", {
        "spec": spec, "connector": connector, "mappings": rows, "assignments": assignments,
        "errors": errors[:ERRORS_SHOWN], "search": search, "error_types": dict(DownstreamErrorType.choices),
        "enabled": services_downstream.downstream_enabled(),
        "last_test": (connector.vendor_details or {}).get("last_test"),
        "can_change": user_has_configuration_permission(request.user, DOWNSTREAM_CHANGE_PERMISSION),
    })


def _mapping_form(request, spec, connector, mapping=None):
    form = IssueTrackerMappingForm(request.POST or None, spec=spec, connector=connector, mapping=mapping)
    if request.method == "POST" and form.is_valid():
        services_downstream.save_mapping(connector, form.values(), mapping=mapping)
        messages.success(request, _("Issue Tracker Mapping Saved"))
        return redirect("pro_connectors_downstream_mappings", spec.key, connector.id)
    if request.method == "POST":
        messages.error(request, _("Some form data may be incorrect or incomplete."))
    _crumbs(request, spec, _("New Issue Tracker Mapping") if mapping is None else _("Edit Issue Tracker Mapping"),
            connector)
    return render(request, "pro/connectors/downstream_mapping_form.html", {
        "spec": spec, "connector": connector, "mapping": mapping, "form": form})


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def mapping_new(request, type_, iid):
    spec = _ticket_spec_or_404(type_)
    return _mapping_form(request, spec, _connector_or_404(spec, iid))


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def mapping_edit(request, type_, iid, mid):
    spec = _ticket_spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    return _mapping_form(request, spec, connector, get_object_or_404(IssueTrackerMapping, pk=mid, connector=connector))


@require_POST
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def mapping_delete(request, type_, iid, mid):
    spec = _ticket_spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    mapping = get_object_or_404(IssueTrackerMapping, pk=mid, connector=connector)
    if DownstreamTicket.objects.filter(mapping=mapping).exists():
        messages.error(request, _("This mapping has linked tickets, so it cannot be deleted."))
    else:
        mapping.delete()
        messages.success(request, _("Issue Tracker Mapping Deleted"))
    return redirect("pro_connectors_downstream_mappings", spec.key, connector.id)


def _assignment_form(request, spec, connector, assignment=None):
    if assignment is not None and not _can_edit_target(request.user, assignment.product, assignment.engagement):
        raise PermissionDenied
    form = IssueTrackerAssignmentForm(request.POST or None, connector=connector, user=request.user,
                                      assignment=assignment)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        # The form's choices are the user's editable targets; checked again here, as the API would
        if not _can_edit_target(request.user, data.get("product"), data.get("engagement")):
            raise PermissionDenied
        services_downstream.save_assignment(data, assignment=assignment)
        messages.success(request, _("Issue Tracker Assignment Saved"))
        return redirect("pro_connectors_downstream_mappings", spec.key, connector.id)
    if request.method == "POST":
        messages.error(request, _("Some form data may be incorrect or incomplete."))
    _crumbs(request, spec, _("New Issue Tracker Assignment") if assignment is None
            else _("Edit Issue Tracker Assignment"), connector)
    return render(request, "pro/connectors/downstream_assignment_form.html", {
        "spec": spec, "connector": connector, "assignment": assignment, "form": form})


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def assignment_new(request, type_, iid):
    spec = _ticket_spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    if not connector.mappings.exists():
        messages.error(request, _("Create an issue tracker mapping first."))
        return redirect("pro_connectors_downstream_mappings", spec.key, connector.id)
    return _assignment_form(request, spec, connector)


def _assignment_or_404(connector, aid):
    return get_object_or_404(IssueTrackerAssignment.objects.select_related("product", "engagement"), pk=aid,
                             mapping__connector=connector)


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def assignment_edit(request, type_, iid, aid):
    spec = _ticket_spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    return _assignment_form(request, spec, connector, _assignment_or_404(connector, aid))


@require_POST
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def assignment_delete(request, type_, iid, aid):
    spec = _ticket_spec_or_404(type_)
    connector = _connector_or_404(spec, iid)
    assignment = _assignment_or_404(connector, aid)
    if not _can_edit_target(request.user, assignment.product, assignment.engagement):
        raise PermissionDenied
    assignment.delete()
    messages.success(request, _("Issue Tracker Assignment Deleted"))
    return redirect("pro_connectors_downstream_mappings", spec.key, connector.id)


# --------------------------------------------------------------------------------------------------
# Global switch and Push to Connector
# --------------------------------------------------------------------------------------------------

@require_POST
@user_is_configuration_authorized(DOWNSTREAM_CHANGE_PERMISSION)
def settings_toggle(request):
    enabled = request.POST.get("enabled") == "true"
    services_downstream.set_enabled(enabled=enabled, user=request.user)
    messages.success(request, _("Downstream Connectors Turned On") if enabled else
                     _("Downstream Connectors Turned Off"))
    return redirect("pro_connectors_downstream")


def push_result_text(result: dict, *, count: int) -> dict:
    """Pro's push feedback (``useConnectorPushResult``): {"title", "message", "severity"}."""
    reason = result["reason"]
    if reason == "disabled":
        return {"title": _("Finding Not Sent to Connector"), "severity": "warning",
                "message": _("Downstream Connectors are turned off, so nothing was sent.")}
    if reason == "no_assignment":
        return {"title": _("Finding Not Sent to Connector"), "severity": "warning",
                "message": _("No connector is assigned to this asset or its engagement, so nothing was sent.")}
    if count > 1:
        message = ngettext("Findings sent to the connector: %(count)s. The tickets are created or updated in the "
                           "background.", "Findings sent to the connector: %(count)s. The tickets are created or "
                           "updated in the background.", result["sent"]) % {"count": result["sent"]}
        if reason == "partly_sent":
            message += " " + _("Findings with no connector assigned to their asset or engagement: %(count)s.") % {
                "count": result["not_sent"]}
        return {"title": _("Findings Sent to Connector"), "severity": "success", "message": message}
    return {"title": _("Finding Sent to Connector"), "severity": "success",
            "message": _("The finding was sent to the connector. The ticket is created or updated in the background.")}


def _finding_ids(request) -> list[int]:
    if request.content_type == "application/json":
        try:
            raw = json.loads(request.body or b"{}").get("finding_ids", [])
        except (ValueError, AttributeError):
            raw = []
    else:
        raw = request.POST.getlist("finding_ids")
    try:
        ids = list(dict.fromkeys(int(v) for v in raw))
    except (TypeError, ValueError):
        ids = []
    return ids[:MAX_PUSH_FINDINGS]


def push_findings(user, finding_ids) -> tuple[int, dict]:
    """(HTTP status, body) of a push request, shared by the page action and the REST API."""
    findings = list(live(Finding.objects.filter(id__in=finding_ids)).select_related("test__engagement__product"))
    if not findings:
        return 400, {"detail": _("Pick at least one finding.")}
    try:
        result = services_downstream.request_push(user, findings)
    except PermissionError:
        return 403, {"detail": _("You do not have permission to edit one of these findings.")}
    return 200, {**result, **push_result_text(result, count=len(findings))}


@login_required
@require_POST
def push(request):
    status, body = push_findings(request.user, _finding_ids(request))
    return JsonResponse({k: str(v) if not isinstance(v, int) else v for k, v in body.items()}, status=status)
