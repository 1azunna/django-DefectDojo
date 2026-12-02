"""
Connect area pages: Upstream and Downstream connectors, the global Add Findings page and the MCP service page.

Every connector configuration view needs a configuration permission (staff or superuser in OSS legacy mode);
mapping a record to an asset also needs the edit permission on that asset. GET handlers never write.
"""
from __future__ import annotations

import json
import logging
from urllib.parse import quote

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404, HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import NoReverseMatch, reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from rest_framework.authtoken.models import Token

from dojo.authorization.authorization import user_has_configuration_permission, user_has_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.authorization.roles_permissions import Permissions
from dojo.engagement.queries import get_authorized_engagements
from dojo.jira.models import JIRA_Instance
from dojo.models import Development_Environment, Engagement
from dojo.pro.archived import live
from dojo.pro.connectors import downstream, egress, imports, jira_errors, jira_routing, services
from dojo.pro.connectors import external_tools as tool_registry
from dojo.pro.connectors.constants import (
    ADD_PERMISSION,
    CHANGE_PERMISSION,
    DELETE_PERMISSION,
    DOWNSTREAM_CHANGE_PERMISSION,
    JIRA_ERRORS_PER_PAGE,
    JIRA_PROJECT_KEY_MAX,
    MINIMUM_SEVERITY_CHOICES,
    OPERATION_STATUS_TAGS,
    RECORD_STATE_DESCRIPTIONS,
    RECORD_STATE_TAGS,
    VIEW_PERMISSION,
    DownstreamErrorType,
    Engine,
    OperationType,
    RecordState,
    RemapMode,
)
from dojo.pro.connectors.mcp import TOOLS, TOOLSETS, mcp_enabled, toolset_tools
from dojo.pro.connectors.models import DownstreamSettings, McpServiceSettings, UpstreamConnector, UpstreamRecord
from dojo.pro.connectors.queries import connector_operations, connector_records, connector_tiles
from dojo.pro.connectors.registry import catalog, get_spec
from dojo.pro.connectors.ui.forms import AddFindingsForm, AddRecordForm, RecordForm, UpstreamConnectorForm
from dojo.pro.mcp_oauth import metadata as mcp_oauth_metadata
from dojo.pro.mcp_oauth.ui.views import management_context as mcp_oauth_context
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types
from dojo.utils import add_breadcrumb

logger = logging.getLogger(__name__)

PAGE_SIZE = 25
NAME_LIST_LIMIT = 500


# --------------------------------------------------------------------------------------------------
# Upstream
# --------------------------------------------------------------------------------------------------

def _connector_or_404(cid) -> UpstreamConnector:
    return get_object_or_404(UpstreamConnector.objects.select_related("tool_configuration"), pk=cid)


def _editable_products(user):
    return live(get_authorized_products(Permissions.Product_Edit, user)).select_related("prod_type").order_by("name")


@require_GET
@user_is_configuration_authorized(VIEW_PERMISSION)
def upstream(request):
    from dojo.pro.ingestion.services import tile_anomalies  # noqa: PLC0415 -- the ingestion app reads this app's models

    tiles = connector_tiles()
    anomalies = tile_anomalies([tile.connector.id for tile in tiles])
    for tile in tiles:
        tile.ingestion_anomaly = anomalies.get(tile.connector.id)
    entries = catalog()
    can_add = user_has_configuration_permission(request.user, ADD_PERMISSION)
    add_breadcrumb(title=_("Upstream Connectors"), top_level=True, request=request)
    return render(request, "pro/connectors/upstream.html", {
        "tiles": tiles,
        "entries": entries,
        "entry_groups": [
            (_("Available in This Edition"), [e for e in entries if e.available]),
            (_("DefectDojo Pro Only"), [e for e in entries if not e.available]),
        ],
        "available_count": sum(1 for e in entries if e.available),
        "can_add": can_add,
        "can_change": user_has_configuration_permission(request.user, CHANGE_PERMISSION),
        "can_delete": user_has_configuration_permission(request.user, DELETE_PERMISSION),
    })


def _egress_note() -> dict | None:
    """The private hosts and networks this instance allows connectors to reach, for the note under Location URL."""
    try:
        policy = egress.EgressPolicy.from_settings()
    except egress.EgressConfigError as exc:
        return {"error": str(exc)}
    if not policy.host_entries and not policy.network_entries:
        return None
    return {"hosts": policy.host_entries, "networks": policy.network_entries}


def _connector_form_view(request, spec, connector=None):
    form = UpstreamConnectorForm(request.POST or None, spec=spec, connector=connector, user=request.user)
    if request.method == "POST" and form.is_valid():
        saved = services.save_connector(spec, form.cleaned_data, user=request.user, connector=connector)
        if connector is None:
            messages.success(request, _("Connector Configuration Created"))
        else:
            messages.success(request, _("Connector Configuration Updated"))
        return redirect("pro_connectors_upstream_records", cid=saved.id)
    title = (_("New %(tool)s Connector") % {"tool": spec.display_name} if connector is None
             else _("Edit %(tool)s Connector - %(label)s") % {"tool": spec.display_name, "label": connector.label})
    add_breadcrumb(title=_("Upstream Connectors"), url=reverse("pro_connectors_upstream"), top_level=True,
                   request=request)
    add_breadcrumb(title=_("New Upstream Connector") if connector is None else _("Edit Upstream Connector"),
                   request=request)
    return render(request, "pro/connectors/upstream_form.html", {
        "form": form, "spec": spec, "connector": connector, "title": title, "egress_note": _egress_note(),
    })


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(ADD_PERMISSION)
def upstream_new(request, key):
    spec = get_spec(key)
    if spec is None:
        raise Http404
    return _connector_form_view(request, spec)


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(CHANGE_PERMISSION)
def upstream_edit(request, cid):
    connector = _connector_or_404(cid)
    spec = get_spec(connector.connector_key)
    if spec is None:
        raise Http404
    return _connector_form_view(request, spec, connector)


@require_POST
@user_is_configuration_authorized(CHANGE_PERMISSION)
def upstream_apply_subtype_defaults(request, cid):
    connector = _connector_or_404(cid)
    try:
        changed = services.apply_subtype_defaults(connector)
    except services.ConnectorError:
        raise Http404
    messages.success(request, _("Per-scan-type settings applied to existing records (%(count)s changed).")
                     % {"count": changed})
    return redirect("pro_connectors_upstream_edit", cid=connector.id)


@require_POST
@user_is_configuration_authorized(DELETE_PERMISSION)
def upstream_delete(request, cid):
    connector = _connector_or_404(cid)
    services.delete_connector(connector)
    messages.success(request, _("Connector Configuration Deleted"))
    return redirect("pro_connectors_upstream")


@require_GET
@user_is_configuration_authorized(VIEW_PERMISSION)
def upstream_records(request, cid):
    connector = _connector_or_404(cid)
    spec = get_spec(connector.connector_key)
    view = "operations" if request.GET.get("view") == "operations" else "records"
    tile = connector_tiles([connector])[0]
    sync_tooltip = ""
    if spec:
        try:
            sync_tooltip = str(spec.sync_help) % {"tool": spec.display_name}
        except Exception:
            sync_tooltip = str(spec.sync_help)
    context = {
        "connector": connector, "spec": spec, "tile": tile, "view": view,
        "display_name": tile.display_name,
        "can_change": user_has_configuration_permission(request.user, CHANGE_PERMISSION),
        "state_tags": RECORD_STATE_TAGS, "state_descriptions": RECORD_STATE_DESCRIPTIONS,
        "operation_tags": OPERATION_STATUS_TAGS,
        "sync_tooltip": sync_tooltip,
    }
    if view == "operations":
        context["operations"] = Paginator(connector_operations(connector), PAGE_SIZE).get_page(request.GET.get("page"))
    else:
        search = (request.GET.get("q") or "").strip()[:200]
        selected_states = request.GET.getlist("state")
        search_qs = f"&q={quote(search)}" if search else ""
        state_qs = "".join(f"&state={quote(s)}" for s in selected_states)
        pager_extra = f"{search_qs}{state_qs}"
        products = _editable_products(request.user)
        mapped = Paginator(
            connector_records(connector, mapped=True, search=search, states=selected_states),
            PAGE_SIZE,
        ).get_page(request.GET.get("mapped_page"))
        unmapped = Paginator(
            connector_records(connector, mapped=False, search=search, states=selected_states),
            PAGE_SIZE,
        ).get_page(request.GET.get("unmapped_page"))
        severities = [s[0] for s in MINIMUM_SEVERITY_CHOICES]
        conn_sev = connector.minimum_severity or "Info"
        conn_idx = severities.index(conn_sev) if conn_sev in severities else 0
        allowed_severities = severities[conn_idx:]
        context.update({
            "search": search,
            "search_qs": search_qs,
            "selected_states": selected_states,
            "state_choices": RecordState.choices,
            "allowed_severities": allowed_severities,
            "pager_extra": pager_extra,
            "mapped": mapped,
            "mapped_rows": _record_rows(connector, mapped),
            "unmapped": unmapped,
            "unmapped_rows": _record_rows(connector, unmapped),
            "products": products,
            "engagements": _engagement_choices(products, [*mapped.object_list, *unmapped.object_list]),
            "add_form": AddRecordForm(spec=spec, products=products) if (spec and spec.engine == Engine.OSS_API) else None,
            "record_form": RecordForm(products=products, user=request.user),
        })
    add_breadcrumb(title=_("Upstream Connectors"), url=reverse("pro_connectors_upstream"), top_level=True,
                   request=request)
    add_breadcrumb(title=f"{tile.display_name} - {connector.label}", request=request)
    return render(request, "pro/connectors/upstream_records.html", context)


ENGAGEMENT_CHOICES_LIMIT = 1000


def _engagement_choices(products, records):
    """
    Active engagements of the editable assets, plus each listed record's own engagement even when it is closed or
    past the cap, so the dialog posts it back and a state-only edit does not move the record's tests.
    """
    choices = list(live(Engagement.objects.filter(product__in=products, active=True))
                   .select_related("product").order_by("product__name", "name")[:ENGAGEMENT_CHOICES_LIMIT])
    listed = {e.id for e in choices}
    current = {r.engagement_id for r in records if r.engagement_id and r.engagement_id not in listed}
    if current:
        choices += list(live(Engagement.objects.filter(id__in=current, product__in=products))
                        .select_related("product").order_by("product__name", "name"))
    return choices


def _record_rows(connector, page):
    """Each record of a page with the JSON the Edit Record dialog is filled from."""
    return [(record, json.dumps({
        "action": reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
        "vendor": record.display_name, "product": record.product_id or "",
        "engagement": record.engagement_id or "", "state": record.effective_state,
        "mapped": bool(record.product_id),
        "attributes": {k: v for k, v in (record.attributes or {}).items() if not k.startswith("_")},
    })) for record in page.object_list]


def _records_url(connector, view="records"):
    url = reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id})
    return f"{url}?view=operations" if view == "operations" else url


@require_POST
@user_is_configuration_authorized(CHANGE_PERMISSION)
def upstream_run(request, cid, operation):
    connector = _connector_or_404(cid)
    kind = {"sync": OperationType.SYNC, "discover": OperationType.DISCOVER}.get(operation)
    if kind is None:
        raise Http404
    noun = _("Sync") if kind == OperationType.SYNC else _("Discovery")
    try:
        services.request_operation(connector, kind, user=request.user)
    except services.ConnectorError as exc:
        messages.error(request, _("%(noun)s Unsuccessful: %(reason)s") % {"noun": noun, "reason": exc})
        return redirect(_records_url(connector))
    messages.success(request, _("%(noun)s Started: %(noun)s with %(tool)s started. This page shows the result on "
                                "the Operations view when it finishes.")
                     % {"noun": noun, "tool": connector.label})
    return redirect(_records_url(connector, "operations"))


@require_POST
@user_is_configuration_authorized(CHANGE_PERMISSION)
def upstream_record_add(request, cid):
    connector = _connector_or_404(cid)
    spec = get_spec(connector.connector_key)
    if spec is None or spec.engine in {Engine.FETCH, Engine.ASSETS}:
        raise Http404
    form = AddRecordForm(request.POST, spec=spec, products=_editable_products(request.user))
    if not form.is_valid():
        for field, errors in form.errors.items():
            label = form.fields[field].label if field in form.fields else ""
            messages.error(request, f"{label}: {' '.join(errors)}" if label else " ".join(errors))
        return redirect(_records_url(connector))
    data = form.cleaned_data
    try:
        new_record = services.add_record(
            connector,
            vendor_id=data["vendor_id"],
            vendor_key_2=data.get("vendor_key_2") or "",
            vendor_name=data.get("vendor_name") or "",
            product=data["product"],
            engagement=data.get("engagement"),
        )
        services.finalize(new_record, request.user)
    except services.ConnectorError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, _("Record Added: it is mapped to %(asset)s and syncs with the connector.")
                         % {"asset": data["product"].name})
    return redirect(_records_url(connector))


@require_POST
@user_is_configuration_authorized(CHANGE_PERMISSION)
def upstream_record_edit(request, cid, rid):
    connector = _connector_or_404(cid)
    record = get_object_or_404(UpstreamRecord.objects.select_related("product"), pk=rid, connector=connector)
    # A record mapped to an asset the user cannot edit is left alone
    if record.product_id and not user_has_permission(request.user, record.product, Permissions.Product_Edit):
        raise PermissionDenied
    form = RecordForm(request.POST, products=_editable_products(request.user), record=record, user=request.user)
    if not form.is_valid():
        for errors in form.errors.values():
            messages.error(request, " ".join(errors))
        return redirect(_records_url(connector))
    data = form.cleaned_data
    try:
        if data["state"] == RecordState.GOOD:
            created_asset = False
            mode = data.get("remap_findings") or RemapMode.MOVE
            old_product_id = record.product_id
            # One transaction: a remap that is refused (a sync is running, a mixed risk acceptance) must not
            # leave the asset it was about to map to behind
            with transaction.atomic():
                if data.get("asset_name"):
                    target_product = services.create_asset(
                        name=data["asset_name"],
                        organization=data["organization"],
                        user=request.user,
                        connector=connector,
                    )
                    created_asset = True
                else:
                    target_product = data["product"]
                services.remap_record(
                    record,
                    product=target_product,
                    mode=mode,
                    user=request.user,
                    engagement=data.get("engagement"),
                )
                services.finalize(record, request.user)
            if created_asset:
                messages.success(request, _("Asset Created: The asset was created and the record is now GOOD."))
            elif mode == RemapMode.START_FRESH and old_product_id and old_product_id != target_product.id:
                messages.success(request, _("Record Updated: The next sync imports a new set into %(asset)s.")
                                 % {"asset": target_product.name})
            else:
                messages.success(request, _("Record Updated"))
        else:
            services.set_record_state(record, data["state"], user=request.user)
            messages.success(request, _("Record Updated"))
    except services.ConnectorError as exc:
        messages.error(request, str(exc))
    else:
        for warning in getattr(form, "warnings", []):
            messages.warning(request, warning)
    return redirect(_records_url(connector))


@require_POST
@user_is_configuration_authorized(CHANGE_PERMISSION)
def upstream_record_subtype(request, cid, rid, subtype):
    connector = _connector_or_404(cid)
    record = get_object_or_404(UpstreamRecord.objects.select_related("product"), pk=rid, connector=connector)
    if not record.product_id or not user_has_permission(request.user, record.product, Permissions.Product_Edit):
        raise PermissionDenied

    try:
        spec = services.spec_for(connector)
    except services.ConnectorError:
        raise Http404
    valid_subtypes = {s.key: s for s in spec.effective_subtypes}
    if subtype not in valid_subtypes:
        raise Http404

    test_row, _created = record.tests.get_or_create(subtype=subtype)

    if "minimum_severity" in request.POST:
        min_sev = (request.POST.get("minimum_severity") or "").strip()
        if min_sev:
            severities = ["Info", "Low", "Medium", "High", "Critical"]
            conn_sev = connector.minimum_severity or "Info"
            conn_idx = severities.index(conn_sev) if conn_sev in severities else 0
            if min_sev not in severities or severities.index(min_sev) < conn_idx:
                messages.error(
                    request,
                    _("Minimum severity must be at or above the connector's setting (%(min)s).") % {"min": conn_sev},
                )
                return redirect(_records_url(connector))
            test_row.minimum_severity = min_sev
        else:
            test_row.minimum_severity = ""

    if "enabled" in request.POST:
        val = request.POST.get("enabled")
        if not (test_row.imported_at is not None and test_row.test_id is None):
            test_row.enabled = str(val).lower() in {"on", "true", "1"}
    elif "_submitted" in request.POST:
        if not (test_row.imported_at is not None and test_row.test_id is None):
            test_row.enabled = False

    test_row.save()
    messages.success(request, _("Scan Type Updated"))
    return redirect(_records_url(connector))


@require_POST
@user_is_configuration_authorized(CHANGE_PERMISSION)
def upstream_record_delete(request, cid, rid):
    connector = _connector_or_404(cid)
    record = get_object_or_404(UpstreamRecord.objects.select_related("product"), pk=rid, connector=connector)
    if record.product_id and not user_has_permission(request.user, record.product, Permissions.Product_Edit):
        raise PermissionDenied
    services.delete_record(record)
    messages.success(request, _("Record Deleted"))
    return redirect(_records_url(connector))


# --------------------------------------------------------------------------------------------------
# Downstream
# --------------------------------------------------------------------------------------------------

@require_GET
@user_is_configuration_authorized(downstream.VIEW_PERMISSION)
def downstream_view(request):
    add_breadcrumb(title=_("Downstream Connectors"), top_level=True, request=request)
    configured = downstream.configured_connectors(request.user)
    return render(request, "pro/connectors/downstream.html", {
        "configured": configured,
        "downstream_enabled": DownstreamSettings.load().enabled,
        "can_switch": user_has_configuration_permission(request.user, DOWNSTREAM_CHANGE_PERMISSION),
        "groups": downstream.catalog_groups(request.user),
        "available_count": downstream.catalog_size(),
    })


@require_GET
@user_is_configuration_authorized(downstream.VIEW_PERMISSION)
def downstream_jira_errors(request, iid, key):
    """
    The push errors of one OSS Jira instance and project key (Pro's "<mapping> Issue Tracker Mapping Errors"), only
    for the findings, finding groups and engagements the viewer may see; paginated, GET only, writes nothing.
    """
    instance = _instance_or_404(iid)
    # Only a key the viewer may see a Jira project for: a tampered or another asset's key answers 404
    if len(key) > JIRA_PROJECT_KEY_MAX or not jira_errors.authorized_projects(request.user, instance, key).exists():
        raise Http404
    rows = jira_errors.errors_for(instance, key, request.user)
    search = (request.GET.get("q") or "").strip()[:200]
    if search:
        rows = rows.filter(user_message__icontains=search)
    error_type = request.GET.get("error_type") or ""
    if error_type and error_type in DownstreamErrorType.values:
        rows = rows.filter(error_type=error_type)
    else:
        error_type = ""
    rows = rows.select_related("finding", "finding_group", "engagement__product").order_by("-timestamp", "-id")
    page = Paginator(rows, JIRA_ERRORS_PER_PAGE).get_page(request.GET.get("page"))
    label = instance.configuration_name or str(instance.id)
    add_breadcrumb(title=_("Downstream Connectors"), url=reverse("pro_connectors_downstream"), top_level=True,
                   request=request)
    add_breadcrumb(title=_("%(key)s Errors") % {"key": key}, request=request)
    extra = "".join(f"&{name}={quote(value)}" for name, value in (("q", search), ("error_type", error_type)) if value)
    return render(request, "pro/connectors/downstream_jira_errors.html", {
        "instance": instance, "instance_label": label, "project_key": key, "page": page, "search": search,
        "error_type": error_type, "extra": extra,
        "error_types": [(value, name) for value, name in DownstreamErrorType.choices if value],
    })


MAX_INSTANCE_ID = 2_147_483_647  # JIRA_Instance.id is a 32-bit AutoField


def _instance_id(raw) -> int | None:
    """A Jira instance id from the URL: ASCII digits only, in 1..MAX_INSTANCE_ID; anything else is None."""
    raw = str(raw)
    if not (raw.isascii() and raw.isdigit()) or len(raw) > len(str(MAX_INSTANCE_ID)):
        return None
    value = int(raw)
    return value if 1 <= value <= MAX_INSTANCE_ID else None


def _instance_or_404(raw) -> JIRA_Instance:
    """The Jira instance of a URL id; a malformed or out-of-range id is the same 404 as an unknown one."""
    iid = _instance_id(raw)
    if iid is None:
        raise Http404
    return get_object_or_404(JIRA_Instance, id=iid)


def _routing_crumbs(request, title, *, routing_url=""):
    add_breadcrumb(title=_("Downstream Connectors"), url=reverse("pro_connectors_downstream"), top_level=True,
                   request=request)
    if routing_url:
        add_breadcrumb(title=_("All Mappings & Assignments"), url=routing_url, request=request)
    add_breadcrumb(title=title, request=request)


@require_GET
@user_is_configuration_authorized(downstream.VIEW_PERMISSION)
def downstream_jira_routing(request):
    """
    Ticket Routing via Jira (Pro's "Ticket Routing: All Mappings & Assignments"): one row per OSS Jira instance and
    project key the viewer may see, and the Two-Way Sync card. Read-only; ``?instance=`` narrows it to one instance.
    """
    instance = None
    raw = request.GET.get("instance") or ""
    if raw:
        instance = _instance_or_404(raw)
    page = Paginator(jira_routing.mapping_rows(request.user, instance), jira_routing.ROWS_PER_PAGE).get_page(
        request.GET.get("page"))
    page.object_list = jira_routing.decorate(page.object_list, request.user)
    _routing_crumbs(request, _("All Mappings & Assignments"))
    return render(request, "pro/connectors/downstream_jira_routing.html", {
        "page": page, "instance": instance, "extra": f"&instance={instance.id}" if instance else "",
        "two_way": jira_routing.two_way_sync(request.user),
    })


@require_GET
@user_is_configuration_authorized(downstream.VIEW_PERMISSION)
def downstream_jira_mapping(request, iid, key):
    """
    One Jira instance and project key (Pro's "All Issue Tracker Assignments for <mapping>"): its assignments the viewer
    may see, with their stored settings, and the instance's settings. A key the viewer sees no assignment of answers
    404 exactly as an unknown one does.
    """
    instance = _instance_or_404(iid)
    if len(key) > JIRA_PROJECT_KEY_MAX:
        raise Http404
    rows = jira_routing.assignments(request.user, instance, key)
    page = Paginator(rows, jira_routing.ASSIGNMENTS_PER_PAGE).get_page(request.GET.get("page"))
    if not page.paginator.count:
        raise Http404
    page.object_list = jira_routing.assignment_rows(page.object_list, request.user)
    label = instance.configuration_name or str(instance.id)
    _routing_crumbs(request, key, routing_url=reverse("pro_connectors_downstream_jira_routing"))
    return render(request, "pro/connectors/downstream_jira_mapping.html", {
        "instance": instance, "instance_label": label, "instance_host": downstream.host_of(instance.url),
        "project_key": key, "page": page,
        "errors": jira_errors.errors_for(instance, key, request.user).count(),
        "errors_url": reverse("pro_connectors_downstream_jira_errors", args=[instance.id, key]),
        "instance_edit_url": jira_routing.instance_edit_url(request.user, instance),
    })


# --------------------------------------------------------------------------------------------------
# Add Findings
# --------------------------------------------------------------------------------------------------

def _add_findings_form(request):
    environment = Development_Environment.objects.filter(name="Development").first()
    if request.method == "POST":
        return AddFindingsForm(request.POST, request.FILES, environment=environment)
    return AddFindingsForm(environment=environment, initial={"minimum_severity": "Info"})


@login_required
@require_http_methods(["GET", "POST"])
def add_findings(request):
    form = _add_findings_form(request)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        target = imports.Target(
            organization_name=data["organization_name"].strip(), asset_name=data["asset_name"].strip(),
            engagement_name=data["engagement_name"].strip(),
            source_code_management_uri=data.get("source_code_management_uri") or None)
        options = {**data, "endpoints_to_add_list": form.endpoints_to_add_list}
        try:
            # Not in a transaction (the OSS importer dispatches tasks that must see committed rows); a failed
            # import removes the organization, asset or engagement it created itself
            result = imports.add_findings(request.user, target, scan_file=request.FILES.get("file"),
                                          scan_type=data["scan_type"], options=options)
        except imports.AddFindingsError as exc:
            form.add_error(None, str(exc))
        except Exception as exc:
            logger.exception("Add Findings: the import failed")
            form.add_error(None, _("The import failed: %(error)s") % {"error": exc})
        else:
            messages.success(request, _("Findings Imported: %(new)s new, %(closed)s closed. They are in the test "
                                        "%(test)s.") % {"new": result.new, "closed": result.closed,
                                                        "test": result.test})
            return redirect("view_test", result.test.id)
    organizations = list(live(get_authorized_product_types(Permissions.Product_Type_View))
                         .order_by("name").values_list("name", flat=True)[:NAME_LIST_LIMIT])
    add_breadcrumb(title=_("Add Findings"), top_level=True, request=request)
    return render(request, "pro/connectors/add_findings.html", {
        "form": form,
        "organizations": organizations,
        "upstream_url": reverse("pro_connectors_upstream"),
        "can_view_upstream": user_has_configuration_permission(request.user, VIEW_PERMISSION),
        "optional_fields": [form[name] for name in form.optional_field_names],
        "optional_open": bool(form.is_bound and any(form[name].errors or form[name].value()
                                                    for name in form.optional_field_names)),
    })


@login_required
@require_GET
def add_findings_options(request):
    """Names to pick from: the assets of an organization, or the engagements of an asset (authorized only)."""
    organization = (request.GET.get("organization") or "").strip()
    asset = (request.GET.get("asset") or "").strip()
    if asset:
        products = live(get_authorized_products(Permissions.Product_View, request.user)).filter(name=asset)
        names = (live(get_authorized_engagements(Permissions.Engagement_View)).filter(product__in=products)
                 .order_by("name").values_list("name", flat=True).distinct()[:NAME_LIST_LIMIT])
        return JsonResponse({"engagements": list(names)})
    if organization:
        names = (live(get_authorized_products(Permissions.Product_View, request.user))
                 .filter(prod_type__name=organization).order_by("name")
                 .values_list("name", flat=True)[:NAME_LIST_LIMIT])
        return JsonResponse({"assets": list(names)})
    return JsonResponse({"error": _("Pass organization or asset.")}, status=400)


# --------------------------------------------------------------------------------------------------
# External Tools
# --------------------------------------------------------------------------------------------------

def _optional_url(name):
    # api_v2_key is routed only while DD_API_TOKENS_ENABLED is on
    try:
        return reverse(name)
    except NoReverseMatch:
        return None


@login_required
@require_GET
def external_tools(request):
    """DefectDojo-maintained tools for this instance, from a static registry; no outbound request, no token shown."""
    return render(request, "pro/connectors/external_tools.html", {
        "tools": tool_registry.registered_tools(),
        # The page reads the setting itself: the api_v2_key route, once loaded, outlives an API_TOKENS_ENABLED change
        "api_key_url": _optional_url("api_v2_key") if settings.API_TOKENS_ENABLED else None,
        "api_docs_url": _optional_url("swagger-ui_oa3"),
        "placeholder_token": tool_registry.PLACEHOLDER_TOKEN,
        "placeholder_url": tool_registry.PLACEHOLDER_URL,
    })


# --------------------------------------------------------------------------------------------------
# MCP service
# --------------------------------------------------------------------------------------------------

MCP_TOOLSET_SWITCHES = ("tools", "write_tools")


def _mcp_toolset_switch(request, settings_row):
    """One toolset switch (``toolset`` + ``switch`` + ``value``); never touches the service's own ``enabled``."""
    toolset, switch = request.POST.get("toolset"), request.POST.get("switch")
    if toolset not in TOOLSETS or switch not in MCP_TOOLSET_SWITCHES:
        return HttpResponseBadRequest(_("Unknown toolset switch."))
    value = request.POST.get("value") == "true"
    setattr(settings_row, f"{toolset}_{switch}", value)
    settings_row.updated_by = request.user
    settings_row.save()
    label = TOOLSETS[toolset]
    if switch == "tools":
        message = _("%(toolset)s tools enabled") if value else _("%(toolset)s tools disabled")
    else:
        message = _("%(toolset)s write tools enabled") if value else _("%(toolset)s write tools disabled")
    messages.success(request, message % {"toolset": label})
    return redirect("pro_mcp_service")


def _mcp_toolsets(settings_row):
    tools = toolset_tools()
    return [{"key": key, "label": label, "tools": getattr(settings_row, f"{key}_tools"),
             "write_tools": getattr(settings_row, f"{key}_write_tools"),
             "read_names": [t.name for t in tools if t.toolset == key and not t.write],
             "write_names": [t.name for t in tools if t.toolset == key and t.write]}
            for key, label in TOOLSETS.items()]


@login_required
@require_http_methods(["GET", "POST"])
def mcp_service(request):
    if request.method == "POST":
        if not request.user.is_superuser:
            raise PermissionDenied
        settings_row = McpServiceSettings.objects.order_by("id").first() or McpServiceSettings()
        if "toolset" in request.POST:
            return _mcp_toolset_switch(request, settings_row)
        settings_row.enabled = request.POST.get("enabled") == "true"
        settings_row.updated_by = request.user
        settings_row.save()
        messages.success(request, _("MCP Service Enabled") if settings_row.enabled else _("MCP Service Disabled"))
        return redirect("pro_mcp_service")
    add_breadcrumb(title=_("DefectDojo MCP Service"), top_level=True, request=request)
    return render(request, "pro/connectors/mcp_service.html", {
        "enabled": mcp_enabled(),
        # The canonical address (SITE_URL + URL_PREFIX): the audience every MCP OAuth token is bound to
        "mcp_url": mcp_oauth_metadata.resource_url(),
        "mcp_api_url": mcp_oauth_metadata.endpoint("api/v2/mcp/"),
        "has_token": Token.objects.filter(user=request.user).exists(),
        "api_key_url": reverse("api_v2_key"),
        "tokens_enabled": bool(getattr(settings, "API_TOKENS_ENABLED", True)),
        "tools": TOOLS,
        "toolsets": _mcp_toolsets(McpServiceSettings.load()),
        "toolset_tools": [{"name": t.name, "description": t.description, "toolset": TOOLSETS[t.toolset],
                           "write": t.write} for t in toolset_tools()],
        "can_toggle": request.user.is_superuser,
        **mcp_oauth_context(request.user),
    })
