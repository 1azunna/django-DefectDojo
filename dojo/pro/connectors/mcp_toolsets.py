"""
The MCP toolsets: Asset Hierarchy, Reporting and Dashboards (PRO-FEATURE-MAP.md P7 7.1; ai-sensei.md "MCP toolsets").

Each toolset is off until a superuser turns it on from the MCP Service page (``McpServiceSettings``); ``mcp.Access``
decides what a caller may list and run. Every tool runs as the token's user and goes through the functions the UI goes
through, so it answers exactly what that user sees and may do there:

* reads: ``dojo.pro.hierarchy.queries`` / ``suggestions`` (every hierarchy read under the hierarchy statement
  timeout), ``dojo.pro.reporting.services`` / ``schedules``, ``dojo.pro.dashboards.services`` / ``widgets``;
* writes (``write=True``: also the toolset's write switch and the mcp:write scope): the UI's own service and its
  permission check, unchanged. ``mcp.run_tool`` audits every write call.

An id the user cannot see answers like a missing one ("does not exist or is not visible to you").
"""
from __future__ import annotations

import functools

from django.core.exceptions import PermissionDenied
from django.db.models import Count, Prefetch
from django.urls import reverse

from dojo.pro.connectors.mcp import (
    _ID,
    _PAGING,
    MAX_LIMIT,
    Tool,
    ToolError,
    _bounded_int,
    _choice,
    _int_arg,
    _iso,
    _limit,
    _offset,
    _text,
)
from dojo.pro.dashboards import services as dashboard_services
from dojo.pro.dashboards import widgets as dashboard_widgets
from dojo.pro.dashboards.constants import MAX_TITLE_LENGTH
from dojo.pro.dashboards.filtering import WidgetConfigError
from dojo.pro.hierarchy import queries as hierarchy_queries
from dojo.pro.hierarchy import services as hierarchy_services
from dojo.pro.hierarchy import suggestions as hierarchy_suggestions
from dojo.pro.hierarchy.api.suggestion_serializers import HierarchySuggestionListSerializer
from dojo.pro.reporting import schedules as report_schedules
from dojo.pro.reporting import services as report_services
from dojo.pro.reporting.constants import OutputFormat, ReportStatus, Variable
from dojo.pro.reporting.models import ReportTemplate, ReportTemplateBlock

MAX_TREE_ROOTS = 10
MAX_TREE_DEPTH = 5
MAX_TREE_PER_LEVEL = 25
MAX_ANCESTOR_LEVELS = 10
MAX_SUGGESTIONS = 25  # each row is presented for the viewer (suggestions.View), as the API list does
SHORT_TEXT = 1000
NAME_LENGTH = 200


ASSET, REPORT, TEMPLATE, DASHBOARD = "Asset", "Report", "Report template", "Dashboard"


def _not_visible(what, object_id):
    return ToolError(f"{what} {object_id} does not exist or is not visible to you.")


# --------------------------------------------------------------------------------------------------
# Asset Hierarchy
# --------------------------------------------------------------------------------------------------

def _timed(read):
    """A hierarchy read under the hierarchy statement timeout, as the hierarchy page and API run them."""
    @functools.wraps(read)
    def bounded(user, args, build_url):
        try:
            with hierarchy_queries.statement_timeout():
                return read(user, args, build_url)
        except hierarchy_queries.ReadTimeoutError:
            msg = "The hierarchy read took too long and was stopped. Ask for fewer levels or assets."
            raise ToolError(msg) from None
    return bounded


def _node(node, build_url) -> dict:
    permissions = node["permissions"]
    return {
        "id": node["id"], "name": node["name"], "url": build_url(node["url"]), "parent_id": node["parent_id"],
        "relationship": node["relationship"], "level": node["level"], "total_children": node["total_children"],
        "has_more_children": node["has_more_children"], "direct_findings": node["direct_findings_count"],
        "indirect_findings": node["indirect_findings_count"], "organization": permissions["organization_label"],
        "organization_id": permissions["organization"], "can_edit": permissions["has_edit_permission"],
    }


def _edges(edges) -> list[dict]:
    return [{"source_id": e["source_id"], "target_id": e["target_id"], "relationship": e["relationship_code"]}
            for e in edges]


@_timed
def _get_asset_tree(user, args, build_url):
    asset_ids = list(dict.fromkeys(args.get("asset_ids") or []))
    if not asset_ids or len(asset_ids) > MAX_TREE_ROOTS:
        msg = f"asset_ids must hold between 1 and {MAX_TREE_ROOTS} asset ids"
        raise ToolError(msg)
    result = hierarchy_queries.load_tree(user, asset_ids,
                                         depth=_bounded_int(args, "depth", 2, 1, MAX_TREE_DEPTH),
                                         per_level=_bounded_int(args, "per_level", 5, 1, MAX_TREE_PER_LEVEL))
    trees = [{"root": _node(tree["root"], build_url), "nodes": [_node(n, build_url) for n in tree["nodes"]],
              "edges": _edges(tree["edges"])} for tree in result["trees"]]
    shown = {tree["root"]["id"] for tree in trees}
    return {"trees": trees, "not_found": [i for i in asset_ids if i not in shown]}


@_timed
def _get_asset_ancestors(user, args, build_url):
    asset_id = _int_arg(args, "asset_id", required=True)
    levels = _bounded_int(args, "levels", 3, 1, MAX_ANCESTOR_LEVELS)
    result = hierarchy_queries.expand_up(user, asset_id, depth_up=levels, per_level=1)
    if result is None:
        raise _not_visible(ASSET, asset_id)
    tree = result["tree"]
    nodes = {node["id"]: node for node in (tree["root"], *tree["nodes"])}
    ancestors, current, seen = [], nodes[asset_id], {asset_id}
    while current["parent_id"] in nodes and current["parent_id"] not in seen:
        current = nodes[current["parent_id"]]
        seen.add(current["id"])
        ancestors.append(_node(current, build_url))
    return {"asset": _node(nodes[asset_id], build_url), "ancestors": ancestors,
            "has_more_above": bool(ancestors) and ancestors[-1]["parent_id"] is not None}


@_timed
def _get_asset_descendants(user, args, build_url):
    asset_id = _int_arg(args, "asset_id", required=True)
    result = hierarchy_queries.expand_down(user, asset_id, depth=_bounded_int(args, "depth", 1, 1, MAX_TREE_DEPTH),
                                           limit=_limit(args), offset=_offset(args))
    if result is None:
        raise _not_visible(ASSET, asset_id)
    return {"asset_id": asset_id, "total_children": result["total"], "has_more": result["has_more"],
            "nodes": [_node(n, build_url) for n in result["nodes"]], "edges": _edges(result["edges"])}


@_timed
def _get_asset_rollup(user, args, build_url):
    asset_id = _int_arg(args, "asset_id", required=True)
    stats = hierarchy_queries.node_stats(user, asset_id)
    if stats is None:
        raise _not_visible(ASSET, asset_id)
    return {"asset_id": asset_id, **{key: value for key, value in stats.items() if key != "node_id"}}


@_timed
def _list_hierarchy_suggestions(user, args, build_url):
    if not hierarchy_suggestions.can_use(user):
        msg = "You need permission to edit an organization to use hierarchy suggestions."
        raise ToolError(msg)
    tab = _choice(args, "status", tuple(hierarchy_suggestions.TABS)) or "open"
    view = hierarchy_suggestions.View(user)
    rows = hierarchy_suggestions.listed(user, tab=tab, check=(args.get("check") or "").strip() or None, view=view)
    total = rows.count()
    offset, limit = _offset(args), _bounded_int(args, "limit", 10, 1, MAX_SUGGESTIONS)
    page = HierarchySuggestionListSerializer(rows[offset:offset + limit], many=True, context={"view": view}).data
    return {"count": total, "results": [
        {"id": row["id"], "check": row["check"], "kind": row["kind"], "status": row["status"],
         "scope_type": row["scope_type"], "scope_id": row["scope_id"], "title": row["fallback_title"],
         "rationale": _text(row["fallback_rationale"], SHORT_TEXT), "assets_affected": row["assets_affected"],
         "confidence": row["confidence"], "informational": row["informational"], "previewable": row["previewable"],
         "last_seen_at": row["last_seen_at"]} for row in page]}


def _set_asset_parent(user, args, build_url):
    """The hierarchy page's ``change`` view (op set_parent): the same lookup, then ``services.set_parent``."""
    asset_id = _int_arg(args, "asset_id", required=True)
    parent_id = _int_arg(args, "parent_id")
    wanted = [asset_id] if parent_id is None else [asset_id, parent_id]
    found = {p.id: p for p in hierarchy_queries.viewable_products(user).filter(id__in=wanted)}
    for object_id in wanted:
        if object_id not in found:
            raise _not_visible(ASSET, object_id)
    try:
        link = hierarchy_services.set_parent(found[asset_id], found.get(parent_id), user=user)
    except hierarchy_services.HierarchyError as error:
        raise ToolError(str(error.detail)) from None
    return {"asset_id": asset_id, "parent_id": link.source_id if link else None,
            "url": build_url(reverse("view_product", args=[asset_id]))}


# --------------------------------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------------------------------

def _list_report_templates(user, args, build_url):
    templates = ReportTemplate.objects.annotate(block_count=Count("template_blocks")).prefetch_related(
        Prefetch("template_blocks", queryset=ReportTemplateBlock.objects.select_related("block")))
    if name := (args.get("name_contains") or "").strip():
        templates = templates.filter(name__icontains=name)
    total = templates.count()
    offset, limit = _offset(args), _limit(args)
    results = []
    for template in templates.order_by("name", "id")[offset:offset + limit]:
        blocks = [link.block for link in template.template_blocks.all()]
        variable = report_services.scope_variable(report_services.template_variables(blocks))
        results.append({"id": template.id, "name": template.name, "description": _text(template.description, SHORT_TEXT),
                        "blocks": template.block_count, "scope": variable or None,
                        "url": build_url(reverse("pro_reporting_template_generate", args=[template.id]))})
    return {"count": total, "results": results}


def _list_report_schedules(user, args, build_url):
    schedules = report_schedules.visible_schedules(user)
    total = schedules.count()
    offset, limit = _offset(args), _limit(args)
    return {"count": total, "results": [
        {"id": s.id, "name": s.display_name, "template_id": s.template_id, "template": s.template.name,
         "file_format": s.file_format, "scope_type": s.scope_type or None, "scope_label": s.scope_label or None,
         "cadence": report_schedules.readable(s.trigger_expression, s.timezone), "timezone": s.timezone,
         "enabled": s.enabled, "next_run": _iso(s.next_run), "last_run": _iso(s.last_run),
         "last_run_status": s.last_run_status, "recipients": len(s.recipients or []),
         "url": build_url(reverse("pro_reporting_schedule_edit", args=[s.id]))}
        for s in schedules.order_by("-id")[offset:offset + limit]]}


def _report_row(report, build_url) -> dict:
    done = report.status == ReportStatus.COMPLETED and bool(report.file)
    return {
        "id": report.id, "name": report.name, "template_name": report.template_name,
        "scope_type": report.scope_type or None, "scope_label": report.scope_label or None, "status": report.status,
        "file_format": report.file_format,
        "requested_by": report.requested_by.username if report.requested_by_id else None,
        "requested_at": _iso(report.requested_at), "completed_at": _iso(report.completed_at),
        "file_size": report.file_size,
        "download_url": build_url(reverse("pro_reporting_generated_download", args=[report.id])) if done else None,
    }


def _list_generated_reports(user, args, build_url):
    reports = report_services.visible_reports(user)
    if status := _choice(args, "status", ReportStatus.values):
        reports = reports.filter(status=status)
    if file_format := _choice(args, "file_format", OutputFormat.values):
        reports = reports.filter(file_format=file_format)
    total = reports.count()
    offset, limit = _offset(args), _limit(args)
    return {"count": total, "results": [_report_row(r, build_url) for r in reports.order_by("-id")[offset:offset + limit]]}


def _get_generated_report(user, args, build_url):
    report_id = _int_arg(args, "report_id", required=True)
    report = report_services.visible_reports(user).filter(pk=report_id).first()
    if report is None:
        raise _not_visible(REPORT, report_id)
    return {**_report_row(report, build_url), "template_id": report.template_id, "scope_id": report.scope_id,
            "started_at": _iso(report.started_at), "error_message": _text(report.error_message) or None}


def _generate_report(user, args, build_url):
    """The Generate Report dialog (``template_generate``): the scope is resolved for the user, then queued."""
    template_id = _int_arg(args, "template_id", required=True)
    file_format = _choice(args, "file_format", OutputFormat.values) or OutputFormat.HTML
    template = ReportTemplate.objects.select_related("theme").filter(pk=template_id).first()
    if template is None:
        raise _not_visible(TEMPLATE, template_id)
    variable = report_services.scope_variable(report_services.template_variables(report_services.template_blocks(template)))
    scope = report_services.Scope()
    if variable:
        label = Variable(variable).label
        scope_id = _int_arg(args, "scope_id")
        if scope_id is None:
            msg = f"This template reports on one {label.lower()}: pass its id as scope_id."
            raise ToolError(msg)
        try:
            scope = report_services.resolve_scope(user, variable, scope_id)
        except report_services.ScopeArchivedError as error:
            raise ToolError(str(error)) from None
        except PermissionDenied:
            raise _not_visible(label, scope_id) from None
    name = (args.get("name") or "").strip() or template.name
    report = report_services.request_report(template=template, user=user, file_format=file_format, scope=scope,
                                            name=name)
    return _report_row(report, build_url)


# --------------------------------------------------------------------------------------------------
# Dashboards
# --------------------------------------------------------------------------------------------------

DASHBOARD_KINDS = ("own", "shared", "catalog")


def _dashboard_row(layout, user, default_id, build_url) -> dict:
    kind = "catalog" if layout.is_catalog else "own" if layout.owner_id == user.id else "shared"
    return {
        "id": layout.id, "name": layout.name, "description": _text(layout.description, SHORT_TEXT),
        "category": layout.category or None, "kind": kind, "is_shared": layout.is_shared,
        "owner": (layout.owner.get_full_name() or layout.owner.username) if kind == "shared" else None,
        "widgets": len(layout.widgets or []), "is_default": layout.id == default_id,
        "url": build_url(reverse("pro_dashboard", args=[layout.id])),
    }


def _default_id(user):
    preference = dashboard_services.preference_for(user)
    return preference.default_layout_id if preference else None


def _visible_layout(user, args):
    layout_id = _int_arg(args, "dashboard_id", required=True)
    layout = dashboard_services.get_visible_layout(user, layout_id)
    if layout is None:
        raise _not_visible(DASHBOARD, layout_id)
    return layout


def _list_dashboards(user, args, build_url):
    layouts = dashboard_services.visible_layouts(user).select_related("owner")
    kind = _choice(args, "kind", DASHBOARD_KINDS)
    if kind == "own":
        layouts = layouts.filter(owner=user, is_catalog=False)
    elif kind == "shared":
        layouts = layouts.filter(is_shared=True, is_catalog=False).exclude(owner=user)
    elif kind == "catalog":
        layouts = layouts.filter(is_catalog=True)
    if name := (args.get("name_contains") or "").strip():
        layouts = layouts.filter(name__icontains=name)
    total = layouts.count()
    offset, limit = _offset(args), _limit(args)
    default_id = _default_id(user)
    return {"count": total, "results": [_dashboard_row(layout, user, default_id, build_url)
                                        for layout in layouts.order_by("name", "id")[offset:offset + limit]]}


def _get_dashboard(user, args, build_url):
    layout = _visible_layout(user, args)
    return {**_dashboard_row(layout, user, _default_id(user), build_url),
            "can_manage": layout.can_manage(user) and not dashboard_services.customization_locked(user),
            "widgets": [{"id": w.get("id"), "type": w.get("type"), "title": w.get("title") or None}
                        for w in layout.widgets or [] if isinstance(w, dict)]}


def _get_widget_data(user, args, build_url):
    """The widget data endpoint (``widget_data_view``): a stored widget of a visible layout, computed for the user."""
    layout = _visible_layout(user, args)
    widget_id = args.get("widget_id") or ""
    widget = next((w for w in layout.widgets or [] if isinstance(w, dict) and w.get("id") == widget_id), None)
    if widget is None:
        msg = f"Widget {widget_id} is not on dashboard {layout.id}."
        raise ToolError(msg)
    try:
        data = dashboard_widgets.widget_data(widget, user)
    except WidgetConfigError as error:
        raise ToolError(str(error)) from None
    return {"dashboard_id": layout.id, "widget_id": widget_id, "title": widget.get("title") or None, **data}


def _check_customization(user):
    """Layout customization restricted to administrators (P5 5.1): refused as the dashboard views refuse it."""
    if dashboard_services.customization_locked(user):
        from dojo.pro.shell.defaults import RESTRICTED_MESSAGE  # noqa: PLC0415 -- lazy import, avoids circular dependency
        raise ToolError(str(RESTRICTED_MESSAGE))


def _layout_change(change):
    """A dashboard write: refused while customization is restricted; a LayoutError is a tool error."""
    @functools.wraps(change)
    def checked(user, args, build_url):
        _check_customization(user)
        try:
            layout = change(user, args)
        except dashboard_services.LayoutError as error:
            raise ToolError(str(error)) from None
        return _dashboard_row(layout, user, _default_id(user), build_url)
    return checked


@_layout_change
def _create_dashboard(user, args):
    return dashboard_services.create_layout(user, args.get("name"))


@_layout_change
def _copy_dashboard(user, args):
    return dashboard_services.clone_layout(user, _visible_layout(user, args), name=(args.get("name") or "").strip() or None)


@_layout_change
def _rename_dashboard(user, args):
    layout = _visible_layout(user, args)
    if not layout.can_manage(user):
        msg = f"Only the owner of dashboard {layout.id} can rename it."
        raise ToolError(msg)
    return dashboard_services.rename_layout(layout, args.get("name"))


# --------------------------------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------------------------------

def _string(max_length, **extra):
    return {"type": "string", "maxLength": max_length, **extra}


_SEARCH = _string(NAME_LENGTH)
_ASSET = {"asset_id": _ID}

TOOLSET_TOOLS: tuple[Tool, ...] = (
    # Asset Hierarchy
    Tool("get_asset_tree", "Get asset trees",
         "The hierarchy below each of up to 10 assets visible to you, over every link type (parent, contains, derived "
         "from, deploys to): nodes with their direct and indirect active finding counts, and the edges between them. "
         "Assets you cannot view are left out, with everything reached only through them.",
         {"type": "object", "properties": {
             "asset_ids": {"type": "array", "items": _ID, "minItems": 1, "maxItems": MAX_TREE_ROOTS},
             "depth": {"type": "integer", "minimum": 1, "maximum": MAX_TREE_DEPTH, "default": 2},
             "per_level": {"type": "integer", "minimum": 1, "maximum": MAX_TREE_PER_LEVEL, "default": 5}},
          "required": ["asset_ids"]},
         _get_asset_tree, toolset="hierarchy"),
    Tool("get_asset_ancestors", "Get asset ancestors",
         "The visible parents above one asset, nearest first, up to levels levels.",
         {"type": "object", "properties": {
             **_ASSET, "levels": {"type": "integer", "minimum": 1, "maximum": MAX_ANCESTOR_LEVELS, "default": 3}},
          "required": ["asset_id"]},
         _get_asset_ancestors, toolset="hierarchy"),
    Tool("get_asset_descendants", "Get asset descendants",
         "One page of an asset's visible children (and depth - 1 levels below them), sorted by name, with the total "
         "number of children.",
         {"type": "object", "properties": {
             **_ASSET, "depth": {"type": "integer", "minimum": 1, "maximum": MAX_TREE_DEPTH, "default": 1}, **_PAGING},
          "required": ["asset_id"]},
         _get_asset_descendants, toolset="hierarchy"),
    Tool("get_asset_rollup", "Get an asset roll-up",
         "Active findings by severity on one asset (direct) and on its visible descendants over parent and contains "
         "links (indirect, each finding once), and its number of visible descendants over parent links.",
         {"type": "object", "properties": dict(_ASSET), "required": ["asset_id"]},
         _get_asset_rollup, toolset="hierarchy"),
    Tool("list_hierarchy_suggestions", "List hierarchy suggestions",
         "Hierarchy Advisor suggestions you can act on (superusers and organization editors only), counted over the "
         "assets you can view.",
         {"type": "object", "properties": {
             "status": {"type": "string", "enum": list(hierarchy_suggestions.TABS), "default": "open"},
             "check": _string(64),
             "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SUGGESTIONS, "default": 10},
             "offset": _PAGING["offset"]}},
         _list_hierarchy_suggestions, toolset="hierarchy"),
    Tool("set_asset_parent", "Set an asset's parent",
         "Nest an asset under a new parent in the same organization, replacing its current parent, or detach it with "
         "parent_id null (its own children stay under it). Needs edit permission on the asset, the new parent and the "
         "current parent, as on the Asset Hierarchy page.",
         {"type": "object", "properties": {**_ASSET, "parent_id": {**_ID, "type": ["integer", "null"]}},
          "required": ["asset_id", "parent_id"]},
         _set_asset_parent, toolset="hierarchy", write=True),
    # Reporting
    Tool("list_report_templates", "List report templates",
         "Report templates, with their number of blocks and the kind of object (scope) a report from them is "
         "generated for, or null.",
         {"type": "object", "properties": {"name_contains": _SEARCH, **_PAGING}},
         _list_report_templates, toolset="reporting"),
    Tool("list_report_schedules", "List report schedules",
         "Report schedules you own or manage, newest first, with their cadence, next and last run.",
         {"type": "object", "properties": dict(_PAGING)},
         _list_report_schedules, toolset="reporting"),
    Tool("list_generated_reports", "List generated reports",
         "Reports you requested (every report for a superuser), newest first, with their status and, once completed, "
         "the download link.",
         {"type": "object", "properties": {
             "status": {"type": "string", "enum": list(ReportStatus.values)},
             "file_format": {"type": "string", "enum": list(OutputFormat.values)}, **_PAGING}},
         _list_generated_reports, toolset="reporting"),
    Tool("get_generated_report", "Get a generated report",
         "One report you can see: its status, timing, scope and error message.",
         {"type": "object", "properties": {"report_id": _ID}, "required": ["report_id"]},
         _get_generated_report, toolset="reporting"),
    Tool("generate_report", "Generate a report",
         "Queue a report from a template. A template with a scope (see list_report_templates) needs scope_id, the id "
         "of an organization, asset, engagement or test you can view. Every block reads only your data. Poll "
         "get_generated_report for the result.",
         {"type": "object", "properties": {
             "template_id": _ID, "scope_id": _ID,
             "file_format": {"type": "string", "enum": list(OutputFormat.values), "default": OutputFormat.HTML.value},
             "name": _string(NAME_LENGTH)},
          "required": ["template_id"]},
         _generate_report, toolset="reporting", write=True),
    # Dashboards
    Tool("list_dashboards", "List dashboards",
         "Dashboards you can open: your own, those others shared, and the catalog templates.",
         {"type": "object", "properties": {
             "kind": {"type": "string", "enum": list(DASHBOARD_KINDS)}, "name_contains": _SEARCH, **_PAGING}},
         _list_dashboards, toolset="dashboards"),
    Tool("get_dashboard", "Get a dashboard",
         "One dashboard you can open, with its widgets (id, type, title).",
         {"type": "object", "properties": {"dashboard_id": _ID}, "required": ["dashboard_id"]},
         _get_dashboard, toolset="dashboards"),
    Tool("get_widget_data", "Get widget data",
         "The data of one widget of a dashboard you can open, computed from what you can see (as the dashboard shows "
         "it to you).",
         {"type": "object", "properties": {"dashboard_id": _ID, "widget_id": _string(64)},
          "required": ["dashboard_id", "widget_id"]},
         _get_widget_data, toolset="dashboards"),
    Tool("create_dashboard", "Create a dashboard",
         "A new, empty personal dashboard.",
         {"type": "object", "properties": {"name": _string(MAX_TITLE_LENGTH)}, "required": ["name"]},
         _create_dashboard, toolset="dashboards", write=True),
    Tool("copy_dashboard", "Copy a dashboard",
         "A personal copy of a dashboard you can open (a catalog template, a shared or your own dashboard).",
         {"type": "object", "properties": {"dashboard_id": _ID, "name": _string(MAX_TITLE_LENGTH)},
          "required": ["dashboard_id"]},
         _copy_dashboard, toolset="dashboards", write=True),
    Tool("rename_dashboard", "Rename a dashboard",
         "Rename one of your own dashboards.",
         {"type": "object", "properties": {"dashboard_id": _ID, "name": _string(MAX_TITLE_LENGTH)},
          "required": ["dashboard_id", "name"]},
         _rename_dashboard, toolset="dashboards", write=True),
)
assert len({tool.name for tool in TOOLSET_TOOLS}) == len(TOOLSET_TOOLS)  # noqa: S101 -- import-time consistency check
assert MAX_LIMIT >= MAX_SUGGESTIONS  # noqa: S101 -- import-time consistency check
