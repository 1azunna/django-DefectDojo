"""
Settings > Finding Workflow > Matching Configuration (Pro's page: one row per tool with its Grouping, Same Tool, Cross
Tool and Reimport matching, the Rehash Progress card, and an editor in the right-hand drawer).

Reading the page needs the configuration permission that stands for Pro's matching configuration view; every change is
superuser-only. Review Impact is a compute-only POST that renders the editor with its counts and a signed
acknowledgement; Save accepts only that acknowledgement, once. The editor is a fragment for DDPro.drawer (htmx swaps it
in place) and, without JavaScript, a card on the page. CSRF applies to every POST.
"""
import secrets

from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import urlencode
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_POST

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.pro.workflow import matching
from dojo.pro.workflow.models import RehashRun

PERM_VIEW = "pro_workflow.view_matchingoverride"
ALGORITHM_LABELS = {
    "hash_code": _("Hash Code"),
    "unique_id_from_tool": _("Unique ID From Tool"),
    "unique_id_from_tool_or_hash_code": _("Unique ID or Hash Code"),
    "legacy": _("Legacy"),
}
FIELD_LABELS = {
    "title": _("Title"),
    "cwe": _("CWE"),
    "cwes": _("CWEs"),
    "vulnerability_ids": _("Vulnerability IDs"),
    "line": _("Line Number"),
    "file_path": _("File Path"),
    "payload": _("Payload"),
    "component_name": _("Component Name"),
    "component_version": _("Component Version"),
    "description": _("Description"),
    "endpoints": _("Endpoints"),
    "unique_id_from_tool": _("Unique ID From Tool"),
    "severity": _("Severity"),
    "vuln_id_from_tool": _("Vulnerability ID From Tool"),
    "mitigation": _("Mitigation"),
}
CROSS_TOOL_REASON = _("Cross-tool matching is not configured on this instance.")
UNAVAILABLE_REASON = _("Not configurable on this instance; the parser's own grouping stands.")
REIMPORT_REASON = _("Not configurable on this instance: reimport uses DefectDojo's algorithm for the tool and matches on "
                    "the same stored hash, so it follows the Same Tool hash fields.")
LEGACY_REASON = _("DefectDojo has no per-tool hash fields for this tool, so it hashes title, CWE, line, file path and "
                  "description (the legacy hash).")


def _require_view(request):
    if not user_has_configuration_permission(request.user, PERM_VIEW):
        raise PermissionDenied


def _require_edit(request):
    if not (request.user.is_authenticated and request.user.is_superuser):
        raise PermissionDenied


def _htmx(request):
    """A request for the editor fragment: htmx's swaps, and DDPro.drawer's own fetch (X-Requested-With)."""
    return request.headers.get("HX-Request") == "true" or request.headers.get("X-Requested-With") == "XMLHttpRequest"


def _page_url(tool=None):
    url = reverse("pro_matching_configuration")
    return f"{url}?{urlencode({'tool': tool})}" if tool else url


def _labels(fields):
    return [{"value": name, "label": FIELD_LABELS.get(name, name)} for name in fields or []]


def _tool(request, source):
    tool = (source.get("tool") or "").strip()
    if tool not in set(matching.tool_names()):
        return None
    return tool


def _editor(request, tool, *, chosen=None, review=None, error=""):
    """The editor's context: the tool's current and default configuration, and what the user chose and reviewed."""
    row = next(r for r in matching.rows() if r.name == tool)
    selected = row.fields if chosen is None else chosen
    options = [{"value": name, "label": FIELD_LABELS.get(name, name), "selected": name in (selected or [])}
               for name in matching.allowed_fields()]
    return {
        "tool": tool,
        "row": row,
        "algorithm_label": ALGORITHM_LABELS.get(row.algorithm, row.algorithm),
        "current_fields": _labels(row.fields),
        "default_fields": _labels(row.default),
        "field_options": options,
        "chosen": selected or [],
        "review": review,
        "error": error,
        "can_edit": request.user.is_superuser,
        "htmx": _htmx(request),
        # A fresh id per render: htmx settles an element whose id matches the swapped-out one by putting its old
        # attributes back for a moment, which would undo the Pro select's enhancement of the new <select>.
        "uid": secrets.token_hex(4),
    }


def _render_editor(request, editor, status=200):
    if _htmx(request):
        # htmx swaps only 2xx responses, and a refused review or save is shown in the drawer like any other.
        return render(request, "pro/workflow/_matching_tool.html", editor)
    return _render_page(request, editor=editor, status=status)


def _render_page(request, editor=None, status=200):
    rows = matching.rows()
    for row in rows:
        row.algorithm_label = ALGORITHM_LABELS.get(row.algorithm, row.algorithm)
    runs = matching.progress_rows()
    context = {
        "rows": rows,
        "tool_count": len(rows),
        "changed_count": sum(1 for row in rows if row.customized),
        "runs": [{"run": run, "resumable": matching.resumable(run),
                  "percent": int(100 * run.batches_done / run.batches_total) if run.batches_total else (
                      100 if run.status == "completed" else 0)} for run in runs],
        "can_edit": request.user.is_superuser,
        "editor": editor,
        "cross_tool_reason": CROSS_TOOL_REASON,
        "unavailable_reason": UNAVAILABLE_REASON,
        "reimport_reason": REIMPORT_REASON,
        "legacy_reason": LEGACY_REASON,
    }
    return render(request, "pro/workflow/matching_configuration.html", context, status=status)


def _chosen(request):
    return [name for name in request.POST.getlist("hash_fields") if name]


# --------------------------------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------------------------------

@require_GET
def configuration(request):
    _require_view(request)
    tool = _tool(request, request.GET)
    return _render_page(request, editor=_editor(request, tool) if tool else None)


@require_GET
def tool_editor(request):
    """The editor of one tool (the drawer's fragment; read-only for viewers who are not superusers)."""
    _require_view(request)
    tool = _tool(request, request.GET)
    if tool is None:
        return HttpResponse(status=404)
    return _render_editor(request, _editor(request, tool))


@require_POST
def review(request):
    """Review Impact: counts, warnings and the acknowledgement Save needs; nothing is written."""
    _require_edit(request)
    tool = _tool(request, request.POST)
    if tool is None:
        return HttpResponse(status=404)
    reset = request.POST.get("reset") == "1"
    chosen = _chosen(request)
    try:
        result = matching.review(request.user, tool, chosen, reset=reset)
    except ValidationError as error:
        return _render_editor(request, _editor(request, tool, chosen=chosen, error=" ".join(error.messages)), 400)
    shown = (result.fields if result.fields is not None else matching.default_fields(tool)) if reset else chosen
    return _render_editor(request, _editor(request, tool, chosen=shown, review=result))


@require_POST
def save(request):
    _require_edit(request)
    tool = _tool(request, request.POST)
    if tool is None:
        return HttpResponse(status=404)
    reset = request.POST.get("reset") == "1"
    chosen = _chosen(request)
    try:
        run = matching.save(request.user, tool, chosen, request.POST.get("acknowledgement"), reset=reset)
    except matching.AckError:
        error = _("Matching Configuration Not Updated: this change needs the acknowledgment from its own review. "
                  "Review it again.")
        return _render_editor(request, _editor(request, tool, chosen=chosen, error=error), 400)
    except ValidationError as error:
        return _render_editor(request, _editor(request, tool, chosen=chosen, error=" ".join(error.messages)), 400)
    messages.success(request, _(
        "Matching Configuration Updated: %(tool)s now hashes on %(fields)s. Its existing findings are being re-hashed "
        "in the background (%(batches)s batches); matching for this tool is inconsistent until that finishes.") % {
        "tool": tool, "fields": ", ".join(FIELD_LABELS.get(n, n) for n in (matching.effective_fields(tool) or [])),
        "batches": f"{run.batches_total:,}"})
    if _htmx(request):
        response = HttpResponse()
        response["HX-Redirect"] = _page_url()
        return response
    return redirect(_page_url())


@require_POST
def resume(request, run_id):
    _require_edit(request)
    run = get_object_or_404(RehashRun, pk=run_id)
    try:
        matching.resume(run)
    except ValidationError as error:
        messages.error(request, _("Rehash Not Resumed: %(reason)s") % {"reason": " ".join(error.messages)})
    else:
        messages.success(request, _("Rehash Resumed: %(tool)s continues from batch %(batch)s.") % {
            "tool": run.scan_type, "batch": f"{run.batches_done:,}"})
    return redirect(_page_url())
