"""
The Change Plans pages (Pro's ``/ui/asset/hierarchy/plans`` and ``/plans/<id>``): server-rendered from ``plans``
(visible plans only, each diff redacted for the viewer, D3), under the hierarchy statement timeout. GET only: the
page script sends Run Plan, Discard, Undo, Re-run Dry Run, Review the Remaining and Import CSV to Pro's v2 endpoints
(session and CSRF), which hold every rule.
"""
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.http import Http404
from django.shortcuts import render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET

from dojo.labels import get_labels
from dojo.pro.explorer.constants import PAGE_SIZES
from dojo.pro.hierarchy import plans
from dojo.pro.hierarchy.models import PlanSource, PlanStatus
from dojo.pro.hierarchy.ui.views import DOCUMENTATION_URL, _int, bounded_page
from dojo.utils import add_breadcrumb

PLANS_DOCUMENTATION_URL = "https://docs.defectdojo.com/asset_modelling/pro_hierarchy/change_plans/"
# Rows each section of a plan page renders; the rest are counted and left to Export as CSV (Pro virtualises them).
MAX_SECTION_ROWS = 500
STATUS_TAGS = {PlanStatus.DRAFT: "dd-plan-status--blue", PlanStatus.APPLYING: "dd-plan-status--blue",
               PlanStatus.APPLIED: "dd-tag--ok",
               PlanStatus.FAILED: "dd-tag--danger", PlanStatus.STALE: "dd-tag--warn",
               PlanStatus.DISCARDED: "dd-tag--neutral"}
# What a plan changes, in Pro's order (the summary count line and the Run Plan confirmation).
EFFECTS = ("organizations_created", "assets_created", "assets_moved", "parent_links_removed", "parents_changed",
           "fields_changed", "assets_kept")


def effect_labels():
    return {"organizations_created": _("Organizations Created"), "assets_created": _("Assets Created"),
            "assets_moved": _("Assets Moved"), "parent_links_removed": _("Parent Links Removed"),
            "parents_changed": _("Parents Changed"), "fields_changed": _("Fields Changed"),
            "assets_kept": _("Assets Kept")}


def field_labels():
    labels = get_labels()
    return {"parent": _("Parent Asset"), "organization": str(labels.ORG_LABEL), "name": _("Name"),
            "description": _("Description"), "business_criticality": _("Business Criticality"),
            "user_records": _("User Records"), "revenue": _("Revenue"), "external_audience": _("External Audience"),
            "internet_accessible": _("Internet Accessible"), "prioritization_engine": _("Prioritization Engine"),
            "sla_configuration": _("SLA Configuration"), "lifecycle": _("Lifecycle"),
            "technical_contact": _("Technical Contact"), "team_manager": _("Team Manager"),
            "product_manager": str(labels.ASSET_MANAGER_LABEL), "tags": _("Tags"), "tags_add": _("Tags"),
            "tags_remove": _("Tags"), "move_children": _("Move Children Along")}


def change_count(summary):
    return sum(summary.get(key, 0) for key in EFFECTS if key != "assets_kept")


@login_required
@require_GET
@bounded_page
def plan_list(request):
    status = request.GET.get("status") or ""
    status = status if status in PlanStatus.values else ""
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0])
    page_size = page_size if page_size in PAGE_SIZES else PAGE_SIZES[0]
    rows = plans.visible_plans(request.user).select_related("created_by", "applied_by").order_by("-created_at", "-id")
    if request.user.is_superuser:  # the stored summary; everyone else's is counted from the redacted diff
        rows = rows.defer("ops", "diff", "result")
    if status:
        rows = rows.filter(status=status)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    summaries = plans.summaries_for(page.object_list, request.user)  # counted from what the viewer may see
    add_breadcrumb(title=_("Asset Hierarchy"), url=reverse("pro_asset_hierarchy"), top_level=True, request=request)
    add_breadcrumb(title=_("Change Plans"), top_level=False, request=request)
    return render(request, "pro/hierarchy/plans.html", {
        "rows": [{"plan": plan, "tag": STATUS_TAGS[plan.status], "changes": change_count(summary),
                  "errors": summary.get("errors", 0)}
                 for plan, summary in ((p, summaries[p.id]) for p in page.object_list)],
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "status": status,
        "statuses": PlanStatus.choices,
        "can_import": plans.can_create(request.user),
        "documentation_url": PLANS_DOCUMENTATION_URL,
        "plans_config": {
            "urls": {"create": reverse("pro_api_hierarchy_plans"), "plan": reverse("pro_hierarchy_plan", args=[0])},
            "i18n": {"importFailed": _("Import Failed"), "required": _("Value is required"),
                     "row": _("Row %(row)s: %(message)s"), "failed": _("The plan could not be created.")},
        },
    })


def _rows(entries):
    entries = list(entries)
    return {"rows": entries[:MAX_SECTION_ROWS], "count": len(entries), "more": max(0, len(entries) - MAX_SECTION_ROWS)}


def sections(diff):
    """The diff grouped as Pro's plan page shows it: one card per kind with a count."""
    fields = field_labels()
    changes = diff.get("changes", [])
    moved = [c for c in changes if c["field"] == "organization"]
    parents = [c for c in changes if c["field"] == "parent"]
    other = [{**c, "field_label": fields.get(c["field"], c["field"])} for c in changes
             if c["field"] not in {"organization", "parent"}]
    errors = [{**e, "field_label": fields.get(e["field"], e["field"])} for e in diff.get("errors", [])]
    warnings = [{**w, "field_label": fields.get(w["field"], w["field"])} for w in diff.get("warnings", [])]
    recalculation = diff.get("recalculation", {})
    return [section for section in (
        {"key": "organizations_created", "title": _("Organizations Created"), "icon": "fa-bag-shopping",
         **_rows(diff.get("organizations_created", []))},
        {"key": "assets_created", "title": _("Assets Created"), "icon": "fa-plus", **_rows(diff.get("assets_created", []))},
        {"key": "assets_moved", "title": _("Assets Moved"), "icon": "fa-right-left", **_rows(moved)},
        {"key": "parent_links_removed", "title": _("Parent Links Removed"), "icon": "fa-link-slash",
         **_rows(diff.get("parent_links_removed", []))},
        {"key": "parents_changed", "title": _("Parents Changed"), "icon": "fa-sitemap", **_rows(parents)},
        {"key": "fields_changed", "title": _("Fields Changed"), "icon": "fa-pencil", **_rows(other)},
        {"key": "warnings", "title": _("Warnings"), "icon": "fa-triangle-exclamation", **_rows(warnings)},
        {"key": "assets_kept", "title": _("Assets Kept"), "icon": "fa-box-archive", **_rows(diff.get("assets_kept", []))},
        {"key": "recalculation", "title": _("Recalculation"), "icon": "fa-calculator", "rows": [],
         "count": int(bool(recalculation.get("assets_reprioritized") or recalculation.get("sla_recalculated")
                           or recalculation.get("organizations"))),
         "recalculation": recalculation, "more": 0},
        {"key": "errors", "title": _("Errors"), "icon": "fa-circle-exclamation", **_rows(errors)},
    ) if section["count"]]


@login_required
@require_GET
@bounded_page
def plan_detail(request, plan_id):
    plan = plans.visible_plans(request.user).select_related("created_by", "applied_by").filter(pk=plan_id).first()
    if plan is None:
        raise Http404
    diff, result = plans.redact(plan, request.user)
    summary = diff.get("summary", {})
    labels = effect_labels()
    counts = [{"key": key, "label": labels[key], "count": summary.get(key, 0)} for key in EFFECTS
              if summary.get(key, 0)]
    can_edit = plans.can_create(request.user)
    advisor = plan.source == PlanSource.ADVISOR
    errors = summary.get("errors", 0)
    drift = result.get("drift", []) if plan.status == PlanStatus.STALE else []
    fields = field_labels()
    failed = plan.status == PlanStatus.FAILED
    menu = {
        "export": True,
        "undo": plan.status in {PlanStatus.APPLIED, PlanStatus.FAILED} and bool(result.get("applied_ops")),
        "rerun": plan.status == PlanStatus.STALE and can_edit and not advisor,
        "remaining": (failed and bool(result.get("not_applied_ops") or result.get("failed_ops")) and can_edit
                      and not advisor),
        "discard": plan.status in {PlanStatus.DRAFT, PlanStatus.STALE},
        "run": plan.status == PlanStatus.DRAFT and not errors and not advisor,
    }
    confirm = " ".join(filter(None, [_("Apply this plan? It makes these changes:"),
                                     ", ".join(f"{c['count']} {c['label']}" for c in counts)]))
    add_breadcrumb(title=_("Change Plans"), url=reverse("pro_hierarchy_plans"), top_level=True, request=request)
    add_breadcrumb(title=plan.name, top_level=False, request=request)
    return render(request, "pro/hierarchy/plan.html", {
        "plan": plan,
        "tag": STATUS_TAGS[plan.status],
        "counts": counts,
        "touches_hidden_assets": diff.get("touches_hidden_assets", False),
        "sections": sections(diff),
        "drift": [{**entry, "field_label": fields.get(entry.get("field"), entry.get("field") or entry["kind"])}
                  for entry in drift],
        "failure": {"error": result.get("error", ""), "applied": len(result.get("applied_ops", [])),
                    "failed": len(result.get("failed_ops", [])),
                    "not_applied": len(result.get("not_applied_ops", []))} if failed else None,
        "menu": menu,
        "has_menu": any(menu.values()),
        "documentation_url": PLANS_DOCUMENTATION_URL,
        "hierarchy_documentation_url": DOCUMENTATION_URL,
        "plan_config": {
            "id": plan.id,
            "status": plan.status,
            "urls": {"apply": reverse("pro_api_hierarchy_plan_apply", args=[plan.id]),
                     "discard": reverse("pro_api_hierarchy_plan_discard", args=[plan.id]),
                     "rebuild": reverse("pro_api_hierarchy_plan_rebuild", args=[plan.id]),
                     "undo": reverse("pro_api_hierarchy_plan_undo", args=[plan.id]),
                     "plan": reverse("pro_hierarchy_plan", args=[0])},
            "i18n": {"runTitle": _("Run Plan"), "runMessage": confirm, "discardTitle": _("Discard Plan"),
                     "discardMessage": _("Discard this plan? It can no longer be applied. Nothing it lists has been "
                                         "changed."),
                     "notApplied": _("Change Plan Not Applied"), "notDiscarded": _("Change Plan Not Discarded"),
                     "notUndone": _("Change Plan Not Undone"), "notRerun": _("Dry Run Not Re-run"),
                     "notReviewed": _("Remaining Changes Not Reviewed"),
                     "applyFailed": _("The change plan could not be applied.")},
        },
    })
