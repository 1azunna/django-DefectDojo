"""
Advisor > Hierarchy pages (Pro's ``/ui/advisor/hierarchy``): the suggestion list with the two measures and Check Now,
one suggestion's review, and the settings (superusers). Server-rendered from ``suggestions`` (visible suggestions
only; members and rows only of assets the viewer can see) under the hierarchy statement timeout. Pro's page is behind
a flag that is off on the demo, so this layout follows Pro's docs and API, not a page seen on the demo (Q2). The page
script sends Check Now, Dismiss, Snooze, Restore, Preview, Apply and Undo to Pro's v2 endpoints, which hold every rule.
"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy, ngettext
from django.views.decorators.http import require_GET, require_http_methods

from dojo.pro.explorer.constants import PAGE_SIZES
from dojo.pro.hierarchy import checks, edges, plans, suggestions
from dojo.pro.hierarchy.api.suggestion_views import NOT_BUILT
from dojo.pro.hierarchy.models import Confidence, DismissReason, LabelVerdict, SuggestionStatus
from dojo.pro.hierarchy.ui.views import _int, bounded_page
from dojo.utils import add_breadcrumb

DOCUMENTATION_URL = "https://docs.defectdojo.com/asset_modelling/pro_hierarchy/hierarchy_suggestions/"
# Organizations the Check Now picker lists (it searches them as the user types); more are reached through the API.
MAX_PICKER_ORGANIZATIONS = 200
STATUS_TAGS = {SuggestionStatus.OPEN: "dd-plan-status--blue", SuggestionStatus.APPLYING: "dd-tag--warn",
               SuggestionStatus.APPLIED: "dd-tag--ok", SuggestionStatus.PARTLY_APPLIED: "dd-tag--warn",
               SuggestionStatus.UNDONE: "dd-tag--neutral", SuggestionStatus.SNOOZED: "dd-tag--neutral",
               SuggestionStatus.DISMISSED: "dd-tag--neutral", SuggestionStatus.RESOLVED: "dd-tag--ok"}
CONFIDENCE_TAGS = {"high": "dd-tag--ok", "medium": "dd-tag--warn", "info": "dd-tag--neutral"}
RUN_TAGS = {"queued": "dd-plan-status--blue", "running": "dd-plan-status--blue", "completed": "dd-tag--ok",
            "partial": "dd-tag--warn", "failed": "dd-tag--danger"}


def _require(user):
    if not suggestions.can_use(user):
        raise PermissionDenied


def tab_labels():
    return (("open", _("Open")), ("applied", _("Applied")), ("dismissed", _("Dismissed")))


def dismiss_reasons():
    """Pro's dismiss reasons and their meanings (the bundle's vocabulary)."""
    meanings = {DismissReason.INTENTIONAL: _("This is intentional. Do not suggest it again."),
                DismissReason.WRONG_GROUPING: _("The grouping is wrong."),
                DismissReason.FIX_AT_SOURCE: _("This will be fixed at the source.")}
    labels = {DismissReason.INTENTIONAL: _("Intentional"), DismissReason.WRONG_GROUPING: _("Wrong Grouping"),
              DismissReason.FIX_AT_SOURCE: _("Fix at the Source")}
    return [{"value": reason.value, "label": labels[reason], "meaning": meanings[reason]} for reason in DismissReason]


def label_verdicts():
    """Pro's label verdicts and their meanings (the bundle's vocabulary)."""
    meanings = {LabelVerdict.RIGHT: _("The fix is what should happen here."),
                LabelVerdict.WRONG: _("The fix should not happen here."),
                LabelVerdict.UNCLEAR: _("It cannot be told yet. Counts as not right.")}
    return [{"value": verdict.value, "label": verdict.label, "meaning": meanings[verdict]} for verdict in LabelVerdict]


def not_counted_reasons():
    return {"earlier_version": _("This label was given for an earlier version of the check, so it does not count. "
                                 "Label it again to count it."),
            "kind_changed": _("The check has classified this suggestion differently since it was labeled, so the "
                              "label does not count. Label it again to count it.")}


PRECISION_STATUS = {"meets": ("dd-tag--ok", gettext_lazy("Meets the Gate")),
                    "below": ("dd-tag--danger", gettext_lazy("Below the Gate")),
                    "collecting": ("dd-plan-status--blue", gettext_lazy("Needs More Labels")),
                    "no_gate": ("dd-tag--neutral", gettext_lazy("No Gate"))}


def precision_rows(user):
    """The Labeling Precision table (superusers, shown while shadow mode is on, as Pro does)."""
    body = suggestions.precision(user)
    for row in body["checks"]:
        row["title"] = str(getattr(checks.BY_KEY.get(row["check"]), "title", row["check"]))
        row["status_tag"], label = PRECISION_STATUS[row["status"]]
        row["status_label"] = (ngettext("Needs %(count)s More", "Needs %(count)s More", row["needed"])
                               % {"count": row["needed"]}) if row["status"] == "collecting" and row["needed"] \
            else str(label)
    return body


def percent(part, whole):
    return round(part * 100 / whole) if whole else None


def row(suggestion, view):
    """A suggestion with what the viewer sees of it (``suggestions.View``: numbers over the assets they can see)."""
    presented = view.present(suggestion) or {}
    return {"suggestion": suggestion, "view": presented, "title": checks.title_of(suggestion),
            "check_title": str(getattr(checks.BY_KEY.get(suggestion.check_key), "title", suggestion.check_key)),
            "status_tag": STATUS_TAGS.get(suggestion.status, "dd-tag--neutral"),
            "confidence_tag": CONFIDENCE_TAGS.get(presented.get("confidence"), "dd-tag--neutral"),
            "confidence_label": dict(Confidence.choices).get(presented.get("confidence"), "")}


def row_labels():
    return {"name": _("Name"), "business_criticality": _("Business Criticality"), "user_records": _("User Records"),
            "revenue": _("Revenue"), "ci_engagements": _("CI/CD Engagements"), "vendor_id": _("Vendor ID"),
            "first_seen": _("First Seen")}


def page_config(request, suggestion=None):
    urls = {"check": reverse("pro_api_hierarchy_health_check"), "health": reverse("pro_api_hierarchy_health"),
            "list": reverse("pro_advisor_hierarchy")}
    for action in ("dismiss", "snooze", "restore", "preview", "apply", "undo", "label"):
        urls[action] = reverse(f"pro_api_hierarchy_suggestion_{action}", args=[0])
    for action in ("pair_not_copies", "pair_restore"):
        urls[action] = reverse(f"pro_api_hierarchy_suggestion_{action}", args=[0, "PAIR"])
    urls["group_name"] = reverse("pro_api_hierarchy_suggestion_group_name", args=[0, "GID"])
    urls["plan"] = reverse("pro_hierarchy_plan", args=[0])
    for action in ("accept", "dismiss", "reopen"):
        urls[f"edge_{action}"] = reverse(f"pro_api_edge_suggestion_{action}", args=[0])
    return {"urls": urls, "suggestion": suggestion.id if suggestion else None,
            "i18n": {"failed": _("The request failed."), "checkQueued": _("The checks are running."),
                     "checkDone": _("The checks finished."), "dismissed": _("Suggestion dismissed."),
                     "snoozed": _("Suggestion snoozed for 30 days."), "restored": _("Suggestion restored."),
                     "applying": _("Applying the reviewed plan."), "undo": _("An undo plan was created for review."),
                     "required": _("Value is required"), "edgeAccepted": _("Edge drawn."),
                     "edgeDismissed": _("Edge suggestion dismissed."), "edgeReopened": _("Edge suggestion reopened."),
                     "labelSaved": _("Label Saved"), "notCopies": _("Marked as not copies. This pair is not suggested "
                                                                     "again."),
                     "pairRestored": _("The pair is open again."),
                     "landsIn": {"new": _("New: the plan creates it."),
                                 "taken": _("Taken: an asset holds this name, so the plan cannot create it."),
                                 "existing_hidden": _("Taken: an asset you cannot see holds this name."),
                                 "group": _("Another group of this review has this name.")}}}


@login_required
@require_GET
@bounded_page
def hierarchy(request):
    user = request.user
    _require(user)
    tab = request.GET.get("tab") or "open"
    tab = tab if tab in suggestions.TABS else "open"
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[1])
    page_size = page_size if page_size in PAGE_SIZES else PAGE_SIZES[1]
    view = suggestions.View(user)
    page = Paginator(suggestions.listed(user, tab=tab, view=view).select_related("organization"), page_size).get_page(
        request.GET.get("page"))
    health = suggestions.health(user, view)
    measures = health["measures"]
    config = view.config
    active = {check.key for check in checks.active_checks(config)}
    organizations = list(suggestions.editable_organizations(user).order_by("name", "id")
                         .values_list("id", "name")[:MAX_PICKER_ORGANIZATIONS + 1])
    available, edge_reason = edges.availability()
    edge_status = "dismissed" if request.GET.get("edges") == "dismissed" else "suggested"
    edge_rows, edge_total = edges.page_rows(user, edge_status) if available else ([], 0)
    last_run = health["last_run"]
    add_breadcrumb(title=_("Advisor"), top_level=True, request=request)
    add_breadcrumb(title=_("Hierarchy"), top_level=False, request=request)
    return render(request, "pro/hierarchy/advisor.html", {
        "tab": tab,
        "tabs": [{"key": key, "label": label, "count": health["tabs"][key]} for key, label in tab_labels()],
        "rows": [row(s, view) for s in page.object_list],
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "measures": [
            {"key": "placed", "label": _("Outside Holding Organizations"), "value": measures["placed"],
             "total": measures["total_assets"], "percent": percent(measures["placed"], measures["total_assets"])},
            {"key": "priority_complete", "label": _("Priority Data Complete"), "value": measures["priority_complete"],
             "total": measures["total_assets"],
             "percent": percent(measures["priority_complete"], measures["total_assets"])},
        ],
        "open_count": health["open"],
        "last_check_at": health["last_check_at"],
        "last_run": last_run,
        "run_tag": RUN_TAGS.get(last_run["status"]) if last_run else None,
        "run_label": dict(suggestions.CheckRunStatus.choices).get(last_run["status"]) if last_run else None,
        "running": bool(last_run and last_run["status"] in {"queued", "running"}),
        "check_available_at": health["check_available_at"],
        "can_check_instance": user.is_superuser,
        "organizations": organizations[:MAX_PICKER_ORGANIZATIONS],
        "more_organizations": len(organizations) > MAX_PICKER_ORGANIZATIONS,
        # Whether a check is on is a setting (Q6: superusers); others see whether it is available in this build.
        "show_check_state": user.is_superuser,
        "checks": [{"check": check, "active": check.key in active, "enabled": check.key not in config.disabled_checks}
                   for check in checks.CHECKS],
        "edges_available": available,
        "edges_reason": edge_reason,
        "edge_status": edge_status,
        "edge_rows": edge_rows,
        "edge_total": edge_total,
        "edge_limit": edges.MAX_PAGE_ROWS,
        "dismiss_reasons": dismiss_reasons(),
        "documentation_url": DOCUMENTATION_URL,
        "advisor_config": page_config(request),
        # P8 8.4: shadow mode and its Labeling Precision table (superusers; Pro shows both only while it is on), and
        # the Pro checks this build has no data for.
        "shadow_mode": user.is_superuser and config.shadow_mode,
        "precision": precision_rows(user) if user.is_superuser and config.shadow_mode else None,
        "not_built": [{"key": key, "label": str(label), "reason": str(reason)}
                      for key, (label, reason) in NOT_BUILT.items()],
    })


@login_required
@require_GET
@bounded_page
def suggestion(request, suggestion_id):
    user = request.user
    _require(user)
    view = suggestions.View(user)
    item = suggestions.get_visible(user, suggestion_id, view)
    if item is None:
        raise Http404
    draft = suggestions.present_draft(suggestions.draft_of(item, user), item, view)
    edits = draft["edits"] if draft is not None else {}
    groups = suggestions.groups_view(item, view, edits, limit=50) if item.groups else None
    duplicates = item.kind == "possible_duplicates"
    rows = suggestions.rows_view(item, view, limit=50) if not item.groups and not duplicates else None
    pair, pair_rows = None, None
    if duplicates:
        # Pro's Compare One Pair: the pair asked for (?pair=), else the first open pair the viewer sees whole.
        pair_rows = suggestions.rows_view(item, view, limit=50)
        wanted = request.GET.get("pair") or (pair_rows["results"][0]["id"] if pair_rows["results"] else "")
        pair = suggestions.pair_view(item, view, wanted) if wanted else None
    item_plans = list(plans.visible_plans(user).filter(suggestion=item).defer("ops", "diff", "result")
                      .order_by("-created_at", "-id")[:20])
    add_breadcrumb(title=_("Advisor"), top_level=True, request=request)
    add_breadcrumb(title=_("Hierarchy"), url=reverse("pro_advisor_hierarchy"), top_level=False, request=request)
    add_breadcrumb(title=checks.title_of(item), top_level=False, request=request)
    return render(request, "pro/hierarchy/advisor_suggestion.html", {
        **row(item, view),
        "draft": draft,
        "edits": edits,
        "groups": groups,
        "rows": rows,
        "row_columns": [(key, row_labels().get(key, key)) for key in rows["results"][0] if key != "id"]
        if rows and rows["results"] else [],
        "plans": item_plans,
        "pair": pair,
        "pair_rows": pair_rows,
        "can_label": user.is_superuser,
        "label": suggestions.label_body(item) if user.is_superuser else None,
        "label_verdicts": label_verdicts(),
        "not_counted_reasons": not_counted_reasons(),
        "shadow_mode": user.is_superuser and view.config.shadow_mode,
        "dismiss_reasons": dismiss_reasons(),
        "documentation_url": DOCUMENTATION_URL,
        "advisor_config": page_config(request, item),
    })


def threshold_labels():
    return {
        "flat_org_min_assets": _("Large flat organization: at least this many assets"),
        "flat_org_max_parented_percent": _("Large flat organization: at most this percent with a parent or child"),
        "dimension_min_coverage_percent": _("Grouping: share of assets a grouping should cover (percent)"),
        "dimension_min_values": _("Grouping: fewest assets or values per group"),
        "dimension_max_values": _("Name families: most variants per service"),
        "placement_high_coverage_percent": _("Connector placement: high coverage (percent; not used here)"),
        "stale_days": _("Stale assets: days without a test"),
        "stale_min_age_days": _("Stale assets: at least this many days old"),
        "sprawl_min_engagements": _("CI engagement sprawl: CI/CD engagements per asset"),
        "duplicate_min_jaccard_percent": _("Possible duplicates: share of their findings the two hold together "
                                           "(percent)"),
        "duplicate_min_shared_hashes": _("Possible duplicates: fewest findings the two share"),
        "phone_apply_max_assets": _("Most assets applied from a phone"),
        "left_out_blocking_percent": _("Review: share left out before it warns (percent)"),
        "debounce_minutes": _("Minutes between checks after connector syncs"),
    }


@login_required
@require_http_methods(["GET", "POST"])
def settings_page(request):
    """The thresholds and the checks turned off (Q6: superusers only)."""
    if not request.user.is_superuser:
        raise PermissionDenied
    config = suggestions.load_settings()
    errors = {}
    if request.method == "POST":
        values = {}
        for name in suggestions.THRESHOLDS:
            value = _int(request.POST.get(name), None, low=1 if name == "debounce_minutes" else 0,
                         high=100 if name.endswith("_percent") else 32767 if name.startswith("dimension_")
                         or name == "debounce_minutes" else 2147483647)
            if value is None:
                errors[name] = _("Enter a whole number in range.")
            else:
                values[name] = value
        values["disabled_checks"] = [key for key in request.POST.getlist("disabled_checks") if key in checks.BY_KEY]
        values["flat_structure_instance"] = request.POST.get("flat_structure_instance") == "on"
        values["notify"] = request.POST.get("notify") == "on"
        if not errors:
            suggestions.update_settings(request.user, values)
            messages.success(request, _("Hierarchy suggestion settings saved."))
            return redirect("pro_advisor_hierarchy_settings")
    view = suggestions.settings_view(request.user, config)
    add_breadcrumb(title=_("Advisor"), top_level=True, request=request)
    add_breadcrumb(title=_("Hierarchy"), url=reverse("pro_advisor_hierarchy"), top_level=False, request=request)
    add_breadcrumb(title=_("Settings"), top_level=False, request=request)
    return render(request, "pro/hierarchy/advisor_settings.html", {
        "thresholds": [{"name": name, "label": threshold_labels()[name],
                        "value": request.POST.get(name, view[name]) if request.method == "POST" else view[name],
                        "error": errors.get(name)} for name in suggestions.THRESHOLDS],
        "checks": [{"check": check, "disabled": check.key in view["disabled_checks"]} for check in checks.CHECKS],
        "flat_structure_instance": view["flat_structure_instance"],
        "notify": view["notify"],
        "flat_organizations": view["flat_structure_organizations"],
        "documentation_url": DOCUMENTATION_URL,
    })
