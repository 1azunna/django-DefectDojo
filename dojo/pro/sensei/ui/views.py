"""Sensei pages. AI Model Settings is superuser only; GET handlers never write."""
import json
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import (
    user_has_configuration_permission,
    user_has_global_permission,
    user_has_permission,
)
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.prioritization.services import risk_scoring_available
from dojo.pro.remediation.queries import authorized_actions
from dojo.pro.sensei import advisor as advisor_service
from dojo.pro.sensei import queries, services
from dojo.pro.sensei.constants import (
    ADVISOR_DAILY_LIMIT,
    ADVISOR_PERMISSION,
    AdvisorDomain,
    FixStatus,
    RepositoryStatus,
    RunKind,
)
from dojo.pro.sensei.models import (
    AdvisorAnalysis,
    AdvisorRecommendation,
    AIModelSettings,
    SenseiRepository,
    SenseiRun,
)
from dojo.pro.sensei.ui.forms import AIModelSettingsForm, RepositoryForm
from dojo.product.queries import get_authorized_products
from dojo.utils import add_breadcrumb

PAGE_SIZE = 25
MAX_BULK = 100


def _require_superuser(request):
    if not request.user.is_superuser:
        raise PermissionDenied


@login_required
@require_http_methods(["GET", "POST"])
def ai_model_settings(request):
    _require_superuser(request)
    ai_settings = AIModelSettings.load()
    if request.method == "POST":
        form = AIModelSettingsForm(request.POST, instance=ai_settings, user=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, _("AI Model Settings saved."))
            return redirect("pro_ai_model_settings")
    else:
        form = AIModelSettingsForm(instance=ai_settings, user=request.user)
    add_breadcrumb(title=_("AI Model Settings"), top_level=True, request=request)
    return render(request, "pro/sensei/model_settings.html", {
        "form": form,
        "ai_settings": ai_settings,
        "secrets": form.secret_rows(),
    })


@login_required
@require_POST
def ai_model_settings_test(request):
    _require_superuser(request)
    with transaction.atomic():
        run = services.request_test_connection(request.user)
    return JsonResponse({"run_id": run.id})


@login_required
@require_GET
def ai_model_settings_test_status(request, run_id):
    _require_superuser(request)
    run = get_object_or_404(SenseiRun, pk=run_id, kind=RunKind.TEST_CONNECTION)
    return JsonResponse({"status": run.status, "message": run.message, "model": run.model})


# ---------------------------------------------------------------------------
# Sensei hub and repositories (#36)
# ---------------------------------------------------------------------------

TABS = ("targets", "candidates", "remediations", "activity")


def _require_editor(user, product):
    """Pro's global Maintainer/Owner (here: superuser or staff) and Edit on the asset."""
    if not (user_has_global_permission(user, Permissions.Product_Edit)
            and user_has_permission(user, product, Permissions.Product_Edit)):
        raise PermissionDenied


def _visible_repository(user, repo_id):
    return get_object_or_404(queries.authorized_repositories(user), pk=repo_id)


@login_required
@require_GET
def sensei_hub(request):
    tab = request.GET.get("tab") if request.GET.get("tab") in TABS else "targets"
    ai_settings = AIModelSettings.load()
    used = services.fixes_used_today()
    context = {
        "tab": tab,
        "tabs": [(key, label) for key, label in zip(TABS, (_("Targets"), _("Auto-fix Candidates"), _("Remediations"),
                                                           _("Scan Activity")), strict=True)],
        "ai_settings": ai_settings,
        "quota": ai_settings.daily_fix_quota,
        "used_today": used,
        "fixes_left": max(0, ai_settings.daily_fix_quota - used),
        "quota_message": services.quota_message(ai_settings, used),
        "can_link": user_has_global_permission(request.user, Permissions.Product_Edit),
        "impact": queries.fix_impact(request.user),
    }
    page_number = request.GET.get("page")
    if tab == "targets":
        page = Paginator(queries.authorized_repositories(request.user), PAGE_SIZE).get_page(page_number)
        context["rows"] = queries.repository_rows(page.object_list, request.user, ai_settings)
        context["destination"] = services.destination_label(ai_settings)
    elif tab == "candidates":
        search = (request.GET.get("q") or "").strip()[:200]
        page = Paginator(queries.fix_candidates(request.user, ai_settings, search=search), PAGE_SIZE).get_page(
            page_number)
        for action in page.object_list:
            action.sensei_repos_json = json.dumps([
                {"id": r.id, "name": r.full_name, "branch": r.default_branch}
                for r in action.product.sensei_active_repositories])
        context.update(search=search, exclusions=queries.exclusions(request.user, ai_settings),
                       risk_available=risk_scoring_available(),
                       pager_extra=f"&tab=candidates&{urlencode({'q': search})}" if search else "&tab=candidates")
    elif tab == "remediations":
        status = request.GET.get("status") if request.GET.get("status") in FixStatus.values else ""
        fixes = queries.authorized_fixes(request.user).order_by("-updated_at", "-id")
        if status:
            fixes = fixes.filter(status=status)
        page = Paginator(fixes, PAGE_SIZE).get_page(page_number)
        context.update(status_filter=status, fix_statuses=FixStatus.choices,
                       pager_extra=f"&tab=remediations&status={status}" if status else "&tab=remediations")
    else:
        page = Paginator(queries.authorized_runs(request.user), PAGE_SIZE).get_page(page_number)
    context["page"] = page
    add_breadcrumb(title=_("Sensei"), top_level=True, request=request)
    return render(request, "pro/sensei/hub.html", context)


@login_required
@require_http_methods(["GET", "POST"])
def repository_add(request):
    if not user_has_global_permission(request.user, Permissions.Product_Edit):
        raise PermissionDenied
    form = RepositoryForm(request.POST or None, user=request.user)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        _require_editor(request.user, data["product"])
        try:
            with transaction.atomic():
                services.link_repository(data["product"], provider=data["provider"], full_name=data["full_name"],
                                         api_base_url=data["api_base_url"], token=data["access_token"],
                                         user=request.user)
        except services.SenseiError as exc:
            form.add_error(None, exc.message)
        else:
            messages.success(request, _("Repository linked. Sensei is checking access."))
            return redirect(f"{reverse('pro_sensei')}?tab=targets")
    add_breadcrumb(title=_("Link a Repository"), top_level=False, request=request)
    return render(request, "pro/sensei/repository_form.html", {"form": form, "repository": None})


@login_required
@require_http_methods(["GET", "POST"])
def repository_edit(request, repo_id):
    repo = _visible_repository(request.user, repo_id)
    _require_editor(request.user, repo.product)
    form = RepositoryForm(request.POST or None, user=request.user, repository=repo)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        _require_editor(request.user, data["product"])
        try:
            with transaction.atomic():
                services.update_repository(repo, product=data["product"], provider=data["provider"],
                                           full_name=data["full_name"], api_base_url=data["api_base_url"],
                                           token=data["access_token"], user=request.user)
        except services.SenseiError as exc:
            form.add_error(None, exc.message)
        else:
            messages.success(request, _("Repository saved. Sensei is checking access."))
            return redirect(f"{reverse('pro_sensei')}?tab=targets")
    add_breadcrumb(title=_("Configure Repository"), top_level=False, request=request)
    return render(request, "pro/sensei/repository_form.html", {"form": form, "repository": repo})


@login_required
@require_POST
def repository_token(request, repo_id):
    repo = _visible_repository(request.user, repo_id)
    _require_editor(request.user, repo.product)
    op = request.POST.get("op")
    with transaction.atomic():
        if op == "replace":
            token = (request.POST.get("access_token") or "").strip()
            if not token:
                messages.error(request, _("Enter the new access token."))
            else:
                services.replace_token(repo, token, user=request.user)
                messages.success(request, _("Access token replaced. Sensei is checking access."))
        elif op == "remove":
            services.remove_token(repo, user=request.user)
            messages.success(request, _("Access token removed."))
        else:
            messages.error(request, _("Unknown action."))
    return redirect(f"{reverse('pro_sensei')}?tab=targets")


@login_required
@require_POST
def repository_delete(request, repo_id):
    repo = _visible_repository(request.user, repo_id)
    _require_editor(request.user, repo.product)
    with transaction.atomic():
        services.unlink_repository(repo, user=request.user)
    messages.success(request, _("Repository unlinked."))
    return redirect(f"{reverse('pro_sensei')}?tab=targets")


@login_required
@require_POST
def asset_opt_in(request, product_id):
    product = get_object_or_404(get_authorized_products(Permissions.Product_View, request.user), pk=product_id)
    _require_editor(request.user, product)
    enabled = request.POST.get("enabled") == "true"
    ai_settings = AIModelSettings.load()
    if enabled and request.POST.get("acknowledge") != "yes":
        messages.error(request, _("Confirm that this asset's data may be sent to the AI provider."))
    else:
        try:
            with transaction.atomic():
                services.set_asset_opt_in(product, enabled, user=request.user, ai_settings=ai_settings)
        except services.SenseiError as exc:
            messages.error(request, exc.message)
        else:
            messages.success(request, _("Sensei fixes turned on for %(asset)s.") % {"asset": product.name} if enabled
                             else _("Sensei fixes turned off for %(asset)s.") % {"asset": product.name})
    return redirect(f"{reverse('pro_sensei')}?tab=targets")


# ---------------------------------------------------------------------------
# Fixes (#37)
# ---------------------------------------------------------------------------

def _visible_fix(user, fix_id):
    return get_object_or_404(queries.authorized_fixes(user), pk=fix_id)


def _start_one(request, action, repository_id, base_branch):
    repository = SenseiRepository.objects.filter(pk=repository_id, product_id=action.product_id).first() \
        if repository_id else None
    with transaction.atomic():
        return services.start_fix(action, repository=repository, base_branch=base_branch, user=request.user)


@login_required
@require_POST
def fix_start(request, action_id):
    action = get_object_or_404(authorized_actions(request.user).select_related("product"), pk=action_id)
    if not user_has_permission(request.user, action.product, Permissions.Product_Edit):
        raise PermissionDenied
    try:
        fix = _start_one(request, action, request.POST.get("repository"), request.POST.get("base_branch"))
    except services.SenseiError as exc:
        messages.error(request, exc.message)
        return redirect(f"{reverse('pro_sensei')}?tab=candidates")
    messages.success(request, _("Sensei started a fix."))
    return redirect("pro_sensei_fix", fix_id=fix.id)


@login_required
@require_POST
def fix_start_bulk(request):
    ids = [int(v) for v in request.POST.getlist("action") if v.isdigit()][:MAX_BULK]
    actions = list(authorized_actions(request.user).select_related("product").filter(pk__in=ids).order_by("id"))
    if len(actions) != len(set(ids)):
        raise Http404
    if any(not user_has_permission(request.user, a.product, Permissions.Product_Edit) for a in actions):
        raise PermissionDenied
    started, over_quota, other = 0, 0, []
    for action in actions:
        repos = list(SenseiRepository.objects.filter(product_id=action.product_id, status=RepositoryStatus.ACTIVE)
                     .exclude(access_token="").order_by("full_name", "id")[:1])
        try:
            _start_one(request, action, repos[0].id if repos else None, repos[0].default_branch if repos else "")
            started += 1
        except services.SenseiError as exc:
            if exc.message in {services.QUOTA_EXHAUSTED, services.NO_QUOTA}:
                over_quota += 1
            else:
                other.append(f"{action.title}: {exc.message}")
    if over_quota:
        messages.warning(request, _("Started %(n)s fixes. %(m)s were not started because the quota is used up.")
                         % {"n": started, "m": over_quota})
    else:
        messages.success(request, _("Started %(n)s fixes.") % {"n": started})
    for line in other[:10]:
        messages.error(request, line)
    return redirect(f"{reverse('pro_sensei')}?tab=candidates")


@login_required
@require_GET
def fix_detail(request, fix_id):
    fix = _visible_fix(request.user, fix_id)
    run = fix.run
    transcript = [{**step, "input_text": json.dumps(step.get("input"), default=str)[:500]}
                  for step in (run.transcript if run else [])]
    add_breadcrumb(title=_("Sensei Fix"), top_level=False, request=request)
    return render(request, "pro/sensei/fix.html", {
        "fix": fix,
        "transcript": transcript,
        "can_edit": user_has_permission(request.user, fix.product, Permissions.Product_Edit),
        "quota_message": services.quota_message(AIModelSettings.load()),
        "support": {"run_id": run.id if run else None, "fix_id": fix.id, "reason": fix.failure_reason,
                    "paths": sorted({str(e.get("path", "")) for e in fix.tried_edits if isinstance(e, dict)}
                                    | {f["path"] for f in fix.files})},
    })


@login_required
@require_POST
def fix_update(request, fix_id, op):
    fix = _visible_fix(request.user, fix_id)
    if not user_has_permission(request.user, fix.product, Permissions.Product_Edit):
        raise PermissionDenied
    try:
        with transaction.atomic():
            if op == "open_pr":
                services.request_pull_request(fix, user=request.user)
                messages.success(request, _("Sensei is opening the pull request."))
            elif op == "reject":
                services.reject_fix(fix, user=request.user, note=request.POST.get("note"))
                messages.success(request, _("Proposal rejected."))
            elif op == "retry":
                services.retry_fix(fix, user=request.user)
                messages.success(request, _("Sensei is running the fix again."))
            else:
                raise Http404
    except services.SenseiError as exc:
        messages.error(request, exc.message)
    return redirect("pro_sensei_fix", fix_id=fix.id)


# ---------------------------------------------------------------------------
# Sensei Advisor
# ---------------------------------------------------------------------------

def _display(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) or "—"
    return str(value)


ADVISOR_OPS = {"apply": advisor_service.apply_recommendation, "revert": advisor_service.revert_recommendation,
               "dismiss": advisor_service.dismiss_recommendation}


@login_required
@user_is_configuration_authorized(ADVISOR_PERMISSION)
@require_GET
def advisor(request):
    used = advisor_service.analyses_today()
    page = Paginator(AdvisorAnalysis.objects.order_by("-created_at", "-id"), PAGE_SIZE).get_page(
        request.GET.get("page"))
    labels = dict(AdvisorDomain.choices)
    rows = [{"analysis": a, "domains": [labels.get(d, d) for d in a.domains]} for a in page.object_list]
    add_breadcrumb(title=_("Sensei Advisor"), top_level=True, request=request)
    return render(request, "pro/sensei/advisor.html", {
        "ai_settings": AIModelSettings.load(),
        "domains": AdvisorDomain.choices,
        "limit": ADVISOR_DAILY_LIMIT,
        "left": max(0, ADVISOR_DAILY_LIMIT - used),
        "page": page,
        "rows": rows,
    })


@login_required
@user_is_configuration_authorized(ADVISOR_PERMISSION)
@require_POST
def advisor_analyze(request):
    try:
        analysis = advisor_service.start_analysis(request.user, request.POST.getlist("domain"))
    except advisor_service.AdvisorError as exc:
        messages.error(request, exc.message)
        return redirect("pro_advisor")
    messages.success(request, _("Sensei Advisor is analyzing this instance."))
    return redirect("pro_advisor_analysis", analysis_id=analysis.id)


@login_required
@user_is_configuration_authorized(ADVISOR_PERMISSION)
@require_GET
def advisor_analysis(request, analysis_id):
    analysis = get_object_or_404(AdvisorAnalysis.objects.select_related("actor"), pk=analysis_id)
    labels = dict(AdvisorDomain.choices)
    recommendations = list(analysis.recommendations.select_related("created_engine", "applied_by", "reverted_by"))
    removed = _("Removed")
    for rec in recommendations:
        rec.domain_label = labels.get(rec.domain, rec.domain)
        rec.change_rows = [{"label": row.get("label", ""), "before": _display(row.get("before")),
                            "after": removed if row.get("after") is None and rec.change.get("kind") == "remove_dead_entry"
                            else _display(row.get("after"))} for row in rec.change.get("rows", [])]
    add_breadcrumb(title=_("Advisor Analysis"), top_level=False, request=request)
    return render(request, "pro/sensei/advisor_analysis.html", {
        "analysis": analysis,
        "domains": [labels.get(d, d) for d in analysis.domains],
        "recommendations": recommendations,
        "aggregates_json": json.dumps(analysis.aggregates, indent=2, sort_keys=True),
        "can_apply": user_has_configuration_permission(request.user, advisor_service.APPLY_PERMISSION),
        "can_revert": user_has_configuration_permission(request.user, advisor_service.REVERT_PERMISSION),
    })


@login_required
@user_is_configuration_authorized(ADVISOR_PERMISSION)
@require_POST
def advisor_recommendation(request, rec_id, op):
    rec = get_object_or_404(AdvisorRecommendation, pk=rec_id)
    if op not in ADVISOR_OPS:
        raise Http404
    try:
        ADVISOR_OPS[op](rec.id, request.user)
    except advisor_service.AdvisorError as exc:
        messages.error(request, exc.message)
    else:
        messages.success(request, {"apply": _("Recommendation applied: a new, unassigned engine was created."),
                                   "revert": _("Recommendation reverted."),
                                   "dismiss": _("Recommendation dismissed.")}[op])
    return redirect("pro_advisor_analysis", analysis_id=rec.analysis_id)
