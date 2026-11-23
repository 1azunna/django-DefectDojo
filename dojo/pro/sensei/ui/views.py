"""Sensei pages. AI Model Settings is superuser only; GET handlers never write."""
import json
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404, HttpResponse, JsonResponse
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
from dojo.pro.ai_guardrails import agent_shield
from dojo.pro.archived import live
from dojo.pro.hierarchy import suggestions as hierarchy_suggestions
from dojo.pro.prioritization.services import risk_scoring_available
from dojo.pro.read_only import read_only_mode_on
from dojo.pro.remediation.queries import authorized_actions
from dojo.pro.sensei import advisor as advisor_service
from dojo.pro.sensei import app_services, github_app, queries, services
from dojo.pro.sensei import threat_model as threat_model_service
from dojo.pro.sensei.constants import (
    ADVISOR_PERMISSION,
    AdvisorDomain,
    FixStatus,
    RepositoryStatus,
    RunKind,
    ThreatModelStage,
)
from dojo.pro.sensei.models import (
    AdvisorAnalysis,
    AdvisorRecommendation,
    AIModelSettings,
    GitHubAppInstallation,
    GitHubAppRegistration,
    SenseiRepository,
    SenseiRun,
)
from dojo.pro.sensei.ui.forms import (
    AIModelSettingsForm,
    GitHubAppCreateForm,
    GitHubAppManualForm,
    RepositoryForm,
    RepositoryOnboardForm,
    ThreatModelForm,
)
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
        "can_open_agent_targets": agent_shield.can_open(request.user),  # the AI Agents card's link (P7 7.5)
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


# ---------------------------------------------------------------------------
# GitHub App (Pro: SenseiSetup, useGitHubAppV2). Configuring the App is superuser only; viewing it and onboarding
# repositories needs a global Maintainer/Owner (Product_Edit). Only the two callbacks GitHub sends the browser back to
# call GitHub from a request (D2.5); everything else is a Celery task.
# ---------------------------------------------------------------------------

SETUP_URL = "pro_sensei_github_app_setup"


def _require_setup_viewer(user):
    if not (user.is_superuser or user_has_global_permission(user, Permissions.Product_Edit)):
        raise PermissionDenied


def _setup_redirect(**flags):
    query = urlencode({"provider": "github", **flags})
    return redirect(f"{reverse(SETUP_URL)}?{query}")


def _app_rows(registrations):
    rows = []
    for registration in registrations:
        status = app_services.permissions_status(registration)
        rows.append({"registration": registration, "status": status,
                     "installations": status["installations"],
                     "install_url": github_app.install_url(registration),
                     "settings_url": github_app.settings_url(registration),
                     "origin_mismatch": app_services.origin_mismatch(registration)})
    return rows


@login_required
@require_GET
def github_app_setup(request):
    _require_setup_viewer(request.user)
    registrations = list(GitHubAppRegistration.objects.prefetch_related("installations").order_by("id"))
    flag = request.GET.get("app") if request.GET.get("app") in {"created", "installed", "error"} else ""
    reason = (request.GET.get("reason") or "")[:40] if flag == "error" else ""
    urls = github_app.callback_urls()
    add_breadcrumb(title=_("Sensei Setup"), top_level=False, request=request)
    return render(request, "pro/sensei/github_app_setup.html", {
        "rows": _app_rows(registrations),
        "can_configure": request.user.is_superuser,
        "register": request.GET.get("register") == "1" or not registrations,
        "create_form": GitHubAppCreateForm(),
        "manual_form": GitHubAppManualForm(),
        "flag": flag,
        "reason": reason if reason.replace("_", "").isalnum() else "",
        "setup_url": urls["setup_url"],
        "callback_url": urls["setup_url"],
    })


@login_required
@require_POST
def github_app_manifest(request):
    _require_superuser(request)
    form = GitHubAppCreateForm(request.POST)
    if not form.is_valid():
        messages.error(request, _("Check the organization and the GitHub host."))
        return _setup_redirect(register="1")
    try:
        post_url, manifest = app_services.start_manifest(request.session, request.user, org=form.cleaned_data["org"],
                                                         host_text=form.cleaned_data["host"])
    except github_app.GitHubAppError as exc:
        messages.error(request, exc.message)
        return _setup_redirect(register="1")
    return render(request, "pro/sensei/github_app_manifest.html", {"post_url": post_url, "manifest": manifest})


@login_required
@require_GET
def github_app_created(request):
    """GitHub's redirect after the App is created: ?code=&state=. The code is never logged or passed on."""
    _require_superuser(request)
    if read_only_mode_on():
        request.session.pop(app_services.MANIFEST_SESSION_KEY, None)
        return _setup_redirect(app="error", reason="read_only")
    try:
        app_services.finish_manifest(request.session, request.user, code=request.GET.get("code") or "",
                                     state=request.GET.get("state") or "")
    except github_app.GitHubAppError as exc:
        return _setup_redirect(app="error", reason=exc.code)
    return _setup_redirect(app="created")


@login_required
@require_GET
def github_app_installed(request):
    """GitHub's setup URL after an installation: ?installation_id=&setup_action=. The id is verified, never trusted."""
    _require_superuser(request)
    if read_only_mode_on():
        return _setup_redirect(app="error", reason="read_only")
    if request.GET.get("setup_action") == "request":
        return _setup_redirect(app="error", reason="install_requested")
    try:
        installation = app_services.finish_installation(request.user, request.GET.get("installation_id"))
    except github_app.GitHubAppError as exc:
        return _setup_redirect(app="error", reason=exc.code)
    return redirect(f"{reverse('pro_sensei_github_app_repositories', args=[installation.id])}?app=installed")


@login_required
@require_POST
def github_app_manual(request):
    _require_superuser(request)
    form = GitHubAppManualForm(request.POST)
    if form.is_valid():
        data = form.cleaned_data
        try:
            with transaction.atomic():
                app_services.save_manual(request.user, app_id=data["app_id"], private_key=data["private_key"],
                                         client_id=data["client_id"].strip(), client_secret=data["client_secret"],
                                         webhook_secret=data["webhook_secret"], host_text=data["host"])
        except github_app.GitHubAppError as exc:
            messages.error(request, exc.message)
        else:
            messages.success(request, _("GitHub App Configured. Credentials saved."))
            return _setup_redirect()
    else:
        for field, errors in form.errors.items():
            label = form.fields[field].label if field in form.fields else ""
            messages.error(request, f"{label}: {' '.join(errors)}" if label else " ".join(errors))
    return _setup_redirect(register="1", manual="1")


@login_required
@require_POST
def github_app_disconnect(request, registration_id):
    _require_superuser(request)
    registration = get_object_or_404(GitHubAppRegistration, pk=registration_id)
    app_services.disconnect(registration, request.user)
    messages.success(request, _("GitHub App Disconnected. Local config cleared. Reinstall when ready."))
    return _setup_redirect()


@login_required
@require_POST
def github_app_refresh(request, registration_id):
    _require_superuser(request)
    registration = get_object_or_404(GitHubAppRegistration, pk=registration_id)
    with transaction.atomic():
        app_services.request_sync(registration)
    messages.success(request, _("Checking the App's installations on GitHub. Reload in a moment."))
    return _setup_redirect()


@login_required
@require_POST
def github_app_remove_installation(request, installation_id):
    _require_superuser(request)
    installation = get_object_or_404(GitHubAppInstallation, pk=installation_id)
    with transaction.atomic():
        app_services.request_remove_installation(installation, request.user)
    messages.success(request, _("Removing the App from %(account)s on GitHub.") % {"account": installation.account_login})
    return _setup_redirect()


@login_required
@require_http_methods(["GET", "POST"])
def github_app_repositories(request, installation_id):
    """
    Onboard repositories through an installation: typed as owner/repo, each checked on GitHub while the user waits
    (owner decision 2026-11-15: an installation's repositories are never listed). Re-check Access re-checks the
    repositories already onboarded through it, in a task.
    """
    _require_setup_viewer(request.user)
    installation = get_object_or_404(GitHubAppInstallation.objects.select_related("registration"), pk=installation_id)
    if request.method == "POST" and request.POST.get("op") == "refresh":
        with transaction.atomic():
            app_services.request_verify(installation)
        messages.success(request, _("Checking access to the onboarded repositories on GitHub. Reload in a moment."))
        return redirect("pro_sensei_github_app_repositories", installation.id)
    form = RepositoryOnboardForm(request.POST or None, user=request.user, initial={"installation": installation.pk})
    results = []
    if request.method == "POST" and form.is_valid():
        product = form.cleaned_data["product"]
        _require_editor(request.user, product)
        try:
            results = app_services.onboard(form.cleaned_data["installation"], product, form.cleaned_data["repositories"],
                                           user=request.user)
        except services.SenseiError as exc:
            form.add_error(None, exc.message)
        else:
            done = [row for row in results if row["repo"] is not None]
            if done:
                messages.success(request, _("%(count)s repositories onboarded. Sensei is checking access.")
                                 % {"count": len(done)})
            if len(done) == len(results):
                return redirect(f"{reverse('pro_sensei')}?tab=targets")
            # The refused rows stay in the box, to correct and submit again
            form = RepositoryOnboardForm(user=request.user, initial={
                "installation": form.cleaned_data["installation"].pk, "product": product.pk,
                "repositories": "\n".join(row["full_name"] for row in results if row["repo"] is None)})
    configured = queries.authorized_repositories(request.user).filter(installation=installation).order_by("full_name")
    add_breadcrumb(title=_("Choose Repositories"), top_level=False, request=request)
    return render(request, "pro/sensei/github_app_repositories.html", {
        "installation": installation, "form": form, "results": [row for row in results if row["error"]],
        "configured": configured, "manage_url": github_app.installation_url(installation),
        "installed": request.GET.get("app") == "installed",
    })


@login_required
@require_POST
def asset_opt_in(request, product_id):
    product = get_object_or_404(live(get_authorized_products(Permissions.Product_View, request.user)), pk=product_id)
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
                     .filter(SenseiRepository.credentialed_q()).order_by("full_name", "id")[:1])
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
    ai_settings = AIModelSettings.load()
    limit = ai_settings.advisor_daily_limit
    used = advisor_service.analyses_today()
    page = Paginator(AdvisorAnalysis.objects.order_by("-created_at", "-id"), PAGE_SIZE).get_page(
        request.GET.get("page"))
    labels = dict(AdvisorDomain.choices)
    rows = [{"analysis": a, "domains": [labels.get(d, d) for d in a.domains]} for a in page.object_list]
    add_breadcrumb(title=_("Sensei Advisor"), top_level=True, request=request)
    return render(request, "pro/sensei/advisor.html", {
        "ai_settings": ai_settings,
        "can_use_hierarchy": hierarchy_suggestions.can_use(request.user),
        "domains": AdvisorDomain.choices,
        "limit": limit,
        "left": max(0, limit - used),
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


# ---------------------------------------------------------------------------
# Threat Modeling
# ---------------------------------------------------------------------------

TM_TABS = ("models", "activity")


def _require_threat_modeling(user):
    """Pro's global Maintainer/Owner (here: superuser or staff); the AI Threat Modeling flag has no counterpart."""
    if not user_has_global_permission(user, Permissions.Product_Edit):
        raise PermissionDenied


def _visible_threat_model(user, tm_id):
    return get_object_or_404(queries.authorized_threat_models(user), pk=tm_id)


def _require_asset_edit(user, product):
    if not user_has_permission(user, product, Permissions.Product_Edit):
        raise PermissionDenied


def _version_of(threat_model, raw):
    versions = threat_model.versions.all()
    if raw and str(raw).isdigit():
        return get_object_or_404(versions, version=int(raw))
    return versions.order_by("-version").first()


@login_required
@require_GET
def threat_models(request):
    _require_threat_modeling(request.user)
    tab = request.GET.get("tab") if request.GET.get("tab") in TM_TABS else "models"
    source = queries.threat_model_rows(request.user) if tab == "models" else queries.threat_model_activity(request.user)
    page = Paginator(source, PAGE_SIZE).get_page(request.GET.get("page"))
    add_breadcrumb(title=_("Threat Modeling"), top_level=True, request=request)
    return render(request, "pro/sensei/threat_models.html", {
        "tab": tab, "page": page, "ai_settings": AIModelSettings.load(),
        "tabs": [("models", _("Threat Models")), ("activity", _("Activity"))],
    })


@login_required
@require_http_methods(["GET", "POST"])
def threat_model_new(request):
    _require_threat_modeling(request.user)
    ai_settings = AIModelSettings.load()
    destination = services.destination_label(ai_settings) if ai_settings.is_configured else ""
    form = ThreatModelForm(request.POST or None, request.FILES or None, user=request.user, destination=destination)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        _require_asset_edit(request.user, data["product"])
        try:
            version = threat_model_service.create_threat_model(
                data["product"], name=data["name"], user=request.user, design_text=data["design_text"] or "",
                design_file=data["design_file"], diagram=data["diagram"])
        except threat_model_service.StageFailed as exc:
            form.add_error(None, exc.message)
        else:
            messages.success(request, _("Sensei is generating the threat model. It continues if you leave this "
                                        "page."))
            return redirect("pro_threat_model", tm_id=version.threat_model_id)
    add_breadcrumb(title=_("New Threat Model"), top_level=False, request=request)
    return render(request, "pro/sensei/threat_model_form.html", {"form": form, "ai_settings": ai_settings})


@login_required
@require_GET
def threat_model_detail(request, tm_id):
    _require_threat_modeling(request.user)
    threat_model = _visible_threat_model(request.user, tm_id)
    version = _version_of(threat_model, request.GET.get("version"))
    result = (version.result if version else None) or {}
    links = dict(threat_model.finding_links.values_list("requirement_key", "finding_id"))
    threats = [{**t, "stride_label": threat_model_service.stride_label(t["stride"])}
               for t in result.get("threats", [])]
    by_id = {t["id"]: t for t in threats}
    requirements = [{**r, "finding_id": links.get(r["key"]),
                     "mitigates_titles": [by_id[i]["title"] for i in r["mitigates"] if i in by_id]}
                    for r in result.get("requirements", [])]
    gaps = [by_id[i] for i in result.get("coverage_gaps", []) if i in by_id]
    architecture = result.get("architecture") or {}
    stages = [(stage, label) for stage, label in ThreatModelStage.choices if stage != ThreatModelStage.DONE]
    add_breadcrumb(title=threat_model.name, top_level=False, request=request)
    return render(request, "pro/sensei/threat_model.html", {
        "threat_model": threat_model, "version": version,
        "versions": list(threat_model.versions.order_by("-version").values_list("version", flat=True)),
        "threats": threats, "requirements": requirements, "gaps": gaps, "architecture": architecture,
        "dfd": {"boundaries": architecture.get("trust_boundaries", []),
                "components": architecture.get("components", []), "flows": architecture.get("flows", [])},
        "stages": stages,
        "stage_index": [s for s, _label in stages].index(version.stage) if version and version.stage in
        [s for s, _label in stages] else len(stages),
        "in_progress": bool(version and version.status in {"queued", "running"}),
        "can_edit": user_has_permission(request.user, threat_model.product, Permissions.Product_Edit),
        "can_push": (user_has_permission(request.user, threat_model.product, Permissions.Product_Edit)
                     and user_has_permission(request.user, threat_model.product, Permissions.Finding_Add)),
        "destination": services.destination_label(AIModelSettings.load()),
    })


@login_required
@require_POST
def threat_model_regenerate(request, tm_id):
    _require_threat_modeling(request.user)
    threat_model = _visible_threat_model(request.user, tm_id)
    _require_asset_edit(request.user, threat_model.product)
    if request.POST.get("consent") != "on":
        messages.error(request, _("Confirm that the design may be sent to the AI provider."))
        return redirect("pro_threat_model", tm_id=threat_model.id)
    try:
        version = threat_model_service.regenerate(threat_model, user=request.user)
    except threat_model_service.StageFailed as exc:
        messages.error(request, exc.message)
        return redirect("pro_threat_model", tm_id=threat_model.id)
    messages.success(request, _("Sensei is generating version %(n)s.") % {"n": version.version})
    return redirect(f"{reverse('pro_threat_model', args=[threat_model.id])}?version={version.version}")


@login_required
@require_POST
def threat_model_push(request, tm_id):
    _require_threat_modeling(request.user)
    threat_model = _visible_threat_model(request.user, tm_id)
    _require_asset_edit(request.user, threat_model.product)
    version = _version_of(threat_model, request.POST.get("version"))
    if version is None:
        raise Http404
    try:
        counts = services.push_threat_model(version, request.POST.getlist("requirement"), request.user)
    except services.SenseiError as exc:
        messages.error(request, exc.message)
    else:
        messages.success(request, _("Pushed to findings: %(created)s created, %(updated)s updated, %(closed)s "
                                    "closed.") % counts)
    return redirect(f"{reverse('pro_threat_model', args=[threat_model.id])}?version={version.version}")


@login_required
@require_POST
def threat_model_run(request, version_id, op):
    _require_threat_modeling(request.user)
    version = get_object_or_404(queries.threat_model_activity(request.user), pk=version_id)
    _require_asset_edit(request.user, version.threat_model.product)
    try:
        if op == "cancel":
            threat_model_service.cancel(version)
            messages.success(request, _("Cancel requested."))
        elif op == "retry":
            threat_model_service.retry(version, user=request.user)
            messages.success(request, _("Sensei is running the threat model again from where it stopped."))
        else:
            raise Http404
    except threat_model_service.RunStateError as exc:
        messages.error(request, exc.message)
    return redirect(f"{reverse('pro_threat_modeling')}?tab=activity")


@login_required
@require_GET
def threat_model_export(request, tm_id, fmt):
    _require_threat_modeling(request.user)
    threat_model = _visible_threat_model(request.user, tm_id)
    if fmt not in {"md", "json"}:
        raise Http404
    version = _version_of(threat_model, request.GET.get("version"))
    if version is None or version.status != "success":
        raise Http404
    filename = f"threat-model-{threat_model.id}-v{version.version}.{fmt}"
    if fmt == "json":
        body = json.dumps({"name": threat_model.name, "asset": threat_model.product.name,
                           "version": version.version, "generated": version.finished_at.isoformat()
                           if version.finished_at else None, "dropped_count": version.dropped_count,
                           "unverified_count": version.unverified_count, **version.result}, indent=2)
        content_type = "application/json"
    else:
        body = threat_model_markdown(threat_model, version)
        content_type = "text/markdown; charset=utf-8"
    response = HttpResponse(body, content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def threat_model_markdown(threat_model, version) -> str:
    result = version.result
    lines = [f"# {threat_model.name} v{version.version}", "", f"{_('Asset')}: {threat_model.product.name}", "",
             f"_{_('AI-generated')}_", "", f"## {_('Architecture')}", ""]
    architecture = result.get("architecture", {})
    for boundary in architecture.get("trust_boundaries", []):
        lines.append(f"### {boundary['name']}")
        lines += [f"- {c['name']} ({c['kind']})" for c in architecture.get("components", [])
                  if c["trust_boundary"] == boundary["id"]]
        lines.append("")
    names = {c["id"]: c["name"] for c in architecture.get("components", [])}
    lines += [f"- {names.get(f['source'], f['source'])} -> {names.get(f['target'], f['target'])} ({f['protocol']})"
              f"{' ' + _('crosses a trust boundary') if f['crosses_boundary'] else ''}"
              for f in architecture.get("flows", [])]
    for heading, key in ((_("Assumptions"), "assumptions"), (_("Unclear Points"), "unclear")):
        lines += ["", f"### {heading}", *[f"- {item}" for item in architecture.get(key, [])]]
    lines += ["", f"## {_('Threats')}", ""]
    for threat in result.get("threats", []):
        lines += [f"### {threat['id']}: {threat['title']}",
                  f"- STRIDE: {threat_model_service.stride_label(threat['stride'])}",
                  f"- {_('Severity')}: {threat['severity']}",
                  f"- {_('Attacker')}: {threat['attacker']} ({threat['skill']})", f"- CWE: {threat['cwe'] or '—'}",
                  f"- {_('Evidence')}: {threat['evidence']['label']}"]
        lines += [f"  {n}. {step['step']}" for n, step in enumerate(threat.get("attack_path", []), start=1)]
        lines.append("")
    lines += [f"## {_('Security Requirements')}", ""]
    for requirement in result.get("requirements", []):
        lines += [f"- **{requirement['priority']}** {requirement['statement']}",
                  f"  - {_('Verification')}: {requirement['verification']}",
                  f"  - {_('Mitigates')}: {', '.join(requirement['mitigates'])}"]
    lines += ["", f"## {_('Coverage Gaps')}", "", *[f"- {gap}" for gap in result.get("coverage_gaps", [])]]
    return "\n".join(lines) + "\n"
