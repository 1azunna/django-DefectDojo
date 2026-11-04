"""Sensei pages. AI Model Settings is superuser only; GET handlers never write."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.authorization.authorization import user_has_global_permission, user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.sensei import queries, services
from dojo.pro.sensei.constants import RunKind
from dojo.pro.sensei.models import AIModelSettings, SenseiRun
from dojo.pro.sensei.ui.forms import AIModelSettingsForm, RepositoryForm
from dojo.product.queries import get_authorized_products
from dojo.utils import add_breadcrumb

PAGE_SIZE = 25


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
    context = {
        "tab": tab,
        "tabs": [(key, label) for key, label in zip(TABS, (_("Targets"), _("Auto-fix Candidates"), _("Remediations"),
                                                           _("Scan Activity")), strict=True)],
        "ai_settings": ai_settings,
        "quota": ai_settings.daily_fix_quota,
        "used_today": services.fixes_used_today(),
        "can_link": user_has_global_permission(request.user, Permissions.Product_Edit),
    }
    if tab == "targets":
        page = Paginator(queries.authorized_repositories(request.user), PAGE_SIZE).get_page(request.GET.get("page"))
        context["page"] = page
        context["rows"] = queries.repository_rows(page.object_list, request.user, ai_settings)
        context["destination"] = services.destination_label(ai_settings)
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
