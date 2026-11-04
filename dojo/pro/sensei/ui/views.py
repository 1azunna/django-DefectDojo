"""Sensei pages. AI Model Settings is superuser only; GET handlers never write."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.pro.sensei import services
from dojo.pro.sensei.constants import RunKind
from dojo.pro.sensei.models import AIModelSettings, SenseiRun
from dojo.pro.sensei.ui.forms import AIModelSettingsForm
from dojo.utils import add_breadcrumb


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
