"""
AI Guardrails pages: Prompt Activity (Explore, Attack Surface) and AI Guardrails (Settings, Configuration).

Superusers only, as Pro shows both (Q18: no feature flag), with RBAC on or off. GET handlers write nothing; policy
changes and the settings tab are POST-only and CSRF-protected. Every list is bounded: the ledger is paged, policies
are capped at MAX_POLICIES.
"""
import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.models import Dojo_User
from dojo.pro.ai_guardrails.constants import (
    ACTIVITY_PAGE_SIZE,
    DETECTORS,
    DOCUMENTATION_URL,
    RETENTION_DAYS,
    Action,
    Event,
    Kind,
    Target,
)
from dojo.pro.ai_guardrails.models import GuardrailPolicy, GuardrailSettings, PromptEvent
from dojo.pro.ai_guardrails.ui.forms import PolicyForm, SettingsForm

TABS = (("policies", gettext_lazy("Policies")), ("setup", gettext_lazy("Setup")), ("settings", gettext_lazy("Settings")))
TOKEN_VARIABLE = "DEFECTDOJO_API_TOKEN"  # noqa: S105 -- the environment variable's name, not a token


def _superuser_or_403(user):
    if not user.is_superuser:
        raise PermissionDenied


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@login_required
@require_GET
def activity(request):
    _superuser_or_403(request.user)
    selected = {"decision": request.GET.get("decision", ""), "event": request.GET.get("event", ""),
                "user": _int_or_none(request.GET.get("user")), "policy": _int_or_none(request.GET.get("policy"))}
    events = PromptEvent.objects.select_related("user").order_by("-occurred_at", "-id")
    if selected["decision"] in Action.values:
        events = events.filter(decision=selected["decision"])
    if selected["event"] in Event.values:
        events = events.filter(event=selected["event"])
    if selected["user"] is not None:
        events = events.filter(user_id=selected["user"])
    if selected["policy"] is not None:
        events = events.filter(policy_id=selected["policy"])
    page = Paginator(events, ACTIVITY_PAGE_SIZE).get_page(request.GET.get("page"))
    counts = PromptEvent.objects.aggregate(**{action: Count("id", filter=Q(decision=action)) for action in Action.values})
    query = request.GET.copy()
    query.pop("page", None)
    return render(request, "pro/ai_guardrails/activity.html", {
        "page": page, "counts": counts, "selected": selected, "query": query.urlencode(),
        "decisions": Action.choices, "events": Event.choices, "retention_days": RETENTION_DAYS,
        "users": Dojo_User.objects.filter(id__in=PromptEvent.objects.values("user_id").distinct()).order_by("username")
        .only("id", "username"),
        "policies": GuardrailPolicy.objects.order_by("order", "id").only("id", "name"),
        "targets": dict(Target.choices),
    })


def hook_settings_json(hook_url, *, fail_closed=False):
    """
    The .claude/settings.json block for the hook; the token is read from the environment, never printed. With
    ``fail_closed``, each hook carries ``"onFailure": "block"`` (https://code.claude.com/docs/en/hooks, read
    2026-11-23; Claude Code 2.1.295 or later), so a failed hook call blocks the action instead of letting it through.
    """
    hook = {"type": "http", "url": hook_url, "timeout": 10,
            "headers": {"Authorization": f"Token ${TOKEN_VARIABLE}"}, "allowedEnvVars": [TOKEN_VARIABLE]}
    if fail_closed:
        hook["onFailure"] = "block"
    return json.dumps({"hooks": {
        "UserPromptSubmit": [{"hooks": [hook]}],
        "PreToolUse": [{"matcher": "*", "hooks": [hook]}],
        "PostToolUse": [{"matcher": "*", "hooks": [hook]}],
    }}, indent=2)


@login_required
@require_http_methods(["GET", "POST"])
def guardrails(request, tab="policies"):
    _superuser_or_403(request.user)
    if tab not in dict(TABS):
        raise Http404
    settings_row = GuardrailSettings.load()
    form = None
    if tab == "settings":
        form = SettingsForm(request.POST or None, instance=settings_row)
        if request.method == "POST" and form.is_valid():
            saved = form.save(commit=False)
            saved.updated_by = request.user
            saved.save()
            messages.success(request, _("AI Guardrails settings saved."))
            return redirect("pro_ai_guardrails_tab", tab="settings")
    elif request.method == "POST":
        return redirect("pro_ai_guardrails_tab", tab=tab)
    hook_url = request.build_absolute_uri(reverse("pro_ai_guardrails_claude_code_hook"))
    fail_closed = request.GET.get("fail_closed") == "1"
    return render(request, "pro/ai_guardrails/guardrails.html", {
        "tab": tab, "tabs": TABS, "form": form, "retention_days": RETENTION_DAYS,
        "policies": GuardrailPolicy.objects.prefetch_related("users").order_by("order", "id"),
        "detector_labels": {key: label for key, (label, _pattern) in DETECTORS.items()},
        "kinds": dict(Kind.choices), "target_labels": dict(Target.choices),
        "hook_url": hook_url, "hook_json": hook_settings_json(hook_url, fail_closed=fail_closed),
        "fail_closed": fail_closed, "token_variable": TOKEN_VARIABLE,
        "documentation_url": DOCUMENTATION_URL,
    })


def _policy_form_page(request, policy):
    form = PolicyForm(request.POST or None, instance=policy)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        if saved.pk is None:
            saved.created_by = request.user
        saved.save()
        form.save_m2m()
        messages.success(request, _("Policy saved."))
        return redirect("pro_ai_guardrails")
    title = _("Edit Policy") if policy.pk else _("New Policy")
    return render(request, "pro/ai_guardrails/policy_form.html", {"form": form, "title": title, "policy": policy})


@login_required
@require_http_methods(["GET", "POST"])
def policy_add(request):
    _superuser_or_403(request.user)
    return _policy_form_page(request, GuardrailPolicy())


@login_required
@require_http_methods(["GET", "POST"])
def policy_edit(request, pk):
    _superuser_or_403(request.user)
    return _policy_form_page(request, get_object_or_404(GuardrailPolicy, pk=pk))


@login_required
@require_POST
def policy_delete(request, pk):
    _superuser_or_403(request.user)
    get_object_or_404(GuardrailPolicy, pk=pk).delete()
    messages.success(request, _("Policy deleted. Its events keep the policy's name."))
    return redirect("pro_ai_guardrails")
