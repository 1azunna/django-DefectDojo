"""
Agent Shield pages: the Overview (/agent-shield) and Agent Targets (/agent-shield/agent-targets), P7 7.3 and 7.5.

Both open for superusers and for everyone who can see AI Inventory (Locations on), the check the nav item uses; anyone
else gets a 404, as the Attack Surface pages do while Locations is off. GET only; nothing is written.
"""
from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import render
from django.urls import reverse
from django.views.decorators.http import require_GET

from dojo.pro.ai_guardrails import agent_shield
from dojo.pro.ai_guardrails.constants import DOCUMENTATION_URL


def _open_or_404(user):
    if not agent_shield.can_open(user):
        raise Http404


@login_required
@require_GET
def overview(request):
    _open_or_404(request.user)
    return render(request, "pro/ai_guardrails/agent_shield.html", {
        **agent_shield.overview(request.user),
        "setup_url": reverse("pro_ai_guardrails_tab", args=["setup"]),
        "documentation_url": DOCUMENTATION_URL,
    })


@login_required
@require_GET
def agent_targets(request):
    _open_or_404(request.user)
    # This edition cannot red-team agents, so there is no source of targets: the list is always empty (Q28).
    return render(request, "pro/ai_guardrails/agent_targets.html", {"targets": []})
