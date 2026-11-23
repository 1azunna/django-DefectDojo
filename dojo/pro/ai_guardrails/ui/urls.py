from django.urls import path

from dojo.pro.ai_guardrails.hook import ClaudeCodeHook
from dojo.pro.ai_guardrails.ui import agent_shield, views

urlpatterns = [
    path("agent-shield", agent_shield.overview, name="pro_agent_shield"),
    path("agent-shield/agent-targets", agent_shield.agent_targets, name="pro_agent_targets"),
    path("ai-guardrails/activity", views.activity, name="pro_ai_guardrails_activity"),
    path("settings/ai-guardrails", views.guardrails, name="pro_ai_guardrails"),
    path("settings/ai-guardrails/<slug:tab>", views.guardrails, name="pro_ai_guardrails_tab"),
    path("settings/ai-guardrails/policies/add", views.policy_add, name="pro_ai_guardrails_policy_add"),
    path("settings/ai-guardrails/policies/<int:pk>", views.policy_edit, name="pro_ai_guardrails_policy_edit"),
    path("settings/ai-guardrails/policies/<int:pk>/delete", views.policy_delete,
         name="pro_ai_guardrails_policy_delete"),
    # Token-authenticated (no session), already under the api/v2/ login exemption. Never on the v2 router.
    path("api/v2/ai_guardrails/claude_code/hook/", ClaudeCodeHook.as_view(), name="pro_ai_guardrails_claude_code_hook"),
]
