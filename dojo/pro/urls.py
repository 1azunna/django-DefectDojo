"""Single wiring point for every Pro app's UI routes and REST API registrations."""
from importlib import import_module

from django.urls import include, re_path

PRO_APPS = (
    "shell",
    "prioritization",
    "diagnostics",
    "command_center",
    "dashboards",
    "insights",
    "remediation",
    "explorer",
    "rules",
    "connectors",
    "governance",
    "identity",
    "reporting",
    "sensei",
    "mcp_oauth",
    "hierarchy",
    "attack_surface",
    "compliance",
    "ingestion",
    "workflow",
    "custom_fields",
    "ai_guardrails",
    "rbac",
    "supply_chain",
    "ingest",
)

urlpatterns = [re_path(r"^", include(f"dojo.pro.{app}.ui.urls")) for app in PRO_APPS]


def add_pro_api_urls(router):
    for app in PRO_APPS:
        import_module(f"dojo.pro.{app}.api.urls").add_urls(router)
    return router
