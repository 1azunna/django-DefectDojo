from django.urls import path

from dojo.pro.prioritization.api.views import ReachabilityVerdictViewSet
from dojo.pro.prioritization.ui import sla_views, views

urlpatterns = [
    path("prioritization-engine/all", views.engine_list, name="pro_prioritization_engines"),
    path("prioritization-engine/add", views.engine_add, name="pro_prioritization_engine_add"),
    path("prioritization-engine/preview", views.engine_preview, name="pro_prioritization_engine_preview"),
    path("prioritization-engine/<int:engine_id>", views.engine_view, name="pro_prioritization_engine"),
    path("prioritization-engine/<int:engine_id>/edit", views.engine_edit, name="pro_prioritization_engine_edit"),
    path("prioritization-engine/<int:engine_id>/recalculate", views.engine_recalculate,
         name="pro_prioritization_engine_recalculate"),
    path("prioritization-engine/<int:engine_id>/delete", views.engine_delete, name="pro_prioritization_engine_delete"),
    path("prioritization-engine/asset/<int:product_id>", views.asset_engine, name="pro_prioritization_asset_engine"),
    path("prioritization-engine/finding/<int:finding_id>/override", views.finding_override,
         name="pro_prioritization_finding_override"),
    path("sla/all", sla_views.sla_list, name="pro_sla_list"),
    path("sla/add", sla_views.sla_add, name="pro_sla_add"),
    path("sla/<int:sla_id>/edit", sla_views.sla_edit, name="pro_sla_edit"),
    path("sla/<int:sla_id>/delete", sla_views.sla_delete, name="pro_sla_delete"),
    path("sla/risk-based", sla_views.risk_settings, name="pro_sla_risk_settings"),
    path("sla/criticality-mapping/add", sla_views.mapping_add, name="pro_sla_mapping_add"),
    path("sla/criticality-mapping/<int:mapping_id>/edit", sla_views.mapping_edit, name="pro_sla_mapping_edit"),
    path("sla/criticality-mapping/<int:mapping_id>/delete", sla_views.mapping_delete, name="pro_sla_mapping_delete"),
    path("settings/finding-enrichment", views.finding_enrichment, name="pro_finding_enrichment"),
    path("settings/finding-enrichment/sync", views.finding_enrichment_sync, name="pro_finding_enrichment_sync"),
    # Token or session authenticated: served under api/v2/, which the login middleware leaves to DRF. Not on the
    # v2 router, whose endpoint tests require full CRUD and delete_preview for every route.
    path("api/v2/reachability/verdicts/", ReachabilityVerdictViewSet.as_view({"get": "list", "post": "create"}),
         name="pro_reachability_verdicts"),
]
