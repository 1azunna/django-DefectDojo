from django.urls import path

from dojo.pro.prioritization.ui import views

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
    path("settings/finding-enrichment", views.finding_enrichment, name="pro_finding_enrichment"),
    path("settings/finding-enrichment/sync", views.finding_enrichment_sync, name="pro_finding_enrichment_sync"),
]
