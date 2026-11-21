from django.urls import path

from dojo.pro.compliance.ui import cra_views, preset_views, regulatory_views, views

urlpatterns = [
    path("scan-cadence", views.scan_cadence, name="pro_scan_cadence"),
    path("scan-cadence/policies/add", views.policy_add, name="pro_scan_cadence_policy_add"),
    path("scan-cadence/policies/<int:pk>", views.policy_edit, name="pro_scan_cadence_policy_edit"),
    path("scan-cadence/policies/<int:pk>/delete", views.policy_delete, name="pro_scan_cadence_policy_delete"),
    path("scan-cadence/attestation", views.attestation, name="pro_scan_cadence_attestation"),
    path("regulatory/profile/<int:product_id>", regulatory_views.regulatory_profile, name="pro_regulatory_profile"),
    path("regulatory/reports", cra_views.cra_reports, name="pro_cra_reports"),
    path("regulatory/reports/new", cra_views.cra_report_add, name="pro_cra_report_add"),
    path("regulatory/reports/<int:report_id>", cra_views.cra_report, name="pro_cra_report"),
    path("regulatory/reports/<int:report_id>/edit", cra_views.cra_report_edit, name="pro_cra_report_edit"),
    path("regulatory/reports/<int:report_id>/mark/<str:stage>", cra_views.cra_report_mark, name="pro_cra_report_mark"),
    path("regulatory/reports/<int:report_id>/delete", cra_views.cra_report_delete, name="pro_cra_report_delete"),
    path("regulatory/reports/suggestions/<int:finding_id>/start", cra_views.cra_suggestion_start,
         name="pro_cra_suggestion_start"),
    path("regulatory/reports/suggestions/<int:finding_id>/dismiss", cra_views.cra_suggestion_dismiss,
         name="pro_cra_suggestion_dismiss"),
    path("settings/regulatory-profiles", regulatory_views.regulatory_settings, name="pro_regulatory_settings"),
    path("settings/framework-presets", preset_views.framework_presets, name="pro_framework_presets"),
    path("settings/framework-presets/applications/<int:pk>", preset_views.framework_preset_application,
         name="pro_framework_preset_application"),
    path("settings/framework-presets/applications/<int:pk>/revert", preset_views.framework_preset_revert,
         name="pro_framework_preset_revert"),
    path("settings/framework-presets/<slug:key>", preset_views.framework_preset_preview,
         name="pro_framework_preset_preview"),
    path("settings/framework-presets/<slug:key>/apply", preset_views.framework_preset_apply,
         name="pro_framework_preset_apply"),
]
