from django.urls import path

from dojo.pro.compliance.ui import regulatory_views, views

urlpatterns = [
    path("scan-cadence", views.scan_cadence, name="pro_scan_cadence"),
    path("scan-cadence/policies/add", views.policy_add, name="pro_scan_cadence_policy_add"),
    path("scan-cadence/policies/<int:pk>", views.policy_edit, name="pro_scan_cadence_policy_edit"),
    path("scan-cadence/policies/<int:pk>/delete", views.policy_delete, name="pro_scan_cadence_policy_delete"),
    path("scan-cadence/attestation", views.attestation, name="pro_scan_cadence_attestation"),
    path("regulatory/profile/<int:product_id>", regulatory_views.regulatory_profile, name="pro_regulatory_profile"),
    path("settings/regulatory-profiles", regulatory_views.regulatory_settings, name="pro_regulatory_settings"),
]
