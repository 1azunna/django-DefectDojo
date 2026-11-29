from django.urls import path

from dojo.pro.attack_surface.ui import governance, location_map, views

urlpatterns = [
    # Pro's /ui/location/..., /ui/url/..., /ui/dependency/... and /ui/component/... pages, without the /ui prefix.
    # Literal paths that no OSS route uses (OSS keeps endpoint/..., endpoints/... and components).
    path("location/all", views.locations, name="pro_locations"),
    path("location/code", views.code_locations, name="pro_code_locations"),
    path("location/view/<int:location_id>", views.location_detail, name="pro_location"),
    path("location/view/<int:location_id>/assets", views.location_assets, name="pro_location_assets"),
    path("location/view/<int:location_id>/findings", views.location_findings, name="pro_location_findings"),
    path("location/view/<int:location_id>/reference-status", views.location_reference_status,
         name="pro_location_reference_status"),
    path("url/all", views.urls, name="pro_urls"),
    path("url/new", views.url_new, name="pro_url_new"),
    path("url/edit/<int:url_id>", views.url_edit, name="pro_url_edit"),
    path("dependency/all", views.dependencies, name="pro_dependencies"),
    path("dependency/new", views.dependency_new, name="pro_dependency_new"),
    path("dependency/edit/<int:dependency_id>", views.dependency_edit, name="pro_dependency_edit"),
    path("dependency/delete/<int:dependency_id>", views.dependency_delete, name="pro_dependency_delete"),
    path("dependency/support", views.dependency_support, name="pro_dependency_support"),
    path("component/all", views.components, name="pro_components"),
    path("location/images", views.images, name="pro_container_images"),
    path("location/images/<int:image_id>", views.image_detail, name="pro_container_image"),
    path("location/images/<int:image_id>/findings", views.image_findings, name="pro_container_image_findings"),
    path("location/images/<int:image_id>/link_repository", views.image_link_repository,
         name="pro_container_image_link"),
    path("location/images/<int:image_id>/unlink_repository", views.image_unlink_repository,
         name="pro_container_image_unlink"),
    path("location/cloud", views.cloud_resources, name="pro_cloud_resources"),
    path("location/ai-inventory", views.ai_inventory, name="pro_ai_inventory"),
    # Location Map (P8 8.3), Pro's /ui/asset/:id/location/all/; literal tails, so no OSS asset/<id> route is swallowed.
    path("asset/<int:product_id>/location/all", location_map.page, name="pro_asset_location_map"),
    path("asset/<int:product_id>/location/map", location_map.load, name="pro_asset_location_map_load"),
    path("asset/<int:product_id>/location/map/expand", location_map.expand, name="pro_asset_location_map_expand"),
    path("asset/<int:product_id>/location/map/stats", location_map.stats, name="pro_asset_location_map_stats"),
    path("location/domains", views.domains, name="pro_domains"),
    path("location/ips", views.ip_addresses, name="pro_ip_addresses"),
    path("location/certificates", views.certificates, name="pro_certificates"),
    # Asset Discovery (P8 8.6), Pro's /ui/device/unmanaged.
    path("device/unmanaged", views.unmanaged_devices, name="pro_unmanaged_devices"),
    # AI Governance Policies (P7 7.4), Pro's /ui/settings/ai-governance-policies.
    path("settings/ai-governance-policies", governance.policies, name="pro_ai_governance_policies"),
    path("settings/ai-governance-policies/new", governance.policy_add, name="pro_ai_governance_policy_add"),
    path("settings/ai-governance-policies/evaluate", governance.evaluate, name="pro_ai_governance_evaluate"),
    path("settings/ai-governance-policies/settings", governance.save_settings, name="pro_ai_governance_settings"),
    path("settings/ai-governance-policies/<int:pk>", governance.policy_edit, name="pro_ai_governance_policy_edit"),
    path("settings/ai-governance-policies/<int:pk>/delete", governance.policy_delete,
         name="pro_ai_governance_policy_delete"),
]
