from django.urls import path

from dojo.pro.attack_surface.ui import views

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
    path("location/domains", views.domains, name="pro_domains"),
    path("location/ips", views.ip_addresses, name="pro_ip_addresses"),
    path("location/certificates", views.certificates, name="pro_certificates"),
]
