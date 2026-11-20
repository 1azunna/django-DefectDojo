from django.urls import path

from dojo.pro.rbac.ui import views

urlpatterns = [
    path("settings/roles", views.roles, name="pro_roles"),
    path("settings/roles/data", views.roles_data, name="pro_roles_data"),
    path("settings/roles/permissions-catalog", views.roles_catalog, name="pro_roles_catalog"),
]
