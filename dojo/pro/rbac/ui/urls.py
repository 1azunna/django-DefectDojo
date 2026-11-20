from django.urls import path

from dojo.pro.rbac.ui import group_views, ownership_views, view_as_views, views

urlpatterns = [
    path("settings/roles", views.roles, name="pro_roles"),
    path("settings/roles/data", views.roles_data, name="pro_roles_data"),
    path("settings/roles/permissions-catalog", views.roles_catalog, name="pro_roles_catalog"),
    path("settings/roles/<int:rid>/users", group_views.role_users, name="pro_role_users"),
    path("settings/unowned-content", ownership_views.unowned_content, name="pro_unowned_content"),
    path("settings/unowned-content/transfer", ownership_views.unowned_content_transfer,
         name="pro_unowned_content_transfer"),
    path("group/all", group_views.groups, name="pro_groups"),
    path("group/new", group_views.group_create, name="pro_group_create"),
    path("group/default", group_views.default_group, name="pro_group_default"),
    path("group/<int:gid>", group_views.group, name="pro_group"),
    path("group/<int:gid>/edit", group_views.group_edit, name="pro_group_edit"),
    path("group/<int:gid>/delete", group_views.group_delete, name="pro_group_delete"),
    path("group/<int:gid>/permissions", group_views.group_permissions, name="pro_group_permissions"),
    path("group/<int:gid>/global-role", group_views.group_global_role, name="pro_group_global_role"),
    path("group/<int:gid>/history", group_views.group_history, name="pro_group_history"),
    path("rbac/user/<int:uid>/global-role", group_views.user_global_role, name="pro_user_global_role"),
    path("rbac/view-as/stop", view_as_views.view_as_stop, name="pro_view_as_stop"),
    path("rbac/view-as/<int:uid>", view_as_views.view_as_start, name="pro_view_as_start"),
    path("rbac/<slug:kind>/add", group_views.membership_add, name="pro_membership_add"),
    path("rbac/<slug:kind>/<int:rid>/role", group_views.membership_role, name="pro_membership_role"),
    path("rbac/<slug:kind>/<int:rid>/remove", group_views.membership_remove, name="pro_membership_remove"),
]
