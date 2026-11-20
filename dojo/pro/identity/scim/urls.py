"""SCIM 2.0 routes under scim/v2/ (scim/views.py). Paths match with or without a trailing slash, as IdPs send both."""
from django.urls import re_path

from dojo.pro.identity.scim import views

urlpatterns = [
    re_path(r"^$", views.root, name="pro_scim_root"),
    re_path(r"^ServiceProviderConfig/?$", views.service_provider_config, name="pro_scim_service_provider_config"),
    re_path(r"^ResourceTypes/?$", views.resource_types, name="pro_scim_resource_types"),
    re_path(r"^ResourceTypes/(?P<name>[^/]{1,100})/?$", views.resource_types, name="pro_scim_resource_type"),
    re_path(r"^Schemas/?$", views.schemas, name="pro_scim_schemas"),
    re_path(r"^Schemas/(?P<urn>[^/]{1,200})/?$", views.schemas, name="pro_scim_schema"),
    re_path(r"^Users/?$", views.users, name="pro_scim_users"),
    re_path(r"^Users/(?P<user_id>[^/]{1,100})/?$", views.user_detail, name="pro_scim_user"),
    re_path(r"^Groups/?$", views.groups, name="pro_scim_groups"),
    re_path(r"^Groups/(?P<group_id>[^/]{1,100})/?$", views.group_detail, name="pro_scim_group"),
    re_path(r"^Groups/(?P<rest>.*)$", views.groups),
    re_path(r"^(?P<rest>.+)$", views.not_found),
]
