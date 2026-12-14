from django.urls import include, path

from dojo.pro.api_routes import api_v2_routes
from dojo.pro.identity.api.service_users import ServiceUserViewSet
from dojo.pro.identity.sso import saml_views as saml_sign_in
from dojo.pro.identity.ui import (
    access_views,
    ldap_views,
    saml_views,
    scim_views,
    service_user_views,
    sso_views,
    views,
)

urlpatterns = [
    path("settings/mfa", views.mfa_settings, name="pro_mfa_settings"),
    path("settings/mfa/initial", views.mfa_settings_data, name="pro_mfa_settings_data"),
    path("settings/mfa/status", views.mfa_status, name="pro_mfa_status"),
    path("settings/mfa/setup", views.mfa_setup, name="pro_mfa_setup"),
    path("settings/mfa/verify", views.mfa_verify, name="pro_mfa_verify"),
    path("settings/mfa/recovery-codes", views.mfa_regenerate, name="pro_mfa_regenerate"),
    path("settings/mfa/disable", views.mfa_disable, name="pro_mfa_disable"),
    path("login/mfa", views.mfa_challenge, name="pro_mfa_challenge"),
    path("login/mfa/setup", views.mfa_forced_setup, name="pro_mfa_forced_setup"),
    path("user/<int:uid>/reset-mfa", views.mfa_reset, name="pro_mfa_reset"),
    # Token or session authenticated, served under api/v2/ like McpEndpoint (dojo/pro/connectors/ui/urls.py)
    path("api/v2/users/<int:pk>/reset_mfa/", views.MFAResetAPIView.as_view(), name="pro_mfa_reset_api"),
    # SAML sign-in (P4 4.6), before social:begin so login/saml/ is SAML's own begin
    path("login/saml/", saml_sign_in.begin, name="pro_saml_begin"),
    path("saml2/acs/", saml_sign_in.acs, name="pro_saml_acs"),
    path("saml2/metadata/", saml_sign_in.metadata, name="pro_saml_metadata"),
    # SSO: social:begin (login/<backend>/) and social:complete (complete/<backend>/), then the settings pages
    path("", include("dojo.pro.identity.sso.urls")),
    path("settings/oidc", sso_views.oidc_settings, name="pro_sso_oidc_settings"),
    path("settings/oidc/initial", sso_views.oidc_settings_data, name="pro_sso_oidc_settings_data"),
    path("settings/oauth", sso_views.oauth_settings, name="pro_sso_oauth_settings"),
    path("settings/saml", saml_views.saml_settings, name="pro_sso_saml_settings"),
    path("settings/saml/initial", saml_views.saml_settings_data, name="pro_sso_saml_settings_data"),
    path("settings/saml/key-pair", saml_views.saml_key_pair, name="pro_sso_saml_key_pair"),
    path("settings/saml/refresh-metadata", saml_views.saml_refresh_metadata, name="pro_sso_saml_refresh_metadata"),
    path("settings/ldap", ldap_views.ldap_settings, name="pro_sso_ldap_settings"),
    path("settings/ldap/test-connection", ldap_views.ldap_test_connection, name="pro_sso_ldap_test_connection"),
    path("settings/scim", scim_views.scim_settings, name="pro_sso_scim_settings"),
    path("settings/scim/tokens", scim_views.scim_token_create, name="pro_sso_scim_token_create"),
    path("settings/scim/tokens/<int:token_id>/rotate", scim_views.scim_token_rotate, name="pro_sso_scim_token_rotate"),
    path("settings/scim/tokens/<int:token_id>/revoke", scim_views.scim_token_revoke, name="pro_sso_scim_token_revoke"),
    # SCIM 2.0 endpoints (P4 4.6, BETA): bearer token only, login-exempt and csrf-exempt (scim/views.py)
    path("scim/v2/", include("dojo.pro.identity.scim.urls")),
    path("settings/sso/<slug:key>/validate", sso_views.validate_settings, name="pro_sso_validate"),
    path("settings/sso/<slug:key>/group-mapping", sso_views.group_mapping, name="pro_sso_group_mapping"),
    path("settings/login/login-attempts", sso_views.login_attempts, name="pro_login_attempts"),
    path("settings/login/login-attempts/capture", sso_views.login_attempts_capture, name="pro_login_attempts_capture"),
    path("settings/login/login-attempts/all", sso_views.all_login_attempts, name="pro_login_attempts_all"),
    path("settings/service-users", service_user_views.service_user_list, name="pro_service_users"),
    path("settings/service-users/new", service_user_views.service_user_add, name="pro_service_user_add"),
    path("settings/service-users/<int:service_user_id>", service_user_views.service_user_view,
         name="pro_service_user"),
    path("settings/service-users/<int:service_user_id>/edit", service_user_views.service_user_edit,
         name="pro_service_user_edit"),
    path("settings/service-users/<int:service_user_id>/regenerate", service_user_views.service_user_regenerate,
         name="pro_service_user_regenerate"),
    path("settings/service-users/<int:service_user_id>/revoke", service_user_views.service_user_revoke,
         name="pro_service_user_revoke"),
    path("settings/service-users/<int:service_user_id>/status", service_user_views.service_user_status,
         name="pro_service_user_status"),
    path("settings/service-users/<int:service_user_id>/delete", service_user_views.service_user_delete,
         name="pro_service_user_delete"),
    # Access Administration, read-only (P4 4.4)
    path("user/<int:uid>/access", access_views.user_access, name="pro_user_access"),
    path("user/access", access_views.my_access, name="pro_my_access"),
    path("user/permission-audit", access_views.permission_audit, name="pro_permission_audit"),
    path("user/permission-audit/export.csv", access_views.permission_audit_export,
         name="pro_permission_audit_export"),
    path("user/permission-audit/bulk", access_views.permission_audit_bulk, name="pro_permission_audit_bulk"),
    # Token or session authenticated, off the v2 router (dojo/pro/api_routes.py)
    *api_v2_routes("service_users", ServiceUserViewSet, "service_users"),
]
