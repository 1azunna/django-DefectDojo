from django.urls import include, path

from dojo.pro.identity.ui import sso_views, views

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
    # SSO: social:begin (login/<backend>/) and social:complete (complete/<backend>/), then the settings pages
    path("", include("dojo.pro.identity.sso.urls")),
    path("settings/oidc", sso_views.oidc_settings, name="pro_sso_oidc_settings"),
    path("settings/oidc/initial", sso_views.oidc_settings_data, name="pro_sso_oidc_settings_data"),
    path("settings/oauth", sso_views.oauth_settings, name="pro_sso_oauth_settings"),
    path("settings/sso/<slug:key>/validate", sso_views.validate_settings, name="pro_sso_validate"),
    path("settings/login/login-attempts", sso_views.login_attempts, name="pro_login_attempts"),
    path("settings/login/login-attempts/capture", sso_views.login_attempts_capture, name="pro_login_attempts_capture"),
    path("settings/login/login-attempts/all", sso_views.all_login_attempts, name="pro_login_attempts_all"),
]
