from django.urls import path

from dojo.pro.governance.ui import views

urlpatterns = [
    path("audit-log/all", views.audit_log, name="pro_audit_log"),
    path("audit-log/export", views.audit_export, name="pro_audit_log_export"),
    path("audit-log/model-names", views.audit_model_names, name="pro_audit_log_model_names"),
    path("audit-log/event/<str:model_key>/<int:pgh_id>", views.audit_event, name="pro_audit_log_event"),
    path("usage-log/all", views.usage_log, name="pro_usage_log"),
    path("usage-log/summary", views.usage_summary, name="pro_usage_log_summary"),
    path("usage-log/records", views.usage_records, name="pro_usage_log_records"),
    path("settings/login", views.login_settings, name="pro_login_settings"),
    path("settings/login/initial", views.login_settings_data, name="pro_login_settings_data"),
    path("settings/email", views.email_settings, name="pro_settings_email"),
    path("settings/email/test", views.email_test, name="pro_settings_email_test"),
    path("settings/email/remove", views.email_remove, name="pro_settings_email_remove"),
    path("connections/authorization", views.authorization_providers, name="pro_authorization_providers"),
    path("connections/authorization/data", views.authorization_providers_data, name="pro_authorization_providers_data"),
    path("connections/authorization/<slug:key>", views.authorization_provider, name="pro_authorization_provider"),
]
