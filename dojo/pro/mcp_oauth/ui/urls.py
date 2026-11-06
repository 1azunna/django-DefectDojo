from django.urls import path, re_path

from dojo.pro.mcp_oauth.ui import views

urlpatterns = [
    # The authorization endpoint is a signed-in page (not exempt from LoginRequiredMiddleware, not under api/)
    re_path(r"^oauth/authorize/?$", views.McpAuthorizationView.as_view(), name="pro_mcp_oauth_authorize"),
    # Client-authenticated endpoints: the anchored Pro: LOGIN_EXEMPT_URLS lines in settings.dist.py
    re_path(r"^oauth/token/?$", views.McpTokenView.as_view(), name="pro_mcp_oauth_token"),
    re_path(r"^oauth/revoke/?$", views.McpRevokeTokenView.as_view(), name="pro_mcp_oauth_revoke"),
    re_path(r"^oauth/register/?$", views.register, name="pro_mcp_oauth_register"),
    path("ai/mcp-service/clients/new", views.client_new, name="pro_mcp_client_new"),
    path("ai/mcp-service/clients/<int:pk>/delete", views.client_delete, name="pro_mcp_client_delete"),
    path("ai/mcp-service/authorizations/<int:pk>/revoke", views.authorization_revoke,
         name="pro_mcp_authorization_revoke"),
    path("settings/mcp-clients", views.my_clients, name="pro_mcp_my_clients"),
]
