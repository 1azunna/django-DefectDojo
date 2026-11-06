"""
The OAuth discovery documents, included at the origin root by dojo/urls.py (one Pro: line), because RFC 9728 and
RFC 8414 place them under /.well-known/ of the origin with the resource or issuer path appended. The prefixed forms
(<URL_PREFIX>.well-known/...) are matched here too; the views answer only the paths metadata.py lists.
"""
from django.urls import re_path

from dojo.pro.mcp_oauth.ui import views

urlpatterns = [
    re_path(r"^(?P<prefix>[\w./-]*?)\.well-known/oauth-protected-resource(?P<suffix>/[\w./-]*)?$",
            views.protected_resource_metadata, name="pro_mcp_oauth_resource_metadata"),
    re_path(r"^(?P<prefix>[\w./-]*?)\.well-known/oauth-authorization-server(?P<suffix>/[\w./-]*)?$",
            views.authorization_server_metadata, name="pro_mcp_oauth_server_metadata"),
]
