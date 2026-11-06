"""
MCP OAuth access tokens, accepted by the MCP endpoint only.

This class is listed on McpEndpoint ahead of the REST API token class and nowhere else: it is never in
REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"], so an OAuth token opens no REST API endpoint. A bearer value that is
not an OAuth access token is left to the next class (the static REST API token keeps working at /mcp); one that is
must be live, for this resource (audience) and carry the mcp:read scope.
"""
import hashlib

from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication

from dojo.pro.mcp_oauth import metadata
from dojo.pro.mcp_oauth.constants import MCP_SCOPE

INVALID_TOKEN = "invalid_token"  # noqa: S105 -- an RFC 6750 error code
INSUFFICIENT_SCOPE = "insufficient_scope"


class InsufficientScope(exceptions.PermissionDenied):
    pass


class McpOAuthAuthentication(BaseAuthentication):
    def authenticate(self, request):
        parts = request.headers.get("Authorization", "").split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        from oauth2_provider.models import AccessToken  # noqa: PLC0415 -- lazy import, the app registry must be ready

        checksum = hashlib.sha256(parts[1].encode("utf-8")).hexdigest()
        token = (AccessToken.objects.select_related("user", "application__pro_mcp_client")
                 .filter(token_checksum=checksum).first())
        if token is None:
            return None  # not an OAuth access token: maybe a REST API token
        user = token.user
        if (token.is_expired() or token.resource != [metadata.resource_url()] or user is None or not user.is_active
                or getattr(token.application, "pro_mcp_client", None) is None):
            request._mcp_oauth_error = INVALID_TOKEN
            msg = "The access token is invalid, expired or not issued for this resource."
            raise exceptions.AuthenticationFailed(msg)
        if MCP_SCOPE not in token.scope.split():
            request._mcp_oauth_error = INSUFFICIENT_SCOPE
            msg = f"The access token lacks the {MCP_SCOPE} scope."
            raise InsufficientScope(msg)
        return user, token

    def authenticate_header(self, request):
        return metadata.www_authenticate(getattr(request, "_mcp_oauth_error", None))
