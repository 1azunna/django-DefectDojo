"""
The request validator of the MCP authorization server (OAUTH2_PROVIDER["OAUTH2_VALIDATOR_CLASS"]).

django-oauth-toolkit already enforces, with the settings block in settings.dist.py: PKCE required and "plain"
refused (PKCE_REQUIRED, COMPLIANT_BCP_RFC9700_PKCE_METHOD), exact redirect URI matching with any port on a loopback
redirect (RFC 8252), single-use authorization codes, refresh token rotation with replay detection, tokens stored as
SHA-256 checksums only (COMPLIANT_BCP_RFC9700_TOKEN_STORAGE) and client secrets hashed. On top of that, here:

* only an Application registered for MCP (with an McpClient row) is a client, and an unused self-registered one
  past UNUSED_CLIENT_TTL is not;
* a redirect URI must also be https or loopback http, whatever was registered;
* a code or refresh token of an inactive user is refused;
* every grant and token is bound to the one MCP resource (RFC 8707): anything else is invalid_target.
"""
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauthlib.oauth2.rfc6749 import errors

from dojo.pro.mcp_oauth import metadata, services


class McpOAuth2Validator(OAuth2Validator):
    def _load_application(self, client_id, request):
        application = super()._load_application(client_id, request)
        if application is not None and not services.client_is_usable(application):
            request.client = None
            return None
        return application

    def validate_redirect_uri(self, client_id, redirect_uri, request, *args, **kwargs):
        return (services.redirect_uri_problem(redirect_uri) is None
                and super().validate_redirect_uri(client_id, redirect_uri, request, *args, **kwargs))

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        if not super().validate_code(client_id, code, client, request, *args, **kwargs):
            return False
        return bool(request.user is not None and request.user.is_active)

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        if not super().validate_refresh_token(refresh_token, client, request, *args, **kwargs):
            return False
        return bool(request.user is not None and request.user.is_active)

    def _check_and_set_request_resource(self, request):
        super()._check_and_set_request_resource(request)
        if request.resource != [metadata.resource_url()]:
            raise errors.CustomOAuth2Error(error="invalid_target", description="resource must be the MCP server URI",
                                           request=request)
