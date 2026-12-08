"""
Pro REST API authentication: HTTP Basic auth that refuses accounts with MFA (a password alone must not reach the API),
and service user tokens (P4 4.1).
"""
from django.conf import settings
from django_ratelimit import ALL
from django_ratelimit.core import get_usage
from drf_spectacular.drainage import set_override
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from drf_spectacular.plumbing import build_bearer_security_scheme_object
from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.exceptions import AuthenticationFailed, Throttled

from dojo.pro.identity import mfa, service_users
from dojo.pro.identity.constants import (
    BASIC_REFUSAL,
    SERVICE_EXPIRED,
    SERVICE_INACTIVE,
    SERVICE_INVALID_TOKEN,
    SERVICE_TOKEN_FAILURE_RATE,
    SERVICE_TOKEN_KEYWORD,
    SERVICE_TOKEN_RATE_GROUP,
)
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.user.authentication import DojoBasicAuthentication


class MFABasicAuthentication(DojoBasicAuthentication):

    """DojoBasicAuthentication, plus: an account with MFA is refused even with the right password."""

    def authenticate_credentials(self, userid, password, request=None):
        user, auth = super().authenticate_credentials(userid, password, request)
        if service_users.is_service_user(user):  # never has a usable password; refused here as well
            raise AuthenticationFailed(str(SERVICE_INVALID_TOKEN))
        if mfa.is_enrolled(user):
            raise AuthenticationFailed(str(BASIC_REFUSAL))
        return user, auth


class MFABasicAuthenticationScheme(OpenApiAuthenticationExtension):

    """Registered under the same name as DojoBasicAuthenticationScheme, so the generated schema is unchanged."""

    target_class = "dojo.pro.identity.authentication.MFABasicAuthentication"
    name = "basicAuth"

    def get_security_definition(self, auto_schema):
        return {"type": "http", "scheme": "basic"}


class ServiceUserTokenAuthentication(BaseAuthentication):

    """
    ``Authorization: Token ddsu_...``: a service user's token (service_users.py). Listed in REST_FRAMEWORK's
    authentication classes before OSS TokenAuthentication (one Pro: line in settings.dist.py), so a service token never
    reaches it; any other header is left to the classes after it, so an OSS token is never accepted here.

    * A malformed, unknown, regenerated or revoked token is refused as "Invalid token." and counted against
      SERVICE_TOKEN_FAILURE_RATE per client address; over the limit every service token from that address gets 429
      before the database is read. A refused token never falls through to another class.
    * An inactive (disabled) service user and an expired token are refused.
    * While API tokens are off for this instance (System Settings, seeded from DD_API_TOKENS_ENABLED), service
      tokens are not accepted either.

    The token is never logged. Refusals answer 403, as OSS token refusals do (SessionAuthentication, listed first,
    has no WWW-Authenticate header).
    """

    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if len(parts) == 2 and parts[0].lower() == SERVICE_TOKEN_KEYWORD.encode() \
                and service_users.is_service_token(parts[1].decode("latin-1")):
            if not get_behaviour_setting("API_TOKENS_ENABLED"):
                return None
            return self.authenticate_token(request, parts[1].decode("latin-1"))
        return None

    @staticmethod
    def failures(request, *, increment):
        """This address's failed tokens in the current window: {"count", "limit", ...} (django-ratelimit's usage)."""
        return get_usage(request=request, group=SERVICE_TOKEN_RATE_GROUP,
                         key=lambda _group, _request: _request.META.get("REMOTE_ADDR", ""),
                         rate=getattr(settings, "PRO_SERVICE_USER_FAILURE_RATE", SERVICE_TOKEN_FAILURE_RATE),
                         method=ALL, increment=increment)

    def authenticate_token(self, request, token):
        usage = self.failures(request, increment=False)
        if usage is not None and usage["count"] >= usage["limit"]:  # the limit's worth of failures already
            raise Throttled
        service_user = service_users.resolve(token)
        if service_user is None:
            self.failures(request, increment=True)
            raise AuthenticationFailed(str(SERVICE_INVALID_TOKEN))
        user = service_user.user
        if not user.is_active:
            raise AuthenticationFailed(str(SERVICE_INACTIVE))
        if service_users.is_expired(service_user):
            raise AuthenticationFailed(str(SERVICE_EXPIRED))
        service_users.record_use(service_user, request.META.get("REMOTE_ADDR"))
        return user, service_user


# The OpenAPI component name it shares with OSS TokenAuthentication (see the scheme below)
set_override(ServiceUserTokenAuthentication, "suppress_collision_warning", value=True)


class ServiceUserTokenAuthenticationScheme(OpenApiAuthenticationExtension):

    """
    The same header as OSS TokenAuthentication, so the same scheme: registered under its name with its definition
    (the name collision is expected, so not warned about), and adding no security requirement of its own (the OSS token
    class adds tokenAuth). The generated schema is unchanged.
    """

    target_class = "dojo.pro.identity.authentication.ServiceUserTokenAuthentication"
    name = "tokenAuth"

    def get_security_requirement(self, auto_schema):
        return None

    def get_security_definition(self, auto_schema):
        return build_bearer_security_scheme_object(header_name="Authorization", token_prefix="Token")  # noqa: S106 -- the keyword, not a token
