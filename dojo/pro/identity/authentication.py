"""HTTP Basic auth that refuses accounts with MFA: a password alone must not reach the API."""
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from rest_framework.exceptions import AuthenticationFailed

from dojo.pro.identity import mfa
from dojo.pro.identity.constants import BASIC_REFUSAL
from dojo.user.authentication import DojoBasicAuthentication


class MFABasicAuthentication(DojoBasicAuthentication):

    """DojoBasicAuthentication, plus: an account with MFA is refused even with the right password."""

    def authenticate_credentials(self, userid, password, request=None):
        user, auth = super().authenticate_credentials(userid, password, request)
        if mfa.is_enrolled(user):
            raise AuthenticationFailed(str(BASIC_REFUSAL))
        return user, auth


class MFABasicAuthenticationScheme(OpenApiAuthenticationExtension):

    """Registered under the same name as DojoBasicAuthenticationScheme, so the generated schema is unchanged."""

    target_class = "dojo.pro.identity.authentication.MFABasicAuthentication"
    name = "basicAuth"

    def get_security_definition(self, auto_schema):
        return {"type": "http", "scheme": "basic"}
