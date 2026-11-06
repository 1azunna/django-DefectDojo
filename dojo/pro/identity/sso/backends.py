"""
The SSO authentication backends (listed in AUTHENTICATION_BACKENDS by one Pro: block in settings.dist.py).

One subclass per social-core backend Pro offers, keeping each backend's ``name`` so the callback paths stay
``/complete/<name>/``. ``ProBackendMixin`` makes them read their configuration from ``IdentityProviderConfig``
instead of Django settings, send every request through the SSO egress policy (sso/http.py), and refuse a provider
that is not enabled. They import cleanly and stay inert with no configuration row.

ID token validation (signature against the provider's JWKS, ``iss``, ``aud``, ``exp``, ``iat``, nonce) and the
``state`` check are social-core's own and are not changed here.
"""
import requests
from django.conf import settings
from social_core.backends.auth0 import Auth0OAuth2
from social_core.backends.azuread_tenant import AzureADTenantOAuth2
from social_core.backends.github_enterprise import GithubEnterpriseOAuth2
from social_core.backends.gitlab import GitLabOAuth2
from social_core.backends.google import GoogleOAuth2
from social_core.backends.keycloak import KeycloakOAuth2
from social_core.backends.okta import OktaOAuth2
from social_core.backends.open_id_connect import OpenIdConnectAuth
from social_core.exceptions import AuthConfigurationError, AuthPolicyError, AuthProviderError
from social_core.utils import http_error, redact_request_error, user_agent

from dojo.pro.connectors.egress import EgressConfigError
from dojo.pro.identity import providers
from dojo.pro.identity.sso import http
from dojo.utils_ssrf import SSRFError

# Settings every Pro backend answers itself, whatever Django settings hold
FIXED_SETTINGS = {
    "REQUESTS_TIMEOUT": http.TIMEOUT,
    "URLOPEN_TIMEOUT": http.TIMEOUT,
    "PROXIES": None,
    "VERIFY_SSL": True,
    # The provider's stable subject identifier only: never re-key an association on a username or email claim
    "ID_KEY": None,
    "LEGACY_ID_KEYS": (),
    "ALLOW_UNVERIFIED_LEGACY_UID_MIGRATION": False,
    "USE_UNIQUE_USER_ID": True,
    "SESSION_EXPIRATION": False,  # the session lasts the Session Age, not the provider's token lifetime
}
# extra_data keeps none of the provider's tokens: Pro never calls the provider on the user's behalf
DROPPED_EXTRA_DATA = frozenset({"access_token", "refresh_token", "id_token", "token_type", "expires", "expires_in",
                                "expires_on", "auth_time", "code", "scope", "resource"})


def session_age():
    """The saved Session Age in seconds, or None (the platform default) as at a password sign-in."""
    from dojo.pro.governance.services import effective_login_settings  # noqa: PLC0415 -- lazy import, avoids circular dependency

    if settings.SESSION_EXPIRE_AT_BROWSER_CLOSE:
        return None
    policy = effective_login_settings()
    return policy.session_age if policy.saved else None


class ProBackendMixin:
    pro_key = ""
    pro_settings: dict = {}

    @property
    def pro_spec(self):
        return providers.spec_for(self.pro_key)

    def pro_values(self):
        row = providers.saved_rows().get(self.pro_key)
        return providers.row_values(row) if row is not None else {}

    def setting(self, name, default=None):
        if name in FIXED_SETTINGS:
            return FIXED_SETTINGS[name]
        if name in self.pro_settings:
            return self.pro_settings[name]
        if name == "MAX_SESSION_LENGTH":
            # social_django sets the session expiry after login(); without this it would undo Login Settings'
            # Session Age, which governance applies at user_logged_in
            return session_age()
        spec = self.pro_spec
        if name == "KEY":
            return self.pro_values().get("key") or None
        if name == "SECRET":
            return providers.client_secret(self.pro_key) or None
        for field in spec.fields:
            if field.setting == name:
                value = self.pro_values().get(field.name)
                if field.kind == "list":
                    return [item.strip() for item in (value or "").split(",") if item.strip()]
                return value or default
        return super().setting(name, default)

    def pro_enabled(self):
        return providers.enabled_state_for_backend(self.name) is not None

    def pro_refuse_disabled(self, stage):
        if not self.pro_enabled():
            raise AuthPolicyError(self, code="authentication_disallowed", stage=stage)

    def start(self):
        self.pro_refuse_disabled("begin")
        return super().start()

    def auth_complete(self, *args, **kwargs):
        self.pro_refuse_disabled("callback")
        return super().auth_complete(*args, **kwargs)

    def auth_allowed(self, response, details):
        return self.pro_enabled() and super().auth_allowed(response, details)

    def get_legacy_user_identifiers(self, details, response):
        """No legacy identifiers (social-core's username or email keys): an association is found by its uid only."""
        return []

    def get_legacy_social_auth(self, uid, id_key, response, user=None):
        return None

    def extra_data(self, user, uid, response, details, pipeline_kwargs):
        data = super().extra_data(user, uid, response, details, pipeline_kwargs)
        return {name: value for name, value in data.items() if name not in DROPPED_EXTRA_DATA}

    def request(self, url, *, method="GET", headers=None, data=None, json=None, auth=None, params=None, timeout=None,
                stage="user_info"):
        """social-core's BaseAuth.request (6.2.0), sent through the SSO egress policy instead of requests.request."""
        headers = {} if headers is None else dict(headers)
        if self.SEND_USER_AGENT and "User-Agent" not in headers:
            headers["User-Agent"] = user_agent()
        try:
            response = http.send(method, url, headers=headers, data=data, json=json, auth=auth, params=params,
                                 timeout=min(timeout or http.TIMEOUT, http.TIMEOUT))
        except EgressConfigError as error:
            raise AuthConfigurationError(self, code="invalid_setting", parameter=http.ALLOWED_HOSTS_SETTING,
                                         stage=stage) from error
        except (SSRFError, http.RedirectRefusedError) as error:
            raise AuthProviderError(self, code="connection_failed", stage=stage) from error
        except requests.exceptions.SSLError as error:
            redact_request_error(error, request_url=url)
            raise AuthProviderError(self, code="tls_error", stage=stage) from error
        except requests.Timeout as error:
            redact_request_error(error, request_url=url)
            raise AuthProviderError(self, code="timeout", stage=stage) from error
        except (requests.exceptions.InvalidURL, requests.exceptions.InvalidSchema,
                requests.exceptions.MissingSchema) as error:
            redact_request_error(error, request_url=url)
            raise AuthConfigurationError(self, code="invalid_setting", parameter="url", stage=stage) from error
        except requests.RequestException as error:
            redact_request_error(error, request_url=url)
            raise AuthProviderError(self, code="connection_failed", stage=stage) from error
        try:
            response.raise_for_status()
        except requests.HTTPError as error:
            redact_request_error(error, request_url=url)
            raise http_error(self, error, stage=stage) from error
        return response


class ProOpenIdConnectAuth(ProBackendMixin, OpenIdConnectAuth):
    pro_key = "oidc"
    pro_settings = {"USE_PKCE": True, "PKCE_CODE_CHALLENGE_METHOD": "S256"}

    def oidc_endpoint(self):
        return (self.setting("OIDC_ENDPOINT") or "").rstrip("/")


class ProGoogleOAuth2(ProBackendMixin, GoogleOAuth2):
    pro_key = "google"


class ProAzureADTenantOAuth2(ProBackendMixin, AzureADTenantOAuth2):
    pro_key = "azuread"
    pro_settings = {"USE_PKCE": True, "PKCE_CODE_CHALLENGE_METHOD": "S256"}


class ProOktaOAuth2(ProBackendMixin, OktaOAuth2):
    pro_key = "okta"


class ProKeycloakOAuth2(ProBackendMixin, KeycloakOAuth2):
    pro_key = "keycloak"


class ProAuth0OAuth2(ProBackendMixin, Auth0OAuth2):
    pro_key = "auth0"


class ProGitLabOAuth2(ProBackendMixin, GitLabOAuth2):
    pro_key = "gitlab"


class ProGithubEnterpriseOAuth2(ProBackendMixin, GithubEnterpriseOAuth2):
    pro_key = "github_enterprise"


BACKENDS = (ProOpenIdConnectAuth, ProGoogleOAuth2, ProAzureADTenantOAuth2, ProOktaOAuth2, ProKeycloakOAuth2,
            ProAuth0OAuth2, ProGitLabOAuth2, ProGithubEnterpriseOAuth2)
