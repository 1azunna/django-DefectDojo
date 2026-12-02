"""
SSO core: the provider registry and settings pages, the Pro backends, the linking rules, and sign-in through a fake
identity provider.

No real network: the identity provider is faked at ``requests.Session.request`` (the method every request of the SSO
egress session goes through) with an expected-request table, ID tokens are RS256-signed with a key generated here and
served from a JWKS built from it, host names resolve through a fake resolver, and every socket connect is refused and
recorded (each test asserts there was none unless it says otherwise).
"""
import base64
import json
import socket
import time
from importlib import import_module
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.apps import apps as django_apps
from django.conf import settings
from django.contrib.auth.models import Permission
from django.core.cache import cache
from django.db import connection
from django.db.models.signals import post_save
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from social_core.backends.open_id_connect import OpenIdConnectAuth
from social_core.backends.utils import OIDCDiscoveryMixin
from social_core.exceptions import AuthResponseError
from social_django.models import Association, UserSocialAuth
from social_django.utils import load_backend, load_strategy

from dojo.authorization.models import Dojo_Group_Member, Global_Role, Product_Member
from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, UserContactInfo
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.governance.models import LoginSettings
from dojo.pro.identity import mfa, providers
from dojo.pro.identity.models import (
    IdentityProviderConfig,
    MFADevice,
    MFASettings,
    SSOIdentityTombstone,
    SSOLinkedAccount,
)
from dojo.pro.identity.sso import backends, http, pipeline, services
from dojo.utils import dojo_crypto_encrypt
from dojo.utils_ssrf import SSRFError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.sensei_fakes import ConnectRecorder
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_identity_mfa import totp_code

PASSWORD = "correct-horse-battery-staple"
ISSUER = "https://idp.example.com"
CLIENT_ID = "dd-client"
SECRET = "s3cret-value-never-shown"
NEW_SECRET = "an0ther-s3cret-value"
DISCOVERY = f"{ISSUER}/.well-known/openid-configuration"
AUTHORIZE = f"{ISSUER}/authorize"
TOKEN = f"{ISSUER}/token"
USERINFO = f"{ISSUER}/userinfo"
JWKS = f"{ISSUER}/jwks"
PUBLIC_IP = "93.184.216.34"
GENERIC = "Sign-in with OpenID Connect failed. Ask an administrator to check Connect › Diagnostics."  # noqa: RUF001
WRITES = ("INSERT", "UPDATE", "DELETE")


JOSE = "jos" + chr(0x00E9)  # precomposed e-acute


def fullwidth(text):
    """The fullwidth form of ASCII letters (U+FF01..U+FF5E): NFKC maps each back to its ASCII letter."""
    return "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch for ch in text)


def _b64(number):
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwk(key, kid):
    numbers = key.public_key().public_numbers()
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": _b64(numbers.n), "e": _b64(numbers.e)}


def json_response(url, status=200, body=None, headers=None):
    response = requests.Response()
    response.status_code = status
    response.url = url
    response._content = json.dumps(body if body is not None else {}).encode()
    response.headers["Content-Type"] = "application/json"
    for name, value in (headers or {}).items():
        response.headers[name] = value
    return response


class FakeIdP:

    """
    The identity provider, at requests.Session.request. ``routes`` maps (method, URL without query) to a response
    builder (a dict body, or a callable taking the recorded request). Every request is recorded; one outside the
    table is recorded in ``unexpected`` and answered 599.
    """

    def __init__(self, routes):
        self.routes = dict(routes)
        self.requests = []
        self.unexpected = []

    def __call__(self, session, method, url, **kwargs):
        record = {"method": method, "url": url, **kwargs}
        self.requests.append(record)
        base = url.split("?", 1)[0]
        route = self.routes.get((method, base))
        if route is None:
            self.unexpected.append(f"{method} {url}")
            return json_response(url, 599)
        if callable(route):
            route = route(record)
        if isinstance(route, requests.Response):
            return route
        return json_response(url, 200, route)

    def urls(self):
        return [f"{r['method']} {r['url'].split('?', 1)[0]}" for r in self.requests]


class SSOWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = cls.make_user("sso-admin", is_superuser=True, is_staff=True)
        cls.staff = cls.make_user("sso-staff", is_staff=True)
        cls.reader = cls.make_user("sso-reader", email="reader@example.com")
        cls.inactive = cls.make_user("sso-inactive", is_active=False)

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.signing_key = new_key()  # built when the tests run, never at import
        cls.other_key = new_key()

    @staticmethod
    def make_user(username, **fields):
        user = Dojo_User.objects.create(username=username, **fields)
        user.set_password(PASSWORD)
        user.save()
        UserContactInfo.objects.get_or_create(user=user)
        return user

    def setUp(self):
        super().setUp()
        cache.clear()
        reset_l1_cache()
        # social-core caches discovery documents and signing keys per class and URL, across tests
        OIDCDiscoveryMixin.get_openid_configuration.invalidate()
        OpenIdConnectAuth.get_jwks_keys_for_uri.invalidate()
        self.recorder = ConnectRecorder()
        self.enterContext(self.recorder.installed())
        self.addCleanup(lambda: self.assertEqual([], self.recorder.addresses))
        self.resolved = []
        self.addresses = {}
        self.enterContext(patch("socket.getaddrinfo", side_effect=self.getaddrinfo))
        self.enterContext(patch("dojo.announcement.os_message.fetch_os_message", return_value=None))
        self.claims = {"sub": "idp-sub-1", "preferred_username": "sso-reader", "email": "reader@example.com",
                       "email_verified": True, "given_name": "Rita", "family_name": "Reader"}
        self.token_overrides = {}
        self.userinfo = None
        self.idp = FakeIdP(self.idp_routes())
        self.enterContext(patch("requests.Session.request", autospec=True, side_effect=self.idp))
        self.addCleanup(lambda: self.assertEqual([], self.idp.unexpected))

    def getaddrinfo(self, host, port, *args, **kwargs):
        self.resolved.append(host)
        address = self.addresses.get(host, PUBLIC_IP)
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (address, port))]

    # --- the identity provider -----------------------------------------------------------------------

    def idp_routes(self):
        return {
            ("GET", DISCOVERY): {
                "issuer": ISSUER, "authorization_endpoint": AUTHORIZE, "token_endpoint": TOKEN,
                "userinfo_endpoint": USERINFO, "jwks_uri": JWKS,
                "token_endpoint_auth_methods_supported": ["client_secret_post"],
                "claims_supported": ["sub", "email", "preferred_username", "given_name", "family_name"]},
            ("GET", JWKS): lambda _request: {"keys": [jwk(self.signing_key, "k1")]},
            ("POST", TOKEN): self.token_response,
            ("GET", USERINFO): lambda _request: dict(self.userinfo if self.userinfo is not None
                                                    else {"sub": self.claims["sub"]}),
        }

    def id_token(self, nonce, *, key=None, **overrides):
        now = int(time.time())
        payload = {"iss": ISSUER, "aud": CLIENT_ID, "iat": now, "exp": now + 300, "nonce": nonce, **self.claims}
        payload.update(overrides)
        return jwt.encode({k: v for k, v in payload.items() if v is not None}, key or self.signing_key,
                          algorithm="RS256", headers={"kid": "k1"})

    def token_response(self, request):
        nonce = self.nonce_for(request)
        overrides = dict(self.token_overrides)
        key = overrides.pop("key", None)
        return {"access_token": "idp-access-token", "token_type": "Bearer", "refresh_token": "idp-refresh-token",
                "id_token": self.id_token(nonce, key=key, **overrides)}

    def nonce_for(self, request):
        return self.last_authorize_params.get("nonce", [""])[0]

    # --- configuration -------------------------------------------------------------------------------

    def configure_oidc(self, *, enabled=True, claim_mapping=None, **values):
        spec = providers.spec_for("oidc")
        values = {"key": CLIENT_ID, "oidc_endpoint": ISSUER, **values}
        row = services.save_provider(spec, values, secret=SECRET, enabled=enabled,
                                     claim_mapping=claim_mapping if claim_mapping is not None else [
                                         {"claim": c, "field": f} for c, f in providers.STANDARD_CLAIMS],
                                     user=self.admin)
        reset_l1_cache()
        return row

    def login_settings(self, **values):
        LoginSettings.objects.update_or_create(pk=1, defaults={"session_age": 1209600, **values})
        reset_l1_cache()

    # --- the browser ---------------------------------------------------------------------------------

    def begin(self, client=None, next_url=None, backend="oidc"):
        client = client or self.client
        data = {"next": next_url} if next_url is not None else {}
        response = client.post(reverse("social:begin", args=[backend]), data)
        if response.status_code == 302 and response["Location"].startswith(AUTHORIZE):
            self.last_authorize_params = parse_qs(urlsplit(response["Location"]).query)
        return response

    def complete(self, client=None, **params):
        client = client or self.client
        query = {"code": "the-code", "state": self.last_authorize_params["state"][0], **params}
        return client.get(reverse("social:complete", args=["oidc"]) + "?" + urlencode(
            {k: v for k, v in query.items() if v is not None}))

    def sign_in(self, client=None, next_url=None):
        response = self.begin(client, next_url)
        self.assertEqual(302, response.status_code, response.content[:300])
        return self.complete(client)

    def signed_in_as(self, client=None):
        return (client or self.client).session.get("_auth_user_id")

    def assert_refused(self, response, client=None):
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(reverse("login")), response["Location"])
        self.assertIsNone(self.signed_in_as(client))
        page = (client or self.client).get(response["Location"])
        self.assertContains(page, GENERIC)


class SSORegistryTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SSOWorld):
    def test_gallery_contract_matches_pro(self):
        self.configure_oidc()
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_authorization_providers_data"))
        self.assertEqual(200, response.status_code)
        payload = response.json()
        self.assertEqual({"providers", "configured_count", "enabled_count"}, set(payload))
        routes = {p["key"]: p["settings_route"] for p in payload["providers"]}
        self.assertEqual({
            "saml": "settings/saml", "oidc": "settings/oidc", "google": "settings/oauth?provider=google",
            "azuread": "settings/oauth?provider=azure_ad", "okta": "settings/oauth?provider=okta",
            "keycloak": "settings/oauth?provider=keycloak", "auth0": "settings/oauth?provider=auth_zero",
            "gitlab": "settings/oauth?provider=gitlab", "github_enterprise": "settings/oauth?provider=github_enterprise",
            "ldap": "settings/ldap", "scim": "settings/scim"}, routes)
        for provider in payload["providers"]:
            self.assertTrue({"key", "name", "protocol", "kind", "beta", "enabled", "configured",
                             "settings_route"} <= set(provider))
        oidc = next(p for p in payload["providers"] if p["key"] == "oidc")
        self.assertEqual(("OpenID Connect", "OpenID Connect", "authentication", True, True),
                         (oidc["name"], oidc["protocol"], oidc["kind"], oidc["configured"], oidc["enabled"]))
        self.assertEqual((1, 1), (payload["configured_count"], payload["enabled_count"]))
        body = response.content.decode()
        self.assertNotIn(SECRET, body)
        self.assertNotIn("AES.", body)
        # The gallery page: OIDC under Configured, linking to its settings page; the rest under Available
        page = self.client.get(reverse("pro_authorization_providers")).content.decode()
        self.assertIn(f'href="{reverse("pro_sso_oidc_settings")}"', page)
        self.assertIn(f'href="{reverse("pro_sso_oauth_settings")}?provider=azure_ad"', page)
        self.assertIn(f'href="{reverse("pro_sso_scim_settings")}"', page)  # SCIM has its page (P4 4.6 part 3)
        self.assertNotIn(SECRET, page)

    def test_backends_import_cleanly_and_stay_inert_without_configuration(self):
        request = self.client.get(reverse("login")).wsgi_request
        strategy = load_strategy(request)
        for backend_class in backends.BACKENDS:
            backend = load_backend(strategy, backend_class.name, redirect_uri="/complete/x/")
            self.assertIsInstance(backend, backend_class)
            self.assertIsNone(backend.setting("KEY"), backend_class.name)
            self.assertIsNone(backend.setting("SECRET"), backend_class.name)
            self.assertFalse(backend.pro_enabled())
        page = self.client.get(reverse("login"))
        self.assertEqual(200, page.status_code)
        self.assertNotContains(page, "data-pro-sso-buttons")

    def test_sso_pages_are_superuser_only(self):
        urls = [reverse("pro_sso_oidc_settings"), reverse("pro_sso_oidc_settings_data"),
                reverse("pro_sso_oauth_settings") + "?provider=google"]
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            for url in urls:
                assert_denied(self, self.client.get(url))
            assert_denied(self, self.client.post(reverse("pro_sso_validate", args=["oidc"])))
        self.client.force_login(self.admin)
        for url in urls:
            self.assertEqual(200, self.client.get(url).status_code, url)
        for query in ("", "?provider=nope", "?provider=oidc", "?provider=saml"):
            self.assertEqual(404, self.client.get(reverse("pro_sso_oauth_settings") + query).status_code, query)
        self.assertEqual(404, self.client.post(reverse("pro_sso_validate", args=["scim"])).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_sso_validate", args=["oidc"])).status_code)
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.admin)
        self.assertEqual(403, csrf_client.post(reverse("pro_sso_validate", args=["oidc"])).status_code)

    def test_get_writes_nothing_but_the_session(self):
        self.configure_oidc()
        self.client.force_login(self.admin)
        urls = [reverse("pro_authorization_providers"), reverse("pro_authorization_providers_data"),
                reverse("pro_sso_oidc_settings"), reverse("pro_sso_oidc_settings_data")]
        urls += [f"{reverse('pro_sso_oauth_settings')}?provider={spec.query_value}"
                 for spec in providers.PAGE_SPECS if spec.query_value]
        for url in urls:
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [q["sql"] for q in ctx.captured_queries
                      if q["sql"].lstrip().upper().startswith(WRITES) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)
        self.client.logout()
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual(200, self.client.get(reverse("login")).status_code)
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries if q["sql"].lstrip().upper().startswith(WRITES)
                              and "django_session" not in q["sql"]])
        self.assertEqual([], self.idp.requests)  # no page load calls the identity provider


class SSOSettingsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SSOWorld):
    def oidc_post(self, **overrides):
        data = {"key": CLIENT_ID, "secret": SECRET, "oidc_endpoint": ISSUER, "enabled": "on",
                "claims-TOTAL_FORMS": "1", "claims-INITIAL_FORMS": "0", "claims-0-claim": "email",
                "claims-0-field": "email"}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def test_secret_write_only_and_encrypted(self):
        self.client.force_login(self.admin)
        with self.assertLogs("dojo", level="DEBUG") as logs:
            response = self.client.post(reverse("pro_sso_oidc_settings"), self.oidc_post())
            self.assertEqual(302, response.status_code)
            row = IdentityProviderConfig.objects.get(key="oidc")
            self.assertNotEqual(SECRET, row.secret)
            self.assertTrue(row.secret.startswith("AES.2:"))
            self.assertNotIn(SECRET, json.dumps(row.settings))
            self.assertEqual(SECRET, providers.client_secret("oidc"))
            page = self.client.get(reverse("pro_sso_oidc_settings")).content.decode()
            data = self.client.get(reverse("pro_sso_oidc_settings_data")).json()
        self.assertNotIn(SECRET, page)
        self.assertNotIn(row.secret, page)
        self.assertIn('name="secret"', page)
        self.assertEqual({"oidc_endpoint": ISSUER, "oidc_client_id": CLIENT_ID, "oidc_client_secret": "",
                          "oidc_enabled": True}, data)
        self.assertFalse(any(SECRET in line for line in logs.output))
        # A blank secret keeps the stored one
        response = self.client.post(reverse("pro_sso_oidc_settings"), self.oidc_post(secret=""))
        self.assertEqual(302, response.status_code)
        self.assertEqual(row.secret, IdentityProviderConfig.objects.get(key="oidc").secret)
        # The audit trail has no secret column and no secret value; it shows when the secret changed
        from dojo.pro.identity.models import IdentityProviderConfigEvent  # noqa: PLC0415 -- generated by pghistory
        columns = {f.name for f in IdentityProviderConfigEvent._meta.fields}
        self.assertNotIn("secret", columns)
        self.assertIn("secret_updated_at", columns)
        events = list(IdentityProviderConfigEvent.objects.values())
        self.assertTrue(events)
        dumped = json.dumps(events, default=str)
        self.assertNotIn(SECRET, dumped)
        self.assertNotIn(row.secret, dumped)

    def test_secret_required_when_bound_field_changes(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_sso_oidc_settings"), self.oidc_post(secret=""))
        self.assertContains(response, "Enter the client secret.")
        self.assertFalse(IdentityProviderConfig.objects.exists())
        self.assertEqual(302, self.client.post(reverse("pro_sso_oidc_settings"), self.oidc_post()).status_code)
        stored = IdentityProviderConfig.objects.get().secret
        for changed in ({"key": "other-client"}, {"oidc_endpoint": "https://other-idp.example.com"}):
            response = self.client.post(reverse("pro_sso_oidc_settings"), self.oidc_post(secret="", **changed))
            self.assertEqual(200, response.status_code, changed)
            self.assertContains(response, "Enter the secret again")
            row = IdentityProviderConfig.objects.get()
            self.assertEqual((CLIENT_ID, ISSUER), (row.settings["key"], row.settings["oidc_endpoint"]))
        response = self.client.post(reverse("pro_sso_oidc_settings"),
                                    self.oidc_post(secret=NEW_SECRET, key="other-client"))
        self.assertEqual(302, response.status_code)
        row = IdentityProviderConfig.objects.get()
        self.assertNotEqual(stored, row.secret)
        self.assertEqual(NEW_SECRET, providers.client_secret("oidc"))
        # A row whose bound values changed without the form (no new secret) never sends the old secret
        IdentityProviderConfig.objects.filter(pk=row.pk).update(settings={**row.settings, "key": "third-client"})
        reset_l1_cache()
        self.assertEqual("", providers.client_secret("oidc"))
        self.assertFalse(providers.get_provider("oidc").configured)
        self.assertEqual([], providers.enabled_sso_providers())

    def test_settings_form_rules(self):
        self.client.force_login(self.admin)
        url = reverse("pro_sso_oidc_settings")
        for endpoint, message in (("http://idp.example.com", "https://"),
                                  ("https://user:pw@idp.example.com", "without credentials"),
                                  ("https://idp.example.com/?x=1", "without credentials")):
            response = self.client.post(url, self.oidc_post(oidc_endpoint=endpoint))
            self.assertContains(response, message, msg_prefix=endpoint)
        response = self.client.post(url, self.oidc_post(**{"claims-TOTAL_FORMS": "2", "claims-1-claim": "upn",
                                                            "claims-1-field": "email"}))
        self.assertContains(response, "A DefectDojo field may be fed by one claim only.")
        self.assertFalse(IdentityProviderConfig.objects.exists())
        google = f"{reverse('pro_sso_oauth_settings')}?provider=google"
        response = self.client.post(google, {"key": "g", "secret": "x"})
        self.assertContains(response, "Enter at least one whitelisted domain or email address.")
        response = self.client.post(google, {"key": "g", "secret": "x", "whitelisted_domains": "a.example, b.example"})
        self.assertContains(response, "without spaces")
        response = self.client.post(google, {"key": "g", "secret": "x", "whitelisted_domains": "example.com",
                                             "enabled": "on"})
        self.assertEqual(302, response.status_code)
        self.assertTrue(providers.get_provider("google").enabled)
        keycloak = f"{reverse('pro_sso_oauth_settings')}?provider=keycloak"
        response = self.client.post(keycloak, {"key": "k", "secret": "x", "public_key": "not-a-key",
                                               "authorization_url": "https://kc.example.com/auth",
                                               "access_token_url": "https://kc.example.com/token"})
        self.assertContains(response, "public key")

    def test_validate_reports_without_saving(self):
        self.configure_oidc(enabled=False)
        before = list(IdentityProviderConfig.objects.values())
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.post(reverse("pro_sso_validate", args=["oidc"]), self.oidc_post(
                secret="", **{"claims-0-claim": "groups_not_listed"}))
        self.assertEqual(200, response.status_code)
        result = response.json()
        self.assertEqual("http://testserver/complete/oidc/", result["redirect_uri"])
        statuses = {check["check"]: check["status"] for check in result["checks"]}
        self.assertEqual("ok", statuses["Discovery document"])
        self.assertEqual("ok", statuses["Issuer"])
        self.assertEqual("ok", statuses["Signing keys"])
        self.assertEqual("warning", statuses["Claim mapping"])
        self.assertEqual("ok", statuses["Client Secret"])
        self.assertEqual(["GET https://idp.example.com/.well-known/openid-configuration",
                          "GET https://idp.example.com/jwks"], self.idp.urls())
        self.assertTrue(all(r["allow_redirects"] is False and r["timeout"] <= 10 for r in self.idp.requests))
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries
                              if q["sql"].lstrip().upper().startswith(WRITES) and "django_session" not in q["sql"]])
        self.assertEqual(before, list(IdentityProviderConfig.objects.values()))
        self.assertNotIn(SECRET, response.content.decode())
        # A wrong issuer is an error; nothing is saved either
        self.idp.routes["GET", DISCOVERY] = {**self.idp_routes()["GET", DISCOVERY], "issuer": "https://evil.example"}
        OIDCDiscoveryMixin.get_openid_configuration.invalidate()
        result = self.client.post(reverse("pro_sso_validate", args=["oidc"]), self.oidc_post(secret="")).json()
        self.assertEqual("error", {c["check"]: c["status"] for c in result["checks"]}["Issuer"])
        self.assertEqual(before, list(IdentityProviderConfig.objects.values()))

    def test_private_address_refused(self):
        self.addresses["kc.corp.example"] = "10.1.2.3"
        self.addresses["meta.corp.example"] = "169.254.169.254"
        self.client.force_login(self.admin)
        url = f"{reverse('pro_sso_oauth_settings')}?provider=keycloak"
        public_key = self.signing_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        data = {"key": "k", "secret": "x", "public_key": public_key, "enabled": "on",
                "authorization_url": "https://kc.corp.example/auth", "access_token_url": "https://kc.corp.example/token"}
        response = self.client.post(url, data)
        self.assertContains(response, "non-public address 10.1.2.3")
        self.assertFalse(IdentityProviderConfig.objects.exists())
        with override_settings(PRO_SSO_ALLOWED_HOSTS=["*.corp.example"]):
            self.assertEqual(302, self.client.post(url, data).status_code)
            # Loopback, link-local and metadata stay refused whatever the list holds
            response = self.client.post(url, {**data, "access_token_url": "https://meta.corp.example/token"})
            self.assertContains(response, "never permitted")
        reset_l1_cache()
        self.assertTrue(providers.get_provider("keycloak").enabled)
        # The real egress session (the fake transport removed): a sign-in to the private host is refused before
        # any connection while the host is not listed, and connects once it is
        self.client.logout()
        response = self.client.post(reverse("social:begin", args=["keycloak"]))
        self.assertTrue(response["Location"].startswith("https://kc.corp.example/auth?"), response["Location"])
        state = parse_qs(urlsplit(response["Location"]).query)["state"][0]
        with patch("requests.Session.request", new=ORIGINAL_SESSION_REQUEST):
            callback = reverse("social:complete", args=["keycloak"]) + "?" + urlencode({"code": "c", "state": state})
            response = self.client.get(callback)
            self.assertEqual(302, response.status_code)
            self.assertIsNone(self.signed_in_as())
            self.assertContains(self.client.get(response["Location"]),
                                "Sign-in with Keycloak failed. Ask an administrator to check Connect")
            self.assertEqual([], self.recorder.addresses)
            with self.assertRaises(SSRFError) as refused:
                http.send("POST", "https://kc.corp.example/token", data={"code": "c"})
            self.assertIn("non-public address 10.1.2.3", str(refused.exception))
            self.assertEqual([], self.recorder.addresses)
            with override_settings(PRO_SSO_ALLOWED_HOSTS=["kc.corp.example"]), \
                    self.assertRaises(requests.ConnectionError):
                http.send("POST", "https://kc.corp.example/token", data={"code": "c"})
            self.assertEqual(["10.1.2.3"], self.recorder.addresses)  # allowed: the connection was attempted
            self.recorder.addresses.clear()
            with override_settings(PRO_SSO_ALLOWED_HOSTS=["*.corp.example"]), self.assertRaises(SSRFError) as refused:
                http.send("GET", "https://meta.corp.example/x")
            self.assertIn("never permitted", str(refused.exception))
            self.assertEqual([], self.recorder.addresses)


ORIGINAL_SESSION_REQUEST = requests.Session.request


class SSOSignInTest(SSOWorld):
    def test_disabled_provider_refuses_begin_and_complete(self):
        for state in ("missing", "disabled"):
            if state == "disabled":
                self.configure_oidc(enabled=False)
            self.assertEqual(404, self.client.post(reverse("social:begin", args=["oidc"])).status_code, state)
            self.assertEqual(404, self.client.get(reverse("social:complete", args=["oidc"]) + "?code=c&state=s")
                             .status_code, state)
            self.assertEqual(404, self.client.post(reverse("social:begin", args=["google-oauth2"])).status_code)
        self.assertEqual(404, self.client.post(reverse("social:begin", args=["nope"])).status_code)
        self.assertEqual(405, self.client.get(reverse("social:begin", args=["oidc"])).status_code)
        # A sign-in started while enabled cannot complete once the provider is turned off
        self.configure_oidc(enabled=True)
        self.assertEqual(302, self.begin().status_code)
        self.configure_oidc(enabled=False)
        self.assertEqual(404, self.complete().status_code)
        # The backend refuses on its own too (whatever URL routes to it)
        strategy = load_strategy(self.client.get(reverse("login")).wsgi_request)
        backend = load_backend(strategy, "oidc", redirect_uri="/complete/oidc/")
        with self.assertRaises(Exception) as refused:
            backend.start()
        self.assertEqual("authentication_disallowed", refused.exception.code)
        self.assertFalse(UserSocialAuth.objects.exists())
        self.assertIsNone(self.signed_in_as())

    def test_begin_needs_csrf_and_keeps_only_same_site_next(self):
        self.configure_oidc()
        csrf_client = Client(enforce_csrf_checks=True)
        self.assertEqual(403, csrf_client.post(reverse("social:begin", args=["oidc"])).status_code)
        response = self.begin(next_url="https://evil.example/steal")
        self.assertEqual(302, response.status_code)
        params = self.last_authorize_params
        self.assertEqual(["code"], params["response_type"])
        self.assertEqual([CLIENT_ID], params["client_id"])
        self.assertEqual(["http://testserver/complete/oidc/"], params["redirect_uri"])
        self.assertEqual(["S256"], params["code_challenge_method"])
        self.assertTrue(params["state"][0] and params["nonce"][0] and params["code_challenge"][0])
        self.assertNotIn("evil", response["Location"])
        response = self.complete()
        self.assertEqual(302, response.status_code)
        self.assertEqual(settings.LOGIN_REDIRECT_URL, response["Location"])  # the off-site next was dropped
        self.assertEqual(str(self.reader.pk), self.signed_in_as())

    def test_oidc_login_with_signed_id_token(self):
        self.configure_oidc()
        self.claims["sub"] = "idp-new-subject"
        self.claims["preferred_username"] = "sso-reader"
        response = self.begin(next_url="/product")
        self.assertEqual(302, response.status_code)
        response = self.complete()
        self.assertEqual(302, response.status_code)
        self.assertEqual("/product", response["Location"])
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        social = UserSocialAuth.objects.get(user=self.reader)
        self.assertEqual(("oidc", "idp-new-subject"), (social.provider, social.uid))
        stored = json.dumps(social.extra_data)
        for token in ("idp-access-token", "idp-refresh-token", "eyJ"):  # eyJ: the start of any JWT
            self.assertNotIn(token, stored)
        self.assertFalse({"access_token", "refresh_token", "id_token"} & set(social.extra_data))
        self.assertEqual(["GET https://idp.example.com/.well-known/openid-configuration",
                          "POST https://idp.example.com/token", "GET https://idp.example.com/jwks",
                          "GET https://idp.example.com/userinfo"], self.idp.urls())
        token_request = self.idp.requests[1]
        self.assertEqual(SECRET, token_request["data"]["client_secret"])
        self.assertEqual(CLIENT_ID, token_request["data"]["client_id"])
        self.assertTrue(token_request["data"]["code_verifier"])
        self.assertTrue(all(r["allow_redirects"] is False and r["timeout"] <= 10 for r in self.idp.requests))
        # The nonce is single-use: it is gone once the sign-in completed
        self.assertFalse(Association.objects.exists())

    def test_forged_or_expired_id_token_rejected(self):
        self.configure_oidc()
        cases = {"signed by another key": {"key": self.other_key}, "expired": {"exp": int(time.time()) - 120,
                                                                                "iat": int(time.time()) - 900},
                 "wrong audience": {"aud": "someone-else"}, "wrong issuer": {"iss": "https://evil.example"},
                 "no subject": {"sub": None}}
        for name, overrides in cases.items():
            with self.subTest(name):
                client = Client()
                self.token_overrides = overrides
                self.assert_refused(self.sign_in(client), client)
        self.assertFalse(UserSocialAuth.objects.exists())
        self.assertEqual(len(cases), DiagnosticEvent.objects.filter(source="sso", status="failed").count())

    def test_nonce_and_state_mismatch_rejected(self):
        self.configure_oidc()
        # The ID token carries another nonce
        self.nonce_for = lambda _request: "a-nonce-this-browser-never-got"
        self.assert_refused(self.sign_in())
        del self.nonce_for
        # The callback's state is not this browser's
        client = Client()
        self.begin(client)
        self.assert_refused(self.complete(client, state="forged-state"), client)
        # The callback has no state at all
        client = Client()
        self.begin(client)
        self.assert_refused(self.complete(client, state=None), client)
        # A callback replayed after a successful sign-in: its state was used up
        client = Client()
        self.assertEqual(302, self.sign_in(client).status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as(client))
        client.logout()
        self.assert_refused(self.complete(client), client)
        self.assertEqual(1, UserSocialAuth.objects.count())

    def test_claim_mapping_applies_and_missing_claim_keeps_standard(self):
        self.configure_oidc(claim_mapping=[{"claim": "upn", "field": "username"},
                                           {"claim": "department_name", "field": "last_name"},
                                           {"claim": "nickname", "field": "first_name"}])
        self.login_settings(create_user=True)
        self.claims.update({"sub": "mapped-1", "preferred_username": "standard-name", "upn": "mapped.user",
                            "nickname": "Nicky", "email": "mapped@example.com", "family_name": "Standard"})
        self.assertEqual(302, self.sign_in().status_code)
        user = Dojo_User.objects.get(username="mapped.user")
        self.assertEqual(("Nicky", "Standard", "mapped@example.com"), (user.first_name, user.last_name, user.email))
        self.assertFalse(Dojo_User.objects.filter(username="standard-name").exists())
        # With no mapping row, the standard claims are used
        self.client.logout()
        self.configure_oidc(claim_mapping=[])
        self.claims.update({"sub": "mapped-2", "preferred_username": "standard-two", "email": "two@example.com"})
        self.assertEqual(302, self.sign_in().status_code)
        self.assertTrue(Dojo_User.objects.filter(username="standard-two", email="two@example.com").exists())

    def test_existing_user_linking_rule(self):
        self.configure_oidc()
        # The verified email of one local account links it once, whatever the username claim says
        self.claims.update({"sub": "reader-sub", "preferred_username": "rita.at.idp"})
        client = Client()
        self.assertEqual(302, self.sign_in(client).status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as(client))
        self.assertFalse(Dojo_User.objects.filter(username="rita.at.idp").exists())
        # Afterwards the uid decides, whatever the claims say
        self.claims.update({"preferred_username": "sso-admin", "email_verified": False})
        client = Client()
        self.assertEqual(302, self.sign_in(client).status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as(client))
        self.assertFalse(Dojo_User.objects.get(pk=self.admin.pk).social_auth.exists())
        # Another identity with the linked account's verified email is refused: that account is an SSO account now
        self.claims.update({"sub": "intruder-sub", "preferred_username": "sso-reader", "email_verified": True})
        client = Client()
        self.assert_refused(self.sign_in(client), client)
        self.assertEqual(["reader-sub"], list(UserSocialAuth.objects.values_list("uid", flat=True)))

    def test_signed_in_session_cannot_link_an_identity(self):
        self.configure_oidc()
        self.claims.update({"sub": "attacker-sub", "preferred_username": "someone-else"})
        self.begin()
        self.client.force_login(self.staff)  # signed in between begin and the callback
        response = self.complete()
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(reverse("login")), response["Location"])
        self.assertFalse(UserSocialAuth.objects.exists())
        self.assertEqual(1, DiagnosticEvent.objects.filter(source="sso", status="failed").count())

    def test_unknown_user_created_only_when_create_user_on(self):
        self.configure_oidc()
        self.claims.update({"sub": "new-sub", "preferred_username": "brand.new", "email": "brand.new@example.com"})
        self.assert_refused(self.sign_in())
        self.assertFalse(Dojo_User.objects.filter(username="brand.new").exists())
        self.login_settings(create_user=True)
        self.assertEqual(302, self.sign_in().status_code)
        user = Dojo_User.objects.get(username="brand.new")
        self.assertEqual(str(user.pk), self.signed_in_as())
        self.assertFalse(user.is_superuser or user.is_staff)
        self.assertFalse(user.has_usable_password())
        self.assertFalse(user.user_permissions.exists())
        self.assertFalse(user.groups.exists())
        self.assertFalse(Global_Role.objects.filter(user=user).exists())
        self.assertFalse(Dojo_Group_Member.objects.filter(user=user).exists())
        self.assertFalse(Product_Member.objects.filter(user=user).exists())
        self.assertEqual(0, Permission.objects.filter(user=user).count())
        self.assertEqual("new-sub", UserSocialAuth.objects.get(user=user).uid)

    def test_failed_sign_in_rolls_back_account_changes(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        self.claims.update({"sub": "rollback-sub", "preferred_username": "rolled.back", "email": "rolled@example.com"})

        def fail_after_association(sender, instance, created, **kwargs):  # a test-only receiver
            if created:
                raise AuthResponseError(None, code="invalid_claim", stage="pipeline")

        post_save.connect(fail_after_association, sender=UserSocialAuth, dispatch_uid="test-sso-rollback")
        self.addCleanup(post_save.disconnect, sender=UserSocialAuth, dispatch_uid="test-sso-rollback")
        self.assert_refused(self.sign_in())
        self.assertFalse(Dojo_User.objects.filter(username="rolled.back").exists())
        self.assertFalse(UserSocialAuth.objects.exists())

    def test_failure_shows_generic_message_and_records_ledger(self):
        self.configure_oidc()
        self.begin(next_url="/product")
        evil = '<script>alert("idp")</script> Your account is locked, call 555'
        response = self.complete(code=None, error="access_denied", error_description=evil)
        self.assertEqual(302, response.status_code)
        self.assertEqual(reverse("login") + "?next=%2Fproduct", response["Location"])
        page = self.client.get(response["Location"])
        self.assertContains(page, GENERIC)
        body = page.content.decode()
        self.assertNotIn("account is locked", body)
        self.assertNotIn("alert(&quot;idp&quot;)", body)
        self.assertIsNone(self.signed_in_as())
        event = DiagnosticEvent.objects.get(source="sso")
        self.assertEqual(("failed", "login", "OpenID Connect"), (event.status, event.operation, event.provider))
        self.assertNotIn("account is locked", json.dumps(event.detail) + event.summary)
        self.assertFalse(UserSocialAuth.objects.exists())

    def test_buttons_only_for_enabled_providers(self):
        self.assertNotContains(self.client.get(reverse("login")), "data-pro-sso-buttons")
        self.configure_oidc(enabled=False)
        self.assertNotContains(self.client.get(reverse("login")), "data-pro-sso-buttons")
        self.configure_oidc()
        services.save_provider(providers.spec_for("gitlab"), {"key": "gl", "api_url": "https://gitlab.com"},
                               secret=SECRET, enabled=False)
        services.save_provider(providers.spec_for("keycloak"), {
            "key": "kc", "public_key": "x", "authorization_url": "https://kc.example.com/a",
            "access_token_url": "https://kc.example.com/t", "login_button_text": "Corporate Sign-in"},
            secret=SECRET, enabled=True)
        reset_l1_cache()
        page = self.client.get(reverse("login") + "?next=/product").content.decode()
        self.assertIn('action="/login/oidc/"', page)
        self.assertIn("Log In With OIDC", page)
        self.assertIn('action="/login/keycloak/"', page)
        self.assertIn("Corporate Sign-in", page)
        self.assertNotIn("/login/gitlab/", page)
        self.assertIn('name="next" value="/product"', page)
        self.assertLess(page.index("/login/oidc/"), page.index("/login/keycloak/"))  # registry order
        # Password login off: the buttons stay, the password button goes
        self.login_settings(classic_auth_enabled=False)
        page = self.client.get(reverse("login")).content.decode()
        self.assertIn('action="/login/oidc/"', page)
        self.assertNotIn('class="btn btn-primary login-btn"', page)


class SSOLoginPolicyTest(SSOWorld):
    def test_mfa_challenge_after_sso_for_enrolled_user(self):
        self.configure_oidc()
        secret = mfa.new_secret()
        MFADevice.objects.create(user=self.reader, secret=dojo_crypto_encrypt(secret), confirmed_at=timezone.now())
        response = self.sign_in(next_url="/product")
        self.assertEqual("/product", response["Location"])
        response = self.client.get("/product")
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(reverse("pro_mfa_challenge")), response["Location"])
        response = self.client.post(reverse("pro_mfa_challenge") + "?next=/product", {"code": totp_code(secret)})
        self.assertEqual("/product", response["Location"])
        self.assertEqual(200, self.client.get(reverse("pro_mfa_settings")).status_code)

    def test_forced_mfa_setup_when_required(self):
        self.configure_oidc()
        MFASettings.objects.create(pk=1, global_mfa_required=True)
        reset_l1_cache()
        self.sign_in(next_url="/product")
        response = self.client.get("/product")
        self.assertTrue(response["Location"].startswith(reverse("pro_mfa_forced_setup")), response["Location"])

    def test_password_login_off_sso_only_and_break_glass(self):
        self.configure_oidc()
        self.login_settings(classic_auth_enabled=False, show_login_fields=False)
        response = self.client.post(reverse("login"), {"username": "sso-reader", "password": PASSWORD})
        self.assertEqual(403, response.status_code)
        self.assertEqual(302, self.sign_in().status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        client = Client()
        response = client.post(reverse("login") + "?force_login_form", {"username": "sso-admin", "password": PASSWORD})
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.admin.pk), self.signed_in_as(client))

    def test_auto_redirect_to_single_provider_keeps_next(self):
        self.configure_oidc()
        self.login_settings(sso_login_auto_redirect=True)
        page = self.client.get(reverse("login") + "?next=/product")
        self.assertEqual(200, page.status_code)
        self.assertContains(page, "data-pro-sso-autosubmit")
        self.assertContains(page, 'action="/login/oidc/"')
        self.assertContains(page, 'name="next" value="/product"')
        self.assertNotContains(page, 'name="password"')
        # An off-site next is dropped
        self.assertNotContains(self.client.get(reverse("login") + "?next=https://evil.example/x"), "evil.example")
        # ?force_login_form shows the login page; so does the page after a failed sign-in (no loop)
        self.assertContains(self.client.get(reverse("login") + "?force_login_form"), 'name="password"')
        self.token_overrides = {"aud": "someone-else"}
        response = self.sign_in(next_url="/product")
        page = self.client.get(response["Location"])
        self.assertNotContains(page, "data-pro-sso-autosubmit")
        self.assertContains(page, GENERIC)
        # Two enabled providers: no auto-redirect
        services.save_provider(providers.spec_for("gitlab"), {"key": "gl", "api_url": "https://gitlab.com"},
                               secret=SECRET, enabled=True)
        reset_l1_cache()
        self.assertNotContains(self.client.get(reverse("login")), "data-pro-sso-autosubmit")

    def test_session_age_applies_to_sso_sign_in(self):
        self.configure_oidc()
        self.login_settings(session_age=3600)
        self.sign_in()
        self.assertEqual(3600, self.client.session.get_expiry_age())

    def test_mcp_oauth_authorize_resumes_after_sso(self):
        from dojo.pro.connectors.models import McpServiceSettings  # noqa: PLC0415 -- lazy import
        from dojo.pro.mcp_oauth import metadata  # noqa: PLC0415 -- lazy import
        from unittests.pro.test_mcp_oauth import REDIRECT, pkce_pair  # noqa: PLC0415 -- shared helpers

        McpServiceSettings.objects.create(enabled=True)
        self.configure_oidc()
        self.claims["preferred_username"] = "rita.at.idp"  # linked by its verified email, not by username
        registered = Client().post("/oauth/register", data=json.dumps({
            "client_name": "SSO Assistant", "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}),
            content_type="application/json")
        self.assertEqual(201, registered.status_code, registered.content)
        _verifier, challenge = pkce_pair()
        authorize = "/oauth/authorize?" + urlencode({
            "response_type": "code", "client_id": registered.json()["client_id"], "redirect_uri": REDIRECT,
            "scope": "mcp:read", "state": "st-sso", "code_challenge": challenge, "code_challenge_method": "S256",
            "resource": metadata.resource_url()})
        response = self.client.get(authorize)
        self.assertEqual(302, response.status_code)
        login_url = response["Location"]
        self.assertTrue(login_url.startswith(reverse("login") + "?next="))
        next_url = parse_qs(urlsplit(login_url).query)["next"][0]
        self.assertEqual(authorize, next_url)
        page = self.client.get(login_url).content.decode()
        self.assertIn('action="/login/oidc/"', page)
        response = self.sign_in(next_url=next_url)
        self.assertEqual(302, response.status_code)
        self.assertEqual(authorize, response["Location"])  # the whole query string survives the round trip
        consent = self.client.get(response["Location"])
        self.assertEqual(200, consent.status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual(["oidc"], list(self.reader.social_auth.values_list("provider", flat=True)))


class SSOHardeningTest(SSOWorld):
    def test_begin_and_complete_are_rate_limited_without_calling_the_idp(self):
        self.configure_oidc()
        with patch("dojo.pro.identity.sso.views.SSO_RATE_PER_IP", "2/m"):
            for _ in range(2):
                self.assertEqual(302, self.begin(Client(REMOTE_ADDR="198.51.100.7")).status_code)
            OIDCDiscoveryMixin.get_openid_configuration.invalidate()
            calls = len(self.idp.requests)
            response = self.begin(Client(REMOTE_ADDR="198.51.100.7"))
            self.assertEqual(429, response.status_code)
            self.assertContains(response, "Too many sign-in attempts. Wait a minute and try again.", status_code=429)
            self.assertEqual(calls, len(self.idp.requests))  # the provider was not called
            self.assertEqual(302, self.begin(Client(REMOTE_ADDR="198.51.100.8")).status_code)  # another address
        cache.clear()
        with patch("dojo.pro.identity.sso.views.SSO_RATE_PER_IP", "1/m"):
            client = Client(REMOTE_ADDR="203.0.113.9")
            self.begin(client)  # one begin: the address is at its limit
            calls = len(self.idp.requests)
            self.assertEqual(429, self.complete(client).status_code)
            self.assertEqual(calls, len(self.idp.requests))
        self.assertFalse(DiagnosticEvent.objects.filter(source="sso").exists())  # throttled requests are not events

    def test_unexpected_error_in_complete_is_generic_and_rolled_back(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        # The provider's userinfo answer is a JSON list, not an object: social-core raises AttributeError, which is
        # not one of its own exceptions
        self.idp.routes["GET", USERINFO] = lambda _request: ["not", "an", "object"]
        self.begin(next_url="/product")
        with self.assertLogs("dojo.pro.identity.sso.views", level="ERROR") as logs:
            response = self.complete()
        self.assertEqual(302, response.status_code)
        self.assertEqual(reverse("login") + "?next=%2Fproduct", response["Location"])
        self.assertContains(self.client.get(response["Location"]), GENERIC)
        self.assertIsNone(self.signed_in_as())
        event = DiagnosticEvent.objects.get(source="sso")
        self.assertEqual(("failed", "AttributeError"), (event.status, event.detail["error"]))
        logged = "\n".join(logs.output)
        self.assertIn("AttributeError", logged)
        for secret in (SECRET, "idp-access-token", "idp-refresh-token", "the-code", "eyJ"):
            self.assertNotIn(secret, logged)
        # An unexpected error after the account was created rolls it back too
        self.idp.routes["GET", USERINFO] = self.idp_routes()["GET", USERINFO]
        self.claims.update({"sub": "boom-sub", "preferred_username": "boom.user", "email": "boom@example.com"})

        def fail_after_association(sender, instance, created, **kwargs):  # a test-only receiver
            if created:
                msg = "unexpected"
                raise RuntimeError(msg)

        post_save.connect(fail_after_association, sender=UserSocialAuth, dispatch_uid="test-sso-unexpected")
        self.addCleanup(post_save.disconnect, sender=UserSocialAuth, dispatch_uid="test-sso-unexpected")
        client = Client()
        with self.assertLogs("dojo.pro.identity.sso.views", level="ERROR"):
            self.assert_refused(self.sign_in(client), client)
        self.assertFalse(Dojo_User.objects.filter(username="boom.user").exists())
        self.assertFalse(UserSocialAuth.objects.exists())

    def test_usernames_match_under_one_normalization(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        jose = self.make_user(JOSE)  # precomposed e-acute
        cases = {
            "case variant": "SSO-Reader",
            "fullwidth": fullwidth("sso") + "-" + fullwidth("reader"),
            "combining accent": "jose" + chr(0x0301),  # e + combining acute: the same name as JOSE
            "fullwidth and case": fullwidth("JOS") + chr(0x00C9),  # then capital E-acute
            # Not a match as sent; the new account's username drops the "!" (sanitize_username) and then collides
            "fullwidth, sanitized": fullwidth("sso") + "-" + fullwidth("reader") + "!",
        }
        users_before = Dojo_User.objects.count()
        self.claims["email"] = None  # no email to link by: only the new account's username is in question
        for name, claimed in cases.items():
            with self.subTest(name):
                client = Client()
                self.claims.update({"sub": f"sub-{name}", "preferred_username": claimed})
                self.assert_refused(self.sign_in(client), client)
        self.assertEqual(users_before, Dojo_User.objects.count())  # no look-alike account was created
        self.assertFalse(UserSocialAuth.objects.exists())
        # An exact match is refused too: a username never links an existing account
        self.claims.update({"sub": "sub-jose", "preferred_username": JOSE})
        client = Client()
        self.assert_refused(self.sign_in(client), client)
        self.assertFalse(jose.social_auth.exists())
        self.assertEqual(users_before, Dojo_User.objects.count())
        # A username free under the normalization names the new account
        self.claims.update({"sub": "sub-free", "preferred_username": "jose-two"})
        client = Client()
        self.assertEqual(302, self.sign_in(client).status_code)
        self.assertEqual(str(Dojo_User.objects.get(username="jose-two").pk), self.signed_in_as(client))

    def test_deleted_users_identity_never_relinks_by_username(self):
        self.configure_oidc()
        self.claims.update({"sub": "reader-sub", "preferred_username": "sso-reader"})
        client = Client()
        self.assertEqual(302, self.sign_in(client).status_code)
        reader_pk = self.reader.pk
        self.assertEqual(str(reader_pk), self.signed_in_as(client))
        self.make_user("sso-plain")  # no association: deleting it leaves no tombstone
        Dojo_User.objects.get(username="sso-plain").delete()
        Dojo_User.objects.get(pk=reader_pk).delete()
        self.assertEqual([("oidc", "reader-sub", reader_pk, "sso-reader")],
                         list(SSOIdentityTombstone.objects.values_list("provider", "uid", "user_id", "username")))
        self.assertFalse(UserSocialAuth.objects.exists())
        # Someone else now holds the username and the email; the deleted user's identity must not attach to that
        # account, and is refused before any account is looked up by email
        newcomer = self.make_user("sso-reader", email="reader@example.com")
        client = Client()
        with patch("dojo.pro.identity.sso.pipeline.accounts_with_email",
                   wraps=pipeline.accounts_with_email) as lookup:
            self.assert_refused(self.sign_in(client), client)
        lookup.assert_not_called()
        self.assertFalse(UserSocialAuth.objects.exists())
        event = DiagnosticEvent.objects.get(source="sso")
        self.assertEqual("identity_deleted", event.detail["code"])
        # Another identity of the provider with that verified email links as usual
        self.claims.update({"sub": "newcomer-sub"})
        client = Client()
        self.assertEqual(302, self.sign_in(client).status_code)
        self.assertEqual(str(newcomer.pk), self.signed_in_as(client))

    def test_provider_limit_is_per_address_so_one_client_cannot_block_others(self):
        self.configure_oidc()
        token, userinfo = f"POST {TOKEN}", f"GET {USERINFO}"
        with patch("dojo.pro.identity.sso.views.SSO_RATE_PER_PROVIDER", "1/m"):
            busy = Client(REMOTE_ADDR="203.0.113.1")
            self.begin(busy)
            self.assertEqual(302, self.complete(busy).status_code)
            self.assertEqual(str(self.reader.pk), self.signed_in_as(busy))
            # The same address again, and again: over its limit for this provider, with no token request
            for _ in range(3):
                retry = Client(REMOTE_ADDR="203.0.113.1")
                self.begin(retry)
                calls = len(self.idp.requests)
                self.assertEqual(429, self.complete(retry).status_code)
                self.assertEqual(calls, len(self.idp.requests))
                self.assertIsNone(self.signed_in_as(retry))
            # Another address signs in to the same provider as usual, calling the provider
            other = Client(REMOTE_ADDR="203.0.113.2")
            self.begin(other)
            calls = len(self.idp.requests)
            response = self.complete(other)
            self.assertEqual(302, response.status_code)
            self.assertEqual(str(self.reader.pk), self.signed_in_as(other))
            made = self.idp.urls()[calls:]
            self.assertIn(token, made)
            self.assertIn(userinfo, made)


class SSOEmailLinkingTest(SSOWorld):

    """An existing account is linked by the provider's verified email only, and only a local (non-SSO) one."""

    def test_username_alone_never_links_an_existing_account(self):
        self.configure_oidc()
        # The username of an existing local account, with another verified email or with none
        for name, email in {"other email": "someone@example.net", "no email": None}.items():
            for create_user in (False, True):
                with self.subTest(name, create_user=create_user):
                    self.login_settings(create_user=create_user)
                    client = Client()
                    self.claims.update({"sub": f"sub-{name}-{create_user}", "preferred_username": "sso-reader",
                                        "email": email})
                    self.assert_refused(self.sign_in(client), client)
        self.assertFalse(UserSocialAuth.objects.exists())
        self.assertEqual(1, Dojo_User.objects.filter(username="sso-reader").count())
        # A free username with Create User on names a new account, never the existing one
        self.claims.update({"sub": "sub-free", "preferred_username": "sso-reader-2"})
        client = Client()
        self.assertEqual(302, self.sign_in(client).status_code)
        created = Dojo_User.objects.get(username="sso-reader-2")
        self.assertEqual(str(created.pk), self.signed_in_as(client))
        self.assertFalse(self.reader.social_auth.exists())

    def test_verified_email_links_the_one_local_account(self):
        self.configure_oidc()
        self.claims.update({"sub": "sub-rita", "preferred_username": "rita.at.idp"})
        response = self.sign_in()
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual([("oidc", "sub-rita")], list(self.reader.social_auth.values_list("provider", "uid")))
        self.assertFalse(Dojo_User.objects.filter(username="rita.at.idp").exists())

    def test_unverified_email_never_links(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        for name, verified in {"false": False, "missing": None, "the string true": "true", "one": 1}.items():
            with self.subTest(name):
                client = Client()
                self.claims.update({"sub": f"sub-{name}", "preferred_username": "new-" + name.replace(" ", "-"),
                                    "email": "reader@example.com", "email_verified": verified})
                self.assert_refused(self.sign_in(client), client)
        self.assertFalse(UserSocialAuth.objects.exists())
        # Nor is a second account created for the email of an existing one
        self.assertFalse(Dojo_User.objects.filter(username__startswith="new-").exists())

    def test_email_of_an_account_with_any_sso_association_is_refused(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        UserSocialAuth.objects.create(user=self.reader, provider="gitlab", uid="gitlab-7")
        self.claims.update({"sub": "oidc-sub", "preferred_username": "rita.at.idp"})
        self.assert_refused(self.sign_in())
        self.assertEqual(["gitlab"], list(self.reader.social_auth.values_list("provider", flat=True)))
        # No association left: the account was SSO-linked once, so it stays out of email linking
        UserSocialAuth.objects.all().delete()
        client = Client()
        self.assert_refused(self.sign_in(client), client)
        self.assertFalse(UserSocialAuth.objects.exists())
        self.assertFalse(Dojo_User.objects.filter(username="rita.at.idp").exists())

    def test_email_matching_two_accounts_is_refused(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        self.make_user("twin-a", email="Twin@example.com")
        self.make_user("twin-b", email="twin@example.com")
        self.claims.update({"sub": "sub-twin", "preferred_username": "twin-c", "email": "twin@example.com"})
        self.assert_refused(self.sign_in())
        self.assertFalse(UserSocialAuth.objects.exists())
        self.assertFalse(Dojo_User.objects.filter(username="twin-c").exists())

    def test_privileged_or_inactive_account_never_linked_by_email(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        root = self.make_user("sso-root", is_superuser=True, email="sso-root@example.com")  # superuser, not staff
        for user in (self.admin, self.staff, self.inactive):
            Dojo_User.objects.filter(pk=user.pk).update(email=f"{user.username}@example.com")
        for user in (self.admin, self.staff, self.inactive, root):
            with self.subTest(user.username):
                client = Client()
                self.claims.update({"sub": f"sub-{user.username}", "preferred_username": f"new-{user.username}",
                                    "email": f"{user.username}@example.com"})
                self.assert_refused(self.sign_in(client), client)
        self.assertFalse(UserSocialAuth.objects.exists())
        self.assertFalse(Dojo_User.objects.filter(username__startswith="new-").exists())

    def test_tombstoned_identity_refused_before_email_lookup(self):
        self.configure_oidc()
        SSOIdentityTombstone.objects.create(provider="oidc", uid="gone-sub", user_id=None, username="gone")
        self.claims["sub"] = "gone-sub"  # with the reader's verified email
        with patch("dojo.pro.identity.sso.pipeline.accounts_with_email",
                   wraps=pipeline.accounts_with_email) as lookup:
            self.assert_refused(self.sign_in())
            lookup.assert_not_called()
            self.assertEqual("identity_deleted", DiagnosticEvent.objects.get(source="sso").detail["code"])
            self.claims["sub"] = "fresh-sub"
            client = Client()
            self.assertEqual(302, self.sign_in(client).status_code)
            lookup.assert_called_once()
        self.assertEqual(str(self.reader.pk), self.signed_in_as(client))

    def test_email_matches_under_one_normalization(self):
        self.configure_oidc()
        Dojo_User.objects.filter(pk=self.reader.pk).update(email="")
        variants = {"case": "READER@EXAMPLE.COM", "padded": "  reader@example.com\t",
                    "fullwidth": fullwidth("reader@example.com"), "fullwidth and case": fullwidth("Reader@EXAMPLE.com")}
        for name, claimed in variants.items():
            with self.subTest(name):
                # A never-linked local account per variant (a linked one never links by email again)
                local = self.make_user(f"local-{name}".replace(" ", "-"), email="Reader@Example.com")
                client = Client()
                self.claims.update({"sub": f"sub-{name}", "email": claimed})
                self.assertEqual(302, self.sign_in(client).status_code)
                self.assertEqual(str(local.pk), self.signed_in_as(client))
                local.delete()  # the only account with the email again for the next variant
        self.make_user("local-last", email="Reader@Example.com")
        # A look-alike that is another address under NFKC (Cyrillic e) is not the account
        self.claims.update({"sub": "sub-cyrillic", "email": "r" + chr(0x0435) + "ader@example.com"})
        client = Client()
        self.assert_refused(self.sign_in(client), client)
        self.assertFalse(UserSocialAuth.objects.exists())

    def test_verified_email_source_per_provider(self):
        claims = {"email": "a@example.com", "email_verified": True, "upn": "b@example.com"}

        def source(key, response, details=None):
            backend = type("Backend", (), {"pro_key": key, "id_token": None, "name": key})()
            return pipeline.provider_email(backend, details or {}, response)

        for key in ("oidc", "google", "okta", "keycloak"):
            self.assertEqual(("a@example.com", True), source(key, claims), key)
            self.assertEqual(("a@example.com", False), source(key, {**claims, "email_verified": "true"}), key)
        # Auth0: its validated ID token reaches the pipeline as the details only
        self.assertEqual(("a@example.com", True), source("auth0", {}, {"email": "a@example.com",
                                                                        "email_verified": True}))
        self.assertEqual(("a@example.com", False), source("auth0", claims, {"email": "a@example.com"}))
        # Entra: the email claim, verified only by xms_edov (email domain owner verified); upn is never used
        self.assertEqual(("a@example.com", False), source("azuread", claims))
        self.assertEqual(("a@example.com", True), source("azuread", {**claims, "xms_edov": True}))
        self.assertEqual(("", False), source("azuread", {"upn": "b@example.com", "xms_edov": True}))
        # GitLab and GitHub Enterprise send no verification flag: never verified
        for key in ("gitlab", "github_enterprise"):
            self.assertEqual(("a@example.com", False), source(key, claims), key)

    def test_account_once_sso_linked_never_links_by_email_again(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        for how in ("instance delete", "queryset delete"):
            with self.subTest(how):
                slug = how.replace(" ", "-")
                local = self.make_user(f"local-{slug}", email=f"{slug}@example.com")  # never linked
                original = f"original-{slug}"
                self.claims.update({"sub": original, "preferred_username": "rita.at.idp", "email": f"{slug}@example.com"})
                client = Client()
                self.assertEqual(302, self.sign_in(client).status_code)
                self.assertEqual(str(local.pk), self.signed_in_as(client))
                if how == "instance delete":
                    UserSocialAuth.objects.get(user=local).delete()
                else:
                    UserSocialAuth.objects.filter(user=local).delete()
                self.assertFalse(local.social_auth.exists())
                self.assertEqual([(local.pk, local.username)], list(SSOIdentityTombstone.objects.filter(
                    provider="oidc", uid=original).values_list("user_id", "username")))
                # A different identity with the same verified email is refused, and no account is created for it
                intruder = f"intruder-{slug}"
                self.claims.update({"sub": intruder, "preferred_username": intruder})
                client = Client()
                self.assert_refused(self.sign_in(client), client)
                self.assertEqual("identity_in_use", DiagnosticEvent.objects.filter(source="sso").latest("pk")
                                 .detail["code"])
                self.assertFalse(Dojo_User.objects.filter(username=intruder).exists())
                # The original identity is refused by its tombstone
                self.claims.update({"sub": original, "preferred_username": "rita.at.idp"})
                client = Client()
                self.assert_refused(self.sign_in(client), client)
                self.assertEqual("identity_deleted", DiagnosticEvent.objects.filter(source="sso").latest("pk")
                                 .detail["code"])
                self.assertEqual(["oidc"], list(SSOLinkedAccount.objects.filter(user=local)
                                                .values_list("provider", flat=True)))
        self.assertFalse(UserSocialAuth.objects.exists())
        # Tombstones cleared by hand: the account's marker still keeps it out of email linking
        SSOIdentityTombstone.objects.all().delete()
        self.claims.update({"sub": "after-clear", "preferred_username": "after-clear"})
        client = Client()
        self.assert_refused(self.sign_in(client), client)

    def test_backfill_marks_accounts_linked_before_the_marker_existed(self):
        backfill = import_module("dojo.pro.identity.migrations.0005_backfill_ssolinkedaccount").mark_linked_accounts
        # Associations made before the marker existed: no post_save, so no marker
        UserSocialAuth.objects.bulk_create([UserSocialAuth(user=self.reader, provider="gitlab", uid="gitlab-1"),
                                            UserSocialAuth(user=self.reader, provider="oidc", uid="oidc-1")])
        self.assertFalse(SSOLinkedAccount.objects.exists())
        backfill(django_apps, None)
        backfill(django_apps, None)  # idempotent
        first = UserSocialAuth.objects.filter(user=self.reader).order_by("created", "pk").first()
        self.assertEqual([(self.reader.pk, first.provider, first.created)],
                         list(SSOLinkedAccount.objects.values_list("user_id", "provider", "first_linked_at")))
        # Its association removed, the backfilled account is still kept out of email linking
        UserSocialAuth.objects.all().delete()
        SSOIdentityTombstone.objects.all().delete()
        self.configure_oidc()
        self.claims.update({"sub": "after-backfill", "preferred_username": "rita.at.idp"})
        client = Client()
        self.assert_refused(self.sign_in(client), client)
        # A never-linked local account still links by its verified email, and is marked from then on
        local = self.make_user("never-linked", email="never.linked@example.com")
        self.claims.update({"sub": "local-sub", "email": "never.linked@example.com"})
        client = Client()
        self.assertEqual(302, self.sign_in(client).status_code)
        self.assertEqual(str(local.pk), self.signed_in_as(client))
        self.assertTrue(SSOLinkedAccount.objects.filter(user=local, provider="oidc").exists())

    def test_bulk_created_association_marks_the_account_when_deleted(self):
        self.configure_oidc()
        self.login_settings(create_user=True)
        # An association made without post_save (bulk_create): no marker yet
        UserSocialAuth.objects.bulk_create([UserSocialAuth(user=self.reader, provider="gitlab", uid="gitlab-bulk")])
        created = UserSocialAuth.objects.get(uid="gitlab-bulk").created
        self.assertFalse(SSOLinkedAccount.objects.exists())
        UserSocialAuth.objects.filter(user=self.reader).delete()
        # A different identity with the same verified email is refused, and no account is created for it
        self.claims.update({"sub": "other-sub", "preferred_username": "other-identity"})
        self.assert_refused(self.sign_in())
        self.assertFalse(UserSocialAuth.objects.exists())
        self.assertFalse(Dojo_User.objects.filter(username="other-identity").exists())
        self.assertEqual([("gitlab", created)], list(SSOLinkedAccount.objects.filter(user=self.reader)
                                                     .values_list("provider", "first_linked_at")))
        # Deleting an account with an unmarked association marks nothing (the account goes with its rows)
        doomed = self.make_user("doomed", email="doomed@example.com")
        doomed_pk = doomed.pk
        UserSocialAuth.objects.bulk_create([UserSocialAuth(user=doomed, provider="oidc", uid="doomed-sub")])
        doomed.delete()
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")  # a marker left for the deleted account fails here
        self.assertFalse(SSOLinkedAccount.objects.filter(user_id=doomed_pk).exists())
        self.assertTrue(SSOIdentityTombstone.objects.filter(provider="oidc", uid="doomed-sub",
                                                            user_id=doomed_pk).exists())
