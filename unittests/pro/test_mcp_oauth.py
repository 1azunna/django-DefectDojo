"""MCP OAuth 2.1: discovery, Dynamic Client Registration, PKCE authorization through /login, tokens, revocation."""
import base64
import hashlib
import json
import secrets
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from django.apps import apps
from django.conf import settings
from django.core.cache import cache
from django.db import connection
from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone
from oauth2_provider.exceptions import FatalClientError
from oauth2_provider.models import AccessToken, Application, Grant, RefreshToken, set_token_value
from oauthlib.oauth2.rfc6749 import errors
from rest_framework.authtoken.models import Token

from dojo.caching import reset_l1_cache
from dojo.models import UserContactInfo
from dojo.pro.connectors.models import McpServiceSettings
from dojo.pro.governance.models import LoginSettings
from dojo.pro.identity import mfa
from dojo.pro.identity.models import MFADevice
from dojo.pro.mcp_oauth import metadata, services
from dojo.pro.mcp_oauth.constants import DCR_MAX_PENDING, UNUSED_CLIENT_TTL
from dojo.pro.mcp_oauth.models import McpAuthorization, McpClient
from dojo.pro.mcp_oauth.ui.views import McpAuthorizationView
from dojo.utils import dojo_crypto_encrypt
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin
from unittests.pro.sensei_fakes import ConnectRecorder
from unittests.pro.test_identity_mfa import totp_code
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

PASSWORD = "correct-horse-battery-staple"
REDIRECT = "http://127.0.0.1:33418/callback"
AUTHORIZE = "/oauth/authorize"
TOKEN = "/oauth/token"
REVOKE = "/oauth/revoke"
REGISTER = "/oauth/register"


def pkce_pair():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


class McpOAuthWorld(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        for user in (cls.admin, cls.reader, cls.outsider, cls.staff):
            user.set_password(PASSWORD)
            user.save()
            UserContactInfo.objects.get_or_create(user=user)
        cls.finding_a = cls.make_finding(cls.test_a, "Critical", title="Visible to reader")
        cls.finding_b = cls.make_finding(cls.test_b, "High", title="Hidden from reader")

    def setUp(self):
        super().setUp()
        cache.clear()
        McpServiceSettings.objects.create(enabled=True)
        # No real network: every outbound connection is refused and recorded
        self.recorder = ConnectRecorder()
        self.enterContext(self.recorder.installed())
        self.addCleanup(lambda: self.assertEqual([], self.recorder.addresses))
        # Pages rendered here would fetch the OSS announcement banner, and setUp clears its cached copy
        self.enterContext(patch("dojo.announcement.os_message.fetch_os_message", return_value=None))
        self.verifier, self.challenge = pkce_pair()

    def tearDown(self):
        cache.clear()
        super().tearDown()

    # --- helpers ------------------------------------------------------------------------------------

    def register(self, client=None, **overrides):
        body = {"client_name": "Test Assistant", "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}
        body.update(overrides)
        return (client or Client()).post(REGISTER, data=json.dumps(body), content_type="application/json")

    def client_id(self, **overrides):
        response = self.register(**overrides)
        self.assertEqual(201, response.status_code, response.content)
        return response.json()["client_id"]

    def authorize_url(self, client_id, **overrides):
        params = {"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT, "scope": "mcp:read",
                  "state": "st-123", "code_challenge": self.challenge, "code_challenge_method": "S256",
                  "resource": metadata.resource_url()}
        params.update(overrides)
        return f"{AUTHORIZE}?{urlencode({k: v for k, v in params.items() if v is not None})}"

    def sign_in(self, user, client=None):
        client = client or self.client
        client.get(reverse("login"))  # sets the CSRF cookie, which a client enforcing CSRF must send back
        csrf = client.cookies["csrftoken"].value if "csrftoken" in client.cookies else ""
        response = client.post(reverse("login"), {"username": user.username, "password": PASSWORD,
                                                  "csrfmiddlewaretoken": csrf})
        self.assertEqual(302, response.status_code)
        return client

    def consent(self, url, client=None, *, allow=True):
        client = client or self.client
        page = client.get(url)
        self.assertEqual(200, page.status_code, page.content[:500])
        data = {k: v for k, v in page.context["form"].initial.items() if v is not None}
        if allow:
            data["allow"] = "Authorize"
        return client.post(url, data)

    def code_from(self, response):
        self.assertEqual(302, response.status_code)
        location = urlsplit(response["Location"])
        self.assertEqual(REDIRECT, f"{location.scheme}://{location.netloc}{location.path}")
        query = parse_qs(location.query)
        self.assertEqual(["st-123"], query.get("state"))
        return query["code"][0]

    def exchange(self, client_id, code, **overrides):
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": client_id,
                "code_verifier": self.verifier, "resource": metadata.resource_url()}
        data.update(overrides)
        return Client().post(TOKEN, {k: v for k, v in data.items() if v is not None})

    def tokens_for(self, user):
        client_id = self.client_id()
        self.sign_in(user)
        code = self.code_from(self.consent(self.authorize_url(client_id)))
        response = self.exchange(client_id, code)
        self.assertEqual(200, response.status_code, response.content)
        return client_id, response.json()

    def mcp(self, access_token, method="tools/call", params=None, path=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        return Client().post(path or reverse("pro_mcp_endpoint"), data=json.dumps(body),
                             content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {access_token}")

    def search_titles(self, access_token):
        response = self.mcp(access_token, params={"name": "search_findings", "arguments": {"active": None}})
        self.assertEqual(200, response.status_code, response.content)
        return {f["title"] for f in response.json()["result"]["structuredContent"]["results"]}

    @staticmethod
    def raw_access_token(user, application, *, resource, scope="mcp:read", expires_in=3600):
        raw = secrets.token_urlsafe(30)
        token = AccessToken(user=user, application=application, scope=scope, resource=resource,
                            expires=timezone.now() + timedelta(seconds=expires_in))
        set_token_value(token, raw)
        token.save()
        return raw


class McpOAuthDiscoveryTest(McpOAuthWorld):
    def test_unauthenticated_mcp_answers_401_with_resource_metadata_challenge(self):
        response = Client().post(reverse("pro_mcp_endpoint"), data="{}", content_type="application/json")
        self.assertEqual(401, response.status_code)
        self.assertEqual(f'Bearer resource_metadata="{metadata.base_url()}/.well-known/oauth-protected-resource", '
                         'scope="mcp:read"', response["WWW-Authenticate"])

    def test_protected_resource_metadata(self):
        expected = {"resource": metadata.resource_url(), "authorization_servers": [metadata.base_url()],
                    "scopes_supported": ["mcp:read"], "bearer_methods_supported": ["header"]}
        for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
            response = Client().get(path)
            self.assertEqual(200, response.status_code, path)
            self.assertLessEqual(expected.items(), response.json().items(), path)
        # Only the listed suffixes are login-exempt; a signed-in user reaching another one gets 404, not a document
        self.assertEqual(302, Client().get("/.well-known/oauth-protected-resource/other").status_code)
        self.client.force_login(self.reader)
        self.assertEqual(404, self.client.get("/.well-known/oauth-protected-resource/other").status_code)

    def test_authorization_server_metadata(self):
        base = metadata.base_url()
        document = Client().get("/.well-known/oauth-authorization-server").json()
        self.assertEqual(base, document["issuer"])
        self.assertEqual(f"{base}/oauth/authorize", document["authorization_endpoint"])
        self.assertEqual(f"{base}/oauth/token", document["token_endpoint"])
        self.assertEqual(f"{base}/oauth/register", document["registration_endpoint"])
        self.assertEqual(f"{base}/oauth/revoke", document["revocation_endpoint"])
        self.assertEqual(["S256"], document["code_challenge_methods_supported"])
        self.assertEqual(["authorization_code", "refresh_token"], document["grant_types_supported"])
        self.assertEqual(["code"], document["response_types_supported"])
        self.assertIn("none", document["token_endpoint_auth_methods_supported"])

    @override_settings(SITE_URL="https://dojo.example", URL_PREFIX="dd/")
    def test_metadata_respects_url_prefix(self):
        resource = Client().get("/.well-known/oauth-protected-resource").json()
        self.assertEqual("https://dojo.example/dd/mcp", resource["resource"])
        self.assertEqual(["https://dojo.example/dd"], resource["authorization_servers"])
        server = Client().get("/.well-known/oauth-authorization-server").json()
        self.assertEqual("https://dojo.example/dd", server["issuer"])
        self.assertEqual("https://dojo.example/dd/oauth/token", server["token_endpoint"])
        self.assertEqual('Bearer resource_metadata="https://dojo.example/dd/.well-known/oauth-protected-resource", '
                         'scope="mcp:read"', metadata.www_authenticate())

    def test_mcp_disabled_hides_everything(self):
        client_id = self.client_id()
        McpServiceSettings.objects.update(enabled=False)
        self.client.force_login(self.reader)
        for method, path in (("get", "/.well-known/oauth-protected-resource"),
                             ("get", "/.well-known/oauth-protected-resource/mcp"),
                             ("get", "/.well-known/oauth-authorization-server"),
                             ("post", REGISTER), ("post", TOKEN), ("post", REVOKE),
                             ("get", self.authorize_url(client_id)), ("post", reverse("pro_mcp_endpoint"))):
            response = getattr(self.client, method)(path)
            self.assertEqual(404, response.status_code, path)


class McpOAuthFlowTest(McpOAuthWorld):
    def test_full_dcr_pkce_flow_through_login_page(self):
        client_id = self.client_id()
        url = self.authorize_url(client_id)
        # Not signed in: the ordinary login page, then back to the consent page
        response = self.client.get(url)
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(reverse("login") + "?next="), response["Location"])
        self.sign_in(self.reader)
        code = self.code_from(self.consent(url))
        response = self.exchange(client_id, code)
        self.assertEqual(200, response.status_code, response.content)
        body = response.json()
        self.assertEqual("Bearer", body["token_type"])
        self.assertEqual(3600, body["expires_in"])
        self.assertEqual("mcp:read", body["scope"])
        self.assertIn("refresh_token", body)
        self.assertEqual({"Visible to Reader"}, self.search_titles(body["access_token"]))
        authorization = McpAuthorization.objects.get(user=self.reader)
        self.assertIsNone(authorization.revoked_at)
        self.assertIsNotNone(authorization.client.first_authorized_at)

    def test_tokens_and_secrets_are_hashed_at_rest(self):
        _client_id, body = self.tokens_for(self.reader)
        access = AccessToken.objects.get(user=self.reader)
        refresh = RefreshToken.objects.get(user=self.reader)
        self.assertEqual("", access.token)
        self.assertEqual("", refresh.token)
        self.assertEqual(hashlib.sha256(body["access_token"].encode()).hexdigest(), access.token_checksum)
        registered = services.register_client(name="Confidential", redirect_uris=["https://client.example/cb"],
                                              confidential=True, self_registered=False)
        stored = Application.objects.get(client_id=registered.client.client_id).client_secret
        self.assertNotEqual(registered.client_secret, stored)
        self.assertTrue(stored.startswith(("pbkdf2_", "argon2")), stored[:10])

    def test_plain_or_missing_pkce_refused(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        for overrides in ({"code_challenge_method": "plain", "code_challenge": self.verifier},
                          {"code_challenge_method": None},
                          {"code_challenge": None, "code_challenge_method": None}):
            response = self.client.get(self.authorize_url(client_id, **overrides))
            self.assertEqual(302, response.status_code, overrides)
            query = parse_qs(urlsplit(response["Location"]).query)
            self.assertEqual(["invalid_request"], query["error"], overrides)
            self.assertNotIn("code", query)
        self.assertFalse(Grant.objects.exists())

    def test_wrong_or_missing_resource_refused(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        for resource in (None, "https://evil.example/mcp", metadata.endpoint("api/v2/mcp/")):
            response = self.client.get(self.authorize_url(client_id, resource=resource))
            self.assertEqual(["invalid_target"], parse_qs(urlsplit(response["Location"]).query)["error"], resource)
        code = self.code_from(self.consent(self.authorize_url(client_id)))
        for resource in (None, "https://evil.example/mcp"):
            response = self.exchange(client_id, code, resource=resource)
            self.assertEqual((400, "invalid_target"), (response.status_code, response.json()["error"]), resource)
        self.assertEqual(200, self.exchange(client_id, code).status_code)

    def test_wrong_audience_token_rejected_at_mcp(self):
        client_id, _body = self.tokens_for(self.reader)
        application = Application.objects.get(client_id=client_id)
        raw = self.raw_access_token(self.reader, application, resource=["https://other.example/mcp"])
        response = self.mcp(raw, method="ping")
        self.assertEqual(401, response.status_code)
        self.assertIn('error="invalid_token"', response["WWW-Authenticate"])
        scopeless = self.raw_access_token(self.reader, application, resource=[metadata.resource_url()], scope="read")
        response = self.mcp(scopeless, method="ping")
        self.assertEqual(403, response.status_code)
        self.assertIn('error="insufficient_scope"', response["WWW-Authenticate"])
        expired = self.raw_access_token(self.reader, application, resource=[metadata.resource_url()], expires_in=-1)
        self.assertEqual(401, self.mcp(expired, method="ping").status_code)

    def test_oauth_token_rejected_on_rest_api(self):
        _client_id, body = self.tokens_for(self.reader)
        for header in (f"Bearer {body['access_token']}", f"Token {body['access_token']}"):
            response = Client().get("/api/v2/user_profile/", HTTP_AUTHORIZATION=header)
            self.assertIn(response.status_code, (401, 403), header)
            response = Client().get("/api/v2/findings/", HTTP_AUTHORIZATION=header)
            self.assertIn(response.status_code, (401, 403), header)
        self.assertEqual(200, self.mcp(body["access_token"], method="ping").status_code)

    def test_code_reuse_refused(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        code = self.code_from(self.consent(self.authorize_url(client_id)))
        self.assertEqual(200, self.exchange(client_id, code).status_code)
        response = self.exchange(client_id, code)
        self.assertEqual((400, "invalid_grant"), (response.status_code, response.json()["error"]))

    def test_wrong_pkce_verifier_refused(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        code = self.code_from(self.consent(self.authorize_url(client_id)))
        response = self.exchange(client_id, code, code_verifier=pkce_pair()[0])
        self.assertEqual((400, "invalid_grant"), (response.status_code, response.json()["error"]))

    def test_refresh_rotation_old_refresh_refused(self):
        client_id, body = self.tokens_for(self.reader)

        def refresh(token):
            return Client().post(TOKEN, {"grant_type": "refresh_token", "refresh_token": token,
                                         "client_id": client_id, "resource": metadata.resource_url()})

        rotated = refresh(body["refresh_token"])
        self.assertEqual(200, rotated.status_code, rotated.content)
        new = rotated.json()
        self.assertNotEqual(body["refresh_token"], new["refresh_token"])
        self.assertEqual(401, self.mcp(body["access_token"], method="ping").status_code)
        self.assertEqual(200, self.mcp(new["access_token"], method="ping").status_code)
        replay = refresh(body["refresh_token"])
        self.assertEqual((400, "invalid_grant"), (replay.status_code, replay.json()["error"]))
        # Replay detection revokes the whole family
        self.assertEqual(401, self.mcp(new["access_token"], method="ping").status_code)

    def test_redirect_uri_mismatch_and_insecure_refused(self):
        for uri in ("http://client.example/cb", "javascript:alert(1)", "https://client.example/cb#frag",
                    "https://user:pw@client.example/cb"):
            response = self.register(redirect_uris=[uri])
            self.assertEqual((400, "invalid_redirect_uri"), (response.status_code, response.json()["error"]), uri)
        client_id = self.client_id()
        self.sign_in(self.reader)
        response = self.client.get(self.authorize_url(client_id, redirect_uri="https://evil.example/cb"))
        self.assertEqual(400, response.status_code)  # shown, never redirected to an unregistered URI
        self.assertNotIn("Location", response)
        # RFC 8252: a loopback redirect may use another port
        response = self.client.get(self.authorize_url(client_id, redirect_uri="http://127.0.0.1:50123/callback"))
        self.assertEqual(200, response.status_code)

    def test_consent_post_with_edited_redirect_is_not_followed(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        url = self.authorize_url(client_id)
        data = {k: v for k, v in self.client.get(url).context["form"].initial.items() if v is not None}
        data.update(allow="Authorize", redirect_uri="https://evil.example/cb")
        response = self.client.post(url, data)
        self.assertEqual(400, response.status_code)
        self.assertFalse(Grant.objects.exists())


class McpOAuthConsentTest(McpOAuthWorld):
    def test_consent_get_does_not_grant_and_post_needs_csrf(self):
        # The reader already holds a live token for this client, which django-oauth-toolkit's own GET would reuse
        client_id, _body = self.tokens_for(self.reader)
        self.assertFalse(Grant.objects.exists())
        # Even approval_prompt=auto with a live token never grants on GET
        response = self.client.get(self.authorize_url(client_id, approval_prompt="auto"))
        self.assertEqual(200, response.status_code)
        self.assertFalse(Grant.objects.exists())
        csrf_client = self.sign_in(self.reader, Client(enforce_csrf_checks=True))
        url = self.authorize_url(client_id)
        data = {k: v for k, v in csrf_client.get(url).context["form"].initial.items() if v is not None}
        response = csrf_client.post(url, {**data, "allow": "Authorize"})
        self.assertEqual(403, response.status_code)
        self.assertFalse(Grant.objects.exists())

    def test_deny_issues_no_code(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        response = self.consent(self.authorize_url(client_id), allow=False)
        self.assertEqual(["access_denied"], parse_qs(urlsplit(response["Location"]).query)["error"])
        self.assertFalse(Grant.objects.exists())
        self.assertFalse(McpAuthorization.objects.exists())

    def test_consent_error_page_reflects_no_request_text(self):
        payload = '"><img src=x onerror=alert(1)><script>alert(2)</script>'
        client_id = self.client_id()
        self.sign_in(self.reader)

        def assert_fixed_error(response):
            self.assertEqual(400, response.status_code)
            self.assertContains(response, 'id="pro-mcp-consent-error"', status_code=400)
            page = response.content.decode()
            # Nowhere raw or HTML-escaped (the layout's own URL-encoded "next" field is inert and not matched)
            for fragment in ("<img src=x", "<script>alert", "&lt;img", "&lt;script", "&quot;&gt;"):
                self.assertNotIn(fragment, page)
            # And the error box shows only a fixed message: nothing of the request at all
            box = page[page.index('id="pro-mcp-consent-error"'):]
            box = box[:box.index("</div>")]
            for fragment in ("onerror", "alert(", "script", "evil.example", "img"):
                self.assertNotIn(fragment, box)

        # Fatal errors are shown on the page, never redirected: an unknown client and an unregistered redirect URI
        assert_fixed_error(self.client.get(self.authorize_url(payload)))
        assert_fixed_error(self.client.get(self.authorize_url(client_id, redirect_uri=f"https://evil.example/{payload}")))
        # A fatal error whose description carries request text, as django-oauth-toolkit's own invalid_target does
        # ("The resource '<value>' is not a valid resource indicator ...")
        fatal = FatalClientError(error=errors.InvalidRequestFatalError(
            description=f"The resource '{payload}' is not a valid resource indicator."))
        with patch.object(McpAuthorizationView, "validate_authorization_request", side_effect=fatal):
            assert_fixed_error(self.client.get(self.authorize_url(client_id, resource=payload)))

    def test_consent_page_marks_self_registered_and_loopback(self):
        client_id = self.client_id(client_name="Claude <b>Official</b>")
        self.sign_in(self.reader)
        response = self.client.get(self.authorize_url(client_id))
        self.assertContains(response, 'id="pro-mcp-consent-self-registered"')
        self.assertContains(response, 'id="pro-mcp-consent-loopback"')
        self.assertContains(response, "127.0.0.1:33418")
        self.assertContains(response, "Claude &lt;b&gt;Official&lt;/b&gt;")
        registered = services.register_client(name="Admin Client", redirect_uris=["https://client.example/cb"],
                                              confidential=False, self_registered=False)
        response = self.client.get(self.authorize_url(registered.client.client_id,
                                                       redirect_uri="https://client.example/cb"))
        self.assertNotContains(response, 'id="pro-mcp-consent-self-registered"')
        self.assertNotContains(response, 'id="pro-mcp-consent-loopback"')

    def test_mfa_user_authorize_redirects_to_challenge_until_verified(self):
        secret = mfa.new_secret()
        MFADevice.objects.create(user=self.reader, secret=dojo_crypto_encrypt(secret), confirmed_at=timezone.now())
        client_id = self.client_id()
        self.sign_in(self.reader)
        url = self.authorize_url(client_id)
        response = self.client.get(url)
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(reverse("pro_mfa_challenge")), response["Location"])
        response = self.client.post(url, {"allow": "Authorize", "client_id": client_id})
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(reverse("pro_mfa_challenge")))
        self.assertFalse(Grant.objects.exists())
        self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret)})
        self.assertIsNotNone(self.code_from(self.consent(url)))

    def test_password_login_off_break_glass_session_cannot_consent(self):
        LoginSettings.objects.create(pk=1, session_age=1209600, classic_auth_enabled=False)
        reset_l1_cache()
        client_id = self.client_id()
        # The login page is respected: an ordinary password sign-in is refused
        response = self.client.post(reverse("login"), {"username": self.reader.username, "password": PASSWORD})
        self.assertEqual(403, response.status_code)
        # A superuser's break-glass session signs in but cannot approve a client
        response = self.client.post(reverse("login") + "?force_login_form",
                                    {"username": self.admin.username, "password": PASSWORD})
        self.assertEqual(302, response.status_code)
        url = self.authorize_url(client_id)
        response = self.client.get(url)
        self.assertEqual(403, response.status_code)
        self.assertContains(response, 'id="pro-mcp-consent-break-glass"', status_code=403)
        response = self.client.post(url, {"allow": "Authorize", "client_id": client_id, "redirect_uri": REDIRECT,
                                          "response_type": "code", "scope": "mcp:read",
                                          "code_challenge": self.challenge, "code_challenge_method": "S256",
                                          "resource": metadata.resource_url()})
        self.assertEqual(403, response.status_code)
        self.assertFalse(Grant.objects.exists())


class McpOAuthRevocationTest(McpOAuthWorld):
    def test_revoke_endpoint_ends_access(self):
        client_id, body = self.tokens_for(self.reader)
        response = Client().post(REVOKE, {"token": body["access_token"], "client_id": client_id})
        self.assertEqual(200, response.status_code)
        self.assertEqual(401, self.mcp(body["access_token"], method="ping").status_code)
        refresh = Client().post(TOKEN, {"grant_type": "refresh_token", "refresh_token": body["refresh_token"],
                                        "client_id": client_id, "resource": metadata.resource_url()})
        self.assertEqual(400, refresh.status_code)

    def test_ui_revoke_ends_access_and_lists_are_scoped(self):
        _client_id, reader_tokens = self.tokens_for(self.reader)
        self.client.logout()
        _client_id, outsider_tokens = self.tokens_for(self.outsider)
        reader_authorization = McpAuthorization.objects.get(user=self.reader)
        # A user sees and revokes only their own
        self.client.force_login(self.outsider)
        page = self.client.get(reverse("pro_mcp_my_clients"))
        self.assertEqual([self.outsider.pk], [a.user_id for a in page.context["authorizations"]])
        page = self.client.get(reverse("pro_mcp_service"))
        self.assertEqual([self.outsider.pk], [a.user_id for a in page.context["authorizations"]])
        self.assertIsNone(page.context.get("mcp_clients"))
        response = self.client.post(reverse("pro_mcp_authorization_revoke", args=[reader_authorization.pk]))
        self.assertEqual(404, response.status_code)
        self.assertEqual(200, self.mcp(reader_tokens["access_token"], method="ping").status_code)
        own = McpAuthorization.objects.get(user=self.outsider)
        self.client.post(reverse("pro_mcp_authorization_revoke", args=[own.pk]))
        self.assertEqual(401, self.mcp(outsider_tokens["access_token"], method="ping").status_code)
        # A superuser sees every user's and can revoke them
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_mcp_service"))
        self.assertEqual([self.reader.pk], [a.user_id for a in page.context["authorizations"]])
        self.client.post(reverse("pro_mcp_authorization_revoke", args=[reader_authorization.pk]))
        self.assertEqual(401, self.mcp(reader_tokens["access_token"], method="ping").status_code)
        reader_authorization.refresh_from_db()
        self.assertEqual(("admin", self.admin.pk), (reader_authorization.revoked_reason,
                                                    reader_authorization.revoked_by_id))

    def test_tokens_revoked_on_password_change_mfa_reset_and_deactivation(self):
        def refresh_works(client_id, body):
            return Client().post(TOKEN, {"grant_type": "refresh_token", "refresh_token": body["refresh_token"],
                                         "client_id": client_id,
                                         "resource": metadata.resource_url()}).status_code == 200

        client_id, body = self.tokens_for(self.reader)
        self.reader.set_password("another-horse-battery-staple")
        self.reader.save()
        self.assertEqual(401, self.mcp(body["access_token"], method="ping").status_code)
        self.assertFalse(refresh_works(client_id, body))
        self.reader.set_password(PASSWORD)
        self.reader.save()

        self.client.logout()
        client_id, body = self.tokens_for(self.reader)
        device = MFADevice.objects.create(user=self.reader, secret=dojo_crypto_encrypt(mfa.new_secret()),
                                          confirmed_at=timezone.now())
        self.assertEqual(200, self.mcp(body["access_token"], method="ping").status_code)
        mfa.reset(self.reader, self.admin)
        self.assertFalse(MFADevice.objects.filter(pk=device.pk).exists())
        self.assertEqual(401, self.mcp(body["access_token"], method="ping").status_code)
        self.assertFalse(refresh_works(client_id, body))

        self.client.logout()
        client_id, body = self.tokens_for(self.reader)
        self.reader.is_active = False
        self.reader.save()
        self.assertEqual(401, self.mcp(body["access_token"], method="ping").status_code)
        self.assertFalse(refresh_works(client_id, body))
        reasons = set(McpAuthorization.objects.filter(user=self.reader).values_list("revoked_reason", flat=True))
        self.assertEqual({"password_change", "mfa_reset", "deactivated"}, reasons)

    def test_refresh_refused_for_inactive_user(self):
        client_id, body = self.tokens_for(self.reader)
        # Deactivated without a save signal (a queryset update): the refresh itself still refuses
        type(self.reader).objects.filter(pk=self.reader.pk).update(is_active=False)
        response = Client().post(TOKEN, {"grant_type": "refresh_token", "refresh_token": body["refresh_token"],
                                         "client_id": client_id, "resource": metadata.resource_url()})
        self.assertEqual((400, "invalid_grant"), (response.status_code, response.json()["error"]))
        self.assertEqual(401, self.mcp(body["access_token"], method="ping").status_code)


class McpOAuthRegistrationTest(PinnedMfaClockMixin, McpOAuthWorld):
    def test_registration_response_and_public_client(self):
        response = self.register()
        self.assertEqual(201, response.status_code)
        self.assertEqual("no-store", response["Cache-Control"])
        body = response.json()
        self.assertEqual("none", body["token_endpoint_auth_method"])
        self.assertNotIn("client_secret", body)
        client = McpClient.objects.get(client_id=body["client_id"])
        self.assertTrue(client.self_registered)
        self.assertEqual("Test Assistant", client.name)
        confidential = self.register(token_endpoint_auth_method="client_secret_post").json()  # noqa: S106 -- an auth method name
        self.assertTrue(confidential["client_secret"])

    def test_registration_refuses_bad_metadata(self):
        for overrides in ({"grant_types": ["client_credentials"]}, {"response_types": ["token"]},
                          {"scope": "admin"}, {"token_endpoint_auth_method": "private_key_jwt"},
                          {"redirect_uris": []}):
            response = self.register(**overrides)
            self.assertEqual(400, response.status_code, overrides)
        response = Client().post(REGISTER, data="nope", content_type="application/json")
        self.assertEqual(400, response.status_code)

    def test_registration_rate_limited(self):
        statuses = [self.register(client_name=f"c{i}").status_code for i in range(11)]
        self.assertEqual([201] * 10 + [429], statuses)
        self.assertEqual(10, McpClient.objects.count())

    def test_pending_cap_checked_under_a_lock_in_the_registering_transaction(self):
        # DCR_MAX_PENDING - 1 pending self-registered clients, made without the service (public: no secret to hash)
        applications = Application.objects.bulk_create([
            Application(name=f"p{i}", redirect_uris=REDIRECT, client_type=Application.CLIENT_PUBLIC,
                        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE, client_secret="")
            for i in range(DCR_MAX_PENDING - 1)])
        McpClient.objects.bulk_create([
            McpClient(application=application, client_id=application.client_id, name=application.name,
                      redirect_uris=REDIRECT, self_registered=True) for application in applications])
        statements = []

        def record(execute, sql, params, many, context):
            statements.append(sql)
            return execute(sql, params, many, context)

        def first(predicate, what):
            index = next((i for i, sql in enumerate(statements) if predicate(sql)), None)
            self.assertIsNotNone(index, f"no {what} statement in {statements}")
            return index

        with connection.execute_wrapper(record):
            services.register_client(name="last", redirect_uris=[REDIRECT], confidential=False, self_registered=True)
        lock = first(lambda sql: "pg_advisory_xact_lock" in sql, "lock")
        count = first(lambda sql: "COUNT(" in sql and '"pro_mcp_oauth_mcpclient"' in sql, "pending count")
        insert = first(lambda sql: sql.startswith('INSERT INTO "pro_mcp_oauth_mcpclient"'), "client insert")
        self.assertLess(lock, count)
        self.assertLess(count, insert)
        # One transaction: the savepoint opened right before the lock is released only after the insert
        self.assertTrue(statements[lock - 1].startswith("SAVEPOINT "), statements[lock - 1])
        savepoint = statements[lock - 1].removeprefix("SAVEPOINT ")
        self.assertLess(insert, statements.index(f"RELEASE SAVEPOINT {savepoint}"))
        self.assertEqual(DCR_MAX_PENDING, services.pending_client_count())
        with self.assertRaises(services.RegistrationLimitError):
            services.register_client(name="one too many", redirect_uris=[REDIRECT], confidential=False,
                                     self_registered=True)
        self.assertEqual(DCR_MAX_PENDING, services.pending_client_count())
        self.assertEqual(429, self.register(client_name="over the cap").status_code)
        # Clients an administrator registers are not pending self-registrations and are not capped
        services.register_client(name="admin-made", redirect_uris=[REDIRECT], confidential=False,
                                 self_registered=False, registered_by=self.admin)

    def test_unused_self_registered_client_expires(self):
        client_id = self.client_id()
        McpClient.objects.filter(client_id=client_id).update(created_at=timezone.now() - UNUSED_CLIENT_TTL)
        self.sign_in(self.reader)
        response = self.client.get(self.authorize_url(client_id))
        self.assertEqual(400, response.status_code)
        self.client_id(client_name="next")  # a registration purges expired clients
        self.assertFalse(Application.objects.filter(client_id=client_id).exists())

    def test_application_without_mcp_client_is_not_a_client(self):
        application = Application.objects.create(name="admin-made", redirect_uris=REDIRECT,
                                                 client_type=Application.CLIENT_PUBLIC,
                                                 authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE)
        self.sign_in(self.reader)
        self.assertEqual(400, self.client.get(self.authorize_url(application.client_id)).status_code)

    def test_admin_preregistration(self):
        form = {"name": "Team Assistant", "redirect_uris": "https://assistant.example/cb", "confidential": "on"}
        self.client.force_login(self.staff)
        # OSS's handler403 (dojo.views.custom_unauthorized_view) answers PermissionDenied with status 400
        self.assertEqual(400, self.client.post(reverse("pro_mcp_client_new"), form).status_code)
        self.assertFalse(McpClient.objects.exists())
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_mcp_client_new"), form)
        self.assertEqual(200, response.status_code)
        self.assertEqual("no-store", response["Cache-Control"])
        secret = response.context["client_secret"]
        self.assertTrue(secret)
        client = McpClient.objects.get(name="Team Assistant")
        self.assertFalse(client.self_registered)
        self.assertEqual(self.admin.pk, client.registered_by_id)
        page = self.client.get(reverse("pro_mcp_service"))
        self.assertNotContains(page, secret)
        self.assertIn(client, list(page.context["mcp_clients"]))
        response = self.client.post(reverse("pro_mcp_client_new"), {**form, "redirect_uris": "http://example.com/cb"})
        self.assertEqual(302, response.status_code)
        self.assertEqual(1, McpClient.objects.count())
        self.client.post(reverse("pro_mcp_client_delete", args=[client.pk]))
        self.assertFalse(Application.objects.filter(client_id=client.client_id).exists())

    def test_audit_trail_without_secrets(self):
        self.tokens_for(self.reader)
        client_events = apps.get_model("pro_mcp_oauth", "McpClientEvent").objects.all()
        authorization_events = apps.get_model("pro_mcp_oauth", "McpAuthorizationEvent").objects.all()
        self.assertEqual({"insert", "update"}, set(client_events.values_list("pgh_label", flat=True)))
        self.assertEqual({"insert"}, set(authorization_events.values_list("pgh_label", flat=True)))
        for event_model in (client_events.model, authorization_events.model):
            names = {f.name for f in event_model._meta.get_fields()}
            self.assertFalse({n for n in names if "secret" in n or "token" in n}, event_model)

    def test_static_api_token_still_works_at_both_paths(self):
        token = Token.objects.create(user=self.reader)
        for path in (reverse("pro_mcp_endpoint"), reverse("pro_mcp_endpoint_api")):
            for header in (f"Token {token.key}", f"Bearer {token.key}"):
                response = Client().post(path, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
                                         content_type="application/json", HTTP_AUTHORIZATION=header)
                self.assertEqual(200, response.status_code, (path, header))


class McpOAuthPurgeTest(PinnedMfaClockMixin, McpOAuthWorld):
    def record_statements(self):
        statements = []

        def record(execute, sql, params, many, context):
            statements.append(sql)
            return execute(sql, params, many, context)

        return statements, connection.execute_wrapper(record)

    def first(self, statements, predicate, what, start=0):
        index = next((i for i, sql in enumerate(statements) if i >= start and predicate(sql)), None)
        self.assertIsNotNone(index, f"no {what} statement in {statements}")
        return index

    def new_client(self, name, *, self_registered=True):
        return services.register_client(name=name, redirect_uris=[REDIRECT], confidential=False,
                                        self_registered=self_registered, registered_by=self.admin).client

    def test_purge_keeps_clients_that_ever_held_a_grant_token_or_consent(self):
        past = timezone.now() - timedelta(days=1)
        unused = self.new_client("unused")
        with_grant = self.new_client("expired code")
        Grant.objects.create(user=self.reader, application=with_grant.application, code=secrets.token_urlsafe(30),
                             expires=past, redirect_uri=REDIRECT, scope="mcp:read")
        with_access = self.new_client("expired access token")
        self.raw_access_token(self.reader, with_access.application, resource=[metadata.resource_url()],
                              expires_in=-3600)
        with_refresh = self.new_client("revoked refresh token")
        refresh = RefreshToken(user=self.reader, application=with_refresh.application, revoked=past)
        set_token_value(refresh, secrets.token_urlsafe(30))
        refresh.save()
        with_consent = self.new_client("revoked consent")
        McpAuthorization.objects.create(user=self.reader, client=with_consent, scope="mcp:read", granted_at=past,
                                        revoked_at=past, revoked_reason="user")
        admin_made = self.new_client("admin-made", self_registered=False)
        # All old only now: each registration purges, and would have removed the earlier ones before their rows
        McpClient.objects.update(created_at=timezone.now() - UNUSED_CLIENT_TTL)
        self.assertTrue(all(c.first_authorized_at is None for c in McpClient.objects.all()))
        statements, recording = self.record_statements()
        with recording:
            self.assertEqual(1, services.purge_unused_clients())
        self.assertEqual({with_grant.pk, with_access.pk, with_refresh.pk, with_consent.pk, admin_made.pk},
                         set(McpClient.objects.values_list("pk", flat=True)))
        self.assertFalse(Application.objects.filter(pk=unused.application_id).exists())
        # Lock, select and delete in one transaction, the lock first
        lock = self.first(statements, lambda sql: "pg_advisory_xact_lock" in sql, "lock")
        select = self.first(statements, lambda sql: sql.startswith("SELECT") and '"pro_mcp_oauth_mcpclient"' in sql,
                            "expired-client select")
        delete = self.first(statements, lambda sql: sql.startswith('DELETE FROM "oauth2_provider_application"'),
                            "application delete")
        self.assertLess(lock, select)
        self.assertLess(select, delete)
        self.assertTrue(statements[lock - 1].startswith("SAVEPOINT "), statements[lock - 1])
        savepoint = statements[lock - 1].removeprefix("SAVEPOINT ")
        self.assertLess(delete, statements.index(f"RELEASE SAVEPOINT {savepoint}"))

    def test_consent_takes_the_client_lock_and_rechecks_the_client_under_it(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        url = self.authorize_url(client_id)
        page = self.client.get(url)
        data = {k: v for k, v in page.context["form"].initial.items() if v is not None}
        statements, recording = self.record_statements()
        with recording:
            response = self.client.post(url, {**data, "allow": "Authorize"})
        self.code_from(response)
        lock = self.first(statements, lambda sql: "pg_advisory_xact_lock" in sql, "lock")
        recheck = self.first(statements, lambda sql: sql.startswith("SELECT") and 'FROM "oauth2_provider_application"'
                             in sql and '"pro_mcp_oauth_mcpclient"' in sql, "client re-check")
        grant = self.first(statements, lambda sql: sql.startswith('INSERT INTO "oauth2_provider_grant"'), "grant insert")
        consent = self.first(statements, lambda sql: sql.startswith('INSERT INTO "pro_mcp_oauth_mcpauthorization"'),
                             "consent insert")
        self.assertLess(lock, recheck)
        self.assertLess(recheck, grant)
        self.assertTrue(statements[lock - 1].startswith("SAVEPOINT "), statements[lock - 1])
        savepoint = statements[lock - 1].removeprefix("SAVEPOINT ")
        self.assertLess(max(grant, consent), statements.index(f"RELEASE SAVEPOINT {savepoint}"))
        # A client purged between the consent page and the POST is not authorized
        other = self.client_id(client_name="purged meanwhile")
        url = self.authorize_url(other)
        data = {k: v for k, v in self.client.get(url).context["form"].initial.items() if v is not None}
        Application.objects.filter(client_id=other).delete()
        self.assertEqual(400, self.client.post(url, {**data, "allow": "Authorize"}).status_code)
        self.assertFalse(Grant.objects.filter(application__client_id=other).exists())


class McpOAuthPurgeTaskTest(McpOAuthWorld):
    def test_daily_task_deletes_expired_unused_clients_only(self):
        entry = settings.CELERY_BEAT_SCHEDULE["pro-mcp-oauth-purge-clients"]
        self.assertEqual("dojo.pro.mcp_oauth.tasks.purge_expired_clients", entry["task"])
        from dojo.pro.mcp_oauth import tasks  # noqa: PLC0415 -- the module the beat entry names must exist
        self.assertEqual(entry["task"], tasks.purge_expired_clients.name)
        expired = [self.client_id(client_name=f"expired {i}") for i in range(2)]
        fresh = self.client_id(client_name="fresh")
        authorized, _body = self.tokens_for(self.reader)
        admin_made = services.register_client(name="admin-made", redirect_uris=[REDIRECT], confidential=False,
                                              self_registered=False, registered_by=self.admin).client.client_id
        McpClient.objects.exclude(client_id=fresh).update(created_at=timezone.now() - UNUSED_CLIENT_TTL)
        # Dispatched as beat does it: dojo.celery adds async_user_id, which the task must accept
        tasks.purge_expired_clients.apply_async()
        # More expired clients than one purge batch: the task keeps going until none is left
        with patch("dojo.pro.mcp_oauth.services.PURGE_BATCH", 1):
            self.assertEqual(2, tasks.purge_expired_clients(async_user_id=None))
        self.assertFalse(Application.objects.filter(client_id__in=expired).exists())
        self.assertEqual({fresh, authorized, admin_made}, set(McpClient.objects.values_list("client_id", flat=True)))
        self.assertEqual(0, tasks.purge_expired_clients())
