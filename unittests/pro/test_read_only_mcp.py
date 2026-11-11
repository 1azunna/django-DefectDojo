"""Read-only mode keeps the read-only MCP service, its OAuth token endpoints and the SSO callback working."""
import json
import os
import runpy
from pathlib import Path
from unittest.mock import patch

from django.http import HttpResponse
from django.test import Client, RequestFactory, override_settings
from django.urls import reverse
from oauth2_provider.models import Grant
from rest_framework.authtoken.models import Token

import dojo.settings
from dojo.middleware import READ_ONLY_MODE_MESSAGE, ReadOnlyModeMiddleware
from dojo.models import Product_Type, System_Settings
from dojo.pro.mcp_oauth import metadata
from dojo.pro.mcp_oauth.models import McpClient
from unittests.pro.test_mcp_oauth import REDIRECT, REGISTER, REVOKE, TOKEN, McpOAuthWorld

SETTINGS_DIST = Path(dojo.settings.__file__).parent / "settings.dist.py"
MCP_PATHS = ("/mcp", "/mcp/", "/api/v2/mcp", "/api/v2/mcp/")


def set_read_only_mode(*, enabled):
    system_settings = System_Settings.objects.get(no_cache=True)
    system_settings.read_only_mode = enabled
    system_settings.save()


def exempt_urls_under(prefix):
    """READ_ONLY_MODE_EXEMPT_URLS as settings.dist.py builds them for DD_URL_PREFIX=prefix."""
    with patch.dict(os.environ, {"DD_URL_PREFIX": prefix}):
        namespace = runpy.run_path(str(SETTINGS_DIST))
    return namespace["URL_PREFIX"], namespace["READ_ONLY_MODE_EXEMPT_URLS"]


class McpReadOnlyModeTest(McpOAuthWorld):
    def search(self, path, authorization):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "search_findings", "arguments": {"active": None}}}
        return Client().post(path, data=json.dumps(body), content_type="application/json",
                             HTTP_AUTHORIZATION=authorization)

    def assert_search_answers(self, authorization):
        for path in MCP_PATHS:
            with self.subTest(path=path):
                response = self.search(path, authorization)
                self.assertEqual(200, response.status_code, response.content)
                titles = {f["title"] for f in response.json()["result"]["structuredContent"]["results"]}
                self.assertEqual({"Visible to Reader"}, titles)

    def test_tools_call_with_a_static_api_token_answers_in_read_only_mode(self):
        token = Token.objects.create(user=self.reader)
        set_read_only_mode(enabled=True)
        self.assert_search_answers(f"Token {token.key}")
        self.assert_search_answers(f"Bearer {token.key}")

    def test_tools_call_with_an_oauth_token_answers_in_read_only_mode(self):
        _client_id, body = self.tokens_for(self.reader)
        set_read_only_mode(enabled=True)
        self.assert_search_answers(f"Bearer {body['access_token']}")

    def test_token_exchange_refresh_revoke_and_register_work_in_read_only_mode(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        code = self.code_from(self.consent(self.authorize_url(client_id)))
        set_read_only_mode(enabled=True)
        exchanged = self.exchange(client_id, code)
        self.assertEqual(200, exchanged.status_code, exchanged.content)
        refreshed = Client().post(TOKEN, {"grant_type": "refresh_token", "client_id": client_id,
                                          "refresh_token": exchanged.json()["refresh_token"],
                                          "resource": metadata.resource_url()})
        self.assertEqual(200, refreshed.status_code, refreshed.content)
        access_token = refreshed.json()["access_token"]
        self.assertEqual(200, self.mcp(access_token, method="ping").status_code)
        self.assertEqual(200, Client().post(REVOKE, {"token": access_token, "client_id": client_id}).status_code)
        self.assertEqual(401, self.mcp(access_token, method="ping").status_code)
        registered = self.register(client_name="Registered while read-only")
        self.assertEqual(201, registered.status_code, registered.content)
        self.assertTrue(McpClient.objects.filter(client_id=registered.json()["client_id"]).exists())

    def test_consent_post_admin_pages_and_other_writes_stay_refused(self):
        client_id = self.client_id()
        set_read_only_mode(enabled=True)
        self.sign_in(self.admin)
        url = self.authorize_url(client_id)
        consent = self.consent(url)
        self.assertEqual(302, consent.status_code)
        self.assertFalse(consent["Location"].startswith(REDIRECT), consent["Location"])
        self.assertFalse(Grant.objects.filter(application__client_id=client_id).exists())
        client_count = McpClient.objects.count()
        response = self.client.post(reverse("pro_mcp_client_new"), {"name": "Admin made", "redirect_uris": REDIRECT},
                                    HTTP_HX_REQUEST="true")
        self.assertEqual(423, response.status_code)
        self.assertEqual(client_count, McpClient.objects.count())
        token = Token.objects.create(user=self.admin)
        response = Client().post("/api/v2/product_types/", {"name": "Blocked"}, HTTP_AUTHORIZATION=f"Token {token.key}")
        self.assertEqual(423, response.status_code)
        self.assertEqual(str(READ_ONLY_MODE_MESSAGE), response.json()["detail"])
        self.assertFalse(Product_Type.objects.filter(name="Blocked").exists())
        # Only the token endpoints are exempt; a signed-in POST to a near-miss path is still refused
        response = self.client.post(REGISTER + "x", data="{}", content_type="application/json", HTTP_HX_REQUEST="true")
        self.assertEqual(423, response.status_code)


class ReadOnlyExemptUrlsUnderPrefixTest(McpOAuthWorld):
    def through_middleware(self, path):
        request = RequestFactory().post(path, HTTP_HX_REQUEST="true")  # blocked requests take the JSON branch
        return ReadOnlyModeMiddleware(lambda _request: HttpResponse("OK"))(request)

    def test_mcp_oauth_and_sso_callback_are_exempt_under_a_url_prefix(self):
        prefix, exempt_urls = exempt_urls_under("dd/")
        self.assertEqual("dd/", prefix)
        set_read_only_mode(enabled=True)
        with override_settings(URL_PREFIX=prefix, READ_ONLY_MODE_EXEMPT_URLS=exempt_urls):
            for path in ("/dd/mcp", "/dd/mcp/", "/dd/api/v2/mcp", "/dd/api/v2/mcp/", "/dd/oauth/token",
                         "/dd/oauth/token/", "/dd/oauth/revoke", "/dd/oauth/revoke/", "/dd/oauth/register",
                         "/dd/oauth/register/", "/dd/complete/oidc/", "/dd/complete/google-oauth2/", "/dd/login"):
                with self.subTest(path=path):
                    self.assertEqual(200, self.through_middleware(path).status_code)
            for path in ("/dd/oauth/authorize", "/dd/oauth/authorize/", "/dd/mcpx", "/dd/mcp/tools",
                         "/dd/api/v2/mcp/x", "/dd/oauth/tokens", "/dd/xcomplete/oidc/", "/dd/ai/mcp-service",
                         "/dd/ai/mcp-service/clients/new", "/dd/admin/", "/dd/api/v2/product_types/"):
                with self.subTest(path=path):
                    self.assertEqual(423, self.through_middleware(path).status_code)

    def test_exempt_urls_match_whole_paths_without_a_prefix(self):
        _prefix, exempt_urls = exempt_urls_under("")
        set_read_only_mode(enabled=True)
        with override_settings(READ_ONLY_MODE_EXEMPT_URLS=exempt_urls):
            for path in (*MCP_PATHS, "/oauth/token", "/oauth/revoke/", "/oauth/register", "/complete/oidc/"):
                with self.subTest(path=path):
                    self.assertEqual(200, self.through_middleware(path).status_code)
            for path in ("/oauth/authorize", "/xmcp", "/api/v2/mcpx", "/oauth/register/x"):
                with self.subTest(path=path):
                    self.assertEqual(423, self.through_middleware(path).status_code)
