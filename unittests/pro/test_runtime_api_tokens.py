"""
API tokens follow the instance's System Settings, not the environment (upstream 3.6.0, #17109).

Upstream keeps API_TOKENS_ENABLED in System_Settings.api_tokens_enabled, read through
dojo.system_settings.behaviour.get_setting; the environment only seeds the field. A superuser turning tokens off
in System Settings must turn off every Pro way in that takes a token: service-user tokens on /api/v2, the AI
guardrails hook, the MCP endpoint and its OAuth pages. override_settings stores the setting in the field too, so
each test sets the field after the override to make the two disagree.
"""
import json

from django.core.cache import cache
from django.test import Client, RequestFactory, override_settings
from django.urls import reverse
from rest_framework.authtoken.models import Token

from dojo.caching import invalidate_dojo_settings_cache, reset_l1_cache
from dojo.middleware import SYSTEM_SETTINGS_CACHE_KEY
from dojo.models import System_Settings
from dojo.pro.connectors.mcp import McpTokenAuthentication, mcp_enabled
from dojo.pro.connectors.models import McpServiceSettings
from dojo.pro.governance import services as governance
from dojo.pro.identity import service_users
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_ai_guardrails import HOOK, prompt_event
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

PROFILE = "/api/v2/user_profile/"
DISCOVERY = "/.well-known/oauth-protected-resource"


def set_runtime_tokens(enabled):
    """What a superuser saving System Settings does: the stored field changes, the environment does not."""
    System_Settings.objects.update(api_tokens_enabled=enabled)
    invalidate_dojo_settings_cache(SYSTEM_SETTINGS_CACHE_KEY)
    cache.clear()
    reset_l1_cache()


@override_settings(RATE_LIMITER_BLOCK=False)
class RuntimeApiTokensTest(ProWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.reader_token = Token.objects.create(user=cls.reader).key

    def setUp(self):
        super().setUp()
        System_Settings.objects.update(read_only_mode=False)
        cache.clear()
        reset_l1_cache()
        _su, self.service_token = service_users.create(label="CI", username="svc-runtime", acting_user=self.admin)
        McpServiceSettings.objects.create(enabled=True)

    @staticmethod
    def get(path, token):
        return Client().get(path, HTTP_AUTHORIZATION=f"Token {token}", REMOTE_ADDR="10.0.0.9")

    @staticmethod
    def hook(token):
        return Client().post(HOOK, data=json.dumps(prompt_event("hello")), content_type="application/json",
                             HTTP_AUTHORIZATION=f"Token {token}")

    @staticmethod
    def mcp(token):
        body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        return Client().post(reverse("pro_mcp_endpoint"), data=json.dumps(body), content_type="application/json",
                             HTTP_AUTHORIZATION=f"Token {token}")

    def test_service_user_token_follows_the_runtime_setting_on_api_v2(self):
        with override_settings(API_TOKENS_ENABLED=True):
            set_runtime_tokens(True)
            self.assertEqual(200, self.get(PROFILE, self.service_token).status_code)
            set_runtime_tokens(False)
            self.assertIn(self.get(PROFILE, self.service_token).status_code, (401, 403))

    def test_guardrails_hook_refuses_tokens_when_the_runtime_setting_is_off(self):
        with override_settings(API_TOKENS_ENABLED=True):
            set_runtime_tokens(False)
            self.assertEqual(401, self.hook(self.service_token).status_code)
            self.assertEqual(401, self.hook(self.reader_token).status_code)

    def test_guardrails_hook_accepts_a_personal_token_when_only_the_environment_is_off(self):
        with override_settings(API_TOKENS_ENABLED=False):
            set_runtime_tokens(True)
            self.assertEqual(200, self.hook(self.reader_token).status_code)

    def test_mcp_and_its_oauth_pages_are_off_when_the_runtime_setting_is_off(self):
        with override_settings(API_TOKENS_ENABLED=True):
            set_runtime_tokens(True)
            self.assertTrue(mcp_enabled())
            self.assertEqual(200, self.mcp(self.reader_token).status_code)
            self.assertEqual(200, Client().get(DISCOVERY).status_code)
            set_runtime_tokens(False)
            self.assertFalse(mcp_enabled())
            self.assertEqual(404, self.mcp(self.reader_token).status_code)
            self.assertEqual(404, Client().get(DISCOVERY).status_code)

    def test_mcp_token_authentication_declines_when_the_runtime_setting_is_off(self):
        request = RequestFactory().post("/mcp", HTTP_AUTHORIZATION=f"Bearer {self.reader_token}")
        with override_settings(API_TOKENS_ENABLED=True):
            set_runtime_tokens(True)
            self.assertEqual(self.reader.pk, McpTokenAuthentication().authenticate(request)[0].pk)
            set_runtime_tokens(False)
            self.assertIsNone(McpTokenAuthentication().authenticate(request))

    def test_external_tools_and_mcp_pages_follow_the_runtime_setting(self):
        self.client.force_login(self.admin)
        with override_settings(API_TOKENS_ENABLED=True):
            set_runtime_tokens(False)
            tools = self.client.get(reverse("pro_external_tools"))
            self.assertIsNone(tools.context["api_key_url"])
            self.assertFalse(self.client.get(reverse("pro_mcp_service")).context["tokens_enabled"])
        with override_settings(API_TOKENS_ENABLED=False):
            set_runtime_tokens(True)
            self.assertEqual(reverse("api_v2_key"), self.client.get(reverse("pro_external_tools")).context["api_key_url"])
            self.assertTrue(self.client.get(reverse("pro_mcp_service")).context["tokens_enabled"])

    def test_governance_shows_the_api_token_settings_in_force(self):
        with override_settings(API_TOKENS_ENABLED=True, API_TOKEN_AUTH_ENDPOINT_ENABLED=True,
                               API_TOKEN_DEFAULT_EXPIRY_DAYS=0):
            System_Settings.objects.update(api_tokens_enabled=False, api_token_auth_endpoint_enabled=False,
                                           api_token_default_expiry_days=30)
            set_runtime_tokens(False)
            rows = {row.key: row for row in governance.api_token_settings()}
        self.assertEqual((False, False, 30), (rows["api_tokens"].value, rows["api_token_auth"].value,
                                              rows["api_token_expiry"].value))
        self.assertEqual("30 days", rows["api_token_expiry"].display)
        for row in rows.values():
            self.assertEqual(("", "system_settings"), (row.env, row.source), row.key)
            self.assertIn("System Settings", row.reason, row.key)
