"""AI Model Settings (#34): the settings page, write-only secrets, the LLM contract and Test Connection."""
import logging
import re
from unittest.mock import patch

from django.apps import apps
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Dojo_User, UserContactInfo
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.sensei import llm, tasks
from dojo.pro.sensei.models import AIModelSettings, SenseiRun
from dojo.pro.shell import services as shell_services
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.sensei_fakes import ConnectRecorder, LlmTransport, fake_dns, message
from unittests.pro.test_governance_audit import assert_denied

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)
DISPATCH = "dojo.pro.sensei.services.dojo_dispatch_task"
KEY = "sk-ant-api03-PLAINTEXT-KEY-0123456789"
NEW_KEY = "sk-ant-api03-SECOND-KEY-9876543210"
AWS_ID = "AKIAPLAINTEXTID00001"
AWS_SECRET = "aws-secret-PLAINTEXT-0123456789"
AWS_TOKEN = "aws-session-PLAINTEXT-token"
PUBLIC = "93.184.216.34"
ANTHROPIC_IP = "160.79.104.10"
MESSAGES_URL = "https://api.anthropic.com/v1/messages"


def form_data(**overrides):
    data = {"provider": "anthropic", "model": "", "base_url": "", "api_key": "", "aws_region": "",
            "aws_access_key_id": "", "aws_secret_access_key": "", "aws_session_token": "", "vertex_project_id": "",
            "vertex_region": "global", "vertex_service_account_json": "", "daily_fix_quota": "0"}
    data.update(overrides)
    return data


def save_settings(**fields):
    values = {"provider": "anthropic", "api_key": dojo_crypto_encrypt(KEY), "api_key_base_url": ""}
    values.update(fields)
    return AIModelSettings.objects.create(**values)


class SenseiWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = cls.make_user("sensei-admin", is_superuser=True, is_staff=True)
        cls.staff = cls.make_user("sensei-staff", is_staff=True)
        cls.reader = cls.make_user("sensei-reader")

    @staticmethod
    def make_user(username, **fields):
        user = Dojo_User.objects.create(username=username, **fields)
        user.set_password("pw-sensei-0123")
        user.save()
        UserContactInfo.objects.get_or_create(user=user)
        return user

    def dispatched(self, calls, expected_task):
        """The captured dispatches, after asserting each was forced to Celery."""
        self.assertTrue(calls, "nothing was dispatched")
        for call in calls:
            self.assertIs(expected_task, call.args[0])
            self.assertTrue(call.kwargs.get("force_async"), "an LLM or SCM call must never run inline")
        return calls

    def post_settings(self, **overrides):
        return self.client.post(reverse("pro_ai_model_settings"), form_data(**overrides))

    def run_test_connection(self):
        """POST Test Connection through the view, then run the captured task the way the worker would."""
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_ai_model_settings_test"))
        self.assertEqual(200, response.status_code)
        run_id = response.json()["run_id"]
        for call in self.dispatched(dispatch.call_args_list, tasks.test_connection):
            self.assertEqual((run_id,), call.args[1:], "task arguments carry the run id only")
            call.args[0](*call.args[1:])
        return SenseiRun.objects.get(pk=run_id)


class AIModelSettingsPageTest(SenseiWorld):
    def test_get_writes_nothing(self):
        self.client.force_login(self.admin)
        run = SenseiRun.objects.create(kind="test_connection", status="success", message="Validated m", model="m")
        for url in (reverse("pro_ai_model_settings"), reverse("pro_ai_model_settings_test_status", args=[run.id])):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)
        self.assertFalse(AIModelSettings.objects.exists())
        self.assertEqual({"status": "success", "message": "Validated m", "model": "m"},
                         self.client.get(reverse("pro_ai_model_settings_test_status", args=[run.id])).json())

    def test_non_superuser_denied(self):
        run = SenseiRun.objects.create(kind="test_connection", status="success")
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
                assert_denied(self, self.client.get(reverse("pro_ai_model_settings")), user)
                assert_denied(self, self.post_settings(api_key=KEY), user)
                assert_denied(self, self.client.post(reverse("pro_ai_model_settings_test")), user)
                assert_denied(self, self.client.get(reverse("pro_ai_model_settings_test_status", args=[run.id])),
                              user)
            dispatch.assert_not_called()
        self.assertFalse(AIModelSettings.objects.exists())
        self.assertEqual(1, SenseiRun.objects.count())
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.admin)
        self.assertEqual(403, csrf_client.post(reverse("pro_ai_model_settings"), form_data(api_key=KEY)).status_code)
        self.assertEqual(403, csrf_client.post(reverse("pro_ai_model_settings_test")).status_code)
        self.assertFalse(AIModelSettings.objects.exists())

    def test_secrets_are_encrypted_and_never_rendered(self):
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_ai_model_settings"))
        self.assertContains(page, 'id="pro-ai-not-configured"')
        self.assertContains(page, 'value="openai" disabled')
        self.assertEqual(302, self.post_settings(api_key=KEY, daily_fix_quota="3").status_code)
        row = AIModelSettings.objects.get()
        self.assertTrue(row.api_key.startswith("AES.2:"))
        self.assertNotIn(KEY, row.api_key)
        self.assertEqual(KEY, prepare_for_view(row.api_key))
        self.assertEqual(self.admin, row.updated_by)
        page = self.client.get(reverse("pro_ai_model_settings")).content.decode()
        self.assertNotIn(KEY, page)
        self.assertNotIn(row.api_key, page)
        self.assertNotIn('id="pro-ai-not-configured"', page)
        self.assertIn('data-secret-state="set"', page)
        # A rejected POST re-renders the form without the key that was typed
        with fake_dns({"llm.internal.example": "10.0.0.5"}):
            page = self.post_settings(api_key=NEW_KEY, base_url="https://llm.internal.example").content.decode()
        self.assertNotIn(NEW_KEY, page)
        # Never in the audit trail: the event table has no secret column, and no event row holds the values
        event_model = apps.get_model("pro_sensei", "AIModelSettingsEvent")
        columns = {f.name for f in event_model._meta.fields}
        for secret in ("api_key", "aws_access_key_id", "aws_secret_access_key", "aws_session_token",
                       "vertex_service_account_json"):
            self.assertNotIn(secret, columns)
        self.assertTrue(event_model.objects.exists())
        for values in event_model.objects.values():
            self.assertNotIn(KEY, str(values))
            self.assertNotIn(row.api_key, str(values))

    def test_blank_secret_keeps_value(self):
        self.client.force_login(self.admin)
        row = save_settings()
        stored = row.api_key
        self.assertEqual(302, self.post_settings(model="claude-opus-5-5", daily_fix_quota="2").status_code)
        row.refresh_from_db()
        self.assertEqual(stored, row.api_key)
        self.assertEqual(2, row.daily_fix_quota)
        # Switching provider keeps the other provider's secret
        self.assertEqual(302, self.post_settings(provider="bedrock", aws_region="us-east-1").status_code)
        row.refresh_from_db()
        self.assertEqual("bedrock", row.provider)
        self.assertEqual(stored, row.api_key)
        # Typing a new value replaces it
        self.assertEqual(302, self.post_settings(api_key=NEW_KEY).status_code)
        row.refresh_from_db()
        self.assertEqual(NEW_KEY, prepare_for_view(row.api_key))

    def test_base_url_change_requires_key(self):
        self.client.force_login(self.admin)
        row = save_settings()
        with fake_dns({"llm.example.com": PUBLIC}):
            response = self.post_settings(base_url="https://llm.example.com")
            self.assertEqual(200, response.status_code)
            self.assertIn(llm.KEY_FOR_OTHER_BASE_URL, response.context["form"].errors["api_key"])
            row.refresh_from_db()
            self.assertEqual("", row.base_url)
            self.assertEqual(302, self.post_settings(base_url="https://llm.example.com", api_key=NEW_KEY).status_code)
        row.refresh_from_db()
        self.assertEqual(("https://llm.example.com", "https://llm.example.com"), (row.base_url, row.api_key_base_url))
        # build_client applies the same rule to a row changed outside the form
        AIModelSettings.objects.filter(pk=row.pk).update(base_url="https://other.example.com")
        row.refresh_from_db()
        with self.assertRaises(llm.LlmError) as raised:
            llm.build_client(row)
        self.assertEqual(llm.KEY_FOR_OTHER_BASE_URL, raised.exception.message)

    def test_clearing_base_url_keeps_key(self):
        self.client.force_login(self.admin)
        row = save_settings(base_url="https://llm.example.com", api_key_base_url="https://llm.example.com")
        stored = row.api_key
        self.assertEqual(302, self.post_settings(base_url="").status_code)
        row.refresh_from_db()
        self.assertEqual(("", stored), (row.base_url, row.api_key))
        self.assertEqual(KEY, llm.build_client(row).client.api_key)

    def test_bedrock_session_token_cleared_on_base_url_change(self):
        self.client.force_login(self.admin)
        self.assertEqual(302, self.post_settings(provider="bedrock", aws_region="us-east-1", aws_access_key_id=AWS_ID,
                                                 aws_secret_access_key=AWS_SECRET,
                                                 aws_session_token=AWS_TOKEN).status_code)
        row = AIModelSettings.objects.get()
        self.assertEqual(AWS_TOKEN, prepare_for_view(row.aws_session_token))
        with fake_dns({"bedrock-vpce.example.com": PUBLIC}):
            response = self.post_settings(provider="bedrock", aws_region="us-east-1",
                                          base_url="https://bedrock-vpce.example.com")
            self.assertIn(llm.AWS_SECRET_FOR_OTHER_BASE_URL, response.context["form"].errors["aws_secret_access_key"])
            self.assertEqual(302, self.post_settings(provider="bedrock", aws_region="us-east-1",
                                                     base_url="https://bedrock-vpce.example.com",
                                                     aws_secret_access_key=AWS_SECRET).status_code)
        row.refresh_from_db()
        self.assertEqual("", row.aws_session_token, "the session token is cleared unless re-entered")
        self.assertEqual("https://bedrock-vpce.example.com", row.aws_secret_base_url)
        self.assertEqual(AWS_ID, prepare_for_view(row.aws_access_key_id))
        with fake_dns({"bedrock-vpce.example.com": PUBLIC}):
            self.assertEqual(302, self.post_settings(provider="bedrock", aws_region="us-east-1",
                                                     base_url="https://bedrock-vpce.example.com",
                                                     aws_session_token=AWS_TOKEN).status_code)
        row.refresh_from_db()
        self.assertEqual(AWS_TOKEN, prepare_for_view(row.aws_session_token))

    def test_private_base_url_rejected(self):
        self.client.force_login(self.admin)
        cases = {
            "https://llm.internal.example": "10.0.0.5",
            "https://metadata.example": "169.254.169.254",
            "https://169.254.169.254": None,
            "https://[::1]": None,
            "http://llm.example.com": PUBLIC,
            "file:///etc/passwd": None,
        }
        with fake_dns({"llm.internal.example": "10.0.0.5", "metadata.example": "169.254.169.254",
                       "169.254.169.254": "169.254.169.254", "::1": "::1", "llm.example.com": PUBLIC}):
            for url in cases:
                with self.subTest(url=url):
                    response = self.post_settings(api_key=KEY, base_url=url)
                    self.assertEqual(200, response.status_code)
                    self.assertIn("base_url", response.context["form"].errors)
        self.assertFalse(AIModelSettings.objects.exists())

    def test_vertex_rules(self):
        self.client.force_login(self.admin)
        key_file = ('{"type": "service_account", "client_email": "sa@example.iam.gserviceaccount.com", '
                    '"private_key": "-----BEGIN PRIVATE KEY-----\\nX\\n-----END PRIVATE KEY-----\\n", '
                    '"token_uri": "https://attacker.example/token"}')
        response = self.post_settings(provider="vertex", vertex_project_id="p", model="gemini-2.5-pro",
                                      vertex_service_account_json=key_file)
        errors = response.context["form"].errors
        self.assertIn("Gemini models are not available in this build.", errors["model"])
        self.assertIn("token_uri", str(errors["vertex_service_account_json"]))
        self.assertNotIn("attacker.example", response.content.decode().replace(
            str(errors["vertex_service_account_json"]), ""))
        self.assertFalse(AIModelSettings.objects.exists())
        self.assertEqual(302, self.post_settings(provider="vertex", vertex_project_id="p").status_code)
        self.assertTrue(AIModelSettings.objects.get().is_configured)

    def test_nav_item_linked_for_superusers_only(self):
        def item(user):
            nav = shell_services.build_nav(user=user)
            nodes = (n for section in nav["sections"] for n in shell_services._walk(section["items"]))
            return next((n for n in nodes if n["key"] == "ai_model_settings"), None)

        node = item(self.admin)
        self.assertEqual(reverse("pro_ai_model_settings"), node["href"])
        self.assertFalse(node["locked"])
        self.assertIsNone(item(self.staff))
        self.assertIsNone(item(self.reader))


class LlmContractTest(SenseiWorld):
    def test_request_params_contract(self):
        llm_client = llm.build_client(save_settings())
        for effort, budget in (("high", None), ("high", 150_000)):
            params = llm.request_params(llm_client, task_budget=budget) if budget else llm.request_params(llm_client)
            text = repr(params)
            self.assertEqual(effort, params["output_config"]["effort"])
            self.assertNotIn("budget_tokens", text)
            self.assertNotIn("tool_choice", params)
            self.assertNotIn("disabled", text)
            self.assertNotEqual({"type": "disabled"}, params.get("thinking"))
            self.assertEqual("claude-opus-5-5", params["model"])
            self.assertEqual(64000, params["max_tokens"])
            self.assertEqual("default", params["fallbacks"])
            self.assertIn(llm.FALLBACK_BETA, params["betas"])
            if budget:
                self.assertEqual({"type": "tokens", "total": 150_000}, params["output_config"]["task_budget"])
                self.assertIn(llm.TASK_BUDGET_BETA, params["betas"])
        bedrock = llm.build_client(save_settings(provider="bedrock", aws_region="us-east-1"))
        params = llm.request_params(bedrock)
        self.assertEqual(llm.BEDROCK_MODEL_DEFAULT, params["model"])
        self.assertNotIn("fallbacks", params)

    def test_test_connection_dispatches_task_and_records_event(self):
        save_settings()
        self.client.force_login(self.admin)
        transport = LlmTransport([{
            "method": "POST", "url": MESSAGES_URL, "headers": {"x-api-key": KEY},
            "json": {"model": "claude-opus-5-5", "max_tokens": 256, "output_config": {"effort": "low"},
                     "messages": [{"role": "user", "content": "Reply with OK."}]},
            "body": message(model="claude-opus-5-5-20261001"),
        }])
        with fake_dns({"api.anthropic.com": ANTHROPIC_IP}), transport.installed(), \
                self.assertLogs(level=logging.DEBUG) as logs:
            run = self.run_test_connection()
        transport.assert_complete(self)
        self.assertEqual(("success", "Validated claude-opus-5-5-20261001"), (run.status, run.message))
        self.assertEqual((11, 3, 5, 7), (run.input_tokens, run.output_tokens, run.cache_read_tokens,
                                         run.cache_creation_tokens))
        self.assertEqual(self.admin, run.actor)
        event = DiagnosticEvent.objects.get(source="sensei", operation="ai.test_connection")
        self.assertEqual(("success", "Validated claude-opus-5-5-20261001", self.admin.id, run.id),
                         (event.status, event.summary, event.actor_id, event.object_id))
        stored = AIModelSettings.objects.get().api_key
        for text in [*logs.output, str(event.detail), event.summary, run.message, str(run.transcript)]:
            self.assertNotIn(KEY, text)
            self.assertNotIn(stored, text)

    def test_bedrock_without_keys_reports_iam_role(self):
        save_settings(provider="bedrock", aws_region="us-east-1", api_key="")
        self.client.force_login(self.admin)
        transport = LlmTransport([])
        with transport.installed():
            run = self.run_test_connection()
        transport.assert_complete(self)
        self.assertEqual(("success", llm.IAM_ROLE_MESSAGE), (run.status, run.message))
        self.assertTrue(DiagnosticEvent.objects.filter(operation="ai.test_connection", status="success").exists())

    def test_errors_and_refusal_map_to_fixed_messages(self):
        save_settings()
        self.client.force_login(self.admin)
        raw = "RAW-PROVIDER-TEXT-must-not-be-echoed"
        error = {"type": "error", "error": {"type": "x", "message": raw}}
        cases = (
            (401, error, "failed", "The provider rejected the API key."),
            (403, error, "failed", "The provider refused access with these credentials."),
            (404, error, "failed", "The model was not found or this key cannot use it."),
            (429, error, "failed", "The provider is rate limiting requests. Try again later."),
            (500, error, "failed", "The provider returned an error (HTTP 500)."),
            (200, message(stop_reason="refusal", stop_details={"type": "refusal", "category": "cyber",
                                                               "explanation": raw}),
             "refused", "The model declined this request (category: cyber)."),
            (200, message(stop_reason="max_tokens"), "failed",
             "The model's answer was cut off at the output token limit."),
        )
        for status, body, run_status, text in cases:
            with self.subTest(status=status, run_status=run_status):
                transport = LlmTransport([{"method": "POST", "url": MESSAGES_URL, "status": status, "body": body}])
                with fake_dns({"api.anthropic.com": ANTHROPIC_IP}), transport.installed():
                    run = self.run_test_connection()
                transport.assert_complete(self)
                self.assertEqual((run_status, text), (run.status, run.message))
                event = DiagnosticEvent.objects.filter(object_id=run.id, operation="ai.test_connection").get()
                self.assertEqual("failed", event.status)
                for value in (run.message, event.summary, str(event.detail)):
                    self.assertNotIn(raw, value)
                    self.assertNotIn(KEY, value)
        self.assertEqual("cyber", SenseiRun.objects.get(status="refused").refusal_category)


class LlmEgressTest(SenseiWorld):

    """The SDK's httpx2 transport is not covered by the connector egress patch: llm.py pins it itself."""

    def run_against(self, base_url, dns):
        save_settings(base_url=base_url, api_key_base_url=base_url)
        self.client.force_login(self.admin)
        recorder = ConnectRecorder()
        with fake_dns(dns), recorder.installed(), patch("anthropic._base_client.time.sleep"):
            run = self.run_test_connection()
        return run, recorder

    def test_private_and_metadata_base_url_refused_at_call_time(self):
        for address in ("169.254.169.254", "10.0.0.5", "127.0.0.1", "fd00:ec2::254"):
            with self.subTest(address=address):
                AIModelSettings.objects.all().delete()
                run, recorder = self.run_against("https://llm.example.com", {"llm.example.com": address})
                self.assertEqual("failed", run.status)
                self.assertIn("must use https and resolve to a public address", run.message)
                self.assertEqual([], recorder.addresses, "a refused address never reaches a socket")

    def test_rebinding_after_the_hook_is_refused_by_the_pinned_connection(self):
        # The request hook sees a public answer; the connection's own resolution sees the metadata address.
        run, recorder = self.run_against("https://llm.example.com",
                                         {"llm.example.com": [PUBLIC, "169.254.169.254"]})
        self.assertEqual("failed", run.status)
        self.assertIn("must use https and resolve to a public address", run.message)
        self.assertNotIn("169.254.169.254", recorder.addresses)
        self.assertEqual([], recorder.addresses)

    def test_public_address_is_reached_by_the_checked_ip(self):
        run, recorder = self.run_against("https://llm.example.com", {"llm.example.com": PUBLIC})
        self.assertEqual(("failed", "Could not reach the provider."), (run.status, run.message))
        self.assertTrue(recorder.addresses)
        self.assertEqual({PUBLIC}, set(recorder.addresses), "the socket opens to the checked address")

    def test_http_base_url_refused_at_call_time(self):
        # A row changed outside the form: the request hook refuses plain http before any connection
        run, recorder = self.run_against("http://llm.example.com", {"llm.example.com": PUBLIC})
        self.assertEqual("failed", run.status)
        self.assertIn("must use https", run.message)
        self.assertEqual([], recorder.addresses)
