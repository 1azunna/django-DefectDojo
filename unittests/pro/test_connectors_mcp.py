"""MCP service: off by default, token-only auth, authorized read-only tools, Streamable HTTP behaviour, page."""
import datetime
import json
import re

from dateutil.relativedelta import relativedelta
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.models import Finding, Test_Type
from dojo.pro.connectors import mcp
from dojo.pro.connectors.models import McpServiceSettings
from dojo.pro.mcp_oauth import metadata as mcp_oauth_metadata
from dojo.pro.prioritization.services import risk_scoring_available
from dojo.pro.remediation import services as remediation_services
from dojo.pro.remediation.constants import ActionStatus
from dojo.pro.remediation.models import RemediationAction, RemediationActionFinding
from dojo.vulnerability.models import Vulnerability
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin
from unittests.pro.test_remediation_engine import RemediationWorldMixin

NEW_TOOLS = ("finding_trend", "sla_summary", "scanner_summary", "list_remediation_actions", "get_remediation_action",
             "list_root_causes")


def local_today():
    return timezone.localdate()


def build_url(path):
    return f"http://testserver{path}"


def stamp_cve_types():
    """The importer stamps vulnerability_id_type when it creates the entity; make_finding does not."""
    Vulnerability.objects.filter(vulnerability_id__startswith="CVE-").update(vulnerability_id_type="CVE")


class McpTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding_a = cls.make_finding(cls.test_a, "Critical", title="Visible to reader")
        cls.finding_b = cls.make_finding(cls.test_b, "High", title="Hidden from reader")
        cls.reader_token = Token.objects.create(user=cls.reader)
        cls.admin_token = Token.objects.create(user=cls.admin)

    def setUp(self):
        super().setUp()
        self.api = APIClient()
        McpServiceSettings.objects.create(enabled=True)

    def rpc(self, method, params=None, *, token=None, msg_id=1, header="Token {}"):
        token = token or self.reader_token
        body = {"jsonrpc": "2.0", "method": method}
        if msg_id is not None:
            body["id"] = msg_id
        if params is not None:
            body["params"] = params
        return self.api.post(reverse("pro_mcp_endpoint"), data=json.dumps(body), content_type="application/json",
                             HTTP_AUTHORIZATION=header.format(token.key))

    def call(self, name, arguments=None, **kwargs):
        response = self.rpc("tools/call", {"name": name, "arguments": arguments or {}}, **kwargs)
        self.assertEqual(200, response.status_code, response.content)
        return response.json()["result"]

    def test_disabled_answers_404(self):
        McpServiceSettings.objects.update(enabled=False)
        self.assertEqual(404, self.rpc("initialize").status_code)

    def test_initialize_list_and_notifications(self):
        response = self.rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                           "clientInfo": {"name": "test", "version": "1"}})
        result = response.json()["result"]
        self.assertEqual("2025-03-26", result["protocolVersion"])
        self.assertEqual({"tools": {"listChanged": False}}, result["capabilities"])
        self.assertEqual(202, self.rpc("notifications/initialized", msg_id=None).status_code)
        tools = self.rpc("tools/list").json()["result"]["tools"]
        self.assertEqual({"list_organizations", "list_assets", "search_findings", "get_finding",
                          "count_active_findings", "finding_trend", "sla_summary", "scanner_summary",
                          "list_remediation_actions", "get_remediation_action", "list_root_causes"},
                         {t["name"] for t in tools})
        self.assertEqual(11, len(tools))
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))
        self.assertEqual(-32601, self.rpc("resources/list").json()["error"]["code"])
        self.assertEqual({}, self.rpc("ping").json()["result"])

    def test_all_token_header_forms_are_accepted(self):
        for header in ("Token {}", "Bearer {}", "Bearer Token {}", "{}"):
            self.assertEqual(200, self.rpc("ping", header=header).status_code, header)

    def test_session_and_missing_token_are_rejected(self):
        self.api.force_authenticate(user=None)
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_mcp_endpoint"), data=json.dumps({"jsonrpc": "2.0", "id": 1,
                                                                                  "method": "tools/list"}),
                                    content_type="application/json")
        self.assertEqual(401, response.status_code)
        response = self.api.post(reverse("pro_mcp_endpoint"), data="{}", content_type="application/json",
                                 HTTP_AUTHORIZATION="Bearer not-a-token")
        self.assertEqual(401, response.status_code)

    def test_cross_site_origin_is_refused(self):
        response = self.api.post(reverse("pro_mcp_endpoint"),
                                 data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
                                 content_type="application/json", HTTP_ORIGIN="https://evil.example",
                                 HTTP_AUTHORIZATION=f"Token {self.reader_token.key}")
        self.assertEqual(403, response.status_code)

    def test_tools_are_scoped_to_the_token_user(self):
        result = self.call("search_findings", {"active": None})
        titles = {f["title"] for f in result["structuredContent"]["results"]}
        self.assertEqual({"Visible to Reader"}, titles)  # titles are title-cased on save
        hidden = self.call("get_finding", {"finding_id": self.finding_b.id})
        self.assertTrue(hidden["isError"])
        visible = self.call("get_finding", {"finding_id": self.finding_a.id})
        self.assertFalse(visible["isError"])
        self.assertEqual("d", visible["structuredContent"]["description"])
        assets = self.call("list_assets")["structuredContent"]
        self.assertEqual([self.asset_a.name], [a["name"] for a in assets["results"]])
        self.assertEqual(1, assets["results"][0]["active_findings"])
        counts = self.call("count_active_findings")["structuredContent"]
        self.assertEqual(1, counts["active_findings"])
        self.assertEqual(1, counts["by_severity"]["Critical"])
        admin_counts = self.call("count_active_findings", token=self.admin_token)["structuredContent"]
        self.assertEqual(2, admin_counts["active_findings"])

    def test_bad_arguments_are_tool_errors(self):
        self.assertTrue(self.call("search_findings", {"severity": ["Severe"]})["isError"])
        self.assertTrue(self.call("search_findings", {"limit": "many"})["isError"])
        response = self.rpc("tools/call", {"name": "delete_everything", "arguments": {}})
        self.assertEqual(-32602, response.json()["error"]["code"])

    def test_parse_error_batch_and_get(self):
        response = self.api.post(reverse("pro_mcp_endpoint"), data="{nope", content_type="application/json",
                                 HTTP_AUTHORIZATION=f"Token {self.reader_token.key}")
        self.assertEqual(400, response.status_code)
        self.assertEqual(-32700, response.json()["error"]["code"])
        batch = [{"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"jsonrpc": "2.0", "method": "notifications/x"}]
        response = self.api.post(reverse("pro_mcp_endpoint"), data=json.dumps(batch), content_type="application/json",
                                 HTTP_AUTHORIZATION=f"Token {self.reader_token.key}")
        self.assertEqual([1], [r["id"] for r in response.json()])
        response = self.api.get(reverse("pro_mcp_endpoint"), HTTP_AUTHORIZATION=f"Token {self.reader_token.key}")
        self.assertEqual(405, response.status_code)


class McpPageTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_page_renders_and_get_writes_nothing(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_mcp_service"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "MCP Status")
        self.assertContains(response, "While the service is disabled the MCP endpoint answers 404.")
        self.assertContains(response, "A superuser can enable it.")
        self.assertFalse(McpServiceSettings.objects.exists())

    def test_only_superusers_toggle(self):
        self.client.force_login(self.staff)
        response = self.client.post(reverse("pro_mcp_service"), {"enabled": "true"})
        self.assertIn(response.status_code, (400, 403))
        self.assertFalse(McpServiceSettings.load().enabled)
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_mcp_service"), {"enabled": "true"})
        self.assertTrue(McpServiceSettings.load().enabled)
        response = self.client.get(reverse("pro_mcp_service"))
        self.assertContains(response, reverse("pro_mcp_endpoint"))
        self.client.post(reverse("pro_mcp_service"), {"enabled": "false"})
        self.assertFalse(McpServiceSettings.load().enabled)
        self.assertEqual(1, McpServiceSettings.objects.count())


class McpProPathTest(ProWorldMixin, DojoTestCase):

    """The endpoint at <base>/mcp (ai-sensei.md "MCP endpoint at /mcp and page parity"), with api/v2/mcp/ kept."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.reader_token = Token.objects.create(user=cls.reader)

    def setUp(self):
        super().setUp()
        McpServiceSettings.objects.create(enabled=True)

    def initialize(self, path, client=None, **headers):
        body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
        return (client or APIClient()).post(path, data=json.dumps(body), content_type="application/json", **headers)

    def test_pro_path_serves_initialize(self):
        self.assertEqual("/mcp", reverse("pro_mcp_endpoint"))
        for path in ("/mcp", "/mcp/"):
            response = self.initialize(path, HTTP_AUTHORIZATION=f"Token {self.reader_token.key}")
            self.assertEqual(200, response.status_code, path)
            self.assertEqual("2025-06-18", response.json()["result"]["protocolVersion"])

    def test_pro_path_without_token_is_401_not_redirect(self):
        for path in ("/mcp", "/mcp/"):
            response = self.initialize(path)
            self.assertEqual(401, response.status_code, path)
            self.assertIn("resource_metadata=", response["WWW-Authenticate"])

    def test_pro_path_disabled_is_404(self):
        McpServiceSettings.objects.update(enabled=False)
        self.assertEqual(404, self.initialize("/mcp", HTTP_AUTHORIZATION=f"Token {self.reader_token.key}")
                         .status_code)

    def test_pro_path_rejects_session_only(self):
        self.client.force_login(self.reader)
        self.assertEqual(401, self.initialize("/mcp", client=self.client).status_code)

    def test_pro_path_get_and_cross_site(self):
        auth = {"HTTP_AUTHORIZATION": f"Token {self.reader_token.key}"}
        self.assertEqual(405, APIClient().get("/mcp", **auth).status_code)
        self.assertEqual(403, self.initialize("/mcp", HTTP_ORIGIN="https://evil.example", **auth).status_code)

    def test_api_v2_alias_still_served(self):
        self.assertEqual("/api/v2/mcp/", reverse("pro_mcp_endpoint_api"))
        response = self.initialize(reverse("pro_mcp_endpoint_api"),
                                   HTTP_AUTHORIZATION=f"Token {self.reader_token.key}")
        self.assertEqual(200, response.status_code)

    def test_exemption_is_anchored(self):
        for path in ("/mcpx", "/mcp/extra"):
            response = self.client.get(path)
            self.assertEqual(302, response.status_code, path)
            self.assertTrue(response["Location"].startswith(reverse("login")), path)

    def test_page_shows_pro_path(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_mcp_service"))
        self.assertContains(response, "DefectDojo MCP Service")
        self.assertContains(response, f'id="pro-mcp-url">{mcp_oauth_metadata.resource_url()}<')
        self.assertContains(response, f"Also served at {mcp_oauth_metadata.endpoint('api/v2/mcp/')} for existing "
                                      "clients.")


class McpToolsMixin:
    def rpc_call(self, name, arguments=None, *, token):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}}
        response = APIClient().post(reverse("pro_mcp_endpoint"), data=json.dumps(body),
                                    content_type="application/json", HTTP_AUTHORIZATION=f"Token {token.key}")
        self.assertEqual(200, response.status_code, response.content)
        return response.json()["result"]

    def data(self, name, arguments=None, *, token):
        result = self.rpc_call(name, arguments, token=token)
        self.assertFalse(result["isError"], result)
        return result["structuredContent"]

    @staticmethod
    def set_fields(finding, **fields):
        Finding.objects.filter(id=finding.id).update(**fields)
        for key, value in fields.items():
            setattr(finding, key, value)
        return finding


class McpReportToolsTest(McpToolsMixin, ProWorldMixin, DojoTestCase):

    """finding_trend, sla_summary and scanner_summary over two assets, the reader seeing asset A only."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.reader_token = Token.objects.create(user=cls.reader)
        cls.admin_token = Token.objects.create(user=cls.admin)
        cls.outsider_token = Token.objects.create(user=cls.outsider)

    def setUp(self):
        super().setUp()
        McpServiceSettings.objects.create(enabled=True)
        self.today = local_today()

    def test_trend_counts_are_scoped(self):
        current = self.today.replace(day=1)
        previous = current - relativedelta(months=1)
        now = timezone.now()
        self.make_finding(self.test_a, "High", title="opened now", date=self.today)
        self.make_finding(self.test_a, "Low", title="opened last month", date=previous)
        self.set_fields(self.make_finding(self.test_a, "High", title="dup", date=self.today), duplicate=True)
        self.set_fields(self.make_finding(self.test_a, "Medium", title="fixed now", date=previous, active=False),
                        is_mitigated=True, mitigated=now)
        self.make_finding(self.test_b, "High", title="other asset", date=self.today)
        self.set_fields(self.make_finding(self.test_b, "High", title="other fixed", date=self.today, active=False),
                        is_mitigated=True, mitigated=now)

        reader = self.data("finding_trend", {"period": "month", "periods": 2}, token=self.reader_token)
        self.assertEqual("month", reader["period"])
        self.assertEqual([previous.isoformat(), current.isoformat()], [r["start"] for r in reader["results"]])
        self.assertEqual((current - datetime.timedelta(days=1)).isoformat(), reader["results"][0]["end"])
        self.assertEqual([(2, 0), (1, 1)], [(r["opened"], r["closed"]) for r in reader["results"]])

        admin = self.data("finding_trend", {"period": "month", "periods": 2}, token=self.admin_token)
        self.assertEqual([(2, 0), (3, 2)], [(r["opened"], r["closed"]) for r in admin["results"]])
        only_b = self.data("finding_trend", {"periods": 2, "asset_id": self.asset_b.id}, token=self.reader_token)
        self.assertEqual([(0, 0), (0, 0)], [(r["opened"], r["closed"]) for r in only_b["results"]])
        high = self.data("finding_trend", {"periods": 2, "severity": ["High"]}, token=self.reader_token)
        self.assertEqual([(0, 0), (1, 0)], [(r["opened"], r["closed"]) for r in high["results"]])
        weekly = self.data("finding_trend", {"period": "week", "periods": 3}, token=self.reader_token)
        monday = self.today - datetime.timedelta(days=self.today.weekday())
        self.assertEqual((monday - datetime.timedelta(weeks=2)).isoformat(), weekly["results"][0]["start"])
        quarterly = self.data("finding_trend", {"period": "quarter", "periods": 1}, token=self.reader_token)
        self.assertEqual(self.today.replace(month=3 * ((self.today.month - 1) // 3) + 1, day=1).isoformat(),
                         quarterly["results"][0]["start"])

    def test_sla_summary_buckets(self):
        now = timezone.now()
        for offset, severity in ((-1, "Critical"), (0, "High"), (7, "High"), (8, "Medium"), (30, "Medium"),
                                 (31, "Low"), (None, "Low")):
            sla = None if offset is None else self.today + datetime.timedelta(days=offset)
            self.set_fields(self.make_finding(self.test_a, severity), sla_expiration_date=sla)
        self.set_fields(self.make_finding(self.test_b, "Critical"), sla_expiration_date=self.today - datetime.timedelta(days=5))

        empty = self.data("sla_summary", {}, token=self.reader_token)
        self.assertEqual({"breached": 1, "due_7_days": 2, "due_30_days": 2, "on_track": 1, "no_sla": 1}, empty["active"])
        self.assertEqual({"breached": 1, "due_7_days": 0, "due_30_days": 0, "on_track": 0, "no_sla": 0},
                         empty["by_severity"]["Critical"])
        self.assertEqual(1, empty["by_severity"]["Low"]["no_sla"])
        self.assertEqual(0, empty["closed_in_window"])
        self.assertIsNone(empty["closed_within_sla_pct"])  # null, not 0, when nothing closed

        within = self.make_finding(self.test_a, "High", active=False)
        self.set_fields(within, is_mitigated=True, mitigated=now, sla_expiration_date=self.today)
        late = self.make_finding(self.test_a, "High", active=False)
        self.set_fields(late, is_mitigated=True, mitigated=now, sla_expiration_date=self.today - datetime.timedelta(days=1))
        old = self.make_finding(self.test_a, "High", active=False)
        self.set_fields(old, is_mitigated=True, mitigated=now - datetime.timedelta(days=100),
                        sla_expiration_date=self.today)
        no_sla = self.make_finding(self.test_a, "High", active=False)
        self.set_fields(no_sla, is_mitigated=True, mitigated=now, sla_expiration_date=None)
        hidden = self.make_finding(self.test_b, "High", active=False)
        self.set_fields(hidden, is_mitigated=True, mitigated=now, sla_expiration_date=self.today)

        summary = self.data("sla_summary", {"window_days": 90}, token=self.reader_token)
        self.assertEqual(3, summary["closed_in_window"])
        self.assertEqual(2, summary["closed_with_sla"])
        self.assertEqual(1, summary["closed_within_sla"])
        self.assertEqual(50.0, summary["closed_within_sla_pct"])
        admin = self.data("sla_summary", {"window_days": 90}, token=self.admin_token)
        self.assertEqual(2, admin["active"]["breached"])
        self.assertEqual(2, admin["closed_within_sla"])
        wide = self.data("sla_summary", {"window_days": 365}, token=self.reader_token)
        self.assertEqual(4, wide["closed_in_window"])

    def test_scanner_summary_mean_days_to_fix(self):
        now = timezone.now()
        zap = Test_Type.objects.get_or_create(name="ZAP Scan")[0]
        test_zap = self.make_test(self.asset_a)
        test_zap.test_type = zap
        test_zap.save()
        for age in (10, 4):
            finding = self.make_finding(self.test_a, "High", active=False,
                                        date=self.today - datetime.timedelta(days=age))
            self.set_fields(finding, is_mitigated=True, mitigated=now)
        stale = self.make_finding(self.test_a, "High", active=False, date=self.today - datetime.timedelta(days=400))
        self.set_fields(stale, is_mitigated=True, mitigated=now - datetime.timedelta(days=200))
        self.make_finding(self.test_a, "Critical")
        self.set_fields(self.make_finding(self.test_a, "Low", active=False), false_p=True)
        self.make_finding(test_zap, "Medium")
        hidden_b = self.make_finding(self.test_b, "High", active=False, date=self.today - datetime.timedelta(days=30))
        self.set_fields(hidden_b, is_mitigated=True, mitigated=now)

        rows = {r["scanner"]: r for r in self.data("scanner_summary", {}, token=self.reader_token)["results"]}
        self.assertEqual({self.test_type.name, "ZAP Scan"}, set(rows))
        main = rows[self.test_type.name]
        self.assertEqual(1, main["active"])
        self.assertEqual(1, main["active_critical_high"])
        self.assertEqual(1, main["false_positive"])
        self.assertEqual(2, main["mitigated_in_window"])
        self.assertEqual(7.0, main["mean_days_to_fix"])  # (10 + 4) / 2, the 200-day-old fix is outside the window
        self.assertIsNone(rows["ZAP Scan"]["mean_days_to_fix"])  # null, not 0, when nothing was mitigated
        self.assertEqual(0, rows["ZAP Scan"]["mitigated_in_window"])
        admin = {r["scanner"]: r for r in self.data("scanner_summary", {}, token=self.admin_token)["results"]}
        self.assertEqual(3, admin[self.test_type.name]["mitigated_in_window"])
        self.assertEqual(round((10 + 4 + 30) / 3, 1), admin[self.test_type.name]["mean_days_to_fix"])
        only_zap = self.data("scanner_summary", {"name_contains": "zap"}, token=self.reader_token)
        self.assertEqual(["ZAP Scan"], [r["scanner"] for r in only_zap["results"]])
        self.assertIn("no licence or running-cost data", mcp.TOOLS_BY_NAME["scanner_summary"].description)

    def test_new_tools_give_an_outsider_nothing(self):
        finding = self.make_finding(self.test_a, "Critical", date=self.today)
        self.set_fields(finding, sla_expiration_date=self.today - datetime.timedelta(days=1))
        trend = self.data("finding_trend", {"periods": 1}, token=self.outsider_token)
        self.assertEqual([(0, 0)], [(r["opened"], r["closed"]) for r in trend["results"]])
        sla = self.data("sla_summary", {}, token=self.outsider_token)
        self.assertEqual(0, sum(sla["active"].values()))
        self.assertEqual([], self.data("scanner_summary", {}, token=self.outsider_token)["results"])
        self.assertEqual([], self.data("list_remediation_actions", {}, token=self.outsider_token)["results"])
        self.assertEqual([], self.data("list_root_causes", {}, token=self.outsider_token)["results"])
        reader = self.data("finding_trend", {"periods": 1}, token=self.reader_token)
        self.assertEqual(1, reader["results"][0]["opened"])  # the same call sees it with access

    def test_new_tools_validate_and_bound_arguments(self):
        for name, arguments in (
            ("finding_trend", {"period": "year"}), ("finding_trend", {"periods": 13}),
            ("finding_trend", {"periods": 0}), ("finding_trend", {"periods": "four"}),
            ("finding_trend", {"severity": ["Severe"]}), ("sla_summary", {"window_days": 0}),
            ("sla_summary", {"window_days": 3651}), ("scanner_summary", {"window_days": -1}),
            ("list_remediation_actions", {"status": "done"}), ("list_remediation_actions", {"action_type": "nuke"}),
            ("list_remediation_actions", {"include_complete": "yes"}), ("get_remediation_action", {}),
            ("get_remediation_action", {"action_id": "x"}), ("list_root_causes", {"limit": "many"}),
        ):
            result = self.rpc_call(name, arguments, token=self.reader_token)
            self.assertTrue(result["isError"], (name, arguments, result))
        self.make_finding(self.test_a, "High")
        self.assertEqual(12, len(self.data("finding_trend", {"periods": 12}, token=self.reader_token)["results"]))

    def test_run_tool_matches_http_call(self):
        self.set_fields(self.make_finding(self.test_a, "High"), sla_expiration_date=self.today)
        for name, arguments in (("sla_summary", {}), ("finding_trend", {"periods": 3}), ("scanner_summary", {}),
                                ("count_active_findings", {})):
            http = self.data(name, arguments, token=self.reader_token)
            direct = mcp.run_tool(self.reader, name, arguments, build_url=build_url)
            self.assertEqual(json.loads(json.dumps(direct, default=str)), http, name)
        organizations = mcp.run_tool(self.admin, "list_organizations", {}, build_url=build_url)
        self.assertEqual([self.prod_type.name], [o["name"] for o in organizations["results"]])  # crum-scoped helper
        self.assertEqual([], mcp.run_tool(self.outsider, "list_organizations", {}, build_url=build_url)["results"])
        with self.assertRaisesMessage(mcp.ToolError, "Unknown tool: drop_tables"):
            mcp.run_tool(self.reader, "drop_tables", {}, build_url=build_url)
        with self.assertRaises(mcp.ToolError):
            mcp.run_tool(self.reader, "sla_summary", ["not", "an", "object"], build_url=build_url)
        with self.assertRaisesMessage(mcp.ToolError, "window_days"):
            mcp.run_tool(self.reader, "sla_summary", {"window_days": 0}, build_url=build_url)
        with override_settings(SITE_URL="https://dojo.example/"):
            self.assertEqual("https://dojo.example/finding/1", mcp.site_url_builder()("/finding/1"))


class McpRemediationToolsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, McpToolsMixin, RemediationWorldMixin, DojoTestCase):

    """list_remediation_actions, get_remediation_action and list_root_causes over the remediation world."""

    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()
        remediation_services.regroup([cls.asset_a.id, cls.asset_b.id])
        stamp_cve_types()
        cls.upgrade_a = cls.action_of(cls.lodash[0])
        cls.upgrade_b = cls.action_of(cls.lodash_b)
        cls.reader_token = Token.objects.create(user=cls.reader)
        cls.admin_token = Token.objects.create(user=cls.admin)
        cls.outsider_token = Token.objects.create(user=cls.outsider)

    def setUp(self):
        super().setUp()
        McpServiceSettings.objects.create(enabled=True)

    def test_remediation_action_tools_are_scoped(self):
        self.assertEqual([], self.data("list_remediation_actions", {"include_complete": True},
                                       token=self.outsider_token)["results"])
        self.assertTrue(self.rpc_call("get_remediation_action", {"action_id": self.upgrade_a.id},
                                      token=self.outsider_token)["isError"])
        self.assertEqual([], self.data("list_root_causes", {}, token=self.outsider_token)["results"])
        listed = self.data("list_remediation_actions", {}, token=self.reader_token)
        ids = {row["id"] for row in listed["results"]}
        self.assertIn(self.upgrade_a.id, ids)
        self.assertNotIn(self.upgrade_b.id, ids)
        self.assertEqual({self.asset_a.id}, {row["asset_id"] for row in listed["results"]})
        self.assertEqual(listed["count"], len(listed["results"]))
        row = next(r for r in listed["results"] if r["id"] == self.upgrade_a.id)
        self.assertEqual("lodash", row["component"])
        self.assertEqual("4.17.21", row["target_version"])
        self.assertEqual(f"http://testserver{reverse('pro_remediation_action', args=[self.upgrade_a.id])}", row["url"])
        expected_risk = self.upgrade_a.max_risk if risk_scoring_available() else None
        self.assertEqual(expected_risk, row["max_risk"])

        denied = self.rpc_call("get_remediation_action", {"action_id": self.upgrade_b.id}, token=self.reader_token)
        self.assertTrue(denied["isError"])
        self.assertIn("does not exist or is not visible", denied["content"][0]["text"])
        missing = self.rpc_call("get_remediation_action", {"action_id": 10 ** 9}, token=self.reader_token)
        self.assertEqual(denied["content"][0]["text"].replace(str(self.upgrade_b.id), "N"),
                         missing["content"][0]["text"].replace(str(10 ** 9), "N"))  # no existence oracle

        detail = self.data("get_remediation_action", {"action_id": self.upgrade_a.id}, token=self.reader_token)
        self.assertEqual({f.id for f in self.lodash}, {f["id"] for f in detail["findings"]})
        by_id = {f["id"]: f for f in detail["findings"]}
        self.assertEqual(["CVE-2021-23337"], by_id[self.lodash[1].id]["vulnerability_ids"])
        self.assertEqual("4.17.19", by_id[self.lodash[1].id]["component_version"])
        self.assertIn("4.17.15", detail["current_versions"])

        admin = self.data("list_remediation_actions", {"asset_id": self.asset_b.id}, token=self.admin_token)
        self.assertEqual([self.upgrade_b.id], [r["id"] for r in admin["results"]])
        self.assertFalse(self.data("get_remediation_action", {"action_id": self.upgrade_b.id},
                                   token=self.admin_token) is None)

    def test_remediation_action_filters_and_open_members(self):
        RemediationAction.objects.filter(id=self.upgrade_a.id).update(status=ActionStatus.COMPLETE)
        default = self.data("list_remediation_actions", {}, token=self.reader_token)
        self.assertNotIn(self.upgrade_a.id, {r["id"] for r in default["results"]})
        complete = self.data("list_remediation_actions", {"include_complete": True}, token=self.reader_token)
        self.assertIn(self.upgrade_a.id, {r["id"] for r in complete["results"]})
        only = self.data("list_remediation_actions", {"status": "complete"}, token=self.reader_token)
        self.assertEqual([self.upgrade_a.id], [r["id"] for r in only["results"]])
        upgrades = self.data("list_remediation_actions", {"action_type": "upgrade", "include_complete": True},
                             token=self.reader_token)
        self.assertEqual({"upgrade"}, {r["action_type"] for r in upgrades["results"]})
        # A closed member is not listed with the action's open findings
        self.set_fields(self.lodash[2], active=False, is_mitigated=True, mitigated=timezone.now())
        detail = self.data("get_remediation_action", {"action_id": self.upgrade_a.id}, token=self.reader_token)
        self.assertNotIn(self.lodash[2].id, {f["id"] for f in detail["findings"]})

    def test_root_causes_tool_scoped(self):
        reader = self.data("list_root_causes", {}, token=self.reader_token)
        admin = self.data("list_root_causes", {}, token=self.admin_token)
        reader_rows = {r["label"]: r for r in reader["results"]}
        admin_rows = {r["label"]: r for r in admin["results"]}
        self.assertEqual(1, reader_rows["lodash@4.17.15"]["assets"])
        self.assertEqual(1, reader_rows["lodash@4.17.15"]["active"])
        self.assertEqual(2, admin_rows["lodash@4.17.15"]["assets"])
        self.assertEqual(2, admin_rows["lodash@4.17.15"]["active"])
        self.assertEqual("severity", reader_rows["lodash@4.17.15"]["score_basis"])
        self.assertEqual({"identity_key", "kind", "label", "active", "assets", "organizations", "cves", "score",
                          "score_basis"}, set(reader_rows["lodash@4.17.15"]))
        searched = self.data("list_root_causes", {"search": "4.17.19"}, token=self.reader_token)
        self.assertEqual(["lodash@4.17.19"], [r["label"] for r in searched["results"]])
        self.assertEqual(2, searched["results"][0]["cves"])
        self.assertEqual(1, len(self.data("list_root_causes", {"limit": 1}, token=self.admin_token)["results"]))

    def test_get_remediation_action_caps_findings(self):
        action = self.upgrade_a
        RemediationActionFinding.objects.filter(action=action).delete()
        findings = Finding.objects.bulk_create([
            Finding(test=self.test_sca_a, title=f"bulk {i}", severity="High", reporter=self.admin, active=True,
                    verified=True, component_name="lodash", component_version="4.17.15", numerical_severity="S1")
            for i in range(mcp.ACTION_FINDINGS_LIMIT + 1)])
        RemediationActionFinding.objects.bulk_create([RemediationActionFinding(action=action, finding=f) for f in findings])
        with CaptureQueriesContext(connection) as ctx:
            detail = mcp.run_tool(self.reader, "get_remediation_action", {"action_id": action.id}, build_url=build_url)
        self.assertEqual(mcp.ACTION_FINDINGS_LIMIT, len(detail["findings"]))
        self.assertTrue(detail["findings_truncated"])
        # The database returns at most one row more than the cap, however many members the action has
        # The action lookup also names both tables (live_actions' EXISTS on its members): only reads from dojo_finding
        member_queries = [q["sql"] for q in ctx.captured_queries if "pro_remediation_remediationactionfinding" in q["sql"]
                          and 'FROM "dojo_finding"' in q["sql"]]
        self.assertEqual(1, len(member_queries), member_queries)
        self.assertIn(f"LIMIT {mcp.ACTION_FINDINGS_LIMIT + 1}", member_queries[0])

    def test_new_tools_return_no_secrets(self):
        secret_key = re.compile(r"(secret|password|token|api_key|credential)", re.IGNORECASE)
        outputs = {name: mcp.run_tool(self.admin, name, args, build_url=build_url) for name, args in (
            ("finding_trend", {}), ("sla_summary", {}), ("scanner_summary", {}), ("list_remediation_actions", {}),
            ("get_remediation_action", {"action_id": self.upgrade_a.id}), ("list_root_causes", {}))}

        def keys(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    yield key
                    yield from keys(item)
            elif isinstance(value, list):
                for item in value:
                    yield from keys(item)

        for name, output in outputs.items():
            text = json.dumps(output, default=str)
            for token in (self.admin_token, self.reader_token):
                self.assertNotIn(token.key, text, name)
            self.assertNotIn(self.admin.password or "<no password>", text, name)
            self.assertEqual([], [k for k in keys(output) if secret_key.search(k)], name)


class McpToolsQueryBoundTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, McpToolsMixin, ProWorldMixin, DojoTestCase):

    """Each new tool runs the same number of queries for 1 row and for 20 rows."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.action = RemediationAction.objects.create(product=cls.asset_a, grouping_key="k0", rule="component",
                                                      title="Upgrade comp-0", component_name="comp-0")
        cls.made = 0

    def populate(self, n):
        now = timezone.now()
        today = local_today()
        for i in range(self.made, n):
            test_type = Test_Type.objects.get_or_create(name=f"Scanner {i}")[0]
            test = self.make_test(self.asset_a)
            test.test_type = test_type
            test.save()
            finding = self.make_finding(test, "High", title=f"f{i}", component_name=f"comp-{i}",
                                        component_version="1.0", cves=[f"CVE-2026-{1000 + i}"],
                                        date=today - datetime.timedelta(days=3 + i))
            self.set_fields(finding, sla_expiration_date=today + datetime.timedelta(days=i))
            fixed = self.make_finding(test, "Low", title=f"fixed {i}", active=False,
                                      date=today - datetime.timedelta(days=5))
            self.set_fields(fixed, is_mitigated=True, mitigated=now)
            RemediationActionFinding.objects.create(action=self.action, finding=finding)
            stamp_cve_types()
            if i:
                RemediationAction.objects.create(product=self.asset_a, grouping_key=f"k{i}", rule="component",
                                                 title=f"Upgrade comp-{i}", component_name=f"comp-{i}")
        self.made = n

    CALLS = (("finding_trend", "periods"), ("sla_summary", None), ("scanner_summary", None),
             ("list_remediation_actions", None), ("get_remediation_action", None), ("list_root_causes", None))

    def measure(self, rows):
        counts = {}
        for name, period_arg in self.CALLS:
            arguments = {"limit": 100}
            if period_arg:
                arguments = {"periods": min(rows, 12)}
            if name == "get_remediation_action":
                arguments = {"action_id": self.action.id}
            mcp.run_tool(self.reader, name, arguments, build_url=build_url)  # warm caches
            with CaptureQueriesContext(connection) as ctx:
                result = mcp.run_tool(self.reader, name, arguments, build_url=build_url)
            counts[name] = len(ctx.captured_queries)
            size = len(result.get("results", result.get("findings", [])))
            if name != "sla_summary":
                self.assertEqual(min(rows, 12) if period_arg else rows, size, name)
        return counts

    def test_new_tools_query_bound(self):
        self.populate(1)
        one = self.measure(1)
        self.populate(20)
        twenty = self.measure(20)
        self.assertEqual(one, twenty)
        self.assertEqual(set(NEW_TOOLS), set(one))


class McpArgumentTypesTest(ProWorldMixin, DojoTestCase):

    """Every tool checks its argument types against its inputSchema before the handler runs."""

    # The expected type of every argument of every tool, written out by hand (not read from TOOLS)
    ARGUMENTS = {
        "list_organizations": {"name_contains": "string", "limit": "integer", "offset": "integer"},
        "list_assets": {"organization_id": "integer", "name_contains": "string", "limit": "integer",
                        "offset": "integer"},
        "search_findings": {"severity": "string_array", "active": "boolean_or_null", "asset_id": "integer",
                            "title_contains": "string", "vulnerability_id": "string", "known_exploited": "boolean",
                            "limit": "integer", "offset": "integer"},
        "get_finding": {"finding_id": "integer"},
        "count_active_findings": {"asset_id": "integer", "organization_id": "integer"},
        "finding_trend": {"period": "string", "periods": "integer", "asset_id": "integer",
                          "organization_id": "integer", "severity": "string_array"},
        "sla_summary": {"asset_id": "integer", "organization_id": "integer", "window_days": "integer"},
        "scanner_summary": {"asset_id": "integer", "organization_id": "integer", "window_days": "integer",
                            "name_contains": "string", "limit": "integer", "offset": "integer"},
        "list_remediation_actions": {"asset_id": "integer", "status": "string", "action_type": "string",
                                     "include_complete": "boolean", "limit": "integer", "offset": "integer"},
        "get_remediation_action": {"action_id": "integer"},
        "list_root_causes": {"search": "string", "limit": "integer"},
    }
    WRONG = {
        "string": [[], ["x"], {}, {"a": "b"}, 0, 7, 1.5, True, False, None],
        "integer": ["5", "many", "", True, False, 1.5, [], [3], {}, None],
        "boolean": ["true", "false", "", 0, 1, [], {}, None],
        "boolean_or_null": ["true", "false", "", 0, 1, [], {}],
        "string_array": ["High", "", 1, True, {}, {"High": 1}, None, [1], [None], [["High"]], [True]],
    }
    REQUIRED = {"get_finding": "finding_id", "get_remediation_action": "action_id"}

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def rpc(self, name, arguments):
        message = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        return mcp.handle_message(self.reader, message, build_url)

    def assert_refused(self, name, arguments, argument):
        with self.assertRaises(mcp.ToolError) as raised:
            mcp.run_tool(self.reader, name, arguments, build_url=build_url)
        self.assertIn(argument, str(raised.exception))
        response = self.rpc(name, arguments)
        # Bad arguments are a tool error the assistant can correct (isError), never a JSON-RPC internal error
        self.assertNotIn("error", response, (name, arguments, response))
        self.assertTrue(response["result"]["isError"], (name, arguments, response))
        self.assertEqual(str(raised.exception), response["result"]["content"][0]["text"])

    def test_every_tool_argument_is_covered(self):
        self.assertEqual(set(mcp.TOOLS_BY_NAME), set(self.ARGUMENTS))
        for name, tool in mcp.TOOLS_BY_NAME.items():
            self.assertEqual(set(self.ARGUMENTS[name]), set(tool.input_schema["properties"]), name)
            self.assertEqual([self.REQUIRED[name]] if name in self.REQUIRED else [],
                             tool.input_schema.get("required", []), name)

    def test_wrong_argument_types_are_tool_errors(self):
        with self.assertNoLogs("dojo.pro.connectors.mcp", "ERROR"):
            for name, arguments in self.ARGUMENTS.items():
                base = {self.REQUIRED[name]: 1} if name in self.REQUIRED else {}
                for argument, kind in arguments.items():
                    for value in self.WRONG[kind]:
                        with self.subTest(tool=name, argument=argument, value=value):
                            self.assert_refused(name, {**base, argument: value}, argument)

    def test_missing_required_argument_is_a_tool_error(self):
        for name, argument in self.REQUIRED.items():
            with self.subTest(tool=name):
                self.assert_refused(name, {}, f"{argument} is required")

    def test_well_typed_arguments_and_unknown_keys_still_run(self):
        # inputSchema declares no additionalProperties, so (as JSON Schema allows) an unknown key is ignored
        for name, arguments in (("search_findings", {"active": None, "severity": ["High"], "known_exploited": False,
                                                     "asset_id": self.asset_a.id, "limit": 5, "extra": [1]}),
                                ("list_root_causes", {"search": "lodash", "limit": 3}),
                                ("finding_trend", {"period": "week", "periods": 2, "severity": []}),
                                ("list_remediation_actions", {"include_complete": True, "offset": 0}),
                                ("list_organizations", {"name_contains": "Pro"})):
            with self.subTest(tool=name):
                response = self.rpc(name, arguments)
                self.assertFalse(response["result"]["isError"], response)


class McpNumericBoundsTest(ProWorldMixin, DojoTestCase):

    """Every integer argument has a lower and an upper bound, checked before the handler touches the database."""

    MAX_ID = 2_147_483_647  # the id columns are 32-bit (AutoField)
    # (low, high) of every integer argument of every tool, written out by hand
    BOUNDS = {
        "list_organizations": {"limit": (1, 100), "offset": (0, 10_000)},
        "list_assets": {"organization_id": (1, MAX_ID), "limit": (1, 100), "offset": (0, 10_000)},
        "search_findings": {"asset_id": (1, MAX_ID), "limit": (1, 100), "offset": (0, 10_000)},
        "get_finding": {"finding_id": (1, MAX_ID)},
        "count_active_findings": {"asset_id": (1, MAX_ID), "organization_id": (1, MAX_ID)},
        "finding_trend": {"periods": (1, 12), "asset_id": (1, MAX_ID), "organization_id": (1, MAX_ID)},
        "sla_summary": {"asset_id": (1, MAX_ID), "organization_id": (1, MAX_ID), "window_days": (1, 3650)},
        "scanner_summary": {"asset_id": (1, MAX_ID), "organization_id": (1, MAX_ID), "window_days": (1, 3650),
                            "limit": (1, 100), "offset": (0, 10_000)},
        "list_remediation_actions": {"asset_id": (1, MAX_ID), "limit": (1, 100), "offset": (0, 10_000)},
        "get_remediation_action": {"action_id": (1, MAX_ID)},
        "list_root_causes": {"limit": (1, 100)},
    }
    REQUIRED = {"get_finding": "finding_id", "get_remediation_action": "action_id"}

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def rpc(self, name, arguments):
        message = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        return mcp.handle_message(self.reader, message, build_url)

    def test_every_integer_argument_is_bounded(self):
        for name, tool in mcp.TOOLS_BY_NAME.items():
            integers = {key: spec for key, spec in tool.input_schema["properties"].items() if spec["type"] == "integer"}
            self.assertEqual(set(self.BOUNDS[name]), set(integers), name)
            for key, spec in integers.items():
                self.assertEqual(self.BOUNDS[name][key], (spec.get("minimum"), spec.get("maximum")), (name, key))

    def test_out_of_range_integers_are_tool_errors(self):
        with self.assertNoLogs("dojo.pro.connectors.mcp", "ERROR"):
            for name, bounds in self.BOUNDS.items():
                for argument, (low, high) in bounds.items():
                    for value in (low - 1, -1, -(10 ** 12), high + 1, 2 ** 31, 2 ** 63, 10 ** 30):
                        if low <= value <= high:
                            continue
                        arguments = {self.REQUIRED[name]: 1} if name in self.REQUIRED else {}
                        arguments[argument] = value
                        with self.subTest(tool=name, argument=argument, value=value):
                            with self.assertRaisesMessage(mcp.ToolError, f"{argument} must be between {low} and {high}"):
                                mcp.run_tool(self.reader, name, arguments, build_url=build_url)
                            response = self.rpc(name, arguments)
                            self.assertNotIn("error", response)  # never a JSON-RPC internal error
                            self.assertTrue(response["result"]["isError"])

    def test_bounds_themselves_are_accepted(self):
        for name, bounds in self.BOUNDS.items():
            for argument, (low, high) in bounds.items():
                for value in (low, high):
                    arguments = {self.REQUIRED[name]: 1} if name in self.REQUIRED else {}
                    arguments[argument] = value
                    with self.subTest(tool=name, argument=argument, value=value):
                        response = self.rpc(name, arguments)
                        self.assertNotIn("error", response)
                        # the get_* tools answer "does not exist" for an unknown id; never a bounds error
                        self.assertNotIn("must be between", response["result"]["content"][0]["text"])
