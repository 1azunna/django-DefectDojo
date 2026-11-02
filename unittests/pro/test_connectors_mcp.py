"""MCP service: off by default, token-only auth, authorized read-only tools, Streamable HTTP behaviour, page."""
import json

from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.pro.connectors.models import McpServiceSettings
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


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
                          "count_active_findings"}, {t["name"] for t in tools})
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
