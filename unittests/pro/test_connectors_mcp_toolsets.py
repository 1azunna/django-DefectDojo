"""MCP toolsets (P7 7.1): switches, scopes, authorized reads, UI-service writes, audit, bounds and the page."""
import json
import secrets
from datetime import timedelta
from unittest.mock import patch

from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from oauth2_provider.models import AccessToken, Application, set_token_value
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Product, Product_Type
from dojo.pro.connectors import mcp
from dojo.pro.connectors.models import McpServiceSettings
from dojo.pro.dashboards.models import DashboardLayout
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.hierarchy import services as hierarchy_services
from dojo.pro.hierarchy.models import AssetLink, HierarchySuggestion
from dojo.pro.mcp_oauth import metadata
from dojo.pro.mcp_oauth.models import McpClient
from dojo.pro.reporting import services as report_services
from dojo.pro.reporting.constants import ReportStatus, Variable
from dojo.pro.reporting.models import GeneratedReport, ReportBlock, ReportTemplate, ReportTemplateBlock
from dojo.pro.reporting.tasks import generate_report_task
from dojo.pro.shell import defaults
from dojo.pro.shell.constants import UI_DEFAULTS_CACHE_KEY
from dojo.pro.shell.models import UiDefaults
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_hierarchy import HierarchyWorld
from unittests.pro.test_prioritization_fixtures import ProWorldMixin
from unittests.pro.test_read_only_mcp import set_read_only_mode
from unittests.pro.test_reporting_fixtures import TempMediaMixin

CORE = {"list_organizations", "list_assets", "search_findings", "get_finding", "count_active_findings",
        "finding_trend", "sla_summary", "scanner_summary", "list_remediation_actions", "get_remediation_action",
        "list_root_causes"}
# Written out by hand (not read from TOOLSET_TOOLS): toolset -> (read tools, write tools)
TOOLSETS = {
    "hierarchy": ({"get_asset_tree", "get_asset_ancestors", "get_asset_descendants", "get_asset_rollup",
                   "list_hierarchy_suggestions"}, {"set_asset_parent"}),
    "reporting": ({"list_report_templates", "list_report_schedules", "list_generated_reports",
                   "get_generated_report"}, {"generate_report"}),
    "dashboards": ({"list_dashboards", "get_dashboard", "get_widget_data"},
                   {"create_dashboard", "copy_dashboard", "rename_dashboard"}),
}
ALL_ON = {f"{key}_{switch}": True for key in TOOLSETS for switch in ("tools", "write_tools")}
READS_ON = {f"{key}_tools": True for key in TOOLSETS}
WRITE_ACCESS = mcp.Access(toolsets=frozenset(TOOLSETS), write_toolsets=frozenset(TOOLSETS),
                          scopes=frozenset({"mcp:read", "mcp:write"}))
READ_ACCESS = mcp.Access(toolsets=frozenset(TOOLSETS))


def build_url(path):
    return f"http://testserver{path}"


def switches(**values):
    McpServiceSettings.objects.all().delete()
    return McpServiceSettings.objects.create(enabled=True, **values)


class ToolsetClientMixin:
    def rpc(self, method, params=None, *, token=None, bearer=None):
        header = f"Bearer {bearer}" if bearer else f"Token {token.key}"
        body = {"jsonrpc": "2.0", "id": 1, "method": method, **({"params": params} if params is not None else {})}
        response = APIClient().post(reverse("pro_mcp_endpoint"), data=json.dumps(body),
                                    content_type="application/json", HTTP_AUTHORIZATION=header)
        self.assertEqual(200, response.status_code, response.content)
        return response.json()["result"]

    def listed(self, **auth):
        return {tool["name"] for tool in self.rpc("tools/list", **auth)["tools"]}

    def call(self, name, arguments=None, **auth):
        return self.rpc("tools/call", {"name": name, "arguments": arguments or {}}, **auth)

    def data(self, name, arguments=None, **auth):
        result = self.call(name, arguments, **auth)
        self.assertFalse(result["isError"], result)
        return result["structuredContent"]

    def refused(self, name, arguments=None, **auth):
        result = self.call(name, arguments, **auth)
        self.assertTrue(result["isError"], result)
        return result["content"][0]["text"]

    def run_as(self, user, name, arguments=None, access=WRITE_ACCESS):
        return mcp.run_tool(user, name, arguments or {}, build_url=build_url, access=access)

    def run_as_refused(self, user, name, arguments=None, access=WRITE_ACCESS):
        with self.assertRaises(mcp.ToolError) as raised:
            self.run_as(user, name, arguments, access)
        return str(raised.exception)

    @staticmethod
    def oauth_token(user, scope="mcp:read"):
        application = Application.objects.create(name="mcp-client", client_type="public",
                                                 authorization_grant_type="authorization-code",
                                                 redirect_uris="http://127.0.0.1/cb")
        McpClient.objects.create(application=application, client_id=application.client_id, name="mcp-client",
                                 redirect_uris="http://127.0.0.1/cb")
        raw = secrets.token_urlsafe(30)
        token = AccessToken(user=user, application=application, scope=scope, resource=[metadata.resource_url()],
                            expires=timezone.now() + timedelta(hours=1))
        set_token_value(token, raw)
        token.save()
        return raw

    @staticmethod
    def audit(tool):
        return list(DiagnosticEvent.objects.filter(operation=f"mcp {tool}").order_by("id")
                    .values_list("actor_id", "status", "provider"))


class McpToolsetListingTest(ToolsetClientMixin, ProWorldMixin, DojoTestCase):

    """Which toolset tools are listed and callable, per switch state and per token scope."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.reader_token = Token.objects.create(user=cls.reader)
        cls.admin_token = Token.objects.create(user=cls.admin)

    def test_toolsets_are_off_by_default(self):
        switches()
        self.assertEqual(CORE, self.listed(token=self.admin_token))
        text = self.refused("list_dashboards", token=self.admin_token)
        self.assertEqual("The Dashboards toolset is turned off on the MCP Service page.", text)
        self.assertIn("toolset is turned off", self.refused("create_dashboard", {"name": "x"}, token=self.admin_token))
        self.assertFalse(DashboardLayout.objects.filter(name="x").exists())
        self.assertEqual(11, len(mcp.TOOLS_BY_NAME))  # the core registry is unchanged

    def test_each_switch_lists_only_its_own_tools(self):
        for key, (reads, writes) in TOOLSETS.items():
            with self.subTest(toolset=key):
                switches(**{f"{key}_tools": True})
                self.assertEqual(CORE | reads, self.listed(token=self.reader_token))
                switches(**{f"{key}_tools": True, f"{key}_write_tools": True})
                self.assertEqual(CORE | reads | writes, self.listed(token=self.reader_token))
                # A write switch alone offers nothing: it applies only while the toolset is on
                switches(**{f"{key}_write_tools": True})
                self.assertEqual(CORE, self.listed(token=self.reader_token))
        switches(**ALL_ON)
        tools = {t["name"]: t for t in self.rpc("tools/list", token=self.reader_token)["tools"]}
        everything = set().union(*(reads | writes for reads, writes in TOOLSETS.values()))
        self.assertEqual(CORE | everything, set(tools))
        writes = set().union(*(w for _r, w in TOOLSETS.values()))
        self.assertEqual(writes, {name for name, t in tools.items() if not t["annotations"]["readOnlyHint"]})

    def test_write_switch_off_refuses_the_call(self):
        switches(dashboards_tools=True)
        text = self.refused("create_dashboard", {"name": "Refused"}, token=self.reader_token)
        self.assertEqual("The Dashboards write tools are turned off on the MCP Service page.", text)
        self.assertFalse(DashboardLayout.objects.filter(name="Refused").exists())
        self.assertEqual([(self.reader.id, "failed", "MCP")], self.audit("create_dashboard"))

    def test_oauth_token_without_write_scope_never_lists_or_runs_write_tools(self):
        switches(**ALL_ON)
        bearer = self.oauth_token(self.reader)
        self.assertEqual(CORE | set().union(*(r for r, _w in TOOLSETS.values())), self.listed(bearer=bearer))
        text = self.refused("create_dashboard", {"name": "Via OAuth"}, bearer=bearer)
        self.assertIn("needs a token with the mcp:write scope", text)
        self.assertFalse(DashboardLayout.objects.filter(name="Via OAuth").exists())
        # The scope is the gate: an access token that did carry mcp:write would be served
        writer = self.oauth_token(self.reader, scope="mcp:read mcp:write")
        self.assertIn("create_dashboard", self.listed(bearer=writer))
        self.data("create_dashboard", {"name": "Scoped"}, bearer=writer)
        self.assertTrue(DashboardLayout.objects.filter(name="Scoped", owner=self.reader).exists())

    def test_in_process_run_tool_never_writes(self):
        switches(**ALL_ON)
        text = self.run_as_refused(self.admin, "create_dashboard", {"name": "Sensei"}, access=None)
        self.assertIn("mcp:write", text)
        self.assertFalse(DashboardLayout.objects.filter(name="Sensei").exists())
        # reads run in process while their toolset is on
        self.assertIn("results", self.run_as(self.admin, "list_dashboards", access=None))


class McpToolsetArgumentsTest(ProWorldMixin, DojoTestCase):

    """Every toolset tool checks argument types, integer bounds and string lengths before its handler runs."""

    MAX_ID = 2_147_483_647
    # (low, high) of every integer argument, written out by hand
    BOUNDS = {
        "get_asset_tree": {"depth": (1, 5), "per_level": (1, 25)},
        "get_asset_ancestors": {"asset_id": (1, MAX_ID), "levels": (1, 10)},
        "get_asset_descendants": {"asset_id": (1, MAX_ID), "depth": (1, 5), "limit": (1, 100), "offset": (0, 10_000)},
        "get_asset_rollup": {"asset_id": (1, MAX_ID)},
        "list_hierarchy_suggestions": {"limit": (1, 25), "offset": (0, 10_000)},
        "set_asset_parent": {"asset_id": (1, MAX_ID), "parent_id": (1, MAX_ID)},
        "list_report_templates": {"limit": (1, 100), "offset": (0, 10_000)},
        "list_report_schedules": {"limit": (1, 100), "offset": (0, 10_000)},
        "list_generated_reports": {"limit": (1, 100), "offset": (0, 10_000)},
        "get_generated_report": {"report_id": (1, MAX_ID)},
        "generate_report": {"template_id": (1, MAX_ID), "scope_id": (1, MAX_ID)},
        "list_dashboards": {"limit": (1, 100), "offset": (0, 10_000)},
        "get_dashboard": {"dashboard_id": (1, MAX_ID)},
        "get_widget_data": {"dashboard_id": (1, MAX_ID)},
        "create_dashboard": {},
        "copy_dashboard": {"dashboard_id": (1, MAX_ID)},
        "rename_dashboard": {"dashboard_id": (1, MAX_ID)},
    }
    STRINGS = {"list_hierarchy_suggestions": {"check": 64}, "list_report_templates": {"name_contains": 200},
               "generate_report": {"name": 200}, "list_dashboards": {"name_contains": 200},
               "get_widget_data": {"widget_id": 64}, "create_dashboard": {"name": 120},
               "copy_dashboard": {"name": 120}, "rename_dashboard": {"name": 120}}
    REQUIRED = {"get_asset_tree": ["asset_ids"], "get_asset_ancestors": ["asset_id"],
                "get_asset_descendants": ["asset_id"], "get_asset_rollup": ["asset_id"],
                "set_asset_parent": ["asset_id", "parent_id"], "get_generated_report": ["report_id"],
                "generate_report": ["template_id"], "get_dashboard": ["dashboard_id"],
                "get_widget_data": ["dashboard_id", "widget_id"], "create_dashboard": ["name"],
                "copy_dashboard": ["dashboard_id"], "rename_dashboard": ["dashboard_id", "name"]}
    FILLERS = {"asset_ids": [1], "asset_id": 1, "parent_id": None, "report_id": 1, "template_id": 1,
               "dashboard_id": 1, "widget_id": "w", "name": "n"}

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def base(self, name):
        return {key: self.FILLERS[key] for key in self.REQUIRED.get(name, [])}

    def refused(self, name, arguments):
        with self.assertRaises(mcp.ToolError) as raised:
            mcp.run_tool(self.admin, name, arguments, build_url=build_url, access=WRITE_ACCESS)
        return str(raised.exception)

    def test_schemas_match_the_written_bounds(self):
        tools = {tool.name: tool for tool in mcp.toolset_tools()}
        self.assertEqual(set(self.BOUNDS), set(tools))
        for name, tool in tools.items():
            properties = tool.input_schema["properties"]
            integers = {key for key, spec in properties.items() if "integer" in spec["type"]}
            self.assertEqual(set(self.BOUNDS[name]), integers, name)
            for key, (low, high) in self.BOUNDS[name].items():
                self.assertEqual((low, high), (properties[key]["minimum"], properties[key]["maximum"]), (name, key))
            strings = {key: spec["maxLength"] for key, spec in properties.items() if spec["type"] == "string"
                       and "enum" not in spec}
            self.assertEqual(self.STRINGS.get(name, {}), strings, name)
            self.assertEqual(sorted(self.REQUIRED.get(name, [])), sorted(tool.input_schema.get("required", [])), name)

    def test_out_of_range_integers_and_long_strings_are_tool_errors(self):
        with self.assertNoLogs("dojo.pro.connectors.mcp", "ERROR"):
            for name, bounds in self.BOUNDS.items():
                for argument, (low, high) in bounds.items():
                    for value in (low - 1, high + 1, 2 ** 63):
                        with self.subTest(tool=name, argument=argument, value=value):
                            text = self.refused(name, {**self.base(name), argument: value})
                            self.assertEqual(f"{argument} must be between {low} and {high}", text)
                for argument, length in self.STRINGS.get(name, {}).items():
                    with self.subTest(tool=name, argument=argument):
                        text = self.refused(name, {**self.base(name), argument: "x" * (length + 1)})
                        self.assertEqual(f"{argument} must be at most {length} characters", text)

    def test_wrong_types_and_missing_arguments_are_tool_errors(self):
        for name, required in self.REQUIRED.items():
            for argument in required:
                with self.subTest(tool=name, missing=argument):
                    arguments = self.base(name)
                    del arguments[argument]
                    self.assertEqual(f"{argument} is required", self.refused(name, arguments))
        self.assertEqual("asset_id must be an integer", self.refused("get_asset_rollup", {"asset_id": "1"}))
        self.assertEqual("asset_ids[0] must be an integer", self.refused("get_asset_tree", {"asset_ids": ["1"]}))
        self.assertEqual("asset_ids[0] must be between 1 and 2147483647",
                         self.refused("get_asset_tree", {"asset_ids": [0]}))
        self.assertEqual("asset_ids must hold between 1 and 10 asset ids",
                         self.refused("get_asset_tree", {"asset_ids": list(range(1, 12))}))
        self.assertEqual("asset_ids must hold between 1 and 10 asset ids", self.refused("get_asset_tree", {"asset_ids": []}))
        self.assertEqual("name must be a string", self.refused("create_dashboard", {"name": 5}))
        self.assertIn("Unknown kind", self.refused("list_dashboards", {"kind": "everyone"}))
        self.assertIn("Unknown file_format", self.refused("generate_report", {"template_id": 1, "file_format": "exe"}))
        self.assertFalse(DashboardLayout.objects.filter(owner=self.admin).exists())


class McpHierarchyToolsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ToolsetClientMixin, HierarchyWorld, DojoTestCase):

    """Org One: Root -> Branch -> Leaf; partial may view Branch and Spare only; reader is made view-only."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.branch.authorized_users.add(cls.partial)
        cls.spare.authorized_users.add(cls.partial)
        cls.tokens = {user.username: Token.objects.create(user=user)
                      for user in (cls.admin, cls.editor, cls.partial, cls.reader, cls.outsider)}

    def setUp(self):
        super().setUp()
        switches(**ALL_ON)

    def token(self, user):
        return self.tokens[user.username]

    def test_tree_is_scoped_to_the_caller(self):
        admin = self.data("get_asset_tree", {"asset_ids": [self.branch.id], "depth": 3}, token=self.token(self.admin))
        tree = admin["trees"][0]
        self.assertEqual(self.branch.id, tree["root"]["id"])
        self.assertEqual([self.leaf.id], [n["id"] for n in tree["nodes"]])
        self.assertEqual((2, 3), (tree["root"]["direct_findings"], tree["root"]["indirect_findings"]))
        self.assertEqual(f"http://testserver{reverse('view_product', args=[self.leaf.id])}", tree["nodes"][0]["url"])
        # Partial may view Branch but not Leaf below it, nor Root above it: Leaf and its findings never appear
        partial = self.data("get_asset_tree", {"asset_ids": [self.branch.id, self.root.id]},
                            token=self.token(self.partial))
        self.assertEqual([self.root.id], partial["not_found"])
        self.assertEqual([], partial["trees"][0]["nodes"])
        self.assertEqual((2, 0), (partial["trees"][0]["root"]["direct_findings"],
                                  partial["trees"][0]["root"]["indirect_findings"]))
        self.assertNotIn("AH Leaf", json.dumps(partial))
        outsider = self.data("get_asset_tree", {"asset_ids": [self.root.id]}, token=self.token(self.outsider))
        self.assertEqual({"trees": [], "not_found": [self.root.id]}, outsider)

    def test_ancestors_descendants_and_rollup_are_scoped(self):
        editor = self.data("get_asset_ancestors", {"asset_id": self.leaf.id}, token=self.token(self.editor))
        self.assertEqual([self.branch.id, self.root.id], [a["id"] for a in editor["ancestors"]])
        self.assertFalse(editor["has_more_above"])
        one = self.data("get_asset_ancestors", {"asset_id": self.leaf.id, "levels": 1}, token=self.token(self.editor))
        self.assertEqual([self.branch.id], [a["id"] for a in one["ancestors"]])
        self.assertTrue(one["has_more_above"])
        partial = self.data("get_asset_ancestors", {"asset_id": self.branch.id}, token=self.token(self.partial))
        self.assertEqual([], partial["ancestors"])
        self.assertEqual(f"Asset {self.leaf.id} does not exist or is not visible to you.",
                         self.refused("get_asset_ancestors", {"asset_id": self.leaf.id}, token=self.token(self.partial)))

        page = self.data("get_asset_descendants", {"asset_id": self.root.id, "limit": 1},
                         token=self.token(self.editor))
        self.assertEqual((3, True, 1), (page["total_children"], page["has_more"], len(page["nodes"])))
        partial_down = self.data("get_asset_descendants", {"asset_id": self.branch.id}, token=self.token(self.partial))
        self.assertEqual((0, []), (partial_down["total_children"], partial_down["nodes"]))

        rollup = self.data("get_asset_rollup", {"asset_id": self.root.id}, token=self.token(self.admin))
        self.assertEqual((1, 9, 2), (rollup["direct_findings"], rollup["indirect_findings"],
                                     rollup["descendant_count"]))
        partial_rollup = self.data("get_asset_rollup", {"asset_id": self.branch.id}, token=self.token(self.partial))
        self.assertEqual((2, 0, 0), (partial_rollup["direct_findings"], partial_rollup["indirect_findings"],
                                     partial_rollup["descendant_count"]))
        self.assertIn("does not exist or is not visible",
                      self.refused("get_asset_rollup", {"asset_id": self.root.id}, token=self.token(self.outsider)))

    def test_suggestions_need_organization_edit_and_hide_other_organizations(self):
        org3 = Product_Type.objects.create(name="AH Org Three")
        for org in (self.org2, org3):
            HierarchySuggestion.objects.create(check_key="h5", kind="empty_organization", scope_type="organization",
                                               scope_id=org.id, organization=org, target_key=f"org:{org.id}:empty",
                                               params={"organization": {"id": org.id, "name": org.name}},
                                               fallback_title=f"{org.name} holds no assets")
        admin = self.data("list_hierarchy_suggestions", token=self.token(self.admin))
        self.assertEqual(2, admin["count"])
        editor = self.data("list_hierarchy_suggestions", token=self.token(self.editor))
        self.assertEqual([self.org2.id], [row["scope_id"] for row in editor["results"]])
        self.assertNotIn("AH Org Three", json.dumps(editor))
        self.read_only(self.reader)
        for user in (self.reader, self.partial, self.outsider):
            with self.subTest(user=user.username):
                self.assertEqual("You need permission to edit an organization to use hierarchy suggestions.",
                                 self.refused("list_hierarchy_suggestions", token=self.token(user)))

    def test_set_parent_goes_through_the_service_and_its_permission_checks(self):
        move = {"asset_id": self.branch.id, "parent_id": self.spare.id}
        before = self.links()
        self.assertEqual(f"Asset {self.branch.id} does not exist or is not visible to you.",
                         self.refused("set_asset_parent", move, token=self.token(self.outsider)))
        self.read_only(self.reader)
        self.assertEqual("No permission to edit this asset.",
                         self.refused("set_asset_parent", move, token=self.token(self.reader)))
        # Partial may edit Branch and Spare but not Root, Branch's current parent
        self.assertEqual("No permission to edit this asset.",
                         self.refused("set_asset_parent", move, token=self.token(self.partial)))
        self.assertEqual(f"Asset {self.leaf.id} does not exist or is not visible to you.",
                         self.refused("set_asset_parent", {"asset_id": self.spare.id, "parent_id": self.leaf.id},
                                      token=self.token(self.partial)))
        self.assertIn("would create a cycle", self.refused("set_asset_parent",
                                                           {"asset_id": self.root.id, "parent_id": self.leaf.id},
                                                           token=self.token(self.admin)))
        self.assertEqual(before, self.links())

        done = self.data("set_asset_parent", move, token=self.token(self.editor))
        self.assertEqual({"asset_id": self.branch.id, "parent_id": self.spare.id}, {k: done[k] for k in
                                                                                   ("asset_id", "parent_id")})
        self.assertEqual(self.spare.id, self.parent_of(self.branch))
        link = AssetLink.objects.get(relationship="parent", target=self.branch)
        self.assertEqual(self.editor.id, link.created_by_id)
        self.data("set_asset_parent", {"asset_id": self.branch.id, "parent_id": None}, token=self.token(self.admin))
        self.assertIsNone(self.parent_of(self.branch))
        self.assertEqual(self.branch.id, self.parent_of(self.leaf))  # detaching keeps the subtree
        audit = self.audit("set_asset_parent")
        self.assertEqual([(self.outsider.id, "failed"), (self.reader.id, "failed"), (self.partial.id, "failed"),
                          (self.partial.id, "failed"), (self.admin.id, "failed"), (self.editor.id, "success"),
                          (self.admin.id, "success")], [(actor, status) for actor, status, _p in audit])
        event = DiagnosticEvent.objects.filter(operation="mcp set_asset_parent", status="success").order_by("id").first()
        self.assertEqual({"tool": "set_asset_parent", "toolset": "hierarchy", "arguments": move}, event.detail)

    def test_reads_query_count_does_not_grow_with_the_page(self):
        def measure(name, arguments):
            self.run_as(self.editor, name, arguments)
            with CaptureQueriesContext(connection) as ctx:
                result = self.run_as(self.editor, name, arguments)
            return len(ctx.captured_queries), result

        def add_children(start, stop):
            for i in range(start, stop):
                child = Product.objects.create(name=f"AH Kid {i}", prod_type=self.org1, description="k")
                hierarchy_services.set_parent(child, self.spare, user=None)

        calls = (("get_asset_descendants", {"asset_id": self.spare.id, "limit": 100}),
                 ("get_asset_tree", {"asset_ids": [self.spare.id], "per_level": 25}))
        add_children(0, 1)
        one = {name: measure(name, arguments) for name, arguments in calls}
        add_children(1, 12)
        twelve = {name: measure(name, arguments) for name, arguments in calls}
        self.assertEqual((1, 12), (len(one["get_asset_descendants"][1]["nodes"]),
                                   len(twelve["get_asset_descendants"][1]["nodes"])))
        self.assertEqual((1, 12), (len(one["get_asset_tree"][1]["trees"][0]["nodes"]),
                                   len(twelve["get_asset_tree"][1]["trees"][0]["nodes"])))
        self.assertEqual({name: q for name, (q, _r) in one.items()}, {name: q for name, (q, _r) in twelve.items()})


class McpReportingToolsTest(PinnedRulesListenerMixin, TempMediaMixin, PinnedMfaClockMixin, ToolsetClientMixin, ProWorldMixin, DojoTestCase):

    """The reader may view asset A only; reports and schedules are private to their requester (superusers see all)."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.make_finding(cls.test_a, "Critical", title="A visible")
        cls.make_finding(cls.test_b, "High", title="B secret")
        block = ReportBlock.objects.create(name="Open findings", block_type="tabular",
                                           config={"model": "finding", "fields": ["id", "title", "severity"],
                                                   "ordering": "severity", "direction": "asc"},
                                           variables=["asset"])
        cls.asset_template = cls.template("Asset report", [block])
        cls.global_template = cls.template("Global report", [ReportBlock.objects.create(
            name="Cover", block_type="stock", config={"stock_type": "cover_page", "title": "All"})])
        cls.reader_token = Token.objects.create(user=cls.reader)
        cls.admin_token = Token.objects.create(user=cls.admin)

    @staticmethod
    def template(name, blocks):
        template = ReportTemplate.objects.create(name=name)
        ReportTemplateBlock.objects.bulk_create(ReportTemplateBlock(template=template, block=b, order=i)
                                                for i, b in enumerate(blocks))
        return template

    def setUp(self):
        super().setUp()
        switches(**ALL_ON)

    def report(self, user, asset=None, name="Report"):
        scope = report_services.resolve_scope(user, Variable.ASSET, asset.id) if asset else report_services.Scope()
        return report_services.new_report(template=self.asset_template if asset else self.global_template, user=user,
                                          file_format="csv", scope=scope, name=name)

    def test_templates_list_with_the_scope_they_need(self):
        result = self.data("list_report_templates", {"name_contains": "report"}, token=self.reader_token)
        rows = {row["name"]: row for row in result["results"]}
        self.assertEqual(("asset", 1), (rows["Asset report"]["scope"], rows["Asset report"]["blocks"]))
        self.assertIsNone(rows["Global report"]["scope"])

    def test_generated_reports_and_schedules_are_private(self):
        own = self.report(self.reader, self.asset_a, name="Reader's")
        theirs = self.report(self.admin, self.asset_b, name="Admin's on B")
        reader = self.data("list_generated_reports", token=self.reader_token)
        self.assertEqual([own.id], [row["id"] for row in reader["results"]])
        self.assertNotIn("Admin's on B", json.dumps(reader))
        self.assertEqual(f"Report {theirs.id} does not exist or is not visible to you.",
                         self.refused("get_generated_report", {"report_id": theirs.id}, token=self.reader_token))
        admin = self.data("list_generated_reports", {"status": "pending"}, token=self.admin_token)
        self.assertEqual({own.id, theirs.id}, {row["id"] for row in admin["results"]})
        detail = self.data("get_generated_report", {"report_id": own.id}, token=self.reader_token)
        self.assertEqual(("pending", None, "asset", self.asset_a.id),
                         (detail["status"], detail["download_url"], detail["scope_type"], detail["scope_id"]))

        from dojo.pro.reporting import schedules  # noqa: PLC0415 -- test-only import
        schedule = schedules.save_schedule(editor=self.admin, template=self.global_template, scope=report_services.Scope(),
                                           name="Admin weekly", file_format="csv", trigger_expression="0 6 * * 1",
                                           tz_name="UTC", recipients=[], enabled=True)
        self.assertEqual(0, self.data("list_report_schedules", token=self.reader_token)["count"])
        admin_schedules = self.data("list_report_schedules", token=self.admin_token)
        self.assertEqual([(schedule.id, "Admin weekly", 0)],
                         [(r["id"], r["name"], r["recipients"]) for r in admin_schedules["results"]])

    def test_generate_report_resolves_the_scope_and_dispatches_on_commit(self):
        self.assertEqual(f"Asset {self.asset_b.id} does not exist or is not visible to you.",
                         self.refused("generate_report", {"template_id": self.asset_template.id,
                                                          "scope_id": self.asset_b.id}, token=self.reader_token))
        self.assertIn("pass its id as scope_id",
                      self.refused("generate_report", {"template_id": self.asset_template.id}, token=self.reader_token))
        self.assertFalse(GeneratedReport.objects.exists())

        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            row = self.data("generate_report", {"template_id": self.asset_template.id, "scope_id": self.asset_a.id,
                                                "file_format": "csv", "name": "Via MCP"}, token=self.reader_token)
        report = GeneratedReport.objects.get()
        self.assertEqual((row["id"], "Via MCP", self.reader.id, "asset", self.asset_a.id, ReportStatus.PENDING),
                         (report.id, report.name, report.requested_by_id, report.scope_type, report.scope_id,
                          report.status))
        dispatch.assert_called_once_with(generate_report_task, report.id)
        task, report_id = dispatch.call_args.args
        task(report_id)
        done = self.data("get_generated_report", {"report_id": report.id}, token=self.reader_token)
        self.assertEqual("completed", done["status"])
        self.assertTrue(done["download_url"].endswith(reverse("pro_reporting_generated_download", args=[report.id])))
        report.refresh_from_db()
        content = report.file.open("rb").read().decode().lower()
        self.assertIn("a visible", content)
        self.assertNotIn("b secret", content)
        self.assertEqual([(self.reader.id, "failed"), (self.reader.id, "failed"), (self.reader.id, "success")],
                         [(a, s) for a, s, _p in self.audit("generate_report")])

    def test_list_query_count_does_not_grow_with_the_page(self):
        def measure(name):
            self.run_as(self.admin, name, {"limit": 100})
            with CaptureQueriesContext(connection) as ctx:
                result = self.run_as(self.admin, name, {"limit": 100})
            return len(ctx.captured_queries), len(result["results"])

        from dojo.pro.reporting import schedules  # noqa: PLC0415 -- test-only import

        def populate(n):
            for i in range(n):
                self.template(f"T{i}", [ReportBlock.objects.create(name=f"B{i}", block_type="stock",
                                                                   config={"stock_type": "cover_page"})])
                self.report(self.reader, self.asset_a, name=f"R{i}")
                schedules.save_schedule(editor=self.reader, template=self.asset_template,
                                        scope=report_services.resolve_scope(self.reader, Variable.ASSET, self.asset_a.id),
                                        name=f"S{i}", file_format="csv", trigger_expression="0 6 * * *", tz_name="UTC",
                                        recipients=[], enabled=True)

        populate(1)
        one = {name: measure(name) for name in ("list_report_templates", "list_generated_reports",
                                                "list_report_schedules")}
        populate(10)
        eleven = {name: measure(name) for name in one}
        # Ten more rows on every list (the data migrations ship report templates of their own)
        self.assertEqual(dict.fromkeys(one, 10), {name: eleven[name][1] - one[name][1] for name in one})
        self.assertEqual((1, 1), (one["list_generated_reports"][1], one["list_report_schedules"][1]))
        self.assertEqual({name: q for name, (q, _c) in one.items()}, {name: q for name, (q, _c) in eleven.items()})


class McpDashboardToolsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ToolsetClientMixin, ProWorldMixin, DojoTestCase):

    """Layouts: the admin's private and shared ones, the reader's own; widget data computed for the caller."""

    WIDGET = {"id": "w-count", "type": "count", "title": "Active findings", "config": {"model": "finding"},
              "refresh_interval": 0}

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.make_finding(cls.test_a, "Critical", title="A visible")
        cls.make_finding(cls.test_b, "High", title="B secret")
        cls.private = DashboardLayout.objects.create(owner=cls.admin, name="Admin private", widgets=[cls.WIDGET],
                                                     layout={"w-count": {"x": 0, "y": 0, "w": 3, "h": 2}})
        cls.shared = DashboardLayout.objects.create(owner=cls.admin, name="Admin shared", is_shared=True,
                                                    widgets=[cls.WIDGET])
        cls.own = DashboardLayout.objects.create(owner=cls.reader, name="Reader own", widgets=[cls.WIDGET])
        cls.reader_token = Token.objects.create(user=cls.reader)
        cls.admin_token = Token.objects.create(user=cls.admin)

    def setUp(self):
        super().setUp()
        switches(**ALL_ON)
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)
        self.addCleanup(invalidate_dojo_settings_cache, UI_DEFAULTS_CACHE_KEY)

    def test_list_and_get_show_only_visible_layouts(self):
        listed = self.data("list_dashboards", {"limit": 100}, token=self.reader_token)
        names = {row["name"]: row for row in listed["results"]}
        self.assertNotIn("Admin private", names)
        self.assertEqual(("own", None), (names["Reader own"]["kind"], names["Reader own"]["owner"]))
        self.assertEqual(("shared", self.admin.get_full_name()),  # the owner as the dashboard page names them
                         (names["Admin shared"]["kind"], names["Admin shared"]["owner"]))
        self.assertEqual(DashboardLayout.objects.filter(is_catalog=True).count(),
                         sum(1 for row in listed["results"] if row["kind"] == "catalog"))
        own_only = self.data("list_dashboards", {"kind": "own"}, token=self.reader_token)
        self.assertEqual([self.own.id], [row["id"] for row in own_only["results"]])
        for tool, arguments in (("get_dashboard", {"dashboard_id": self.private.id}),
                                ("get_widget_data", {"dashboard_id": self.private.id, "widget_id": "w-count"}),
                                ("copy_dashboard", {"dashboard_id": self.private.id})):
            with self.subTest(tool=tool):
                self.assertEqual(f"Dashboard {self.private.id} does not exist or is not visible to you.",
                                 self.refused(tool, arguments, token=self.reader_token))
        shared = self.data("get_dashboard", {"dashboard_id": self.shared.id}, token=self.reader_token)
        self.assertEqual(([{"id": "w-count", "type": "count", "title": "Active findings"}], False),
                         (shared["widgets"], shared["can_manage"]))

    def test_widget_data_is_computed_for_the_caller(self):
        reader = self.data("get_widget_data", {"dashboard_id": self.shared.id, "widget_id": "w-count"},
                           token=self.reader_token)
        admin = self.data("get_widget_data", {"dashboard_id": self.shared.id, "widget_id": "w-count"},
                          token=self.admin_token)
        self.assertEqual((1, 2), (reader["count"], admin["count"]))
        self.assertEqual(f"Widget nope is not on dashboard {self.shared.id}.",
                         self.refused("get_widget_data", {"dashboard_id": self.shared.id, "widget_id": "nope"},
                                      token=self.reader_token))

    def test_writes_go_through_the_layout_services(self):
        created = self.data("create_dashboard", {"name": "  From   MCP "}, token=self.reader_token)
        layout = DashboardLayout.objects.get(pk=created["id"])
        self.assertEqual(("From MCP", self.reader.id, False), (layout.name, layout.owner_id, layout.is_catalog))
        copy = self.data("copy_dashboard", {"dashboard_id": self.shared.id}, token=self.reader_token)
        clone = DashboardLayout.objects.get(pk=copy["id"])
        self.assertEqual((self.reader.id, self.shared.id, "Admin shared"), (clone.owner_id, clone.cloned_from_id,
                                                                            clone.name))
        self.assertNotEqual("w-count", clone.widgets[0]["id"])
        self.assertEqual(f"Only the owner of dashboard {self.shared.id} can rename it.",
                         self.refused("rename_dashboard", {"dashboard_id": self.shared.id, "name": "Mine now"},
                                      token=self.reader_token))
        self.assertEqual("Layout Name is required.",
                         self.refused("rename_dashboard", {"dashboard_id": self.own.id, "name": "   "},
                                      token=self.reader_token))
        self.data("rename_dashboard", {"dashboard_id": self.own.id, "name": "Renamed"}, token=self.reader_token)
        self.own.refresh_from_db()
        self.shared.refresh_from_db()
        self.assertEqual(("Renamed", "Admin shared"), (self.own.name, self.shared.name))
        self.assertEqual([(self.reader.id, "failed"), (self.reader.id, "failed"), (self.reader.id, "success")],
                         [(a, s) for a, s, _p in self.audit("rename_dashboard")])

    def test_restricted_customization_refuses_every_write(self):
        UiDefaults.objects.update_or_create(pk=1, defaults={"restrict_layout_customization": True})
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)
        before = set(DashboardLayout.objects.values_list("id", "name"))
        for tool, arguments in (("create_dashboard", {"name": "Locked"}),
                                ("copy_dashboard", {"dashboard_id": self.shared.id}),
                                ("rename_dashboard", {"dashboard_id": self.own.id, "name": "Locked"})):
            with self.subTest(tool=tool):
                self.assertEqual(str(defaults.RESTRICTED_MESSAGE), self.refused(tool, arguments, token=self.reader_token))
        self.assertEqual(before, set(DashboardLayout.objects.values_list("id", "name")))
        self.assertFalse(self.data("get_dashboard", {"dashboard_id": self.own.id}, token=self.reader_token)["can_manage"])

    def test_list_query_count_does_not_grow_with_the_page(self):
        def measure():
            self.run_as(self.reader, "list_dashboards", {"kind": "own", "limit": 100})
            with CaptureQueriesContext(connection) as ctx:
                result = self.run_as(self.reader, "list_dashboards", {"kind": "own", "limit": 100})
            return len(ctx.captured_queries), len(result["results"])

        few = measure()
        for i in range(10):
            DashboardLayout.objects.create(owner=self.reader, name=f"Extra {i}", widgets=[self.WIDGET])
        many = measure()
        self.assertEqual((1, 11), (few[1], many[1]))
        self.assertEqual(few[0], many[0])


class McpToolsetsReadOnlyModeTest(PinnedRulesListenerMixin, ToolsetClientMixin, ProWorldMixin, DojoTestCase):

    """The /mcp endpoint is exempt from the read-only middleware: its write tools refuse themselves while the mode is on."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.make_finding(cls.test_a, "Critical", title="A visible")
        cls.admin_token = Token.objects.create(user=cls.admin)
        cls.template = ReportTemplate.objects.create(name="Read-only global")
        ReportTemplateBlock.objects.create(template=cls.template, order=0, block=ReportBlock.objects.create(
            name="Cover", block_type="stock", config={"stock_type": "cover_page", "title": "All"}))
        cls.layout = DashboardLayout.objects.create(owner=cls.admin, name="Admin own",
                                                    widgets=[McpDashboardToolsTest.WIDGET])
        cls.writes = (("set_asset_parent", {"asset_id": cls.asset_a.id, "parent_id": cls.asset_b.id}),
                      ("generate_report", {"template_id": cls.template.id, "file_format": "csv"}),
                      ("create_dashboard", {"name": "Read-only new"}),
                      ("copy_dashboard", {"dashboard_id": cls.layout.id}),
                      ("rename_dashboard", {"dashboard_id": cls.layout.id, "name": "Read-only renamed"}))

    def setUp(self):
        super().setUp()
        switches(**ALL_ON)
        set_read_only_mode(enabled=True)
        self.addCleanup(set_read_only_mode, enabled=False)

    @staticmethod
    def state():
        return (set(AssetLink.objects.values_list("source_id", "target_id", "relationship")),
                set(GeneratedReport.objects.values_list("id", flat=True)),
                set(DashboardLayout.objects.values_list("id", "name")))

    @staticmethod
    def written_tables(ctx):
        """The tables an INSERT, UPDATE or DELETE touched among the captured queries."""
        tables = set()
        for query in ctx.captured_queries:
            words = query["sql"].replace('"', "").split()
            verb = words[0].upper()
            if verb in {"INSERT", "DELETE"}:
                tables.add(words[2])
            elif verb == "UPDATE":
                tables.add(words[1])
        return tables

    @staticmethod
    def refusal(name):
        return (f"Read-only mode is on: {name} changes data and is refused until a superuser turns read-only mode off "
                "in System Settings.")

    def test_write_tools_are_hidden_and_refused_with_no_change_or_dispatch(self):
        reads = set().union(*(r for r, _w in TOOLSETS.values()))
        self.assertEqual(CORE | reads, self.listed(token=self.admin_token))
        before = self.state()
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True) as callbacks, \
                CaptureQueriesContext(connection) as ctx:
            for name, arguments in self.writes:
                with self.subTest(tool=name):
                    self.assertEqual(self.refusal(name), self.refused(name, arguments, token=self.admin_token))
                    # An in-process caller holding a hand-built write Access is refused too
                    self.assertEqual(self.refusal(name), self.run_as_refused(self.admin, name, arguments))
        dispatch.assert_not_called()
        self.assertEqual([], callbacks)
        self.assertEqual(before, self.state())
        self.assertEqual({DiagnosticEvent._meta.db_table}, self.written_tables(ctx))
        for name, _arguments in self.writes:
            self.assertEqual([(self.admin.id, "failed", "MCP")] * 2, self.audit(name))
        event = DiagnosticEvent.objects.filter(operation="mcp create_dashboard").first()
        self.assertEqual(self.refusal("create_dashboard"), event.detail_message)

        set_read_only_mode(enabled=False)
        self.assertEqual(CORE | reads | set().union(*(w for _r, w in TOOLSETS.values())),
                         self.listed(token=self.admin_token))

    def test_reads_still_answer_and_write_nothing(self):
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual(1, self.data("search_findings", token=self.admin_token)["count"])
            self.assertIn(self.layout.id, {row["id"] for row in self.data("list_dashboards", {"kind": "own"},
                                                                          token=self.admin_token)["results"]})
            self.assertEqual(1, self.data("get_widget_data", {"dashboard_id": self.layout.id, "widget_id": "w-count"},
                                          token=self.admin_token)["count"])
            self.assertIn("Read-only global", {row["name"] for row in self.data(
                "list_report_templates", {"name_contains": "read-only"}, token=self.admin_token)["results"]})
            self.assertEqual(self.asset_a.id, self.data("get_asset_tree", {"asset_ids": [self.asset_a.id]},
                                                        token=self.admin_token)["trees"][0]["root"]["id"])
        self.assertEqual(set(), self.written_tables(ctx))


@override_settings(PRO_RBAC_ENABLED=True)
class McpToolsetsUnderRbacTest(RbacShadowMixin, ToolsetClientMixin, RbacWorld, DojoTestCase):

    """
    With RBAC on: A1 parents A2 (both PT1). A direct Reader of A1 sees A1 only; the PT1 Writer sees both but, as a
    Writer, may not edit an asset (Product_Edit is Maintainer and up); the global Maintainer group member edits both.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world("mcptools")
        hierarchy_services.set_parent(cls.a2, cls.a1, user=None)
        block = ReportBlock.objects.create(name="Findings", block_type="tabular",
                                           config={"model": "finding", "fields": ["id", "title"]}, variables=["asset"])
        cls.asset_template = ReportTemplate.objects.create(name="RBAC asset report")
        ReportTemplateBlock.objects.create(template=cls.asset_template, block=block, order=0)
        cls.private = DashboardLayout.objects.create(owner=cls.pt_writer, name="Writer private")

    def setUp(self):
        super().setUp()
        switches(**ALL_ON)

    def test_reads_follow_rbac_grants(self):
        reader = self.direct["Reader"]
        tree = self.run_as(reader, "get_asset_tree", {"asset_ids": [self.a1.id, self.b1.id]})
        self.assertEqual([self.b1.id], tree["not_found"])
        self.assertEqual([], tree["trees"][0]["nodes"])
        self.assertIn("does not exist or is not visible", self.run_as_refused(reader, "get_asset_rollup",
                                                                           {"asset_id": self.a2.id}))
        writer_tree = self.run_as(self.pt_writer, "get_asset_tree", {"asset_ids": [self.a1.id]})
        self.assertEqual([self.a2.id], [n["id"] for n in writer_tree["trees"][0]["nodes"]])
        self.assertFalse(writer_tree["trees"][0]["root"]["can_edit"])
        self.assertTrue(self.run_as(self.global_group_maintainer, "get_asset_tree",
                                 {"asset_ids": [self.a1.id]})["trees"][0]["root"]["can_edit"])
        self.assertIn("does not exist or is not visible",
                      self.run_as_refused(reader, "get_dashboard", {"dashboard_id": self.private.id}))

    def test_writes_follow_rbac_grants(self):
        self.assertEqual(f"Asset {self.a2.id} does not exist or is not visible to you.",
                         self.run_as_refused(self.direct["Writer"], "set_asset_parent",
                                          {"asset_id": self.a2.id, "parent_id": None}))
        for user in (self.global_reader, self.pt_writer):
            with self.subTest(user=user.username):
                self.assertEqual("No permission to edit this asset.",
                                 self.run_as_refused(user, "set_asset_parent", {"asset_id": self.a2.id, "parent_id": None}))
        self.assertTrue(AssetLink.objects.filter(source=self.a1, target=self.a2).exists())
        self.run_as(self.global_group_maintainer, "set_asset_parent", {"asset_id": self.a2.id, "parent_id": None})
        self.assertFalse(AssetLink.objects.filter(source=self.a1, target=self.a2).exists())

        reader = self.direct["Reader"]
        self.assertEqual(f"Asset {self.b1.id} does not exist or is not visible to you.",
                         self.run_as_refused(reader, "generate_report", {"template_id": self.asset_template.id,
                                                                      "scope_id": self.b1.id}))
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            row = self.run_as(reader, "generate_report", {"template_id": self.asset_template.id, "scope_id": self.a1.id})
        dispatch.assert_called_once_with(generate_report_task, row["id"])
        self.assertEqual([(row["id"], reader.id, self.a1.id)],
                         list(GeneratedReport.objects.values_list("id", "requested_by_id", "scope_id")))


class McpToolsetPageTest(ProWorldMixin, DojoTestCase):

    """The Toolsets card: superuser-only switches that never touch the service's own Enabled switch."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def post(self, user, **data):
        self.client.force_login(user)
        return self.client.post(reverse("pro_mcp_service"), data)

    def test_superuser_switches_one_toolset_at_a_time(self):
        McpServiceSettings.objects.create(enabled=True)
        response = self.post(self.admin, toolset="reporting", switch="tools", value="true")
        self.assertRedirects(response, reverse("pro_mcp_service"), fetch_redirect_response=False)
        row = McpServiceSettings.load()
        self.assertEqual((True, True, False, False), (row.enabled, row.reporting_tools, row.reporting_write_tools,
                                                      row.hierarchy_tools))
        self.post(self.admin, toolset="reporting", switch="write_tools", value="true")
        self.post(self.admin, toolset="reporting", switch="tools", value="false")
        row = McpServiceSettings.load()
        self.assertEqual((True, False, True, self.admin.id), (row.enabled, row.reporting_tools,
                                                              row.reporting_write_tools, row.updated_by_id))
        self.assertEqual(400, self.post(self.admin, toolset="reporting", switch="enabled", value="false").status_code)
        self.assertEqual(400, self.post(self.admin, toolset="secrets", switch="tools", value="true").status_code)
        self.assertTrue(McpServiceSettings.load().enabled)
        self.assertEqual(1, McpServiceSettings.objects.count())

    def test_only_superusers_switch_toolsets(self):
        for user in (self.staff, self.reader):
            with self.subTest(user=user.username):
                response = self.post(user, toolset="dashboards", switch="tools", value="true")
                self.assertIn(response.status_code, (400, 403))  # PermissionDenied, as test_only_superusers_toggle
        self.assertFalse(McpServiceSettings.objects.exists())

    def test_page_shows_the_toolsets_and_writes_nothing(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_mcp_service"))
        self.assertEqual(200, response.status_code)
        self.assertEqual(["hierarchy", "reporting", "dashboards"], [t["key"] for t in response.context["toolsets"]])
        self.assertEqual([False] * 6, [t[s] for t in response.context["toolsets"] for s in ("tools", "write_tools")])
        self.assertEqual({"set_asset_parent", "generate_report", "create_dashboard", "copy_dashboard",
                          "rename_dashboard"}, {t["name"] for t in response.context["toolset_tools"] if t["write"]})
        self.assertNotContains(response, 'name="toolset"')  # no switch form for a non-superuser
        self.assertFalse(McpServiceSettings.objects.exists())
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("pro_mcp_service")), 'name="toolset" value="hierarchy"')
