"""Triage Engine pages: render with data, authorization, GET without writes, JSON save/preview contract."""
import json
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.pro.rules.constants import DeliveryStatus, Mode
from dojo.pro.rules.models import Rule, RuleDelivery, RuleRun, RuleVersion
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_rules_fixtures import RulesWorldMixin, chain, cond, manual

VIEWS_DISPATCH = "dojo.pro.rules.ui.views.dojo_dispatch_task"


def assert_denied(test, response):
    test.assertIn(response.status_code, (400, 403))


def counts():
    return (Rule.objects.count(), RuleVersion.objects.count(), RuleRun.objects.count(), RuleDelivery.objects.count())


class RulePagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding = cls.make_finding(cls.test_a, "Critical", title="Crit A")
        cls.rule = cls.save(manual(cond("finding.severity", "eq", "Critical")), ("finding.add_tags", {"tags": ["t"]}),
                            ("notify.alert", {"title": "T", "description": "D", "recipients": []}),
                            name="Tag criticals", mode=Mode.SIMULATE)
        cls.first_run = cls.run_rule(cls.rule)

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def test_pages_render_with_data_and_do_not_write(self):
        before = counts()
        pages = {
            "pro_rules": ("Tag criticals", "From Template", "Start From a Template"),
            "pro_rule_add": ("rule-builder-data",),
            "pro_rule_runs": ("Every execution of every rule", "Add Tags", f"#{self.first_run.id}"),
            "pro_rule_deliveries": ("Every outbound side effect", "Simulated", "In-App Alert"),
            "pro_openvex_export": ("Download OpenVEX JSON",),
        }
        for name, needles in pages.items():
            with self.subTest(page=name):
                response = self.client.get(reverse(name))
                self.assertEqual(200, response.status_code)
                for needle in needles:
                    self.assertContains(response, needle)
        response = self.client.get(reverse("pro_rule", args=(self.rule.id,)))
        self.assertEqual(200, response.status_code)
        data = response.context["builder"]
        self.assertEqual("Tag criticals", data["rule"]["name"])
        self.assertTrue(data["linear"])
        self.assertIn("n2", data["trace"])
        self.assertEqual(200, self.client.get(reverse("pro_rule_history", args=(self.rule.id,))).status_code)
        self.assertEqual(before, counts())

    def test_rules_nav_item_is_active_on_rule_history(self):
        response = self.client.get(reverse("pro_rule_history", args=(self.rule.id,)))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, 'data-nav-key="triage.rules"')
        content = response.content.decode()
        self.assertRegex(content, r'class="[^"]*\bis-active\b[^"]*"[^>]*data-nav-key="triage\.rules"')

    def test_list_query_count_is_bounded(self):
        for index in range(5):
            self.save(manual(), name=f"Extra {index}")
        self.client.get(reverse("pro_rules"))  # warm caches
        with CaptureQueriesContext(connection) as captured:
            self.client.get(reverse("pro_rules"))
        rule_queries = [q for q in captured.captured_queries if "pro_rules_" in q["sql"]]
        self.assertEqual(1, len(rule_queries))  # one query for every rule with its owner and last run
        self.assertLessEqual(len(captured.captured_queries), 16)

    def test_runs_and_deliveries_filter_by_rule(self):
        other = self.save(manual(), name="Other")
        response = self.client.get(reverse("pro_rule_runs"), {"rule": other.id})
        self.assertEqual([], response.context["rows"])
        response = self.client.get(reverse("pro_rule_deliveries"), {"rule": self.rule.id})
        self.assertEqual(1, len(response.context["rows"]))

    def test_save_new_rule_via_json(self):
        graph = chain(manual(), ("finding.add_note", {"note": "hello"}))
        response = self.client.post(reverse("pro_rule_add"), json.dumps({
            "name": "From builder", "description": "d", "mode": "live", "enabled": False, "graph": graph,
        }), content_type="application/json")
        self.assertEqual(200, response.status_code, response.content)
        rule = Rule.objects.get(name="From builder")
        self.assertEqual((Mode.LIVE, False, self.admin), (rule.mode, rule.enabled, rule.owner))
        bad = self.client.post(reverse("pro_rule", args=(rule.id,)), json.dumps({"name": "", "graph": {}}),
                               content_type="application/json")
        self.assertEqual(400, bad.status_code)
        self.assertGreaterEqual(len(bad.json()["errors"]), 2)

    def test_preview_and_validate_endpoints(self):
        graph = chain(manual(), ("finding.set_severity", {"severity": "Low"}))
        before = counts()
        response = self.client.post(reverse("pro_rule_preview"), json.dumps({"graph": graph, "limit": 5}),
                                    content_type="application/json")
        self.assertEqual(200, response.status_code)
        self.assertEqual(1, response.json()["changed"])
        self.finding.refresh_from_db()
        self.assertEqual("Critical", self.finding.severity)
        response = self.client.post(reverse("pro_rule_validate"), json.dumps({"graph": {"nodes": []}}),
                                    content_type="application/json")
        self.assertTrue(response.json()["errors"])
        self.assertEqual(before, counts())

    def test_toggle_run_now_delete_and_template(self):
        response = self.client.post(reverse("pro_rule_toggle", args=(self.rule.id,)), {"enabled": "false"})
        self.assertEqual(302, response.status_code)
        self.rule.refresh_from_db()
        self.assertFalse(self.rule.enabled)
        with patch(VIEWS_DISPATCH) as dispatch:
            self.client.post(reverse("pro_rule_run_now", args=(self.rule.id,)))
        self.assertEqual(self.rule.id, dispatch.call_args.args[1])
        self.assertEqual("manual", dispatch.call_args.kwargs["trigger"])
        response = self.client.post(reverse("pro_rule_from_template", args=("tag-new-critical-high",)))
        created = Rule.objects.get(template_slug="tag-new-critical-high")
        self.assertRedirects(response, reverse("pro_rule", args=(created.id,)), fetch_redirect_response=False)
        self.client.post(reverse("pro_rule_delete", args=(created.id,)))
        self.assertFalse(Rule.objects.filter(id=created.id).exists())

    def test_state_changes_need_post(self):
        for name in ("pro_rule_toggle", "pro_rule_run_now", "pro_rule_delete"):
            with self.subTest(name=name):
                self.assertEqual(405, self.client.get(reverse(name, args=(self.rule.id,))).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_rule_preview")).status_code)

    def test_delivery_payload_is_escaped(self):
        RuleDelivery.objects.create(channel="alert", mode=Mode.SIMULATE, status=DeliveryStatus.SIMULATED,
                                    title="<script>alert(1)</script>", payload={"x": "<img src=x onerror=alert(1)>"})
        response = self.client.get(reverse("pro_rule_deliveries"))
        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertNotContains(response, "<img src=x")


class RuleAuthorizationTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.rule = cls.save(manual(), name="Global")

    def test_non_configuration_user_cannot_see_or_create_rules(self):
        self.client.force_login(self.reader)
        before = counts()
        for name, args in (("pro_rules", ()), ("pro_rule_add", ()), ("pro_rule_runs", ()),
                           ("pro_rule_deliveries", ()), ("pro_rule", (self.rule.id,)),
                           ("pro_rule_history", (self.rule.id,))):
            with self.subTest(page=name):
                assert_denied(self, self.client.get(reverse(name, args=args)))
        graph = chain(manual(), ("finding.set_status", {"status": "false_positive", "note": ""}))
        response = self.client.post(reverse("pro_rule_add"), json.dumps({"name": "Sneaky", "graph": graph}),
                                    content_type="application/json")
        assert_denied(self, response)
        for name in ("pro_rule_toggle", "pro_rule_run_now", "pro_rule_delete"):
            with self.subTest(action=name):
                assert_denied(self, self.client.post(reverse(name, args=(self.rule.id,)), {"enabled": "true"}))
        assert_denied(self, self.client.post(reverse("pro_rule_preview"), json.dumps({"graph": graph}),
                                             content_type="application/json"))
        assert_denied(self, self.client.post(reverse("pro_rule_from_template", args=("alert-new-kev",))))
        self.assertEqual(before, counts())
        self.rule.refresh_from_db()
        self.assertTrue(self.rule.enabled)

    def test_add_permission_without_asset_access_cannot_scope_to_that_asset(self):
        self.reader.user_permissions.add(Permission.objects.get(codename="add_rule", content_type__app_label="pro_rules"),
                                         Permission.objects.get(codename="view_rule", content_type__app_label="pro_rules"))
        self.client.force_login(self.reader)
        graph = chain(manual(products=[self.asset_b.id]), ("finding.add_tags", {"tags": ["x"]}))
        response = self.client.post(reverse("pro_rule_add"), json.dumps({"name": "B only", "graph": graph}),
                                    content_type="application/json")
        self.assertEqual(403, response.status_code)
        self.assertFalse(Rule.objects.filter(name="B only").exists())
        graph = chain(manual(products=[self.asset_a.id]), ("finding.add_tags", {"tags": ["x"]}))
        response = self.client.post(reverse("pro_rule_add"), json.dumps({"name": "A only", "graph": graph}),
                                    content_type="application/json")
        self.assertEqual(200, response.status_code)
        # The builder only offers assets the user can edit.
        builder = self.client.get(reverse("pro_rule_add")).context["builder"]
        self.assertEqual([self.asset_a.id], [a["id"] for a in builder["options"]["assets"]])

    def test_staff_without_superuser_can_manage_rules(self):
        self.client.force_login(self.staff)
        self.assertEqual(200, self.client.get(reverse("pro_rules")).status_code)

    def test_openvex_is_scoped_to_the_viewer(self):
        self.make_finding(self.test_b, "High", title="B secret", cves=("CVE-2024-9999",))
        self.make_finding(self.test_a, "High", title="A visible", cves=("CVE-2024-1111",))
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_openvex_export"), {"download": "1"})
        self.assertEqual(200, response.status_code)
        names = [s["vulnerability"]["name"] for s in json.loads(response.content)["statements"]]
        self.assertEqual(["CVE-2024-1111"], names)
        self.assertEqual(404, self.client.get(reverse("pro_openvex_export"), {"product": self.asset_b.id}).status_code)

    def test_builder_context_contains_users_option(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_rule_add"))
        self.assertEqual(200, response.status_code)
        builder = response.context["builder"]
        self.assertIn("users", builder["options"])
        self.assertTrue(len(builder["options"]["users"]) > 0)
