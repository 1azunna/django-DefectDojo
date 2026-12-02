"""Remediation Center pages: render with data, authorization, filters, contract keys, GET without writes, POST rules."""
import json
from unittest.mock import patch

from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.pro.remediation import services
from dojo.pro.remediation.constants import ActionStatus
from dojo.pro.remediation.models import RemediationActivity, RemediationCampaign, RemediationSettings
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_remediation_engine import RemediationWorldMixin

KPI_KEYS = {"open_actions", "open_findings", "overdue", "at_risk", "due_soon", "unassigned", "blocked", "known_exploited",
            "next_due", "sources", "assets", "in_campaigns", "compression", "at_risk_days", "due_soon_days"}


def assert_denied(test, response):
    """OSS renders PermissionDenied with the 403 page and status 400 or 403."""
    test.assertIn(response.status_code, (400, 403))


def writes(queries):
    return [q["sql"] for q in queries if "pro_remediation" in q["sql"]
            and q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))]


class RemediationPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RemediationWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()
        services.regroup([cls.asset_a.id, cls.asset_b.id])
        cls.upgrade = cls.action_of(cls.lodash[0])
        cls.upgrade_b = cls.action_of(cls.lodash_b)
        cls.campaign = RemediationCampaign.objects.get(subject="component:lodash")

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    # ---------------------------------------------------------------- rendering

    def test_overview_renders_headline_kpis_and_chart_data(self):
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.get(reverse("pro_remediation_overview"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "7 open findings")
        self.assertContains(response, "4 actions")
        self.assertContains(response, "From Findings to Work")
        self.assertContains(response, "Due-Date Pressure")
        self.assertContains(response, "Biggest Wins")
        self.assertContains(response, "Upgrade lodash to 4.17.21")  # top campaign
        self.assertContains(response, 'id="rem-overview-data"')
        self.assertEqual([], writes(ctx.captured_queries))
        self.assertLess(len(ctx.captured_queries), 60)

    def test_summary_contract(self):
        data = self.client.get(reverse("pro_remediation_summary"), {"sankey_target": "organization"}).json()
        self.assertEqual({"has_actions", "kpis", "funnel", "sankey", "pareto", "throughput", "campaigns", "teams"}, set(data))
        self.assertEqual(KPI_KEYS, set(data["kpis"]))
        self.assertEqual((4, 7, 1, 1.8), (data["kpis"]["open_actions"], data["kpis"]["open_findings"],
                                          data["kpis"]["overdue"], data["kpis"]["compression"]))
        self.assertEqual(["overdue", "at_risk", "due_soon", "on_track", "no_due_date"], [r["state"] for r in data["funnel"]])
        self.assertEqual("organization", data["sankey"]["target"])
        stages = {n["stage"] for n in data["sankey"]["nodes"]}
        self.assertEqual({0, 1, 2}, stages)
        self.assertEqual({"name", "label", "stage", "findings", "actions"}, set(data["sankey"]["nodes"][0]) - {"key"})
        self.assertEqual({"source", "target", "value", "actions"}, set(data["sankey"]["links"][0]))
        self.assertEqual(sum(n["findings"] for n in data["sankey"]["nodes"] if n["stage"] == 0), 7)
        self.assertEqual({"id", "title", "location", "findings", "cumulative_percent"}, set(data["pareto"]["items"][0]))
        self.assertEqual(100.0, data["pareto"]["items"][-1]["cumulative_percent"])
        self.assertEqual(12, len(data["throughput"]))
        self.assertEqual({"week", "created", "completed", "findings_closed"}, set(data["throughput"][0]))
        kpis_only = self.client.get(reverse("pro_remediation_summary"), {"sections": "kpis"}).json()
        self.assertEqual({"has_actions", "kpis"}, set(kpis_only))

    def test_queue_renders_rows_without_writes(self):
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.get(reverse("pro_remediation_actions"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "4 Open Actions")
        self.assertContains(response, "Upgrade lodash to 4.17.21")
        self.assertContains(response, "Options for Upgrade lodash to 4.17.21")
        self.assertEqual([], writes(ctx.captured_queries))
        self.assertLess(len(ctx.captured_queries), 60)

    def test_queue_query_count_does_not_grow_with_rows(self):
        url = reverse("pro_remediation_actions")
        with CaptureQueriesContext(connection) as small:
            self.client.get(url, {"page_size": 10, "search": "lodash"})
        with CaptureQueriesContext(connection) as large:
            self.client.get(url, {"page_size": 10})
        self.assertEqual(len(small.captured_queries), len(large.captured_queries))

    def test_queue_filters_views_and_sort(self):
        url = reverse("pro_remediation_actions")
        overdue = self.client.get(url, {"sla_state": "overdue"})
        self.assertEqual([self.upgrade_b.id], [a.id for a in overdue.context["rows"]])
        sast = self.client.get(url, {"source_category": "sast,sca"})
        self.assertEqual(3, sast.context["total"])
        self.assertEqual(1, self.client.get(url, {"search": "parser.py"}).context["total"])
        self.assertEqual(1, self.client.get(url, {"product": self.asset_b.id}).context["total"])
        self.assertEqual(4, self.client.get(url, {"unknown": "x", "sla_state": "bogus"}).context["total"])
        by_findings = self.client.get(url, {"o": "-findings"}).context["rows"]
        self.assertEqual(self.upgrade.id, by_findings[0].id)
        services.suppress(self.upgrade, "dup", user=self.admin)
        self.assertEqual(3, self.client.get(url).context["total"])
        self.assertEqual([self.upgrade.id], [a.id for a in self.client.get(url, {"view": "suppressed"}).context["rows"]])
        self.assertEqual(4, self.client.get(url, {"view": "all"}).context["total"])

    def test_scope_assigned_to_me(self):
        services.assign(self.upgrade, self.admin, user=self.admin)
        response = self.client.get(reverse("pro_remediation_actions"), {"scope": "assigned_to_me"})
        self.assertEqual([self.upgrade.id], [a.id for a in response.context["rows"]])
        legacy = self.client.get(reverse("pro_remediation_actions"), {"assigned_to_me": "true"})
        self.assertEqual(1, legacy.context["total"])

    def test_action_detail_renders_steps_findings_deadline_and_activity(self):
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.get(reverse("pro_remediation_action", args=[self.upgrade.id]))
        self.assertEqual(200, response.status_code)
        for text in ("Remediation Steps", "4.17.21", "Findings This Action Resolves", "Sets the Deadline",
                     "Command Injection", "Deadline", "Set by CVE-2021-23337 in lodash-4.17.19",
                     "3 open findings", "Grouping Rationale", "Exact Match", "Created by the grouping engine"):
            self.assertContains(response, text)
        self.assertEqual([], writes(ctx.captured_queries))

    def test_campaigns_list_defaults_to_active_multi_location(self):
        response = self.client.get(reverse("pro_remediation_campaigns"))
        self.assertEqual([self.campaign.id], [c.id for c in response.context["rows"]])
        row = response.context["rows"][0]
        self.assertEqual((2, 2, 2, 4, 1), (row.action_count, row.open_action_count, row.asset_count, row.open_findings,
                                           row.overdue_count))
        self.assertContains(response, "0 of 2 locations done")
        everything = self.client.get(reverse("pro_remediation_campaigns"), {"include_all": "true"})
        self.assertEqual(3, everything.context["total"])

    def test_campaign_detail_embeds_its_actions(self):
        response = self.client.get(reverse("pro_remediation_campaign", args=[self.campaign.id]))
        self.assertEqual(200, response.status_code)
        self.assertEqual({self.upgrade.id, self.upgrade_b.id}, {a.id for a in response.context["rows"]})
        self.assertContains(response, "2 Open Actions")

    def test_exports(self):
        url = reverse("pro_remediation_actions_export")
        csv_response = self.client.get(url, {"format": "csv"})
        self.assertEqual("text/csv", csv_response["Content-Type"])
        self.assertIn(b"Upgrade lodash to 4.17.21", csv_response.content)
        rows = json.loads(self.client.get(url, {"format": "json", "sla_state": "overdue"}).content)
        self.assertEqual([self.upgrade_b.id], [r["id"] for r in rows])
        self.assertLessEqual({"id", "title", "action_type", "source_category", "status", "sla_state", "due_date",
                              "days_left", "open_findings", "cve_count", "max_risk", "max_risk_score", "scope_type",
                              "scope_label", "scope_detail", "product", "organization", "assignee", "campaign",
                              "suppressed"}, set(rows[0]))
        self.assertEqual(("overdue", -3, {"id": self.asset_b.id, "name": self.asset_b.name}),
                         (rows[0]["sla_state"], rows[0]["days_left"], rows[0]["product"]))
        xlsx = self.client.get(url, {"format": "xlsx"})
        self.assertEqual(200, xlsx.status_code)
        self.assertEqual(404, self.client.get(url, {"format": "pdf"}).status_code)

    # ---------------------------------------------------------------- authorization

    def test_user_without_access_sees_nothing(self):
        self.client.force_login(self.outsider)
        overview = self.client.get(reverse("pro_remediation_overview"))
        self.assertContains(overview, "No remediation actions yet")
        queue = self.client.get(reverse("pro_remediation_actions"))
        self.assertEqual(0, queue.context["total"])
        self.assertEqual(0, self.client.get(reverse("pro_remediation_summary")).json()["kpis"]["open_actions"])
        self.assertEqual(0, self.client.get(reverse("pro_remediation_campaigns"), {"include_all": "true"}).context["total"])
        assert_denied(self, self.client.get(reverse("pro_remediation_action", args=[self.upgrade.id])))
        self.assertEqual(404, self.client.get(reverse("pro_remediation_campaign", args=[self.campaign.id])).status_code)
        rows = json.loads(self.client.get(reverse("pro_remediation_actions_export"), {"format": "json"}).content)
        self.assertEqual([], rows)

    def test_campaign_counts_are_scoped_to_the_viewer(self):
        self.client.force_login(self.reader)  # asset A only
        everything = self.client.get(reverse("pro_remediation_campaigns"), {"include_all": "true"})
        lodash = next(c for c in everything.context["rows"] if c.id == self.campaign.id)
        self.assertEqual((1, 1, 3), (lodash.action_count, lodash.asset_count, lodash.open_findings))
        self.assertNotIn(self.campaign.id, [c.id for c in self.client.get(reverse("pro_remediation_campaigns")).context["rows"]])

    def test_mutations_need_edit_permission_and_post(self):
        status_url = reverse("pro_remediation_action_update", args=[self.upgrade_b.id, "status"])
        self.client.force_login(self.reader)  # can view and edit asset A, not asset B
        assert_denied(self, self.client.post(status_url, {"status": "planned"}))
        self.upgrade_b.refresh_from_db()
        self.assertEqual(ActionStatus.NEW, self.upgrade_b.status)
        own = reverse("pro_remediation_action_update", args=[self.upgrade.id, "status"])
        self.assertEqual(405, self.client.get(own).status_code)
        response = self.client.post(own, {"status": "planned"})
        self.assertEqual(302, response.status_code)
        self.upgrade.refresh_from_db()
        self.assertEqual(ActionStatus.PLANNED, self.upgrade.status)

    def test_bulk_skips_actions_without_permission(self):
        self.client.force_login(self.reader)
        ids = f"{self.upgrade.id},{self.upgrade_b.id}"
        self.client.post(reverse("pro_remediation_actions_bulk"), {"op": "status", "ids": ids, "status": "in_progress"})
        self.upgrade.refresh_from_db()
        self.upgrade_b.refresh_from_db()
        self.assertEqual((ActionStatus.IN_PROGRESS, ActionStatus.NEW), (self.upgrade.status, self.upgrade_b.status))

    def test_bulk_assign_validates_assignee_access(self):
        ids = f"{self.upgrade.id},{self.upgrade_b.id}"
        self.client.post(reverse("pro_remediation_actions_bulk"), {"op": "assign", "ids": ids, "assignee": self.reader.id})
        self.upgrade.refresh_from_db()
        self.upgrade_b.refresh_from_db()
        self.assertEqual((self.reader.id, None), (self.upgrade.assignee_id, self.upgrade_b.assignee_id))

    def test_workflow_posts_write_activity(self):
        base = "pro_remediation_action_update"
        self.client.post(reverse(base, args=[self.upgrade.id, "comment"]), {"body": "<b>ship it</b>"})
        self.client.post(reverse(base, args=[self.upgrade.id, "status"]), {"status": "blocked", "reason": ""})
        self.upgrade.refresh_from_db()
        self.assertEqual(ActionStatus.NEW, self.upgrade.status)  # blocked needs a reason
        self.client.post(reverse(base, args=[self.upgrade.id, "status"]), {"status": "complete"})
        self.upgrade.refresh_from_db()
        self.assertEqual(ActionStatus.NEW, self.upgrade.status)  # complete is engine-owned
        self.client.post(reverse(base, args=[self.upgrade.id, "ticket"]), {"ticket_url": "javascript:alert(1)"})
        self.upgrade.refresh_from_db()
        self.assertEqual("", self.upgrade.ticket_url)
        response = self.client.get(reverse("pro_remediation_action", args=[self.upgrade.id]))
        self.assertContains(response, "&lt;b&gt;ship it&lt;/b&gt;")
        self.assertEqual(1, RemediationActivity.objects.filter(action=self.upgrade, kind="comment").count())

    def test_csrf_is_enforced(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        response = client.post(reverse("pro_remediation_action_update", args=[self.upgrade.id, "comment"]), {"body": "x"})
        self.assertEqual(403, response.status_code)

    def test_regroup_now_is_post_and_staff_only(self):
        url = reverse("pro_remediation_regroup")
        self.client.force_login(self.reader)
        assert_denied(self, self.client.post(url))
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(url).status_code)
        with patch("dojo.pro.remediation.ui.views.dojo_dispatch_task") as dispatch:
            self.client.post(url)
        dispatch.assert_called_once()

    # ---------------------------------------------------------------- settings

    def test_settings_require_configuration_permission(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_remediation_settings"))
        self.assertNotEqual(200, response.status_code)

    def test_settings_save_windows_and_alert_days(self):
        url = reverse("pro_remediation_settings")
        self.assertContains(self.client.get(url), "At Risk Within (Days)")
        self.assertFalse(RemediationSettings.objects.exists())  # GET never writes
        bad = self.client.post(url, {"at_risk_days": 10, "due_soon_days": 5, "alert_days": "7"})
        self.assertEqual(200, bad.status_code)
        self.assertFalse(RemediationSettings.objects.exists())
        self.client.post(url, {"at_risk_days": 5, "due_soon_days": 21, "alerts_enabled": "on", "alert_days": "7, 30, 1"})
        config = RemediationSettings.load()
        self.assertEqual((5, 21, True, [30, 7, 1]), (config.at_risk_days, config.due_soon_days, config.alerts_enabled,
                                                    config.alert_days))
        kpis = self.client.get(reverse("pro_remediation_summary"), {"sections": "kpis"}).json()["kpis"]
        self.assertEqual((5, 21), (kpis["at_risk_days"], kpis["due_soon_days"]))

    def test_scope_my_teams_uses_group_membership(self):
        from dojo.authorization.models import Dojo_Group, Dojo_Group_Member, Product_Group, Role  # noqa: PLC0415

        url = reverse("pro_remediation_actions")
        response = self.client.get(url, {"scope": "my_teams"})
        self.assertEqual(0, response.context["total"])
        self.assertContains(response, "You are not a member of any group")
        group = Dojo_Group.objects.create(name="Team B")
        reader = Role.objects.get(name="Reader")
        Dojo_Group_Member.objects.create(group=group, user=self.admin, role=reader)
        Product_Group.objects.create(product=self.asset_b, group=group, role=reader)
        response = self.client.get(url, {"scope": "my_teams"})
        self.assertEqual([self.upgrade_b.id], [a.id for a in response.context["rows"]])

    def test_anonymous_users_are_sent_to_login(self):
        self.client.logout()
        for name in ("pro_remediation_overview", "pro_remediation_summary", "pro_remediation_actions",
                     "pro_remediation_campaigns"):
            with self.subTest(name=name):
                self.assertEqual(302, self.client.get(reverse(name)).status_code)

    def test_rm1_merge_candidates_search_filters_results(self):
        url = reverse("pro_remediation_merge_candidates", args=[self.upgrade.id])
        res_all = self.client.get(url).json()
        self.assertGreaterEqual(len(res_all["results"]), 2)

        res_filtered = self.client.get(url, {"search": "Fix"}).json()
        self.assertTrue(all("Fix" in c["title"] or "Fix" in c["scope_label"] for c in res_filtered["results"]))
        self.assertGreaterEqual(len(res_filtered["results"]), 1)

        res_empty = self.client.get(url, {"search": "nonexistent-action-search-term"}).json()
        self.assertEqual(0, len(res_empty["results"]))

    def test_rm2_dialogs_render_url_templates(self):
        url = reverse("pro_remediation_action", args=[self.upgrade.id])
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        content = response.content.decode("utf-8")
        self.assertIn('data-rem-merge-url="', content)
        self.assertIn('data-rem-candidates-url="', content)
        self.assertIn('data-rem-handback-url="', content)
        self.assertIn('data-rem-move-url="', content)
        self.assertIn(reverse("pro_remediation_action_update", args=[0, "merge"]), content)
        self.assertIn(reverse("pro_remediation_merge_candidates", args=[0]), content)
