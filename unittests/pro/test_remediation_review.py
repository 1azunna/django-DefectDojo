"""Review regressions for the Remediation Center: what a viewer can learn about users and campaigns outside their scope."""
import re
from unittest.mock import patch

from django.contrib.messages import get_messages
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Finding
from dojo.pro.remediation import services, tasks
from dojo.pro.remediation.constants import ActionStatus
from dojo.pro.remediation.models import (
    RemediationAction,
    RemediationActionFinding,
    RemediationActivity,
    RemediationCampaign,
)
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_remediation_engine import RemediationWorldMixin


class RemediationScopeReviewTest(RemediationWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()
        # A change needed on asset B only: its campaign has no action the reader of asset A can see.
        cls.make_finding(cls.test_b, "High", title="Rotate the leaked deploy key")
        services.regroup([cls.asset_a.id, cls.asset_b.id])
        cls.b_only_campaign = RemediationCampaign.objects.get(subject="title:rotate the leaked deploy key")
        cls.outsider.first_name, cls.outsider.last_name = "Olivia", "Outsider"
        cls.outsider.save()

    def test_assignee_filter_chip_does_not_name_users_outside_the_viewers_scope(self):
        """?assignee=<id> must not turn the filter chip into a lookup of any account's name."""
        self.client.force_login(self.reader)  # asset A only; the outsider shares no asset with them
        response = self.client.get(reverse("pro_remediation_actions"), {"assignee": self.outsider.id})
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, "pro-outsider")
        self.assertNotContains(response, "Olivia")
        # A user the reader may assign work to is still named on the chip.
        response = self.client.get(reverse("pro_remediation_actions"), {"assignee": self.admin.id})
        self.assertIn("pro-admin", [chip["value"] for chip in response.context["chips"]])

    def test_user_labels_name_the_user_once(self):
        """OSS get_full_name() already ends in "(username)": labels must not repeat it."""
        upgrade = self.action_of(self.lodash[0])
        services.assign(upgrade, self.outsider, user=self.admin)
        self.client.force_login(self.admin)
        queue = self.client.get(reverse("pro_remediation_actions"))
        row = next(a for a in queue.context["rows"] if a.id == upgrade.id)
        self.assertEqual("Olivia Outsider (pro-outsider)", row.assignee_label)
        self.assertNotContains(queue, "(pro-outsider) (pro-outsider)")
        self.assertNotContains(queue, "(pro-admin) (pro-admin)")
        exported = self.client.get(reverse("pro_remediation_actions_export"), {"format": "json"}).json()
        self.assertEqual("Olivia Outsider (pro-outsider)",
                         next(r for r in exported if r["id"] == upgrade.id)["assignee"]["name"])
        self.assertEqual("pro-admin", services._user_label(self.admin))
        detail = self.client.get(reverse("pro_remediation_action", args=[upgrade.id]))
        self.assertContains(detail, "Assigned to Olivia Outsider (pro-outsider)")
        self.assertNotContains(detail, "(pro-outsider) (pro-outsider)")
        self.assertNotContains(detail, "(pro-admin) (pro-admin)")
        self.assertNotContains(detail, ">(pro-admin)<")

    def test_campaign_without_a_visible_action_is_not_found(self):
        """A campaign the viewer has no action in answers like a campaign that does not exist (no existence oracle)."""
        self.client.force_login(self.reader)
        missing = RemediationCampaign.objects.order_by("-id").values_list("id", flat=True).first() + 1000
        self.assertEqual(404, self.client.get(reverse("pro_remediation_campaign", args=[missing])).status_code)
        self.assertEqual(404, self.client.get(reverse("pro_remediation_campaign",
                                                      args=[self.b_only_campaign.id])).status_code)
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(reverse("pro_remediation_campaign",
                                                      args=[self.b_only_campaign.id])).status_code)


class EngagementMoveReviewTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RemediationWorldMixin, DojoTestCase):

    """OSS lets an engagement move to another asset: its findings change asset without a finding save."""

    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()
        services.regroup([cls.asset_a.id, cls.asset_b.id])
        cls.upgrade_a = cls.action_of(cls.lodash[0])
        cls.upgrade_b = cls.action_of(cls.lodash_b)

    def move_lodash_engagement_to_b(self):
        engagement = self.test_sca_a.engagement
        engagement.product = self.asset_b
        engagement.save()

    def test_rm3_move_after_the_engagement_left_the_asset_shows_the_error(self):
        target = self.action_of(self.sast[0])
        self.move_lodash_engagement_to_b()
        before = RemediationActionFinding.objects.get(finding_id=self.lodash[0].id)
        self.client.force_login(self.admin)
        url = reverse("pro_remediation_membership", args=[self.upgrade_a.id, self.lodash[0].id, "move"])
        response = self.client.post(url, {"target": str(target.id)})
        self.assertEqual(302, response.status_code)
        texts = [str(m) for m in get_messages(response.wsgi_request)]
        self.assertIn("Target action must belong to the finding's asset.", texts)
        self.assertNotIn("Action updated.", texts)
        after = RemediationActionFinding.objects.get(finding_id=self.lodash[0].id)
        self.assertEqual((before.action_id, before.membership), (after.action_id, after.membership))

    def test_rm5_release_after_the_engagement_left_the_asset_locks_actions_before_the_membership(self):
        self.move_lodash_engagement_to_b()
        finding = Finding.objects.get(id=self.lodash[0].id)
        self.assertEqual(self.upgrade_a.id, RemediationActionFinding.objects.get(finding_id=finding.id).action_id)
        locks = []

        def capture_locks(execute, sql, params, many, context):
            if "FOR UPDATE" in sql:
                locks.append((sql, tuple(params or ())))
            return execute(sql, params, many, context)

        with connection.execute_wrapper(capture_locks):
            self.assertTrue(services.release_finding(finding, user=self.admin))

        action_lock = re.compile(r'FROM "pro_remediation_remediationaction" WHERE '
                                 r'"pro_remediation_remediationaction"\."product_id" (=|IN)')
        membership_lock = re.compile(r'FROM "pro_remediation_remediationactionfinding" WHERE')
        first_membership = next(i for i, (sql, _params) in enumerate(locks) if membership_lock.search(sql))
        before, after = locks[:first_membership], locks[first_membership + 1:]
        # Both assets' actions (the membership's old asset A, the finding's asset B) are locked before the membership,
        self.assertTrue(before)
        self.assertTrue(all(action_lock.search(sql) for sql, _params in before), before)
        locked_assets = {value for _sql, params in before for value in params}
        self.assertLessEqual({self.asset_a.id, self.asset_b.id}, locked_assets)
        # and no action lock afterwards reaches beyond them (regroup_product re-locks asset A's rows it holds).
        later_action_locks = [(sql, params) for sql, params in after if '"pro_remediation_remediationaction" ' in sql]
        self.assertTrue(all(action_lock.search(sql) and set(params) <= locked_assets
                            for sql, params in later_action_locks), later_action_locks)

        # The regroup of asset A that release runs then drops the departed finding from A's action.
        self.assertFalse(RemediationActionFinding.objects.filter(finding_id=finding.id,
                                                                 action_id=self.upgrade_a.id).exists())

    def test_moving_an_engagement_schedules_a_regroup(self):
        with patch("dojo.pro.remediation.tasks.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            self.move_lodash_engagement_to_b()
        self.assertIn(self.asset_b.id, [c.args[1] for c in dispatch.call_args_list])

    def test_regroup_of_the_old_asset_does_not_close_moved_findings(self):
        self.move_lodash_engagement_to_b()
        services.regroup_product(self.asset_a.id)
        self.assertFalse(RemediationActivity.objects.filter(action_id=self.upgrade_a.id,
                                                            data__to=ActionStatus.COMPLETE).exists())
        self.assertFalse(RemediationActionFinding.objects.filter(action_id=self.upgrade_a.id).exists())
        services.regroup_product(self.asset_b.id)
        self.assertEqual({self.upgrade_b.id}, {self.action_of(f).id for f in self.lodash})
        self.upgrade_b.refresh_from_db()
        self.assertEqual((4, 4), (self.upgrade_b.open_findings, self.upgrade_b.total_findings))
        self.assertFalse(RemediationAction.objects.filter(id=self.upgrade_a.id).exists())

    def test_regroup_of_the_new_asset_first_reports_the_old_asset(self):
        self.move_lodash_engagement_to_b()
        stats = services.regroup_product(self.asset_b.id)
        self.assertEqual({self.asset_a.id}, set(stats["also_regroup"]))
        self.assertEqual({self.upgrade_b.id}, {self.action_of(f).id for f in self.lodash})
        services.regroup_product(self.asset_a.id)
        self.assertFalse(RemediationAction.objects.filter(id=self.upgrade_a.id).exists())
        self.assertFalse(RemediationActivity.objects.filter(data__closed_without_fix=True).exists())

    def test_task_regroups_the_assets_the_engine_reports(self):
        self.move_lodash_engagement_to_b()
        with patch("dojo.pro.remediation.tasks.schedule_product_regroup") as schedule:
            tasks.regroup_product_task(self.asset_b.id)
        schedule.assert_called_once_with(self.asset_a.id)

    def test_old_asset_viewer_does_not_see_the_moved_driving_finding(self):
        """Until the regroup runs, the old action's cached driving finding sits on an asset the reader cannot see."""
        self.move_lodash_engagement_to_b()
        self.client.force_login(self.reader)  # asset A only
        response = self.client.get(reverse("pro_remediation_action", args=[self.upgrade_a.id]))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, "CVE-2021-23337")
        self.assertEqual("", response.context["driving_label"])

    def test_second_regroup_writes_nothing(self):
        with CaptureQueriesContext(connection) as ctx:
            stats = services.regroup([self.asset_a.id, self.asset_b.id])
        self.assertEqual((0, 0, 0, 0, 0), (stats["created"], stats["updated"], stats["completed"], stats["reopened"],
                                           stats["deleted"]))
        writes = [q["sql"] for q in ctx.captured_queries
                  if "pro_remediation" in q["sql"] and q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))]
        self.assertEqual([], writes)
