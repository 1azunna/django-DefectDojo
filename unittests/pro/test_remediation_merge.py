"""Tests for merge actions, manual membership, and hand back in Remediation Center."""
import re
from unittest.mock import patch

from django.contrib.messages import get_messages
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.remediation import services
from dojo.pro.remediation.constants import ActionStatus, ActivityKind, Membership
from dojo.pro.remediation.models import (
    RemediationAction,
    RemediationActionFinding,
    RemediationActivity,
)
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_remediation_engine import RemediationWorldMixin
from unittests.pro.test_remediation_views import assert_denied


class RemediationMergeTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RemediationWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()
        services.regroup([cls.asset_a.id, cls.asset_b.id])
        cls.upgrade_a = cls.action_of(cls.lodash[0])
        cls.code_a = cls.action_of(cls.sast[0])
        cls.generic_a = cls.action_of(cls.generic)
        cls.upgrade_b = cls.action_of(cls.lodash_b)

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def test_merge_moves_findings_and_deletes_sources(self):
        into = self.upgrade_a
        other = self.generic_a
        other_id = other.id
        initial_into_findings = into.open_findings
        moved_findings = other.open_findings

        count = services.merge(into, [other], user=self.admin)
        self.assertEqual(count, moved_findings)

        into.refresh_from_db()
        self.assertTrue(into.is_manual)
        self.assertIn("title", into.overridden_fields)
        self.assertEqual(into.open_findings, initial_into_findings + moved_findings)

        memberships = RemediationActionFinding.objects.filter(action=into)
        self.assertTrue(all(m.membership == Membership.MANUAL for m in memberships))
        self.assertEqual(memberships.count(), initial_into_findings + moved_findings)

        self.assertFalse(RemediationAction.objects.filter(id=other_id).exists())

        activity = RemediationActivity.objects.filter(action=into, kind=ActivityKind.MERGED).first()
        self.assertIsNotNone(activity)
        self.assertEqual(activity.actor, self.admin)
        self.assertIn("Merged 1 actions into this one", activity.message)
        self.assertEqual(activity.data["findings"], moved_findings)

    def test_merged_action_survives_regroup_and_keeps_title(self):
        into = self.upgrade_a
        original_title = into.title
        services.merge(into, [self.generic_a], user=self.admin)

        services.regroup_product(self.asset_a.id)

        into.refresh_from_db()
        self.assertTrue(into.is_manual)
        self.assertEqual(into.title, original_title)
        self.assertIn("title", into.overridden_fields)

    def test_new_finding_with_merged_key_creates_auto_action(self):
        into = self.upgrade_a
        other = self.generic_a
        other_key = other.grouping_key
        services.merge(into, [other], user=self.admin)

        new_finding = self.make_finding(self.test_a, "Low", title="Weak cipher suites")
        services.regroup_product(self.asset_a.id)

        new_action = RemediationAction.objects.filter(
            product=self.asset_a, grouping_key=other_key, is_manual=False,
        ).first()
        self.assertIsNotNone(new_action)
        self.assertEqual(new_action.open_findings, 1)
        self.assertEqual(self.action_of(new_finding).id, new_action.id)

    def test_move_finding_marks_target_manual(self):
        finding = self.sast[0]
        source_action = self.action_of(finding)
        target_action = self.upgrade_a

        initial_target_count = target_action.open_findings
        initial_source_count = source_action.open_findings

        ok = services.move_finding(finding, target_action, user=self.admin)
        self.assertTrue(ok)

        target_action.refresh_from_db()
        source_action.refresh_from_db()

        self.assertTrue(target_action.is_manual)
        self.assertEqual(target_action.open_findings, initial_target_count + 1)
        self.assertEqual(source_action.open_findings, initial_source_count - 1)

        member = RemediationActionFinding.objects.get(finding=finding)
        self.assertEqual(member.action_id, target_action.id)
        self.assertEqual(member.membership, Membership.MANUAL)

        act_target = RemediationActivity.objects.filter(action=target_action, kind=ActivityKind.MOVED).first()
        self.assertIsNotNone(act_target)
        self.assertEqual(act_target.actor, self.admin)
        self.assertIn(f"Moved finding #{finding.id} here", act_target.message)

        act_source = RemediationActivity.objects.filter(action=source_action, kind=ActivityKind.MOVED).first()
        self.assertIsNotNone(act_source)
        self.assertEqual(act_source.actor, self.admin)
        self.assertIn(f"Moved finding #{finding.id} to ", act_source.message)
        self.assertEqual(act_source.data["to_action_id"], target_action.id)

    def test_release_finding_refiles_by_key(self):
        finding = self.sast[0]
        services.move_finding(finding, self.upgrade_a, user=self.admin)

        ok = services.release_finding(finding, user=self.admin)
        self.assertTrue(ok)

        refiled_action = self.action_of(finding)
        self.assertEqual(refiled_action.id, self.code_a.id)

        member = RemediationActionFinding.objects.get(finding=finding)
        self.assertEqual(member.membership, Membership.AUTO)

        act = RemediationActivity.objects.filter(kind=ActivityKind.REGROUPED, data__finding_id=finding.id).first()
        self.assertIsNotNone(act)
        self.assertEqual(act.actor, self.admin)

    def test_hand_back_restores_auto_and_merges_into_twin(self):
        services.merge(self.upgrade_a, [self.generic_a], user=self.admin)
        self.upgrade_a.refresh_from_db()
        self.assertTrue(self.upgrade_a.is_manual)

        self.sla(self.make_finding(
            self.test_sca_a, "Medium", title="Another lodash finding",
            component_name="lodash", component_version="4.17.15", fix_version="4.17.21",
        ), 15)
        services.regroup_product(self.asset_a.id)

        twin = RemediationAction.objects.filter(
            product=self.asset_a, grouping_key=self.upgrade_a.grouping_key, is_manual=False,
        ).first()
        self.assertIsNotNone(twin)
        self.assertNotEqual(twin.id, self.upgrade_a.id)

        surviving = services.hand_back(self.upgrade_a, user=self.admin)
        self.assertEqual(surviving.id, twin.id)
        self.assertFalse(surviving.is_manual)
        self.assertFalse(RemediationAction.objects.filter(id=self.upgrade_a.id).exists())

        members = RemediationActionFinding.objects.filter(action=twin)
        self.assertTrue(all(m.membership == Membership.AUTO for m in members))

        act = RemediationActivity.objects.filter(action=twin, kind=ActivityKind.REGROUPED).first()
        self.assertIsNotNone(act)
        self.assertEqual(act.actor, self.admin)

    def test_merge_requires_edit_permission(self):
        url_merge = reverse("pro_remediation_action_update", args=[self.upgrade_a.id, "merge"])
        url_hb = reverse("pro_remediation_action_update", args=[self.upgrade_a.id, "handback"])
        url_mem = reverse("pro_remediation_membership", args=[self.upgrade_a.id, self.lodash[0].id, "release"])
        self.client.force_login(self.reader)  # an authorized user of asset A

        # A view-only role, simulated at the permission backend: View is granted, Edit is not.
        with patch("dojo.pro.remediation.ui.views.user_has_permission",
                   side_effect=lambda _user, _obj, perm: perm == Permissions.Product_View):
            assert_denied(self, self.client.post(url_merge, {"ids": str(self.generic_a.id)}))
            assert_denied(self, self.client.post(url_hb))
            assert_denied(self, self.client.post(url_mem))
        self.assertTrue(RemediationAction.objects.filter(id=self.generic_a.id).exists())
        self.assertTrue(RemediationAction.objects.filter(id=self.upgrade_a.id).exists())
        self.assertEqual(self.upgrade_a.id, RemediationActionFinding.objects.get(finding=self.lodash[0]).action_id)

        self.assertEqual(405, self.client.get(url_merge).status_code)
        self.assertEqual(405, self.client.get(url_hb).status_code)
        self.assertEqual(405, self.client.get(url_mem).status_code)

        # The same reader with Edit: the denial above came from the Edit check.
        resp = self.client.post(url_merge, {"ids": str(self.generic_a.id)}, follow=True)
        self.assertEqual(200, resp.status_code)
        self.assertContains(resp, "Action updated.")
        self.assertFalse(RemediationAction.objects.filter(id=self.generic_a.id).exists())

    def test_merge_rejects_cross_asset_ids(self):
        url_merge = reverse("pro_remediation_action_update", args=[self.upgrade_a.id, "merge"])
        resp = self.client.post(url_merge, {"ids": str(self.upgrade_b.id)})
        self.assertEqual(404, resp.status_code)

        url_move = reverse("pro_remediation_membership", args=[self.upgrade_a.id, self.lodash[0].id, "move"])
        resp_move = self.client.post(url_move, {"target": str(self.upgrade_b.id)})
        self.assertEqual(404, resp_move.status_code)

        self.client.force_login(self.outsider)
        resp_cand = self.client.get(reverse("pro_remediation_merge_candidates", args=[self.upgrade_a.id]))
        self.assertEqual(404, resp_cand.status_code)

    def test_get_does_not_write(self):
        before = RemediationActivity.objects.count()

        resp_detail = self.client.get(reverse("pro_remediation_action", args=[self.upgrade_a.id]))
        self.assertEqual(200, resp_detail.status_code)

        resp_cand = self.client.get(reverse("pro_remediation_merge_candidates", args=[self.upgrade_a.id]))
        self.assertEqual(200, resp_cand.status_code)
        self.assertIn("results", resp_cand.json())

        after = RemediationActivity.objects.count()
        self.assertEqual(before, after)

    @staticmethod
    def messages_of(response):
        return [str(m) for m in get_messages(response.wsgi_request)]

    @staticmethod
    def remediation_state():
        return (
            sorted(RemediationActionFinding.objects.values_list("finding_id", "action_id", "membership")),
            sorted(RemediationActivity.objects.values_list("id", "action_id")),
            sorted(RemediationAction.objects.values_list("id", "status", "is_manual", "overridden_fields")),
        )

    def test_rm3_merge_into_a_complete_action_shows_the_error(self):
        RemediationAction.objects.filter(id=self.upgrade_a.id).update(status=ActionStatus.COMPLETE)
        before = self.remediation_state()
        url = reverse("pro_remediation_action_update", args=[self.upgrade_a.id, "merge"])
        response = self.client.post(url, {"ids": str(self.generic_a.id)})
        self.assertEqual(302, response.status_code)
        texts = self.messages_of(response)
        self.assertIn("Cannot merge into a complete action.", texts)
        self.assertNotIn("Action updated.", texts)
        self.assertTrue(RemediationAction.objects.filter(id=self.generic_a.id).exists())
        self.assertEqual(before, self.remediation_state())

    def test_rm3_merge_with_a_stale_complete_source_changes_nothing(self):
        source = RemediationAction.objects.get(id=self.generic_a.id)
        RemediationAction.objects.filter(id=source.id).update(status=ActionStatus.COMPLETE)
        before = self.remediation_state()
        with self.assertRaises(services.ActionConflictError):
            services.merge(self.upgrade_a, [source], user=self.admin)
        self.assertEqual(before, self.remediation_state())

    def test_rm3_hand_back_of_a_deleted_action_changes_nothing(self):
        stale = RemediationAction.objects.get(id=self.generic_a.id)
        RemediationAction.objects.filter(id=stale.id).delete()
        before = self.remediation_state()
        with self.assertRaises(services.ActionConflictError):
            services.hand_back(stale, user=self.admin)
        self.assertEqual(before, self.remediation_state())

    def test_rm5_release_locks_the_assets_actions_before_the_membership(self):
        finding = self.sast[0]
        services.move_finding(finding, self.upgrade_a, user=self.admin)
        with CaptureQueriesContext(connection) as queries:
            self.assertTrue(services.release_finding(finding, user=self.admin))
        locks = [q["sql"] for q in queries.captured_queries if "FOR UPDATE" in q["sql"]]
        actions_by_asset = re.compile(r'FROM "pro_remediation_remediationaction" WHERE '
                                      r'"pro_remediation_remediationaction"\."product_id" = \d+')
        membership = re.compile(r'FROM "pro_remediation_remediationactionfinding" WHERE')
        self.assertTrue(locks)
        self.assertRegex(locks[0], actions_by_asset)
        first_membership = next(i for i, sql in enumerate(locks) if membership.search(sql))
        self.assertLess(0, first_membership)

    def test_merge_keeps_source_comment_assignee_and_ticket(self):
        source, into = self.generic_a, self.upgrade_a
        comment = services.add_comment(source, "RM7 keep me", user=self.admin)
        RemediationAction.objects.filter(id=source.id).update(assignee=self.reader,
                                                              ticket_url="https://tickets.example.com/SRC-1")
        RemediationAction.objects.filter(id=into.id).update(assignee=None, ticket_url="")
        services.merge(RemediationAction.objects.get(id=into.id), [RemediationAction.objects.get(id=source.id)],
                       user=self.admin)
        self.assertEqual(into.id, RemediationActivity.objects.get(id=comment.id).action_id)
        into.refresh_from_db()
        self.assertEqual((self.reader.id, "https://tickets.example.com/SRC-1"), (into.assignee_id, into.ticket_url))
        merged = RemediationActivity.objects.get(action=into, kind=ActivityKind.MERGED).data["merged"][0]
        self.assertEqual((source.id, self.reader.id, "https://tickets.example.com/SRC-1"),
                         (merged["id"], merged["assignee_id"], merged["ticket_url"]))

    def test_merge_keeps_target_assignee_and_ticket_on_conflict(self):
        source, into = self.generic_a, self.upgrade_a
        RemediationAction.objects.filter(id=source.id).update(assignee=self.reader,
                                                              ticket_url="https://tickets.example.com/SRC-1")
        RemediationAction.objects.filter(id=into.id).update(assignee=self.staff,
                                                            ticket_url="https://tickets.example.com/DST-1")
        services.merge(RemediationAction.objects.get(id=into.id), [RemediationAction.objects.get(id=source.id)],
                       user=self.admin)
        into.refresh_from_db()
        self.assertEqual((self.staff.id, "https://tickets.example.com/DST-1"), (into.assignee_id, into.ticket_url))
        merged = RemediationActivity.objects.get(action=into, kind=ActivityKind.MERGED).data["merged"][0]
        self.assertEqual((self.reader.id, "https://tickets.example.com/SRC-1"),
                         (merged["assignee_id"], merged["ticket_url"]))

    def test_g7_hand_back_from_the_action_page_goes_to_the_surviving_twin(self):
        services.merge(self.upgrade_a, [self.generic_a], user=self.admin)
        self.sla(self.make_finding(
            self.test_sca_a, "Medium", title="Another lodash finding",
            component_name="lodash", component_version="4.17.15", fix_version="4.17.21",
        ), 15)
        services.regroup_product(self.asset_a.id)
        twin = RemediationAction.objects.get(product=self.asset_a, grouping_key=self.upgrade_a.grouping_key,
                                             is_manual=False)
        own_page = reverse("pro_remediation_action", args=[self.upgrade_a.id])
        response = self.client.post(reverse("pro_remediation_action_update", args=[self.upgrade_a.id, "handback"]),
                                    {"next": own_page})
        self.assertFalse(RemediationAction.objects.filter(id=self.upgrade_a.id).exists())
        self.assertRedirects(response, reverse("pro_remediation_action", args=[twin.id]))
