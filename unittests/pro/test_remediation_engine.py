"""The grouping engine and the action workflow services (database)."""
import datetime
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from django.utils import timezone

from dojo.celery import app
from dojo.models import Finding, Test_Type
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.hooks import ImportEvent
from dojo.pro.prioritization import tasks as prio_tasks
from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.prioritization.models import FindingEnrichmentSettings, FindingPriority
from dojo.pro.remediation import services, signals
from dojo.pro.remediation.constants import ActionStatus, ActivityKind, Rule
from dojo.pro.remediation.models import (
    RemediationAction,
    RemediationActionFinding,
    RemediationActivity,
    RemediationCampaign,
    RemediationSettings,
)
from dojo.vulnerability.models import Vulnerability
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


def days(n):
    return timezone.localdate() + datetime.timedelta(days=n)


class RemediationWorldMixin(ProWorldMixin):

    """Asset A: three SCA findings on lodash, two SAST findings in one file, one generic finding. Asset B: lodash."""

    @classmethod
    def setUpClass(cls):
        # Pin "today" for the whole class, fixtures and tests alike, so a run that crosses midnight cannot put the
        # fixture dates (days(n)) one day off from the date the code under test reads from timezone.localdate().
        today = timezone.localdate()
        real_localdate = timezone.localdate
        cls._today_patch = patch("django.utils.timezone.localdate",
                                 side_effect=lambda *args, **kwargs: real_localdate(*args, **kwargs) if args or kwargs
                                 else today)
        cls._today_patch.start()
        try:
            super().setUpClass()
        except Exception:
            cls._today_patch.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            super().tearDownClass()
        finally:
            cls._today_patch.stop()

    @classmethod
    def build_remediation_world(cls):
        cls.build_world()
        cls.snyk = Test_Type.objects.get_or_create(name="Snyk Scan")[0]
        cls.semgrep = Test_Type.objects.get_or_create(name="Semgrep JSON Report")[0]
        cls.test_sca_a = cls.make_typed_test(cls.asset_a, cls.snyk)
        cls.test_sast_a = cls.make_typed_test(cls.asset_a, cls.semgrep)
        cls.test_sca_b = cls.make_typed_test(cls.asset_b, cls.snyk)
        cls.lodash = [
            cls.sla(cls.make_finding(cls.test_sca_a, "High", title="Prototype pollution", component_name="lodash",
                                     component_version="4.17.15", fix_version="4.17.21", cves=["CVE-2020-8203"]), 20),
            cls.sla(cls.make_finding(cls.test_sca_a, "Critical", title="Command injection", component_name="lodash",
                                     component_version="4.17.19", fix_version="4.17.21", known_exploited=True,
                                     cves=["CVE-2021-23337"]), 5),
            cls.sla(cls.make_finding(cls.test_sca_a, "Medium", title="ReDoS", component_name="lodash",
                                     component_version="4.17.19", fix_version="4.17.21", cves=["CVE-2020-28500"]), 60),
        ]
        cls.sast = [
            cls.sla(cls.make_finding(cls.test_sast_a, "Medium", title="md5 used", file_path="tools/parser.py", line=3,
                                     cwe=327), 30),
            cls.sla(cls.make_finding(cls.test_sast_a, "Low", title="sha1 used", file_path="tools/parser.py", line=40,
                                     cwe=327), 90),
        ]
        cls.generic = cls.sla(cls.make_finding(cls.test_a, "Low", title="Weak cipher suites"), 100)
        cls.lodash_b = cls.sla(cls.make_finding(cls.test_sca_b, "High", title="Prototype pollution",
                                                component_name="lodash", component_version="4.17.15",
                                                fix_version="4.17.21"), -3)

    @classmethod
    def make_typed_test(cls, product, test_type):
        test = cls.make_test(product)
        test.test_type = test_type
        test.scan_type = test_type.name
        test.save()
        return test

    @staticmethod
    def sla(finding, offset):
        Finding.objects.filter(id=finding.id).update(sla_expiration_date=days(offset))
        finding.sla_expiration_date = days(offset)
        return finding

    @staticmethod
    def action_of(finding):
        return RemediationActionFinding.objects.select_related("action").get(finding=finding).action

    @staticmethod
    def close(finding, **flags):
        values = {"active": False, **flags}
        Finding.objects.filter(id=finding.id).update(**values)


class GroupingEngineTest(RemediationWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()

    def test_regroup_builds_one_action_per_change_and_location(self):
        stats = services.regroup([self.asset_a.id, self.asset_b.id])
        self.assertEqual(7, stats["findings"])
        self.assertEqual(4, stats["created"])
        upgrade = self.action_of(self.lodash[0])
        self.assertEqual({upgrade.id}, {self.action_of(f).id for f in self.lodash})
        self.assertEqual((Rule.COMPONENT, "Upgrade lodash to 4.17.21", "4.17.21"),
                         (upgrade.rule, upgrade.title, upgrade.target_version))
        self.assertEqual(["4.17.15", "4.17.19"], upgrade.current_versions)
        self.assertEqual((3, 3, 3, 1), (upgrade.open_findings, upgrade.total_findings, upgrade.cve_count, upgrade.kev_count))
        self.assertEqual((days(5), self.lodash[1].id, "Critical"),
                         (upgrade.due_date, upgrade.driving_finding_id, upgrade.max_severity))
        code = self.action_of(self.sast[0])
        self.assertEqual(code.id, self.action_of(self.sast[1]).id)
        self.assertEqual((Rule.CODE_CWE, "tools/parser.py", days(30)), (code.rule, code.scope_detail, code.due_date))
        self.assertEqual(Rule.TITLE, self.action_of(self.generic).rule)
        self.assertNotEqual(upgrade.id, self.action_of(self.lodash_b).id)
        campaign = RemediationCampaign.objects.get(subject="component:lodash")
        self.assertEqual(2, campaign.actions.count())
        self.assertEqual("Upgrade lodash to 4.17.21", campaign.title)
        self.assertEqual("lodash", campaign.short_title)
        created = RemediationActivity.objects.filter(action=upgrade, kind=ActivityKind.CREATED).get()
        self.assertEqual("Created by the grouping engine", created.message)
        self.assertIsNone(created.actor)

    def test_regroup_is_idempotent(self):
        services.regroup([self.asset_a.id])
        before = (RemediationAction.objects.count(), RemediationActivity.objects.count(),
                  RemediationActionFinding.objects.count())
        stats = services.regroup([self.asset_a.id])
        self.assertEqual((0, 0, 0, 0), (stats["created"], stats["completed"], stats["reopened"], stats["deleted"]))
        self.assertEqual(before, (RemediationAction.objects.count(), RemediationActivity.objects.count(),
                                  RemediationActionFinding.objects.count()))

    def test_completion_when_every_finding_is_fixed(self):
        services.regroup([self.asset_a.id])
        for finding in self.sast:
            self.close(finding, is_mitigated=True, mitigated=timezone.now())
        stats = services.regroup([self.asset_a.id])
        self.assertEqual(1, stats["completed"])
        action = self.action_of(self.sast[0])
        self.assertEqual((ActionStatus.COMPLETE, 0, 2, None), (action.status, action.open_findings,
                                                                action.total_findings, action.due_date))
        self.assertIsNotNone(action.completed_at)
        event = RemediationActivity.objects.get(action=action, kind=ActivityKind.VALIDATED)
        self.assertEqual("Completed: the 2 findings it resolves are closed", event.message)
        self.assertEqual((2, 2, 0), (event.data["fixed"], event.data["resolved"], event.data["not_fixed"]))

    def test_closed_without_a_fix(self):
        services.regroup([self.asset_a.id])
        self.close(self.generic, risk_accepted=True)
        services.regroup([self.asset_a.id])
        action = self.action_of(self.generic)
        self.assertEqual(ActionStatus.COMPLETE, action.status)
        event = RemediationActivity.objects.get(action=action, kind=ActivityKind.STATUS)
        self.assertTrue(event.data["closed_without_fix"])
        self.assertEqual({"risk_accepted": 1}, event.data["closures"])
        self.assertTrue(event.message.startswith("Closed without a fix: its 1 finding was closed for another reason"))

    def test_partial_close_moves_the_deadline_and_reopen_restores_status(self):
        services.regroup([self.asset_a.id])
        action = self.action_of(self.lodash[0])
        services.set_status(action, ActionStatus.PLANNED, user=self.admin)
        self.close(self.lodash[1], is_mitigated=True)
        services.regroup([self.asset_a.id])
        action.refresh_from_db()
        self.assertEqual((days(20), self.lodash[0].id, 2, 3), (action.due_date, action.driving_finding_id,
                                                                action.open_findings, action.total_findings))
        for finding in (self.lodash[0], self.lodash[2]):
            self.close(finding, is_mitigated=True)
        services.regroup([self.asset_a.id])
        action.refresh_from_db()
        self.assertEqual(ActionStatus.COMPLETE, action.status)
        Finding.objects.filter(id=self.lodash[2].id).update(active=True, is_mitigated=False)
        stats = services.regroup([self.asset_a.id])
        action.refresh_from_db()
        self.assertEqual((1, ActionStatus.PLANNED, 1, None), (stats["reopened"], action.status, action.reopen_count,
                                                               action.completed_at))
        self.assertTrue(RemediationActivity.objects.filter(action=action, kind=ActivityKind.REOPENED).exists())

    def test_new_finding_joins_the_existing_action(self):
        services.regroup([self.asset_a.id])
        action = self.action_of(self.lodash[0])
        newer = self.sla(self.make_finding(self.test_sca_a, "Critical", title="New lodash issue", component_name="lodash",
                                           component_version="4.17.15", fix_version="4.17.21"), 1)
        services.regroup([self.asset_a.id])
        self.assertEqual(action.id, self.action_of(newer).id)
        action.refresh_from_db()
        self.assertEqual((days(1), newer.id, 4), (action.due_date, action.driving_finding_id, action.open_findings))

    def test_action_without_findings_is_deleted(self):
        services.regroup([self.asset_a.id])
        action_id = self.action_of(self.generic).id
        Finding.objects.filter(id=self.generic.id).delete()
        stats = services.regroup([self.asset_a.id])
        self.assertEqual(1, stats["deleted"])
        self.assertFalse(RemediationAction.objects.filter(id=action_id).exists())

    def test_risk_comes_from_the_prioritization_engine(self):
        FindingPriority.objects.create(finding=self.lodash[2], priority=80.0, risk="Needs Action", risk_score=70,
                                       factors={"bands": [10, 47, 66, 100]}, calculated_at=timezone.now())
        FindingPriority.objects.create(finding=self.lodash[0], priority=20.0, risk="Medium", risk_score=30,
                                       calculated_at=timezone.now())
        services.regroup([self.asset_a.id])
        action = self.action_of(self.lodash[0])
        self.assertEqual(("Needs Action", 70, 80.0, [10, 47, 66, 100]),
                         (action.max_risk, action.max_risk_score, action.max_priority, action.risk_bands))
        self.assertIsNone(self.action_of(self.generic).max_risk)  # unscored: no default band

    def test_regroup_keeps_user_workflow_fields(self):
        services.regroup([self.asset_a.id])
        action = self.action_of(self.generic)
        services.assign(action, self.reader, user=self.admin)
        services.suppress(action, "Handled elsewhere", user=self.admin)
        services.regroup([self.asset_a.id])
        action.refresh_from_db()
        self.assertEqual((self.reader.id, True, "Handled elsewhere"),
                         (action.assignee_id, action.suppressed, action.suppressed_reason))


class WorkflowServicesTest(RemediationWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()
        services.regroup([cls.asset_a.id])

    def test_status_change_is_logged_and_complete_is_engine_owned(self):
        action = self.action_of(self.generic)
        self.assertTrue(services.set_status(action, ActionStatus.BLOCKED, user=self.admin, reason="Change freeze"))
        event = RemediationActivity.objects.filter(action=action, kind=ActivityKind.STATUS).latest("id")
        self.assertEqual(("new", "blocked"), (event.data["from"], event.data["to"]))
        self.assertEqual("Change freeze", action.blocked_reason)
        with self.assertRaises(ValueError):
            services.set_status(action, ActionStatus.COMPLETE, user=self.admin)

    def test_comment_assign_and_ticket(self):
        action = self.action_of(self.generic)
        services.add_comment(action, "Patch window is Friday", user=self.admin)
        services.assign(action, self.reader, user=self.admin)
        services.set_ticket(action, "https://tracker.example/ISSUE-1", user=self.admin)
        kinds = list(RemediationActivity.objects.filter(action=action).values_list("kind", flat=True))
        for kind in (ActivityKind.COMMENT, ActivityKind.ASSIGN, ActivityKind.TICKET):
            self.assertIn(kind, kinds)
        with self.assertRaises(ValueError):
            services.add_comment(action, "   ", user=self.admin)

    def test_due_date_alerts_go_out_once(self):
        services.regroup([self.asset_b.id])
        RemediationSettings.objects.create(alert_days=[5])
        upgrade = self.action_of(self.lodash[0])  # due in 5 days
        overdue = self.action_of(self.lodash_b)  # 3 days overdue
        services.assign(upgrade, self.reader, user=self.admin)
        services.assign(overdue, self.admin, user=self.admin)
        with patch("dojo.notifications.helper.create_notification") as notify:
            stats = services.due_date_alerts()
            again = services.due_date_alerts()
        self.assertEqual((1, 1), (stats["due"], stats["overdue"]))
        self.assertEqual((0, 0), (again["due"], again["overdue"]))
        self.assertEqual(2, notify.call_count)
        recipients = sorted(tuple(call.kwargs["recipients"]) for call in notify.call_args_list)
        self.assertEqual([("pro-admin",), ("pro-reader",)], recipients)
        self.assertEqual(2, RemediationActivity.objects.filter(kind=ActivityKind.ALERT).count())

    def test_alerts_can_be_turned_off(self):
        RemediationSettings.objects.create(alerts_enabled=False)
        with patch("dojo.notifications.helper.create_notification") as notify:
            services.due_date_alerts()
        notify.assert_not_called()


class ArchivedFindingsTest(RemediationWorldMixin, DojoTestCase):

    """Archive (P3 3.7): archiving only hides, so the engine never completes, reopens or deletes an action for it."""

    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()
        services.regroup([cls.asset_a.id, cls.asset_b.id])

    def test_archiving_every_finding_of_an_action_leaves_it_as_it_was_and_hidden(self):
        from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- test-only import
        from dojo.pro.remediation import queries  # noqa: PLC0415 -- test-only import

        upgrade = self.action_of(self.lodash[0])
        before = RemediationAction.objects.filter(id=upgrade.id).values("status", "completed_at", "open_findings").get()
        record = archive.archive(self.admin, "finding", [f.id for f in self.lodash], "Noise")
        stats = services.regroup([self.asset_a.id])
        self.assertEqual((0, 0, 0), (stats["completed"], stats["reopened"], stats["deleted"]))
        self.assertEqual(before, RemediationAction.objects.filter(id=upgrade.id)
                         .values("status", "completed_at", "open_findings").get())
        self.assertFalse(RemediationActivity.objects.filter(action=upgrade, data__to=ActionStatus.COMPLETE).exists())
        self.assertNotIn(upgrade.id, set(queries.authorized_actions(self.admin).values_list("id", flat=True)))
        archive.unarchive(self.admin, record.id)
        services.regroup([self.asset_a.id])
        self.assertIn(upgrade.id, set(queries.authorized_actions(self.admin).values_list("id", flat=True)))
        self.assertEqual((before["status"], 3), RemediationAction.objects.filter(id=upgrade.id)
                         .values_list("status", "open_findings").get())

    def test_actions_of_an_archived_asset_get_no_due_date_alert(self):
        from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- test-only import

        RemediationSettings.objects.create(alert_days=[5])
        services.assign(self.action_of(self.lodash[0]), self.reader, user=self.admin)  # asset A, due in 5 days
        services.assign(self.action_of(self.lodash_b), self.admin, user=self.admin)  # asset B, 3 days overdue
        archive.archive(self.admin, "product", [self.asset_b.id], "Retired asset")
        with patch("dojo.notifications.helper.create_notification") as notify:
            stats = services.due_date_alerts()
        self.assertEqual((1, 0), (stats["due"], stats["overdue"]))
        self.assertEqual([("pro-reader",)], [tuple(call.kwargs["recipients"]) for call in notify.call_args_list])

    def test_the_action_page_of_an_archived_asset_is_not_found(self):
        from django.test import Client  # noqa: PLC0415 -- test-only import
        from django.urls import reverse  # noqa: PLC0415 -- test-only import

        from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- test-only import

        client = Client()
        client.force_login(self.admin)
        hidden, shown = self.action_of(self.lodash_b), self.action_of(self.lodash[0])
        archive.archive(self.admin, "product", [self.asset_b.id], "Retired asset")
        self.assertEqual((404, 200), (client.get(reverse("pro_remediation_action", args=[hidden.id])).status_code,
                                      client.get(reverse("pro_remediation_action", args=[shown.id])).status_code))


class PostImportHookTest(RemediationWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()

    def test_import_schedules_a_debounced_regroup(self):
        event = ImportEvent(test_id=self.test_sca_a.id, product_id=self.asset_a.id, test_import_id=None, reimport=False,
                            user_id=None)
        with patch("dojo.pro.remediation.tasks.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            signals.on_import(event)
            signals.on_import(event)
        dispatch.assert_called_once()
        self.assertEqual(self.asset_a.id, dispatch.call_args.args[1])


@contextmanager
def eager_tasks():
    prev = app.conf.task_always_eager
    app.conf.task_always_eager = True
    try:
        yield
    finally:
        app.conf.task_always_eager = prev


class RiskRecalculationHookTest(RemediationWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_remediation_world()

    def test_engine_recalculation_refreshes_action_risk(self):
        services.regroup([self.asset_a.id])
        action = self.action_of(self.lodash[0])
        self.assertIsNone(action.max_risk)

        with eager_tasks(), self.captureOnCommitCallbacks(execute=True):
            prio_tasks.recalculate_engine(self.default_engine.id)

        action.refresh_from_db()
        self.assertIsNotNone(action.max_risk)

        self.default_engine.low_risk_threshold = 0.1
        self.default_engine.medium_risk_threshold = 0.2
        self.default_engine.needs_action_risk_threshold = 0.3
        self.default_engine.urgent_risk_threshold = 0.4
        self.default_engine.save()

        with eager_tasks(), self.captureOnCommitCallbacks(execute=True):
            prio_tasks.recalculate_engine(self.default_engine.id)

        action.refresh_from_db()
        self.assertEqual(RiskBand.URGENT, action.max_risk)
        self.assertTrue(
            DiagnosticEvent.objects.filter(provider="Remediation Center", operation="regroup").exists(),
        )

    def test_rm4_hook_dispatches_async_for_a_block_execution_user(self):
        from crum import impersonate  # noqa: PLC0415

        from dojo.models import UserContactInfo  # noqa: PLC0415
        from dojo.pro.remediation import tasks as rem_tasks  # noqa: PLC0415
        UserContactInfo.objects.update_or_create(user=self.admin, defaults={"block_execution": True})
        self.admin.refresh_from_db()
        with impersonate(self.admin), patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch:
            signals.on_risk_recalculated([self.asset_a.id])
            signals.on_risk_recalculated(range(1, 5002))
        self.assertEqual([rem_tasks.regroup_products, rem_tasks.regroup_all], [c.args[0] for c in dispatch.call_args_list])
        self.assertEqual([True, True], [c.kwargs.get("force_async") for c in dispatch.call_args_list])

    def test_enrichment_sync_regroups_changed_assets_only(self):
        services.regroup([self.asset_a.id, self.asset_b.id])
        FindingEnrichmentSettings.objects.update_or_create(
            pk=1, defaults={"epss_lookup_enabled": True, "kev_lookup_enabled": False},
        )
        vuln = Vulnerability.objects.get(vulnerability_id="CVE-2020-8203")

        def mock_sync_epss(url, registry, on_batch):
            vuln.epss_score = 0.95
            vuln.epss_percentile = 0.99
            vuln.save()
            on_batch([vuln.id])
            return SimpleNamespace(records=1, vulnerabilities_updated=1, detail="mocked")

        with eager_tasks(), \
                patch("dojo.pro.prioritization.enrichment.sync_epss", side_effect=mock_sync_epss), \
                patch("dojo.pro.remediation.services.regroup", wraps=services.regroup) as mock_regroup, \
                self.captureOnCommitCallbacks(execute=True):
            prio_tasks.sync_enrichment()

        mock_regroup.assert_called_once_with([self.asset_a.id])
