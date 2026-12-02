"""Read-only mode stops every Pro Celery task before it writes: it logs, records one Skipped diagnostic event and returns."""
import importlib
from datetime import timedelta

from django.conf import settings
from django.db import connection
from django.utils import timezone

from dojo.celery import app
from dojo.models import System_Settings
from dojo.pro.command_center.models import PostureLedgerDay
from dojo.pro.connectors.constants import OperationStatus, OperationType
from dojo.pro.connectors.models import JiraPushError, UpstreamOperation
from dojo.pro.diagnostics.constants import Status, Trigger
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.mcp_oauth import services as mcp_oauth_services
from dojo.pro.mcp_oauth.constants import UNUSED_CLIENT_TTL
from dojo.pro.mcp_oauth.models import McpClient
from dojo.pro.prioritization.models import FindingPriority
from dojo.pro.remediation.models import RemediationAction
from dojo.pro.rules.models import RuleRun
from dojo.pro.sensei.constants import RunKind, RunStatus
from dojo.pro.sensei.models import SenseiRun
from dojo.pro.urls import PRO_APPS
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin
from unittests.pro.sensei_fakes import ConnectRecorder
from unittests.pro.test_connectors_upstream import ConnectorWorldMixin
from unittests.pro.test_rules_fixtures import RulesWorldMixin, manual

BEAT_TASKS = {entry["task"] for entry in settings.CELERY_BEAT_SCHEDULE.values()}
WRITES = ("INSERT", "UPDATE", "DELETE")


def set_read_only_mode(*, enabled):
    system_settings = System_Settings.objects.get(no_cache=True)
    system_settings.read_only_mode = enabled
    system_settings.save()


def pro_tasks():
    for app_name in PRO_APPS:
        try:
            importlib.import_module(f"dojo.pro.{app_name}.tasks")
        except ModuleNotFoundError:
            continue
    return {name: task for name, task in app.tasks.items() if name.startswith("dojo.pro.")}


class ReadOnlyTaskWorld(ConnectorWorldMixin, RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding = cls.make_finding(cls.test_a, "Critical", title="Open finding", cves=("CVE-2024-0001",),
                                       component_name="openssl", component_version="1.0.0")

    def setUp(self):
        super().setUp()
        # No real network: a task that ran anyway would have its outbound connections refused and recorded
        self.recorder = ConnectRecorder()
        self.enterContext(self.recorder.installed())
        self.addCleanup(lambda: self.assertEqual([], self.recorder.addresses))
        set_read_only_mode(enabled=True)

    def run_task(self, name, *args, **kwargs):
        """Call a task the way a worker does: beat tasks get the kwargs DojoAsyncTask.apply_async adds."""
        task = pro_tasks()[name]
        before = set(DiagnosticEvent.objects.values_list("id", flat=True))
        result = task(*args, async_user_id=self.admin.id, **kwargs)
        self.assertIsNone(result, name)
        events = DiagnosticEvent.objects.exclude(id__in=before)
        self.assertEqual(1, events.count(), name)
        event = events.get()
        self.assertEqual((Status.SKIPPED, name), (event.status, event.operation))
        self.assertEqual(Trigger.SCHEDULED if name in BEAT_TASKS else Trigger.SYSTEM, event.trigger)
        self.assertEqual(self.admin.id, event.actor_id)
        self.assertIn("read-only mode", event.summary.lower())
        return event


class ReadOnlyTaskGuardTest(PinnedMfaClockMixin, ReadOnlyTaskWorld):
    def sample_arguments(self):
        ids = [self.finding.id]
        return {
            "dojo.pro.connectors.tasks.run_operation": ((1,), {}),
            "dojo.pro.connectors.tasks.close_remapped_findings": ((ids, self.admin.id, 1), {}),
            "dojo.pro.connectors.tasks.push_downstream": ((self.finding.id,), {}),
            "dojo.pro.connectors.tasks.push_downstream_test": ((self.test_a.id, ids), {}),
            "dojo.pro.connectors.tasks.test_downstream_connection": ((1,), {}),
            # A beat task (no arguments); listed so the Jira push error purge is named among the guarded tasks
            "dojo.pro.connectors.tasks.purge_jira_push_errors": ((), {}),
            "dojo.pro.reporting.tasks.generate_report_task": ((1,), {}),
            "dojo.pro.reporting.tasks.run_schedule_task": ((1,), {}),
            "dojo.pro.prioritization.tasks.recalculate_product_task": ((self.asset_a.id,), {}),
            "dojo.pro.prioritization.tasks.recalculate_products_task": (([self.asset_a.id],), {}),
            "dojo.pro.prioritization.tasks.recalculate_findings": ((ids,), {}),
            "dojo.pro.prioritization.tasks.recalculate_engine": ((self.default_engine.id,), {}),
            "dojo.pro.prioritization.tasks.recalculate_reachability": ((ids,), {}),
            "dojo.pro.prioritization.tasks.process_import": ((ids,), {"test_id": self.test_a.id}),
            "dojo.pro.sensei.tasks.test_connection": ((1,), {}),
            "dojo.pro.sensei.tasks.check_repository": ((1,), {}),
            "dojo.pro.sensei.tasks.run_fix_agent": ((1,), {}),
            "dojo.pro.sensei.tasks.open_pull_request": ((1, self.admin.id), {}),
            "dojo.pro.sensei.tasks.run_advisor": ((1,), {}),
            "dojo.pro.sensei.tasks.run_threat_model": ((1,), {}),
            "dojo.pro.sensei.tasks.verify_github_app": ((1,), {}),
            "dojo.pro.sensei.tasks.sync_github_app_installations": ((1,), {}),
            "dojo.pro.sensei.tasks.refresh_github_app_repositories": ((1,), {}),
            "dojo.pro.sensei.tasks.remove_github_app_installation": ((1, self.admin.id), {}),
            "dojo.pro.diagnostics.tasks.record_import_event": ((), {
                "test_id": self.test_a.id, "product_id": self.asset_a.id, "reimport": False, "user_id": self.admin.id,
                "counts": {"created": 1}, "trigger": Trigger.SYSTEM}),
            "dojo.pro.governance.tasks.record_import_usage": ((), {
                "test_id": self.test_a.id, "product_id": self.asset_a.id, "test_import_id": None, "reimport": False,
                "user_id": self.admin.id, "counts": {"created": 1}, "timestamp": timezone.now().isoformat()}),
            "dojo.pro.governance.tasks.send_test_email": ((self.admin.id,), {}),
            "dojo.pro.rules.tasks.run_rule_task": ((1,), {}),
            "dojo.pro.rules.tasks.run_rules_for_import": (({"test_id": self.test_a.id, "new_finding_ids": ids},), {}),
            "dojo.pro.rules.tasks.run_rules_for_changes": (({"changes": []},), {}),
            "dojo.pro.rules.tasks.dispatch_delivery": ((1,), {}),
            "dojo.pro.rules.tasks.sweep_pending_rule_events": ((), {}),
            "dojo.pro.rules.tasks.run_rules_for_receipt": ((1,), {}),
            "dojo.pro.rules.tasks.feed_import_groups": (({"test_id": self.test_a.id, "test_import_id": None},), {}),
            "dojo.pro.remediation.tasks.regroup_product_task": ((self.asset_a.id,), {}),
            "dojo.pro.remediation.tasks.regroup_products": (([self.asset_a.id],), {}),
            "dojo.pro.hierarchy.tasks.apply_change_plan": ((1, self.admin.id), {}),
            "dojo.pro.hierarchy.tasks.run_hierarchy_checks": ((1,), {}),
            "dojo.pro.hierarchy.tasks.run_archive": ((1,), {}),
            "dojo.pro.hierarchy.tasks.catch_up_restored": (([1],), {}),
            "dojo.pro.attack_surface.tasks.capture_images": ((self.asset_a.id, [{"image": {
                "registry": "registry.example.com", "repository": "acme/web", "tag": "1", "digest": "",
                "oci_source": "", "oci_revision": ""}, "finding_ids": ids}]), {}),
            "dojo.pro.attack_surface.tasks.capture_sbom_support": ((self.asset_a.id, self.test_a.id, self.admin.id,
                                                                    "CycloneDX Scan", "bom.json", "eJyrrgUAAXUA+Q=="), {}),
            "dojo.pro.attack_surface.tasks.evaluate_ai_governance_asset": ((self.asset_a.id, self.admin.id), {}),
            "dojo.pro.supply_chain.tasks.evaluate_supply_chain": ((), {"user_id": self.admin.id}),
            "dojo.pro.supply_chain.tasks.evaluate_supply_chain_assets": (([self.asset_a.id], self.admin.id), {}),
            "dojo.pro.compliance.tasks.evaluate_scan_cadence_for_product": ((), {"product_id": self.asset_a.id}),
            "dojo.pro.compliance.tasks.evaluate_scan_cadence_policy": ((), {"policy_id": 1}),
            "dojo.pro.ingestion.tasks.record_api_import": ((), {
                "product_id": self.asset_a.id, "scan_type": "Pro Unit Scan", "reimport": False, "findings": 1,
                "imported_at": "2026-01-01T00:00:00+00:00"}),
            "dojo.pro.workflow.tasks.apply_default_to_findings": ((ids,), {}),
            "dojo.pro.workflow.tasks.rerun_pool_dedupe": ((1, "same_tool", "signature"), {"user_id": self.admin.id}),
            "dojo.pro.workflow.tasks.reset_external_links": ((1, "same_tool", [self.asset_a.id], "signature"),
                                                             {"user_id": self.admin.id}),
            "dojo.pro.workflow.tasks.rehash_tool": ((1, 1), {}),
            "dojo.pro.prioritization.tasks.recompute_sla_dates": (([1],), {}),
            "dojo.pro.identity.tasks.check_ldap_connection": ((), {}),
            "dojo.pro.ingest.tasks.run_smart_upload": ((1,), {}),
        }

    def test_every_pro_task_uses_the_read_only_guard(self):
        from dojo.pro.read_only import ProTask  # noqa: PLC0415 -- the guard under test

        tasks = pro_tasks()
        self.assertGreaterEqual(len(tasks), 38)
        for name, task in tasks.items():
            with self.subTest(task=name):
                self.assertIsInstance(task, ProTask)

    def test_every_pro_task_writes_only_its_skipped_event_in_read_only_mode(self):
        samples = self.sample_arguments()
        tasks = pro_tasks()
        self.assertEqual(set(), set(samples) - set(tasks))
        self.assertEqual(set(), set(tasks) - set(samples) - BEAT_TASKS, "every non-beat Pro task needs sample arguments")
        event_table = DiagnosticEvent._meta.db_table
        for name in sorted(tasks):
            args, kwargs = samples.get(name, ((), {}))
            with self.subTest(task=name):
                statements = []

                def record(execute, sql, params, many, context, statements=statements):
                    statements.append(sql)
                    return execute(sql, params, many, context)

                with connection.execute_wrapper(record):
                    self.run_task(name, *args, **kwargs)
                writes = [sql for sql in statements if sql.lstrip().upper().startswith(WRITES)]
                self.assertEqual(1, len(writes), writes)
                self.assertTrue(writes[0].lstrip().upper().startswith(f'INSERT INTO "{event_table.upper()}"'), writes)

    def test_tasks_run_again_when_read_only_mode_is_off(self):
        set_read_only_mode(enabled=False)
        self.assertFalse(FindingPriority.objects.filter(finding=self.finding).exists())
        pro_tasks()["dojo.pro.prioritization.tasks.recalculate_findings"]([self.finding.id])
        self.assertTrue(FindingPriority.objects.filter(finding=self.finding).exists())
        self.assertFalse(DiagnosticEvent.objects.filter(status=Status.SKIPPED).exists())


class ReadOnlyTaskFamiliesTest(ReadOnlyTaskWorld):
    def test_jira_push_error_purge_skips_and_deletes_nothing(self):
        stale = JiraPushError.objects.create(project_key="SEC", code="400", user_message="stale",
                                             timestamp=timezone.now() - timedelta(days=31))
        self.run_task("dojo.pro.connectors.tasks.purge_jira_push_errors")
        self.assertTrue(JiraPushError.objects.filter(pk=stale.pk).exists())

    def test_connector_run_operation_and_due_dispatch_skip(self):
        connector = self.make_connector()
        op = UpstreamOperation.objects.create(connector=connector, operation=OperationType.SYNC,
                                              status=OperationStatus.QUEUED)
        self.run_task("dojo.pro.connectors.tasks.run_operation", op.id)
        op.refresh_from_db()
        self.assertEqual((OperationStatus.QUEUED, None), (op.status, op.start_time))
        UpstreamOperation.objects.filter(pk=op.pk).delete()
        self.run_task("dojo.pro.connectors.tasks.dispatch_due_connectors")
        self.assertFalse(UpstreamOperation.objects.filter(connector=connector).exists())

    def test_rules_run_and_schedule_tick_skip(self):
        rule = self.save(manual(products=[self.asset_a.id]), ("finding.set_status", {"status": "verified", "note": ""}))
        self.run_task("dojo.pro.rules.tasks.run_rule_task", rule.id)
        self.assertFalse(RuleRun.objects.filter(rule=rule).exists())
        self.run_task("dojo.pro.rules.tasks.schedule_tick")
        self.assertFalse(RuleRun.objects.filter(rule=rule).exists())

    def test_remediation_regroup_skips(self):
        self.run_task("dojo.pro.remediation.tasks.regroup_products", [self.asset_a.id])
        self.run_task("dojo.pro.remediation.tasks.regroup_all")
        self.assertFalse(RemediationAction.objects.exists())

    def test_prioritization_recalculation_skips(self):
        self.run_task("dojo.pro.prioritization.tasks.recalculate_findings", [self.finding.id])
        self.run_task("dojo.pro.prioritization.tasks.recalculate_all")
        self.assertFalse(FindingPriority.objects.filter(finding=self.finding).exists())

    def test_sensei_run_skips(self):
        run = SenseiRun.objects.create(kind=RunKind.TEST_CONNECTION, actor=self.admin)
        self.run_task("dojo.pro.sensei.tasks.test_connection", run.id)
        run.refresh_from_db()
        self.assertEqual((RunStatus.QUEUED, None), (run.status, run.started_at))

    def test_mcp_oauth_purge_skips(self):
        client = mcp_oauth_services.register_client(
            name="expired", redirect_uris=["http://127.0.0.1:33418/callback"], confidential=False,
            self_registered=True, registered_by=self.admin).client
        McpClient.objects.filter(pk=client.pk).update(created_at=timezone.now() - UNUSED_CLIENT_TTL - timedelta(days=1))
        self.run_task("dojo.pro.mcp_oauth.tasks.purge_expired_clients")
        self.assertTrue(McpClient.objects.filter(pk=client.pk).exists())

    def test_posture_ledger_snapshot_skips(self):
        self.run_task("dojo.pro.command_center.tasks.snapshot_posture_ledger")
        self.assertFalse(PostureLedgerDay.objects.exists())

    def test_diagnostics_purge_skips(self):
        old = DiagnosticEvent.objects.create(source="system", operation="old", status=Status.SUCCESS, summary="old")
        DiagnosticEvent.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=400))
        self.run_task("dojo.pro.diagnostics.tasks.purge_diagnostic_events")
        self.assertTrue(DiagnosticEvent.objects.filter(pk=old.pk).exists())
