"""Recalculation, hooks and tasks of the prioritization app (database)."""
import io
from unittest.mock import patch

from django.core.management import call_command
from django.db import connection
from django.db.models import ProtectedError
from django.test.utils import CaptureQueriesContext

from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.hooks import ImportEvent
from dojo.pro.prioritization import services, signals, tasks
from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.prioritization.models import FindingPriority, PrioritizationEngine, ProductPrioritization
from dojo.vulnerability.models import Vulnerability
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


class RecalculationTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.critical = cls.make_finding(cls.test_a, "Critical")
        cls.low = cls.make_finding(cls.test_a, "Low")
        cls.closed = cls.make_finding(cls.test_a, "High", active=False)
        cls.other = cls.make_finding(cls.test_b, "Medium")

    def test_scores_active_findings_only(self):
        self.assertFalse(services.risk_scoring_available())
        stats = services.recalculate_finding_ids([self.critical.id, self.low.id, self.closed.id, self.other.id])
        self.assertEqual(3, stats["scored"])
        self.assertTrue(services.risk_scoring_available())
        self.assertFalse(FindingPriority.objects.filter(finding=self.closed).exists())
        critical = FindingPriority.objects.get(finding=self.critical)
        # Asset A: very high criticality (+0.5) and internet accessible (+0.5) -> factor 2.0
        self.assertEqual(70.0, critical.priority)
        self.assertEqual(RiskBand.MEDIUM, critical.risk)
        self.assertEqual(16, critical.risk_score)
        self.assertEqual(self.default_engine.id, critical.engine_id)
        self.assertEqual(2.0, critical.factors["asset"]["factor"])
        self.assertEqual(RiskBand.LOW, FindingPriority.objects.get(finding=self.other).risk)

    def test_unchanged_results_are_not_rewritten(self):
        services.recalculate_finding_ids([self.critical.id])
        first = FindingPriority.objects.get(finding=self.critical).calculated_at
        stats = services.recalculate_finding_ids([self.critical.id])
        self.assertEqual(0, stats["changed"])
        self.assertEqual(first, FindingPriority.objects.get(finding=self.critical).calculated_at)

    def test_overridden_findings_are_skipped(self):
        services.set_override(self.low, priority=999.0, risk=RiskBand.URGENT, user=self.admin)
        stats = services.recalculate_finding_ids([self.low.id])
        self.assertEqual(1, stats["overridden"])
        row = FindingPriority.objects.get(finding=self.low)
        self.assertEqual((999.0, RiskBand.URGENT, True), (row.priority, row.risk, row.overridden))
        services.clear_override(self.low)
        row.refresh_from_db()
        self.assertFalse(row.overridden)
        self.assertEqual(RiskBand.LOW, row.risk)

    def test_asset_engine_assignment(self):
        strict = self.make_engine()
        ProductPrioritization.objects.create(product=self.asset_b, engine=strict)
        services.recalculate_finding_ids([self.other.id])
        row = FindingPriority.objects.get(finding=self.other)
        self.assertEqual(strict.id, row.engine_id)
        self.assertEqual(RiskBand.MEDIUM, row.risk)  # 15 > 10 (strict low) and <= 20
        strict.delete()  # assignments cascade: the asset falls back to Default
        self.assertFalse(ProductPrioritization.objects.filter(product=self.asset_b).exists())
        services.recalculate_product(self.asset_b.id)
        self.assertEqual(self.default_engine.id, FindingPriority.objects.get(finding=self.other).engine_id)

    def test_kev_finding_gets_actively_exploited_floor(self):
        kev = self.make_finding(self.test_b, "Low", known_exploited=True)
        services.recalculate_finding_ids([kev.id])
        row = FindingPriority.objects.get(finding=kev)
        self.assertEqual(RiskBand.NEEDS_ACTION, row.risk)
        self.assertEqual(self.default_engine.needs_action_risk_threshold, row.priority)

    def test_query_count_does_not_grow_with_findings(self):
        few = [self.make_finding(self.test_a, "High").id for _ in range(3)]
        many = [self.make_finding(self.test_b, "High").id for _ in range(15)]
        with CaptureQueriesContext(connection) as small:
            services.recalculate_finding_ids(few)
        with CaptureQueriesContext(connection) as large:
            services.recalculate_finding_ids(many)
        self.assertEqual(len(small), len(large))
        self.assertLessEqual(len(large), 8)

    def test_engine_task_clears_flag_and_records_event(self):
        PrioritizationEngine.objects.filter(id=self.default_engine.id).update(async_updating=True)
        stats = tasks.recalculate_engine(self.default_engine.id, trigger="ui")
        self.assertEqual(3, stats["scored"])
        engine = PrioritizationEngine.objects.get(id=self.default_engine.id)
        self.assertFalse(engine.async_updating)
        self.assertIsNotNone(engine.last_recalculated_at)
        event = DiagnosticEvent.objects.get(operation="recalculate")
        self.assertEqual(("system", "success", "ui"), (event.source, event.status, event.trigger))
        self.assertIn("3 findings scored", event.summary)

    def test_default_engine_is_protected(self):
        with self.assertRaises(ProtectedError):
            self.default_engine.delete()
        self.assertTrue(PrioritizationEngine.objects.filter(is_default=True).exists())

    def test_products_for_engine(self):
        strict = self.make_engine()
        ProductPrioritization.objects.create(product=self.asset_b, engine=strict)
        default_ids = set(services.products_for_engine(self.default_engine).values_list("id", flat=True))
        self.assertIn(self.asset_a.id, default_ids)
        self.assertNotIn(self.asset_b.id, default_ids)
        self.assertEqual([self.asset_b.id], list(services.products_for_engine(strict).values_list("product_id", flat=True)))

    def test_management_command_backfills(self):
        out = io.StringIO()
        call_command("pro_recalculate_priority", stdout=out)
        self.assertIn("Scored 3 active findings", out.getvalue())
        self.assertEqual(3, FindingPriority.objects.count())


class HooksTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding = cls.make_finding(cls.test_a, "High", cves=["CVE-2024-0001"])

    def event(self):
        return ImportEvent(test_id=self.test_a.id, product_id=self.asset_a.id, test_import_id=None, reimport=True,
                           user_id=self.admin.id, new_finding_ids=(self.finding.id,), closed_finding_ids=(99,),
                           reactivated_finding_ids=(7,), untouched_finding_ids=(8,))

    def test_post_import_handler_only_dispatches(self):
        with patch("dojo.pro.prioritization.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            signals.on_import(self.event())
        dispatch.assert_called_once()
        task, finding_ids = dispatch.call_args.args
        self.assertIs(tasks.process_import, task)
        self.assertEqual(sorted([7, 8, self.finding.id]), finding_ids)  # closed findings keep their frozen score
        self.assertFalse(FindingPriority.objects.exists())

    def test_process_import_projects_registry_and_scores(self):
        Vulnerability.objects.filter(vulnerability_id="CVE-2024-0001").update(
            epss_score=0.81, epss_percentile=0.99, known_exploited=True, kev_date="2024-08-27")
        tasks.process_import([self.finding.id])
        self.finding.refresh_from_db()
        self.assertEqual(0.81, self.finding.epss_score)
        self.assertTrue(self.finding.known_exploited)
        row = FindingPriority.objects.get(finding=self.finding)
        self.assertEqual(RiskBand.NEEDS_ACTION, row.risk)
        self.assertEqual("actively_exploited_floor", row.factors["adjustments"][0]["rule"])

    def test_finding_save_schedules_debounced_recalculation(self):
        with patch("dojo.pro.prioritization.tasks.schedule_product_recalculation") as schedule, \
                self.captureOnCommitCallbacks(execute=True):
            self.finding.title = "edited"
            self.finding.save_no_options()
        schedule.assert_called_with(self.asset_a.id)

    def test_debounce_queues_one_task_per_window(self):
        with patch("dojo.pro.prioritization.tasks.dojo_dispatch_task") as dispatch:
            tasks.schedule_product_recalculation(self.asset_a.id)
            tasks.schedule_product_recalculation(self.asset_a.id)
        self.assertEqual(1, dispatch.call_count)
        tasks.recalculate_product_task(self.asset_a.id)  # the task drops the marker
        with patch("dojo.pro.prioritization.tasks.dojo_dispatch_task") as dispatch:
            tasks.schedule_product_recalculation(self.asset_a.id)
        self.assertEqual(1, dispatch.call_count)

    def test_asset_attribute_change_schedules_recalculation(self):
        with patch("dojo.pro.prioritization.tasks.schedule_product_recalculation") as schedule, \
                self.captureOnCommitCallbacks(execute=True):
            self.asset_b.internet_accessible = True
            self.asset_b.save()
        schedule.assert_called_with(self.asset_b.id)
