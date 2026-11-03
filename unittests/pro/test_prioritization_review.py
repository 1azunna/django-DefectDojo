"""Adversarial review regressions: garbage scoring inputs, enrichment failure semantics, debounce, scoping."""
import json
import math
from unittest import TestCase
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone

from dojo.pro import hooks
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.prioritization import enrichment, services, tasks
from dojo.models import Product
from dojo.pro.prioritization.models import FindingEnrichmentSettings, FindingPriority, ProductPrioritization
from dojo.pro.prioritization.services import AssetInputs, FindingInputs, compute_priority
from dojo.vulnerability.models import Vulnerability
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_enrichment import epss_gz, fake_fetch, kev_json
from unittests.pro.test_prioritization_fixtures import ProWorldMixin
from unittests.pro.test_prioritization_scoring import make_engine


class NonFiniteEpssTest(TestCase):

    """A scanner can store EPSS as NaN/Infinity (the generic CSV parser does float("NaN")): that is no data."""

    def test_non_finite_epss_adds_nothing_and_factors_are_strict_json(self):
        baseline = compute_priority(FindingInputs(severity="High"), AssetInputs(), make_engine())
        for value in (math.nan, math.inf, -math.inf):
            result = compute_priority(FindingInputs(severity="High", epss_score=value), AssetInputs(), make_engine())
            self.assertEqual(baseline.priority, result.priority, value)
            self.assertEqual("none", result.factors["exploitability"]["source"], value)
            json.dumps(result.factors, allow_nan=False)  # Postgres jsonb rejects NaN / Infinity


class NonFiniteEpssRecalcTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.bad = cls.make_finding(cls.test_a, "High", title="nan epss", epss_score=math.nan)
        cls.good = cls.make_finding(cls.test_a, "Critical", title="fine")

    def test_one_garbage_finding_does_not_block_its_chunk(self):
        stats = services.recalculate_finding_ids([self.bad.id, self.good.id])
        self.assertEqual(2, stats["scored"])
        self.assertTrue(FindingPriority.objects.filter(finding=self.good).exists())
        self.assertEqual("none", FindingPriority.objects.get(finding=self.bad).factors["exploitability"]["source"])


@patch.object(enrichment, "MIN_EPSS_ROWS", 1)
@patch.object(enrichment, "MIN_KEV_ENTRIES", 1)
class SyncFailureSemanticsTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.listed = cls.make_finding(cls.test_a, "Low", cves=["CVE-2024-0001"])
        FindingEnrichmentSettings.objects.update_or_create(pk=1, defaults={"epss_lookup_enabled": True,
                                                                            "kev_lookup_enabled": True})

    def run_sync(self):
        with patch.object(enrichment, "download_bytes", side_effect=fake_fetch(epss=epss_gz(), kev=kev_json())):
            return tasks.sync_enrichment(trigger="ui")

    def test_unexpected_error_writes_nothing_is_recorded_and_next_sync_repairs(self):
        real = enrichment.project_to_findings
        calls = {"n": 0}

        def flaky(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                msg = "connection lost mid-projection"
                raise RuntimeError(msg)
            return real(*args, **kwargs)

        with patch.object(enrichment, "project_to_findings", side_effect=flaky):
            outcome = self.run_sync()
        # The EPSS step failed after its registry writes: they are rolled back, the failure is visible,
        # and the KEV source still ran.
        self.assertFalse(outcome["epss"]["ok"])
        self.assertTrue(outcome["kev"]["ok"])
        self.assertIsNone(Vulnerability.objects.get(vulnerability_id="CVE-2024-0001").epss_score)
        config = FindingEnrichmentSettings.objects.get(pk=1)
        self.assertEqual(("failed", "success"), (config.epss_last_status, config.kev_last_status))
        self.assertTrue(DiagnosticEvent.objects.filter(provider="EPSS", operation="sync", status="failed").exists())
        # The next sync sees the change again and projects it onto the finding.
        self.run_sync()
        self.listed.refresh_from_db()
        self.assertEqual(0.9432, self.listed.epss_score)

    def test_sync_skipped_while_one_runs_does_not_stay_queued(self):
        FindingEnrichmentSettings.objects.filter(pk=1).update(sync_queued_at=timezone.now())
        cache.add(tasks.SYNC_LOCK_KEY, value=True, timeout=60)  # another worker is syncing
        try:
            self.assertEqual({"skipped": "already running"}, tasks.sync_enrichment(trigger="ui"))
        finally:
            cache.delete(tasks.SYNC_LOCK_KEY)
        self.assertIsNone(FindingEnrichmentSettings.objects.get(pk=1).sync_queued_at)


class PartialKevVerdictTest(ProWorldMixin, DojoTestCase):

    """A KEV flag is only cleared when every CVE of the finding has a KEV verdict."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding = cls.make_finding(cls.test_a, "Medium", cves=["CVE-2024-0002", "CVE-2025-1111"],
                                       known_exploited=True, kev_date="2025-02-03")
        Vulnerability.objects.filter(vulnerability_id="CVE-2024-0002").update(known_exploited=False)
        # CVE-2025-1111 was never looked up (known_exploited stays NULL): it may be the one the scanner flagged.

    def test_unlooked_cve_keeps_the_scanner_kev_flag(self):
        enrichment.project_to_findings([self.finding.id])
        self.finding.refresh_from_db()
        self.assertTrue(self.finding.known_exploited)
        self.assertEqual("2025-02-03", self.finding.kev_date.isoformat())

    def test_all_cves_looked_up_and_unlisted_clears_it(self):
        Vulnerability.objects.filter(vulnerability_id="CVE-2025-1111").update(known_exploited=False)
        enrichment.project_to_findings([self.finding.id])
        self.finding.refresh_from_db()
        self.assertFalse(self.finding.known_exploited)


class DebounceAcrossProcessesTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        tasks._recently_scheduled.clear()
        cache.delete(tasks._product_key(self.asset_a.id))

    def test_save_after_another_process_ran_the_task_is_not_lost(self):
        key = tasks._product_key(self.asset_a.id)
        cache.add(key, value=True, timeout=30)  # another web process queued the asset's recalculation
        with patch("dojo.pro.prioritization.tasks.dojo_dispatch_task") as dispatch:
            tasks.schedule_product_recalculation(self.asset_a.id)  # covered by the other process' task
        dispatch.assert_not_called()
        cache.delete(key)  # the worker ran that task (it clears the shared marker, not this process' memo)
        with patch("dojo.pro.prioritization.tasks.dojo_dispatch_task") as dispatch:
            tasks.schedule_product_recalculation(self.asset_a.id)  # a later edit must queue a new run
        dispatch.assert_called_once()


class EngineCountsScopingTest(ProWorldMixin, DojoTestCase):

    """A non-staff user granted the engine permission sees asset/finding counts of their own assets only."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.strict = cls.make_engine()
        ProductPrioritization.objects.create(product=cls.asset_b, engine=cls.strict)
        cls.b_finding = cls.make_finding(cls.test_b, "High")
        services.recalculate_finding_ids([cls.b_finding.id])
        for codename in ("view_prioritizationengine", "delete_prioritizationengine"):
            cls.reader.user_permissions.add(Permission.objects.get(codename=codename,
                                                                   content_type__app_label="pro_prioritization"))

    def test_list_and_delete_page_counts_are_authorized(self):
        self.client.force_login(self.reader)  # reader sees asset A only; asset B uses the Strict engine
        response = self.client.get(reverse("pro_prioritization_engines"))
        self.assertEqual(200, response.status_code)
        counts = {e.name: e.asset_count for e in response.context["page"]}
        self.assertEqual({"Default": 1, "Strict": 0}, counts)
        response = self.client.get(reverse("pro_prioritization_engine_delete", args=[self.strict.id]))
        self.assertEqual(200, response.status_code)
        self.assertEqual((0, 0), (response.context["asset_count"], response.context["scored_count"]))


class PreviewRobustnessTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_non_object_json_is_a_400_not_a_500(self):
        self.client.force_login(self.admin)
        for body in ("[]", '"x"', "3", "null"):
            response = self.client.post(reverse("pro_prioritization_engine_preview"), body,
                                        content_type="application/json")
            self.assertEqual(400, response.status_code, body)


@patch.object(enrichment, "MIN_EPSS_ROWS", 1)
@patch.object(enrichment, "MIN_KEV_ENTRIES", 1)
class RiskRecalculatedHookTest(ProWorldMixin, DojoTestCase):

    """RM8/RM9: the risk-recalculated hook fires after the write, once, for the assets whose risk inputs changed."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.epss_finding = cls.make_finding(cls.test_a, "Low", title="EPSS only", cves=["CVE-2024-0002"])
        cls.kev_finding = cls.make_finding(cls.test_b, "Low", title="KEV only", cves=["CVE-2023-9999"])

    def setUp(self):
        super().setUp()
        self.hook_calls = []

        def handler(product_ids):
            self.hook_calls.append(sorted(product_ids))

        hooks.register_risk_recalculated(handler)
        self.addCleanup(hooks._risk_recalculated_handlers.remove, handler)

    def enable(self, *, epss, kev):
        FindingEnrichmentSettings.objects.update_or_create(pk=1, defaults={"epss_lookup_enabled": epss,
                                                                            "kev_lookup_enabled": kev})

    def test_rm8_engine_recalculation_fires_only_for_changed_assets(self):
        with self.captureOnCommitCallbacks(execute=True):
            tasks.recalculate_engine(self.default_engine.id)
        self.assertEqual(1, len(self.hook_calls))
        self.assertIn(self.asset_a.id, self.hook_calls[0])
        with self.captureOnCommitCallbacks(execute=True):
            tasks.recalculate_engine(self.default_engine.id)
        self.assertEqual(1, len(self.hook_calls))

    def test_rm8_epss_and_kev_changes_fire_one_call_for_both_assets(self):
        self.enable(epss=True, kev=True)
        with patch.object(enrichment, "download_bytes", side_effect=fake_fetch(epss=epss_gz(), kev=kev_json())), \
                self.captureOnCommitCallbacks(execute=True):
            outcome = tasks.sync_enrichment(trigger="ui")
        self.assertTrue(outcome["epss"]["ok"] and outcome["kev"]["ok"])
        self.assertEqual([sorted([self.asset_a.id, self.asset_b.id])], self.hook_calls)

    def test_rm8_kev_change_on_an_overridden_finding_fires(self):
        services.set_override(self.kev_finding, priority=1.0, risk=None, user=self.admin)
        self.enable(epss=False, kev=True)
        with patch.object(enrichment, "download_bytes", side_effect=fake_fetch(kev=kev_json())), \
                self.captureOnCommitCallbacks(execute=True):
            tasks.sync_enrichment(trigger="ui")
        self.kev_finding.refresh_from_db()
        self.assertTrue(self.kev_finding.known_exploited)
        self.assertEqual([[self.asset_b.id]], self.hook_calls)

    def test_rm8_kev_failure_after_a_committed_batch_fires(self):
        self.enable(epss=False, kev=True)
        vuln = Vulnerability.objects.get(vulnerability_id="CVE-2023-9999")

        def kev_fails_after_one_batch(url, registry, on_batch):
            vuln.known_exploited = True
            vuln.save()
            on_batch([vuln.id])
            msg = "KEV feed broke after one batch"
            raise RuntimeError(msg)

        with patch.object(enrichment, "sync_kev", side_effect=kev_fails_after_one_batch), \
                self.captureOnCommitCallbacks(execute=True):
            outcome = tasks.sync_enrichment(trigger="ui")
        self.assertFalse(outcome["kev"]["ok"])
        self.assertEqual([[self.asset_b.id]], self.hook_calls)

    def test_rm9_asset_criticality_edit_fires_for_the_asset(self):
        services.recalculate_product(self.asset_a.id)
        cache.delete(f"pro_prio_asset_sig:{self.asset_a.id}")
        cache.delete(tasks._product_key(self.asset_a.id))
        tasks._recently_scheduled.pop(self.asset_a.id, None)
        product = Product.objects.get(id=self.asset_a.id)
        product.business_criticality = "low"
        with patch("dojo.pro.prioritization.tasks.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            product.save()
        queued = [c for c in dispatch.call_args_list if c.args[0] is tasks.recalculate_product_task]
        self.assertEqual([(tasks.recalculate_product_task, self.asset_a.id)], [c.args for c in queued])
        self.assertEqual([], self.hook_calls)
        with self.captureOnCommitCallbacks(execute=True):
            tasks.recalculate_product_task(self.asset_a.id)
        self.assertEqual([[self.asset_a.id]], self.hook_calls)

    def test_rm9_engine_delete_fires_for_the_reassigned_asset(self):
        strict = self.make_engine("RM9 Strict", low_risk_threshold=0.1, medium_risk_threshold=0.2,
                                  needs_action_risk_threshold=0.3, urgent_risk_threshold=0.4)
        ProductPrioritization.objects.create(product=self.asset_b, engine=strict)
        services.recalculate_product(self.asset_b.id)
        self.client.force_login(self.admin)
        with patch("dojo.pro.prioritization.ui.views.dojo_dispatch_task") as dispatch:
            response = self.client.post(reverse("pro_prioritization_engine_delete", args=[strict.id]))
        self.assertEqual(302, response.status_code)
        self.assertEqual([(tasks.recalculate_products_task, [self.asset_b.id])],
                         [c.args for c in dispatch.call_args_list])
        with self.captureOnCommitCallbacks(execute=True):
            tasks.recalculate_products_task([self.asset_b.id])
        self.assertEqual([[self.asset_b.id]], self.hook_calls)

    def test_rm9_set_and_clear_override_each_fire_for_the_findings_asset(self):
        services.recalculate_finding_ids([self.epss_finding.id])
        with self.captureOnCommitCallbacks(execute=True):
            services.set_override(self.epss_finding, priority=5.0, risk=None, user=self.admin)
        self.assertEqual([[self.asset_a.id]], self.hook_calls)
        with self.captureOnCommitCallbacks(execute=True):
            services.clear_override(self.epss_finding)
        self.assertEqual([[self.asset_a.id], [self.asset_a.id]], self.hook_calls)
