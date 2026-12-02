"""Prioritization pages: render with data, authorization denial, GET without writes, POST behaviour."""
import json
from unittest.mock import patch

from django.urls import reverse

from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.prioritization import services
from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.prioritization.models import (
    FindingEnrichmentSettings,
    FindingPriority,
    PrioritizationEngine,
    ProductPrioritization,
)
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

DISPATCH = "dojo.pro.prioritization.ui.views.dojo_dispatch_task"


def assert_denied(test, response):
    """OSS renders PermissionDenied with the 403 page and status 400 (dojo.views.custom_unauthorized_view)."""
    test.assertIn(response.status_code, (400, 403))
    test.assertTemplateUsed(response, "403.html")


def table_counts():
    return (PrioritizationEngine.objects.count(), FindingPriority.objects.count(),
            ProductPrioritization.objects.count(), DiagnosticEvent.objects.count(),
            FindingEnrichmentSettings.objects.filter(epss_lookup_enabled=True).count())


class EnginePagesTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.critical = cls.make_finding(cls.test_a, "Critical")
        cls.kev = cls.make_finding(cls.test_a, "Low", known_exploited=True, kev_date="2024-08-27")
        cls.strict = cls.make_engine("FedRAMP-ish", product_revenue_ratio_scalar=0.0)
        ProductPrioritization.objects.create(product=cls.asset_b, engine=cls.strict)
        services.recalculate_finding_ids([cls.critical.id, cls.kev.id])

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def test_list_renders_engines_with_asset_counts(self):
        before = table_counts()
        response = self.client.get(reverse("pro_prioritization_engines"))
        self.assertEqual(200, response.status_code)
        engines = {e.name: e.asset_count for e in response.context["page"]}
        self.assertEqual(1, engines["FedRAMP-ish"])
        self.assertEqual(1, engines["Default"])  # asset A has no assignment
        self.assertContains(response, "New Prioritization Engine")
        self.assertEqual(before, table_counts())

    def test_list_search_and_sort(self):
        response = self.client.get(reverse("pro_prioritization_engines"), {"q": "fedramp", "o": "-urgent"})
        self.assertEqual(["FedRAMP-ish"], [e.name for e in response.context["page"]])

    def test_view_renders_cards_and_excluded_scalar(self):
        before = table_counts()
        response = self.client.get(reverse("pro_prioritization_engine", args=[self.strict.id]))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "0.00x (excluded)")
        self.assertContains(response, "Reachability Risk Rules")
        self.assertContains(response, "How Priority is Calculated")
        self.assertEqual(before, table_counts())
        default = self.client.get(reverse("pro_prioritization_engine", args=[self.default_engine.id]))
        counts = dict(default.context["band_counts"])
        self.assertEqual(1, counts[RiskBand.NEEDS_ACTION])
        self.assertEqual(1, counts[RiskBand.MEDIUM])

    def test_add_and_edit_forms_render(self):
        before = table_counts()
        self.assertEqual(200, self.client.get(reverse("pro_prioritization_engine_add")).status_code)
        response = self.client.get(reverse("pro_prioritization_engine_edit", args=[self.strict.id]))
        self.assertContains(response, 'Edit "FedRAMP-ish" Prioritization Engine')
        self.assertEqual(before, table_counts())

    def engine_post(self, **overrides):
        data = dict.fromkeys(services.scalar_values(self.default_engine), 1.0)
        data.update(name="New One", description="", low_risk_threshold=10, medium_risk_threshold=20,
                    needs_action_risk_threshold=30, urgent_risk_threshold=40,
                    actively_exploited_risk_floor="Urgent", reachable_risk_floor="", unreachable_risk_ceiling="")
        data.update(overrides)
        return data

    def test_add_creates_engine_and_queues_recalculation(self):
        with patch(DISPATCH) as dispatch:
            response = self.client.post(reverse("pro_prioritization_engine_add"), self.engine_post())
        engine = PrioritizationEngine.objects.get(name="New One")
        self.assertRedirects(response, reverse("pro_prioritization_engine", args=[engine.id]),
                             fetch_redirect_response=False)
        self.assertEqual(RiskBand.URGENT, engine.actively_exploited_risk_floor)
        self.assertIsNone(engine.reachable_risk_floor)
        dispatch.assert_called_once()
        self.assertTrue(PrioritizationEngine.objects.get(id=engine.id).async_updating)

    def test_thresholds_must_increase(self):
        with patch(DISPATCH) as dispatch:
            response = self.client.post(reverse("pro_prioritization_engine_add"),
                                        self.engine_post(medium_risk_threshold=5))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "strictly increasing")
        self.assertFalse(PrioritizationEngine.objects.filter(name="New One").exists())
        dispatch.assert_not_called()

    def test_scalar_out_of_range_rejected(self):
        response = self.client.post(reverse("pro_prioritization_engine_add"),
                                    self.engine_post(finding_severity_scalar=5))
        self.assertEqual(200, response.status_code)
        self.assertFalse(PrioritizationEngine.objects.filter(name="New One").exists())

    def test_edit_without_scoring_change_does_not_recalculate(self):
        data = self.engine_post(name=self.strict.name, description="renamed only", low_risk_threshold=10,
                                medium_risk_threshold=20, needs_action_risk_threshold=30, urgent_risk_threshold=40,
                                actively_exploited_risk_floor="Needs Action", product_revenue_ratio_scalar=0.0)
        with patch(DISPATCH) as dispatch:
            self.client.post(reverse("pro_prioritization_engine_edit", args=[self.strict.id]), data)
        dispatch.assert_not_called()
        data["low_risk_threshold"] = 12
        with patch(DISPATCH) as dispatch:
            self.client.post(reverse("pro_prioritization_engine_edit", args=[self.strict.id]), data)
        dispatch.assert_called_once()

    def test_preview_is_compute_only(self):
        before = table_counts()
        payload = services.scalar_values(self.default_engine)
        response = self.client.post(reverse("pro_prioritization_engine_preview"), json.dumps(payload),
                                    content_type="application/json")
        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertEqual({"critical", "high", "medium", "low", "info", "risk_thresholds"}, set(body))
        self.assertEqual(440.0, body["risk_thresholds"]["urgent_risk_threshold"])
        self.assertEqual(before, table_counts())
        bad = self.client.post(reverse("pro_prioritization_engine_preview"),
                               json.dumps({**payload, "finding_severity_scalar": 9}), content_type="application/json")
        self.assertEqual(400, bad.status_code)
        self.assertEqual(405, self.client.get(reverse("pro_prioritization_engine_preview")).status_code)

    def test_recalculate_is_post_only_and_queues(self):
        url = reverse("pro_prioritization_engine_recalculate", args=[self.default_engine.id])
        self.assertEqual(405, self.client.get(url).status_code)
        with patch(DISPATCH) as dispatch:
            response = self.client.post(url, {"next": "https://evil.example/"})
        self.assertRedirects(response, reverse("pro_prioritization_engine", args=[self.default_engine.id]),
                             fetch_redirect_response=False)
        dispatch.assert_called_once()
        self.assertTrue(PrioritizationEngine.objects.get(id=self.default_engine.id).async_updating)

    def test_default_engine_cannot_be_deleted(self):
        url = reverse("pro_prioritization_engine_delete", args=[self.default_engine.id])
        self.client.post(url)
        self.assertTrue(PrioritizationEngine.objects.filter(id=self.default_engine.id).exists())

    def test_delete_moves_assets_back_to_default(self):
        url = reverse("pro_prioritization_engine_delete", args=[self.strict.id])
        before = table_counts()
        confirm = self.client.get(url)
        self.assertContains(confirm, "1 asset uses this engine")
        self.assertEqual(before, table_counts())
        with patch(DISPATCH) as dispatch:
            self.client.post(url)
        self.assertFalse(PrioritizationEngine.objects.filter(id=self.strict.id).exists())
        self.assertEqual(self.default_engine, services.engine_for_product(self.asset_b))
        dispatch.assert_called_once()

    def test_non_configuration_users_are_denied(self):
        self.client.force_login(self.reader)
        urls = [reverse("pro_prioritization_engines"), reverse("pro_prioritization_engine_add"),
                reverse("pro_prioritization_engine", args=[self.strict.id]),
                reverse("pro_prioritization_engine_edit", args=[self.strict.id]),
                reverse("pro_prioritization_engine_delete", args=[self.strict.id])]
        for url in urls:
            with self.subTest(url=url):
                assert_denied(self, self.client.get(url))
        with patch(DISPATCH) as dispatch:
            assert_denied(self, self.client.post(reverse("pro_prioritization_engine_recalculate",
                                                         args=[self.strict.id])))
            assert_denied(self, self.client.post(reverse("pro_prioritization_engine_delete", args=[self.strict.id])))
            assert_denied(self, self.client.post(reverse("pro_prioritization_engine_preview"), "{}",
                                                 content_type="application/json"))
        dispatch.assert_not_called()
        self.assertTrue(PrioritizationEngine.objects.filter(id=self.strict.id).exists())


class AssetAndFindingPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding = cls.make_finding(cls.test_a, "Critical", cves=["CVE-2024-0001"], epss_score=0.42,
                                       epss_percentile=0.97)
        cls.other = cls.make_finding(cls.test_b, "Low")
        cls.strict = cls.make_engine()
        services.recalculate_finding_ids([cls.finding.id, cls.other.id])

    def test_asset_engine_change_requires_edit_permission(self):
        url = reverse("pro_prioritization_asset_engine", args=[self.asset_b.id])
        self.client.force_login(self.reader)  # reader is authorized on asset A only
        assert_denied(self, self.client.get(url))
        assert_denied(self, self.client.post(url, {"engine": self.strict.id}))
        self.assertFalse(ProductPrioritization.objects.exists())

    def test_asset_engine_change(self):
        url = reverse("pro_prioritization_asset_engine", args=[self.asset_a.id])
        self.client.force_login(self.reader)
        self.assertEqual(200, self.client.get(url).status_code)
        with patch(DISPATCH) as dispatch:
            response = self.client.post(url, {"engine": self.strict.id})
        self.assertRedirects(response, reverse("view_product", args=[self.asset_a.id]), fetch_redirect_response=False)
        self.assertEqual(self.strict, services.engine_for_product(self.asset_a))
        dispatch.assert_called_once()
        with patch(DISPATCH):
            self.client.post(url, {"engine": self.default_engine.id})
        self.assertFalse(ProductPrioritization.objects.filter(product=self.asset_a).exists())

    def test_override_requires_finding_edit(self):
        url = reverse("pro_prioritization_finding_override", args=[self.other.id])
        self.client.force_login(self.reader)
        assert_denied(self, self.client.post(url, {"overridden": "on", "priority": "999"}))
        self.assertFalse(FindingPriority.objects.get(finding=self.other).overridden)

    def test_override_and_clear(self):
        url = reverse("pro_prioritization_finding_override", args=[self.finding.id])
        self.client.force_login(self.reader)
        self.assertEqual(200, self.client.get(url).status_code)
        self.client.post(url, {"overridden": "on", "priority": "500", "risk": ""})
        row = FindingPriority.objects.get(finding=self.finding)
        self.assertEqual((500.0, RiskBand.URGENT, 100, True), (row.priority, row.risk, row.risk_score, row.overridden))
        self.client.post(url, {"priority": ""})
        row.refresh_from_db()
        self.assertFalse(row.overridden)
        self.assertNotEqual(500.0, row.priority)

    def test_finding_detail_shows_risk_and_threat_intel(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("view_finding", args=[self.finding.id]))
        self.assertContains(response, "Risk and Priority")
        self.assertContains(response, "Why this priority")
        self.assertContains(response, "EPSS probability 42.00%")
        self.assertContains(response, "Values reported by the scanner")

    def test_finding_list_risk_column_filter_and_order(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("open_findings"), {"risk": "Medium", "o": "-priority"})
        self.assertEqual(200, response.status_code)
        ids = [f.id for f in response.context["findings"]]
        self.assertEqual([self.finding.id], ids)
        self.assertContains(response, "data-pro-risk")

    def test_finding_list_risk_is_one_query_per_page(self):
        self.client.force_login(self.admin)
        url = reverse("open_findings")
        self.client.get(url)  # warm caches
        from django.db import connection  # noqa: PLC0415
        from django.test.utils import CaptureQueriesContext  # noqa: PLC0415

        with CaptureQueriesContext(connection) as before:
            self.client.get(url)
        for _ in range(4):
            extra = self.make_finding(self.test_b, "High")
            services.recalculate_finding_ids([extra.id])
        with CaptureQueriesContext(connection) as after:
            self.client.get(url)
        risk_queries = [q for q in after.captured_queries if "pro_prioritization_findingpriority" in q["sql"]]
        self.assertEqual(1, len(risk_queries))
        self.assertGreaterEqual(len(before), 1)

    def test_asset_view_shows_engine_row(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("view_product", args=[self.asset_a.id]))
        self.assertContains(response, "Prioritization Engine")
        self.assertContains(response, reverse("pro_prioritization_asset_engine", args=[self.asset_a.id]))


class EnrichmentSettingsPageTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_superuser_only(self):
        url = reverse("pro_finding_enrichment")
        for user in (self.reader, self.staff):
            self.client.force_login(user)
            assert_denied(self, self.client.get(url))
            assert_denied(self, self.client.post(url, {"epss_lookup_enabled": "on"}))
            assert_denied(self, self.client.post(reverse("pro_finding_enrichment_sync")))
        self.assertFalse(FindingEnrichmentSettings.load().epss_lookup_enabled)

    def test_get_renders_never_synced_without_writes(self):
        self.client.force_login(self.admin)
        before = table_counts()
        response = self.client.get(reverse("pro_finding_enrichment"))
        self.assertContains(response, "Never synced")
        self.assertContains(response, "EPSS Lookup Enabled")
        self.assertEqual(before, table_counts())

    def test_save_requires_https(self):
        self.client.force_login(self.admin)
        data = {"epss_lookup_enabled": "on", "epss_url": "http://example.com/epss.csv.gz",
                "kev_url": "https://example.com/kev.json", "action": "save"}
        response = self.client.post(reverse("pro_finding_enrichment"), data)
        self.assertContains(response, "https://")
        self.assertFalse(FindingEnrichmentSettings.load().epss_lookup_enabled)
        data["epss_url"] = "https://example.com/epss.csv.gz"
        self.client.post(reverse("pro_finding_enrichment"), data)
        config = FindingEnrichmentSettings.load()
        self.assertEqual((True, "https://example.com/epss.csv.gz"), (config.epss_lookup_enabled, config.epss_url))

    def test_test_configuration_probes_without_saving(self):
        self.client.force_login(self.admin)
        data = {"kev_lookup_enabled": "on", "epss_url": "https://example.com/e.csv.gz",
                "kev_url": "https://example.com/k.json", "action": "test"}
        probe = {"ok": True, "status": 200, "bytes": 1024, "detail": ""}
        with patch("dojo.pro.prioritization.enrichment.probe", return_value=probe) as probed:
            response = self.client.post(reverse("pro_finding_enrichment"), data)
        self.assertEqual(2, probed.call_count)
        self.assertContains(response, "reachable (HTTP 200)")
        self.assertFalse(FindingEnrichmentSettings.load().kev_lookup_enabled)
        self.assertEqual(2, DiagnosticEvent.objects.filter(operation="test_configuration").count())

    def test_sync_now_queues_only_when_enabled(self):
        self.client.force_login(self.admin)
        with patch(DISPATCH) as dispatch:
            self.client.post(reverse("pro_finding_enrichment_sync"))
        dispatch.assert_not_called()
        FindingEnrichmentSettings.objects.filter(pk=1).update(kev_lookup_enabled=True)
        with patch(DISPATCH) as dispatch:
            response = self.client.post(reverse("pro_finding_enrichment_sync"))
        self.assertRedirects(response, reverse("pro_finding_enrichment"), fetch_redirect_response=False)
        dispatch.assert_called_once()
        self.assertIsNotNone(FindingEnrichmentSettings.load().sync_queued_at)
        self.assertEqual(405, self.client.get(reverse("pro_finding_enrichment_sync")).status_code)
