"""Risk-based SLAs and Criticality to SLA (pro_prioritization): the SLA hook, rewrites, the switch, pages, mappings."""
import re
from datetime import UTC, date, datetime, timedelta
from unittest.mock import patch

from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter
from dojo.models import Development_Environment, Engagement, Finding, FindingEvent, Product, SLA_Configuration
from dojo.pro.prioritization import services, sla, tasks
from dojo.pro.prioritization.constants import RiskBand, SLAConfigurationType
from dojo.pro.prioritization.models import (
    CriticalitySLAMapping,
    FindingPriority,
    RiskSLAConfiguration,
    RiskSLASettings,
)
from dojo.vulnerability.models import FindingVulnerabilityReference, Vulnerability
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
START = date(2026, 1, 1)
RISK_DAYS = {RiskBand.URGENT: 5, RiskBand.NEEDS_ACTION: 20, RiskBand.MEDIUM: 60, RiskBand.LOW: 100}
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
BANDIT = "Bandit Scan"
CHECKMARX_ONE = "Checkmarx One Scan"
SLA_LOGGER = "dojo.pro.prioritization.sla"


def oss_period(finding):
    """What DefectDojo computes without the Pro hook."""
    with override_settings(FINDING_SLA_PERIOD_METHOD=None):
        return finding.get_sla_period()


def oss_deadline(finding):
    days, enforce = oss_period(finding)
    return START + timedelta(days=days) if days is not None and enforce else None


class RiskSLAWorld(PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.environment, _ = Development_Environment.objects.get_or_create(name="Development")
        cls.default_sla = SLA_Configuration.objects.get(id=sla.default_sla_configuration_id())
        cls.risk_sla = SLA_Configuration.objects.create(name="Risk SLA", description="risk", critical=7, high=30,
                                                        medium=90, low=120)
        cls.severity_sla = SLA_Configuration.objects.create(name="Severity SLA", critical=3, high=14, medium=45,
                                                            low=200, enforce_low=False)
        RiskSLAConfiguration.objects.create(
            sla_configuration=cls.risk_sla, configuration_type=SLAConfigurationType.RISK,
            urgent_risk=RISK_DAYS[RiskBand.URGENT], needs_action_risk=RISK_DAYS[RiskBand.NEEDS_ACTION],
            medium_risk=RISK_DAYS[RiskBand.MEDIUM], low_risk=RISK_DAYS[RiskBand.LOW])
        RiskSLAConfiguration.objects.create(sla_configuration=cls.severity_sla,
                                            configuration_type=SLAConfigurationType.SEVERITY)
        Product.objects.filter(id=cls.asset_a.id).update(sla_configuration=cls.risk_sla)
        Product.objects.filter(id=cls.asset_b.id).update(sla_configuration=cls.severity_sla)
        cls.asset_a.refresh_from_db()
        cls.asset_b.refresh_from_db()

    def setUp(self):
        super().setUp()
        sla.store_state(sla.OFF_STATE)
        sla._import_memo.clear()
        sla._failed_ids.clear()
        # Whatever a test switches on, the next test starts from the database's state: off.
        self.addCleanup(sla.store_state, sla.OFF_STATE)
        self.addCleanup(sla._import_memo.clear)

    def switch(self, *, on):
        """Turn the setting on or off as the page does; returns the recompute calls it queued."""
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            sla.set_enabled(self.admin, value=on)
        return list(dispatch.call_args_list)

    def finding(self, test=None, severity="High", **fields):
        fields.setdefault("sla_start_date", START)
        return self.make_finding(test or self.test_a, severity, **fields)

    @staticmethod
    def band(finding, risk):
        FindingPriority.objects.update_or_create(finding=finding, defaults={
            "priority": 1.0, "risk": risk, "risk_score": 1, "calculated_at": timezone.now()})

    @staticmethod
    def saved_deadline(finding):
        finding = Finding.objects.get(id=finding.id)
        finding.save_no_options()
        finding.refresh_from_db()
        return finding.sla_expiration_date


class RiskSLAHookTest(PinnedRulesListenerMixin, RiskSLAWorld):
    def test_severity_type_matches_oss(self):
        cases = []
        for severity in SEVERITIES:
            cases += [self.finding(self.test_a, severity, title=f"A {severity}"),
                      self.finding(self.test_b, severity, title=f"B {severity}")]
            self.band(cases[-2], RiskBand.URGENT)
        engagement = Engagement.objects.create(name="Default SLA", product=self.make_default_asset(),
                                               target_start=timezone.now(), target_end=timezone.now())
        test = self.make_test(engagement.product)
        cases += [self.finding(test, severity, title=f"D {severity}") for severity in SEVERITIES]
        # Off: even a Risk-type configuration computes exactly OSS's dates (the published state holds its Risk fields).
        self.assertEqual(sla.OFF_STATE, sla.state())
        sla.publish_state()
        self.assertFalse(sla.state()["enabled"])
        self.assertTrue(sla.state()["configs"][self.risk_sla.id]["risk"])
        for finding in cases:
            self.assertEqual(oss_period(finding), finding.get_sla_period(), finding.title)
            self.assertEqual(oss_deadline(finding), self.saved_deadline(finding), finding.title)
        # On: Severity-type and unconfigured SLA configurations still compute exactly OSS's dates.
        self.switch(on=True)
        for finding in cases:
            if finding.test_id == self.test_a.id:
                continue
            self.assertEqual(oss_period(finding), finding.get_sla_period(), finding.title)
            self.assertEqual(oss_deadline(finding), self.saved_deadline(finding), finding.title)

    def make_default_asset(self):
        return Product.objects.create(name="Default SLA asset", prod_type=self.prod_type, description="d")

    def test_risk_type_uses_band_days(self):
        self.switch(on=True)
        for band, days in RISK_DAYS.items():
            finding = self.finding(title=f"Band {band}")
            self.band(finding, band)
            self.assertEqual(START + timedelta(days=days), self.saved_deadline(finding), band)
            self.assertEqual(START, Finding.objects.get(id=finding.id).sla_start_date)

    def test_unscored_falls_back_to_severity_days(self):
        self.switch(on=True)
        finding = self.finding(severity="Medium")
        self.assertFalse(FindingPriority.objects.filter(finding=finding).exists())
        self.assertEqual(START + timedelta(days=90), self.saved_deadline(finding))

    def test_unenforced_band_has_no_deadline(self):
        RiskSLAConfiguration.objects.filter(sla_configuration=self.risk_sla).update(enforce_medium_risk=False)
        self.switch(on=True)
        finding = self.finding(severity="Critical")
        self.band(finding, RiskBand.MEDIUM)
        self.assertIsNone(self.saved_deadline(finding))
        self.band(finding, RiskBand.LOW)
        self.assertEqual(START + timedelta(days=RISK_DAYS[RiskBand.LOW]), self.saved_deadline(finding))

    def test_kev_cap(self):
        RiskSLAConfiguration.objects.filter(sla_configuration=self.risk_sla).update(cap_by_kev_due_date=True)
        self.switch(on=True)
        soon = self.finding(title="KEV soon", cves=("CVE-2026-0001", "CVE-2026-0002"), known_exploited=True)
        Vulnerability.objects.filter(vulnerability_id="CVE-2026-0001").update(kev_due_date=START + timedelta(days=12))
        Vulnerability.objects.filter(vulnerability_id="CVE-2026-0002").update(kev_due_date=START + timedelta(days=3))
        self.band(soon, RiskBand.MEDIUM)
        self.assertEqual(START + timedelta(days=3), self.saved_deadline(soon), "the earliest KEV due date")
        late = self.finding(title="KEV late", cves=("CVE-2026-0003",), known_exploited=True)
        Vulnerability.objects.filter(vulnerability_id="CVE-2026-0003").update(kev_due_date=START + timedelta(days=400))
        self.band(late, RiskBand.MEDIUM)
        self.assertEqual(START + timedelta(days=RISK_DAYS[RiskBand.MEDIUM]), self.saved_deadline(late))
        # The cap applies to a Severity-type configuration too, and only to KEV-listed findings.
        RiskSLAConfiguration.objects.filter(sla_configuration=self.severity_sla).update(cap_by_kev_due_date=True)
        sla.publish_state()
        on_b = self.finding(self.test_b, "High", title="KEV on B", cves=("CVE-2026-0002",), known_exploited=True)
        self.assertEqual(START + timedelta(days=3), self.saved_deadline(on_b))
        plain = self.finding(self.test_b, "High", title="Not KEV", cves=("CVE-2026-0002",))
        self.assertEqual(START + timedelta(days=14), self.saved_deadline(plain))

    def test_hook_reads_nothing_from_the_database_while_off(self):
        finding = Finding.objects.select_related("test__engagement__product__sla_configuration").get(
            id=self.finding().id)
        with self.assertNumQueries(0):
            self.assertEqual(oss_period(finding), sla.finding_sla_period(finding))
        sla._memo["state"] = None
        with self.assertNumQueries(0):  # a process whose memo expired reads the published state from the cache
            sla.finding_sla_period(finding)


class RiskSLARewriteTest(PinnedRulesListenerMixin, RiskSLAWorld):
    def test_band_change_rewrites_deadline_without_restart(self):
        self.switch(on=True)
        finding = self.finding(severity="High", cves=("CVE-2026-0101",))
        services.recalculate_finding_ids([finding.id])
        self.assertEqual(RiskBand.MEDIUM, FindingPriority.objects.get(finding=finding).risk)
        finding.refresh_from_db()
        self.assertEqual(START + timedelta(days=RISK_DAYS[RiskBand.MEDIUM]), finding.sla_expiration_date)
        # A KEV listing raises the band to Needs Action (the engine's floor): the deadline moves, the clock does not.
        Finding.objects.filter(id=finding.id).update(known_exploited=True)
        services.recalculate_finding_ids([finding.id])
        finding.refresh_from_db()
        self.assertEqual(RiskBand.NEEDS_ACTION, FindingPriority.objects.get(finding=finding).risk)
        self.assertEqual(START + timedelta(days=RISK_DAYS[RiskBand.NEEDS_ACTION]), finding.sla_expiration_date)
        self.assertEqual(START, finding.sla_start_date)
        audited = FindingEvent.objects.filter(pgh_obj_id=finding.id, pgh_context__metadata__source=sla.AUDIT_SOURCE)
        # pghistory's context is transaction-local: inside this test's transaction the next statement inherits it, so
        # compare the distinct audited values (a Celery task runs each statement in its own transaction).
        self.assertEqual({(START + timedelta(days=RISK_DAYS[RiskBand.MEDIUM]), "rescored"),
                          (START + timedelta(days=RISK_DAYS[RiskBand.NEEDS_ACTION]), "rescored")},
                         set(audited.values_list("sla_expiration_date", "pgh_context__metadata__reason")))

    def test_turning_off_restores_oss_dates_and_stops_rewrites(self):
        calls = self.switch(on=True)
        self.assertEqual([((tasks.recompute_sla_dates, [self.risk_sla.id]),
                           {"reason": "risk-based SLAs turned on", "force_async": True})],
                         [(call.args, call.kwargs) for call in calls])
        findings = []
        for band in RISK_DAYS:
            finding = self.finding(severity="Low", title=f"Off {band}")
            self.band(finding, band)
            findings.append(finding)
        # Findings saved while it was off keep OSS dates until the queued recompute runs.
        tasks.recompute_sla_dates([self.risk_sla.id], reason="risk-based SLAs turned on")
        self.assertEqual({START + timedelta(days=days) for days in RISK_DAYS.values()},
                         set(Finding.objects.filter(id__in=[f.id for f in findings])
                             .values_list("sla_expiration_date", flat=True)))
        calls = self.switch(on=False)
        self.assertEqual([((tasks.recompute_sla_dates, [self.risk_sla.id]),
                           {"reason": "risk-based SLAs turned off", "force_async": True})],
                         [(call.args, call.kwargs) for call in calls])
        tasks.recompute_sla_dates([self.risk_sla.id], reason="risk-based SLAs turned off")
        low = START + timedelta(days=120)
        self.assertEqual({low}, set(Finding.objects.filter(id__in=[f.id for f in findings])
                                    .values_list("sla_expiration_date", flat=True)))
        self.assertTrue(FindingEvent.objects.filter(pgh_obj_id=findings[0].id,
                                                    pgh_context__metadata__reason="risk-based SLAs turned off").exists())
        self.assertFalse(RiskSLASettings.load().enabled)
        # Off: a band change moves no deadline.
        self.assertEqual(0, sla.rewrite_findings([f.id for f in findings]))
        self.band(findings[0], RiskBand.URGENT)
        services.recalculate_finding_ids([findings[0].id])
        self.assertEqual(low, Finding.objects.get(id=findings[0].id).sla_expiration_date)

    def test_recompute_is_bounded_and_continues(self):
        self.switch(on=True)
        findings = [self.finding(severity="Low", title=f"Bounded {n}") for n in range(3)]
        for finding in findings:
            self.band(finding, RiskBand.URGENT)
        first = sla.recompute_configurations([self.risk_sla.id], reason="test", limit=2)
        self.assertEqual({"changed": 2, "last_id": findings[1].id, "complete": False}, first)
        self.assertEqual(START + timedelta(days=120), Finding.objects.get(id=findings[2].id).sla_expiration_date)
        with patch("dojo.pro.prioritization.tasks.dojo_dispatch_task") as dispatch:
            outcome = tasks.recompute_sla_dates([self.risk_sla.id], reason="test", limit=2)
        self.assertFalse(outcome["complete"])
        (call,) = dispatch.call_args_list
        self.assertEqual(((tasks.recompute_sla_dates, [self.risk_sla.id]), outcome["last_id"], 2, True),
                         (call.args, call.kwargs["after_id"], call.kwargs["limit"], call.kwargs["force_async"]))
        rest = sla.recompute_configurations([self.risk_sla.id], after_id=findings[1].id, reason="test", limit=2)
        self.assertTrue(rest["complete"])
        self.assertEqual(START + timedelta(days=5), Finding.objects.get(id=findings[2].id).sla_expiration_date)

    def test_import_query_bound(self):
        """A reimport that closes 40+ scored findings costs the same queries with risk-based SLAs on as off, plus one."""
        self.switch(on=True)
        options = {"scan_type": BANDIT, "user": self.admin, "lead": self.admin, "environment": self.environment,
                   "minimum_severity": "Info", "active": True, "verified": True, "scan_date": None}
        scans = get_unit_tests_scans_path("") / "bandit"

        def imported_test():
            engagement = Engagement.objects.create(name="Bandit", product=self.asset_a, target_start=timezone.now(),
                                                   target_end=timezone.now())
            with (scans / "dd.json").open(encoding="utf-8") as scan:
                test, *_ = DefaultImporter(engagement=engagement, close_old_findings=False, **options).process_scan(scan)
            ids = list(Finding.objects.filter(test=test, active=True).values_list("id", flat=True))
            self.assertGreaterEqual(len(ids), 40)
            FindingPriority.objects.bulk_create([FindingPriority(finding_id=fid, priority=1.0, risk=RiskBand.URGENT,
                                                                 risk_score=1, calculated_at=timezone.now())
                                                 for fid in ids])
            return test, ids

        def close_all(test):
            sla._import_memo.clear()
            with (scans / "no_vuln.json").open(encoding="utf-8") as scan, CaptureQueriesContext(connection) as ctx:
                DefaultReImporter(test=test, close_old_findings=True, **options).process_scan(scan)
            return len(ctx)

        test_off, _ids_off = imported_test()
        test_on, ids_on = imported_test()
        sla.store_state(sla.OFF_STATE)
        off = close_all(test_off)
        sla.publish_state()
        on = close_all(test_on)
        self.assertFalse(Finding.objects.filter(id__in=ids_on, active=True).exists())
        self.assertLessEqual(on - off, 2, f"{len(ids_on)} findings closed: {off} queries off, {on} on")


class RiskSLAPagesTest(PinnedRulesListenerMixin, RiskSLAWorld):
    def client_for(self, user, *, csrf=False):
        client = Client(enforce_csrf_checks=csrf)
        client.force_login(user)
        return client

    def test_pages_require_configuration_permission(self):
        reader = self.client_for(self.reader)
        for url in (reverse("pro_sla_list"), reverse("pro_sla_add"), reverse("pro_sla_edit", args=[self.risk_sla.id]),
                    reverse("pro_sla_delete", args=[self.severity_sla.id])):
            assert_denied(self, reader.get(url), url)
        assert_denied(self, reader.post(reverse("pro_sla_edit", args=[self.risk_sla.id]), {"name": "x"}))
        staff = self.client_for(self.staff)
        self.assertEqual(200, staff.get(reverse("pro_sla_list")).status_code)
        # The switch and the mappings are for superusers only.
        for url in (reverse("pro_sla_mapping_add"),):
            assert_denied(self, staff.get(url), url)
        assert_denied(self, staff.post(reverse("pro_sla_risk_settings"), {"enabled": "on"}))
        self.assertFalse(RiskSLASettings.load().enabled)
        page = staff.get(reverse("pro_sla_list")).content.decode()
        self.assertNotIn(reverse("pro_sla_risk_settings"), page)
        self.assertIn("Only a superuser can change this.", page)
        admin_csrf = self.client_for(self.admin, csrf=True)
        self.assertEqual(403, admin_csrf.post(reverse("pro_sla_risk_settings"), {"enabled": "on"}).status_code)
        self.assertFalse(RiskSLASettings.load().enabled)
        admin = self.client_for(self.admin)
        with patch("dojo.celery_dispatch.dojo_dispatch_task"), self.captureOnCommitCallbacks(execute=True):
            self.assertRedirects(admin.post(reverse("pro_sla_risk_settings"), {"enabled": "on"}), reverse("pro_sla_list"))
        self.assertTrue(RiskSLASettings.load().enabled)
        self.assertTrue(sla.enabled())

    def test_get_has_no_writes(self):
        mapping = CriticalitySLAMapping.objects.create(business_criticality="high", sla_configuration=self.risk_sla)
        urls = [reverse("pro_sla_list"), reverse("pro_sla_add"), reverse("pro_sla_edit", args=[self.risk_sla.id]),
                reverse("pro_sla_delete", args=[self.severity_sla.id]), reverse("pro_sla_mapping_add"),
                reverse("pro_sla_mapping_edit", args=[mapping.id]), reverse("pro_sla_mapping_delete", args=[mapping.id])]
        admin = self.client_for(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            for url in urls:
                self.assertEqual(200, admin.get(url).status_code, url)
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries if WRITE.search(q["sql"])])

    def test_form_saves_risk_fields_and_recomputes_while_on(self):
        self.switch(on=True)
        admin = self.client_for(self.admin)
        data = {"name": "Risk SLA", "description": "risk", "critical": 7, "enforce_critical": "on", "high": 30,
                "enforce_high": "on", "medium": 90, "enforce_medium": "on", "low": 120, "enforce_low": "on",
                "risk-configuration_type": "Risk", "risk-urgent_risk": 2, "risk-enforce_urgent_risk": "on",
                "risk-needs_action_risk": 20, "risk-enforce_needs_action_risk": "on", "risk-medium_risk": 60,
                "risk-enforce_medium_risk": "on", "risk-low_risk": 100, "risk-enforce_low_risk": "on"}
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = admin.post(reverse("pro_sla_edit", args=[self.risk_sla.id]), data)
        self.assertRedirects(response, reverse("pro_sla_list"))
        self.assertEqual(2, RiskSLAConfiguration.objects.get(sla_configuration=self.risk_sla).urgent_risk)
        self.assertEqual([((tasks.recompute_sla_dates, [self.risk_sla.id]), 'SLA configuration "Risk SLA" changed')],
                         [(call.args, call.kwargs["reason"]) for call in dispatch.call_args_list])
        self.assertEqual([2, True], sla.state()["configs"][self.risk_sla.id]["bands"]["Urgent"])
        page = admin.get(reverse("pro_sla_list")).content.decode()
        self.assertIn("2 days", page)

    def test_finding_risk_card_says_sla_follows_risk(self):
        finding = self.finding()
        self.band(finding, RiskBand.MEDIUM)
        admin = self.client_for(self.admin)
        url = reverse("view_finding", args=[finding.id])
        self.assertNotContains(admin.get(url), "SLA follows Risk")
        self.switch(on=True)
        self.assertContains(admin.get(url), "SLA follows Risk (Risk SLA)")


class CriticalitySLATest(RiskSLAWorld):
    def test_mapping_moves_only_assets_on_the_default(self):
        on_default = Product.objects.create(name="VH default", prod_type=self.prod_type, description="d",
                                            business_criticality="very high")
        hand_set = Product.objects.create(name="VH hand-set", prod_type=self.prod_type, description="d",
                                          business_criticality="very high", sla_configuration=self.severity_sla)
        other_band = Product.objects.create(name="Low default", prod_type=self.prod_type, description="d",
                                            business_criticality="low")
        admin = Client()
        admin.force_login(self.admin)
        with patch("dojo.pro.prioritization.ui.sla_views.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = admin.post(reverse("pro_sla_mapping_add"), {"business_criticality": "very high",
                                                                  "sla_configuration": self.risk_sla.id, "enabled": "on"})
        self.assertRedirects(response, reverse("pro_sla_list"))
        mapping = CriticalitySLAMapping.objects.get(business_criticality="very high")
        (call,) = dispatch.call_args_list
        self.assertEqual((tasks.apply_criticality_sla,), call.args)
        self.assertEqual([mapping.id], call.kwargs["mapping_ids"])
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as oss_dispatch:
            outcome = tasks.apply_criticality_sla(mapping_ids=[mapping.id])
        self.assertEqual({"moved": 1, "complete": True}, outcome)
        self.assertEqual(self.risk_sla.id, Product.objects.get(id=on_default.id).sla_configuration_id)
        self.assertEqual(self.severity_sla.id, Product.objects.get(id=hand_set.id).sla_configuration_id)
        self.assertEqual(self.default_sla.id, Product.objects.get(id=other_band.id).sla_configuration_id)
        # The move went through Product.save, which queued OSS's recompute of that asset's SLA dates.
        self.assertIn([on_default.id], [call.args[2] for call in oss_dispatch.call_args_list])
        # Disabled or deleted, a mapping moves nothing (and nothing moves back).
        later = Product.objects.create(name="VH later", prod_type=self.prod_type, description="d",
                                       business_criticality="very high")
        CriticalitySLAMapping.objects.filter(id=mapping.id).update(enabled=False)
        self.assertEqual({"moved": 0, "complete": True}, sla.apply_criticality_mappings())
        self.assertEqual(self.default_sla.id, Product.objects.get(id=later.id).sla_configuration_id)
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(302, admin.post(reverse("pro_sla_mapping_delete", args=[mapping.id])).status_code)
        self.assertEqual(self.risk_sla.id, Product.objects.get(id=on_default.id).sla_configuration_id)

    def test_moves_are_bounded_and_new_assets_are_checked(self):
        CriticalitySLAMapping.objects.create(business_criticality="medium", sla_configuration=self.risk_sla)
        with patch("dojo.pro.prioritization.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            assets = [Product.objects.create(name=f"Medium {n}", prod_type=self.prod_type, description="d",
                                             business_criticality="medium") for n in range(3)]
        self.assertEqual([[asset.id] for asset in assets],
                         [call.kwargs["product_ids"] for call in dispatch.call_args_list
                          if call.args == (tasks.apply_criticality_sla,)])
        with patch("dojo.celery_dispatch.dojo_dispatch_task"):
            self.assertEqual({"moved": 2, "complete": False}, sla.apply_criticality_mappings(limit=2))
            self.assertEqual({"moved": 1, "complete": True}, sla.apply_criticality_mappings(limit=2))
        self.assertEqual({self.risk_sla.id}, set(Product.objects.filter(id__in=[a.id for a in assets])
                                                 .values_list("sla_configuration_id", flat=True)))


class RiskSLAGuardTest(RiskSLAWorld):

    """The hook never fails a save: OSS's period whenever Pro's part cannot be computed."""

    def kev_capped(self):
        RiskSLAConfiguration.objects.filter(sla_configuration=self.risk_sla).update(cap_by_kev_due_date=True)
        self.switch(on=True)

    def test_no_sla_configuration_gives_oss_values(self):
        self.switch(on=True)
        finding = self.finding(severity="Critical")
        self.band(finding, RiskBand.URGENT)
        with patch.object(Finding, "get_sla_configuration", return_value=None), self.assertNoLogs(SLA_LOGGER, "ERROR"):
            self.assertEqual((None, None), Finding.objects.get(id=finding.id).get_sla_period())
            self.assertEqual((None, None), oss_period(Finding.objects.get(id=finding.id)))
            self.assertIsNone(self.saved_deadline(finding))

    def test_kev_cap_with_a_datetime_start_date(self):
        self.kev_capped()
        finding = self.finding(cves=("CVE-2026-0201",), known_exploited=True)
        Vulnerability.objects.filter(vulnerability_id="CVE-2026-0201").update(kev_due_date=START + timedelta(days=3))
        self.band(finding, RiskBand.MEDIUM)
        finding = Finding.objects.get(id=finding.id)
        finding.sla_start_date = datetime(2026, 1, 1, 12, 30, tzinfo=UTC)  # as reimport's SLA restart sets it
        with self.assertNoLogs(SLA_LOGGER, "ERROR"):
            finding.save_no_options()
        finding.refresh_from_db()
        self.assertEqual((START, START + timedelta(days=3)), (finding.sla_start_date, finding.sla_expiration_date))

    def test_error_in_the_pro_part_saves_with_oss_dates_and_logs_once(self):
        self.kev_capped()
        kev = self.finding(title="KEV", cves=("CVE-2026-0301",), known_exploited=True)
        self.band(kev, RiskBand.URGENT)
        banded = self.finding(title="Banded")
        with patch("dojo.pro.prioritization.sla.kev_due_date", side_effect=RuntimeError("secret-finding-text")), \
                self.assertLogs(SLA_LOGGER, "ERROR") as logs:
            self.assertEqual(oss_deadline(kev), self.saved_deadline(kev))
            self.assertEqual(oss_deadline(kev), self.saved_deadline(kev))
        self.assertEqual(1, len(logs.records))
        self.assertIn(f"finding {kev.id} (RuntimeError)", logs.output[0])
        self.assertNotIn("secret-finding-text", logs.output[0])
        with patch.object(FindingPriority.objects, "filter", side_effect=RuntimeError("band lookup down")), \
                self.assertLogs(SLA_LOGGER, "ERROR") as logs:
            self.assertEqual(oss_deadline(banded), self.saved_deadline(banded))
        self.assertEqual(1, len(logs.records))

    def test_reimport_restart_with_datetime_start_under_kev_cap(self):
        """Reimport reactivation restarts the SLA with a datetime start; the KEV-capped Risk deadline still applies."""
        SLA_Configuration.objects.filter(id=self.risk_sla.id).update(restart_sla_on_reactivation=True)
        self.kev_capped()
        cve = "CVE-2026-0401"
        due = timezone.now().date() + timedelta(days=3)
        vulnerability = Vulnerability.objects.create(vulnerability_id=cve, known_exploited=True, kev_due_date=due)
        options = {"scan_type": CHECKMARX_ONE, "user": self.admin, "lead": self.admin, "environment": self.environment,
                   "minimum_severity": "Info", "active": True, "verified": True, "scan_date": None}
        scans = get_unit_tests_scans_path("") / "checkmarx_one"
        with (scans / "many_findings.json").open(encoding="utf-8") as scan:
            test, *_ = DefaultImporter(engagement=self.test_a.engagement, close_old_findings=False,
                                       **options).process_scan(scan)
        findings = Finding.objects.filter(test=test).exclude(severity="Info")
        ids = list(findings.values_list("id", flat=True))
        self.assertTrue(ids)
        findings.update(known_exploited=True)
        FindingVulnerabilityReference.objects.bulk_create(
            [FindingVulnerabilityReference(finding_id=fid, vulnerability=vulnerability, order=99) for fid in ids])
        with (scans / "no_findings.json").open(encoding="utf-8") as scan:
            DefaultReImporter(test=test, close_old_findings=True, **options).process_scan(scan)
        self.assertFalse(Finding.objects.filter(id__in=ids, active=True).exists())
        with self.assertNoLogs(SLA_LOGGER, "ERROR"), (scans / "many_findings.json").open(encoding="utf-8") as scan:
            DefaultReImporter(test=test, close_old_findings=False, **options).process_scan(scan)
        reactivated = Finding.objects.filter(id__in=ids)
        self.assertEqual({(True, timezone.now().date(), due)},
                         set(reactivated.values_list("active", "sla_start_date", "sla_expiration_date")))

    def test_rescore_stands_when_the_deadline_rewrite_fails(self):
        self.switch(on=True)
        finding = self.finding(severity="High", cves=("CVE-2026-0501",))
        before = Finding.objects.get(id=finding.id).sla_expiration_date
        with patch("dojo.utils.mass_model_updater", side_effect=RuntimeError("bulk update down")), \
                self.assertLogs(SLA_LOGGER, "ERROR") as logs:
            stats = services.recalculate_finding_ids([finding.id])
        self.assertEqual(1, stats["changed"])
        self.assertEqual(RiskBand.MEDIUM, FindingPriority.objects.get(finding=finding).risk)
        self.assertEqual(before, Finding.objects.get(id=finding.id).sla_expiration_date)
        self.assertIn("rescored", logs.output[0])
        self.assertNotIn("bulk update down", logs.output[0])
