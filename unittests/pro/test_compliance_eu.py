"""
EU Evidence Packs (pro_compliance, PRO-FEATURE-MAP 6.5): the switch, the CRA and DORA catalogs, the automatic evidence
rules, assessor overrides, dated packs and their workbook.
"""
import io
import re
from datetime import date, timedelta

from django.apps import apps
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from openpyxl import load_workbook

from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Product,
    Product_Type,
    SLA_Configuration,
    Test,
    Test_Type,
)
from dojo.pro.compliance import eu, eu_catalogs, regulatory
from dojo.pro.compliance.constants import (
    CadenceStatus,
    CraProductClass,
    CraReportKind,
    EuCatalog,
    EuOverrideStatus,
    EuStatus,
)
from dojo.pro.compliance.models import (
    ComplianceSettings,
    CraReport,
    EuEvidenceOverride,
    EuEvidencePack,
    ScanCadencePolicy,
    ScanCadenceStatus,
)
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_governance_audit import assert_denied

# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
CLAIM = re.compile(r"\bcompliant\b|\bcomplies\b|\bcertif|\bconformity (is|was) (met|confirmed)|\bpassed\b",
                   re.IGNORECASE)
NAV_KEY = "eu_evidence_packs"


def switches(*, eu_on=True, profiles_on=True):
    ComplianceSettings.objects.update_or_create(
        pk=1, defaults={"eu_evidence_packs_enabled": eu_on, "regulatory_profiles_enabled": profiles_on})


def nav_keys(user):
    return {node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}


def statuses(data):
    return {row["id"]: row["automatic"]["status"] for row in data["controls"]}


class EuWorld:

    """
    Superuser, an OSS authorized user of asset A, an outsider. A is in CRA scope and supports a critical or important
    function (both catalogs); B (hidden from the member) is in CRA scope too; C is in neither. One test per asset.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="eu-admin", is_superuser=True, is_staff=True)
        cls.member = Dojo_User.objects.create(username="eu-member")
        cls.outsider = Dojo_User.objects.create(username="eu-outsider")
        cls.org = Product_Type.objects.create(name="EU Org")
        cls.asset_a = Product.objects.create(name="EU Asset A", prod_type=cls.org, description="a")
        cls.asset_b = Product.objects.create(name="EU Hidden Asset B", prod_type=cls.org, description="b")
        cls.asset_c = Product.objects.create(name="EU Neither C", prod_type=cls.org, description="c")
        cls.asset_a.authorized_users.add(cls.member)
        cls.asset_c.authorized_users.add(cls.member)
        cls.test_type, _ = Test_Type.objects.get_or_create(name="EU Scan")
        cls.engagements = {product.id: Engagement.objects.create(
            name=f"{product.name} E", product=product, target_start=timezone.now(), target_end=timezone.now())
            for product in (cls.asset_a, cls.asset_b, cls.asset_c)}
        regulatory.save_profile(cls.asset_a, {"cra_product_class": CraProductClass.DEFAULT,
                                              "supports_critical_or_important_function": True}, cls.admin)
        regulatory.save_profile(cls.asset_b, {"cra_product_class": CraProductClass.CRITICAL}, cls.admin)

    @classmethod
    def scan(cls, product, days_ago=1):
        when = timezone.now() - timedelta(days=days_ago)
        return Test.objects.create(engagement=cls.engagements[product.id], test_type=cls.test_type, target_start=when,
                                   target_end=when)

    @classmethod
    def finding(cls, test, title="EU finding", severity="High", **fields):
        finding = Finding.objects.create(title=title, test=test, severity=severity, reporter=cls.admin)
        # Set flags directly: the OSS save would recompute the SLA date and the status fields.
        Finding.objects.filter(id=finding.id).update(**fields)
        return finding

    def evidence(self, user, product, key):
        return eu.evidence(user, product, eu_catalogs.get(key))


class EuSwitchTest(EuWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def urls(self, pack):
        a = self.asset_a.id
        return {
            "get": [reverse("pro_eu_evidence"), reverse("pro_eu_evidence_asset_default", args=[a]),
                    reverse("pro_eu_evidence_asset", args=[a, "cra"]),
                    reverse("pro_eu_evidence_override", args=[a, "cra", "CRA-I-1"]),
                    reverse("pro_eu_evidence_pack", args=[pack.id]),
                    reverse("pro_eu_evidence_pack_workbook", args=[pack.id])],
            "post": [reverse("pro_eu_evidence_pack_generate", args=[a, "cra"]),
                     reverse("pro_eu_evidence_override_clear", args=[a, "cra", "CRA-I-1"]),
                     reverse("pro_eu_evidence_pack_delete", args=[pack.id])],
        }

    def test_off_is_inert(self):
        switches()
        pack = eu.generate_pack(self.admin, self.asset_a, eu_catalogs.CRA)
        EuEvidenceOverride.objects.create(product=self.asset_a, catalog="cra", control_id="CRA-I-1",
                                          catalog_version="2026.1", status=EuOverrideStatus.GAP, justification="j")
        urls = self.urls(pack)
        self.client.force_login(self.admin)
        # Off, and on without Regulatory Profiles: hidden and a 404 everywhere, nothing removed.
        for state in ({"eu_on": False, "profiles_on": True}, {"eu_on": True, "profiles_on": False}):
            with self.subTest(**state):
                switches(**state)
                self.assertNotIn(NAV_KEY, nav_keys(self.admin))
                for url in urls["get"]:
                    self.assertEqual(404, self.client.get(url).status_code, url)
                for url in urls["post"]:
                    self.assertEqual(404, self.client.post(url).status_code, url)
                self.assertTrue(EuEvidencePack.objects.filter(id=pack.id).exists())
                self.assertEqual(1, EuEvidenceOverride.objects.count())
        switches()
        self.assertIn(NAV_KEY, nav_keys(self.admin))
        self.assertIn(NAV_KEY, nav_keys(self.outsider))
        self.assertRedirects(self.client.get(urls["get"][1]), urls["get"][2])
        for url in (*urls["get"][:1], *urls["get"][2:]):
            self.assertEqual(200, self.client.get(url).status_code, url)

    def test_settings_superuser_only_and_needs_profiles(self):
        url = reverse("pro_regulatory_settings")
        self.client.force_login(self.member)
        assert_denied(self, self.client.post(url, {"eu_evidence_packs_enabled": "on",
                                                   "regulatory_profiles_enabled": "on"}))
        self.assertFalse(ComplianceSettings.load().eu_evidence_packs_enabled)
        self.client.force_login(self.admin)
        response = self.client.post(url, {"eu_evidence_packs_enabled": "on"})
        self.assertEqual(200, response.status_code)
        self.assertIn("eu_evidence_packs_enabled", response.context["form"].errors)
        self.assertFalse(ComplianceSettings.load().eu_evidence_packs_enabled)
        self.assertRedirects(self.client.post(url, {"eu_evidence_packs_enabled": "on",
                                                    "regulatory_profiles_enabled": "on"}), url)
        saved = ComplianceSettings.load()
        self.assertEqual((True, True, False), (saved.eu_evidence_packs_enabled, saved.regulatory_profiles_enabled,
                                               saved.pci_dss_enabled))
        self.assertTrue(eu.packs_enabled())
        self.assertContains(self.client.get(url), "data-pro-eu-settings")


class CatalogTest(DojoTestCase):
    def test_catalog_integrity(self):
        self.assertEqual({EuCatalog.CRA, EuCatalog.DORA}, set(eu_catalogs.CATALOGS))
        self.assertEqual((30, 27), (len(eu_catalogs.CRA.controls), len(eu_catalogs.DORA.controls)))
        for catalog in eu_catalogs.CATALOGS.values():
            with self.subTest(catalog=catalog.key):
                ids = [control.id for control in catalog.controls]
                self.assertEqual(len(ids), len(set(ids)))
                self.assertTrue(catalog.version)
                self.assertTrue(catalog.source_url.startswith("https://eur-lex.europa.eu/eli/"))
                for control in catalog.controls:
                    self.assertTrue(str(control.reference).strip(), control.id)
                    self.assertTrue(str(control.summary).strip(), control.id)
                    self.assertRegex(str(control.reference), r"Article|Annex", control.id)
                    if control.rule:
                        self.assertIn(control.rule, eu.RULES, control.id)
                    self.assertNotRegex(str(control.summary), CLAIM, control.id)
                self.assertTrue(any(control.rule for control in catalog.controls))
                self.assertTrue(any(control.manual for control in catalog.controls))
        self.assertNotRegex(str(eu.NOTICE), CLAIM)
        self.assertIn("assessor", str(eu.NOTICE))


class RulesTest(EuWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_cra_rules_from_records(self):
        cra = self.evidence(self.member, self.asset_a, "cra")
        got = statuses(cra)
        self.assertEqual(EuStatus.MANUAL, got["CRA-I-1"])
        for key in ("CRA-I-2a", "CRA-II-1", "CRA-II-2", "CRA-II-3", "CRA-II-5", "CRA-II-6", "CRA-13-8"):
            self.assertEqual(EuStatus.GAP, got[key], key)
        self.assertEqual((EuStatus.NOT_APPLICABLE, EuStatus.NOT_APPLICABLE), (got["CRA-14-2"], got["CRA-14-4"]))
        # A scan with an active known-exploited finding: scanned, but I-2a and the Article 14 suggestion are gaps.
        test = self.scan(self.asset_a)
        kev = self.finding(test, "Exploited", known_exploited=True, active=True)
        self.finding(test, "Late", active=True, sla_expiration_date=date.today() - timedelta(days=2))
        self.finding(test, "Accepted", active=False, risk_accepted=True)
        policy = ScanCadencePolicy.objects.create(name="EU weekly")
        ScanCadenceStatus.objects.create(policy=policy, product=self.asset_a, status=CadenceStatus.OVERDUE,
                                         computed_at=timezone.now())
        regulatory.save_profile(self.asset_a, {"cvd_policy_url": "https://example.com/cvd",
                                               "security_contact": "psirt@example.com",
                                               "support_period_end": date(2031, 1, 1)}, self.admin)
        got = statuses(self.evidence(self.member, self.asset_a, "cra"))
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, got["CRA-II-1"])
        for key in ("CRA-I-2a", "CRA-II-2", "CRA-II-3", "CRA-14-2"):
            self.assertEqual(EuStatus.GAP, got[key], key)
        for key in ("CRA-II-5", "CRA-II-6", "CRA-13-8"):
            self.assertEqual(EuStatus.EVIDENCE_PRESENT, got[key], key)
        summary = {row["id"]: row["automatic"]["summary"] for row in self.evidence(self.member, self.asset_a, "cra")["controls"]}
        self.assertIn("1 of 2 active finding(s) are past their SLA date", summary["CRA-II-2"])
        self.assertIn("1 finding(s) are risk accepted", summary["CRA-II-2"])
        # Fixed, SLA met, cadence met, the exploited vulnerability reported on time: evidence present.
        Finding.objects.filter(id=kev.id).update(active=False, is_mitigated=True)
        Finding.objects.filter(title="Late").update(sla_expiration_date=date.today() + timedelta(days=5))
        ScanCadenceStatus.objects.update(status=CadenceStatus.COMPLIANT)
        now = timezone.now()
        CraReport.objects.create(product=self.asset_a, kind=CraReportKind.VULNERABILITY, title="On time",
                                 aware_at=now - timedelta(hours=10), early_warning_submitted_at=now - timedelta(hours=5))
        got = statuses(self.evidence(self.member, self.asset_a, "cra"))
        for key in ("CRA-I-2a", "CRA-II-2", "CRA-II-3", "CRA-14-2"):
            self.assertEqual(EuStatus.EVIDENCE_PRESENT, got[key], key)
        self.assertEqual(EuStatus.NOT_APPLICABLE, got["CRA-14-4"])
        # A severe incident whose early warning is overdue is a gap; one marked late stays a gap after submission.
        incident = CraReport.objects.create(product=self.asset_a, kind=CraReportKind.INCIDENT, title="Incident",
                                            aware_at=now - timedelta(hours=30))
        self.assertEqual(EuStatus.GAP, statuses(self.evidence(self.member, self.asset_a, "cra"))["CRA-14-4"])
        CraReport.objects.filter(id=incident.id).update(early_warning_submitted_at=now - timedelta(hours=1))
        self.assertEqual(EuStatus.GAP, statuses(self.evidence(self.member, self.asset_a, "cra"))["CRA-14-4"])

    def test_dora_rules_from_records(self):
        got = statuses(self.evidence(self.member, self.asset_a, "dora"))
        for key in ("DORA-RTS-10-2b", "DORA-24-6", "DORA-8-2", "DORA-8-1", "DORA-24-1"):
            self.assertEqual(EuStatus.GAP, got[key], key)
        self.assertEqual(EuStatus.MANUAL, got["DORA-6-1"])
        # The instance's default SLA configuration enforces critical and high.
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, got["DORA-9-4f"])
        sla = SLA_Configuration.objects.create(name="EU lax", enforce_critical=True, enforce_high=False)
        Product.objects.filter(id=self.asset_a.id).update(sla_configuration=sla, business_criticality="high")
        self.asset_a.refresh_from_db()
        test = self.scan(self.asset_a, days_ago=30)
        got = statuses(self.evidence(self.member, self.asset_a, "dora"))
        self.assertEqual((EuStatus.GAP, EuStatus.EVIDENCE_PRESENT, EuStatus.EVIDENCE_PRESENT, EuStatus.EVIDENCE_PRESENT,
                          EuStatus.GAP),
                         (got["DORA-RTS-10-2b"], got["DORA-24-6"], got["DORA-8-2"], got["DORA-8-1"], got["DORA-9-4f"]))
        Test.objects.filter(id=test.id).update(target_start=timezone.now() - timedelta(days=400))
        self.scan(self.asset_a, days_ago=2)
        got = statuses(self.evidence(self.member, self.asset_a, "dora"))
        self.assertEqual((EuStatus.EVIDENCE_PRESENT, EuStatus.EVIDENCE_PRESENT), (got["DORA-RTS-10-2b"],
                                                                                got["DORA-24-6"]))
        Test.objects.filter(engagement__product=self.asset_a).update(target_start=timezone.now() - timedelta(days=400))
        self.assertEqual(EuStatus.GAP, statuses(self.evidence(self.member, self.asset_a, "dora"))["DORA-24-6"])

    def test_hidden_records_are_not_counted(self):
        test_b = self.scan(self.asset_b)
        self.finding(test_b, "Hidden exploited", known_exploited=True, active=True)
        test_c = self.scan(self.asset_c)
        self.finding(test_c, "Other asset exploited", known_exploited=True, active=True)
        # The member cannot see B and C is another asset; A has no scan of its own, so its scan evidence stays a gap
        # and nothing exploited is counted against it.
        got = statuses(self.evidence(self.member, self.asset_a, "cra"))
        self.assertEqual((EuStatus.GAP, EuStatus.GAP), (got["CRA-II-1"], got["CRA-I-2a"]))
        facts = self.evidence(self.member, self.asset_a, "cra")["facts"]
        self.assertEqual((0, 0, 0), (facts["tests"], facts["known_exploited_open"], facts["cra_suggestions"]))


class OverrideTest(EuWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_override_needs_justification_and_is_shown_beside_the_automatic_status(self):
        switches()
        url = reverse("pro_eu_evidence_override", args=[self.asset_a.id, "cra", "CRA-II-5"])
        self.client.force_login(self.member)
        response = self.client.post(url, {"status": EuOverrideStatus.EVIDENCE_PRESENT, "justification": "   "})
        self.assertEqual(200, response.status_code)
        self.assertEqual(1, len(response.context["form"].errors["justification"]))  # said once, not twice
        self.assertFalse(EuEvidenceOverride.objects.exists())
        for blank in ("", "   "):
            with self.subTest(justification=blank), self.assertRaises(ValidationError):
                eu.save_override(self.asset_a, eu_catalogs.CRA, eu_catalogs.CRA.control("CRA-II-5"),
                                 {"status": EuOverrideStatus.GAP, "justification": blank}, self.member)
        self.assertFalse(EuEvidenceOverride.objects.exists())
        self.assertRedirects(self.client.post(url, {"status": EuOverrideStatus.EVIDENCE_PRESENT,
                                                    "justification": "Policy published on the intranet.",
                                                    "reference": "DOC-42"}),
                             reverse("pro_eu_evidence_asset", args=[self.asset_a.id, "cra"]))
        override = EuEvidenceOverride.objects.get()
        self.assertEqual((self.member.id, "2026.1", "DOC-42"), (override.created_by_id, override.catalog_version,
                                                                 override.reference))
        row = next(row for row in self.evidence(self.member, self.asset_a, "cra")["controls"] if row["id"] == "CRA-II-5")
        self.assertEqual((EuStatus.GAP, EuOverrideStatus.EVIDENCE_PRESENT, EuStatus.EVIDENCE_PRESENT),
                         (row["automatic"]["status"], row["override"]["status"], row["assessor_status"]))
        page = self.client.get(reverse("pro_eu_evidence_asset", args=[self.asset_a.id, "cra"]))
        self.assertContains(page, 'data-automatic="gap"')
        self.assertContains(page, 'data-override="evidence_present"')
        self.assertContains(page, "Policy published on the intranet.")
        events = apps.get_model("pro_compliance", "EuEvidenceOverrideEvent")
        self.assertEqual(1, events.objects.filter(pgh_obj_id=override.id, pgh_label="insert").count())
        self.client.post(reverse("pro_eu_evidence_override_clear", args=[self.asset_a.id, "cra", "CRA-II-5"]))
        self.assertFalse(EuEvidenceOverride.objects.exists())
        self.assertEqual(1, events.objects.filter(pgh_obj_id=override.id, pgh_label="delete").count())
        # A catalog that does not apply, an unknown control and a hidden asset are a 404.
        for bad in (reverse("pro_eu_evidence_override", args=[self.asset_c.id, "cra", "CRA-I-1"]),
                    reverse("pro_eu_evidence_override", args=[self.asset_a.id, "cra", "NOPE-1"]),
                    reverse("pro_eu_evidence_override", args=[self.asset_b.id, "cra", "CRA-I-1"]),
                    reverse("pro_eu_evidence_asset", args=[self.asset_a.id, "nis2"])):
            self.assertEqual(404, self.client.get(bad).status_code, bad)


@override_settings(PRO_RBAC_ENABLED=True)
class EuUnderRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: asset Maintainers and Owners override and generate, Readers and Writers only read."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("eurbac")
        switches()
        regulatory.save_profile(cls.a1, {"cra_product_class": CraProductClass.DEFAULT}, cls.admin)

    def test_writes_need_asset_edit_and_reads_need_view(self):
        page = reverse("pro_eu_evidence_asset", args=[self.a1.id, "cra"])
        override = reverse("pro_eu_evidence_override", args=[self.a1.id, "cra", "CRA-I-1"])
        generate = reverse("pro_eu_evidence_pack_generate", args=[self.a1.id, "cra"])
        data = {"status": EuOverrideStatus.GAP, "justification": "Not designed for it."}
        for user in (self.direct["Reader"], self.direct["Writer"], self.global_reader):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.get(page)
                self.assertEqual(200, response.status_code)
                self.assertFalse(response.context["can_edit"])
                assert_denied(self, self.client.post(override, data))
                assert_denied(self, self.client.post(generate))
        self.assertFalse(EuEvidenceOverride.objects.exists())
        self.assertFalse(EuEvidencePack.objects.exists())
        self.client.force_login(self.direct["Maintainer"])
        self.client.post(override, data)
        self.client.post(generate)
        pack = EuEvidencePack.objects.get()
        self.assertEqual((self.direct["Maintainer"].id, 1), (pack.generated_by_id, EuEvidenceOverride.objects.count()))
        self.client.force_login(self.direct["Reader"])
        assert_denied(self, self.client.post(reverse("pro_eu_evidence_pack_delete", args=[pack.id])))
        self.client.force_login(self.outsider)
        for url in (page, override, reverse("pro_eu_evidence_pack", args=[pack.id]),
                    reverse("pro_eu_evidence_pack_workbook", args=[pack.id])):
            self.assertEqual(404, self.client.get(url).status_code, url)
        self.assertEqual(404, self.client.post(reverse("pro_eu_evidence_pack_delete", args=[pack.id])).status_code)
        self.assertEqual([], self.client.get(reverse("pro_eu_evidence")).context["rows"])
        self.assertTrue(EuEvidencePack.objects.filter(id=pack.id).exists())


class PackTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, EuWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_pack_freezes_the_evidence_and_never_changes(self):
        switches()
        self.client.force_login(self.member)
        eu.save_override(self.asset_a, eu_catalogs.CRA, eu_catalogs.CRA.control("CRA-I-1"),
                         {"status": EuOverrideStatus.NOT_APPLICABLE, "justification": "Firmware only."}, self.member)
        response = self.client.post(reverse("pro_eu_evidence_pack_generate", args=[self.asset_a.id, "cra"]))
        pack = EuEvidencePack.objects.get()
        self.assertRedirects(response, reverse("pro_eu_evidence_pack", args=[pack.id]))
        data = pack.data
        self.assertEqual(("cra", "2026.1", "eu-member", self.asset_a.id, 30),
                         (data["catalog"], data["catalog_version"], data["generated_by"], data["asset"]["id"],
                          len(data["controls"])))
        row = next(row for row in data["controls"] if row["id"] == "CRA-I-1")
        self.assertEqual((EuStatus.MANUAL, "not_applicable", "Firmware only.", EuStatus.NOT_APPLICABLE),
                         (row["automatic"]["status"], row["override"]["status"], row["override"]["justification"],
                          row["assessor_status"]))
        self.assertEqual(1, data["counts"]["overridden"])
        self.assertEqual(EuStatus.GAP, next(r for r in data["controls"] if r["id"] == "CRA-II-1")["automatic"]["status"])
        # Later records and overrides change the live page, never the pack.
        self.scan(self.asset_a)
        eu.clear_override(self.asset_a, eu_catalogs.CRA, eu_catalogs.CRA.control("CRA-I-1"))
        pack.refresh_from_db()
        self.assertEqual(data, pack.data)
        pack.data = {"tampered": True}
        with self.assertRaises(ValidationError):
            pack.save()
        pack.refresh_from_db()
        self.assertEqual(data, pack.data)
        page = self.client.get(reverse("pro_eu_evidence_pack", args=[pack.id]))
        self.assertContains(page, "Firmware only.")
        self.assertContains(page, 'data-control="CRA-II-1"')

    def test_get_pages_write_nothing_and_delete_needs_post(self):
        switches()
        pack = eu.generate_pack(self.admin, self.asset_a, eu_catalogs.DORA)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        for url in (reverse("pro_eu_evidence_pack_generate", args=[self.asset_a.id, "dora"]),
                    reverse("pro_eu_evidence_pack_delete", args=[pack.id])):
            self.assertEqual(403, strict.post(url).status_code)
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            for url in (reverse("pro_eu_evidence"), reverse("pro_eu_evidence_asset", args=[self.asset_a.id, "dora"]),
                        reverse("pro_eu_evidence_override", args=[self.asset_a.id, "dora", "DORA-6-1"]),
                        reverse("pro_eu_evidence_pack", args=[pack.id]),
                        reverse("pro_eu_evidence_pack_workbook", args=[pack.id])):
                self.assertEqual(200, self.client.get(url).status_code, url)
            self.assertEqual(405, self.client.get(reverse("pro_eu_evidence_pack_delete", args=[pack.id])).status_code)
        writes = [q["sql"][:120] for q in ctx.captured_queries
                  if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertEqual(1, EuEvidencePack.objects.count())
        self.assertRedirects(self.client.post(reverse("pro_eu_evidence_pack_delete", args=[pack.id])),
                             reverse("pro_eu_evidence_asset", args=[self.asset_a.id, "dora"]))
        self.assertFalse(EuEvidencePack.objects.exists())

    def test_workbook_holds_only_the_pack_and_neutralises_formulas(self):
        switches()
        test = self.scan(self.asset_b)
        self.finding(test, "Hidden finding on B", active=True)
        eu.generate_pack(self.admin, self.asset_b, eu_catalogs.CRA)
        eu.save_override(self.asset_a, eu_catalogs.CRA, eu_catalogs.CRA.control("CRA-I-1"),
                         {"status": EuOverrideStatus.GAP, "justification": '=HYPERLINK("https://evil.example","x")',
                          "reference": "+1+1"}, self.admin)
        pack = eu.generate_pack(self.member, self.asset_a, eu_catalogs.CRA)
        hidden = EuEvidencePack.objects.get(product=self.asset_b)
        self.client.force_login(self.member)
        self.assertEqual(404, self.client.get(reverse("pro_eu_evidence_pack_workbook", args=[hidden.id])).status_code)
        self.assertEqual(404, self.client.get(reverse("pro_eu_evidence_pack", args=[hidden.id])).status_code)
        response = self.client.get(reverse("pro_eu_evidence_pack_workbook", args=[pack.id]))
        self.assertEqual(200, response.status_code)
        self.assertIn("eu-evidence-cra-eu-asset-a-", response["Content-Disposition"])
        book = load_workbook(io.BytesIO(response.content))
        self.assertEqual(["Summary", "Controls", "Facts"], book.sheetnames)
        self.assertEqual(31, book["Controls"].max_row)
        cells = [cell for sheet in book for row in sheet.iter_rows() for cell in row if cell.value is not None]
        self.assertEqual([], [cell.coordinate for cell in cells if cell.data_type == "f"])
        text = "\n".join(str(cell.value) for cell in cells)
        self.assertIn('=HYPERLINK("https://evil.example","x")', text)
        for hidden_text in ("eu hidden asset b", "hidden finding on b"):
            self.assertNotIn(hidden_text, text.lower())
        self.assertNotRegex(text, CLAIM)

    def test_query_count_does_not_grow_with_rows(self):
        switches()
        self.client.force_login(self.member)
        page = reverse("pro_eu_evidence_asset", args=[self.asset_a.id, "cra"])
        generate = reverse("pro_eu_evidence_pack_generate", args=[self.asset_a.id, "cra"])
        listing = reverse("pro_eu_evidence")

        def count(method, target):
            with CaptureQueriesContext(connection) as ctx:
                self.assertIn(method(target).status_code, (200, 302))
            return len(ctx.captured_queries)

        test = self.scan(self.asset_a)
        self.finding(test, "One", known_exploited=True, active=True)
        CraReport.objects.create(product=self.asset_a, kind=CraReportKind.VULNERABILITY, title="R0",
                                 aware_at=timezone.now() - timedelta(hours=2))
        eu.generate_pack(self.member, self.asset_a, eu_catalogs.CRA)
        one = (count(self.client.get, page), count(self.client.post, generate), count(self.client.get, listing))
        policy = ScanCadencePolicy.objects.create(name="EU many")
        ScanCadenceStatus.objects.create(policy=policy, product=self.asset_a, status=CadenceStatus.DUE,
                                         computed_at=timezone.now())
        for index in range(12):
            extra = self.scan(self.asset_a, days_ago=index + 2)
            self.finding(extra, f"Many {index}", known_exploited=bool(index % 2), active=True,
                         component_name=f"lib{index}", sla_expiration_date=date.today() - timedelta(days=index))
            CraReport.objects.create(product=self.asset_a, kind=(CraReportKind.VULNERABILITY, CraReportKind.INCIDENT)[index % 2],
                                     title=f"R{index + 1}", aware_at=timezone.now() - timedelta(hours=index * 10))
            control = eu_catalogs.CRA.controls[index]
            eu.save_override(self.asset_a, eu_catalogs.CRA, control, {"status": EuOverrideStatus.GAP,
                                                                      "justification": "j"}, self.member)
            eu.generate_pack(self.member, self.asset_a, eu_catalogs.CRA)
            product = Product.objects.create(name=f"EU Many {index}", prod_type=self.org, description="m")
            product.authorized_users.add(self.member)
            regulatory.save_profile(product, {"supports_critical_or_important_function": True}, self.admin)
        self.assertEqual(one, (count(self.client.get, page), count(self.client.post, generate),
                               count(self.client.get, listing)))
