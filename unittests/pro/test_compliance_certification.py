"""
Certification Catalogs (pro_compliance, PRO-FEATURE-MAP 6.6): the switch, the ISO/IEC 27001, SOC 2 and NIS2 catalogs,
their automatic evidence through the EU Evidence Packs engine, Shared Evidence, assessor overrides, dated packs and
their workbook.
"""
import io
import re
from datetime import date, timedelta

from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from openpyxl import load_workbook

from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro.compliance import cert_catalogs, certification, eu, eu_catalogs, regulatory
from dojo.pro.compliance.constants import (
    CERT_SUMMARY_MAX_LENGTH,
    CadenceStatus,
    CertCatalog,
    CraProductClass,
    EuOverrideStatus,
    EuStatus,
)
from dojo.pro.compliance.models import (
    ComplianceSettings,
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
# Wording that would claim an outcome rather than show evidence.
CLAIM = re.compile(r"\bcompliant\b|\bcomplies\b|\bcertified\b|\bcertification (is|was) (granted|achieved)|"
                   r"\baudit[- ]ready\b|\bpassed\b|\battest(s|ed)\b|\bconformity (is|was) (met|confirmed)",
                   re.IGNORECASE)
# The house style of the copyrighted standards' own text; our summaries are short descriptions that never use it.
STANDARD_TEXT = re.compile(r"\bshall\b|^The entity\b|[\"“”]", re.IGNORECASE)
NAV_KEY = "certification_catalogs"
ID_PATTERNS = {CertCatalog.ISO27001: (r"^A\.[58]\.\d{1,2}$", r"^Annex A [58]\.\d{1,2}$"),
               CertCatalog.SOC2: (r"^CC\d\.\d$", r"^TSC CC\d\.\d$"),
               CertCatalog.NIS2: (r"^NIS2-(20|21|23)-\d[a-j]?$", r"^Article (20|21|23)\(\d\)(\([a-j]\))?$")}


def switches(*, cert_on=True, profiles_on=True, eu_on=False):
    ComplianceSettings.objects.update_or_create(
        pk=1, defaults={"certification_catalogs_enabled": cert_on, "regulatory_profiles_enabled": profiles_on,
                        "eu_evidence_packs_enabled": eu_on})


def nav_keys(user):
    return [node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))]


def statuses(data):
    return {row["id"]: row["automatic"]["status"] for row in data["controls"]}


def summaries(data):
    return {row["id"]: row["automatic"]["summary"] for row in data["controls"]}


class CertWorld:

    """
    Superuser, an OSS authorized user of assets A and C, an outsider. A is in CRA scope and supports a critical or
    important function (both EU catalogs); B (hidden from the member) is in CRA scope too; C has no profile.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="cert-admin", is_superuser=True, is_staff=True)
        cls.member = Dojo_User.objects.create(username="cert-member")
        cls.outsider = Dojo_User.objects.create(username="cert-outsider")
        cls.org = Product_Type.objects.create(name="Cert Org")
        cls.asset_a = Product.objects.create(name="Cert Asset A", prod_type=cls.org, description="a")
        cls.asset_b = Product.objects.create(name="Cert Hidden Asset B", prod_type=cls.org, description="b")
        cls.asset_c = Product.objects.create(name="Cert Plain C", prod_type=cls.org, description="c")
        cls.asset_a.authorized_users.add(cls.member)
        cls.asset_c.authorized_users.add(cls.member)
        cls.test_type, _ = Test_Type.objects.get_or_create(name="Cert Scan")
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
    def finding(cls, test, title="Cert finding", severity="High", **fields):
        finding = Finding.objects.create(title=title, test=test, severity=severity, reporter=cls.admin)
        # Set flags directly: the OSS save would recompute the SLA date and the status fields.
        Finding.objects.filter(id=finding.id).update(**fields)
        return finding

    def evidence(self, user, product, key):
        return eu.evidence(user, product, cert_catalogs.get(key))


class CertSwitchTest(CertWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def urls(self, pack):
        a = self.asset_a.id
        return {
            "get": [reverse("pro_cert_catalogs"), reverse("pro_cert_shared_evidence", args=[a]),
                    reverse("pro_cert_catalog_asset", args=[a, "iso27001"]),
                    reverse("pro_cert_override", args=[a, "iso27001", "A.5.19"]),
                    reverse("pro_cert_pack", args=[pack.id]), reverse("pro_cert_pack_workbook", args=[pack.id])],
            "post": [reverse("pro_cert_pack_generate", args=[a, "iso27001"]),
                     reverse("pro_cert_override_clear", args=[a, "iso27001", "A.5.19"]),
                     reverse("pro_cert_pack_delete", args=[pack.id])],
        }

    def test_off_is_inert(self):
        switches()
        pack = eu.generate_pack(self.admin, self.asset_a, cert_catalogs.ISO27001)
        EuEvidenceOverride.objects.create(product=self.asset_a, catalog="iso27001", control_id="A.5.19",
                                          catalog_version="2026.1", status=EuOverrideStatus.GAP, justification="j")
        urls = self.urls(pack)
        self.client.force_login(self.admin)
        # Off, and on without Regulatory Profiles: hidden and a 404 everywhere, nothing removed.
        for state in ({"cert_on": False, "profiles_on": True}, {"cert_on": True, "profiles_on": False}):
            with self.subTest(**state):
                switches(**state)
                self.assertNotIn(NAV_KEY, nav_keys(self.admin))
                for url in urls["get"]:
                    self.assertEqual(404, self.client.get(url).status_code, url)
                for url in urls["post"]:
                    self.assertEqual(404, self.client.post(url).status_code, url)
                self.assertTrue(EuEvidencePack.objects.filter(id=pack.id).exists())
                self.assertEqual(1, EuEvidenceOverride.objects.count())
        switches(eu_on=True)
        keys = nav_keys(self.admin)
        self.assertEqual(keys.index("eu_evidence_packs") + 1, keys.index(NAV_KEY))  # ACT, after EU Evidence Packs
        self.assertIn(NAV_KEY, nav_keys(self.outsider))
        for url in urls["get"]:
            self.assertEqual(200, self.client.get(url).status_code, url)

    def test_settings_superuser_only_and_needs_profiles(self):
        url = reverse("pro_regulatory_settings")
        self.client.force_login(self.member)
        assert_denied(self, self.client.post(url, {"certification_catalogs_enabled": "on",
                                                   "regulatory_profiles_enabled": "on"}))
        self.assertFalse(ComplianceSettings.load().certification_catalogs_enabled)
        self.client.force_login(self.admin)
        response = self.client.post(url, {"certification_catalogs_enabled": "on"})
        self.assertEqual(200, response.status_code)
        self.assertEqual(1, len(response.context["form"].errors["certification_catalogs_enabled"]))
        self.assertFalse(ComplianceSettings.load().certification_catalogs_enabled)
        self.assertRedirects(self.client.post(url, {"certification_catalogs_enabled": "on",
                                                    "regulatory_profiles_enabled": "on"}), url)
        saved = ComplianceSettings.load()
        self.assertEqual((True, True, False, False),
                         (saved.certification_catalogs_enabled, saved.regulatory_profiles_enabled,
                          saved.eu_evidence_packs_enabled, saved.pci_dss_enabled))
        self.assertTrue(certification.catalogs_enabled())
        self.assertContains(self.client.get(url), "data-pro-cert-settings")


class CertCatalogTest(DojoTestCase):
    def test_catalog_integrity(self):
        self.assertEqual(list(CertCatalog.values), list(cert_catalogs.CATALOGS))
        self.assertEqual((18, 13, 13), tuple(len(catalog.controls) for catalog in cert_catalogs.CATALOGS.values()))
        self.assertEqual(set(eu.RULES), set(certification.RULE_TITLES))
        for catalog in cert_catalogs.CATALOGS.values():
            with self.subTest(catalog=catalog.key):
                id_pattern, reference_pattern = ID_PATTERNS[catalog.key]
                ids = [control.id for control in catalog.controls]
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(("2026.1", "cert"), (catalog.version, catalog.group))
                self.assertTrue(catalog.source_url.startswith("https://"))
                for control in catalog.controls:
                    summary = str(control.summary)
                    self.assertRegex(control.id, id_pattern)
                    self.assertRegex(str(control.reference), reference_pattern, control.id)
                    self.assertTrue(summary.strip(), control.id)
                    self.assertLessEqual(len(summary), CERT_SUMMARY_MAX_LENGTH, control.id)
                    self.assertNotRegex(summary, STANDARD_TEXT, control.id)
                    self.assertNotRegex(summary, CLAIM, control.id)
                    self.assertEqual(len(control.rules), len(set(control.rules)), control.id)
                    for rule in control.rules:
                        self.assertIn(rule, eu.RULES, control.id)
                self.assertTrue(any(control.rules for control in catalog.controls))
                self.assertTrue(any(control.manual for control in catalog.controls))
        # The shared engine reads several rules only for certification controls: every CRA and DORA control keeps one.
        for catalog in eu_catalogs.CATALOGS.values():
            self.assertEqual([], [control.id for control in catalog.controls if control.also], catalog.key)
        for text in (eu.CERT_NOTICE, certification.SHARED_NOTICE):
            self.assertNotRegex(str(text), CLAIM)
            self.assertIn("assessor", str(text))


class CertRulesTest(CertWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_combined_status(self):
        present, gap, na = ((EuStatus.EVIDENCE_PRESENT, "p"), (EuStatus.GAP, "g"), (EuStatus.NOT_APPLICABLE, "n"))
        self.assertEqual((EuStatus.GAP, "p g n"), eu.combine([present, gap, na]))
        self.assertEqual((EuStatus.EVIDENCE_PRESENT, "n p"), eu.combine([na, present]))
        # Rules that read the same missing record say so once.
        self.assertEqual((EuStatus.NOT_APPLICABLE, "n"), eu.combine([na, na]))
        self.assertEqual((EuStatus.GAP, "g p"), eu.combine([gap, present, gap]))

    def test_rules_from_records(self):
        got = statuses(self.evidence(self.member, self.asset_a, "iso27001"))
        self.assertEqual((EuStatus.GAP, EuStatus.GAP, EuStatus.GAP, EuStatus.MANUAL, EuStatus.MANUAL),
                         (got["A.8.8"], got["A.5.9"], got["A.5.36"], got["A.8.15"], got["A.8.16"]))
        self.assertEqual(EuStatus.GAP, statuses(self.evidence(self.member, self.asset_a, "soc2"))["CC2.3"])
        # One scan: an open known-exploited finding past its SLA date keeps A.8.8, CC7.1 and NIS2 21(2)(e) gaps even
        # once Scan Cadence is met, and the A.8.8 summary names each part.
        test = self.scan(self.asset_a)
        kev = self.finding(test, "Exploited", known_exploited=True, active=True,
                           sla_expiration_date=date.today() - timedelta(days=3))
        policy = ScanCadencePolicy.objects.create(name="Cert weekly")
        ScanCadenceStatus.objects.create(policy=policy, product=self.asset_a, status=CadenceStatus.COMPLIANT,
                                         computed_at=timezone.now())
        regulatory.save_profile(self.asset_a, {"security_contact": "psirt@example.com"}, self.admin)
        iso = self.evidence(self.member, self.asset_a, "iso27001")
        self.assertEqual((EuStatus.GAP, EuStatus.EVIDENCE_PRESENT, EuStatus.EVIDENCE_PRESENT),
                         (statuses(iso)["A.8.8"], statuses(iso)["A.5.36"], statuses(iso)["A.5.21"]))
        self.assertIn("1 of 1 active finding(s) are past their SLA date", summaries(iso)["A.8.8"])
        self.assertIn("1 active finding(s) are known to be exploited (KEV)", summaries(iso)["A.8.8"])
        self.assertIn("No finding is risk accepted.", summaries(iso)["A.8.8"])
        soc2 = statuses(self.evidence(self.member, self.asset_a, "soc2"))
        self.assertEqual((EuStatus.GAP, EuStatus.EVIDENCE_PRESENT, EuStatus.EVIDENCE_PRESENT),
                         (soc2["CC7.1"], soc2["CC4.1"], soc2["CC2.3"]))
        self.assertEqual(EuStatus.GAP, statuses(self.evidence(self.member, self.asset_a, "nis2"))["NIS2-21-2e"])
        # Fixed and within SLA, criticality recorded: evidence present, and no risk acceptance is not a gap.
        Finding.objects.filter(id=kev.id).update(active=False, is_mitigated=True)
        Product.objects.filter(id=self.asset_a.id).update(business_criticality="high")
        self.asset_a.refresh_from_db()
        iso = self.evidence(self.member, self.asset_a, "iso27001")
        self.assertEqual((EuStatus.EVIDENCE_PRESENT, EuStatus.EVIDENCE_PRESENT),
                         (statuses(iso)["A.8.8"], statuses(iso)["A.5.9"]))
        self.assertIn("No finding is risk accepted.", summaries(iso)["A.8.8"])
        self.finding(test, "Accepted", active=False, risk_accepted=True)
        iso = self.evidence(self.member, self.asset_a, "iso27001")
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, statuses(iso)["A.8.8"])
        self.assertIn("1 finding(s) are risk accepted, so the exception is on record.", summaries(iso)["A.8.8"])
        self.assertEqual(EuStatus.EVIDENCE_PRESENT,
                         statuses(self.evidence(self.member, self.asset_a, "soc2"))["CC7.1"])
        self.assertEqual(EuStatus.EVIDENCE_PRESENT,
                         statuses(self.evidence(self.member, self.asset_a, "nis2"))["NIS2-21-2e"])

    def test_hidden_records_are_not_counted(self):
        self.finding(self.scan(self.asset_b), "Hidden exploited", known_exploited=True, active=True)
        self.finding(self.scan(self.asset_c), "Other asset exploited", known_exploited=True, active=True)
        data = self.evidence(self.member, self.asset_a, "iso27001")
        self.assertEqual((0, 0), (data["facts"]["tests"], data["facts"]["known_exploited_open"]))
        self.assertEqual(EuStatus.GAP, statuses(data)["A.5.21"])  # no scan of A itself


class SharedEvidenceTest(CertWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_one_evaluation_maps_consistently(self):
        switches(eu_on=True)
        test = self.scan(self.asset_a)
        self.finding(test, "Exploited", known_exploited=True, active=True)
        eu.save_override(self.asset_a, cert_catalogs.ISO27001, cert_catalogs.ISO27001.control("A.8.8"),
                         {"status": EuOverrideStatus.NOT_APPLICABLE, "justification": "Out of the ISMS scope."},
                         self.member)
        data = certification.shared_evidence(self.member, self.asset_a)
        read = [catalog["key"] for catalog in data["catalogs"]]
        self.assertEqual(["cra", "dora", "iso27001", "soc2", "nis2"], read)
        catalogs = {key: eu_catalogs.get(key) or cert_catalogs.get(key) for key in read}
        pages = {key: self.evidence(self.member, self.asset_a, key) if key in cert_catalogs.CATALOGS
                 else eu.evidence(self.member, self.asset_a, eu_catalogs.get(key)) for key in read}
        listed = set()
        for row in data["rows"]:
            with self.subTest(rule=row["rule"]):
                # One evaluation, the rule's own result from the same facts.
                self.assertEqual((row["status"], row["summary"]),
                                 tuple(str(v) for v in eu.RULES[row["rule"]](data["facts"])))
                for control in row["controls"]:
                    defined = catalogs[control["catalog"]].control(control["id"])
                    self.assertIn(row["rule"], defined.rules)
                    listed.add((control["catalog"], control["id"]))
                    page_row = next(r for r in pages[control["catalog"]]["controls"] if r["id"] == control["id"])
                    if len(defined.rules) == 1:  # a single-rule control shows the shared result on its own page
                        self.assertEqual(row["status"], page_row["automatic"]["status"], control["id"])
        # Every control that reads evidence is listed under each of its rules, and manual ones are only counted.
        expected = {(key, c.id) for key, catalog in catalogs.items() for c in catalog.controls if c.rules}
        self.assertEqual(expected, listed)
        self.assertEqual((len(expected), sum(len(c.controls) for c in catalogs.values()) - len(expected)),
                         (data["answered"], data["manual"]))
        kev = next(row for row in data["rows"] if row["rule"] == "known_exploited_open")
        self.assertEqual(EuStatus.GAP, kev["status"])
        self.assertEqual({("cra", "CRA-I-2a"), ("dora", "DORA-RTS-10-2f"), ("iso27001", "A.8.8"), ("soc2", "CC7.1"),
                          ("nis2", "NIS2-21-2e")}, {(c["catalog"], c["id"]) for c in kev["controls"]})
        overridden = [(row["rule"], c["override"]["status"]) for row in data["rows"] for c in row["controls"]
                      if c["override"]]
        self.assertEqual(sorted((rule, "not_applicable") for rule in cert_catalogs.ISO27001.control("A.8.8").rules),
                         sorted(overridden))
        # The page and its catalog filter.
        self.client.force_login(self.member)
        url = reverse("pro_cert_shared_evidence", args=[self.asset_a.id])
        page = self.client.get(url)
        self.assertContains(page, 'data-rule="known_exploited_open"')
        self.assertContains(page, 'data-control="cra:CRA-I-2a"')
        self.assertContains(page, 'data-override="not_applicable"')
        filtered = self.client.get(url, {"catalog": "soc2"})
        self.assertEqual({"soc2"}, {c["catalog"] for row in filtered.context["rows"] for c in row["controls"]})
        self.assertNotContains(filtered, 'data-control="cra:')
        # Without EU Evidence Packs, and for an asset outside the EU scopes, only the certification catalogs are read.
        switches(eu_on=False)
        self.assertEqual(["iso27001", "soc2", "nis2"],
                         [c["key"] for c in certification.shared_evidence(self.member, self.asset_a)["catalogs"]])
        switches(eu_on=True)
        self.assertEqual(["iso27001", "soc2", "nis2"],
                         [c["key"] for c in certification.shared_evidence(self.member, self.asset_c)["catalogs"]])

    def test_page_counts_follow_the_catalog_filter(self):
        switches(eu_on=True)
        self.client.force_login(self.member)
        url = reverse("pro_cert_shared_evidence", args=[self.asset_a.id])
        data = certification.shared_evidence(self.member, self.asset_a)
        self.assertEqual(5, len(data["catalogs"]))
        everything = self.client.get(url)
        self.assertContains(everything, f"{len(data['rows'])} pieces of evidence answering {data['answered']} controls "
                                        f"across 5 catalogs")
        self.assertContains(everything, f"{data['manual']} controls have no DefectDojo evidence")
        # Filtered to SOC 2, the subtitle and the manual count are SOC 2's own, not the totals of all five catalogs.
        soc2 = cert_catalogs.SOC2
        rules = {rule for control in soc2.controls for rule in control.rules}
        answered = sum(1 for control in soc2.controls if control.rules)
        self.assertEqual((6, 6, 7), (len(rules), answered, len(soc2.controls) - answered))
        filtered = self.client.get(url, {"catalog": "soc2"})
        self.assertContains(filtered, f"{len(rules)} pieces of evidence answering {answered} {soc2.name} controls")
        self.assertContains(filtered, f"{len(soc2.controls) - answered} controls have no DefectDojo evidence")
        self.assertNotContains(filtered, f"answering {data['answered']} controls")
        self.assertNotContains(filtered, f"{data['manual']} controls have no DefectDojo evidence")


@override_settings(PRO_RBAC_ENABLED=True)
class CertUnderRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: asset Maintainers and Owners override and generate, Readers and Writers only read."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("certrbac")
        switches()

    def test_writes_need_asset_edit_and_reads_need_view(self):
        page = reverse("pro_cert_catalog_asset", args=[self.a1.id, "soc2"])
        shared = reverse("pro_cert_shared_evidence", args=[self.a1.id])
        override = reverse("pro_cert_override", args=[self.a1.id, "soc2", "CC7.2"])
        generate = reverse("pro_cert_pack_generate", args=[self.a1.id, "soc2"])
        data = {"status": EuOverrideStatus.GAP, "justification": "No monitoring records."}
        for user in (self.direct["Reader"], self.direct["Writer"], self.global_reader):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.get(page)
                self.assertEqual(200, response.status_code)
                self.assertFalse(response.context["can_edit"])
                self.assertEqual(200, self.client.get(shared).status_code)
                assert_denied(self, self.client.post(override, data))
                assert_denied(self, self.client.post(generate))
        self.assertFalse(EuEvidenceOverride.objects.exists())
        self.assertFalse(EuEvidencePack.objects.exists())
        self.client.force_login(self.direct["Maintainer"])
        self.client.post(override, data)
        self.client.post(generate)
        pack = EuEvidencePack.objects.get()
        self.assertEqual((self.direct["Maintainer"].id, "soc2", 1),
                         (pack.generated_by_id, pack.catalog, EuEvidenceOverride.objects.count()))
        self.client.force_login(self.direct["Reader"])
        assert_denied(self, self.client.post(reverse("pro_cert_pack_delete", args=[pack.id])))
        self.client.force_login(self.outsider)
        for url in (page, shared, override, reverse("pro_cert_pack", args=[pack.id]),
                    reverse("pro_cert_pack_workbook", args=[pack.id])):
            self.assertEqual(404, self.client.get(url).status_code, url)
        self.assertEqual(404, self.client.post(reverse("pro_cert_pack_delete", args=[pack.id])).status_code)
        self.assertNotIn(self.a1.id, [p.id for p in self.client.get(reverse("pro_cert_catalogs")).context["rows"]])
        self.assertTrue(EuEvidencePack.objects.filter(id=pack.id).exists())


class CertPackTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, CertWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_pack_freezes_the_evidence_and_stays_in_its_feature(self):
        switches(eu_on=True)
        self.client.force_login(self.member)
        eu.save_override(self.asset_a, cert_catalogs.NIS2, cert_catalogs.NIS2.control("NIS2-20-1"),
                         {"status": EuOverrideStatus.EVIDENCE_PRESENT, "justification": "Board minutes 2026-03."},
                         self.member)
        response = self.client.post(reverse("pro_cert_pack_generate", args=[self.asset_a.id, "nis2"]))
        pack = EuEvidencePack.objects.get()
        self.assertRedirects(response, reverse("pro_cert_pack", args=[pack.id]))
        data = pack.data
        self.assertEqual(("nis2", "2026.1", "cert-member", 13, str(eu.CERT_NOTICE)),
                         (data["catalog"], data["catalog_version"], data["generated_by"], len(data["controls"]),
                          data["notice"]))
        row = next(row for row in data["controls"] if row["id"] == "NIS2-20-1")
        self.assertEqual((EuStatus.MANUAL, EuStatus.EVIDENCE_PRESENT), (row["automatic"]["status"],
                                                                       row["assessor_status"]))
        self.scan(self.asset_a)
        eu.clear_override(self.asset_a, cert_catalogs.NIS2, cert_catalogs.NIS2.control("NIS2-20-1"))
        pack.refresh_from_db()
        self.assertEqual(data, pack.data)
        self.assertContains(self.client.get(reverse("pro_cert_pack", args=[pack.id])), "Board minutes 2026-03.")
        # A certification pack never opens on the EU pages, an EU pack never on these, and the EU list's latest pack
        # ignores certification packs.
        eu_pack = eu.generate_pack(self.member, self.asset_a, eu_catalogs.CRA)
        for url in (reverse("pro_eu_evidence_pack", args=[pack.id]), reverse("pro_eu_evidence_pack_workbook", args=[pack.id]),
                    reverse("pro_cert_pack", args=[eu_pack.id]), reverse("pro_cert_pack_workbook", args=[eu_pack.id])):
            self.assertEqual(404, self.client.get(url).status_code, url)
        for url in (reverse("pro_eu_evidence_pack_delete", args=[pack.id]),
                    reverse("pro_cert_pack_delete", args=[eu_pack.id])):
            self.assertEqual(404, self.client.post(url).status_code, url)
        self.assertEqual(2, EuEvidencePack.objects.count())
        EuEvidencePack.objects.filter(id=eu_pack.id).delete()
        rows = self.client.get(reverse("pro_eu_evidence")).context["rows"]
        self.assertEqual([None], [row["latest_pack"] for row in rows if row["product"].id == self.asset_a.id])

    def test_get_pages_write_nothing_and_delete_needs_post(self):
        switches()
        pack = eu.generate_pack(self.admin, self.asset_a, cert_catalogs.SOC2)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        for url in (reverse("pro_cert_pack_generate", args=[self.asset_a.id, "soc2"]),
                    reverse("pro_cert_pack_delete", args=[pack.id])):
            self.assertEqual(403, strict.post(url).status_code)
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            for url in (reverse("pro_cert_catalogs"), reverse("pro_cert_shared_evidence", args=[self.asset_a.id]),
                        reverse("pro_cert_catalog_asset", args=[self.asset_a.id, "soc2"]),
                        reverse("pro_cert_override", args=[self.asset_a.id, "soc2", "CC7.2"]),
                        reverse("pro_cert_pack", args=[pack.id]), reverse("pro_cert_pack_workbook", args=[pack.id])):
                self.assertEqual(200, self.client.get(url).status_code, url)
            self.assertEqual(405, self.client.get(reverse("pro_cert_pack_delete", args=[pack.id])).status_code)
        writes = [q["sql"][:120] for q in ctx.captured_queries
                  if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertEqual(1, EuEvidencePack.objects.count())
        self.assertRedirects(self.client.post(reverse("pro_cert_pack_delete", args=[pack.id])),
                             reverse("pro_cert_catalog_asset", args=[self.asset_a.id, "soc2"]))
        self.assertFalse(EuEvidencePack.objects.exists())
        # An unknown catalog or control is a 404.
        for bad in (reverse("pro_cert_catalog_asset", args=[self.asset_a.id, "cra"]),
                    reverse("pro_cert_override", args=[self.asset_a.id, "soc2", "CC99.9"])):
            self.assertEqual(404, self.client.get(bad).status_code, bad)

    def test_workbook_holds_only_the_pack_and_neutralises_formulas(self):
        switches()
        self.finding(self.scan(self.asset_b), "Hidden finding on B", active=True)
        eu.generate_pack(self.admin, self.asset_b, cert_catalogs.ISO27001)
        eu.save_override(self.asset_a, cert_catalogs.ISO27001, cert_catalogs.ISO27001.control("A.5.19"),
                         {"status": EuOverrideStatus.GAP, "justification": '=HYPERLINK("https://evil.example","x")',
                          "reference": "+1+1"}, self.admin)
        pack = eu.generate_pack(self.member, self.asset_a, cert_catalogs.ISO27001)
        hidden = EuEvidencePack.objects.get(product=self.asset_b)
        self.client.force_login(self.member)
        self.assertEqual(404, self.client.get(reverse("pro_cert_pack_workbook", args=[hidden.id])).status_code)
        self.assertEqual(404, self.client.get(reverse("pro_cert_pack", args=[hidden.id])).status_code)
        response = self.client.get(reverse("pro_cert_pack_workbook", args=[pack.id]))
        self.assertEqual(200, response.status_code)
        self.assertIn("control-evidence-iso27001-cert-asset-a-", response["Content-Disposition"])
        book = load_workbook(io.BytesIO(response.content))
        self.assertEqual(["Summary", "Controls", "Facts"], book.sheetnames)
        self.assertEqual(("Control Evidence Pack", 19), (book["Summary"]["A1"].value, book["Controls"].max_row))
        cells = [cell for sheet in book for row in sheet.iter_rows() for cell in row if cell.value is not None]
        self.assertEqual([], [cell.coordinate for cell in cells if cell.data_type == "f"])
        text = "\n".join(str(cell.value) for cell in cells)
        self.assertIn('=HYPERLINK("https://evil.example","x")', text)
        for hidden_text in ("cert hidden asset b", "hidden finding on b"):
            self.assertNotIn(hidden_text, text.lower())
        self.assertNotRegex(text, CLAIM)

    def test_query_count_does_not_grow_with_rows(self):
        switches(eu_on=True)
        self.client.force_login(self.member)
        page = reverse("pro_cert_catalog_asset", args=[self.asset_a.id, "iso27001"])
        shared = reverse("pro_cert_shared_evidence", args=[self.asset_a.id])
        generate = reverse("pro_cert_pack_generate", args=[self.asset_a.id, "iso27001"])
        listing = reverse("pro_cert_catalogs")

        def count(method, target):
            with CaptureQueriesContext(connection) as ctx:
                self.assertIn(method(target).status_code, (200, 302))
            return len(ctx.captured_queries)

        def counts():
            return (count(self.client.get, page), count(self.client.get, shared), count(self.client.post, generate),
                    count(self.client.get, listing))

        self.finding(self.scan(self.asset_a), "One", known_exploited=True, active=True)
        eu.save_override(self.asset_a, eu_catalogs.CRA, eu_catalogs.CRA.controls[0],
                         {"status": EuOverrideStatus.GAP, "justification": "j"}, self.member)
        eu.generate_pack(self.member, self.asset_a, cert_catalogs.ISO27001)
        one = counts()
        policy = ScanCadencePolicy.objects.create(name="Cert many")
        ScanCadenceStatus.objects.create(policy=policy, product=self.asset_a, status=CadenceStatus.DUE,
                                         computed_at=timezone.now())
        for index in range(12):
            extra = self.scan(self.asset_a, days_ago=index + 2)
            self.finding(extra, f"Many {index}", known_exploited=bool(index % 2), active=True,
                         component_name=f"lib{index}", sla_expiration_date=date.today() - timedelta(days=index),
                         risk_accepted=not index % 3)
            for catalog in (cert_catalogs.ISO27001, cert_catalogs.SOC2, eu_catalogs.DORA):
                eu.save_override(self.asset_a, catalog, catalog.controls[index], {"status": EuOverrideStatus.GAP,
                                                                                   "justification": "j"}, self.member)
            eu.generate_pack(self.member, self.asset_a, cert_catalogs.ISO27001)
            product = Product.objects.create(name=f"Cert Many {index}", prod_type=self.org, description="m")
            product.authorized_users.add(self.member)
        self.assertEqual(one, counts())
