"""
FDA Cyber Device Pack (pro_compliance, PRO-FEATURE-MAP 6.7): the switch, the Regulatory Profile's FDA fields, the FD&C
Act section 524B catalog and its rules on the shared evidence engine, the component inventory and its CycloneDX
export, Shared Evidence, assessor overrides, dated packs and their workbook.
"""
import io
import json
import re
from datetime import date, timedelta

from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from openpyxl import load_workbook

from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro.attack_surface.models import Dependency, DependencyAsset, DependencyFinding
from dojo.pro.compliance import cert_catalogs, certification, eu, eu_catalogs, fda, fda_catalog, regulatory
from dojo.pro.compliance.constants import (
    CERT_SUMMARY_MAX_LENGTH,
    CraProductClass,
    EuOverrideStatus,
    EuStatus,
    FdaCatalog,
    SubmissionStage,
)
from dojo.pro.compliance.models import ComplianceSettings, EuEvidenceOverride, EuEvidencePack, RegulatoryProfile
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_governance_audit import assert_denied

# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
# Wording that would claim an FDA outcome, or compliance, rather than show evidence.
CLAIM = re.compile(r"\bcompliant\b|\bcomplies\b|\bcleared\b|\bclearance (is|was) (granted|obtained)|\bapproved\b|"
                   r"\bFDA[- ]approv|\bsubmission[- ]ready\b|\bready (for|to) submi|\bmeets section 524B\b|"
                   r"\bsatisf(y|ies|ied) (section|524B)|\bpassed\b|\bcertified\b|\battest(s|ed)\b",
                   re.IGNORECASE)
NAV_KEY = "fda_cyber_device_pack"
KEY = FdaCatalog.FDA524B
URN = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
FDA_RULES = {"patch_cycle", "critical_out_of_cycle", "component_inventory", "sbom_elements", "component_support",
             "component_vulnerabilities", "lifecycle_metrics"}


def switches(*, fda_on=True, profiles_on=True, cert_on=False, eu_on=False):
    ComplianceSettings.objects.update_or_create(
        pk=1, defaults={"fda_cyber_device_pack_enabled": fda_on, "regulatory_profiles_enabled": profiles_on,
                        "certification_catalogs_enabled": cert_on, "eu_evidence_packs_enabled": eu_on})


def nav_keys(user):
    return [node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))]


def statuses(data):
    return {row["id"]: row["automatic"]["status"] for row in data["controls"]}


def summaries(data):
    return {row["id"]: row["automatic"]["summary"] for row in data["controls"]}


class FdaWorld:

    """
    Superuser, an OSS authorized user of assets A and C, an outsider. A is a cyber device in CRA scope; B (hidden from
    the member) is a cyber device; C has no profile. All three are in one Organization.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="fda-admin", is_superuser=True, is_staff=True)
        cls.member = Dojo_User.objects.create(username="fda-member")
        cls.outsider = Dojo_User.objects.create(username="fda-outsider")
        cls.org = Product_Type.objects.create(name="Fda Org")
        cls.other_org = Product_Type.objects.create(name="Fda Other Org")
        cls.asset_a = Product.objects.create(name="Fda Device A", prod_type=cls.org, description="a")
        cls.asset_b = Product.objects.create(name="Fda Hidden Device B", prod_type=cls.org, description="b")
        cls.asset_c = Product.objects.create(name="Fda Plain C", prod_type=cls.org, description="c")
        cls.asset_a.authorized_users.add(cls.member)
        cls.asset_c.authorized_users.add(cls.member)
        cls.test_type, _ = Test_Type.objects.get_or_create(name="Fda Scan")
        cls.engagements = {product.id: Engagement.objects.create(
            name=f"{product.name} E", product=product, target_start=timezone.now(), target_end=timezone.now())
            for product in (cls.asset_a, cls.asset_b, cls.asset_c)}
        regulatory.save_profile(cls.asset_a, {"is_cyber_device": True, "cra_product_class": CraProductClass.DEFAULT,
                                              "device_identifier": "00812345678901"}, cls.admin)
        regulatory.save_profile(cls.asset_b, {"is_cyber_device": True}, cls.admin)

    @classmethod
    def scan(cls, product, days_ago=1):
        when = timezone.now() - timedelta(days=days_ago)
        return Test.objects.create(engagement=cls.engagements[product.id], test_type=cls.test_type, target_start=when,
                                   target_end=when)

    @classmethod
    def finding(cls, test, title="Fda finding", severity="High", **fields):
        finding = Finding.objects.create(title=title, test=test, severity=severity, reporter=cls.admin)
        # Set flags directly: the OSS save would recompute the SLA date and the status fields.
        Finding.objects.filter(id=finding.id).update(**fields)
        return finding

    @classmethod
    def record(cls, *, purl_type="npm", namespace="", name="lodash", version="4.17.21", org=None, **fields):
        return Dependency.objects.create(organization=org or cls.org, purl_type=purl_type, namespace=namespace,
                                         name=name, version=version, **fields)

    def evidence(self, user, product):
        return eu.evidence(user, product, fda_catalog.FDA524B)


class FdaSwitchTest(FdaWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def urls(self, pack):
        a = self.asset_a.id
        return {
            "get": [reverse("pro_fda_devices"), reverse("pro_fda_device_default", args=[a]),
                    reverse("pro_fda_asset", args=[a, KEY]), reverse("pro_fda_inventory", args=[a]),
                    reverse("pro_fda_sbom", args=[a]), reverse("pro_fda_override", args=[a, KEY, "524B-B2"]),
                    reverse("pro_fda_pack", args=[pack.id]), reverse("pro_fda_pack_workbook", args=[pack.id])],
            "post": [reverse("pro_fda_pack_generate", args=[a, KEY]),
                     reverse("pro_fda_override_clear", args=[a, KEY, "524B-B2"]),
                     reverse("pro_fda_pack_delete", args=[pack.id])],
        }

    def test_off_is_inert(self):
        switches()
        pack = eu.generate_pack(self.admin, self.asset_a, fda_catalog.FDA524B)
        EuEvidenceOverride.objects.create(product=self.asset_a, catalog=KEY, control_id="524B-B2",
                                          catalog_version="2026.1", status=EuOverrideStatus.GAP, justification="j")
        urls = self.urls(pack)
        profile_url = reverse("pro_regulatory_profile", args=[self.asset_a.id])
        api = reverse("regulatory_profiles-detail", args=[RegulatoryProfile.objects.get(product=self.asset_a).id])
        self.client.force_login(self.admin)
        # Off, and on without Regulatory Profiles: hidden and a 404 everywhere, the profile's FDA fields neither shown
        # nor accepted (page, card, API), and nothing removed.
        for state in ({"fda_on": False, "profiles_on": True}, {"fda_on": True, "profiles_on": False}):
            with self.subTest(**state):
                switches(**state, eu_on=False)
                ComplianceSettings.objects.filter(pk=1).update(pci_dss_enabled=True)  # keeps the profile page up
                self.assertFalse(fda.fda_enabled())
                self.assertNotIn(NAV_KEY, nav_keys(self.admin))
                for url in urls["get"]:
                    self.assertEqual(404, self.client.get(url).status_code, url)
                for url in urls["post"]:
                    self.assertEqual(404, self.client.post(url).status_code, url)
                page = self.client.get(profile_url)
                self.assertFalse(set(regulatory.FDA_FIELDS) & set(page.context["form"].fields))
                self.assertNotContains(page, "data-pro-fda-fields")
                self.assertFalse(set(regulatory.FDA_FIELDS) & set(self.client.get(api).json()))
                self.client.patch(api, {"is_cyber_device": False, "device_identifier": "changed"},
                                  content_type="application/json")
                profile = RegulatoryProfile.objects.get(product=self.asset_a)
                self.assertEqual((True, "00812345678901"), (profile.is_cyber_device, profile.device_identifier))
                self.assertTrue(EuEvidencePack.objects.filter(id=pack.id).exists())
                self.assertEqual(1, EuEvidenceOverride.objects.count())
                ComplianceSettings.objects.filter(pk=1).update(pci_dss_enabled=False)
        switches(cert_on=True)
        keys = nav_keys(self.admin)
        self.assertEqual(keys.index("certification_catalogs") + 1, keys.index(NAV_KEY))  # ACT, after Certification
        self.assertIn(NAV_KEY, nav_keys(self.outsider))
        for url in urls["get"]:
            self.assertIn(self.client.get(url).status_code, (200, 302), url)
        self.assertTrue(set(regulatory.FDA_FIELDS) <= set(self.client.get(api).json()))

    def test_settings_superuser_only_and_needs_profiles(self):
        url = reverse("pro_regulatory_settings")
        self.client.force_login(self.member)
        assert_denied(self, self.client.post(url, {"fda_cyber_device_pack_enabled": "on",
                                                   "regulatory_profiles_enabled": "on"}))
        self.assertFalse(ComplianceSettings.load().fda_cyber_device_pack_enabled)
        self.client.force_login(self.admin)
        response = self.client.post(url, {"fda_cyber_device_pack_enabled": "on"})
        self.assertEqual(200, response.status_code)
        self.assertEqual(1, len(response.context["form"].errors["fda_cyber_device_pack_enabled"]))
        self.assertFalse(ComplianceSettings.load().fda_cyber_device_pack_enabled)
        self.assertRedirects(self.client.post(url, {"fda_cyber_device_pack_enabled": "on",
                                                    "regulatory_profiles_enabled": "on"}), url)
        saved = ComplianceSettings.load()
        self.assertEqual((True, True, False, False, False),
                         (saved.fda_cyber_device_pack_enabled, saved.regulatory_profiles_enabled,
                          saved.certification_catalogs_enabled, saved.eu_evidence_packs_enabled,
                          saved.pci_dss_enabled))
        self.assertTrue(fda.fda_enabled())
        self.assertContains(self.client.get(url), "data-pro-fda-settings")


class FdaProfileTest(FdaWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_fields_are_edited_with_asset_edit_permission(self):
        switches()
        url = reverse("pro_regulatory_profile", args=[self.asset_c.id])
        values = {"is_cyber_device": "on", "device_identifier": "MODEL-7", "submission_stage": SubmissionStage.PREPARING,
                  "patch_cycle_days": "90", "patch_cycle_rationale": "Quarterly, matching the hospital change window.",
                  "cra_product_class": CraProductClass.NOT_APPLICABLE}
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.post(url, values).status_code)
        self.assertFalse(RegulatoryProfile.objects.filter(product=self.asset_c).exists())
        self.client.force_login(self.member)
        page = self.client.get(url)
        self.assertTrue(set(regulatory.FDA_FIELDS) <= set(page.context["form"].fields))
        self.assertEqual(200, self.client.post(url, {**values, "patch_cycle_days": "0"}).status_code)  # 1..3650
        self.assertFalse(RegulatoryProfile.objects.filter(product=self.asset_c).exists())
        self.assertRedirects(self.client.post(url, values), url)
        profile = RegulatoryProfile.objects.get(product=self.asset_c)
        self.assertEqual((True, "MODEL-7", SubmissionStage.PREPARING, 90),
                         (profile.is_cyber_device, profile.device_identifier, profile.submission_stage,
                          profile.patch_cycle_days))
        card = self.client.get(reverse("view_product", args=[self.asset_c.id]))
        self.assertContains(card, 'data-field="device_identifier"')
        self.assertContains(card, "MODEL-7")
        # The API takes them too, under the same edit check.
        api = reverse("regulatory_profiles-detail", args=[profile.id])
        response = self.client.patch(api, {"submission_stage": SubmissionStage.SUBMITTED},
                                     content_type="application/json")
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(SubmissionStage.SUBMITTED, RegulatoryProfile.objects.get(id=profile.id).submission_stage)


class FdaCatalogTest(DojoTestCase):
    def test_catalog_integrity_and_wording(self):
        catalog = fda_catalog.FDA524B
        self.assertEqual([KEY], list(fda_catalog.CATALOGS))
        self.assertEqual(("2026.1", "fda", 18), (catalog.version, catalog.group, len(catalog.controls)))
        self.assertTrue(catalog.source_url.startswith("https://www.fda.gov/"))
        ids = [control.id for control in catalog.controls]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(eu.RULES), set(certification.RULE_TITLES))
        for control in catalog.controls:
            with self.subTest(control=control.id):
                summary = str(control.summary)
                self.assertRegex(str(control.reference), r"^(Section 524B\(b\)\([1-4]\)|Guidance [VI]+\.[A-C])")
                self.assertTrue(summary.strip())
                self.assertLessEqual(len(summary), CERT_SUMMARY_MAX_LENGTH)
                self.assertNotRegex(summary, CLAIM)
                self.assertNotIn('"', summary)  # our own words, never a quotation
                for rule in control.rules:
                    self.assertIn(rule, eu.RULES)
        # Each statute subsection (b)(1)-(b)(4) has a control; 12 read DefectDojo records, the rest are Manual.
        for part in ("(b)(1)", "(b)(2)(A)", "(b)(2)(B)", "(b)(3)", "(b)(4)"):
            self.assertTrue(any(part in str(c.reference) for c in catalog.controls), part)
        self.assertEqual(12, sum(1 for control in catalog.controls if control.rules))
        # The FDA-only rules read facts only the FDA catalog adds: no other catalog names them.
        others = [*eu_catalogs.CATALOGS.values(), *cert_catalogs.CATALOGS.values()]
        self.assertEqual(set(), FDA_RULES & {rule for c in others for control in c.controls for rule in control.rules})
        self.assertEqual(set(), FDA_RULES - {rule for control in catalog.controls for rule in control.rules})
        for text in (eu.FDA_NOTICE, *(str(title) for title in certification.RULE_TITLES.values())):
            self.assertNotRegex(str(text), CLAIM)
        self.assertIn("submission team", str(eu.FDA_NOTICE))


class FdaRulesTest(FdaWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_rules_from_records(self):
        switches()
        got = statuses(self.evidence(self.member, self.asset_a))
        # Nothing recorded yet: every automatic control is a gap, the rest Manual.
        self.assertEqual({EuStatus.GAP}, {got[c.id] for c in fda_catalog.FDA524B.controls if c.rules})
        self.assertEqual({EuStatus.MANUAL}, {got[c.id] for c in fda_catalog.FDA524B.controls if c.manual})
        # A scan with an active critical finding past its SLA date naming a component, a supplied dependency record,
        # the disclosure contact, the support period and a justified update interval.
        test = self.scan(self.asset_a)
        self.finding(test, "Critical overdue", severity="Critical", active=True, component_name="openssl",
                     component_version="3.0.1", sla_expiration_date=date.today() - timedelta(days=2))
        record = self.record(supplier_name="OpenJS Foundation", support_level="actively_maintained",
                             end_of_support_date=date(2030, 1, 1))
        DependencyAsset.objects.create(dependency=record, product=self.asset_a)
        regulatory.save_profile(self.asset_a, {"security_contact": "psirt@example.com",
                                               "support_period_end": date(2031, 1, 1), "patch_cycle_days": 30},
                                self.admin)
        data = self.evidence(self.member, self.asset_a)
        got, text = statuses(data), summaries(data)
        self.assertEqual((EuStatus.GAP, EuStatus.GAP, EuStatus.EVIDENCE_PRESENT, EuStatus.EVIDENCE_PRESENT),
                         (got["524B-B2A"], got["524B-B2B"], got["524B-B1-CVD"], got["524B-B2-SUPPORT"]))
        self.assertIn("with no rationale", text["524B-B2A"])
        self.assertIn("1 of 1 active critical finding(s) are past their SLA date.", text["524B-B2B"])
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, got["524B-B3"])
        self.assertIn("2 component(s) recorded: 1 named by findings, 1 from dependency records.", text["524B-B3"])
        # openssl (from the finding) has no supplier and no support level; lodash (the record) has both.
        self.assertEqual((EuStatus.GAP, EuStatus.GAP), (got["524B-B3-ELEMENTS"], got["524B-B3-SUPPORT"]))
        self.assertIn("Of 2 component(s), 1 have no supplier and 0 have no version.", text["524B-B3-ELEMENTS"])
        self.assertIn("1 of 2 component(s) have no support level recorded. 1 record an end-of-support date.",
                      text["524B-B3-SUPPORT"])
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, got["524B-B3-VULNS"])
        self.assertIn("1 of 2 component(s) are named by an active finding, 0 by a known-exploited one",
                      text["524B-B3-VULNS"])
        self.assertIn("0 of 1 finding(s) are mitigated.", text["GD-METRICS"])
        self.assertEqual(data["facts"]["inventory"]["components"], 2)
        # Fixed, justified, supplied: the gaps close.
        Finding.objects.filter(test=test).update(active=False, is_mitigated=True,
                                                 mitigated=timezone.now(), date=date.today() - timedelta(days=10))
        Dependency.objects.create(organization=self.org, purl_type="generic", name="openssl", version="3.0.1",
                                  supplier_name="OpenSSL", support_level="security_fixes_only")
        regulatory.save_profile(self.asset_a, {"patch_cycle_rationale": "Monthly, the vendor's cadence."}, self.admin)
        data = self.evidence(self.member, self.asset_a)
        got, text = statuses(data), summaries(data)
        # The new openssl record is not tied to the device, so it does not join the inventory yet.
        self.assertEqual(EuStatus.GAP, got["524B-B3-ELEMENTS"])
        DependencyAsset.objects.create(dependency=Dependency.objects.get(name="openssl"), product=self.asset_a)
        data = self.evidence(self.member, self.asset_a)
        got, text = statuses(data), summaries(data)
        self.assertEqual({EuStatus.EVIDENCE_PRESENT},
                         {got[i] for i in ("524B-B2A", "524B-B2B", "524B-B3", "524B-B3-ELEMENTS", "524B-B3-SUPPORT",
                                           "524B-B3-VULNS", "GD-METRICS", "524B-B1-KEV")})
        self.assertIn("1 of 1 finding(s) are mitigated. A mitigated finding took 10.0 day(s) on average",
                      text["GD-METRICS"])
        self.assertIn("not recorded in DefectDojo", text["GD-METRICS"])
        self.assertEqual(2, data["facts"]["inventory"]["components"])  # the openssl finding joined its record

    def test_other_catalogs_are_unchanged(self):
        # FDA on, a cyber device with components and FDA facts: every CRA, DORA, ISO, SOC 2 and NIS2 result is the
        # one the same records give with the FDA Cyber Device Pack off.
        test = self.scan(self.asset_a)
        self.finding(test, "Exploited", known_exploited=True, active=True, component_name="log4j",
                     component_version="2.14.0")
        regulatory.save_profile(self.asset_a, {"supports_critical_or_important_function": True}, self.admin)
        catalogs = [*eu_catalogs.CATALOGS.values(), *cert_catalogs.CATALOGS.values()]
        now = timezone.now()

        def results():
            return {c.key: [(row["id"], row["automatic"]) for row in eu.evidence(self.member, self.asset_a, c, now)
                            ["controls"]] for c in catalogs}

        switches(fda_on=False, cert_on=True, eu_on=True)
        off = results()
        switches(fda_on=True, cert_on=True, eu_on=True)
        self.assertEqual(off, results())
        fda_facts = set(fda.extra_facts(self.member, self.asset_a, regulatory.profile_of(self.asset_a), now))
        self.assertEqual(set(), fda_facts & set(eu.evidence(self.member, self.asset_a, cert_catalogs.ISO27001,
                                                            now)["facts"]))


class FdaInventoryTest(FdaWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_dedup_by_purl_name_and_version(self):
        test = self.scan(self.asset_a)
        first_lodash = self.finding(test, "lodash 1", active=True, component_name="lodash", component_version="4.17.21")
        self.finding(test, "lodash 2", active=True, known_exploited=True, component_name="lodash",
                     component_version="4.17.21")
        self.finding(test, "requests", active=False, component_name="requests", component_version="2.31.0")
        tied = self.finding(test, "pyyaml", active=True, component_name="PyYAML", component_version="5.3")
        # lodash: one npm record of the same name and version absorbs the finding component.
        lodash = self.record(supplier_name="OpenJS Foundation")
        DependencyAsset.objects.create(dependency=lodash, product=self.asset_a)
        # One of the two lodash findings is also tied to the record: it is still one finding, never two.
        DependencyFinding.objects.create(dependency=lodash, finding=first_lodash)
        # left-pad 1.0: two typed records of that name and version, so the finding component stays generic.
        self.finding(test, "left-pad", active=True, component_name="left-pad", component_version="1.0")
        for purl_type in ("npm", "pypi"):
            DependencyAsset.objects.create(dependency=self.record(purl_type=purl_type, name="left-pad", version="1.0"),
                                           product=self.asset_a)
        # A record tied to a visible finding (not to the asset) joins the inventory; its tie counts that finding.
        yaml = self.record(purl_type="pypi", name="pyyaml", version="5.3")
        DependencyFinding.objects.create(dependency=yaml, finding=tied)
        data = fda.inventory(self.member, self.asset_a)
        rows = {row["purl"]: row for row in data["components"]}
        self.assertEqual(["pkg:generic/left-pad@1.0", "pkg:npm/left-pad@1.0", "pkg:pypi/left-pad@1.0",
                          "pkg:npm/lodash@4.17.21", "pkg:generic/PyYAML@5.3", "pkg:pypi/pyyaml@5.3",
                          "pkg:generic/requests@2.31.0"], [row["purl"] for row in data["components"]])
        self.assertFalse(data["truncated"])
        lodash_row = rows["pkg:npm/lodash@4.17.21"]
        self.assertEqual((["dependency_record", "findings"], 2, 2, 1, True, "OpenJS Foundation"),
                         (lodash_row["sources"], lodash_row["total_findings"], lodash_row["active_findings"],
                          lodash_row["known_exploited"], lodash_row["known_vulnerable"], lodash_row["supplier"]))
        self.assertEqual((1, 1, True), (rows["pkg:pypi/pyyaml@5.3"]["total_findings"],
                                        rows["pkg:pypi/pyyaml@5.3"]["active_findings"],
                                        rows["pkg:pypi/pyyaml@5.3"]["known_vulnerable"]))
        self.assertFalse(rows["pkg:generic/requests@2.31.0"]["known_vulnerable"])  # only an inactive finding
        counts = fda.inventory_counts(data)
        self.assertEqual((7, 4, 4, 1, 7, 4), (counts["components"], counts["from_findings"], counts["from_records"],
                                              counts["with_supplier"], counts["with_version"],
                                              counts["with_active_findings"]))
        # The bound: a smaller limit cuts the list and says so.
        cut = fda.inventory(self.member, self.asset_a, limit=2)
        self.assertEqual((2, True), (len(cut["components"]), cut["truncated"]))

    def test_only_what_the_viewer_may_see(self):
        test = self.scan(self.asset_a)
        self.finding(test, "Visible", active=True, component_name="visible-lib", component_version="1")
        self.finding(self.scan(self.asset_b), "Hidden", active=True, component_name="hidden-asset-lib",
                     component_version="1")
        archived = self.scan(self.asset_a)
        self.finding(archived, "Archived", active=True, component_name="archived-test-lib", component_version="1")
        Test.objects.filter(id=archived.id).update(archived_at=timezone.now())
        # Records of the asset's Organization not tied to it, and records of another Organization, are left out.
        self.record(name="untied-lib")
        DependencyAsset.objects.create(dependency=self.record(name="b-lib"), product=self.asset_b)
        self.record(name="other-org-lib", org=self.other_org)
        names = [row["name"] for row in fda.inventory(self.member, self.asset_a)["components"]]
        self.assertEqual(["visible-lib"], names)
        self.assertEqual(["hidden-asset-lib"], [row["name"] for row in fda.inventory(self.admin, self.asset_b)
                                                ["components"] if row["name"] != "b-lib"])


class FdaSbomTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, FdaWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_cyclonedx_structure_authorized_and_deterministic(self):
        switches()
        test = self.scan(self.asset_a)
        self.finding(test, "Exploited", active=True, known_exploited=True, component_name="@babel/core",
                     component_version="7.0.0")
        self.finding(test, "Fixed", active=False, component_name="zlib", component_version="1.2.11")
        DependencyAsset.objects.create(
            dependency=self.record(namespace="@babel", name="core", version="7.0.0", supplier_name="Babel",
                                   supplier_url="https://babeljs.io", support_level="end_of_life",
                                   end_of_support_date=date(2024, 6, 1)), product=self.asset_a)
        self.finding(self.scan(self.asset_b), "Hidden", active=True, component_name="hidden-asset-lib",
                     component_version="9")
        self.client.force_login(self.member)
        url = reverse("pro_fda_sbom", args=[self.asset_a.id])
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        self.assertEqual([], [q["sql"][:120] for q in ctx.captured_queries
                              if WRITE.search(q["sql"]) and "django_session" not in q["sql"]])
        self.assertEqual("application/vnd.cyclonedx+json", response["Content-Type"])
        self.assertRegex(response["Content-Disposition"], r'^attachment; filename="sbom-fda-device-a-\d{8}-\d{6}\.cdx\.json"$')
        bom = json.loads(response.content)
        self.assertEqual(("CycloneDX", "1.6", 1), (bom["bomFormat"], bom["specVersion"], bom["version"]))
        self.assertRegex(bom["serialNumber"], URN)
        self.assertRegex(bom["metadata"]["timestamp"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        device = bom["metadata"]["component"]
        self.assertEqual(("device", "Fda Device A"), (device["type"], device["name"]))
        self.assertEqual([{"name": "defectdojo:device_identifier", "value": "00812345678901"}], device["properties"])
        self.assertEqual("DefectDojo", bom["metadata"]["tools"]["components"][0]["name"])
        components = bom["components"]
        refs = [component["bom-ref"] for component in components]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertNotIn(device["bom-ref"], refs)
        for component in components:
            self.assertEqual("library", component["type"])
            self.assertTrue(component["name"])
            self.assertEqual(component["bom-ref"], component["purl"])
            self.assertTrue(component["purl"].startswith("pkg:"))
            for prop in component["properties"]:
                self.assertTrue(prop["name"].startswith("defectdojo:"))
                self.assertIsInstance(prop["value"], str)
        self.assertEqual(["pkg:npm/@babel/core@7.0.0", "pkg:generic/zlib@1.2.11"], refs)
        babel = components[0]
        self.assertEqual(("@babel", "core", "7.0.0", {"name": "Babel", "url": ["https://babeljs.io"]}),
                         (babel["group"], babel["name"], babel["version"], babel["supplier"]))
        props = {prop["name"]: prop["value"] for prop in babel["properties"]}
        self.assertEqual(("true", "1", "end_of_life", "2024-06-01"),
                         (props["defectdojo:known_vulnerable"], props["defectdojo:known_exploited_findings"],
                          props["defectdojo:support_level"], props["defectdojo:end_of_support"]))
        self.assertEqual("false", {p["name"]: p["value"] for p in components[1]["properties"]}
                         ["defectdojo:known_vulnerable"])
        self.assertEqual([{"ref": device["bom-ref"], "dependsOn": refs}], bom["dependencies"])
        self.assertNotIn("hidden-asset-lib", response.content.decode())
        # Same records and time, same bytes; a changed inventory changes the serial number.
        now = timezone.now()
        profile = regulatory.profile_of(self.asset_a)

        def export():
            return fda.sbom_bytes(fda.sbom(self.asset_a, profile, fda.inventory(self.member, self.asset_a), now))

        first = export()
        self.assertEqual(first, export())
        self.finding(test, "New", active=True, component_name="new-lib", component_version="1")
        self.assertNotEqual(json.loads(first)["serialNumber"], json.loads(export())["serialNumber"])

    def test_export_needs_a_viewable_cyber_device(self):
        switches()
        self.client.force_login(self.member)
        for product in (self.asset_b, self.asset_c):  # hidden; not a cyber device
            self.assertEqual(404, self.client.get(reverse("pro_fda_sbom", args=[product.id])).status_code)
            self.assertEqual(404, self.client.get(reverse("pro_fda_inventory", args=[product.id])).status_code)
            self.assertEqual(404, self.client.get(reverse("pro_fda_asset", args=[product.id, KEY])).status_code)
        self.assertNotIn(self.asset_c.id, [p.id for p in self.client.get(reverse("pro_fda_devices")).context["rows"]])
        self.assertEqual(404, self.client.get(reverse("pro_fda_asset", args=[self.asset_a.id, "iso27001"])).status_code)


class FdaSharedEvidenceTest(FdaWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_fda_controls_join_shared_evidence_while_in_effect(self):
        switches(cert_on=True)
        self.finding(self.scan(self.asset_a), "Lib", active=True, component_name="libx", component_version="1")
        data = certification.shared_evidence(self.member, self.asset_a)
        self.assertEqual(["iso27001", "soc2", "nis2", KEY], [c["key"] for c in data["catalogs"]])
        listed = {(c["catalog"], c["id"]) for row in data["rows"] for c in row["controls"]}
        expected = {(KEY, c.id) for c in fda_catalog.FDA524B.controls if c.rules}
        self.assertTrue(expected <= listed)
        for row in data["rows"]:
            self.assertEqual((row["status"], row["summary"]),
                             tuple(str(v) for v in eu.RULES[row["rule"]](data["facts"])))
        inventory_row = next(row for row in data["rows"] if row["rule"] == "component_inventory")
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, inventory_row["status"])
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_cert_shared_evidence", args=[self.asset_a.id]), {"catalog": KEY})
        self.assertContains(page, f'data-control="{KEY}:524B-B3"')
        self.assertContains(page, reverse("pro_fda_asset", args=[self.asset_a.id, KEY]))
        # Off, or not a cyber device: the FDA catalog is not read.
        switches(fda_on=False, cert_on=True)
        self.assertEqual(["iso27001", "soc2", "nis2"],
                         [c["key"] for c in certification.shared_evidence(self.member, self.asset_a)["catalogs"]])
        switches(cert_on=True)
        self.assertEqual(["iso27001", "soc2", "nis2"],
                         [c["key"] for c in certification.shared_evidence(self.member, self.asset_c)["catalogs"]])


@override_settings(PRO_RBAC_ENABLED=True)
class FdaUnderRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: asset Maintainers and Owners edit the profile, override and generate; Readers and Writers read."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("fdarbac")
        switches()
        regulatory.save_profile(cls.a1, {"is_cyber_device": True}, cls.admin)

    def test_writes_need_asset_edit_and_reads_need_view(self):
        page = reverse("pro_fda_asset", args=[self.a1.id, KEY])
        reads = [page, reverse("pro_fda_inventory", args=[self.a1.id]), reverse("pro_fda_sbom", args=[self.a1.id])]
        override = reverse("pro_fda_override", args=[self.a1.id, KEY, "GD-ARCH"])
        generate = reverse("pro_fda_pack_generate", args=[self.a1.id, KEY])
        profile = reverse("pro_regulatory_profile", args=[self.a1.id])
        data = {"status": EuOverrideStatus.GAP, "justification": "No architecture views yet."}
        for user in (self.direct["Reader"], self.direct["Writer"], self.global_reader):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                for url in reads:
                    self.assertEqual(200, self.client.get(url).status_code, url)
                self.assertFalse(self.client.get(page).context["can_edit"])
                assert_denied(self, self.client.post(override, data))
                assert_denied(self, self.client.post(generate))
                assert_denied(self, self.client.post(profile, {"is_cyber_device": "", "device_identifier": "x",
                                                               "submission_stage": "not_applicable",
                                                               "cra_product_class": "not_applicable"}))
        self.assertTrue(RegulatoryProfile.objects.get(product=self.a1).is_cyber_device)
        self.assertFalse(EuEvidenceOverride.objects.exists())
        self.assertFalse(EuEvidencePack.objects.exists())
        self.client.force_login(self.direct["Maintainer"])
        self.client.post(override, data)
        self.client.post(generate)
        self.assertRedirects(self.client.post(profile, {"is_cyber_device": "on", "device_identifier": "UDI-1",
                                                        "submission_stage": "on_market",
                                                        "cra_product_class": "not_applicable"}), profile)
        pack = EuEvidencePack.objects.get()
        self.assertEqual((self.direct["Maintainer"].id, KEY, 1, "UDI-1"),
                         (pack.generated_by_id, pack.catalog, EuEvidenceOverride.objects.count(),
                          RegulatoryProfile.objects.get(product=self.a1).device_identifier))
        self.client.force_login(self.direct["Reader"])
        assert_denied(self, self.client.post(reverse("pro_fda_pack_delete", args=[pack.id])))
        self.client.force_login(self.outsider)
        for url in (*reads, override, reverse("pro_fda_pack", args=[pack.id]),
                    reverse("pro_fda_pack_workbook", args=[pack.id])):
            self.assertEqual(404, self.client.get(url).status_code, url)
        self.assertEqual(404, self.client.post(reverse("pro_fda_pack_delete", args=[pack.id])).status_code)
        self.assertNotIn(self.a1.id, [p.id for p in self.client.get(reverse("pro_fda_devices")).context["rows"]])
        self.assertTrue(EuEvidencePack.objects.filter(id=pack.id).exists())


class FdaPackTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, FdaWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_pack_freezes_evidence_and_inventory_and_stays_in_its_feature(self):
        switches(cert_on=True)
        self.client.force_login(self.member)
        self.finding(self.scan(self.asset_a), "Lib", active=True, component_name="libx", component_version="1")
        eu.save_override(self.asset_a, fda_catalog.FDA524B, fda_catalog.FDA524B.control("GD-RISK"),
                         {"status": EuOverrideStatus.EVIDENCE_PRESENT, "justification": "Threat model TM-12, 2026-05."},
                         self.member)
        response = self.client.post(reverse("pro_fda_pack_generate", args=[self.asset_a.id, KEY]))
        pack = EuEvidencePack.objects.get()
        self.assertRedirects(response, reverse("pro_fda_pack", args=[pack.id]))
        data = pack.data
        self.assertEqual((KEY, "2026.1", "fda-member", 18, str(eu.FDA_NOTICE)),
                         (data["catalog"], data["catalog_version"], data["generated_by"], len(data["controls"]),
                          data["notice"]))
        self.assertEqual((1, 1, "00812345678901"), (data["facts"]["inventory"]["components"],
                                                    data["facts"]["inventory"]["with_active_findings"],
                                                    data["facts"]["device_identifier"]))
        row = next(row for row in data["controls"] if row["id"] == "GD-RISK")
        self.assertEqual((EuStatus.MANUAL, EuStatus.EVIDENCE_PRESENT), (row["automatic"]["status"],
                                                                       row["assessor_status"]))
        # Later records and a cleared override leave the pack as it was.
        self.finding(self.scan(self.asset_a), "Lib 2", active=True, component_name="liby", component_version="2")
        eu.clear_override(self.asset_a, fda_catalog.FDA524B, fda_catalog.FDA524B.control("GD-RISK"))
        pack.refresh_from_db()
        self.assertEqual(data, pack.data)
        page = self.client.get(reverse("pro_fda_pack", args=[pack.id]))
        self.assertContains(page, "Threat model TM-12, 2026-05.")
        self.assertContains(page, "data-pro-fda-pack-inventory")
        # An FDA pack never opens on the certification or EU pages, and theirs never here.
        cert_pack = eu.generate_pack(self.member, self.asset_a, cert_catalogs.SOC2)
        for url in (reverse("pro_cert_pack", args=[pack.id]), reverse("pro_eu_evidence_pack", args=[pack.id]),
                    reverse("pro_fda_pack", args=[cert_pack.id]), reverse("pro_fda_pack_workbook", args=[cert_pack.id])):
            self.assertEqual(404, self.client.get(url).status_code, url)
        self.assertEqual(404, self.client.post(reverse("pro_fda_pack_delete", args=[cert_pack.id])).status_code)
        # The certification list's latest pack ignores FDA packs.
        self.assertEqual([cert_pack.generated_at], [p.latest_pack for p in
                                                   self.client.get(reverse("pro_cert_catalogs")).context["rows"]
                                                   if p.id == self.asset_a.id])
        listing = self.client.get(reverse("pro_fda_devices")).context["rows"]
        self.assertEqual([pack.generated_at], [p.latest_pack for p in listing if p.id == self.asset_a.id])

    def test_get_pages_write_nothing_and_delete_needs_post(self):
        switches()
        pack = eu.generate_pack(self.admin, self.asset_a, fda_catalog.FDA524B)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        for url in (reverse("pro_fda_pack_generate", args=[self.asset_a.id, KEY]),
                    reverse("pro_fda_pack_delete", args=[pack.id])):
            self.assertEqual(403, strict.post(url).status_code)
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            for url in (reverse("pro_fda_devices"), reverse("pro_fda_asset", args=[self.asset_a.id, KEY]),
                        reverse("pro_fda_inventory", args=[self.asset_a.id]), reverse("pro_fda_sbom", args=[self.asset_a.id]),
                        reverse("pro_fda_override", args=[self.asset_a.id, KEY, "GD-ARCH"]),
                        reverse("pro_fda_pack", args=[pack.id]), reverse("pro_fda_pack_workbook", args=[pack.id])):
                self.assertEqual(200, self.client.get(url).status_code, url)
            self.assertEqual(405, self.client.get(reverse("pro_fda_pack_delete", args=[pack.id])).status_code)
        writes = [q["sql"][:120] for q in ctx.captured_queries
                  if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertRedirects(self.client.post(reverse("pro_fda_pack_delete", args=[pack.id])),
                             reverse("pro_fda_asset", args=[self.asset_a.id, KEY]))
        self.assertFalse(EuEvidencePack.objects.exists())
        self.assertEqual(404, self.client.get(reverse("pro_fda_override", args=[self.asset_a.id, KEY, "X-1"])).status_code)

    def test_workbook_holds_only_the_pack_and_neutralises_formulas(self):
        switches()
        self.finding(self.scan(self.asset_b), "Hidden finding on B", active=True, component_name="hidden-asset-lib")
        eu.generate_pack(self.admin, self.asset_b, fda_catalog.FDA524B)
        regulatory.save_profile(self.asset_a, {"device_identifier": "=1+2", "patch_cycle_days": 30,
                                               "patch_cycle_rationale": "@SUM(A1)"}, self.admin)
        eu.save_override(self.asset_a, fda_catalog.FDA524B, fda_catalog.FDA524B.control("GD-LABEL"),
                         {"status": EuOverrideStatus.GAP, "justification": '=HYPERLINK("https://evil.example","x")',
                          "reference": "+1+1"}, self.admin)
        pack = eu.generate_pack(self.member, self.asset_a, fda_catalog.FDA524B)
        hidden = EuEvidencePack.objects.get(product=self.asset_b)
        self.client.force_login(self.member)
        self.assertEqual(404, self.client.get(reverse("pro_fda_pack_workbook", args=[hidden.id])).status_code)
        response = self.client.get(reverse("pro_fda_pack_workbook", args=[pack.id]))
        self.assertEqual(200, response.status_code)
        self.assertIn("fda-evidence-fda524b-fda-device-a-", response["Content-Disposition"])
        book = load_workbook(io.BytesIO(response.content))
        self.assertEqual(["Summary", "Controls", "Facts"], book.sheetnames)
        self.assertEqual(("FDA Cyber Device Evidence Pack", 19),
                         (book["Summary"]["A1"].value, book["Controls"].max_row))
        cells = [cell for sheet in book for row in sheet.iter_rows() for cell in row if cell.value is not None]
        self.assertEqual([], [cell.coordinate for cell in cells if cell.data_type == "f"])
        facts = {row[0].value: row[1].value for row in book["Facts"].iter_rows(min_row=2)}
        self.assertEqual(("=1+2", "@SUM(A1)", 0), (facts["device_identifier"], facts["patch_cycle_rationale"],
                                                   facts["inventory.components"]))
        text = "\n".join(str(cell.value) for cell in cells)
        self.assertIn('=HYPERLINK("https://evil.example","x")', text)
        for hidden_text in ("fda hidden device b", "hidden finding on b", "hidden-asset-lib"):
            self.assertNotIn(hidden_text, text.lower())
        self.assertNotRegex(text, CLAIM)

    def test_query_count_does_not_grow_with_rows(self):
        switches(cert_on=True)
        self.client.force_login(self.member)
        a = self.asset_a.id
        targets = [(self.client.get, reverse("pro_fda_asset", args=[a, KEY])),
                   (self.client.get, reverse("pro_fda_inventory", args=[a])),
                   (self.client.get, reverse("pro_fda_sbom", args=[a])),
                   (self.client.get, reverse("pro_cert_shared_evidence", args=[a])),
                   (self.client.post, reverse("pro_fda_pack_generate", args=[a, KEY])),
                   (self.client.get, reverse("pro_fda_devices"))]

        def counts():
            result = []
            for method, target in targets:
                with CaptureQueriesContext(connection) as ctx:
                    self.assertIn(method(target).status_code, (200, 302), target)
                result.append(len(ctx.captured_queries))
            return result

        test = self.scan(self.asset_a)
        self.finding(test, "One", active=True, component_name="lib-0", component_version="1")
        DependencyAsset.objects.create(dependency=self.record(name="rec-0"), product=self.asset_a)
        eu.generate_pack(self.member, self.asset_a, fda_catalog.FDA524B)
        one = counts()
        for index in range(1, 13):
            extra = self.scan(self.asset_a, days_ago=index + 1)
            finding = self.finding(extra, f"Many {index}", severity="Critical", active=True,
                                   known_exploited=bool(index % 2), component_name=f"lib-{index}",
                                   component_version=str(index), sla_expiration_date=date.today() - timedelta(days=1))
            record = self.record(name=f"rec-{index}", supplier_name="S", support_level="unknown")
            DependencyAsset.objects.create(dependency=record, product=self.asset_a)
            DependencyFinding.objects.create(dependency=record, finding=finding)
            eu.save_override(self.asset_a, fda_catalog.FDA524B, fda_catalog.FDA524B.controls[index],
                             {"status": EuOverrideStatus.GAP, "justification": "j"}, self.member)
            eu.generate_pack(self.member, self.asset_a, fda_catalog.FDA524B)
            product = Product.objects.create(name=f"Fda Many {index}", prod_type=self.org, description="m")
            product.authorized_users.add(self.member)
            regulatory.save_profile(product, {"is_cyber_device": True}, self.admin)
        self.assertEqual(one, counts())
