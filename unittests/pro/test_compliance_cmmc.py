"""
Federal Compliance part B (pro_compliance, PRO-FEATURE-MAP 6.8): the CMMC Level 2 catalog of the 110 NIST SP 800-171
Rev. 2 requirements on the shared evidence engine, its rules over part A's POA&M items and ConMon snapshots, the
estimated score and the 32 CFR 170.21 POA&M conditions, the NIST SP 800-53 coverage crosswalk, the POA&M Controls
column, Shared Evidence, assessor overrides, dated packs and their workbook.
"""
import io
import re
from collections import Counter
from datetime import date, timedelta

from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from openpyxl import load_workbook

from dojo.models import Finding, Product, Test
from dojo.pro.compliance import (
    cert_catalogs,
    certification,
    cmmc,
    cmmc_catalog,
    eu,
    eu_catalogs,
    fda_catalog,
    fedramp,
    regulatory,
)
from dojo.pro.compliance.constants import (
    CERT_SUMMARY_MAX_LENGTH,
    CadenceStatus,
    CmmcCatalog,
    CraProductClass,
    EuOverrideStatus,
    EuStatus,
)
from dojo.pro.compliance.models import (
    ComplianceSettings,
    EuEvidenceOverride,
    EuEvidencePack,
    PoamItemDetail,
    ScanCadencePolicy,
    ScanCadenceStatus,
)
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_compliance_fedramp import FedrampWorld, nav_keys
from unittests.pro.test_governance_audit import assert_denied

# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
# Wording that would claim a CMMC or 800-53 outcome rather than show evidence and an estimate.
CLAIM = re.compile(r"\bcompliant\b|\bcomplies\b|\bcertified\b|\bcertification (is|was) (granted|achieved)|"
                   r"\bpassed\b|\bpassing\b|\battest(s|ed)\b|\bsubmitted to SPRS\b|\bmeets (CMMC|800-53|NIST)\b|"
                   r"\bCMMC[- ]ready\b", re.IGNORECASE)
KEY = CmmcCatalog.CMMC_L2
AUTOMATIC = {"3.11.2", "3.11.3", "3.12.2", "3.12.3", "3.14.1", "3.14.3"}
FAMILY_COUNTS = {"3.1": 22, "3.2": 3, "3.3": 9, "3.4": 9, "3.5": 11, "3.6": 3, "3.7": 6, "3.8": 9, "3.9": 2, "3.10": 6,
                 "3.11": 3, "3.12": 4, "3.13": 16, "3.14": 7}
CMMC_RULES = {"poam_plans", "conmon_snapshot"}


def switches(*, federal=True, profiles=False, cert=False, eu_on=False, fda_on=False):
    ComplianceSettings.objects.update_or_create(pk=1, defaults={
        "federal_compliance_enabled": federal, "regulatory_profiles_enabled": profiles,
        "certification_catalogs_enabled": cert, "eu_evidence_packs_enabled": eu_on,
        "fda_cyber_device_pack_enabled": fda_on})


def statuses(data):
    return {row["id"]: row["automatic"]["status"] for row in data["controls"]}


def summaries(data):
    return {row["id"]: row["automatic"]["summary"] for row in data["controls"]}


def rows(automatic=EuStatus.MANUAL, overrides=None, automatics=None):
    """Evidence rows for the 110 requirements: every automatic status ``automatic`` unless ``automatics`` names one."""
    overrides, automatics = overrides or {}, automatics or {}
    return {"controls": [{"id": control.id, "automatic": {"status": automatics.get(control.id, automatic)},
                          "override": {"status": overrides[control.id]} if control.id in overrides else None}
                         for control in cmmc_catalog.CMMC_L2.controls]}


def total(ids):
    return sum(cmmc_catalog.points(requirement_id) for requirement_id in ids)


class CmmcWorld(FedrampWorld):

    """FedrampWorld (A tracked with prefix SYS, B tracked and hidden, C viewable and untracked, D hidden) plus helpers."""

    def evidence(self, user=None, product=None, now=None):
        return eu.evidence(user or self.member, product or self.asset_a, cmmc_catalog.CMMC_L2, now)

    @classmethod
    def imported(cls, product):
        test = cls.scan(product)
        Test.objects.filter(id=test.id).update(scan_type="ZAP Scan")
        return Test.objects.get(id=test.id)

    def cadence(self, product, status=CadenceStatus.COMPLIANT):
        policy = ScanCadencePolicy.objects.create(name=f"Cmmc cadence {product.id}")
        ScanCadenceStatus.objects.create(policy=policy, product=product, status=status, computed_at=timezone.now())


class CmmcSwitchTest(CmmcWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def urls(self, pack):
        a = self.asset_a.id
        return {
            "get": [reverse("pro_cmmc_asset", args=[a]), reverse("pro_fedramp_coverage", args=[a]),
                    reverse("pro_cmmc_override", args=[a, "3.1.1"]), reverse("pro_cmmc_pack", args=[pack.id]),
                    reverse("pro_cmmc_pack_workbook", args=[pack.id])],
            "post": [reverse("pro_cmmc_pack_generate", args=[a]), reverse("pro_cmmc_override", args=[a, "3.1.1"]),
                     reverse("pro_cmmc_override_clear", args=[a, "3.1.1"]),
                     reverse("pro_cmmc_pack_delete", args=[pack.id])],
        }

    def test_off_is_inert(self):
        switches(federal=False)
        catalog = cmmc_catalog.CMMC_L2
        eu.save_override(self.asset_a, catalog, catalog.control("3.1.1"),
                         {"status": EuOverrideStatus.GAP, "justification": "Kept."}, self.admin)
        pack = eu.generate_pack(self.admin, self.asset_a, catalog)
        urls = self.urls(pack)
        self.client.force_login(self.admin)
        off_keys = nav_keys(self.admin)
        for url in urls["get"]:
            self.assertEqual(404, self.client.get(url).status_code, url)
        for url in urls["post"]:
            self.assertEqual(404, self.client.post(url, {"status": EuOverrideStatus.GAP,
                                                         "justification": "x"}).status_code, url)
        self.assertEqual(("Kept.", 1), (EuEvidenceOverride.objects.get(catalog=KEY).justification,
                                        EuEvidencePack.objects.filter(catalog=KEY).count()))
        # Off, Shared Evidence does not read the CMMC catalog, and neither does its catalog filter.
        switches(federal=False, profiles=True, cert=True)
        self.assertNotIn(KEY, [c["key"] for c in certification.shared_evidence(self.member, self.asset_a)["catalogs"]])
        page = self.client.get(reverse("pro_cert_shared_evidence", args=[self.asset_a.id]), {"catalog": KEY})
        self.assertEqual("", page.context["selected"])
        self.assertNotIn(KEY, {c["catalog"] for row in page.context["rows"] for c in row["controls"]})
        # On: no nav item more (CMMC and Coverage are tabs of Federal Compliance), every page opens, for a tracked and
        # an untracked asset, and the tabs link to them instead of the part A placeholders.
        switches()
        self.assertEqual(sorted({*off_keys, "federal_compliance"}), sorted(nav_keys(self.admin)))
        for url in urls["get"]:
            self.assertEqual(200, self.client.get(url).status_code, url)
        for url in (reverse("pro_cmmc_asset", args=[self.asset_c.id]),
                    reverse("pro_fedramp_coverage", args=[self.asset_c.id])):
            self.assertEqual(200, self.client.get(url).status_code, url)
        items = self.client.get(reverse("pro_fedramp_items", args=[self.asset_a.id]))
        self.assertContains(items, reverse("pro_cmmc_asset", args=[self.asset_a.id]))
        self.assertContains(items, reverse("pro_fedramp_coverage", args=[self.asset_a.id]))
        self.assertNotContains(items, "data-pro-fedramp-unavailable")
        self.assertContains(self.client.get(reverse("pro_fedramp_profile", args=[self.asset_c.id])),
                            reverse("pro_cmmc_asset", args=[self.asset_c.id]))


class CmmcCatalogTest(DojoTestCase):
    def test_catalog_integrity_and_wording(self):
        catalog = cmmc_catalog.CMMC_L2
        self.assertEqual([KEY], list(cmmc_catalog.CATALOGS))
        self.assertEqual(("2026.1", "cmmc", 110), (catalog.version, catalog.group, len(catalog.controls)))
        self.assertTrue(catalog.source_url.startswith("https://csrc.nist.gov/"))
        ids = [control.id for control in catalog.controls]
        self.assertEqual(110, len(set(ids)))
        for requirement_id in ids:
            self.assertRegex(requirement_id, r"^3\.(1[0-4]|[1-9])\.(1[0-9]|2[0-2]|[1-9])$")
        families = Counter(requirement_id.rsplit(".", 1)[0] for requirement_id in ids)
        self.assertEqual(FAMILY_COUNTS, dict(families))
        # Each family's requirements are numbered 1..n with no gap, and each family shares one family heading.
        for family, count in FAMILY_COUNTS.items():
            self.assertEqual([f"{family}.{n}" for n in range(1, count + 1)],
                             [i for i in ids if i.rsplit(".", 1)[0] == family])
            self.assertEqual(1, len({str(c.family) for c in catalog.controls if c.id.rsplit(".", 1)[0] == family}))
        self.assertEqual(14, len(catalog.families()))
        # 32 CFR 170.24: 44 requirements at five points, 14 at three, the SSP at none and 51 at one; 313 in all, so
        # the estimate runs from -203 to 110.
        values = Counter(cmmc_catalog.points(requirement_id) for requirement_id in ids)
        self.assertEqual({5: 44, 3: 14, 1: 51, 0: 1}, dict(values))
        self.assertEqual(313, total(ids))
        self.assertEqual((5, 5, 5, 3, 1, 0, 5), tuple(cmmc_catalog.points(i) for i in (
            "3.1.1", "3.11.2", "3.13.11", "3.12.2", "3.11.3", "3.12.4", "3.5.3")))
        self.assertEqual(31, len(cmmc_catalog.BASIC))
        self.assertTrue(set(ids) >= cmmc_catalog.BASIC)
        self.assertTrue(set(ids) >= cmmc_catalog.FIVE_POINTS | cmmc_catalog.THREE_POINTS)
        self.assertEqual(set(), set(cmmc_catalog.NOT_ON_POAM) - set(ids))
        for control in catalog.controls:
            with self.subTest(control=control.id):
                summary = str(control.summary)
                kind = "basic" if control.id in cmmc_catalog.BASIC else "derived"
                self.assertEqual(f"SP 800-171 Rev. 2 {control.id}, {kind}", str(control.reference))
                self.assertTrue(summary.strip())
                self.assertLessEqual(len(summary), CERT_SUMMARY_MAX_LENGTH)
                self.assertNotRegex(summary, CLAIM)
                self.assertNotRegex(summary, r"[\"“”]|\bshall\b")  # our own words, never a quotation
                for rule in control.rules:
                    self.assertIn(rule, eu.RULES)
        # Automatic rules only where DefectDojo holds records; the audit family, among others, is Manual.
        self.assertEqual(AUTOMATIC, {control.id for control in catalog.controls if control.rules})
        self.assertEqual(set(), {c.id for c in catalog.controls if c.rules and c.id.startswith("3.3.")})
        # The CMMC-only rules read facts only the CMMC catalog adds: no other catalog names them.
        others = [*eu_catalogs.CATALOGS.values(), *cert_catalogs.CATALOGS.values(), *fda_catalog.CATALOGS.values()]
        self.assertEqual(set(), CMMC_RULES & {rule for c in others for control in c.controls for rule in control.rules})
        self.assertEqual(set(eu.RULES), set(certification.RULE_TITLES))
        for text in (eu.CMMC_NOTICE, cmmc.SCORE_NOTICE, cmmc.COVERAGE_NOTICE, catalog.name, catalog.regulation,
                     *(str(c.summary) for c in cmmc_catalog.COVERAGE)):
            self.assertNotRegex(str(text), CLAIM)
        self.assertIn("estimate", str(cmmc.SCORE_NOTICE))
        self.assertIn("not an official SPRS score", str(cmmc.SCORE_NOTICE))
        # The coverage controls name rules that exist and CMMC requirements of the catalog, by NIST's Appendix D.
        coverage = {c.id: c for c in cmmc_catalog.COVERAGE}
        self.assertEqual({"RA-3", "RA-5", "RA-7", "SI-2", "SI-5", "CA-2", "CA-5", "CA-7", "CA-8", "CM-8", "SA-11"},
                         set(coverage))
        for control in cmmc_catalog.COVERAGE:
            self.assertEqual(set(), set(control.rules) - set(eu.RULES), control.id)
            self.assertEqual(set(), set(control.cmmc) - set(ids), control.id)
        self.assertEqual({"RA-3": ("3.11.1",), "RA-5": ("3.11.2", "3.11.3"), "SI-2": ("3.14.1",),
                          "SI-5": ("3.14.3",), "CA-2": ("3.12.1",), "CA-5": ("3.12.2",), "CA-7": ("3.12.3",),
                          "CM-8": ("3.4.1",)},
                         {key: c.cmmc for key, c in coverage.items() if c.cmmc})


class CmmcRulesTest(CmmcWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_scan_and_remediation_rules_from_records(self):
        switches()
        got = statuses(self.evidence())
        # A is tracked with no open POA&M item, so only 3.12.2 has evidence before any scan.
        self.assertEqual(({EuStatus.GAP}, EuStatus.EVIDENCE_PRESENT),
                         ({got[i] for i in AUTOMATIC - {"3.12.2"}}, got["3.12.2"]))
        self.assertEqual(104, sum(1 for status in got.values() if status == EuStatus.MANUAL))
        # A scan with an open known-exploited finding past its SLA date: 3.11.2 still needs a Scan Cadence policy,
        # 3.11.3, 3.14.1 and 3.14.3 are gaps that say why.
        test = self.imported(self.asset_a)
        kev = self.finding(test, "Exploited", known_exploited=True, sla_expiration_date=date.today() - timedelta(days=2))
        self.finding(self.imported(self.asset_b), "Hidden exploited on B", known_exploited=True)
        data = self.evidence()
        got, said = statuses(data), summaries(data)
        self.assertEqual((EuStatus.GAP, EuStatus.GAP, EuStatus.GAP, EuStatus.GAP),
                         (got["3.11.2"], got["3.11.3"], got["3.14.1"], got["3.14.3"]))
        self.assertIn("No Scan Cadence policy covers this asset.", said["3.11.2"])
        self.assertIn("1 active finding(s) are known to be exploited (KEV).", said["3.14.3"])
        self.assertIn("1 of 1 active finding(s) are past their SLA date.", said["3.14.1"])
        self.assertEqual(1, data["facts"]["known_exploited_open"])  # B's finding is not the member's to see
        # Cadence met, the finding fixed and an accepted one on record: evidence present.
        self.cadence(self.asset_a)
        Finding.objects.filter(id=kev.id).update(active=False, is_mitigated=True)
        self.finding(test, "Accepted", active=False, risk_accepted=True)
        data = self.evidence()
        got, said = statuses(data), summaries(data)
        self.assertEqual({EuStatus.EVIDENCE_PRESENT}, {got[i] for i in ("3.11.2", "3.11.3", "3.14.1", "3.14.3")})
        self.assertIn("1 finding(s) are risk accepted, so the exception is on record.", said["3.11.3"])
        # An overdue Scan Cadence status is a gap again for 3.11.2 and 3.12.3.
        ScanCadenceStatus.objects.update(status=CadenceStatus.OVERDUE)
        got = statuses(self.evidence())
        self.assertEqual((EuStatus.GAP, EuStatus.GAP), (got["3.11.2"], got["3.12.3"]))

    def test_poam_and_conmon_rules_read_part_a(self):
        switches()
        # C is not tracked: both rules say so, whatever its findings.
        self.finding(self.imported(self.asset_c), "On C")
        data = self.evidence(product=self.asset_c)
        self.assertEqual((EuStatus.GAP, EuStatus.GAP), (statuses(data)["3.12.2"], statuses(data)["3.12.3"]))
        self.assertIn("POA&M tracking is off for this asset", summaries(data)["3.12.2"])
        self.assertEqual({"tracked": False, "open": 0, "overdue": 0, "without_plan": 0}, data["facts"]["poam"])
        # A is tracked with no open item: 3.12.2 has evidence; no snapshot yet is a 3.12.3 gap.
        self.cadence(self.asset_a)
        data = self.evidence()
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, statuses(data)["3.12.2"])
        self.assertIn("No ConMon snapshot has been generated for this asset.", summaries(data)["3.12.3"])
        # One open overdue High item without a plan, one Low item with a plan, one hidden on B: 1 of 2 plan-less, 1
        # overdue (the member's view only).
        test = self.imported(self.asset_a)
        late = self.finding(test, "Late", date=date.today() - timedelta(days=45))
        planned = self.finding(test, "Planned", "Low")
        PoamItemDetail.objects.create(finding=planned, remediation_plan="Patch in the May window.")
        self.finding(self.imported(self.asset_b), "Hidden on B", date=date.today() - timedelta(days=90))
        data = self.evidence()
        self.assertEqual({"tracked": True, "open": 2, "overdue": 1, "without_plan": 1}, data["facts"]["poam"])
        self.assertEqual(EuStatus.GAP, statuses(data)["3.12.2"])
        self.assertIn("1 of 2 open POA&M item(s) have no remediation plan recorded", summaries(data)["3.12.2"])
        self.assertIn("1 are past their scheduled completion date", summaries(data)["3.12.2"])
        # A plan recorded but still overdue: still a gap; closed: evidence present.
        PoamItemDetail.objects.create(finding=late, remediation_plan="Vendor patch due.")
        self.assertEqual(EuStatus.GAP, statuses(self.evidence())["3.12.2"])
        Finding.objects.filter(id=late.id).update(active=False, is_mitigated=True, mitigated=timezone.now())
        data = self.evidence()
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, statuses(data)["3.12.2"])
        self.assertIn("Every one of 1 open POA&M item(s) has a remediation plan recorded", summaries(data)["3.12.2"])
        # ConMon: a snapshot generated 32 days ago is a gap, one 31 days ago is evidence (with Scan Cadence met).
        now = timezone.now()
        profile = fedramp.profile_of(self.asset_a)
        fedramp.generate_snapshot(self.admin, self.asset_a, profile, date(2026, 1, 1), now - timedelta(days=32))
        data = self.evidence(now=now)
        self.assertEqual(EuStatus.GAP, statuses(data)["3.12.3"])
        self.assertIn("generated 32 day(s) ago; none in the last 31 days", summaries(data)["3.12.3"])
        fedramp.generate_snapshot(self.admin, self.asset_a, profile, date(2026, 2, 1), now - timedelta(days=31))
        data = self.evidence(now=now)
        self.assertEqual(EuStatus.EVIDENCE_PRESENT, statuses(data)["3.12.3"])
        self.assertIn("generated 31 day(s) ago, for 2026-02", summaries(data)["3.12.3"])

    def test_other_catalogs_are_unchanged(self):
        # Federal Compliance on, a tracked asset with POA&M items and a snapshot: every CRA, DORA, ISO, SOC 2, NIS2 and
        # FDA result is the one the same records give with Federal Compliance off.
        test = self.imported(self.asset_a)
        self.finding(test, "Exploited", known_exploited=True, component_name="log4j", component_version="2.14.0",
                     date=date.today() - timedelta(days=40))
        regulatory.save_profile(self.asset_a, {"cra_product_class": CraProductClass.DEFAULT, "is_cyber_device": True,
                                               "supports_critical_or_important_function": True}, self.admin)
        fedramp.generate_snapshot(self.admin, self.asset_a, fedramp.profile_of(self.asset_a), date(2026, 1, 1))
        catalogs = [*eu_catalogs.CATALOGS.values(), *cert_catalogs.CATALOGS.values(), *fda_catalog.CATALOGS.values()]
        now = timezone.now()

        def results():
            return {c.key: [(row["id"], row["automatic"]) for row in eu.evidence(self.member, self.asset_a, c, now)
                            ["controls"]] for c in catalogs}

        def shared():
            data = certification.shared_evidence(self.member, self.asset_a, now)
            return [(row["rule"], row["status"], row["summary"],
                     [(c["catalog"], c["id"]) for c in row["controls"] if c["catalog"] != KEY]) for row in data["rows"]
                    if any(c["catalog"] != KEY for c in row["controls"])]

        switches(federal=False, profiles=True, cert=True, eu_on=True, fda_on=True)
        off, off_shared = results(), shared()
        switches(federal=True, profiles=True, cert=True, eu_on=True, fda_on=True)
        self.assertEqual(off, results())
        self.assertEqual(off_shared, shared())
        cmmc_facts = set(cmmc.extra_facts(self.member, self.asset_a, regulatory.profile_of(self.asset_a), now))
        self.assertEqual({"poam", "conmon"}, cmmc_facts)
        for catalog in catalogs:
            self.assertEqual(set(), cmmc_facts & set(eu.evidence(self.member, self.asset_a, catalog, now)["facts"]))
            self.assertNotIn("score", eu.evidence(self.member, self.asset_a, catalog, now))


class CmmcScoreTest(DojoTestCase):
    def test_estimate_counts_not_assessed_against_the_score(self):
        ids = [control.id for control in cmmc_catalog.CMMC_L2.controls]
        # Nothing answered: every requirement is Not Assessed, never Met; the estimate is the floor, the upper end 110.
        score = cmmc.score(rows())
        self.assertEqual((110, -203, 110), (score["maximum"], score["estimate"], score["upper"]))
        self.assertEqual({"met": 0, "not_met": 0, "not_applicable": 0, "not_assessed": 110}, score["results"])
        self.assertTrue(score["ssp_not_met"])
        # Every requirement Met by an override: 110. Not Applicable counts as Met (32 CFR 170.24(b)(3)).
        everything = dict.fromkeys(ids, EuOverrideStatus.EVIDENCE_PRESENT)
        everything["3.13.5"] = EuOverrideStatus.NOT_APPLICABLE
        score = cmmc.score(rows(overrides=everything))
        self.assertEqual((110, 110), (score["estimate"], score["upper"]))
        self.assertEqual({"met": 109, "not_met": 0, "not_applicable": 1, "not_assessed": 0}, score["results"])
        self.assertFalse(score["ssp_not_met"])
        # Automatic statuses count without an override: Evidence Present is Met, Gap is Not Met; an automatic Not
        # Applicable and an unanswered Manual are Not Assessed (only an assessor makes a requirement N/A).
        automatics = {"3.11.2": EuStatus.EVIDENCE_PRESENT, "3.11.3": EuStatus.GAP, "3.14.1": EuStatus.NOT_APPLICABLE,
                      "3.14.3": EuStatus.EVIDENCE_PRESENT}
        overrides = {i: EuOverrideStatus.EVIDENCE_PRESENT for i in ids if i not in automatics and i != "3.1.1"}
        overrides["3.13.11"] = EuOverrideStatus.GAP
        score = cmmc.score(rows(overrides=overrides, automatics=automatics))
        by_id = {row["id"]: row for row in score["rows"]}
        self.assertEqual(("met", "not_met", "not_assessed", "met", "not_assessed", "not_met"),
                         tuple(by_id[i]["result"] for i in ("3.11.2", "3.11.3", "3.14.1", "3.14.3", "3.1.1",
                                                            "3.13.11")))
        self.assertEqual((5, 1), (by_id["3.13.11"]["points"], by_id["3.11.3"]["points"]))
        not_met, not_assessed = ("3.11.3", "3.13.11"), ("3.14.1", "3.1.1")
        self.assertEqual({"not_met": total(not_met), "not_assessed": total(not_assessed)}, score["points"])
        self.assertEqual((110 - total(not_met) - total(not_assessed), 110 - total(not_met)),
                         (score["estimate"], score["upper"]))
        self.assertEqual((94, 104), (score["estimate"], score["upper"]))
        # A Gap override beats an automatic Evidence Present, and an Evidence Present override beats a Gap.
        flipped = cmmc.score(rows(overrides={"3.11.2": EuOverrideStatus.GAP, "3.11.3": EuOverrideStatus.EVIDENCE_PRESENT},
                                  automatics={"3.11.2": EuStatus.EVIDENCE_PRESENT, "3.11.3": EuStatus.GAP}))
        flipped_by_id = {row["id"]: row["result"] for row in flipped["rows"]}
        self.assertEqual(("not_met", "met"), (flipped_by_id["3.11.2"], flipped_by_id["3.11.3"]))
        self.assertEqual(110 - 5 - (313 - 5 - 1), flipped["estimate"])
        self.assertEqual(105, flipped["upper"])

    def test_poam_conditions_of_32_cfr_170_21(self):
        ids = [control.id for control in cmmc_catalog.CMMC_L2.controls]
        met = dict.fromkeys(ids, EuOverrideStatus.EVIDENCE_PRESENT)
        # Only one-point requirements Not Met, score 110 - 22 = 88 = 0.8 x 110: the conditions hold.
        one_point = [i for i in ids if cmmc_catalog.points(i) == 1 and i not in cmmc_catalog.NOT_ON_POAM][:22]
        score = cmmc.score(rows(overrides={**met, **dict.fromkeys(one_point, EuOverrideStatus.GAP)}))
        self.assertEqual(88, score["estimate"])
        self.assertEqual({"ratio_holds": True, "over_one_point": [], "never_on_poam": [], "holds": True},
                         score["poam"])
        # One more one-point requirement: 87 is under 0.8 of 110.
        score = cmmc.score(rows(overrides={**met, **dict.fromkeys([*one_point, next(
            i for i in ids if cmmc_catalog.points(i) == 1 and i not in one_point and i not in cmmc_catalog.NOT_ON_POAM)],
            EuOverrideStatus.GAP)}))
        self.assertEqual((87, False, False), (score["estimate"], score["poam"]["ratio_holds"], score["poam"]["holds"]))
        # A three-point requirement (3.12.2), a five-point one (3.13.11, no partial credit here) and the escort
        # requirement (3.10.3, never on a POA&M) each block the conditions, and are named.
        score = cmmc.score(rows(overrides={**met, "3.12.2": EuOverrideStatus.GAP, "3.13.11": EuOverrideStatus.GAP,
                                           "3.10.3": EuOverrideStatus.GAP}))
        self.assertEqual((101, True), (score["estimate"], score["poam"]["ratio_holds"]))
        self.assertEqual((["3.12.2", "3.13.11"], ["3.10.3"], False),
                         (score["poam"]["over_one_point"], score["poam"]["never_on_poam"], score["poam"]["holds"]))
        # A Not Assessed requirement blocks them like a Not Met one, and the SSP without points is still flagged.
        unanswered = {key: value for key, value in met.items() if key != cmmc_catalog.SYSTEM_SECURITY_PLAN}
        score = cmmc.score(rows(overrides=unanswered))
        self.assertEqual((110, ["3.12.4"], False, True), (score["estimate"], score["poam"]["never_on_poam"],
                                                          score["poam"]["holds"], score["ssp_not_met"]))


class CmmcCoverageTest(CmmcWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_crosswalk_rules_cmmc_and_catalogs_in_effect(self):
        switches()
        test = self.imported(self.asset_a)
        self.finding(test, "Exploited", known_exploited=True)
        catalog = cmmc_catalog.CMMC_L2
        eu.save_override(self.asset_a, catalog, catalog.control("3.11.1"),
                         {"status": EuOverrideStatus.EVIDENCE_PRESENT, "justification": "Risk assessment RA-2026."},
                         self.member)
        data = cmmc.coverage(self.member, self.asset_a)
        by_id = {row["id"]: row for row in data["rows"]}
        self.assertEqual([c.id for c in cmmc_catalog.COVERAGE], [row["id"] for row in data["rows"]])
        self.assertEqual(cmmc_catalog.SP80053_VERSION, data["version"])
        # Each rule is the engine's own result from the same facts; the row status combines them.
        for row in data["rows"]:
            for rule in row["rules"]:
                self.assertEqual((rule["status"], rule["summary"]),
                                 tuple(str(v) for v in eu.RULES[rule["rule"]](data["facts"])), rule["rule"])
        self.assertEqual((EuStatus.GAP, ["known_exploited_open"]),
                         (by_id["SI-5"]["status"], [r["rule"] for r in by_id["SI-5"]["rules"]]))
        self.assertEqual(EuStatus.MANUAL, by_id["RA-3"]["status"])
        # CMMC links come from NIST's Appendix D with the requirement's assessor status.
        self.assertEqual([("3.11.1", EuStatus.EVIDENCE_PRESENT)],
                         [(c["id"], c["status"]) for c in by_id["RA-3"]["cmmc"]])
        self.assertEqual([("3.14.3", EuStatus.GAP)], [(c["id"], c["status"]) for c in by_id["SI-5"]["cmmc"]])
        self.assertEqual(["3.11.2", "3.11.3"], [c["id"] for c in by_id["RA-5"]["cmmc"]])
        # Only Federal Compliance is on: no other catalog is in effect, so none is listed.
        self.assertEqual(([], [KEY]), ([row for row in data["rows"] if row["others"]], [c["key"] for c in
                                                                                     data["catalogs"]]))
        # Certification Catalogs in effect: their controls that read the same rules join, with their assessor status.
        switches(profiles=True, cert=True)
        eu.save_override(self.asset_a, cert_catalogs.SOC2, cert_catalogs.SOC2.control("CC7.1"),
                         {"status": EuOverrideStatus.NOT_APPLICABLE, "justification": "Out of scope."}, self.member)
        data = cmmc.coverage(self.member, self.asset_a)
        by_id = {row["id"]: row for row in data["rows"]}
        self.assertEqual([KEY, "iso27001", "soc2", "nis2"], [c["key"] for c in data["catalogs"]])
        si5 = {(c["catalog"], c["id"]): c["status"] for c in by_id["SI-5"]["others"]}
        self.assertEqual({("iso27001", "A.8.8"): EuStatus.GAP, ("soc2", "CC7.1"): EuStatus.NOT_APPLICABLE,
                          ("nis2", "NIS2-21-2e"): EuStatus.GAP}, si5)
        for row in data["rows"]:
            for other in row["others"]:
                control = cert_catalogs.get(other["catalog"]).control(other["id"])
                self.assertTrue(set(control.rules) & {r["rule"] for r in row["rules"]}, (row["id"], other["id"]))
        self.assertEqual([], by_id["CA-5"]["others"])  # no other catalog reads the POA&M rule
        # The page, for an untracked asset too.
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_fedramp_coverage", args=[self.asset_c.id]))
        self.assertEqual(200, page.status_code)
        self.assertEqual([c.id for c in cmmc_catalog.COVERAGE], [row["id"] for row in page.context["coverage"]["rows"]])


class FedrampControlsColumnTest(CmmcWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_controls_name_ra5_for_imported_scan_findings(self):
        switches()
        imported = self.finding(self.imported(self.asset_a), "From a scan report", date=date(2026, 1, 31))
        manual = self.finding(self.scan(self.asset_a), "Entered by hand", date=date(2026, 1, 31))
        items = {row["finding_id"]: row for row in self.items(self.member)}
        self.assertEqual((["RA-5"], []), (items[imported.id]["controls"], items[manual.id]["controls"]))
        self.assertNotIn("Controls", fedramp.BLANK_COLUMNS)
        snapshot = fedramp.generate_snapshot(self.member, self.asset_a, self.profile(), date(2026, 1, 1))
        book = load_workbook(io.BytesIO(fedramp.build_workbook(snapshot.data)))
        sheet = book["Open POA&M Items"]
        cells = {row[1].value: row[2].value for row in sheet.iter_rows(min_row=6)}
        self.assertEqual(("RA-5", None), (cells[f"SYS-{imported.id}"], cells[f"SYS-{manual.id}"]))
        notes = {row[0].value: row[1].value for row in book["Notes"].iter_rows(min_row=2)}
        self.assertIn("RA-5", notes["Controls"])
        # A snapshot frozen before part B has no controls: its workbook leaves the column blank.
        old = {**snapshot.data, "open": [{key: value for key, value in row.items() if key != "controls"}
                                         for row in snapshot.data["open"]]}
        book = load_workbook(io.BytesIO(fedramp.build_workbook(old)))
        self.assertEqual({None}, {row[2].value for row in book["Open POA&M Items"].iter_rows(min_row=6)})
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_fedramp_item", args=[self.asset_a.id, imported.id]))
        self.assertEqual(["RA-5"], page.context["item"]["controls"])


class CmmcSharedEvidenceTest(CmmcWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_cmmc_requirements_join_shared_evidence_while_on(self):
        switches(profiles=True, cert=True)
        data = certification.shared_evidence(self.member, self.asset_a)
        self.assertEqual(["iso27001", "soc2", "nis2", KEY], [c["key"] for c in data["catalogs"]])
        listed = {(c["catalog"], c["id"]) for row in data["rows"] for c in row["controls"]}
        self.assertEqual({(KEY, i) for i in AUTOMATIC}, {pair for pair in listed if pair[0] == KEY})
        self.assertEqual(104, data["manual_by_catalog"][KEY])
        kev = next(row for row in data["rows"] if row["rule"] == "known_exploited_open")
        self.assertEqual({"3.11.3", "3.14.1", "3.14.3"}, {c["id"] for c in kev["controls"] if c["catalog"] == KEY})
        self.assertIn("poam_plans", [row["rule"] for row in data["rows"]])
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_cert_shared_evidence", args=[self.asset_a.id]), {"catalog": KEY})
        self.assertEqual(KEY, page.context["selected"])
        self.assertEqual({KEY}, {c["catalog"] for row in page.context["rows"] for c in row["controls"]})


@override_settings(PRO_RBAC_ENABLED=True)
class CmmcUnderRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: asset Maintainers and Owners override and generate packs; Readers and Writers only read."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("cmmcrbac")
        switches()

    def test_reads_need_view_and_writes_need_edit(self):
        a = self.a1.id
        pack = eu.generate_pack(self.admin, self.a1, cmmc_catalog.CMMC_L2)
        reads = [reverse("pro_cmmc_asset", args=[a]), reverse("pro_fedramp_coverage", args=[a]),
                 reverse("pro_cmmc_pack", args=[pack.id]), reverse("pro_cmmc_pack_workbook", args=[pack.id])]
        override = reverse("pro_cmmc_override", args=[a, "3.12.4"])
        values = {"status": EuOverrideStatus.EVIDENCE_PRESENT, "justification": "SSP v3, 2026-04."}
        for user in (self.direct["Reader"], self.direct["Writer"], self.global_reader):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                for url in reads:
                    self.assertEqual(200, self.client.get(url).status_code, url)
                self.assertFalse(self.client.get(reads[0]).context["can_edit"])
                assert_denied(self, self.client.get(override))
                assert_denied(self, self.client.post(override, values))
                assert_denied(self, self.client.post(reverse("pro_cmmc_pack_generate", args=[a])))
                assert_denied(self, self.client.post(reverse("pro_cmmc_pack_delete", args=[pack.id])))
        self.assertEqual((0, 1), (EuEvidenceOverride.objects.count(), EuEvidencePack.objects.count()))
        self.client.force_login(self.direct["Maintainer"])
        self.assertTrue(self.client.get(reads[0]).context["can_edit"])
        self.assertRedirects(self.client.post(override, values), reads[0])
        self.assertRedirects(self.client.post(reverse("pro_cmmc_override_clear", args=[a, "3.12.4"])), reads[0])
        self.assertRedirects(self.client.post(override, values), reads[0])
        response = self.client.post(reverse("pro_cmmc_pack_generate", args=[a]))
        mine = EuEvidencePack.objects.exclude(id=pack.id).get()
        self.assertRedirects(response, reverse("pro_cmmc_pack", args=[mine.id]))
        self.assertEqual((self.direct["Maintainer"].id, "met"),
                         (mine.generated_by_id, {r["id"]: r["result"] for r in mine.data["score"]["rows"]}["3.12.4"]))
        self.client.force_login(self.outsider)
        for url in reads:
            self.assertEqual(404, self.client.get(url).status_code, url)
        self.assertEqual(404, self.client.post(override, values).status_code)


class CmmcPackTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, CmmcWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_pack_freezes_evidence_and_score_and_stays_in_its_feature(self):
        switches(profiles=True, cert=True, fda_on=True)
        self.client.force_login(self.member)
        catalog = cmmc_catalog.CMMC_L2
        eu.save_override(self.asset_a, catalog, catalog.control("3.12.4"),
                         {"status": EuOverrideStatus.EVIDENCE_PRESENT, "justification": "SSP v3, 2026-04."},
                         self.member)
        response = self.client.post(reverse("pro_cmmc_pack_generate", args=[self.asset_a.id]))
        pack = EuEvidencePack.objects.get()
        self.assertRedirects(response, reverse("pro_cmmc_pack", args=[pack.id]))
        data = pack.data
        self.assertEqual((KEY, "2026.1", "fed-member", 110, str(eu.CMMC_NOTICE)),
                         (data["catalog"], data["catalog_version"], data["generated_by"], len(data["controls"]),
                          data["notice"]))
        self.assertEqual(cmmc.score(data), data["score"])
        # Met: 3.12.2 (tracked, nothing open) and the overridden 3.12.4 (no points); Not Met: the five other automatic
        # gaps (21 points); Not Assessed: the 103 other Manual requirements (289 points).
        self.assertEqual((-200, False, "met"), (data["score"]["estimate"], data["score"]["ssp_not_met"],
                                                {r["id"]: r["result"] for r in data["score"]["rows"]}["3.12.4"]))
        # Later records and a cleared override leave the pack as it was.
        self.finding(self.imported(self.asset_a), "Later", known_exploited=True)
        eu.clear_override(self.asset_a, catalog, catalog.control("3.12.4"))
        pack.refresh_from_db()
        self.assertEqual(data, pack.data)
        page = self.client.get(reverse("pro_cmmc_pack", args=[pack.id]))
        self.assertContains(page, "SSP v3, 2026-04.")
        self.assertEqual(-200, page.context["score"]["estimate"])
        # A CMMC pack never opens on the certification, EU or FDA pages, and theirs never here; the catalog in a URL
        # cannot be swapped to reach the CMMC catalog through another feature's override or generate route.
        regulatory.save_profile(self.asset_a, {"is_cyber_device": True}, self.admin)
        cert_pack = eu.generate_pack(self.member, self.asset_a, cert_catalogs.SOC2)
        fda_pack = eu.generate_pack(self.member, self.asset_a, fda_catalog.FDA524B)
        a = self.asset_a.id
        for url in (reverse("pro_cert_pack", args=[pack.id]), reverse("pro_cert_pack_workbook", args=[pack.id]),
                    reverse("pro_eu_evidence_pack", args=[pack.id]), reverse("pro_fda_pack", args=[pack.id]),
                    reverse("pro_cmmc_pack", args=[cert_pack.id]), reverse("pro_cmmc_pack", args=[fda_pack.id]),
                    reverse("pro_cmmc_pack_workbook", args=[cert_pack.id]),
                    reverse("pro_cert_catalog_asset", args=[a, KEY]), reverse("pro_cert_override", args=[a, KEY, "3.1.1"]),
                    reverse("pro_fda_asset", args=[a, KEY]), reverse("pro_eu_evidence_asset", args=[a, KEY])):
            self.assertEqual(404, self.client.get(url).status_code, url)
        for url in (reverse("pro_cmmc_pack_delete", args=[cert_pack.id]), reverse("pro_cert_pack_delete", args=[pack.id]),
                    reverse("pro_cert_pack_generate", args=[a, KEY]), reverse("pro_fda_pack_generate", args=[a, KEY]),
                    reverse("pro_cert_override", args=[a, KEY, "3.1.1"])):
            self.assertEqual(404, self.client.post(url, {"status": EuOverrideStatus.GAP,
                                                         "justification": "x"}).status_code, url)
        self.assertEqual(3, EuEvidencePack.objects.count())
        self.assertFalse(EuEvidenceOverride.objects.filter(catalog=KEY).exists())
        # The certification and FDA lists' latest pack ignore CMMC packs; the CMMC page lists only its own.
        self.assertEqual([cert_pack.generated_at], [p.latest_pack for p in
                                                   self.client.get(reverse("pro_cert_catalogs")).context["rows"]
                                                   if p.id == a])
        self.assertEqual([pack.id], [p.id for p in self.client.get(reverse("pro_cmmc_asset", args=[a])).context["packs"]])

    def test_get_pages_write_nothing_and_writes_need_post(self):
        switches()
        pack = eu.generate_pack(self.admin, self.asset_a, cmmc_catalog.CMMC_L2)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        a = self.asset_a.id
        for url in (reverse("pro_cmmc_pack_generate", args=[a]), reverse("pro_cmmc_pack_delete", args=[pack.id]),
                    reverse("pro_cmmc_override_clear", args=[a, "3.1.1"])):
            self.assertEqual(403, strict.post(url).status_code)
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            for url in (reverse("pro_cmmc_asset", args=[a]), reverse("pro_fedramp_coverage", args=[a]),
                        reverse("pro_cmmc_override", args=[a, "3.4.1"]), reverse("pro_cmmc_pack", args=[pack.id]),
                        reverse("pro_cmmc_pack_workbook", args=[pack.id])):
                self.assertEqual(200, self.client.get(url).status_code, url)
            for url in (reverse("pro_cmmc_pack_delete", args=[pack.id]), reverse("pro_cmmc_pack_generate", args=[a]),
                        reverse("pro_cmmc_override_clear", args=[a, "3.1.1"])):
                self.assertEqual(405, self.client.get(url).status_code, url)
        writes = [q["sql"][:120] for q in ctx.captured_queries
                  if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertEqual(404, self.client.get(reverse("pro_cmmc_override", args=[a, "3.15.1"])).status_code)
        self.assertRedirects(self.client.post(reverse("pro_cmmc_pack_delete", args=[pack.id])),
                             reverse("pro_cmmc_asset", args=[a]))
        self.assertFalse(EuEvidencePack.objects.exists())

    def test_workbook_has_the_score_and_neutralises_formulas(self):
        switches()
        self.finding(self.imported(self.asset_b), "Hidden finding on B", known_exploited=True)
        eu.generate_pack(self.admin, self.asset_b, cmmc_catalog.CMMC_L2)
        catalog = cmmc_catalog.CMMC_L2
        eu.save_override(self.asset_a, catalog, catalog.control("3.6.1"),
                         {"status": EuOverrideStatus.GAP, "justification": '=HYPERLINK("https://evil.example","x")',
                          "reference": "+1+1"}, self.admin)
        pack = eu.generate_pack(self.member, self.asset_a, catalog)
        hidden = EuEvidencePack.objects.get(product=self.asset_b)
        self.client.force_login(self.member)
        self.assertEqual(404, self.client.get(reverse("pro_cmmc_pack_workbook", args=[hidden.id])).status_code)
        response = self.client.get(reverse("pro_cmmc_pack_workbook", args=[pack.id]))
        self.assertEqual(200, response.status_code)
        self.assertIn("cmmc-evidence-cmmc_l2-fed-system-a-", response["Content-Disposition"])
        book = load_workbook(io.BytesIO(response.content))
        self.assertEqual(["Summary", "Controls", "Facts", "Score"], book.sheetnames)
        self.assertEqual(("CMMC Level 2 Evidence Pack", 111), (book["Summary"]["A1"].value, book["Controls"].max_row))
        score = {row[0].value: row[1].value for row in book["Score"].iter_rows(min_row=2)}
        # Not Met: five automatic gaps and the 3.6.1 override (26 points); Met: 3.12.2; Not Assessed: 284 points.
        self.assertEqual((-200, 84, 110), (score["estimate"], score["upper"], score["maximum"]))
        self.assertIn("not an official SPRS score", score["notice"])
        cells = [cell for sheet in book for row in sheet.iter_rows() for cell in row if cell.value is not None]
        self.assertEqual([], [cell.coordinate for cell in cells if cell.data_type == "f"])
        text = "\n".join(str(cell.value) for cell in cells)
        self.assertIn('=HYPERLINK("https://evil.example","x")', text)
        for hidden_text in ("fed hidden system b", "hidden finding on b"):
            self.assertNotIn(hidden_text, text.lower())
        self.assertNotRegex(text, CLAIM)

    def test_query_count_does_not_grow_with_rows(self):
        switches(profiles=True, cert=True)
        self.client.force_login(self.member)
        a = self.asset_a.id
        catalog = cmmc_catalog.CMMC_L2
        test = self.imported(self.asset_a)
        self.finding(test, "One", known_exploited=True)
        pack = eu.generate_pack(self.member, self.asset_a, catalog)
        fedramp.generate_snapshot(self.member, self.asset_a, self.profile(), date(2026, 1, 1))
        targets = [(self.client.get, reverse("pro_cmmc_asset", args=[a])),
                   (self.client.get, reverse("pro_fedramp_coverage", args=[a])),
                   (self.client.get, reverse("pro_cmmc_override", args=[a, "3.1.1"])),
                   (self.client.get, reverse("pro_cmmc_pack", args=[pack.id])),
                   (self.client.get, reverse("pro_cmmc_pack_workbook", args=[pack.id])),
                   (self.client.get, reverse("pro_cert_shared_evidence", args=[a])),
                   (self.client.post, reverse("pro_cmmc_pack_generate", args=[a]))]

        def counts():
            result = []
            for method, target in targets:
                with CaptureQueriesContext(connection) as ctx:
                    self.assertIn(method(target).status_code, (200, 302), target)
                result.append(len(ctx.captured_queries))
            return result

        one = counts()
        for index in range(1, 13):
            finding = self.finding(test, f"Many {index}", ("Critical", "High", "Medium", "Low")[index % 4],
                                   known_exploited=bool(index % 2), date=date.today() - timedelta(days=index * 20),
                                   sla_expiration_date=date.today() - timedelta(days=1))
            PoamItemDetail.objects.create(finding=finding, remediation_plan=f"Plan {index}")
            eu.save_override(self.asset_a, catalog, catalog.controls[index * 7],
                             {"status": EuOverrideStatus.GAP, "justification": "j"}, self.member)
            eu.generate_pack(self.member, self.asset_a, catalog)
            fedramp.generate_snapshot(self.member, self.asset_a, self.profile(), date(2026, 1, 1))
            if index == 1:
                self.cadence(self.asset_a)
            product = Product.objects.create(name=f"Cmmc Many {index}", prod_type=self.org, description="m")
            product.authorized_users.add(self.member)
        self.assertEqual(one, counts())
