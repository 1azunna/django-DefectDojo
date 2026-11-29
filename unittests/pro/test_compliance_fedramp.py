"""
Federal Compliance part A (pro_compliance, PRO-FEATURE-MAP 6.8): the switch, FedRAMP POA&M items derived from
findings (risk rating, Scheduled Completion Date, status, overdue, deviation requests), item details, the FedRAMP
profile, ConMon snapshots and their workbook, and the OSCAL POA&M export.
"""
import io
import re
from datetime import date, datetime, timedelta

from django.core.exceptions import ValidationError
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from openpyxl import load_workbook

from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Risk_Acceptance, Test, Test_Type
from dojo.pro.compliance import fedramp
from dojo.pro.compliance.constants import FedrampImpactLevel, ScanItemPolicy
from dojo.pro.compliance.models import ComplianceSettings, FedrampProfile, PoamItemDetail, PoamSnapshot
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_governance_audit import assert_denied

# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
# Wording that would claim a FedRAMP outcome rather than prepare material.
CLAIM = re.compile(r"\bFedRAMP[- ]authori[sz]ed\b|\bATO (is|was) (granted|issued)\b|\bcompliant\b|\bcomplies\b|"
                   r"\bready (for|to) (submi|authori)|\bcertified\b|\bapproved\b|\bmeets FedRAMP\b", re.IGNORECASE)
NAV_KEY = "federal_compliance"
UUID5 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


def switch(*, on=True, **others):
    ComplianceSettings.objects.update_or_create(pk=1, defaults={"federal_compliance_enabled": on, **others})


def nav_keys(user):
    return [node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))]


def this_month():
    return timezone.localdate().strftime("%Y-%m")


class FedrampWorld:

    """
    Superuser, an OSS authorized user of assets A and C, an outsider. A (prefix SYS) and B are tracked; B is hidden
    from the member; C is viewable and untracked; D is hidden and untracked. All in one Organization.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="fed-admin", is_superuser=True, is_staff=True)
        cls.member = Dojo_User.objects.create(username="fed-member")
        cls.outsider = Dojo_User.objects.create(username="fed-outsider")
        cls.org = Product_Type.objects.create(name="Fed Org")
        cls.asset_a = Product.objects.create(name="Fed System A", prod_type=cls.org, description="a")
        cls.asset_b = Product.objects.create(name="Fed Hidden System B", prod_type=cls.org, description="b")
        cls.asset_c = Product.objects.create(name="Fed Plain C", prod_type=cls.org, description="c")
        cls.asset_d = Product.objects.create(name="Fed Hidden Plain D", prod_type=cls.org, description="d")
        for product in (cls.asset_a, cls.asset_c):
            product.authorized_users.add(cls.member)
        cls.test_type, _ = Test_Type.objects.get_or_create(name="Fed Scanner")
        cls.engagements = {product.id: Engagement.objects.create(
            name=f"{product.name} E", product=product, target_start=timezone.now(), target_end=timezone.now())
            for product in (cls.asset_a, cls.asset_b, cls.asset_c, cls.asset_d)}
        fedramp.save_profile(cls.asset_a, {"enabled": True, "poam_prefix": "SYS", "csp_name": "Example CSP",
                                           "system_name": "Example Offering", "default_poc": "Ops Lead",
                                           "impact_level": FedrampImpactLevel.MODERATE}, cls.admin)
        fedramp.save_profile(cls.asset_b, {"enabled": True}, cls.admin)

    @classmethod
    def scan(cls, product):
        now = timezone.now()
        return Test.objects.create(engagement=cls.engagements[product.id], test_type=cls.test_type, target_start=now,
                                   target_end=now)

    @classmethod
    def finding(cls, test, title="Fed finding", severity="High", **fields):
        finding = Finding.objects.create(title=title, test=test, severity=severity, reporter=cls.admin,
                                         description=f"{title} description")
        # Set flags directly: the OSS save would recompute the SLA date and the status fields.
        Finding.objects.filter(id=finding.id).update(**{"active": True, **fields})
        return Finding.objects.get(id=finding.id)

    def profile(self, product=None):
        return FedrampProfile.objects.get(product=product or self.asset_a)

    def items(self, user, status=fedramp.OPEN, product=None, today=None):
        product = product or self.asset_a
        today = today or timezone.localdate()
        return fedramp.items(list(fedramp.findings_for(user, product, status, today)), product, self.profile(product),
                             today)


class FedrampSwitchTest(FedrampWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def urls(self, snapshot, finding):
        a = self.asset_a.id
        return {
            "get": [reverse("pro_fedramp_assets"), reverse("pro_fedramp_items", args=[a]),
                    reverse("pro_fedramp_item", args=[a, finding.id]), reverse("pro_fedramp_profile", args=[a]),
                    reverse("pro_fedramp_oscal", args=[a]), reverse("pro_fedramp_snapshots", args=[a]),
                    reverse("pro_fedramp_snapshot", args=[snapshot.id]),
                    reverse("pro_fedramp_snapshot_workbook", args=[snapshot.id]),
                    reverse("pro_fedramp_snapshot_oscal", args=[snapshot.id])],
            "post": [reverse("pro_fedramp_snapshot_generate", args=[a]), reverse("pro_fedramp_profile", args=[a]),
                     reverse("pro_fedramp_item", args=[a, finding.id]),
                     reverse("pro_fedramp_snapshot_delete", args=[snapshot.id])],
        }

    def test_off_is_inert(self):
        switch(on=False)
        finding = self.finding(self.scan(self.asset_a))
        PoamItemDetail.objects.create(finding=finding, point_of_contact="Kept")
        snapshot = fedramp.generate_snapshot(self.admin, self.asset_a, self.profile(), timezone.localdate().replace(day=1))
        urls = self.urls(snapshot, finding)
        self.client.force_login(self.admin)
        off_keys = nav_keys(self.admin)
        self.assertFalse(fedramp.federal_enabled())
        self.assertNotIn(NAV_KEY, off_keys)
        for url in urls["get"]:
            self.assertEqual(404, self.client.get(url).status_code, url)
        for url in urls["post"]:
            self.assertEqual(404, self.client.post(url, {"period": this_month(), "poam_prefix": "X"}).status_code,
                             url)
        self.assertEqual(("SYS", "Kept", 1), (self.profile().poam_prefix,
                                              PoamItemDetail.objects.get(finding=finding).point_of_contact,
                                              PoamSnapshot.objects.count()))
        # On: one nav item more, in ACT after FDA Cyber Device Pack, and every page opens.
        switch()
        self.assertEqual([NAV_KEY], [key for key in nav_keys(self.admin) if key not in off_keys])
        switch(fda_cyber_device_pack_enabled=True, regulatory_profiles_enabled=True)
        keys = nav_keys(self.admin)
        self.assertEqual(keys.index("fda_cyber_device_pack") + 1, keys.index(NAV_KEY))
        self.assertIn(NAV_KEY, nav_keys(self.outsider))
        for url in urls["get"]:
            self.assertEqual(200, self.client.get(url).status_code, url)

    def test_settings_superuser_only_and_independent_of_profiles(self):
        url = reverse("pro_regulatory_settings")
        self.client.force_login(self.member)
        assert_denied(self, self.client.post(url, {"federal_compliance_enabled": "on"}))
        self.assertFalse(ComplianceSettings.load().federal_compliance_enabled)
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.post(url, {"federal_compliance_enabled": "on"}), url)
        saved = ComplianceSettings.load()
        self.assertEqual((True, False, False, False), (saved.federal_compliance_enabled,
                                                       saved.regulatory_profiles_enabled,
                                                       saved.fda_cyber_device_pack_enabled, saved.pci_dss_enabled))
        self.assertTrue(fedramp.federal_enabled())
        self.assertContains(self.client.get(url), "data-pro-federal-settings")
        self.assertEqual(200, self.client.get(reverse("pro_fedramp_assets")).status_code)


class FedrampRulesTest(FedrampWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_severity_maps_to_fedramp_risk(self):
        self.assertEqual({"Critical": "High", "High": "High", "Medium": "Moderate", "Low": "Low", "Info": None},
                         {severity: fedramp.fedramp_risk(severity)
                          for severity in ("Critical", "High", "Medium", "Low", "Info")})

    def test_scheduled_completion_and_overdue_boundaries(self):
        detected = date(2026, 1, 31)
        self.assertEqual((date(2026, 3, 2), date(2026, 5, 1), date(2026, 7, 30)),
                         tuple(fedramp.scheduled_completion(detected, risk) for risk in ("High", "Moderate", "Low")))
        scheduled = fedramp.scheduled_completion(detected, "High")
        self.assertEqual((False, False, True, False),
                         (fedramp.is_overdue(fedramp.OPEN, scheduled, scheduled - timedelta(days=1)),
                          fedramp.is_overdue(fedramp.OPEN, scheduled, scheduled),
                          fedramp.is_overdue(fedramp.OPEN, scheduled, scheduled + timedelta(days=1)),
                          fedramp.is_overdue(fedramp.CLOSED, scheduled, scheduled + timedelta(days=400))))

    def test_overdue_query_matches_the_rule_at_each_boundary(self):
        today = timezone.localdate()
        test = self.scan(self.asset_a)
        expected = set()
        for severity, days in (("Critical", 30), ("High", 30), ("Medium", 90), ("Low", 180)):
            self.finding(test, f"{severity} due today", severity, date=today - timedelta(days=days))
            late = self.finding(test, f"{severity} one day late", severity, date=today - timedelta(days=days + 1))
            expected.add(late.id)
        self.finding(test, "Info very old", "Info", date=today - timedelta(days=900))
        self.finding(test, "Closed very old", "High", date=today - timedelta(days=900), active=False,
                     is_mitigated=True, mitigated=timezone.now())
        listed = self.items(self.admin, fedramp.OPEN, today=today)
        self.assertEqual(expected, {row["finding_id"] for row in listed if row["overdue"]})
        self.assertEqual(expected, {row["finding_id"] for row in self.items(self.admin, fedramp.OVERDUE, today=today)})
        self.assertEqual(4, fedramp.counts(self.admin, [self.asset_a.id], today)[self.asset_a.id]["overdue"])


class FedrampItemsTest(FedrampWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_status_and_deviation_mapping(self):
        test = self.scan(self.asset_a)
        closed_at = timezone.now() - timedelta(days=3)
        plain = self.finding(test, "Plain open", "Medium")
        closed = self.finding(test, "Fixed", "High", active=False, is_mitigated=True, mitigated=closed_at)
        false_positive = self.finding(test, "Not real", "Low", active=False, false_p=True)
        accepted = self.finding(test, "Accepted", "High", active=False, risk_accepted=True)
        acceptance = Risk_Acceptance.objects.create(name="RA-7", owner=self.admin,
                                                    decision_details="Compensating WAF rule W-12.")
        acceptance.accepted_findings.add(accepted)
        critical = self.finding(test, "Critical one", "Critical", known_exploited=True, cve="CVE-2024-3094")
        for title, fields in (("Out of scope", {"active": False, "out_of_scope": True}),
                              ("Plain inactive", {"active": False}), ("Duplicate", {"duplicate": True})):
            self.finding(test, title, "High", **fields)
        self.finding(test, "Informational", "Info")
        rows = {row["finding_id"]: row for row in self.items(self.admin) + self.items(self.admin, fedramp.CLOSED)}
        self.assertEqual({plain.id, closed.id, false_positive.id, accepted.id, critical.id}, set(rows))

        def view(finding):
            row = rows[finding.id]
            return (row["status"], row["false_positive"], row["operational_requirement"], row["risk_adjustment"],
                    row["oscal_status"])

        self.assertEqual(("open", "No", "No", "No", "open"), view(plain))
        self.assertEqual(("closed", "No", "No", "No", "closed"), view(closed))
        self.assertEqual(timezone.localdate(closed_at).isoformat(), rows[closed.id]["status_date"])
        self.assertEqual(rows[closed.id]["closed"], rows[closed.id]["status_date"])
        self.assertEqual(("open", "Pending", "No", "No", "deviation-requested"), view(false_positive))
        self.assertEqual(("open", "No", "Pending", "No", "deviation-requested"), view(accepted))
        self.assertIn("RA-7: Compensating WAF rule W-12.", rows[accepted.id]["deviation_rationale"])
        self.assertEqual("", rows[plain.id]["deviation_rationale"])
        self.assertEqual(("High", "Yes", ["CVE-2024-3094"]), (rows[critical.id]["original_risk"],
                                                              rows[critical.id]["bod_tracking"],
                                                              rows[critical.id]["cves"]))
        self.assertIn("Critical", rows[critical.id]["comments"])

    def test_poam_id_is_stable_and_details_fill_the_columns(self):
        test = self.scan(self.asset_a)
        first = self.finding(test, "First")
        before = self.items(self.admin)[0]
        self.assertEqual(f"SYS-{first.id}", before["poam_id"])
        self.assertEqual(("Ops Lead", ["Fed System A"], "Fed Scanner"),
                         (before["point_of_contact"], before["asset_identifiers"], before["detector_source"]))
        self.finding(test, "Second", date=timezone.localdate() - timedelta(days=5))
        PoamItemDetail.objects.create(finding=first, point_of_contact="Jane Roe", remediation_plan="Patch in May.",
                                      vendor_dependency=True, vendor_product_name="Vendor XYZ")
        after = next(row for row in self.items(self.admin) if row["finding_id"] == first.id)
        self.assertEqual((f"SYS-{first.id}", "Jane Roe", "Patch in May.", True, "Vendor XYZ"),
                         (after["poam_id"], after["point_of_contact"], after["remediation_plan"],
                          after["vendor_dependency"], after["vendor_product_name"]))


class FedrampAuthorizationTest(FedrampWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_only_authorized_findings_and_assets(self):
        switch()
        visible = self.finding(self.scan(self.asset_a), "Visible weakness on A")
        hidden = self.finding(self.scan(self.asset_b), "Hidden weakness on B")
        hidden_snapshot = fedramp.generate_snapshot(self.admin, self.asset_b, self.profile(self.asset_b),
                                                    timezone.localdate().replace(day=1))
        self.client.force_login(self.member)
        listing = self.client.get(reverse("pro_fedramp_assets"))
        self.assertEqual([self.asset_a.id], [product.id for product in listing.context["rows"]])
        search = self.client.get(reverse("pro_fedramp_assets"), {"q": "Fed"}).context["matches"]
        self.assertEqual([self.asset_c.id], [product.id for product in search])
        b = self.asset_b.id
        for url in (reverse("pro_fedramp_items", args=[b]), reverse("pro_fedramp_oscal", args=[b]),
                    reverse("pro_fedramp_profile", args=[b]), reverse("pro_fedramp_snapshots", args=[b]),
                    reverse("pro_fedramp_snapshot", args=[hidden_snapshot.id]),
                    reverse("pro_fedramp_snapshot_workbook", args=[hidden_snapshot.id]),
                    reverse("pro_fedramp_snapshot_oscal", args=[hidden_snapshot.id]),
                    reverse("pro_fedramp_items", args=[self.asset_c.id])):
            self.assertEqual(404, self.client.get(url).status_code, url)
        self.assertEqual(404, self.client.post(reverse("pro_fedramp_snapshot_delete",
                                                       args=[hidden_snapshot.id])).status_code)
        self.assertEqual(200, self.client.get(reverse("pro_fedramp_profile", args=[self.asset_c.id])).status_code)
        items = self.client.get(reverse("pro_fedramp_items", args=[self.asset_a.id]))
        self.assertEqual([visible.title], [row["weakness_name"] for row in items.context["items"]])
        oscal = self.client.get(reverse("pro_fedramp_oscal", args=[self.asset_a.id])).content.decode()
        self.assertIn(visible.title, oscal)
        self.client.post(reverse("pro_fedramp_snapshot_generate", args=[self.asset_a.id]), {"period": this_month()})
        mine = PoamSnapshot.objects.get(product=self.asset_a)
        book = load_workbook(io.BytesIO(self.client.get(reverse("pro_fedramp_snapshot_workbook",
                                                                args=[mine.id])).content))
        text = "\n".join(str(cell.value) for sheet in book for row in sheet.iter_rows() for cell in row if cell.value)
        for document in (oscal, text):
            self.assertNotIn(hidden.title, document)
            self.assertNotIn("Fed Hidden System B", document)
        self.client.force_login(self.outsider)
        self.assertEqual([], list(self.client.get(reverse("pro_fedramp_assets")).context["rows"]))
        for url in (reverse("pro_fedramp_items", args=[self.asset_a.id]),
                    reverse("pro_fedramp_snapshot", args=[mine.id])):
            self.assertEqual(404, self.client.get(url).status_code, url)


@override_settings(PRO_RBAC_ENABLED=True)
class FedrampUnderRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: asset Maintainers and Owners write the profile, item details and snapshots; Readers and Writers read."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("fedrbac")
        switch()
        fedramp.save_profile(cls.a1, {"enabled": True}, cls.admin)

    def test_reads_need_view_and_writes_need_edit(self):
        finding = self.findings[self.a1.id]
        reads = [reverse("pro_fedramp_items", args=[self.a1.id]), reverse("pro_fedramp_oscal", args=[self.a1.id]),
                 reverse("pro_fedramp_item", args=[self.a1.id, finding.id]),
                 reverse("pro_fedramp_snapshots", args=[self.a1.id]), reverse("pro_fedramp_profile", args=[self.a1.id])]
        item = reverse("pro_fedramp_item", args=[self.a1.id, finding.id])
        profile = reverse("pro_fedramp_profile", args=[self.a1.id])
        generate = reverse("pro_fedramp_snapshot_generate", args=[self.a1.id])
        detail = {"point_of_contact": "Writer", "vendor_dependency": "on", "vendor_product_name": "Vendor XYZ"}
        values = {"enabled": "on", "poam_prefix": "RB", "scan_item_policy": ScanItemPolicy.ALL_OPEN}
        for user in (self.direct["Reader"], self.direct["Writer"], self.global_reader):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                for url in reads:
                    self.assertEqual(200, self.client.get(url).status_code, url)
                self.assertFalse(self.client.get(reads[0]).context["can_edit"])
                assert_denied(self, self.client.post(item, detail))
                assert_denied(self, self.client.post(profile, values))
                assert_denied(self, self.client.post(generate, {"period": this_month()}))
        self.assertFalse(PoamItemDetail.objects.exists())
        self.assertFalse(PoamSnapshot.objects.exists())
        self.assertEqual("V", FedrampProfile.objects.get(product=self.a1).poam_prefix)
        self.client.force_login(self.direct["Maintainer"])
        self.assertRedirects(self.client.post(item, detail), reads[0])
        self.assertRedirects(self.client.post(profile, values), profile)
        self.client.post(generate, {"period": this_month()})
        snapshot = PoamSnapshot.objects.get()
        self.assertEqual(("Vendor XYZ", "RB", self.direct["Maintainer"].id, f"RB-{finding.id}"),
                         (PoamItemDetail.objects.get(finding=finding).vendor_product_name,
                          FedrampProfile.objects.get(product=self.a1).poam_prefix, snapshot.generated_by_id,
                          snapshot.data["open"][0]["poam_id"]))
        self.client.force_login(self.direct["Reader"])
        assert_denied(self, self.client.post(reverse("pro_fedramp_snapshot_delete", args=[snapshot.id])))
        self.client.force_login(self.outsider)
        for url in (*reads, reverse("pro_fedramp_snapshot", args=[snapshot.id]),
                    reverse("pro_fedramp_snapshot_workbook", args=[snapshot.id])):
            self.assertEqual(404, self.client.get(url).status_code, url)
        self.assertNotIn(self.a1.id, [p.id for p in self.client.get(reverse("pro_fedramp_assets")).context["rows"]])
        self.assertTrue(PoamSnapshot.objects.filter(id=snapshot.id).exists())


class FedrampItemDetailTest(FedrampWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_vendor_dependency_rules_and_item_scope(self):
        switch()
        test = self.scan(self.asset_a)
        finding = self.finding(test, "Needs vendor")
        url = reverse("pro_fedramp_item", args=[self.asset_a.id, finding.id])
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.post(url, {"point_of_contact": "x"}).status_code)
        self.client.force_login(self.member)
        response = self.client.post(url, {"vendor_dependency": "on", "point_of_contact": "Jane Roe"})
        self.assertEqual(200, response.status_code)
        self.assertIn("vendor_product_name", response.context["form"].errors)
        response = self.client.post(url, {"vendor_product_name": "Vendor XYZ"})
        self.assertIn("vendor_dependency", response.context["form"].errors)
        self.assertFalse(PoamItemDetail.objects.exists())
        self.assertRedirects(self.client.post(url, {"vendor_dependency": "on", "vendor_product_name": "Vendor XYZ",
                                                    "last_vendor_checkin": "2026-11-01",
                                                    "remediation_plan": "1) Vendor patch 2) Deploy"}),
                             reverse("pro_fedramp_items", args=[self.asset_a.id]))
        detail = PoamItemDetail.objects.get(finding=finding)
        self.assertEqual((True, "Vendor XYZ", date(2026, 11, 1), self.member.id),
                         (detail.vendor_dependency, detail.vendor_product_name, detail.last_vendor_checkin,
                          detail.updated_by_id))
        # Findings that are not this asset's POA&M items have no item page.
        others = (self.finding(test, "Info", "Info"), self.finding(test, "Gone", active=False),
                  self.finding(self.scan(self.asset_c), "On C"))
        for other in others:
            self.assertEqual(404, self.client.get(reverse("pro_fedramp_item",
                                                          args=[self.asset_a.id, other.id])).status_code)


class FedrampOscalTest(FedrampWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_structure_uuids_timestamps_and_determinism(self):
        switch()
        test = self.scan(self.asset_a)
        self.finding(test, "Open weakness", "High", vuln_id_from_tool="19506")
        closed = self.finding(test, "Closed weakness", "Low", active=False, is_mitigated=True,
                              mitigated=timezone.now() - timedelta(days=1))
        self.finding(test, "False positive", "Medium", active=False, false_p=True)
        PoamItemDetail.objects.create(finding=closed, remediation_plan="Upgraded the library.")
        now = timezone.now()
        data = fedramp.poam_data(self.admin, self.asset_a, self.profile(), now)
        document = fedramp.oscal_document(data)
        root = document["plan-of-action-and-milestones"]
        self.assertEqual({"uuid", "metadata", "import-ssp", "observations", "risks", "poam-items"}, set(root))
        self.assertTrue({"title", "last-modified", "version", "oscal-version"} <= set(root["metadata"]))
        self.assertEqual("1.1.3", root["metadata"]["oscal-version"])
        self.assertRegex(root["metadata"]["last-modified"], STAMP)
        self.assertEqual((fedramp.IMPORT_SSP_PLACEHOLDER, True), (root["import-ssp"]["href"],
                                                                  "remarks" in root["import-ssp"]))
        self.assertEqual(3, len(root["poam-items"]))
        for observation in root["observations"]:
            self.assertTrue({"uuid", "description", "methods", "collected"} <= set(observation))
            self.assertRegex(observation["collected"], STAMP)
        for risk in root["risks"]:
            self.assertTrue({"uuid", "title", "description", "statement", "status"} <= set(risk))
            self.assertRegex(risk["deadline"], STAMP)
        self.assertEqual(["closed", "deviation-requested", "open"], sorted(r["status"] for r in root["risks"]))
        for item in root["poam-items"]:
            self.assertTrue({"uuid", "title", "description"} <= set(item))
        uuids = [root["uuid"]] + [entry["uuid"] for key in ("observations", "risks", "poam-items")
                                  for entry in root[key]]
        uuids += [entry["uuid"] for risk in root["risks"] for entry in risk.get("remediations", [])]
        uuids += [entry["uuid"] for risk in root["risks"] for entry in risk.get("risk-log", {}).get("entries", [])]
        self.assertEqual(len(uuids), len(set(uuids)))
        self.assertEqual([], [value for value in uuids if not UUID5.match(value)])
        observation_ids = {entry["uuid"] for entry in root["observations"]}
        risk_ids = {entry["uuid"] for entry in root["risks"]}
        for item in root["poam-items"]:
            self.assertIn(item["related-observations"][0]["observation-uuid"], observation_ids)
            self.assertIn(item["related-risks"][0]["risk-uuid"], risk_ids)
        # Same records and time, same bytes; a recorded SSP reference and system identifier are used.
        again = fedramp.poam_data(self.admin, self.asset_a, self.profile(), now)
        self.assertEqual(fedramp.oscal_bytes(document), fedramp.oscal_bytes(fedramp.oscal_document(again)))
        fedramp.save_profile(self.asset_a, {"oscal_ssp_href": "https://example.test/ssp.json", "system_id": "F1234"},
                             self.admin)
        root = fedramp.oscal_document(fedramp.poam_data(self.admin, self.asset_a, self.profile(), now))[
            "plan-of-action-and-milestones"]
        self.assertEqual(({"href": "https://example.test/ssp.json"}, {"identifier-type": "https://fedramp.gov",
                                                                     "id": "F1234"}),
                         (root["import-ssp"], root["system-id"]))
        self.client.force_login(self.member)
        response = self.client.get(reverse("pro_fedramp_oscal", args=[self.asset_a.id]))
        self.assertEqual((200, "application/json"), (response.status_code, response["Content-Type"]))
        self.assertEqual(3, len(response.json()["plan-of-action-and-milestones"]["poam-items"]))

    def test_empty_poam_answers_409(self):
        switch()
        with self.assertRaises(fedramp.EmptyPoamError):
            fedramp.oscal_document(fedramp.poam_data(self.admin, self.asset_a, self.profile(), timezone.now()))
        self.client.force_login(self.member)
        self.assertEqual(409, self.client.get(reverse("pro_fedramp_oscal", args=[self.asset_a.id])).status_code)


class FedrampSnapshotTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, FedrampWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_snapshot_is_frozen_and_immutable(self):
        switch()
        test = self.scan(self.asset_a)
        self.finding(test, "Before", "High", date=timezone.localdate() - timedelta(days=40))
        fixed = self.finding(test, "Fixed this month", "Medium", active=False, is_mitigated=True,
                             mitigated=timezone.now())
        self.client.force_login(self.member)
        response = self.client.post(reverse("pro_fedramp_snapshot_generate", args=[self.asset_a.id]),
                                    {"period": this_month()})
        snapshot = PoamSnapshot.objects.get()
        self.assertRedirects(response, reverse("pro_fedramp_snapshot", args=[snapshot.id]))
        data = snapshot.data
        self.assertEqual((this_month(), "fed-member", {"open": 1, "late": 1, "completed": 1}),
                         (data["period"], data["generated_by"], data["metrics"]))
        self.assertEqual(([fixed.id], "Example CSP"), ([row["finding_id"] for row in data["closed"]],
                                                       data["profile"]["csp_name"]))
        # Later records leave the snapshot as it was, and a saved snapshot cannot be changed.
        self.finding(test, "After", "Low")
        fedramp.save_profile(self.asset_a, {"csp_name": "Renamed CSP"}, self.admin)
        snapshot.refresh_from_db()
        self.assertEqual(data, snapshot.data)
        snapshot.data = {}
        with self.assertRaises(ValidationError):
            snapshot.save()
        self.assertEqual(400, self.client.post(reverse("pro_fedramp_snapshot_generate", args=[self.asset_a.id]),
                                               {"period": "2999-01"}).status_code)
        self.assertEqual(1, PoamSnapshot.objects.count())
        # GET handlers write nothing; generate and delete need a POST with a CSRF token.
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.member)
        for url in (reverse("pro_fedramp_snapshot_generate", args=[self.asset_a.id]),
                    reverse("pro_fedramp_snapshot_delete", args=[snapshot.id])):
            self.assertEqual(403, strict.post(url, {"period": this_month()}).status_code)
        with CaptureQueriesContext(connection) as ctx:
            for url in (reverse("pro_fedramp_assets"), reverse("pro_fedramp_items", args=[self.asset_a.id]),
                        reverse("pro_fedramp_item", args=[self.asset_a.id, fixed.id]),
                        reverse("pro_fedramp_profile", args=[self.asset_a.id]),
                        reverse("pro_fedramp_profile", args=[self.asset_c.id]),
                        reverse("pro_fedramp_oscal", args=[self.asset_a.id]),
                        reverse("pro_fedramp_snapshots", args=[self.asset_a.id]),
                        reverse("pro_fedramp_snapshot", args=[snapshot.id]),
                        reverse("pro_fedramp_snapshot_workbook", args=[snapshot.id]),
                        reverse("pro_fedramp_snapshot_oscal", args=[snapshot.id])):
                self.assertEqual(200, self.client.get(url).status_code, url)
            for url in (reverse("pro_fedramp_snapshot_delete", args=[snapshot.id]),
                        reverse("pro_fedramp_snapshot_generate", args=[self.asset_a.id])):
                self.assertEqual(405, self.client.get(url).status_code, url)
        writes = [q["sql"][:120] for q in ctx.captured_queries
                  if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertFalse(FedrampProfile.objects.filter(product=self.asset_c).exists())
        self.assertRedirects(self.client.post(reverse("pro_fedramp_snapshot_delete", args=[snapshot.id])),
                             reverse("pro_fedramp_snapshots", args=[self.asset_a.id]))
        self.assertFalse(PoamSnapshot.objects.exists())

    def test_past_due_policy_limits_the_deliverable_open_items(self):
        test = self.scan(self.asset_a)
        late = self.finding(test, "Late", "High", date=timezone.localdate() - timedelta(days=31))
        self.finding(test, "In time", "High", date=timezone.localdate() - timedelta(days=30))
        period = timezone.localdate().replace(day=1)
        everything = fedramp.generate_snapshot(self.admin, self.asset_a, self.profile(), period)
        fedramp.save_profile(self.asset_a, {"scan_item_policy": ScanItemPolicy.PAST_DUE_ONLY}, self.admin)
        past_due = fedramp.generate_snapshot(self.admin, self.asset_a, self.profile(), period)
        self.assertEqual(2, len(everything.data["open"]))
        self.assertEqual([late.id], [row["finding_id"] for row in past_due.data["open"]])
        self.assertEqual({"open": 2, "late": 1}, {key: past_due.data["metrics"][key] for key in ("open", "late")})

    def test_workbook_follows_the_template_and_neutralises_formulas(self):
        switch()
        test = self.scan(self.asset_a)
        formula = self.finding(test, '=HYPERLINK("https://evil.example","x")', "High",
                               date=date(2026, 1, 31))
        self.assertTrue(formula.title.startswith("="))
        PoamItemDetail.objects.create(finding=formula, comments="@SUM(A1)", point_of_contact="+1+1")
        self.finding(test, "Closed one", "Low", active=False, is_mitigated=True, mitigated=timezone.now())
        hidden = self.finding(self.scan(self.asset_b), "Hidden weakness on B")
        fedramp.save_profile(self.asset_a, {"csp_name": "-2+3"}, self.admin)
        snapshot = fedramp.generate_snapshot(self.member, self.asset_a, self.profile(),
                                             timezone.localdate().replace(day=1))
        self.client.force_login(self.member)
        response = self.client.get(reverse("pro_fedramp_snapshot_workbook", args=[snapshot.id]))
        self.assertEqual(200, response.status_code)
        self.assertIn(f"poam-{self.asset_a.id}-", response["Content-Disposition"])
        book = load_workbook(io.BytesIO(response.content))
        self.assertEqual(["Open POA&M Items", "Closed POA&M Items", "Configuration Findings", "Inventory", "Notes"],
                         book.sheetnames)
        open_sheet = book["Open POA&M Items"]
        self.assertEqual(list(fedramp.OPEN_COLUMNS), [cell.value for cell in open_sheet[5][1:28]])
        self.assertEqual(list(fedramp.CLOSED_COLUMNS), [cell.value for cell in book["Closed POA&M Items"][2][:27]])
        self.assertEqual(list(fedramp.CLOSED_COLUMNS), [cell.value for cell in book["Configuration Findings"][2][:27]])
        self.assertEqual(2, book["Configuration Findings"].max_row)
        self.assertEqual("UNIQUE ASSET IDENTIFIER", book["Inventory"]["B2"].value)
        self.assertEqual(("-2+3", "Example Offering", "Moderate"),
                         (open_sheet["B3"].value, open_sheet["C3"].value, open_sheet["D3"].value))
        row = {name: cell.value for name, cell in zip(fedramp.OPEN_COLUMNS, open_sheet[6][1:28], strict=True)}
        self.assertEqual((f"SYS-{formula.id}", formula.title, "+1+1", "@SUM(A1)", "High"),
                         (row["POAM ID"], row["Weakness Name"], row["Point of Contact"], row["Comments"],
                          row["Original Risk Rating"]))
        self.assertEqual((datetime(2026, 1, 31), datetime(2026, 3, 2)),
                         (row["Original Detection Date"], row["Scheduled Completion Date"]))
        self.assertEqual([None] * 3, [row[name] for name in fedramp.BLANK_COLUMNS])
        cells = [cell for sheet in book for line in sheet.iter_rows() for cell in line if cell.value is not None]
        self.assertEqual([], [f"{cell.parent.title}!{cell.coordinate}" for cell in cells if cell.data_type == "f"])
        text = "\n".join(str(cell.value) for cell in cells)
        self.assertNotIn(hidden.title, text)
        self.assertNotRegex(text, CLAIM)
        self.assertEqual(3, book["Closed POA&M Items"].max_row)

    def test_query_count_does_not_grow_with_items(self):
        switch()
        self.client.force_login(self.member)
        a = self.asset_a.id
        test = self.scan(self.asset_a)
        first = self.finding(test, "One")
        snapshot = fedramp.generate_snapshot(self.member, self.asset_a, self.profile(),
                                             timezone.localdate().replace(day=1))
        targets = [(self.client.get, reverse("pro_fedramp_assets")),
                   (self.client.get, reverse("pro_fedramp_items", args=[a])),
                   (self.client.get, reverse("pro_fedramp_items", args=[a]) + "?status=closed"),
                   (self.client.get, reverse("pro_fedramp_item", args=[a, first.id])),
                   (self.client.get, reverse("pro_fedramp_oscal", args=[a])),
                   (self.client.post, reverse("pro_fedramp_snapshot_generate", args=[a])),
                   (self.client.get, reverse("pro_fedramp_snapshots", args=[a])),
                   (self.client.get, reverse("pro_fedramp_snapshot", args=[snapshot.id]))]

        def counts():
            result = []
            for method, target in targets:
                with CaptureQueriesContext(connection) as ctx:
                    self.assertIn(method(target, {"period": this_month()} if method == self.client.post else None)
                                  .status_code, (200, 302), target)
                result.append(len(ctx.captured_queries))
            return result

        self.finding(test, "Closed 0", active=False, is_mitigated=True, mitigated=timezone.now())
        accepted = self.finding(test, "Accepted 0", risk_accepted=True)
        Risk_Acceptance.objects.create(name="RA 0", owner=self.admin).accepted_findings.add(accepted)
        one = counts()
        for index in range(1, 13):
            finding = self.finding(test, f"Many {index}", ("Critical", "High", "Medium", "Low")[index % 4],
                                   date=timezone.localdate() - timedelta(days=index * 20), cve=f"CVE-2026-{index:04d}",
                                   risk_accepted=bool(index % 3 == 0), false_p=bool(index % 5 == 0))
            PoamItemDetail.objects.create(finding=finding, point_of_contact=f"Owner {index}")
            if index % 3 == 0:
                Risk_Acceptance.objects.create(name=f"RA {index}", owner=self.admin).accepted_findings.add(finding)
            self.finding(test, f"Closed {index}", active=False, is_mitigated=True, mitigated=timezone.now())
            product = Product.objects.create(name=f"Fed Many {index}", prod_type=self.org, description="m")
            product.authorized_users.add(self.member)
            fedramp.save_profile(product, {"enabled": True}, self.admin)
        self.assertEqual(one, counts())
