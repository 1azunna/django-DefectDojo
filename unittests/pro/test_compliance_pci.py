"""
PCI DSS (pro_compliance, PRO-FEATURE-MAP 6.4): the switch, the profile's PCI fields and Confirm Scope, Targeted Risk
Analyses, the quarterly scan evidence, ASV scan records and the workbook.
"""
import io
import re
from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from openpyxl import load_workbook
from rest_framework.test import APIClient

from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Import, Test_Type
from dojo.pro.compliance import pci, queries, regulatory
from dojo.pro.compliance.constants import (
    PROFILES_DISABLED,
    CraProductClass,
    EvidenceStatus,
    PciComponentKind,
    PciScope,
    TraStatus,
)
from dojo.pro.compliance.models import ComplianceSettings, PciAsvScan, RegulatoryProfile, TargetedRiskAnalysis
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_governance_audit import assert_denied

# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
CLAIM = re.compile(r"\bcompliant\b|\bcertif|\bpassed (the|an|its) assessment", re.IGNORECASE)
UTC_TZ = ZoneInfo("UTC")
NAV_KEYS = {"targeted_risk_analyses", "pci_scan_evidence"}
PCI_FIELDS = {"pci_scope", "pci_component_kind", "pci_public_facing_web_app", "pci_assessment_anchor",
              "pci_scope_confirmed_at", "effective_public_facing_web_app", "effective_assessment_anchor"}


def switches(*, pci_on=True, profiles_on=False):
    ComplianceSettings.objects.update_or_create(
        pk=1, defaults={"pci_dss_enabled": pci_on, "regulatory_profiles_enabled": profiles_on})


def nav_keys(user):
    return {node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}


def at(year, month, day, hour=12, tz=UTC):
    return datetime(year, month, day, hour, tzinfo=tz)


def cells(evidence, key):
    return [cell["status"] for cell in next(check for check in evidence["checks"] if check.key == key).cells]


def summaries(evidence, key):
    return [cell["summary"] for cell in next(check for check in evidence["checks"] if check.key == key).cells]


class PciWorld:

    """
    Superuser, an OSS authorized user of assets A and C (edit), an outsider. A is in the cardholder data environment,
    B (hidden from the member) is in scope too, C is out of scope. One test per asset.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="pci-admin", is_superuser=True, is_staff=True)
        cls.member = Dojo_User.objects.create(username="pci-member")
        cls.outsider = Dojo_User.objects.create(username="pci-outsider")
        cls.org = Product_Type.objects.create(name="PCI Org")
        cls.asset_a = Product.objects.create(name="PCI Asset A", prod_type=cls.org, description="a")
        cls.asset_b = Product.objects.create(name="PCI Hidden Asset B", prod_type=cls.org, description="b")
        cls.asset_c = Product.objects.create(name="PCI Out Of Scope C", prod_type=cls.org, description="c")
        cls.asset_a.authorized_users.add(cls.member)
        cls.asset_c.authorized_users.add(cls.member)
        test_type, _ = Test_Type.objects.get_or_create(name="PCI Scan")
        cls.tests = {}
        for product in (cls.asset_a, cls.asset_b, cls.asset_c):
            engagement = Engagement.objects.create(name=f"{product.name} E", product=product,
                                                   target_start=at(2026, 1, 1), target_end=at(2026, 1, 1))
            cls.tests[product.id] = Test.objects.create(engagement=engagement, test_type=test_type,
                                                        target_start=at(2026, 1, 1), target_end=at(2026, 1, 1))
        regulatory.save_profile(cls.asset_a, {"pci_scope": PciScope.CDE}, cls.admin)
        regulatory.save_profile(cls.asset_b, {"pci_scope": PciScope.CONNECTED}, cls.admin)
        regulatory.save_profile(cls.asset_c, {"pci_scope": PciScope.OUT_OF_SCOPE}, cls.admin)

    @classmethod
    def finding(cls, product, found, *, severity="Critical", mitigated=None, title=None, **flags):
        finding = Finding.objects.create(title=title or f"{severity} on {product.name}", test=cls.tests[product.id],
                                         severity=severity, reporter=cls.admin)
        # Set the dates directly: the OSS status helpers would move ``mitigated`` on save.
        Finding.objects.filter(id=finding.id).update(date=found, mitigated=mitigated,
                                                     is_mitigated=mitigated is not None,
                                                     active=mitigated is None and not flags.get("false_p"), **flags)
        finding.refresh_from_db()
        return finding

    @classmethod
    def imported(cls, product, when, kind="import"):
        row = Test_Import.objects.create(test=cls.tests[product.id], type=kind)
        Test_Import.objects.filter(id=row.id).update(created=when)
        return row


class PciSwitchTest(PciWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def pci_urls(self, product, tra, scan):
        return {
            "get": [reverse("pro_targeted_risk_analyses"), reverse("pro_targeted_risk_analysis_add"),
                    reverse("pro_targeted_risk_analysis", args=[tra.id]),
                    reverse("pro_targeted_risk_analysis_edit", args=[tra.id]),
                    reverse("pro_pci_scan_evidence") + f"?asset={product.id}",
                    reverse("pro_pci_scan_evidence_workbook") + f"?asset={product.id}",
                    reverse("pro_pci_asv_scan_add", args=[product.id]),
                    reverse("pro_pci_asv_scan_edit", args=[scan.id])],
            "post": [reverse("pro_targeted_risk_analysis_approve", args=[tra.id]),
                     reverse("pro_targeted_risk_analysis_delete", args=[tra.id]),
                     reverse("pro_pci_asv_scan_delete", args=[scan.id]),
                     reverse("pro_regulatory_profile_confirm_scope", args=[product.id])],
        }

    def test_off_is_inert(self):
        tra = TargetedRiskAnalysis.objects.create(title="TRA", assets_and_threats="a", likelihood_and_impact="l",
                                                  decision="d")
        scan = PciAsvScan.objects.create(product=self.asset_a, completed_on=date(2026, 2, 1), vendor="V")
        switches(pci_on=False, profiles_on=True)
        self.client.force_login(self.admin)
        self.assertFalse(NAV_KEYS & nav_keys(self.admin))
        urls = self.pci_urls(self.asset_a, tra, scan)
        for url in urls["get"]:
            self.assertEqual(404, self.client.get(url).status_code, url)
        for url in urls["post"]:
            self.assertEqual(404, self.client.post(url).status_code, url)
        # The profile page, card and API show and accept no PCI field; the CRA fields are unchanged.
        page = self.client.get(reverse("pro_regulatory_profile", args=[self.asset_a.id]))
        self.assertNotContains(page, "data-pro-pci-fields")
        self.assertNotContains(page, "PCI DSS Scope")
        self.assertNotIn("pci_scope", page.context["form"].fields)
        card = self.client.get(reverse("view_product", args=[self.asset_a.id]))
        self.assertContains(card, 'data-field="cra_product_class"')
        self.assertNotContains(card, 'data-field="pci_scope"')
        self.client.post(reverse("pro_regulatory_profile", args=[self.asset_a.id]),
                         {"cra_product_class": CraProductClass.DEFAULT, "pci_scope": PciScope.OUT_OF_SCOPE})
        api = APIClient()
        api.force_authenticate(self.admin)
        profile = RegulatoryProfile.objects.get(product=self.asset_a)
        body = api.get(f"/api/v2/regulatory_profiles/{profile.id}/").json()
        self.assertFalse(PCI_FIELDS & set(body), body)
        self.assertEqual(200, api.patch(f"/api/v2/regulatory_profiles/{profile.id}/",
                                        {"pci_scope": PciScope.OUT_OF_SCOPE}, format="json").status_code)
        profile.refresh_from_db()
        self.assertEqual((PciScope.CDE, CraProductClass.DEFAULT), (profile.pci_scope, profile.cra_product_class))
        self.assertTrue(TargetedRiskAnalysis.objects.filter(id=tra.id).exists())
        self.assertTrue(PciAsvScan.objects.filter(id=scan.id).exists())
        # Both off: no profile page, the API refuses.
        switches(pci_on=False, profiles_on=False)
        self.assertEqual(404, self.client.get(reverse("pro_regulatory_profile", args=[self.asset_a.id])).status_code)
        response = api.get("/api/v2/regulatory_profiles/")
        self.assertEqual((403, PROFILES_DISABLED), (response.status_code, response.json()["detail"]))
        # On: the nav items appear (every signed-in user), and the pages open.
        switches()
        self.assertTrue(nav_keys(self.admin) >= NAV_KEYS)
        self.assertTrue(nav_keys(self.outsider) >= NAV_KEYS)
        for url in urls["get"]:
            self.assertEqual(200, self.client.get(url).status_code, url)

    def test_pci_alone_shows_only_pci_fields(self):
        switches(pci_on=True, profiles_on=False)
        self.assertFalse(queries.profiles_enabled())  # Scan Cadence and SLA Locked keep their fallback
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_regulatory_profile", args=[self.asset_a.id]))
        self.assertEqual(200, page.status_code)
        self.assertEqual(set(regulatory.PCI_FIELDS), set(page.context["form"].fields))
        self.assertContains(page, "data-pro-pci-fields")
        self.assertNotContains(page, "CRA Product Class")
        card = self.client.get(reverse("view_product", args=[self.asset_a.id]))
        self.assertContains(card, 'data-field="pci_scope"')
        self.assertNotContains(card, 'data-field="cra_product_class"')
        api = APIClient()
        api.force_authenticate(self.member)
        body = api.get("/api/v2/regulatory_profiles/", {"product": self.asset_a.id}).json()["results"][0]
        self.assertTrue(set(body) >= PCI_FIELDS)
        self.assertNotIn("cra_product_class", body)
        self.assertEqual("cde", body["pci_scope"])

    def test_settings_superuser_only(self):
        url = reverse("pro_regulatory_settings")
        self.client.force_login(self.member)
        assert_denied(self, self.client.post(url, {"pci_dss_enabled": "on"}))
        self.assertFalse(queries.pci_enabled())
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.post(url, {"pci_dss_enabled": "on"}), url)
        self.assertEqual((True, False), (queries.pci_enabled(), queries.profiles_enabled()))
        self.assertContains(self.client.get(url), "data-pro-pci-settings")
        self.client.post(url, {"regulatory_profiles_enabled": "on"})
        self.assertEqual((False, True), (queries.pci_enabled(), queries.profiles_enabled()))


class PciProfileTest(PciWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_scope_change_clears_the_confirmation(self):
        switches()
        url = reverse("pro_regulatory_profile_confirm_scope", args=[self.asset_a.id])
        self.client.force_login(self.member)
        self.assertEqual(405, self.client.get(url).status_code)
        self.assertRedirects(self.client.post(url), reverse("pro_regulatory_profile", args=[self.asset_a.id]))
        profile = RegulatoryProfile.objects.get(product=self.asset_a)
        self.assertEqual(self.member.id, profile.pci_scope_confirmed_by_id)
        confirmed = profile.pci_scope_confirmed_at
        self.assertIsNotNone(confirmed)
        self.assertEqual(confirmed.replace(year=confirmed.year + 1), regulatory.scope_confirmation_due(profile))
        # Saving the same scope keeps the confirmation; another scope or component kind clears it.
        regulatory.save_profile(self.asset_a, {"pci_scope": PciScope.CDE, "pci_assessment_anchor": date(2026, 4, 1)},
                                self.member)
        profile.refresh_from_db()
        self.assertEqual(confirmed, profile.pci_scope_confirmed_at)
        regulatory.save_profile(self.asset_a, {"pci_component_kind": PciComponentKind.SERVER}, self.member)
        profile.refresh_from_db()
        self.assertEqual((None, None), (profile.pci_scope_confirmed_at, profile.pci_scope_confirmed_by_id))
        # Hidden asset: 404; out-of-reach writes change nothing.
        self.assertEqual(404, self.client.post(reverse("pro_regulatory_profile_confirm_scope",
                                                       args=[self.asset_b.id])).status_code)
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.post(url).status_code)
        profile.refresh_from_db()
        self.assertIsNone(profile.pci_scope_confirmed_at)

    def test_effective_values(self):
        profile = RegulatoryProfile.objects.get(product=self.asset_a)
        self.assertFalse(profile.effective_public_facing_web_app)
        Product.objects.filter(id=self.asset_a.id).update(internet_accessible=True)
        profile = RegulatoryProfile.objects.select_related("product").get(product=self.asset_a)
        self.assertTrue(profile.effective_public_facing_web_app)
        profile.pci_public_facing_web_app = False
        self.assertFalse(profile.effective_public_facing_web_app)
        self.assertEqual(date(2026, 1, 1), pci.effective_anchor(profile, date(2026, 11, 22)))
        profile.pci_assessment_anchor = date(2020, 7, 1)
        self.assertEqual(date(2026, 7, 1), pci.effective_anchor(profile, date(2026, 11, 22)))
        self.assertEqual(date(2025, 7, 1), pci.effective_anchor(profile, date(2026, 6, 30)))

    def test_form_saves_pci_fields_through_the_page(self):
        switches()
        self.client.force_login(self.member)
        response = self.client.post(reverse("pro_regulatory_profile", args=[self.asset_a.id]), {
            "pci_scope": PciScope.CONNECTED, "pci_component_kind": PciComponentKind.APPLICATION,
            "pci_public_facing_web_app": "true", "pci_assessment_anchor": "2026-04-01"})
        self.assertRedirects(response, reverse("pro_regulatory_profile", args=[self.asset_a.id]))
        profile = RegulatoryProfile.objects.get(product=self.asset_a)
        self.assertEqual((PciScope.CONNECTED, PciComponentKind.APPLICATION, True, date(2026, 4, 1)),
                         (profile.pci_scope, profile.pci_component_kind, profile.pci_public_facing_web_app,
                          profile.pci_assessment_anchor))


class TraTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, PciWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def tra(self, **values):
        values = {"title": "Patch windows", "assets_and_threats": "Card systems; known exploits",
                  "likelihood_and_impact": "Internet exposure", "decision": "Critical within 30 days", **values}
        return TargetedRiskAnalysis.objects.create(**values)

    def test_review_due_arithmetic(self):
        tra = self.tra(approved_at=at(2025, 2, 28))
        self.assertEqual(date(2026, 2, 28), pci.review_due(tra, UTC_TZ))
        self.assertEqual(TraStatus.APPROVED, pci.tra_status(tra, at(2026, 2, 28, 23), UTC_TZ))
        self.assertEqual(TraStatus.REVIEW_OVERDUE, pci.tra_status(tra, at(2026, 3, 1, 0), UTC_TZ))
        # A leap day's review falls on the last day of February.
        self.assertEqual(date(2025, 2, 28), pci.review_due(self.tra(approved_at=at(2024, 2, 29)), UTC_TZ))
        # The approval day is the instance time zone's day: 23:30 UTC on 31 March is 1 April in Auckland.
        late = self.tra(approved_at=datetime(2025, 3, 31, 23, 30, tzinfo=UTC))
        self.assertEqual(date(2026, 3, 31), pci.review_due(late, UTC_TZ))
        auckland = ZoneInfo("Pacific/Auckland")
        self.assertEqual(date(2026, 4, 1), pci.review_due(late, auckland))
        with override_settings(TIME_ZONE="Pacific/Auckland"):
            self.assertEqual(date(2026, 4, 1), pci.review_due(late))
        self.assertEqual(TraStatus.DRAFT, pci.tra_status(self.tra(), at(2026, 1, 1)))
        self.assertEqual(TraStatus.RETIRED, pci.tra_status(self.tra(retired=True, approved_at=at(2020, 1, 1)),
                                                           at(2026, 1, 1)))

    def test_editing_an_approved_analysis_makes_it_a_draft(self):
        tra = pci.approve_tra(self.tra(), self.admin, at(2026, 1, 10))
        self.assertEqual((at(2026, 1, 10), self.admin.id), (tra.approved_at, tra.approved_by_id))
        tra = pci.save_tra(tra, {"owner": self.member, "retired": False}, self.admin)
        self.assertEqual(at(2026, 1, 10), tra.approved_at)  # the owner is not part of the analysis
        tra = pci.save_tra(tra, {"decision": "Critical within 14 days"}, self.admin)
        self.assertEqual((None, None, TraStatus.DRAFT), (tra.approved_at, tra.approved_by_id, pci.tra_status(tra)))
        retired = pci.save_tra(tra, {"retired": True}, self.admin)
        with self.assertRaisesMessage(Exception, "retired"):
            pci.approve_tra(retired, self.admin)

    def test_pages_and_permissions_rbac_off(self):
        switches()
        tra = self.tra(title="Visible TRA")
        self.client.force_login(self.member)  # an asset member, not a global maintainer
        page = self.client.get(reverse("pro_targeted_risk_analyses"))
        self.assertContains(page, "Visible TRA")
        self.assertNotContains(page, "data-pro-tra-new")
        self.assertEqual(200, self.client.get(reverse("pro_targeted_risk_analysis", args=[tra.id])).status_code)
        for url in (reverse("pro_targeted_risk_analysis_add"), reverse("pro_targeted_risk_analysis_edit", args=[tra.id])):
            assert_denied(self, self.client.get(url))
        for url in (reverse("pro_targeted_risk_analysis_approve", args=[tra.id]),
                    reverse("pro_targeted_risk_analysis_delete", args=[tra.id])):
            assert_denied(self, self.client.post(url))
        tra.refresh_from_db()
        self.assertIsNone(tra.approved_at)
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_targeted_risk_analysis_add"), {
            "requirement": "11.3.1.1", "title": "Lower-ranked findings", "assets_and_threats": "a",
            "likelihood_and_impact": "l", "decision": "d", "owner": self.member.id})
        created = TargetedRiskAnalysis.objects.get(title="Lower-ranked findings")
        self.assertRedirects(response, reverse("pro_targeted_risk_analysis", args=[created.id]))
        self.assertEqual((self.admin.id, self.member.id), (created.created_by_id, created.owner_id))
        bad = self.client.post(reverse("pro_targeted_risk_analysis_edit", args=[created.id]), {
            "requirement": "six", "title": "x", "assets_and_threats": "a", "likelihood_and_impact": "l",
            "decision": "d"})
        self.assertIn("requirement", bad.context["form"].errors)
        self.client.post(reverse("pro_targeted_risk_analysis_approve", args=[created.id]))
        created.refresh_from_db()
        self.assertEqual(self.admin.id, created.approved_by_id)
        listing = self.client.get(reverse("pro_targeted_risk_analyses"))
        row = next(row for row in listing.context["rows"] if row["tra"].id == created.id)
        self.assertEqual(TraStatus.APPROVED, row["status"])
        self.assertEqual(pci.review_due(created), row["review_due"])
        self.assertEqual(405, self.client.get(reverse("pro_targeted_risk_analysis_delete", args=[created.id])).status_code)
        self.assertRedirects(self.client.post(reverse("pro_targeted_risk_analysis_delete", args=[created.id])),
                             reverse("pro_targeted_risk_analyses"))
        self.assertFalse(TargetedRiskAnalysis.objects.filter(id=created.id).exists())

    def test_get_pages_write_nothing(self):
        switches()
        tra = self.tra()
        PciAsvScan.objects.create(product=self.asset_a, completed_on=date(2026, 2, 1), vendor="V")
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        for url in (reverse("pro_targeted_risk_analysis_approve", args=[tra.id]),
                    reverse("pro_targeted_risk_analysis_delete", args=[tra.id])):
            self.assertEqual(403, strict.post(url).status_code)
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            for url in (reverse("pro_targeted_risk_analyses"), reverse("pro_targeted_risk_analysis", args=[tra.id]),
                        reverse("pro_targeted_risk_analysis_edit", args=[tra.id]),
                        reverse("pro_pci_scan_evidence") + f"?asset={self.asset_a.id}",
                        reverse("pro_pci_scan_evidence_workbook") + f"?asset={self.asset_a.id}",
                        reverse("pro_pci_asv_scan_add", args=[self.asset_a.id])):
                self.assertEqual(200, self.client.get(url).status_code, url)
        writes = [q["sql"][:120] for q in ctx.captured_queries
                  if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        tra.refresh_from_db()
        self.assertIsNone(tra.approved_at)


@override_settings(PRO_RBAC_ENABLED=True)
class PciUnderRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: global maintainers write analyses, asset Maintainers record ASV scans, Readers only read."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("pcirbac")
        switches()
        regulatory.save_profile(cls.a1, {"pci_scope": PciScope.CDE}, cls.admin)

    def test_analyses_need_a_global_edit_role(self):
        tra = TargetedRiskAnalysis.objects.create(title="RBAC TRA", assets_and_threats="a", likelihood_and_impact="l",
                                                  decision="d")
        approve = reverse("pro_targeted_risk_analysis_approve", args=[tra.id])
        for user in (self.direct["Maintainer"], self.direct["Owner"], self.global_reader, self.outsider):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                self.assertEqual(200, self.client.get(reverse("pro_targeted_risk_analyses")).status_code)
                assert_denied(self, self.client.post(approve))
        tra.refresh_from_db()
        self.assertIsNone(tra.approved_at)
        for user in (self.global_owner, self.global_group_maintainer):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                self.assertRedirects(self.client.post(approve), reverse("pro_targeted_risk_analysis", args=[tra.id]))
                tra.refresh_from_db()
                self.assertEqual(user.id, tra.approved_by_id)

    def test_asv_scans_need_asset_edit_and_evidence_needs_view(self):
        page = reverse("pro_pci_scan_evidence") + f"?asset={self.a1.id}"
        add = reverse("pro_pci_asv_scan_add", args=[self.a1.id])
        data = {"completed_on": "2026-02-01", "vendor": "ASV Co", "passing": "on"}
        for user in (self.direct["Reader"], self.direct["Writer"]):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.get(page)
                self.assertEqual(200, response.status_code)
                self.assertFalse(response.context["can_edit"])
                assert_denied(self, self.client.post(add, data))
        self.assertFalse(PciAsvScan.objects.exists())
        self.client.force_login(self.direct["Maintainer"])
        self.client.post(add, data)
        scan = PciAsvScan.objects.get()
        self.assertEqual((self.direct["Maintainer"].id, True), (scan.created_by_id, scan.passing))
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(page).status_code)
        self.assertEqual(404, self.client.post(reverse("pro_pci_asv_scan_delete", args=[scan.id])).status_code)
        self.assertEqual([], self.client.get(reverse("pro_pci_scan_evidence")).context["options"])
        self.assertTrue(PciAsvScan.objects.filter(id=scan.id).exists())


class EvidenceTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, PciWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def evidence(self, now, year=2026, product=None, tz=UTC_TZ, user=None):
        return pci.quarterly_evidence(user or self.member, product or self.asset_a, year, now, tz)

    def test_quarter_boundaries_and_time_zone(self):
        anchor = date(2025, 1, 31)
        bounds = [(q.start, q.end) for q in pci.quarters(anchor, 2026, at(2026, 6, 1), UTC_TZ)]
        self.assertEqual([(date(2026, 1, 31), date(2026, 4, 29)), (date(2026, 4, 30), date(2026, 7, 30)),
                          (date(2026, 7, 31), date(2026, 10, 30)), (date(2026, 10, 31), date(2027, 1, 30))], bounds)
        states = [(q.state, q.days_remaining) for q in pci.quarters(anchor, 2026, at(2026, 6, 1), UTC_TZ)]
        self.assertEqual([("past", 0), ("current", 60), ("future", 0), ("future", 0)], states)
        self.assertEqual(2025, pci.current_year(anchor, date(2026, 1, 30)))
        self.assertEqual(2026, pci.current_year(anchor, date(2026, 1, 31)))
        # Midnight in the instance time zone: 12:30 UTC on 29 April is already 30 April in Auckland (UTC+12).
        auckland = ZoneInfo("Pacific/Auckland")
        regulatory.save_profile(self.asset_a, {"pci_assessment_anchor": anchor}, self.admin)
        self.imported(self.asset_a, datetime(2026, 4, 29, 12, 30, tzinfo=UTC))
        now = at(2026, 11, 22)
        self.assertEqual([EvidenceStatus.SATISFIED, EvidenceStatus.NOT_SATISFIED],
                         cells(self.evidence(now), "internal_scan")[:2])
        self.assertEqual([EvidenceStatus.NOT_SATISFIED, EvidenceStatus.SATISFIED],
                         cells(self.evidence(now, tz=auckland), "internal_scan")[:2])

    def test_internal_scans_and_high_critical_open_at_quarter_end(self):
        now = at(2026, 5, 15)  # Q2 current
        self.imported(self.asset_a, at(2026, 2, 3), kind="reimport")
        self.imported(self.asset_b, at(2026, 2, 3))  # another asset's import never counts
        self.finding(self.asset_a, date(2026, 3, 1), severity="High")  # open at the end of Q1
        self.finding(self.asset_a, date(2026, 2, 1), mitigated=at(2026, 4, 2))  # fixed after Q1 ended: open then
        self.finding(self.asset_a, date(2026, 2, 1), mitigated=at(2026, 3, 30))  # fixed in Q1
        self.finding(self.asset_a, date(2026, 4, 5), severity="High", mitigated=at(2026, 4, 20))  # Q2, fixed
        self.finding(self.asset_a, date(2026, 2, 1), severity="Medium")  # not high or critical
        self.finding(self.asset_a, date(2026, 2, 1), false_p=True)  # excluded
        self.finding(self.asset_a, date(2026, 2, 1), duplicate=True)  # excluded
        self.finding(self.asset_b, date(2026, 2, 1))  # another asset
        evidence = self.evidence(now)
        self.assertEqual([EvidenceStatus.SATISFIED, EvidenceStatus.IN_PROGRESS, EvidenceStatus.NOT_YET,
                          EvidenceStatus.NOT_YET], cells(evidence, "internal_scan"))
        self.assertEqual([EvidenceStatus.NOT_SATISFIED, EvidenceStatus.ATTENTION, EvidenceStatus.NOT_YET,
                          EvidenceStatus.NOT_YET], cells(evidence, "high_critical_open"))
        self.assertIn("2 high or critical finding(s) were still open at the end of the quarter",
                      summaries(evidence, "high_critical_open")[0])
        self.assertIn("1 high or critical finding(s) open now", summaries(evidence, "high_critical_open")[1])
        # A risk-accepted (inactive, not mitigated) finding is still open: acceptance does not resolve it.
        Finding.objects.filter(severity="High", date=date(2026, 3, 1)).update(active=False, risk_accepted=True)
        self.assertIn("2 high or critical", summaries(self.evidence(now), "high_critical_open")[0])

    def test_rescan_after_fix(self):
        now = at(2026, 11, 22)
        self.finding(self.asset_a, date(2026, 1, 5), mitigated=at(2026, 2, 10, 9))
        self.finding(self.asset_a, date(2026, 4, 5), severity="High", mitigated=at(2026, 5, 10, 9))
        self.imported(self.asset_a, at(2026, 2, 10, 8))  # same day, earlier hour: confirms the fix of that day
        self.assertEqual([EvidenceStatus.SATISFIED, EvidenceStatus.ATTENTION, EvidenceStatus.NOT_APPLICABLE,
                          EvidenceStatus.NOT_APPLICABLE], cells(self.evidence(now), "rescan_after_fix"))
        self.imported(self.asset_a, at(2026, 5, 9, 23))  # the day before: confirms nothing
        self.imported(self.asset_b, at(2026, 6, 1))  # another asset's import confirms nothing
        self.assertEqual(EvidenceStatus.ATTENTION, cells(self.evidence(now), "rescan_after_fix")[1])
        self.imported(self.asset_a, at(2026, 8, 1))  # a later scan, even next quarter, confirms it
        self.assertEqual(EvidenceStatus.SATISFIED, cells(self.evidence(now), "rescan_after_fix")[1])

    def test_critical_one_month_clock(self):
        now = at(2026, 5, 10)
        self.finding(self.asset_a, date(2026, 1, 31), mitigated=at(2026, 2, 28, 22))  # due 28 Feb: on time
        self.assertEqual(EvidenceStatus.SATISFIED, cells(self.evidence(now), "critical_one_month")[0])
        late = self.finding(self.asset_a, date(2026, 1, 31), mitigated=at(2026, 3, 1, 1))  # one day late
        self.assertEqual(EvidenceStatus.NOT_SATISFIED, cells(self.evidence(now), "critical_one_month")[0])
        self.assertIn("1 of 2", summaries(self.evidence(now), "critical_one_month")[0])
        late.delete()
        self.finding(self.asset_a, date(2026, 3, 31))  # open, due 30 April: overdue on 10 May
        self.assertEqual(EvidenceStatus.NOT_SATISFIED, cells(self.evidence(now), "critical_one_month")[0])
        Finding.objects.filter(date=date(2026, 3, 31)).delete()
        self.finding(self.asset_a, date(2026, 4, 20))  # open, due 20 May
        self.assertEqual([EvidenceStatus.SATISFIED, EvidenceStatus.IN_PROGRESS],
                         cells(self.evidence(now), "critical_one_month")[:2])
        self.assertEqual(EvidenceStatus.NOT_APPLICABLE, cells(self.evidence(at(2026, 11, 1)), "critical_one_month")[2])
        rows, total = pci.critical_clock(self.member, self.asset_a, now, UTC_TZ)
        self.assertEqual(1, total)
        self.assertEqual((date(2026, 5, 20), 10), (rows[0]["due"], rows[0]["days_left"]))
        # A one-month window from 31 January ends on the last day of February, in SQL as in Python.
        self.finding(self.asset_a, date(2026, 1, 31), title="Leap check")
        rows, _total = pci.critical_clock(self.member, self.asset_a, now, UTC_TZ)
        self.assertEqual((date(2026, 2, 28), -71), (rows[0]["due"], rows[0]["days_left"]))

    def test_asv_scans_per_quarter(self):
        now = at(2026, 5, 10)
        PciAsvScan.objects.create(product=self.asset_a, completed_on=date(2026, 3, 31), vendor="V", passing=False)
        self.assertEqual([EvidenceStatus.NOT_SATISFIED, EvidenceStatus.IN_PROGRESS],
                         cells(self.evidence(now), "asv_scan")[:2])
        PciAsvScan.objects.create(product=self.asset_a, completed_on=date(2026, 3, 1), vendor="V", passing=True)
        PciAsvScan.objects.create(product=self.asset_a, completed_on=date(2026, 4, 2), vendor="V", passing=False)
        PciAsvScan.objects.create(product=self.asset_b, completed_on=date(2026, 4, 2), vendor="V", passing=True)
        self.assertEqual([EvidenceStatus.SATISFIED, EvidenceStatus.ATTENTION],
                         cells(self.evidence(now), "asv_scan")[:2])

    def test_asv_pages(self):
        switches()
        self.client.force_login(self.member)
        add = reverse("pro_pci_asv_scan_add", args=[self.asset_a.id])
        back = reverse("pro_pci_scan_evidence") + f"?asset={self.asset_a.id}"
        future = (timezone.now() + timedelta(days=3)).date().isoformat()
        refused = self.client.post(add, {"completed_on": future, "vendor": "V"})
        self.assertEqual((200, 0), (refused.status_code, PciAsvScan.objects.count()))
        self.assertIn("completed_on", refused.context["form"].errors)
        self.assertRedirects(self.client.post(add, {"completed_on": "2026-02-01", "vendor": "ASV Co", "passing": "on",
                                                    "reference": "RPT-1"}), back)
        scan = PciAsvScan.objects.get()
        self.assertEqual((self.asset_a.id, True, "RPT-1", self.member.id),
                         (scan.product_id, scan.passing, scan.reference, scan.created_by_id))
        self.client.post(reverse("pro_pci_asv_scan_edit", args=[scan.id]), {"completed_on": "2026-02-01",
                                                                           "vendor": "ASV Co"})
        scan.refresh_from_db()
        self.assertFalse(scan.passing)
        # Hidden and out-of-scope assets are a 404.
        for product in (self.asset_b, self.asset_c):
            self.assertEqual(404, self.client.get(reverse("pro_pci_asv_scan_add", args=[product.id])).status_code)
            self.assertEqual(404, self.client.get(reverse("pro_pci_scan_evidence") + f"?asset={product.id}")
                             .status_code)
        hidden = PciAsvScan.objects.create(product=self.asset_b, completed_on=date(2026, 2, 1), vendor="H")
        self.assertEqual(404, self.client.post(reverse("pro_pci_asv_scan_delete", args=[hidden.id])).status_code)
        self.assertRedirects(self.client.post(reverse("pro_pci_asv_scan_delete", args=[scan.id])), back)
        self.assertEqual([hidden.id], list(PciAsvScan.objects.values_list("id", flat=True)))

    def test_page_lists_only_visible_in_scope_assets(self):
        switches()
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_pci_scan_evidence"))
        self.assertEqual([self.asset_a.id], [option.id for option in page.context["options"]])
        self.assertNotContains(page, "PCI Hidden Asset B")
        self.assertNotContains(page, "PCI Out Of Scope C")
        page = self.client.get(reverse("pro_pci_scan_evidence") + f"?asset={self.asset_a.id}&year=1999")
        self.assertEqual(page.context["years"][0], page.context["year"])  # an unknown year falls back to the current
        self.assertEqual(5, len(page.context["years"]))

    def test_workbook_never_includes_hidden_assets_or_findings(self):
        switches()
        self.finding(self.asset_a, date(2026, 1, 5), title="Visible critical on A")
        self.finding(self.asset_b, date(2026, 1, 5), title="Hidden critical on B")
        self.finding(self.asset_c, date(2026, 1, 5), title="Out of scope critical on C")
        self.imported(self.asset_a, at(2026, 1, 6))
        self.imported(self.asset_b, at(2026, 1, 6))
        PciAsvScan.objects.create(product=self.asset_b, completed_on=date(2026, 2, 1), vendor="Hidden ASV Vendor")
        self.client.force_login(self.member)
        url = reverse("pro_pci_scan_evidence_workbook")
        for product in (self.asset_b, self.asset_c):
            self.assertEqual(404, self.client.get(url + f"?asset={product.id}&year=2026").status_code)
        response = self.client.get(url + f"?asset={self.asset_a.id}&year=2026")
        self.assertEqual(200, response.status_code)
        self.assertIn("pci-scan-evidence-pci-asset-a-2026.xlsx", response["Content-Disposition"])
        book = load_workbook(io.BytesIO(response.content))
        self.assertEqual(["Summary", "Quarterly", "Internal Scans", "Open High and Critical", "ASV Scans",
                          "Critical Clock"], book.sheetnames)
        text = "\n".join(str(value) for sheet in book for row in sheet.iter_rows(values_only=True) for value in row
                         if value is not None)
        # Finding titles are title-cased on save, so compare without case.
        self.assertIn("visible critical on a", text.lower())
        for hidden in ("hidden critical on b", "out of scope critical on c", "hidden asv vendor", "pci hidden asset b"):
            self.assertNotIn(hidden, text.lower())
        self.assertEqual(1, book["Internal Scans"].max_row - 1)
        self.assertNotRegex(text, CLAIM)
        page = self.client.get(reverse("pro_pci_scan_evidence") + f"?asset={self.asset_a.id}")
        # The page's own content, from the asset picker to its closing dialog (the shared nav and command palette list
        # "Certificates" under Attack Surface).
        content = page.content.decode().split("data-pro-pci-select", 1)[1].split("data-pro-confirm-box", 1)[0]
        self.assertIn("data-pro-pci-clock", content)
        self.assertNotRegex(content, CLAIM)

    def test_query_count_does_not_grow_with_rows(self):
        switches()
        self.client.force_login(self.member)
        url = reverse("pro_pci_scan_evidence") + f"?asset={self.asset_a.id}&year=2026"
        workbook = reverse("pro_pci_scan_evidence_workbook") + f"?asset={self.asset_a.id}&year=2026"

        def count(target):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(target).status_code)
            return len(ctx.captured_queries)

        self.finding(self.asset_a, date(2026, 1, 5))
        self.imported(self.asset_a, at(2026, 1, 6))
        PciAsvScan.objects.create(product=self.asset_a, completed_on=date(2026, 2, 1), vendor="V", created_by=self.admin)
        one, one_book = count(url), count(workbook)
        for index in range(12):
            self.finding(self.asset_a, date(2026, 1 + index % 9, 5), severity=("Critical", "High")[index % 2],
                         mitigated=at(2026, 2 + index % 8, 1) if index % 3 else None)
            self.imported(self.asset_a, at(2026, 1 + index % 10, 7), kind=("import", "reimport")[index % 2])
            PciAsvScan.objects.create(product=self.asset_a, completed_on=date(2026, 1 + index % 10, 2), vendor="V",
                                      created_by=self.admin)
        self.assertEqual(one, count(url))
        self.assertEqual(one_book, count(workbook))
