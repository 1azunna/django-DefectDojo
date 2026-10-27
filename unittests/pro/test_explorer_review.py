"""Review regressions for the explorer pages: identifiers that contain a slash, and the root cause fixed version."""
from django.urls import reverse

from dojo.pro.explorer import rootcauses
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_explorer_vulnerabilities import ExplorerWorldMixin

SLASHED = "VENDOR/2099-0001"
SLASHED_CVE = "CVE-2099/0009"


class SlashedIdentifierTest(ExplorerWorldMixin, DojoTestCase):

    """Vulnerability ids are free text (scanners and the finding edit form accept any string)."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.f1 = cls.make_finding(cls.test_a, "High", title="slashed 1", component_name="libbar", component_version="1.0")
        cls.f2 = cls.make_finding(cls.test_a, "Low", title="slashed 2", component_name="libbar", component_version="1.0")
        cls.link(cls.f1, SLASHED, SLASHED_CVE)
        cls.link(cls.f2, SLASHED_CVE)

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def test_list_detail_and_panels_render_an_id_with_a_slash(self):
        response = self.client.get(reverse("pro_vulnerability_explorer"))
        self.assertEqual(200, response.status_code)
        detail_url = reverse("pro_vulnerability_detail", args=[SLASHED])
        self.assertContains(response, f'href="{detail_url}"')
        detail = self.client.get(detail_url)
        self.assertEqual(200, detail.status_code)
        self.assertEqual(SLASHED, detail.context["vulnerability"].vulnerability_id)
        panel = self.client.get(reverse("pro_vulnerability_panel", args=[SLASHED, "assets"]))
        self.assertEqual(200, panel.status_code)
        self.assertContains(panel, "Pro Asset A")
        # Pro's optional trailing slash still resolves.
        self.assertEqual(200, self.client.get(reverse("pro_vulnerability_detail", args=["CVE-2099/0009"]) + "/").status_code)

    def test_root_cause_drawer_links_a_cve_with_a_slash(self):
        response = self.client.get(reverse("pro_root_cause_detail"), {"key": "component:libbar@1.0"})
        self.assertEqual(200, response.status_code)
        self.assertContains(response, reverse("pro_vulnerability_detail", args=[SLASHED_CVE]))

    def test_unknown_id_with_a_slash_is_not_found(self):
        self.assertEqual(404, self.client.get(reverse("pro_vulnerability_detail", args=["NOPE/1"])).status_code)
        self.assertEqual(404, self.client.get(reverse("pro_vulnerability_panel", args=["NOPE/1", "assets"])).status_code)


class FixedVersionTest(ExplorerWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        for title, fix in (("fix 9", "4.17.9"), ("fix 21", "4.17.21"), ("fix none", "")):
            cls.make_finding(cls.test_a, "High", title=title, component_name="lodash", component_version="4.17.0",
                             fix_version=fix)
        cls.f_cve_a = cls.make_finding(cls.test_a, "Medium", title="cve a", fix_version="10.1.0")
        cls.f_cve_b = cls.make_finding(cls.test_a, "Medium", title="cve b", fix_version="9.0.1")
        cls.link(cls.f_cve_a, "CVE-2099-0777")
        cls.link(cls.f_cve_b, "CVE-2099-0777")

    def test_fixed_version_is_the_highest_version_not_the_highest_string(self):
        rows, _order = rootcauses.root_causes(self.admin)
        by_key = {row["identity_key"]: row for row in rows}
        self.assertEqual("4.17.21", by_key["component:lodash@4.17.0"]["fixed_version"])
        self.assertEqual("10.1.0", by_key["cve:CVE-2099-0777"]["fixed_version"])
        cause = rootcauses.root_cause(self.admin, "component:lodash@4.17.0")
        self.assertEqual("4.17.21", cause["fixed_version"])

    def test_sorting_by_fixed_version_follows_version_order(self):
        rows, _order = rootcauses.root_causes(self.admin, order="-fixed_version")
        versions = [row["fixed_version"] for row in rows if row["fixed_version"]]
        self.assertEqual(["10.1.0", "4.17.21"], versions)
