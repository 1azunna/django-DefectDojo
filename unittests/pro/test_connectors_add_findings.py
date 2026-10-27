"""Global Add Findings page: OSS import form semantics, auto-create context, permissions, end-to-end import."""
from pathlib import Path
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from dojo.models import Development_Environment, Engagement, Finding, Product, Product_Type, Test, Test_Import
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

ZAP_SAMPLE = Path(__file__).resolve().parent.parent / "scans" / "zap" / "0_zap_sample.xml"


def scan_file():
    return SimpleUploadedFile("0_zap_sample.xml", ZAP_SAMPLE.read_bytes(), content_type="text/xml")


def counts():
    return (Product_Type.objects.count(), Product.objects.count(), Engagement.objects.count(), Test.objects.count(),
            Finding.objects.count())


class AddFindingsTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        Development_Environment.objects.get_or_create(name="Development")

    def post(self, **overrides):
        data = {"scan_type": "ZAP Scan", "organization_name": self.prod_type.name, "asset_name": self.asset_a.name,
                "engagement_name": "Weekly DAST", "environment": "Development", "minimum_severity": "Info",
                "active": "not_specified", "verified": "not_specified", "file": scan_file()}
        data.update(overrides)
        return self.client.post(reverse("pro_add_findings"), {k: v for k, v in data.items() if v is not None})

    def test_page_renders_the_oss_form_without_writes(self):
        self.client.force_login(self.reader)
        before = counts()
        response = self.client.get(reverse("pro_add_findings"))
        self.assertEqual(200, response.status_code)
        for label in ("Import Scan", "Scan File", "Organization Name", "Asset Name", "Engagement Name",
                      "Minimum Severity", "Optional Fields", "Close Old Findings"):
            self.assertContains(response, label)
        scan_types = dict(response.context["form"].fields["scan_type"].choices)
        self.assertIn("ZAP Scan", scan_types)
        self.assertNotIn("SonarQube API Import", scan_types)  # API imports belong to Upstream Connectors
        self.assertEqual(before, counts())

    def test_import_into_new_engagement_end_to_end(self):
        self.client.force_login(self.admin)
        response = self.post(tags="dast,weekly", version="1.2.3", minimum_severity="Low")
        engagement = Engagement.objects.get(product=self.asset_a, name="Weekly DAST")
        test = Test.objects.get(engagement=engagement)
        self.assertRedirects(response, reverse("view_test", args=[test.id]), fetch_redirect_response=False)
        self.assertEqual("ZAP Scan", test.test_type.name)
        self.assertEqual("1.2.3", test.version)
        self.assertEqual({"dast", "weekly"}, {tag.name for tag in test.tags.all()})
        findings = Finding.objects.filter(test=test)
        self.assertGreater(findings.count(), 0)
        self.assertFalse(findings.filter(severity="Info").exists())
        self.assertTrue(Test_Import.objects.filter(test=test, type=Test_Import.IMPORT_TYPE).exists())

    def test_import_creates_organization_and_asset(self):
        self.client.force_login(self.admin)
        self.post(organization_name="New Org", asset_name="New Asset", engagement_name="First")
        asset = Product.objects.get(name="New Asset")
        self.assertEqual("New Org", asset.prod_type.name)
        self.assertTrue(Test.objects.filter(engagement__product=asset, engagement__name="First").exists())

    def test_existing_engagement_is_reused(self):
        self.client.force_login(self.admin)
        self.post(engagement_name=self.test_a.engagement.name)
        self.assertEqual(1, Engagement.objects.filter(product=self.asset_a, name=self.test_a.engagement.name).count())
        self.assertEqual(2, Test.objects.filter(engagement=self.test_a.engagement).count())

    def test_user_without_access_cannot_import_or_create(self):
        before = counts()
        self.client.force_login(self.reader)  # authorized on asset A only, not staff
        response = self.post(asset_name=self.asset_b.name, engagement_name=self.test_b.engagement.name)
        self.assertEqual(200, response.status_code)
        self.assertTrue(response.context["form"].non_field_errors())
        response = self.post(organization_name="Brand New Org", asset_name="Brand New Asset")
        self.assertTrue(response.context["form"].non_field_errors())
        self.assertEqual(before, counts())

    def test_validation_errors_from_the_oss_form(self):
        self.client.force_login(self.admin)
        before = counts()
        response = self.post(file=None)
        self.assertIn("file", response.context["form"].errors)
        response = self.post(scan_date="2999-01-01")
        self.assertIn("scan_date", response.context["form"].errors)
        response = self.post(organization_name="Other Org")  # asset A belongs to another organization
        self.assertTrue(response.context["form"].non_field_errors())
        self.assertEqual(before, counts())

    def test_failed_import_leaves_no_half_created_context(self):
        self.client.force_login(self.admin)
        before = counts()
        with patch("dojo.pro.connectors.imports.import_scan", side_effect=ValueError("broken report")):
            response = self.post(organization_name="Ghost Org", asset_name="Ghost Asset", engagement_name="Ghost")
        self.assertIn("broken report", " ".join(response.context["form"].non_field_errors()))
        self.assertEqual(before, counts())

    def test_name_options_are_authorized(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_add_findings_options"), {"organization": self.prod_type.name})
        self.assertEqual({"assets": [self.asset_a.name]}, response.json())
        response = self.client.get(reverse("pro_add_findings_options"), {"asset": self.asset_b.name})
        self.assertEqual({"engagements": []}, response.json())
        response = self.client.get(reverse("pro_add_findings_options"), {"asset": self.asset_a.name})
        self.assertEqual({"engagements": [self.test_a.engagement.name]}, response.json())

    def test_anonymous_is_redirected(self):
        response = self.client.get(reverse("pro_add_findings"))
        self.assertEqual(302, response.status_code)
