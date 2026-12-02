"""Adversarial review of Insights and My Work: links, query cost and scoping."""
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Risk_Acceptance
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_insights_queries import InsightsWorldMixin


class InsightsReviewTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()

    def test_org_rows_only_link_to_organizations_the_user_can_open(self):
        # The reader may view asset A but is not a member of its organization: OSS answers 403 on that page.
        self.client.force_login(self.reader)
        self.assertIn(self.client.get(reverse("view_product_type", args=[self.prod_type.id])).status_code, (400, 403))
        response = self.client.get(reverse("pro_insights_executive"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "Pro PT")
        self.assertNotContains(response, reverse("view_product_type", args=[self.prod_type.id]) + '"')
        self.assertContains(response, reverse("view_product", args=[self.asset_a.id]) + '"')

        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_insights_executive"))
        self.assertContains(response, reverse("view_product_type", args=[self.prod_type.id]) + '"')

    def _count(self, url):
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual(200, self.client.get(url).status_code)
        return len(ctx.captured_queries)

    def test_my_work_query_count_does_not_grow(self):
        self.client.force_login(self.reader)
        review = reverse("pro_my_work") + "?tab=review"
        team = reverse("pro_my_work") + "?tab=team"
        risk = reverse("pro_my_work") + "?tab=risk"
        self.asset_a.product_manager = self.reader
        self.asset_a.save()

        def add(n):
            for _ in range(n):
                finding = self.make_finding(self.test_a, "High", cves=("CVE-2024-0001",))
                Finding.objects.filter(pk=finding.pk).update(under_review=True, review_requested_by=self.admin,
                                                             sla_expiration_date=timezone.localdate())
                finding.reviewers.add(self.reader)
                finding.tags.add("t1")
                ra = Risk_Acceptance.objects.create(name="RA", owner=self.reader)
                ra.accepted_findings.add(finding)
                self.test_a.engagement.risk_acceptance.add(ra)

        add(2)
        before = [self._count(url) for url in (review, team, risk)]
        add(6)
        after = [self._count(url) for url in (review, team, risk)]
        self.assertEqual(before, after)

    def test_page_query_counts_do_not_grow_with_assets(self):
        from dojo.models import Product, Product_Type  # noqa: PLC0415 -- only this test needs them

        self.client.force_login(self.admin)
        pages = [reverse(name) + "?date_range=90" for name in (
            "pro_insights_executive", "pro_insights_program", "pro_insights_remediation", "pro_insights_tool")]
        before = [self._count(url) for url in pages]
        for i in range(4):
            org = Product_Type.objects.create(name=f"Review Org {i}")
            asset = Product.objects.create(name=f"Review Asset {i}", prod_type=org, description="r")
            test = self.make_test(asset)
            self.make_finding(test, "High")
            self.make_finding(test, "Low")
        after = [self._count(url) for url in pages]
        self.assertEqual(before, after)


class DrillLinkReviewTest(InsightsWorldMixin, DojoTestCase):

    """
    A drill-down link must open a finding list holding exactly the findings the number counted, also for a
    user who may view assets but is not a member of their organization (the OSS finding list then rejects the
    organization filter and silently lists every finding the user can see).
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()
        cls.asset_c.authorized_users.add(cls.reader)  # reader: assets A (Pro PT) and C (Insights Org 2)

    def listed(self, url):
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        return response.context["findings"].paginator.count

    def test_organization_links_match_their_counts(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_insights_executive"))
        rows = {row["dpt"]: row for row in response.context["summary"]["product_type_summary"]}
        self.assertEqual(2, rows["Pro PT"]["t"])
        self.assertEqual(2, self.listed(rows["Pro PT"]["links"]["t"]))
        self.assertEqual(1, rows["Insights Org 2"]["t"])
        self.assertEqual(1, self.listed(rows["Insights Org 2"]["links"]["t"]))

        filtered = self.client.get(reverse("pro_insights_remediation"), {"product_types": self.prod_type.id})
        self.assertEqual(200, filtered.status_code)
        self.assertEqual(2, filtered.context["summary"]["open_count"])
        self.assertEqual(2, self.listed(filtered.context["open_findings_url"]))

    def test_member_keeps_the_organization_filter(self):
        self.prod_type.authorized_users.add(self.reader)
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_insights_executive"))
        rows = {row["dpt"]: row for row in response.context["summary"]["product_type_summary"]}
        self.assertIn(f"test__engagement__product__prod_type={self.prod_type.id}", rows["Pro PT"]["links"]["t"])
        self.assertEqual(3, self.listed(rows["Pro PT"]["links"]["t"]))  # A's two and B's active High
