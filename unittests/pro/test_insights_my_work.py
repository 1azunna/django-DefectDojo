"""My Work: each tab's real query, intersected with what the user may see; honest states for Pro-only tabs."""
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Risk_Acceptance
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_insights_queries import InsightsWorldMixin


class MyWorkTest(InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()
        # The reader is asked to review a finding on asset A (visible) and one on asset B (not visible).
        for finding in (cls.a_crit, cls.b_high):
            Finding.objects.filter(pk=finding.pk).update(under_review=True, review_requested_by=cls.admin)
            finding.reviewers.add(cls.reader)
        cls.asset_b.technical_contact = cls.outsider
        cls.asset_b.save()
        cls.reader_ra = Risk_Acceptance.objects.create(name="Reader acceptance", owner=cls.reader,
                                                       expiration_date=timezone.now() - timezone.timedelta(days=1))
        cls.reader_ra.accepted_findings.add(cls.a_high)
        cls.test_a.engagement.risk_acceptance.add(cls.reader_ra)
        hidden = Risk_Acceptance.objects.create(name="Hidden acceptance", owner=cls.reader)
        cls.test_b.engagement.risk_acceptance.add(hidden)

    def ids(self, response):
        return [obj.id for obj in response.context["page"]]

    def test_awaiting_my_review_is_scoped(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_my_work"), {"tab": "review"})
        self.assertEqual(200, response.status_code)
        self.assertEqual([self.a_crit.id], self.ids(response))
        self.assertContains(response, "Findings where you were asked to review, and the review is still open.")

    def test_requested_reviews(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_my_work"), {"tab": "requested"})
        self.assertEqual({self.a_crit.id, self.b_high.id}, set(self.ids(response)))
        self.client.force_login(self.reader)
        self.assertEqual([], self.ids(self.client.get(reverse("pro_my_work"), {"tab": "requested"})))

    def test_team_queue_uses_asset_contacts_and_reports(self):
        self.client.force_login(self.outsider)
        # The outsider is asset B's technical contact but has no access to asset B: nothing leaks.
        self.assertEqual([], self.ids(self.client.get(reverse("pro_my_work"))))
        self.asset_b.authorized_users.add(self.outsider)
        response = self.client.get(reverse("pro_my_work"), {"tab": "team"})
        self.assertEqual([self.b_high.id], self.ids(response))  # the only active finding on asset B
        self.assertContains(response, "this edition has no group ownership")

    def test_assigned_to_me_is_honestly_unavailable(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_my_work"), {"tab": "assigned"})
        self.assertContains(response, "Finding assignment is not available in this edition")
        self.assertNotIn("page", response.context)

    def test_my_risk_acceptances(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_my_work"), {"tab": "risk"})
        self.assertEqual([self.reader_ra.id], self.ids(response))
        row = response.context["page"][0]
        self.assertEqual((1, self.test_a.engagement_id), (row.accepted_count, row.eid))
        self.assertContains(response, "Expired")
        self.assertNotContains(response, "Hidden acceptance")

    def test_unknown_tab_falls_back(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_my_work"), {"tab": "<script>"})
        self.assertEqual("team", response.context["tab"])
