"""Tests for finding risk fields in the REST API (FindingSerializer, ApiFindingFilter)."""
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.prioritization.models import FindingPriority
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


class FindingRiskApiTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.client = APIClient()

    def test_finding_risk_fields_scored(self):
        """Scored finding returns priority, risk, risk_score, risk_bands, and overridden flag."""
        finding = self.make_finding(self.test_a, "Critical", title="Scored Finding")
        FindingPriority.objects.create(
            finding=finding,
            priority=760.32,
            risk=RiskBand.URGENT,
            risk_score=95,
            factors={"bands": [10, 47, 66, 100]},
            overridden=False,
            calculated_at=timezone.now(),
        )

        self.client.force_authenticate(user=self.admin)
        response = self.client.get(f"/api/v2/findings/{finding.id}/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        data = response.json()

        self.assertAlmostEqual(data["priority"], 760.32, places=2)
        self.assertEqual(data["risk"], "Urgent")
        self.assertEqual(data["risk_score"], 95)
        self.assertEqual(data["risk_bands"], [10, 47, 66, 100])
        self.assertFalse(data["overridden_priority_risk_calculation"])

        # Also test with overridden=True
        FindingPriority.objects.filter(finding=finding).update(overridden=True)
        resp_overridden = self.client.get(f"/api/v2/findings/{finding.id}/")
        self.assertTrue(resp_overridden.json()["overridden_priority_risk_calculation"])

    def test_finding_risk_fields_unscored_are_null(self):
        """Unscored finding returns nulls and false, never Low or 0."""
        finding = self.make_finding(self.test_a, "Medium", title="Unscored Finding")

        self.client.force_authenticate(user=self.admin)
        response = self.client.get(f"/api/v2/findings/{finding.id}/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        data = response.json()

        self.assertIsNone(data["priority"])
        self.assertIsNone(data["risk"])
        self.assertIsNone(data["risk_score"])
        self.assertIsNone(data["risk_bands"])
        self.assertFalse(data["overridden_priority_risk_calculation"])

    def test_finding_list_risk_fields_query_bound(self):
        """Listing findings joins pro_priority with select_related without N+1 queries."""
        now = timezone.now()
        for i in range(25):
            f = self.make_finding(self.test_a, "Low", title=f"Batch Finding {i}")
            if i % 2 == 0:
                FindingPriority.objects.create(
                    finding=f,
                    priority=float(10 + i),
                    risk=RiskBand.LOW,
                    risk_score=10,
                    factors={"bands": [10, 20, 30, 40]},
                    calculated_at=now,
                )

        self.client.force_authenticate(user=self.admin)
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get("/api/v2/findings/?limit=25")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        # pro_priority is joined in the main query via select_related; no per-finding queries are issued
        prio_queries = [q["sql"] for q in queries if "findingpriority" in q["sql"].lower()]
        self.assertEqual(len(prio_queries), 1, "FindingPriority joined once in main query")

    def test_priority_filter_and_ordering_nulls_last(self):
        """Filtering by priority works and sorting by priority puts unscored findings last both ways."""
        now = timezone.now()
        f_mid = self.make_finding(self.test_a, "Medium", title="Mid 50")
        f_low = self.make_finding(self.test_a, "Low", title="Low 20")
        f_high = self.make_finding(self.test_a, "High", title="High 100")
        f_unscored_1 = self.make_finding(self.test_a, "Info", title="Unscored 1")
        f_unscored_2 = self.make_finding(self.test_a, "Info", title="Unscored 2")

        FindingPriority.objects.create(finding=f_mid, priority=50.0, risk=RiskBand.MEDIUM, risk_score=50, calculated_at=now)
        FindingPriority.objects.create(finding=f_low, priority=20.0, risk=RiskBand.LOW, risk_score=20, calculated_at=now)
        FindingPriority.objects.create(finding=f_high, priority=100.0, risk=RiskBand.URGENT, risk_score=100, calculated_at=now)

        self.client.force_authenticate(user=self.admin)

        # 1. Filter by priority
        resp_filter = self.client.get("/api/v2/findings/?priority=50")
        self.assertEqual(resp_filter.status_code, status.HTTP_200_OK)
        results = resp_filter.json()["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["id"], f_mid.id)

        # 2. Sort ascending (?o=priority) -> low, mid, high, then unscored last
        resp_asc = self.client.get("/api/v2/findings/?o=priority&limit=10")
        self.assertEqual(resp_asc.status_code, status.HTTP_200_OK)
        asc_ids = [r["id"] for r in resp_asc.json()["results"]]
        self.assertEqual(asc_ids[0], f_low.id)
        self.assertEqual(asc_ids[1], f_mid.id)
        self.assertEqual(asc_ids[2], f_high.id)
        # Unscored are after the scored ones
        self.assertIn(f_unscored_1.id, asc_ids[3:])
        self.assertIn(f_unscored_2.id, asc_ids[3:])

        # 3. Sort descending (?o=-priority) -> high, mid, low, then unscored last
        resp_desc = self.client.get("/api/v2/findings/?o=-priority&limit=10")
        self.assertEqual(resp_desc.status_code, status.HTTP_200_OK)
        desc_ids = [r["id"] for r in resp_desc.json()["results"]]
        self.assertEqual(desc_ids[0], f_high.id)
        self.assertEqual(desc_ids[1], f_mid.id)
        self.assertEqual(desc_ids[2], f_low.id)
        # Unscored are still last
        self.assertIn(f_unscored_1.id, desc_ids[3:])
        self.assertIn(f_unscored_2.id, desc_ids[3:])

    def test_finding_detail_unscoped_404(self):
        """A finding on an asset the user cannot see returns 404."""
        secret_finding = self.make_finding(self.test_b, "Critical", title="Secret B Finding")

        self.client.force_authenticate(user=self.reader)
        response = self.client.get(f"/api/v2/findings/{secret_finding.id}/")
        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
