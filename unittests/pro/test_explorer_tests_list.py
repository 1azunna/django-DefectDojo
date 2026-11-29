"""Tests list (/test/all): scoping, filters and sorting, exact counts, the New Test dialog, GET only, query bound."""
import datetime

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Development_Environment, Engagement, Finding, Test
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_explorer_vulnerabilities import writes
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


def _row_ids(response):
    return [row["test"].id for row in response.context["rows"]]


class TestsListTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.env_prod, _ = Development_Environment.objects.get_or_create(name="Pro List Production")
        cls.env_dev, _ = Development_Environment.objects.get_or_create(name="Pro List Development")
        cls.test_a.title = "Alpha web scan"
        cls.test_a.lead = cls.admin
        cls.test_a.environment = cls.env_prod
        cls.test_a.target_start = timezone.make_aware(datetime.datetime(2026, 3, 1, 12))
        cls.test_a.target_end = timezone.make_aware(datetime.datetime(2026, 3, 9, 12))
        cls.test_a.save()
        cls.test_a.tags.add("pci-scope")
        cls.test_b.title = ""
        cls.test_b.environment = cls.env_dev
        cls.test_b.target_start = timezone.make_aware(datetime.datetime(2026, 5, 1, 12))
        cls.test_b.target_end = timezone.make_aware(datetime.datetime(2026, 5, 9, 12))
        cls.test_b.save()
        cls.test_b.tags.add("internal", "nightly")
        # Asset A: 3 active + 1 inactive; asset B: 1 active.
        for severity in ("Critical", "High", "Low"):
            cls.make_finding(cls.test_a, severity)
        cls.make_finding(cls.test_a, "Medium", active=False)
        cls.make_finding(cls.test_b, "High")

    def test_reader_sees_only_authorized_tests(self):
        url = reverse("pro_tests")
        self.assertEqual(302, self.client.get(url).status_code)
        self.assertTrue(self.client.get(url)["Location"].startswith(reverse("login")))

        self.client.force_login(self.admin)
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        self.assertIn(self.test_a.id, _row_ids(response))
        self.assertIn(self.test_b.id, _row_ids(response))
        self.assertContains(response, reverse("delete_test", args=[self.test_b.id]))

        self.client.force_login(self.reader)
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        self.assertEqual([self.test_a.id], _row_ids(response))
        self.assertEqual(1, response.context["total"])
        self.assertContains(response, f'data-test-id="{self.test_a.id}"')
        self.assertNotContains(response, f'data-test-id="{self.test_b.id}"')
        self.assertNotContains(response, "Eng Pro Asset B")
        # A reader may edit tests of their asset but only staff may delete them (OSS delete_test rule).
        self.assertContains(response, reverse("edit_test", args=[self.test_a.id]))
        self.assertNotContains(response, reverse("delete_test", args=[self.test_a.id]))
        # The Asset filter offers only the reader's assets.
        self.assertNotContains(response, "Pro Asset B")

        self.client.force_login(self.outsider)
        response = self.client.get(url)
        self.assertEqual([], _row_ids(response))
        self.assertEqual(0, response.context["total"])
        self.assertContains(response, "No tests found.")
        self.assertNotContains(response, "Alpha web scan")

        for user in (self.reader, self.outsider, self.admin):
            keys = {node["key"] for section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))
                    if section["key"] == "explore"}
            self.assertIn("tests", keys, user.username)

    def test_filters_and_sorting(self):
        self.client.force_login(self.admin)
        url = reverse("pro_tests")

        def ids(**params):
            response = self.client.get(url, params)
            self.assertEqual(200, response.status_code)
            return [i for i in _row_ids(response) if i in {self.test_a.id, self.test_b.id}]

        # Default order: TARGET START descending, so B (May) before A (March).
        self.assertEqual([self.test_b.id, self.test_a.id], ids())
        self.assertEqual([self.test_a.id, self.test_b.id], ids(o="target_start"))
        self.assertEqual([self.test_a.id, self.test_b.id], ids(o="-active_findings"))
        # TEST shows the title, or the test type name when the title is blank.
        self.assertEqual([self.test_a.id, self.test_b.id], ids(o="title"))
        self.assertEqual([self.test_b.id], ids(asset=self.asset_b.id))
        self.assertEqual([self.test_a.id], ids(asset=self.asset_b.id, asset_mode="exclude"))
        self.assertEqual([self.test_a.id], ids(environment=self.env_prod.id))
        self.assertEqual([self.test_a.id], ids(lead=self.admin.id))
        self.assertEqual([self.test_a.id, self.test_b.id], ids(test_type=self.test_type.id, o="id"))
        self.assertEqual([self.test_b.id], ids(engagement="asset b"))
        self.assertEqual([self.test_a.id], ids(target_start="2026-03-01", target_start_op="on"))
        self.assertEqual([self.test_b.id], ids(target_end="2026-04-01", target_end_op="after"))
        self.assertEqual([self.test_a.id], ids(active_findings="3"))
        self.assertEqual([self.test_b.id], ids(active_findings="2", active_findings_op="lt"))
        self.assertEqual([self.test_b.id], ids(tags="night"))
        self.assertEqual([self.test_a.id], ids(search="alpha"))
        self.assertEqual([self.test_b.id], ids(search="Pro Asset B"))
        # Unknown sort keys and invalid filter values are ignored, never trusted.
        self.assertEqual([self.test_b.id, self.test_a.id], ids(o="password"))
        self.assertEqual([self.test_b.id, self.test_a.id], ids(asset="not-an-id"))
        response = self.client.get(url, {"tags": "nothing-matches"})
        self.assertContains(response, "No tests match these filters.")

    def test_active_findings_count_is_exact(self):
        # A finding in another test and several tags on a test must not inflate the count.
        other = Test.objects.create(engagement=self.test_a.engagement, test_type=self.test_type,
                                    target_start=timezone.now(), target_end=timezone.now())
        self.make_finding(other, "High", active=False)
        self.client.force_login(self.admin)
        for params in ({}, {"tags": "n"}, {"page_size": 100}):
            response = self.client.get(reverse("pro_tests"), {"page_size": 100, **params})
            rows = [row["test"] for row in response.context["rows"]]
            self.assertTrue(rows)
            for test in rows:
                self.assertEqual(Finding.objects.filter(test=test, active=True).count(), test.active_findings, test.id)
        counts = {row["test"].id: row["test"].active_findings
                  for row in self.client.get(reverse("pro_tests"), {"page_size": 100}).context["rows"]}
        self.assertEqual((3, 1, 0), (counts[self.test_a.id], counts[self.test_b.id], counts[other.id]))

    def test_new_test_hidden_without_add_permission(self):
        self.client.force_login(self.outsider)
        response = self.client.get(reverse("pro_tests"))
        self.assertNotContains(response, "data-pro-picker-open")
        self.assertNotContains(response, reverse("pro_tests_engagement_options"))
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_tests"))
        self.assertContains(response, 'data-pro-picker-open="pro-new-test"')
        self.assertContains(response, f'data-pro-picker="{reverse("pro_tests_engagement_options")}"')

    def test_engagement_options_are_scoped(self):
        url = reverse("pro_tests_engagement_options")
        closed = Engagement.objects.create(name="Closed A", product=self.asset_a, active=False,
                                           target_start=timezone.now(), target_end=timezone.now())
        self.client.force_login(self.reader)
        results = self.client.get(url).json()["results"]
        self.assertEqual([self.test_a.engagement_id, closed.id], [r["id"] for r in results])  # active first
        self.assertEqual({"id": self.test_a.engagement_id, "name": "Eng Pro Asset A", "asset": "Pro Asset A",
                          "url": reverse("add_tests", args=[self.test_a.engagement_id])}, results[0])
        self.assertEqual([closed.id], [r["id"] for r in self.client.get(url, {"q": "closed"}).json()["results"]])
        self.assertEqual([], self.client.get(url, {"q": "Pro Asset B"}).json()["results"])
        self.client.force_login(self.outsider)
        self.assertEqual([], self.client.get(url).json()["results"])
        self.client.force_login(self.admin)
        ids = [r["id"] for r in self.client.get(url).json()["results"]]
        self.assertIn(self.test_b.engagement_id, ids)

    def test_get_only(self):
        self.client.force_login(self.admin)
        for name in ("pro_tests", "pro_tests_engagement_options"):
            with CaptureQueriesContext(connection) as captured:
                self.assertEqual(405, self.client.post(reverse(name)).status_code)
                self.assertEqual(200, self.client.get(reverse(name)).status_code)
            self.assertEqual([], writes(captured), name)

    def test_query_count_is_bounded(self):
        engagement = self.test_a.engagement

        def add_tests(count):
            for index in range(count):
                test = Test.objects.create(engagement=engagement, test_type=self.test_type, title=f"Bulk {index}",
                                           lead=self.admin, environment=self.env_dev,
                                           target_start=timezone.now(), target_end=timezone.now())
                test.tags.add(f"bulk-{index}")
                self.make_finding(test, "High")

        url = reverse("pro_tests")
        self.client.force_login(self.reader)
        add_tests(4)  # N = 5 tests on the reader's asset
        self.client.get(url, {"page_size": 25})  # warm per-process caches
        with CaptureQueriesContext(connection) as captured:
            response = self.client.get(url, {"page_size": 25})
        self.assertEqual(5, len(response.context["rows"]))
        add_tests(10)  # 3N = 15
        with self.assertNumQueries(len(captured.captured_queries)):
            response = self.client.get(url, {"page_size": 25})
        self.assertEqual(15, len(response.context["rows"]))
