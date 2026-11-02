"""Adversarial review of the dashboards app: hostile widget configs, unbounded groups and honest labels."""
from datetime import timedelta

from django.urls import reverse
from django.utils import timezone

from dojo.models import Engagement, Finding, Test, Test_Type
from dojo.pro.dashboards import services
from dojo.pro.dashboards.constants import MAX_LIMIT
from dojo.pro.dashboards.filtering import WidgetConfigError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_dashboards_widgets import DashboardWorldMixin, data


class HostileWidgetConfigTest(DashboardWorldMixin, DojoTestCase):

    """A layout owner controls widget configs; a bad one must be a 400 for the widget, never a 500."""

    @classmethod
    def setUpTestData(cls):
        cls.build_dashboard_world()

    def test_huge_numbers_are_clamped_not_crashes(self):
        huge = 10 ** 400  # a valid JSON integer; float(huge) overflows
        rows = data(self.admin, "top_n", mode="records", model="finding", metric="oldest_open", limit=huge)["rows"]
        self.assertLessEqual(len(rows), MAX_LIMIT)
        rows = data(self.admin, "top_n", mode="records", model="finding", metric="oldest_open", limit="1e999")["rows"]
        self.assertLessEqual(len(rows), MAX_LIMIT)
        self.assertEqual(365, data(self.admin, "velocity", window_days=huge)["window_days"])
        self.assertGreaterEqual(data(self.admin, "count", model="finding", filters={"date_past_days": -huge})["count"], 0)
        with self.assertRaises(WidgetConfigError):
            data(self.admin, "count", model="finding", filters={"date_past_days": "nan"})

    def test_wrongly_typed_settings_are_config_errors(self):
        for widget_type, config in (
            ("gauge", {"model": "finding", "thresholds": ["ok"]}),
            ("gauge", {"model": "finding", "thresholds": "80"}),
            ("aging", {"boundaries": 30}),
            ("aging", {"boundaries": {"a": 1}}),
            ("scan_coverage", {"windows": 90}),
            ("scan_coverage", {"windows": {"a": 1}}),
        ):
            with self.subTest(widget_type=widget_type, config=config), self.assertRaises(WidgetConfigError):
                data(self.admin, widget_type, **config)

    def test_hostile_saved_widget_is_a_400_for_viewers(self):
        layout = services.create_layout(self.admin, "Hostile")
        layout.widgets = [{"id": "g", "type": "gauge", "title": "g", "config": {"model": "finding", "thresholds": ["x"]}},
                          {"id": "t", "type": "top_n", "title": "t",
                           "config": {"mode": "records", "metric": "oldest_open", "limit": 10 ** 400}}]
        layout.is_shared = True
        layout.save()
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_dashboard_widget_data", args=[layout.pk, "g"]))
        self.assertEqual(400, response.status_code)
        response = self.client.get(reverse("pro_dashboard_widget_data", args=[layout.pk, "t"]))
        self.assertEqual(200, response.status_code)

    def test_save_rejects_non_json_numbers(self):
        layout = services.create_layout(self.admin, "NaN")
        self.client.force_login(self.admin)
        body = ('{"widgets": [{"id": "n1", "type": "count", "title": "x", "config": {"model": "finding", "limit": NaN}}],'
                ' "layout": {"n1": {"x": 0, "y": 0, "w": 3, "h": 2}}}')
        response = self.client.post(reverse("pro_dashboard_save", args=[layout.pk]), data=body,
                                    content_type="application/json")
        self.assertEqual(400, response.status_code)
        layout.refresh_from_db()
        self.assertEqual([], layout.widgets)


class GroupBoundsTest(DashboardWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_dashboard_world()
        engagement = Engagement.objects.create(name="Many tools", product=cls.asset_a, target_start=timezone.now(),
                                               target_end=timezone.now())
        for i in range(MAX_LIMIT + 5):
            test_type = Test_Type.objects.create(name=f"Review Tool {i:03d}")
            test = Test.objects.create(engagement=engagement, test_type=test_type, scan_type=test_type.name,
                                       target_start=timezone.now(), target_end=timezone.now())
            cls.make_finding(test, "Low", title=f"tool {i}")

    def test_graph_groups_are_clamped_without_a_limit(self):
        payload = data(self.admin, "graph", model="finding", group_by="test_type", chart_type="pie")
        self.assertLessEqual(len(payload["labels"]), MAX_LIMIT)
        self.assertTrue(payload["truncated"])
        payload = data(self.admin, "graph", model="finding", group_by="severity", chart_type="pie")
        self.assertFalse(payload["truncated"])

    def test_day_buckets_keep_the_most_recent_days(self):
        today = timezone.localdate()
        old = self.make_finding(self.test_a, "Low", title="ancient")
        Finding.objects.filter(pk=old.pk).update(date=today - timedelta(days=900))
        payload = data(self.reader, "graph", model="finding", group_by="date", time_bucket="day", chart_type="bar")
        self.assertEqual(today.isoformat(), payload["labels"][-1])
        self.assertGreater(payload["series"][0]["data"][-1], 0)  # today's findings are on the chart
        self.assertTrue(payload["truncated"])


class HonestLabelsTest(DashboardWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_dashboard_world()

    def test_mttd_does_not_claim_first_response(self):
        # last_status_update is the LATEST status change, so the second number is not a first-response time.
        payload = data(self.admin, "mttr_mttd", window_days=90)
        self.assertNotIn("first response", payload["mttd"]["help"].lower())
        self.assertIn("latest status change", payload["mttd"]["help"].lower())
