"""Insights pages and JSON endpoints: render with data, contracts, validation, authorization, bounds, no writes."""
import json
from decimal import Decimal

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Finding
from dojo.pro.insights import queries
from dojo.pro.insights.constants import PAGES
from dojo.pro.insights.models import InsightsSettings
from dojo.pro.prioritization.models import FindingPriority
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_insights_queries import InsightsWorldMixin

# Keys every row of each chart must carry (Pro's short keys).
CONTRACT = {
    ("executive", "status_over_time"): {"d", "a", "m", "r"},
    ("executive", "severity_over_time"): {"d", "c", "h", "m", "l", "i", "ur", "nr", "mr", "lr"},
    ("executive", "findings_fixed"): {"d", "t"},
    ("executive", "products_tested"): {"d", "t"},
    ("executive", "tests_performed"): {"d", "t"},
    ("executive", "average_time_to_remediation"): {"d", "a"},
    ("executive", "active_age_by_severity"): {"severity", "avg"},
    ("executive", "epss_score_by_tool"): {"dtt", "avg", "t"},
    ("executive", "mitigated_over_time"): {"d", "mws", "mos", "mns"},
    ("priority", "average_risk_over_time"): {"d", "ar"},
    ("priority", "products_by_risk_category"): {"l", "pid", "u", "na", "href", "u_href", "na_href"},
    ("priority", "components_by_risk_category"): {"l", "u", "na", "u_href", "na_href"},
    ("priority", "total_by_risk_category"): {"risk", "t"},
    ("priority", "active_age_by_risk_category"): {"r", "age"},
    ("program", "noise_reduction_by_category"): {"category", "t"},
    ("program", "noise_reduction_categories_over_time"): {"d", "s", "act", "dup", "fp", "ria"},
    ("program", "cumulative_cost_savings"): {"d", "dup", "fp", "ria"},
    ("remediation", "open_over_time"): {"d", "rt"},
    ("remediation", "risk_accepted_over_time"): {"d", "c", "h", "m", "l", "i", "ur", "nr", "mr", "lr"},
    ("remediation", "past_sla_by_product"): {"dp", "pid", "pm", "t", "href"},
    ("remediation", "past_sla_by_product_type"): {"dpt", "dptid", "dp", "pid", "t", "href"},
    ("remediation", "past_sla_by_severity_by_product"): {"dp", "pid", "t", "c", "h", "m", "l", "i", "ur", "nr", "mr", "lr",
                                                          "href"},
    ("tool", "false_positive_by_tool"): {"dtt", "ttid", "t"},
    ("tool", "top_ten_tools_by_severity"): {"dtt", "ttid", "t", "c", "h", "m", "l", "i"},
    ("tool", "severity_by_tool_over_time"): {"d", "dtt", "ttid", "t", "c", "h", "m", "l", "i", "ur", "nr", "mr", "lr"},
}
OBJECT_CONTRACT = {
    ("executive", "summary"): {"overall_summary", "product_types_count", "product_type_summary", "products_count",
                               "product_summary"},
    ("priority", "summary"): {"u", "na", "m", "l", "avg"},
    ("priority", "priority_distribution"): {"step", "bands"},
    ("program", "efficiency_increase"): {"efficiency_increase"},
    ("remediation", "summary"): {"open_count", "open_critical_high_count", "epss_score_count", "mitigated_within_sla"},
    ("tool", "tools_in_use_count"): {"tools_in_use_count"},
    ("tool", "severity_by_tool_over_time_counts"): {"t", "c", "h", "m", "l", "i", "ur", "nr", "mr", "lr"},
}


def data_url(page, chart, **params):
    url = reverse("pro_insights_data", args=[page, chart])
    if params:
        url += "?" + "&".join(f"{k}={v}" for k, v in params.items())
    return url


class InsightsViewsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()
        cls.score(cls.a_crit, "Urgent", 430.0, 98)
        cls.score(cls.a_high, "Needs Action", 250.0, 57)
        Finding.objects.filter(pk=cls.a_crit.pk).update(component_name="openssl", epss_score=0.3)
        cls.asset_a.product_manager = cls.admin
        cls.asset_a.save()

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def get_json(self, url, status=200):
        response = self.client.get(url)
        self.assertEqual(status, response.status_code, response.content[:300])
        return json.loads(response.content)

    def test_pages_render_with_data(self):
        expectations = {
            "executive": ["Overall Summary", "Organization Summary", "Asset Summary", "Pro Asset A",
                          "Active, Mitigated, and Risk Accepted Findings", "Mitigated Findings by SLA Compliance"],
            "priority": ["Total Urgent Risk Findings", "Average Risk Over Time", "Prioritized Findings - AppSec",
                         "Critical Finding"],
            "program": ["Efficiency Increase", "37.50%", "Noise Reduction by Category", "Estimated"],
            "remediation": ["Total Open Findings", "Highly Exploitable Findings", "Findings Past SLA by Asset / Asset Manager"],
            "tool": ["Number of Tools Used", "Severity by Tool Weekly", "Average EPSS Probability by Tool"],
        }
        for page, texts in expectations.items():
            response = self.client.get(reverse(PAGES[page][0]), {"date_range": 90})
            self.assertEqual(200, response.status_code, page)
            for text in texts:
                self.assertContains(response, text, msg_prefix=page)
            self.assertContains(response, "Some data may be hidden, as findings are currently filtered to past 90 days.")
            self.assertContains(response, data_url(page, "x")[:-1])  # cards point at this page's endpoints

    def test_all_time_has_no_warning(self):
        response = self.client.get(reverse("pro_insights_executive"))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, "Some data may be hidden")

    def test_priority_page_without_risk_scoring(self):
        FindingPriority.objects.all().delete()
        response = self.client.get(reverse("pro_insights_priority"), {"date_range": 90})
        self.assertContains(response, "Risk scoring is not configured")
        self.assertNotContains(response, "Average Risk Over Time")

    def test_priority_soc_view_is_honest(self):
        response = self.client.get(reverse("pro_insights_priority"), {"date_range": 90, "soc": "true"})
        self.assertContains(response, "SOC findings are not available")

    def test_every_chart_endpoint_contract(self):
        for page, charts in queries.CHARTS.items():
            for chart in charts:
                payload = self.get_json(data_url(page, chart, date_range=90))
                self.assertEqual({"page", "chart", "bucket", "date_range", "current_bucket", "risk_enabled", "data"},
                                 set(payload), (page, chart))
                self.assertEqual((page, chart, "week", 90, True), (payload["page"], payload["chart"], payload["bucket"],
                                                                   payload["date_range"], payload["risk_enabled"]))
                data = payload["data"]
                if (page, chart) in CONTRACT:
                    self.assertIsInstance(data, list, (page, chart))
                    self.assertTrue(data, f"{page}/{chart} returned no rows")
                    for row in data:
                        self.assertEqual(CONTRACT[page, chart], set(row), (page, chart))
                elif (page, chart) in OBJECT_CONTRACT:
                    body = data.get("summary", data)
                    self.assertTrue(OBJECT_CONTRACT[page, chart] <= set(body), (page, chart))

    def test_drill_down_links_carry_the_scope(self):
        rows = self.get_json(data_url("priority", "products_by_risk_category", date_range=90))["data"]
        href = rows[0]["u_href"]
        self.assertTrue(href.startswith(reverse("open_findings") + "?"))
        self.assertIn("risk=Urgent", href)
        self.assertIn(f"test__engagement__product={self.asset_a.id}", href)
        self.assertIn("after=", href)
        past = self.get_json(data_url("remediation", "past_sla_by_product"))["data"][0]["href"]
        self.assertIn("outside_of_sla=1", past)
        self.assertNotIn("after=", past)  # all time

    def test_summary_cells_link_to_matching_lists(self):
        response = self.client.get(reverse("pro_insights_executive"), {"date_range": 90})
        overall = response.context["summary"]["overall_summary"][0]["links"]
        self.assertTrue(overall["t"].startswith(reverse("open_findings") + "?after="))
        self.assertIn("outside_of_sla=1", overall["os"])
        self.assertTrue(overall["ra"].startswith(reverse("accepted_findings")))
        self.assertNotIn("fp", overall)  # no OSS list reproduces this count: no link rather than a wrong one
        asset_row = next(r for r in response.context["summary"]["product_summary"] if r["dpid"] == self.asset_a.id)
        self.assertIn(f"test__engagement__product={self.asset_a.id}", asset_row["links"]["t"])
        self.assertContains(response, f'href="{overall["t"]}"', html=False)

    def test_invalid_filters(self):
        for params in ({"date_range": "abc"}, {"date_range": 45}, {"products": "1;DROP"}, {"products": 999999}):
            payload = self.get_json(data_url("executive", "status_over_time", **params), status=400)
            self.assertIn("errors", payload)
            response = self.client.get(reverse("pro_insights_executive"), params)
            self.assertEqual(400, response.status_code)
            self.assertContains(response, "These filters could not be applied.", status_code=400)
            self.assertNotContains(response, "Overall Summary", status_code=400)

    def test_unknown_chart_and_methods(self):
        self.assertEqual(404, self.client.get(data_url("executive", "nope")).status_code)
        self.assertEqual(404, self.client.get(data_url("tool", "summary")).status_code)
        self.assertEqual(405, self.client.post(data_url("executive", "summary")).status_code)
        self.assertEqual(405, self.client.post(reverse("pro_insights_executive")).status_code)

    def test_csv_export(self):
        Finding.objects.filter(pk__in=Finding.objects.filter(test=self.test_a).values("pk")).update(date=self.today)
        self.test_type.name = "=HYPERLINK(1)"
        self.test_type.save()
        response = self.client.get(data_url("tool", "severity_by_tool_over_time", date_range=90, format="csv"))
        self.assertEqual("text/csv", response["Content-Type"])
        content = response.content.decode()
        self.assertTrue(content.startswith("Test Type,Date,Total"))
        self.assertIn("'=HYPERLINK(1)", content)
        self.assertNotIn("\n=HYPERLINK", content)
        self.assertIn("Finding Totals", content)

    def test_get_has_no_writes(self):
        counts = (InsightsSettings.objects.count(), FindingPriority.objects.count(), Finding.objects.count())
        for page in PAGES:
            self.client.get(reverse(PAGES[page][0]), {"date_range": 90})
        for page, charts in queries.CHARTS.items():
            for chart in charts:
                self.client.get(data_url(page, chart))
        self.assertEqual(counts, (InsightsSettings.objects.count(), FindingPriority.objects.count(), Finding.objects.count()))

    def test_query_counts_do_not_grow_with_findings(self):
        def count(url):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code)
            return len(ctx.captured_queries)

        urls = [data_url(page, chart, date_range=90) for page, charts in queries.CHARTS.items() for chart in charts]
        before = [count(url) for url in urls]
        for _ in range(5):
            self.make_finding(self.test_a, "High")
            self.make_finding(self.test_b, "Low")
        after = [count(url) for url in urls]
        self.assertEqual(before, after)
        self.assertLessEqual(max(after), 25)

        with CaptureQueriesContext(connection) as ctx:
            self.client.get(reverse("pro_insights_priority"), {"date_range": 90})
        self.assertLessEqual(len(ctx.captured_queries), 80)


class InsightsAuthorizationTest(InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()

    def test_anonymous_is_sent_to_login(self):
        for url in (reverse("pro_insights_executive"), data_url("executive", "summary"), reverse("pro_my_work")):
            response = self.client.get(url)
            self.assertEqual(302, response.status_code)
            self.assertIn("login", response["Location"])

    def test_reader_sees_only_their_asset(self):
        self.client.force_login(self.reader)
        payload = json.loads(self.client.get(data_url("executive", "summary")).content)["data"]["summary"]
        self.assertEqual(["Pro Asset A"], [row["dp"] for row in payload["product_summary"]])
        self.assertEqual(2, payload["overall_summary"][0]["t"])
        response = self.client.get(reverse("pro_insights_executive"))
        self.assertContains(response, "Pro Asset A")
        self.assertNotContains(response, "Pro Asset B")
        self.assertNotContains(response, "Insights Org 2")
        self.assertEqual(400, self.client.get(data_url("executive", "summary", products=self.asset_b.id)).status_code)

    def test_outsider_sees_nothing(self):
        self.client.force_login(self.outsider)
        payload = json.loads(self.client.get(data_url("executive", "summary")).content)["data"]["summary"]
        self.assertEqual(0, payload["overall_summary"][0]["t"])
        self.assertEqual([], payload["product_summary"])
        self.assertEqual([], json.loads(self.client.get(data_url("tool", "false_positive_by_tool")).content)["data"])

    def test_estimates_need_configuration_permission(self):
        url = reverse("pro_insights_estimates")
        self.client.force_login(self.reader)
        self.assertIn(self.client.get(url).status_code, (400, 403))
        response = self.client.post(url, {"minutes_saved_per_finding": 1, "cost_saved_per_finding": "1", "currency_symbol": "R"})
        self.assertIn(response.status_code, (400, 403))
        self.assertFalse(InsightsSettings.objects.exists())
        self.assertNotContains(self.client.get(reverse("pro_insights_program")), "Edit Estimates")

        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("pro_insights_program")), "Edit Estimates")
        self.assertEqual(200, self.client.get(url).status_code)
        response = self.client.post(url, {"minutes_saved_per_finding": 12, "cost_saved_per_finding": "75.50",
                                          "currency_symbol": "R"})
        self.assertEqual(302, response.status_code)
        saved = InsightsSettings.load()
        self.assertEqual((12, Decimal("75.50"), "R", self.admin.id),
                         (saved.minutes_saved_per_finding, saved.cost_saved_per_finding, saved.currency_symbol,
                          saved.updated_by_id))
        bad = self.client.post(url, {"minutes_saved_per_finding": -1, "cost_saved_per_finding": "x", "currency_symbol": "R"})
        self.assertEqual(200, bad.status_code)
        self.assertEqual(12, InsightsSettings.load().minutes_saved_per_finding)
