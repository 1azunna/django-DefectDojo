"""Tests for Insights charts in Universal Reports."""
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from dojo.pro.insights import queries as insights_queries
from dojo.pro.insights.models import InsightsSettings
from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.reporting import blocks, charts, services, svg, writers
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_insights_queries import InsightsWorldMixin


class ReportingChartsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()

    def _chart_context(self, user=None, date_range=None, *, risk_available=True):
        user = user or self.admin
        return charts.ChartContext(
            user=user,
            variables=(),
            scope=None,
            date_range=date_range,
            today=self.today,
            risk_available=risk_available,
        )

    def test_noise_chart_matches_program_insights(self):
        ctx = self._chart_context(user=self.admin, date_range=None)
        scope = insights_queries.InsightScope(user=self.admin, filters=insights_queries.InsightFilters(), today=self.today)
        expected = insights_queries.noise_totals(scope)
        chart_data = charts.noise_reduction_by_category(ctx)

        self.assertFalse(chart_data.is_empty)
        self.assertEqual("bar", chart_data.kind)
        values = chart_data.series[0].values
        self.assertEqual([expected["act"], expected["dup"], expected["fp"], expected["ria"]], values)
        _cols, rows = chart_data.table()
        self.assertEqual(4, len(rows))
        geom = svg.layout(chart_data)
        self.assertIsNotNone(geom)

    def test_hours_saved_uses_estimates(self):
        settings = InsightsSettings.load()
        settings.minutes_saved_per_finding = 12
        settings.save()

        ctx = self._chart_context(user=self.admin, date_range=30)
        chart_data = charts.noise_reduction_hours_saved(ctx)
        self.assertFalse(chart_data.is_empty)
        self.assertEqual("stacked", chart_data.kind)
        self.assertTrue(len(chart_data.secondary) > 0)
        self.assertIn("12 minutes", chart_data.note)

        # Check secondary hours values match hours_per_finding * suppressed
        rate = 12 / 60.0
        sec_series = chart_data.secondary[0]
        for i, val in enumerate(sec_series.values):
            suppressed = sum(s.values[i] for s in chart_data.series[:3])
            self.assertEqual(round(rate * suppressed, 2), val)

        geom = svg.layout(chart_data)
        self.assertIsNotNone(geom)
        self.assertTrue(len(geom["bars"]) > 0 or len(geom["lines"]) > 0)

    def test_an11_hours_saved_has_a_right_axis(self):
        chart_data = charts.noise_reduction_hours_saved(self._chart_context(user=self.admin, date_range=30))
        hours = chart_data.secondary[0].values
        self.assertTrue(max(hours) > 0)
        geom = svg.layout(chart_data)
        top_label = svg._fmt(svg._nice_max(max(hours)))
        self.assertEqual(5, len(geom["ticks_right"]))
        self.assertEqual(top_label, geom["ticks_right"][-1]["label"])
        self.assertEqual("hours", geom["unit_right"])

        block = blocks.RenderedBlock(id=1, name="Hours", block_type="chart", header="Hours", title="Hours",
                                     kind="chart", chart=chart_data, chart_svg=geom)
        html = writers.write_html(services.Document(
            name="AN11", template_name="Default", generated_at=timezone.now(), requested_by=self.admin.username,
            scope=services.Scope(), blocks=[block]))
        top_y = geom["ticks_right"][-1]["y"]
        self.assertIn(f'<text x="{geom["right"] + 6}" y="{top_y}" text-anchor="start" dominant-baseline="middle" '
                      f'fill="#6b7a7e">{top_label}</text>', html)

    def test_average_risk_unavailable_without_scoring(self):
        ctx = self._chart_context(user=self.admin, risk_available=False)
        chart_data = charts.average_risk_over_time(ctx)
        self.assertTrue(chart_data.unavailable)
        self.assertIn("needs risk scores", chart_data.unavailable)
        self.assertIsNone(svg.layout(chart_data))

    def test_average_risk_over_time_when_scored(self):
        self.score(self.a_crit, RiskBand.URGENT, 95.0, 95.0)
        self.score(self.a_high, RiskBand.NEEDS_ACTION, 75.0, 75.0)

        ctx = self._chart_context(user=self.admin, date_range=30, risk_available=True)
        chart_data = charts.average_risk_over_time(ctx)
        self.assertFalse(chart_data.unavailable)
        self.assertFalse(chart_data.is_empty)
        geom = svg.layout(chart_data)
        self.assertIsNotNone(geom)
        _cols, rows = chart_data.table()
        self.assertTrue(len(rows) > 0)

    def test_noise_chart_scoped_to_user(self):
        # reader can see asset A only (where there is 1 false positive, no duplicate, no reimport)
        ctx = self._chart_context(user=self.reader, date_range=None)
        chart_data = charts.noise_reduction_by_category(ctx)
        _cols, rows = chart_data.table()
        row_dict = {r[0]: r[1] for r in rows}
        self.assertEqual(1, row_dict["False Positive"])
        self.assertEqual(0, row_dict["Duplicate"])
        self.assertEqual(0, row_dict["Reimport Automation"])

    def test_chart_query_count_bounded(self):
        ctx = self._chart_context(user=self.admin, date_range=30)
        for key in ("noise_reduction_by_category", "noise_reduction_hours_saved", "average_risk_over_time"):
            spec = charts.CHARTS[key]
            with CaptureQueriesContext(connection) as capture:
                data = spec.build(ctx)
                _ = data.table()
                _ = svg.layout(data)
            self.assertLessEqual(len(capture), 3, f"{key} exceeded 3 queries (took {len(capture)})")
