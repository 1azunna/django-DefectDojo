"""Unit tests for widget report blocks in Universal Reports."""
import csv
import io
import json
from datetime import UTC, datetime, time, timedelta
from unittest import mock

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from dojo.models import Finding
from dojo.pro.dashboards import widgets as dash_widgets
from dojo.pro.dashboards.queries import QueryContext
from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.prioritization.models import FindingPriority
from dojo.pro.reporting import blocks, charts, services, writers
from dojo.pro.reporting.constants import BlockType, OutputFormat, Variable
from dojo.pro.reporting.models import ReportBlock
from dojo.pro.reporting.ui.forms import ReportBlockForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_reporting_fixtures import ReportingWorldMixin, TempMediaMixin

_real_now = timezone.now


class PinnedMidWeekClockMixin:

    """
    Pins django.utils.timezone.now for the class, set-up data included, to a Wednesday noon (UTC), advancing with the
    real clock from there. The week-bucketed widgets then never depend on the weekday or hour a run starts: on a week's
    first day before about 01:12 UTC the AN8 fixtures' genuine MTTD of 0.0 days was the current week's only value, and
    the "no dot on the bottom axis" check failed (a closure "yesterday" fell in the previous week).
    """

    PINNED_AT = datetime(2026, 11, 18, 12, 0, tzinfo=UTC)

    @classmethod
    def setUpClass(cls):
        start = _real_now()
        cls._pinned_clock = mock.patch("django.utils.timezone.now",
                                       side_effect=lambda: cls.PINNED_AT + (_real_now() - start))
        cls._pinned_clock.start()
        try:
            super().setUpClass()
        except BaseException:
            cls._pinned_clock.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            super().tearDownClass()
        finally:
            cls._pinned_clock.stop()


class ReportingWidgetsTest(PinnedMidWeekClockMixin, PinnedRulesListenerMixin, PinnedMfaClockMixin, ReportingWorldMixin,
                           TempMediaMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_reporting_world()
        now = timezone.now()
        # Ensure risk scoring is available by default
        FindingPriority.objects.create(
            finding=cls.critical,
            priority=95.0,
            risk=RiskBand.URGENT,
            risk_score=95,
            calculated_at=now,
        )

    def _render_ctx(self, user=None, scope=None, *, preview=False):
        user = user or self.admin
        return services.RenderContext(
            user=user,
            scope=scope or services.Scope(),
            today=timezone.localdate(),
            risk_available=True,
            preview=preview,
        )

    def test_each_report_widget_renders(self):
        """All 11 supported widget types preview and render in report blocks."""
        widget_configs = {
            "count": {"model": "finding"},
            "mttr_mttd": {},
            "gauge": {"model": "finding"},
            "graph": {"chart_type": "bar", "group_by": "severity"},
            "velocity": {"window_days": 30},
            "aging": {},
            "priority_histogram": {"bin_count": 5},
            "treemap": {},
            "rate_chart": {},
            "top_n": {"mode": "records", "model": "finding", "metric": "priority"},
            "scan_coverage": {},
        }
        ctx = self._render_ctx(user=self.admin)
        for w_type, cfg in widget_configs.items():
            block = ReportBlock.objects.create(
                name=f"Block {w_type}",
                block_type=BlockType.WIDGET,
                config={"widget_type": w_type, "config": cfg},
                header=f"Header {w_type}",
            )
            rendered = blocks.render_widget(block, ctx)
            self.assertEqual(rendered.name, f"Block {w_type}")
            self.assertEqual(rendered.header, f"Header {w_type}")
            self.assertIn(rendered.kind, {"number", "table", "chart"})
            if rendered.kind == "chart":
                self.assertIsNotNone(rendered.chart_svg, f"SVG layout failed for {w_type}")
                self.assertIn("width", rendered.chart_svg)
            elif rendered.kind == "number":
                self.assertIsNotNone(rendered.value)
            elif rendered.kind == "table":
                self.assertIsInstance(rendered.rows, list)

    def _an8_block(self, **config):
        """An MTTR / MTTD block over 90 days by week: one closure yesterday (9 days to fix), none earlier."""
        now = timezone.now()
        Finding.objects.filter(id=self.fixed.id).update(mitigated=now - timedelta(days=400),
                                                        last_status_update=now - timedelta(days=400))
        closed = self.make_finding(self.test_a, "High", title="AN8 Fixed", active=False, is_mitigated=True,
                                   mitigated=now)
        Finding.objects.filter(id=closed.id).update(date=timezone.localdate() - timedelta(days=10),
                                                    mitigated=now - timedelta(days=1),
                                                    last_status_update=now - timedelta(days=1))
        block = ReportBlock.objects.create(
            name="Remediation Speed", block_type=BlockType.WIDGET,
            config={"widget_type": "mttr_mttd", "config": {"window_days": 90, "bucket": "week", **config}},
        )
        return blocks.render_widget(block, self._render_ctx(user=self.admin))

    def _document(self, rendered):
        return services.Document(name="AN8", template_name="Default", generated_at=timezone.now(),
                                 requested_by=self.admin.username, scope=services.Scope(), blocks=[rendered])

    def test_an8_mttr_mttd_block_leaves_empty_periods_empty(self):
        rendered = self._an8_block()
        self.assertEqual(["MTTR (days)", "MTTD (days)"], [s.name for s in rendered.chart.series])
        mttr = rendered.chart.series[0]
        self.assertEqual(1, sum(v is not None for v in mttr.values))
        self.assertIn(None, mttr.values)

        mttr_lines = [line for line in rendered.chart_svg["lines"] if line["color"] == charts.SINGLE]
        dots = [dot for line in mttr_lines for dot in line["dots"]]
        self.assertEqual(1, len(dots))
        self.assertFalse([dot for line in rendered.chart_svg["lines"] for dot in line["dots"]
                          if dot["y"] == rendered.chart_svg["bottom"]])

        empty_period = rendered.chart.categories[mttr.values.index(None)]
        rows = list(csv.reader(io.StringIO(writers.write_csv(self._document(rendered)).decode("utf-8-sig"))))
        self.assertEqual(["Period", "MTTR (days)", "MTTD (days)"], rows[1])
        empty_row = next(row for row in rows[2:] if row[0] == empty_period)
        self.assertEqual("", empty_row[1])

        html = writers.write_html(self._document(rendered))
        self.assertNotIn('<td class="num">None</td>', html)
        self.assertNotIn('<td class="num">0</td>', html)
        self.assertIn(f'<tr><td>{empty_period}</td><td class="num"></td>', html)

        payload = json.loads(writers.write_json(self._document(rendered)))
        self.assertEqual(["MTTR (days)", "MTTD (days)"], [s["name"] for s in payload["blocks"][0]["series"]])

    def test_an8_mttr_mttd_block_honours_metric(self):
        only_mttr = self._an8_block(metric="mttr")
        self.assertEqual(["MTTR (days)"], [s.name for s in only_mttr.chart.series])
        only_mttd = self._an8_block(metric="mttd")
        self.assertEqual(["MTTD (days)"], [s.name for s in only_mttd.chart.series])

    def test_mttr_block_draws_a_same_day_fix(self):
        # Discovered yesterday and mitigated one minute after that midnight: MTTR rounds to 0.0 days at any clock time
        yesterday = timezone.localdate() - timedelta(days=1)
        mitigated = timezone.make_aware(datetime.combine(yesterday, time(0, 1)))
        Finding.objects.filter(id=self.fixed.id).update(date=yesterday, mitigated=mitigated,
                                                        last_status_update=mitigated)
        block = ReportBlock.objects.create(
            name="Remediation Speed", block_type=BlockType.WIDGET,
            config={"widget_type": "mttr_mttd", "config": {"window_days": 90, "bucket": "week", "metric": "mttr"}},
        )
        rendered = blocks.render_widget(block, self._render_ctx(user=self.admin))
        self.assertEqual([0.0], [v for v in rendered.chart.series[0].values if v is not None])
        self.assertIsNotNone(rendered.chart_svg)
        dots = [dot for line in rendered.chart_svg["lines"] for dot in line["dots"]]
        self.assertEqual([rendered.chart_svg["bottom"]], [dot["y"] for dot in dots])

    def test_mttr_block_without_closures_renders_the_empty_state(self):
        Finding.objects.filter(id=self.fixed.id).update(mitigated=timezone.now() - timedelta(days=400))
        block = ReportBlock.objects.create(
            name="Remediation Speed", block_type=BlockType.WIDGET,
            config={"widget_type": "mttr_mttd", "config": {"window_days": 90, "bucket": "week", "metric": "mttr"}},
        )
        rendered = blocks.render_widget(block, self._render_ctx(user=self.admin))
        self.assertTrue(rendered.chart.series[0].values)
        self.assertEqual({None}, set(rendered.chart.series[0].values))
        self.assertIsNone(rendered.chart_svg)
        self.assertIn("No data to display.", writers.write_html(self._document(rendered)))

    def test_chart_is_empty_counts_a_zero_line_point_as_data(self):
        def chart(kind, values):
            return charts.ChartData(kind, ["a", "b"], [charts.Series("s", charts.SINGLE, values)])

        self.assertFalse(chart("line", [None, 0.0]).is_empty)
        self.assertTrue(chart("line", [None, None]).is_empty)
        self.assertTrue(chart("bar", [0, 0]).is_empty)
        self.assertTrue(chart("stacked", [0, None]).is_empty)
        self.assertFalse(chart("bar", [0, 3]).is_empty)

    def test_an14_treemap_block_is_in_csv_xlsx_and_json(self):
        from openpyxl import load_workbook  # noqa: PLC0415 -- only this test reads Excel

        block = ReportBlock.objects.create(name="Asset Map", block_type=BlockType.WIDGET,
                                           config={"widget_type": "treemap", "config": {}})
        rendered = blocks.render_widget(block, self._render_ctx(user=self.admin))
        org = dash_widgets.treemap_data({}, QueryContext(self.admin))["rows"][0]
        asset = org["children"][0]
        self.assertGreater(asset["value"], 0)
        expected = [org["label"], asset["label"], asset["value"], asset["severity"]]
        document = self._document(rendered)

        rows = list(csv.reader(io.StringIO(writers.write_csv(document).decode("utf-8-sig"))))
        self.assertEqual(["Organization", "Asset", "Findings", "Worst Severity"], rows[1])
        self.assertIn([str(v) for v in expected], rows[2:])

        workbook = load_workbook(io.BytesIO(writers.write_xlsx(document)), read_only=True)
        sheet_rows = [list(r) for r in workbook.worksheets[1].iter_rows(values_only=True)]
        self.assertEqual(["Organization", "Asset", "Findings", "Worst Severity"], sheet_rows[0])
        self.assertIn(expected, sheet_rows[1:])

        entry = json.loads(writers.write_json(document))["blocks"][0]
        self.assertIn({"organization": expected[0], "asset": expected[1], "findings": expected[2],
                       "severity": expected[3]}, entry["rows"])

    def test_widget_block_scoped_to_report_asset(self):
        """Widget block with variables=['asset'] only aggregates data for that asset."""
        block = ReportBlock.objects.create(
            name="Asset Count",
            block_type=BlockType.WIDGET,
            config={"widget_type": "count", "config": {"model": "finding"}},
            variables=["asset"],
        )
        scope_a = services.resolve_scope(self.admin, Variable.ASSET, self.asset_a.id)
        ctx = self._render_ctx(user=self.admin, scope=scope_a)
        rendered = blocks.render_widget(block, ctx)
        # Asset A has critical, formula, fixed (3 findings)
        self.assertEqual(rendered.value, 3)

    def test_widget_block_scoped_to_requesting_user(self):
        """A user with access to asset A only sees only asset A data."""
        block = ReportBlock.objects.create(
            name="Unscoped Count",
            block_type=BlockType.WIDGET,
            config={"widget_type": "count", "config": {"model": "finding"}},
            variables=[],
        )
        ctx_reader = self._render_ctx(user=self.reader)
        rendered = blocks.render_widget(block, ctx_reader)
        # Reader only sees findings for asset A (3 findings), not asset B (secret)
        self.assertEqual(rendered.value, 3)

        ctx_admin = self._render_ctx(user=self.admin)
        rendered_admin = blocks.render_widget(block, ctx_admin)
        # Admin sees all 4 findings
        self.assertEqual(rendered_admin.value, 4)

    def test_widget_block_missing_variable_renders_empty(self):
        """When a required variable has no value in report scope, the block is empty."""
        block = ReportBlock.objects.create(
            name="Scoped Treemap",
            block_type=BlockType.WIDGET,
            config={"widget_type": "treemap", "config": {}},
            variables=["asset"],
        )
        # Empty scope with no asset selected
        empty_scope = services.Scope()
        ctx = self._render_ctx(user=self.admin, scope=empty_scope)
        rendered = blocks.render_widget(block, ctx)
        # Svg for empty treemap is None (no data to chart)
        self.assertEqual(rendered.kind, "chart")
        self.assertIsNone(rendered.chart_svg)

        # Count widget also returns 0 when variable is missing
        count_block = ReportBlock.objects.create(
            name="Scoped Count",
            block_type=BlockType.WIDGET,
            config={"widget_type": "count", "config": {"model": "finding"}},
            variables=["asset"],
        )
        count_rendered = blocks.render_widget(count_block, ctx)
        self.assertEqual(count_rendered.value, 0)

    def test_widget_unavailable_reason_rendered(self):
        """When a metric cannot be computed (e.g. grading off), the reason is rendered."""
        # Top-N with numeric_grade when grading is disabled / not set
        block = ReportBlock.objects.create(
            name="Grade Top N",
            block_type=BlockType.WIDGET,
            config={"widget_type": "top_n", "config": {"model": "product", "metric": "numeric_grade"}},
        )
        ctx = self._render_ctx(user=self.admin)
        rendered = blocks.render_widget(block, ctx)
        self.assertTrue(rendered.unavailable)
        self.assertIn("grading", rendered.unavailable.lower())

        # Verify HTML rendering displays the unavailable reason, not ": 0" and "No records match"
        doc = services.Document(
            name="Test Report",
            template_name="Default",
            generated_at=timezone.now(),
            requested_by=self.admin.username,
            scope=services.Scope(),
            blocks=[rendered],
        )
        html = writers.write_html(doc)
        self.assertIn(rendered.unavailable, html)
        self.assertNotIn("No records match this block.", html)
        self.assertNotIn('<p class="meta">', html)

    def test_widget_config_rejected_when_invalid(self):
        """Form validation rejects excluded types or malformed configuration."""
        # Excluded widget type "my_work"
        form = ReportBlockForm(data={
            "name": "My Work Block",
            "block_type": BlockType.WIDGET,
            "widget_type": "my_work",
            "widget_config": "{}",
        })
        self.assertFalse(form.is_valid())
        self.assertIn("widget_type", form.errors)

        # Invalid config for valid widget type
        form2 = ReportBlockForm(data={
            "name": "Invalid Count",
            "block_type": BlockType.WIDGET,
            "widget_type": "count",
            "widget_config": "not-json",
        })
        self.assertFalse(form2.is_valid())
        self.assertIn("widget_config", form2.errors)

        # Direct validation of excluded type
        with self.assertRaises(ValueError):
            block = ReportBlock(name="Excluded", block_type=BlockType.WIDGET, config={"widget_type": "my_work"})
            blocks.render_widget(block, self._render_ctx(self.admin))

    def test_treemap_widget_data(self):
        """Treemap widget returns structured org -> asset hierarchy with counts and severity."""
        ctx = QueryContext(self.admin)
        data = dash_widgets.treemap_data({}, ctx)
        self.assertIn("rows", data)
        self.assertIn("total", data)
        self.assertGreater(data["total"], 0)
        # Check org grouping
        org = data["rows"][0]
        self.assertIn("id", org)
        self.assertIn("label", org)
        self.assertIn("children", org)
        # Check asset child
        child = org["children"][0]
        self.assertIn("id", child)
        self.assertIn("label", child)
        self.assertIn("value", child)
        self.assertIn("severity", child)

    def test_widget_block_query_bound(self):
        """Rendering a widget block executes a bounded number of queries."""
        block = ReportBlock.objects.create(
            name="Query Bound Treemap",
            block_type=BlockType.WIDGET,
            config={"widget_type": "treemap", "config": {}},
        )
        ctx = self._render_ctx(user=self.admin)
        with CaptureQueriesContext(connection) as queries:
            blocks.render_widget(block, ctx)
        # Treemap runs top asset query + grouped finding query
        self.assertLessEqual(len(queries), 4)

    def test_html_report_generation_with_widget(self):
        """Full HTML report generation succeeds with widget blocks."""
        widget_block = ReportBlock.objects.create(
            name="Report Treemap",
            block_type=BlockType.WIDGET,
            config={"widget_type": "treemap", "config": {}},
            header="Executive Treemap",
        )
        template = self.make_template("Widget Template", [widget_block], theme=self.theme)
        scope = services.resolve_scope(self.admin, Variable.ASSET, self.asset_a.id)
        with self.captureOnCommitCallbacks(execute=False):
            report = services.request_report(
                template=template,
                user=self.admin,
                file_format=OutputFormat.HTML,
                scope=scope,
            )
        completed = services.run_report(report.id)
        with completed.file.open("rb") as handle:
            content = handle.read().decode()
        self.assertIn("Executive Treemap", content)
        self.assertIn("<svg", content)
