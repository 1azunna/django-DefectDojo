"""Report generation: every output format, per-block error capture, authorization and query cost."""
import csv
import io
import json

from crum import impersonate
from django.core.exceptions import PermissionDenied
from django.db import connection
from django.test.utils import CaptureQueriesContext

from dojo.pro.prioritization import services as prioritization
from dojo.pro.reporting import blocks, charts, registry, services, writers
from dojo.pro.reporting.constants import OutputFormat, ReportStatus, Variable
from dojo.pro.reporting.models import GeneratedReport
from dojo.pro.reporting.templatetags.pro_reporting import css_string
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_reporting_fixtures import ReportingWorldMixin, TempMediaMixin


class GenerationTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ReportingWorldMixin, TempMediaMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_reporting_world()

    def generate(self, file_format, *, user=None, template=None, scope_type=Variable.ASSET, scope_id=None):
        user = user or self.reader
        template = template or self.template
        scope = services.resolve_scope(user, scope_type, scope_id or self.asset_a.id) if scope_type else services.Scope()
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            report = services.request_report(template=template, user=user, file_format=file_format, scope=scope)
        self.assertEqual(len(callbacks), 1, "generation is queued on commit")
        self.assertEqual(report.status, ReportStatus.PENDING)
        return services.run_report(report.id)

    def content(self, report):
        with report.file.open("rb") as handle:
            return handle.read()

    # ---- formats -----------------------------------------------------------------------------------------

    def test_html_contains_scoped_data_only(self):
        report = self.generate(OutputFormat.HTML)
        self.assertEqual(report.status, ReportStatus.COMPLETED, report.error_message)
        html = self.content(report).decode()
        self.assertIn("Pro Asset A report", html)       # cover title placeholder filled
        self.assertIn("for Pro PT", html)
        self.assertIn("A Critical", html)
        table_part = html.split("Finding Details")[0]
        self.assertNotIn("A Fixed", table_part)        # the table block filters active findings
        self.assertIn("A Fixed", html)                 # the detail block has no filter
        self.assertNotIn("B Secret", html)             # other asset, also not authorized for the reader
        self.assertIn("<svg", html)                    # the chart is drawn server side
        self.assertIn("&lt;b&gt;bold&lt;/b&gt;", html)  # text blocks are escaped
        self.assertNotIn("<script", html)
        self.assertIn("Introduction", html)            # table of contents lists headers
        self.assertNotIn('</style>"', html)           # footer text cannot break out of the CSS string
        self.assertTrue(report.file.name.startswith("pro_reporting/generated/"))
        self.assertEqual(report.file_size, len(self.content(report)))

    def test_pdf_is_print_ready_html(self):
        report = self.generate(OutputFormat.PDF)
        self.assertEqual(report.status, ReportStatus.COMPLETED, report.error_message)
        html = self.content(report).decode()
        self.assertIn("@page", html)
        self.assertIn("WeasyPrint", html)  # the honest note on how to save it as PDF
        self.assertTrue(services.file_name(report).endswith(".html"))

    def test_csv_tables_and_formula_neutralised(self):
        report = self.generate(OutputFormat.CSV)
        self.assertEqual(report.status, ReportStatus.COMPLETED, report.error_message)
        text = self.content(report).decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(text)))
        flat = [cell for row in rows for cell in row]
        self.assertIn("Open Findings", flat)
        self.assertIn("A Critical", flat)
        self.assertIn("'=HYPERLINK(\"http://x\",\"A Formula\")", flat)
        self.assertNotIn("B Secret", text)
        self.assertNotIn("Cover", flat)  # layout-only stock blocks are not exported

    def test_json_structure(self):
        report = self.generate(OutputFormat.JSON)
        self.assertEqual(report.status, ReportStatus.COMPLETED, report.error_message)
        payload = json.loads(self.content(report))
        self.assertEqual(payload["report"]["scope"], {"type": "asset", "id": self.asset_a.id, "label": "Pro Asset A"})
        by_name = {b["name"]: b for b in payload["blocks"]}
        table = by_name["Open findings"]
        self.assertEqual([c["key"] for c in table["columns"]], ["id", "title", "severity", "date", "age_days"])
        self.assertEqual(table["total"], 2)
        self.assertEqual(table["rows"][0]["severity"], "Critical")  # ordered by severity
        self.assertEqual(by_name["Details"]["total"], 3)            # detail block has no active filter
        self.assertEqual(by_name["Severity chart"]["series"][0]["name"], "Critical")
        self.assertEqual(by_name["Intro"]["text"], "About Pro Asset A <b>bold</b>")

    def test_xlsx_sheets_and_literal_strings(self):
        from openpyxl import load_workbook  # noqa: PLC0415 -- only this test needs it
        report = self.generate(OutputFormat.XLSX)
        self.assertEqual(report.status, ReportStatus.COMPLETED, report.error_message)
        workbook = load_workbook(io.BytesIO(self.content(report)))
        self.assertEqual(workbook.sheetnames[0], "Report")
        self.assertIn("Open Findings", workbook.sheetnames)
        sheet = workbook["Open Findings"]
        values = [[c.value for c in row] for row in sheet.iter_rows()]
        self.assertEqual(values[0], ["ID", "Title", "Severity", "Date", "Age (Days)"])
        formula_cells = [c for row in sheet.iter_rows() for c in row if str(c.value).startswith("=HYPERLINK")]
        self.assertEqual(len(formula_cells), 1)
        self.assertEqual(formula_cells[0].data_type, "s")  # literal text, not a formula

    # ---- errors ------------------------------------------------------------------------------------------

    def test_block_error_is_captured_per_block(self):
        broken = self.block("Broken", "tabular", {"model": "finding", "fields": ["nope"]})
        template = self.make_template("With broken block", [self.table, broken])
        document = services.build_document(name="x", blocks=services.template_blocks(template), user=self.reader,
                                           scope=services.resolve_scope(self.reader, "asset", self.asset_a.id))
        self.assertEqual(len(document.blocks), 1, "the healthy block still renders")
        self.assertEqual(document.errors,
                         [f'Report block "Broken" (id {broken.id}) could not be rendered: unknown field nope'])
        report = self.generate(OutputFormat.HTML, template=template)
        self.assertEqual(report.status, ReportStatus.FAILED)
        self.assertEqual(report.error_message, document.errors[0])
        self.assertFalse(report.file)

    def test_unknown_chart_and_stock_errors(self):
        bad_chart = self.block("Bad chart", "chart", {"chart_key": "nope"})
        bad_stock = self.block("Bad stock", "stock", {"stock_type": "nope"})
        document = services.build_document(name="x", blocks=[bad_chart, bad_stock], user=self.admin,
                                           scope=services.Scope())
        self.assertEqual(len(document.errors), 2)
        self.assertTrue(document.errors[0].startswith('Report block "Bad chart"'))

    # ---- authorization -----------------------------------------------------------------------------------

    def test_a_report_on_an_archived_scope_fails_and_generates_nothing(self):
        from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- test-only import

        scope = services.resolve_scope(self.reader, Variable.ASSET, self.asset_a.id)
        report = services.request_report(template=self.template, user=self.reader, file_format=OutputFormat.HTML,
                                         scope=scope)
        archive.archive(self.admin, "product", [self.asset_a.id], "Retired asset")
        report = services.run_report(report.id)
        message = "Not generated: the scope is archived. Restore it from the Archived page to report on it."
        self.assertEqual((ReportStatus.FAILED, message, False), (report.status, report.error_message, bool(report.file)))
        with self.assertRaises(services.ScopeArchivedError):
            services.resolve_scope(self.reader, Variable.ASSET, self.asset_a.id)
        with self.assertRaises(PermissionDenied) as hidden:  # a user who cannot view it learns nothing of the archive
            services.resolve_scope(self.outsider, Variable.ASSET, self.asset_a.id)
        self.assertNotIsInstance(hidden.exception, services.ScopeArchivedError)

    def test_reader_cannot_scope_a_report_to_an_asset_they_cannot_view(self):
        with self.assertRaises(PermissionDenied):
            services.resolve_scope(self.reader, Variable.ASSET, self.asset_b.id)
        with self.assertRaises(PermissionDenied):
            services.resolve_scope(self.outsider, Variable.ASSET, self.asset_a.id)
        with self.assertRaises(PermissionDenied):
            services.resolve_scope(self.reader, Variable.ASSET, "not-a-number")
        self.assertEqual(services.resolve_scope(self.admin, Variable.ASSET, self.asset_b.id).asset, self.asset_b)

    def test_unscoped_template_only_reads_the_requesters_data(self):
        everything = self.block("Everything", "tabular", {"model": "finding", "fields": ["title"]})
        template = self.make_template("Unscoped", [everything])
        report = self.generate(OutputFormat.JSON, template=template, scope_type="")
        titles = {row["title"] for row in json.loads(self.content(report))["blocks"][0]["rows"]}
        self.assertIn("A Critical", titles)
        self.assertNotIn("B Secret", titles)
        outsider_doc = services.build_document(name="x", blocks=[everything], user=self.outsider,
                                               scope=services.Scope())
        self.assertEqual(outsider_doc.blocks[0].rows, [])

    def test_report_fails_when_requester_lost_access(self):
        scope = services.resolve_scope(self.reader, Variable.ASSET, self.asset_a.id)
        with self.captureOnCommitCallbacks(execute=False):
            report = services.request_report(template=self.template, user=self.reader, file_format="html",
                                             scope=scope)
        self.asset_a.authorized_users.remove(self.reader)
        report = services.run_report(report.id)
        self.assertEqual(report.status, ReportStatus.FAILED)
        self.assertIn("can no longer view", report.error_message)

    def test_run_report_is_idempotent(self):
        report = self.generate(OutputFormat.CSV)
        self.assertEqual(services.run_report(report.id).completed_at, report.completed_at)
        self.assertEqual(GeneratedReport.objects.count(), 1)

    # ---- building blocks ---------------------------------------------------------------------------------

    def test_placeholders_only_expose_whitelisted_attributes(self):
        scope = services.build_scope(Variable.TEST, self.test_a)
        self.assertEqual(blocks.fill_placeholders("{{asset.name}} / {{ organization.name }}", scope),
                         "Pro Asset A / Pro PT")
        self.assertEqual(blocks.fill_placeholders("[{{asset.description}}][{{user.password}}]", scope), "[][]")
        self.assertEqual(services.template_variables([self.cover, self.toc]), {"asset", "organization"})
        self.assertEqual(services.scope_variable({"asset", "organization"}), "asset")

    def test_filter_validation(self):
        spec = registry.FINDING.get("severity")
        self.assertEqual(registry.coerce_value(spec, "eq", "critical"), "Critical")
        with self.assertRaises(ValueError):
            registry.coerce_value(spec, "eq", "Catastrophic")
        with self.assertRaises(ValueError):
            registry.coerce_value(registry.FINDING.get("date"), "within_days", "0")
        self.assertEqual(registry.coerce_value(spec, "in", "High, low"), ["High", "Low"])

    def test_risk_chart_counts_real_scores_or_says_unavailable(self):
        with impersonate(self.admin):
            ctx = charts.ChartContext(self.admin, [Variable.ASSET], services.build_scope("asset", self.asset_a),
                                      None, risk_available=False)
            self.assertTrue(charts.total_by_risk_category(ctx).unavailable)
            prioritization.recalculate_finding_ids([self.critical.id, self.formula.id])
            ctx.risk_available = True
            chart = charts.total_by_risk_category(ctx)
        self.assertEqual(sum(chart.series[0].values), 2)
        self.assertFalse(chart.unavailable)

    def test_css_string_cannot_escape(self):
        escaped = css_string('a"; } body { x: url(y) } </style>')
        self.assertNotIn('"', escaped)
        self.assertNotIn("<", escaped)
        self.assertNotIn("}", escaped)

    def test_query_count_does_not_grow_with_rows(self):
        scope = services.resolve_scope(self.admin, Variable.ASSET, self.asset_a.id)
        blocks_list = services.template_blocks(self.template)
        with CaptureQueriesContext(connection) as small:
            services.build_document(name="x", blocks=blocks_list, user=self.admin, scope=scope)
        for i in range(15):
            self.make_finding(self.test_a, "Medium", title=f"extra {i}")
        with CaptureQueriesContext(connection) as large:
            services.build_document(name="x", blocks=blocks_list, user=self.admin, scope=scope)
        self.assertEqual(len(small), len(large))
        self.assertLessEqual(len(large), 15)

    def test_writers_reject_unknown_format(self):
        document = services.build_document(name="x", blocks=[], user=self.admin, scope=services.Scope())
        with self.assertRaises(ValueError):
            writers.write(document, "docx")

    def test_every_chart_builds_from_real_data(self):
        with impersonate(self.admin):
            for date_range in (None, 7, 90, 180):
                ctx = charts.ChartContext(self.admin, [Variable.ASSET], services.build_scope("asset", self.asset_a),
                                          date_range, risk_available=True)
                for key, spec in charts.CHARTS.items():
                    data = spec.build(ctx)
                    columns, rows = data.table()
                    self.assertEqual(len(columns), len(data.series) + 1, key)
                    self.assertEqual(len(rows), len(data.categories), key)
            ctx = charts.ChartContext(self.admin, [Variable.ASSET], services.build_scope("asset", self.asset_a), None)
            fixed = charts.findings_fixed(ctx)
            self.assertEqual(sum(sum(s.values) for s in fixed.series), 1)  # the one mitigated Low
            severity = charts.severity_over_time(ctx)
            self.assertEqual({s.name: sum(s.values) for s in severity.series}["Critical"], 1)
            outsider_ctx = charts.ChartContext(self.outsider, [], services.Scope(), None)
            self.assertTrue(charts.severity_over_time(outsider_ctx).is_empty)
