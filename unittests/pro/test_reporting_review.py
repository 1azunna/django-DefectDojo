"""Adversarial review of report generation: placeholders in data block headers, scope checks, output escaping."""
import json

from django.test import Client
from django.urls import reverse

from dojo.pro.reporting import services, writers
from dojo.pro.reporting.constants import OutputFormat, ReportStatus, Variable
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_reporting_fixtures import ReportingWorldMixin, TempMediaMixin


class ReportingReviewTest(ReportingWorldMixin, TempMediaMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_reporting_world()
        cls.headed_table = cls.block("Headed table", "tabular",
                                     {"model": "finding", "fields": ["title"], "ordering": "severity",
                                      "direction": "asc"},
                                     variables=["asset"], header="Findings of {{asset.name}}")
        cls.headed_chart = cls.block("Headed chart", "chart", {"chart_key": "severity_over_time", "date_range": None},
                                     variables=["asset"], header="Trend for {{asset.name}} ({{organization.name}})")
        cls.headed_detail = cls.block("Headed detail", "detail",
                                      {"model": "finding", "fields": ["severity"], "ordering": "severity",
                                       "direction": "asc"},
                                      variables=["asset"], header="Details of {{asset.name}}")
        cls.headed = cls.make_template("Headed", [cls.toc, cls.headed_table, cls.headed_chart, cls.headed_detail])

    def document(self):
        scope = services.resolve_scope(self.reader, Variable.ASSET, self.asset_a.id)
        return services.build_document(name="Headed", blocks=services.template_blocks(self.headed), user=self.reader,
                                       scope=scope)

    def test_data_block_headers_fill_placeholders(self):
        # block_variables() counts placeholders in every block's header (so the template asks for an asset);
        # the rendered header must then carry the asset's values, not the raw "{{asset.name}}" text.
        self.assertEqual(Variable.ASSET, services.scope_variable(services.template_variables([self.headed_table])))
        document = self.document()
        self.assertEqual([], document.errors)
        headers = [block.header for block in document.blocks]
        self.assertIn("Findings of Pro Asset A", headers)
        self.assertIn("Trend for Pro Asset A (Pro PT)", headers)
        self.assertIn("Details of Pro Asset A", headers)
        html = writers.write_html(document)
        self.assertNotIn("{{", html)
        self.assertIn("Findings of Pro Asset A", html)
        toc = [item["label"] for item in document.toc]
        self.assertIn("Details of Pro Asset A", toc)
        payload = json.loads(writers.write_json(document))
        self.assertIn("Findings of Pro Asset A", [b["header"] for b in payload["blocks"]])

    def test_generated_report_headers_are_filled(self):
        scope = services.resolve_scope(self.reader, Variable.ASSET, self.asset_a.id)
        with self.captureOnCommitCallbacks(execute=False):
            report = services.request_report(template=self.headed, user=self.reader, file_format=OutputFormat.CSV,
                                             scope=scope)
        report = services.run_report(report.id)
        self.assertEqual(ReportStatus.COMPLETED, report.status, report.error_message)
        with report.file.open("rb") as handle:
            text = handle.read().decode("utf-8-sig")
        self.assertIn("Findings of Pro Asset A", text)
        self.assertNotIn("{{asset.name}}", text)


class PreviewTokenTest(ReportingWorldMixin, TempMediaMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_reporting_world()

    def test_preview_button_does_not_put_the_csrf_token_in_the_url(self):
        # The Generate dialog's Preview button submits the dialog's form (which carries the CSRF token):
        # as a GET it would send csrfmiddlewaretoken in the query string (history, access logs, Referer).
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.reader)
        for url in (reverse("pro_reporting_template_generate", args=[self.template.id]),
                    reverse("pro_reporting_template_preview", args=[self.template.id])):
            response = client.get(url)
            self.assertContains(response, "csrfmiddlewaretoken")
            self.assertNotContains(response, 'formmethod="get"')
        preview = reverse("pro_reporting_template_preview", args=[self.template.id])
        token = client.get(preview).context["csrf_token"]
        response = client.post(preview, {"scope_id": self.asset_a.id, "csrfmiddlewaretoken": str(token)})
        self.assertEqual(200, response.status_code)
        self.assertIn("default-src 'none'", response["Content-Security-Policy"])
        self.assertContains(response, "A Critical")
        self.assertNotContains(response, "B Secret")
        self.assertEqual(403, client.post(preview, {"scope_id": self.asset_a.id}).status_code)  # no token
        denied = client.post(preview, {"scope_id": self.asset_b.id, "csrfmiddlewaretoken": str(token)})
        self.assertIn(denied.status_code, (400, 403))
        self.assertNotContains(denied, "B Secret", status_code=denied.status_code)
