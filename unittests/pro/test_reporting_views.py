"""Reporting pages: render with data, authorization denial, GET without writes, form behaviour."""
from django.urls import reverse

from dojo.pro.reporting import services
from dojo.pro.reporting.constants import ReportStatus, Variable
from dojo.pro.reporting.models import GeneratedReport, ReportBlock, ReportTemplate, ReportTheme
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_reporting_fixtures import ReportingWorldMixin, TempMediaMixin


def assert_denied(test, response):
    """OSS renders PermissionDenied with the 403 page and status 400/403 (dojo.views.custom_unauthorized_view)."""
    test.assertIn(response.status_code, (400, 403))


def counts():
    return (GeneratedReport.objects.count(), ReportTemplate.objects.count(), ReportBlock.objects.count(),
            ReportTheme.objects.count())


class ReportingPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ReportingWorldMixin, TempMediaMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_reporting_world()

    def make_report(self, user, scope_id=None, file_format="html", *, run=True):
        scope = services.resolve_scope(user, Variable.ASSET, scope_id or self.asset_a.id)
        with self.captureOnCommitCallbacks(execute=False):
            report = services.request_report(template=self.template, user=user, file_format=file_format, scope=scope)
        return services.run_report(report.id) if run else report

    # ---- list pages --------------------------------------------------------------------------------------

    def test_list_pages_render_with_data(self):
        self.make_report(self.admin)
        failed = GeneratedReport.objects.create(name="Broken run", requested_by=self.admin, file_format="pdf",
                                                status=ReportStatus.FAILED,
                                                error_message='Report block "X" (id 9) could not be rendered: boom')
        self.client.force_login(self.admin)
        pages = {
            "pro_reporting_generated": ["All Generated Reports", "Unit Template", "Completed", "Broken run",
                                        "could not be rendered: boom", "Download Report", "Delete Report"],
            "pro_reporting_templates": ["All Report Templates", "Unit Template", "New Report Template",
                                        "Duplicate Template", "Generate Report", "Preview Template"],
            "pro_reporting_blocks": ["All Report Blocks", "Open findings", "Tabular", "Stock", "New Report Block"],
            "pro_reporting_themes": ["All Report Themes", "Unit Theme", "#cc3a00", "New Report Theme"],
        }
        for name, texts in pages.items():
            response = self.client.get(reverse(name))
            self.assertEqual(response.status_code, 200, name)
            for text in texts:
                self.assertContains(response, text, msg_prefix=name)
        self.assertEqual(failed.status, ReportStatus.FAILED)

    def test_reader_sees_lists_without_management_actions(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_reporting_templates"))
        self.assertContains(response, "Generate Report")
        self.assertNotContains(response, "New Report Template")
        self.assertNotContains(response, "Delete Template")
        for name in ("pro_reporting_template_add", "pro_reporting_block_add", "pro_reporting_theme_add"):
            assert_denied(self, self.client.get(reverse(name)))
        assert_denied(self, self.client.post(reverse("pro_reporting_template_delete", args=[self.template.id])))
        self.assertTrue(ReportTemplate.objects.filter(pk=self.template.pk).exists())

    def test_generated_list_is_private_to_the_requester(self):
        mine = self.make_report(self.reader)
        theirs = self.make_report(self.admin, self.asset_b.id)
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_reporting_generated"))
        self.assertContains(response, f'data-report-id="{mine.id}"')
        self.assertNotContains(response, f'data-report-id="{theirs.id}"')
        status = self.client.get(reverse("pro_reporting_generated_status"), {"ids": f"{mine.id},{theirs.id}"}).json()
        self.assertEqual(status, {"reports": {str(mine.id): "completed"}})

    def test_get_pages_do_not_write(self):
        self.make_report(self.admin)
        before = counts()
        self.client.force_login(self.admin)
        urls = [reverse(n) for n in ("pro_reporting_generated", "pro_reporting_templates", "pro_reporting_blocks",
                                     "pro_reporting_themes", "pro_reporting_template_add", "pro_reporting_block_add",
                                     "pro_reporting_theme_add")]
        urls += [reverse("pro_reporting_template_edit", args=[self.template.id]),
                 reverse("pro_reporting_template_generate", args=[self.template.id]),
                 reverse("pro_reporting_template_preview", args=[self.template.id]) + f"?scope_id={self.asset_a.id}",
                 reverse("pro_reporting_block_edit", args=[self.table.id]),
                 reverse("pro_reporting_block_preview", args=[self.table.id]) + f"?scope_id={self.asset_a.id}",
                 reverse("pro_reporting_theme_edit", args=[self.theme.id])]
        for url in urls:
            self.assertEqual(self.client.get(url).status_code, 200, url)
        self.assertEqual(counts(), before)
        for name, args in (("pro_reporting_generated_delete", [1]), ("pro_reporting_template_duplicate",
                                                                     [self.template.id])):
            self.assertEqual(self.client.get(reverse(name, args=args)).status_code, 405)

    # ---- generate / preview / download ------------------------------------------------------------------

    def test_generate_requires_view_permission_on_the_asset(self):
        url = reverse("pro_reporting_template_generate", args=[self.template.id])
        self.client.force_login(self.reader)
        form = self.client.get(url)
        self.assertContains(form, "Pro Asset A")
        self.assertNotContains(form, "Pro Asset B")
        before = GeneratedReport.objects.count()
        response = self.client.post(url, {"scope_id": self.asset_b.id, "file_format": "html"})
        self.assertEqual(response.status_code, 200)  # the choice is not offered: form error, nothing queued
        self.assertEqual(GeneratedReport.objects.count(), before)
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            response = self.client.post(url, {"scope_id": self.asset_a.id, "file_format": "xlsx", "name": "Mine"})
        self.assertRedirects(response, reverse("pro_reporting_generated"), fetch_redirect_response=False)
        report = GeneratedReport.objects.get(name="Mine")
        self.assertEqual((report.requested_by, report.scope_type, report.scope_id, report.file_format),
                         (self.reader, "asset", self.asset_a.id, "xlsx"))
        self.assertEqual(len(callbacks), 1)

    def test_drawer_fragment(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_reporting_template_generate", args=[self.template.id]),
                                   headers={"x-requested-with": "XMLHttpRequest"})
        self.assertContains(response, "This template is generated for one item. Choose what it is about.")
        self.assertNotContains(response, "<html")

    def test_preview_is_authorized_and_sandboxed(self):
        url = reverse("pro_reporting_template_preview", args=[self.template.id])
        self.client.force_login(self.reader)
        assert_denied(self, self.client.get(url, {"scope_id": self.asset_b.id}))
        response = self.client.get(url, {"scope_id": self.asset_a.id})
        self.assertEqual(response.status_code, 200)
        self.assertIn("default-src 'none'", response["Content-Security-Policy"])
        self.assertContains(response, "A Critical")
        self.assertNotContains(response, "B Secret")
        chooser = self.client.get(url)
        self.assertContains(chooser, "Preview")
        block_url = reverse("pro_reporting_block_preview", args=[self.table.id])
        assert_denied(self, self.client.get(block_url, {"scope_id": self.asset_b.id}))

    def test_download_is_limited_to_the_requester_and_rechecks_access(self):
        report = self.make_report(self.reader, file_format="csv")
        url = reverse("pro_reporting_generated_download", args=[report.id])
        self.client.force_login(self.outsider)
        assert_denied(self, self.client.get(url))
        self.client.force_login(self.reader)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment;", response["Content-Disposition"])
        self.assertIn(b"A Critical", b"".join(response.streaming_content))
        self.asset_a.authorized_users.remove(self.reader)
        assert_denied(self, self.client.get(url))

    def test_cannot_download_or_delete_a_report_of_an_asset_you_cannot_view(self):
        report = self.make_report(self.admin, self.asset_b.id)
        self.client.force_login(self.reader)
        assert_denied(self, self.client.get(reverse("pro_reporting_generated_download", args=[report.id])))
        assert_denied(self, self.client.post(reverse("pro_reporting_generated_delete", args=[report.id])))
        self.assertTrue(GeneratedReport.objects.filter(pk=report.pk).exists())

    def test_delete_removes_the_file(self):
        report = self.make_report(self.reader)
        storage, name = report.file.storage, report.file.name
        self.assertTrue(storage.exists(name))
        self.client.force_login(self.reader)
        self.client.post(reverse("pro_reporting_generated_delete", args=[report.id]))
        self.assertFalse(GeneratedReport.objects.filter(pk=report.pk).exists())
        self.assertFalse(storage.exists(name))

    # ---- forms -------------------------------------------------------------------------------------------

    def test_block_form_validates_and_saves_configuration(self):
        self.client.force_login(self.admin)
        url = reverse("pro_reporting_block_add")
        data = {"name": "Crit table", "block_type": "tabular", "model_choice": "finding",
                "field_keys": ["title", "severity"], "fields_order": "severity,title", "ordering": "date",
                "direction": "desc", "variables": ["asset", "test"],
                "filter_field": ["severity", "date"], "filter_op": ["in", "within_days"],
                "filter_value": ["Critical,High", "30"]}
        response = self.client.post(url, data)
        self.assertEqual(response.status_code, 302, response.content[:2000])
        block = ReportBlock.objects.get(name="Crit table")
        self.assertEqual(block.config, {"model": "finding", "fields": ["severity", "title"], "ordering": "date",
                                        "direction": "desc"})
        self.assertEqual(block.variables, ["asset", "test"])
        self.assertEqual(block.filters, [{"field": "severity", "op": "in", "value": "Critical,High"},
                                         {"field": "date", "op": "within_days", "value": "30"}])
        bad = self.client.post(url, data | {"name": "Bad", "field_keys": ["description"], "filter_value": ["Nope", "30"]})
        self.assertEqual(bad.status_code, 200)
        self.assertContains(bad, "not available for Finding")
        self.assertFalse(ReportBlock.objects.filter(name="Bad").exists())

    def test_template_form_orders_blocks_and_new_block_appends(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_reporting_template_add"), {
            "name": "Ordered", "description": "", "theme": "", "blocks": [self.table.id, self.cover.id, self.table.id]})
        self.assertEqual(response.status_code, 302)
        template = ReportTemplate.objects.get(name="Ordered")
        self.assertEqual([b.id for b in services.template_blocks(template)], [self.table.id, self.cover.id,
                                                                              self.table.id])
        response = self.client.post(reverse("pro_reporting_block_add") + f"?template={template.id}", {
            "name": "Page break", "block_type": "stock", "stock_type": "page_break"})
        self.assertRedirects(response, reverse("pro_reporting_template_edit", args=[template.id]),
                             fetch_redirect_response=False)
        self.assertEqual(services.template_blocks(template)[-1].name, "Page break")
        invalid = self.client.post(reverse("pro_reporting_template_edit", args=[template.id]),
                                   {"name": "Ordered", "blocks": ["999999"]})
        self.assertContains(invalid, "Some blocks no longer exist")

    def test_duplicate_template(self):
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_reporting_template_duplicate", args=[self.template.id]))
        copy = ReportTemplate.objects.get(name="Unit Template (Copy)")
        self.assertEqual([b.id for b in services.template_blocks(copy)],
                         [b.id for b in services.template_blocks(self.template)])

    def test_theme_form_validates_colours(self):
        self.client.force_login(self.admin)
        url = reverse("pro_reporting_theme_add")
        base = {"name": "Brand", "primary_color": "#AABBCC", "secondary_color": "#55666a", "accent_color": "#cc3a00",
                "text_color": "#3d5155", "background_color": "#ffffff", "base_font_size": 12, "footer_text": "F",
                "show_page_numbers": "on"}
        bad = self.client.post(url, base | {"primary_color": "#zz;x}{"})
        self.assertEqual(bad.status_code, 200)
        self.assertContains(bad, "Enter a colour as #RRGGBB.")
        self.assertEqual(self.client.post(url, base).status_code, 302)
        self.assertEqual(ReportTheme.objects.get(name="Brand").primary_color, "#aabbcc")

    def test_theme_images_are_validated_and_inlined(self):
        import io  # noqa: PLC0415 -- only this test needs it

        from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: PLC0415 -- only this test needs it
        from PIL import Image  # noqa: PLC0415 -- only this test needs it

        buffer = io.BytesIO()
        Image.new("RGB", (4, 4), "#cc3a00").save(buffer, format="PNG")
        self.client.force_login(self.admin)
        base = {"name": "Logo", "primary_color": "#cc3a00", "secondary_color": "#55666a", "accent_color": "#cc3a00",
                "text_color": "#3d5155", "background_color": "#ffffff", "base_font_size": 11}
        fake = SimpleUploadedFile("logo.png", b"<svg onload=alert(1)>", content_type="image/png")
        bad = self.client.post(reverse("pro_reporting_theme_add"), base | {"header_image": fake})
        self.assertContains(bad, "Upload a PNG, JPEG, GIF or WebP image.")
        png = SimpleUploadedFile("logo.png", buffer.getvalue(), content_type="image/png")
        self.assertEqual(self.client.post(reverse("pro_reporting_theme_add"), base | {"header_image": png}).status_code,
                         302)
        theme = ReportTheme.objects.get(name="Logo")
        self.assertTrue(theme.header_image.name.startswith("pro_reporting/themes/"))
        template = self.make_template("Themed", [self.text], theme=theme)
        document = services.build_document(name="t", blocks=services.template_blocks(template), user=self.admin,
                                           scope=services.resolve_scope(self.admin, "asset", self.asset_a.id),
                                           theme=theme)
        from dojo.pro.reporting import writers  # noqa: PLC0415 -- only this test needs it
        self.assertIn('src="data:image/png;base64,', writers.write_html(document))

    def test_duplicate_block(self):
        self.client.force_login(self.reader)
        assert_denied(self, self.client.post(reverse("pro_reporting_block_duplicate", args=[self.table.id])))
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_reporting_block_duplicate", args=[self.table.id]))
        copy = ReportBlock.objects.get(name="Open findings (Copy)")
        self.assertEqual((copy.config, copy.variables, copy.filters),
                         (self.table.config, self.table.variables, self.table.filters))

    def test_list_query_count_is_constant(self):
        from django.db import connection  # noqa: PLC0415 -- only this test needs it
        from django.test.utils import CaptureQueriesContext  # noqa: PLC0415 -- only this test needs it

        self.client.force_login(self.admin)
        names = ("pro_reporting_generated", "pro_reporting_templates", "pro_reporting_blocks", "pro_reporting_themes")

        def measure():
            sizes = {}
            for name in names:
                with CaptureQueriesContext(connection) as queries:
                    self.assertEqual(self.client.get(reverse(name)).status_code, 200)
                sizes[name] = len(queries)
            return sizes

        GeneratedReport.objects.create(name="r0", requested_by=self.admin, file_format="csv")
        first = measure()
        for i in range(8):
            GeneratedReport.objects.create(name=f"r{i + 1}", requested_by=self.reader, file_format="json")
            ReportTheme.objects.create(name=f"t{i}")
            self.block(f"b{i}", "stock", {"stock_type": "page_break"})
            self.make_template(f"T{i}", [self.table])
        self.assertEqual(measure(), first)
