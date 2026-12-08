"""Per-subtype minimum severity (Per Scan Type defaults), the 'cannot be modified' help and editable GHAS severity."""
from __future__ import annotations

from datetime import time
from unittest.mock import patch

from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType
from dojo.pro.connectors.models import UpstreamConnector, UpstreamRecord
from dojo.pro.connectors.registry import SUPPORTED, get_spec
from dojo.pro.connectors.ui.forms import IMMUTABLE_HELP, UpstreamConnectorForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.connector_fakes import FakeFetcher as GenericFakeFetcher
from unittests.pro.connector_fakes import finding
from unittests.pro.test_connectors_framework import FAKE_SPEC, FakeFetcher, reset_fakes
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin

GHAS_SUBTYPES = ("code_scanning", "dependabot", "secret_scanning", "issues")


class SubtypeDefaultsTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        ssrf_patcher = patch(SSRF_CHECK)
        ssrf_patcher.start()
        self.addCleanup(ssrf_patcher.stop)
        reset_fakes()
        self.addCleanup(reset_fakes)
        self.client.force_login(self.admin)

    def _make_fetch_connector(self, **extra) -> UpstreamConnector:
        data = {"label": "Fake Tool Prod", "location": "https://api.fake.example.com", "secret": "valid-secret-123",
                "minimum_severity": "Info", "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15),
                "discovery_interval_hours": 24, "discovery_time": time(0, 0), "opt_int": 42, "enable_fork": True,
                **extra}
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            return services.save_connector(FAKE_SPEC, data, user=self.admin)

    def _make_ghas_connector(self, **extra) -> UpstreamConnector:
        data = {"label": "GHAS Connector", "location": "https://api.github.com", "secret": "ghp-test-token",
                "minimum_severity": "Info", "enabled": True, "sync_interval_hours": 24, "sync_time": time(0, 15),
                "discovery_interval_hours": 24, "discovery_time": time(0, 0), "organization": "test-org",
                "issue_labels": "security", "default_issue_severity": "Medium", **extra}
        return services.save_connector(get_spec("github-security"), data, user=self.admin)

    def _ghas_edit_post(self, connector, **overrides):
        data = {"secret": "", "location": "https://api.github.com", "label": "GHAS Connector",
                "minimum_severity": "Info", "enabled": "on", "organization": "test-org", "issue_labels": "security",
                "issue_severity_labels": "", "default_issue_severity": "Medium",
                "discovery_interval_hours": "24", "discovery_hour": "12", "discovery_minute": "0",
                "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12", "sync_minute": "15",
                "sync_ampm": "AM"}
        for key in GHAS_SUBTYPES:
            data[f"subtype_{key}_enabled"] = "on"
            data[f"subtype_{key}_minimum_severity"] = ""
        data.update(overrides)
        return self.client.post(reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}), data)

    # (a) Per-subtype minimum severity --------------------------------------------------------------------------

    def test_mapping_starts_each_subtype_row_from_the_connector_defaults(self):
        connector = self._make_fetch_connector()
        UpstreamConnector.objects.filter(pk=connector.pk).update(subtype_defaults={
            "cf": {"enabled": False, "minimum_severity": ""},
            "fork": {"enabled": True, "minimum_severity": "High"},
        })
        connector.refresh_from_db()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            rows = {row.subtype: (row.enabled, row.minimum_severity) for row in record.tests.all()}
            self.assertEqual({"cf": (False, ""), "fork": (True, "High")}, rows)
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        # The disabled subtype is never fetched; the other imports at its own, stricter minimum
        self.assertEqual([("proj-1", "fork")], FakeFetcher.fetch_calls)
        fork_import = op.imports.get(subtype="fork")
        self.assertEqual("High", fork_import.test_import.import_settings["minimum_severity"])
        # FakeForkParser reports one Medium finding, below the row's High
        self.assertFalse(Finding.objects.filter(test=fork_import.test).exists())

    def test_single_subtype_sync_imports_at_the_stricter_row_minimum(self):
        connector = self.make_connector()  # the generic test connector, minimum severity Info
        record = services.add_record(connector, vendor_id="asset-1", vendor_name="Main site", product=self.asset_a)
        record.tests.filter(subtype="default").update(minimum_severity="Critical")
        GenericFakeFetcher.findings["asset-1"] = [finding("RCE", "Critical"), finding("XSS", "Medium"),
                                                  finding("Banner", "Info")]
        op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
        with patch(SSRF_CHECK), patch("dojo.pro.connectors.services.dojo_dispatch_task"):
            op = services.execute_operation(op.id)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        item = op.imports.get()
        self.assertEqual("Critical", item.test_import.import_settings["minimum_severity"])
        severities = set(Finding.objects.filter(test=item.test).values_list("severity", flat=True))
        self.assertLessEqual(severities, {"Critical"}, severities)

    def test_connector_form_saves_per_scan_type_defaults(self):
        connector = self._make_ghas_connector()
        response = self._ghas_edit_post(connector, minimum_severity="Low",
                                        subtype_dependabot_enabled="",
                                        subtype_code_scanning_minimum_severity="High")
        self.assertRedirects(response, reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}),
                             fetch_redirect_response=False)
        connector.refresh_from_db()
        self.assertEqual("Low", connector.minimum_severity)
        self.assertEqual({"enabled": True, "minimum_severity": "High"}, connector.subtype_defaults["code_scanning"])
        self.assertEqual({"enabled": False, "minimum_severity": ""}, connector.subtype_defaults["dependabot"])
        self.assertEqual({"enabled": True, "minimum_severity": ""}, connector.subtype_defaults["secret_scanning"])

        record = services.add_record(connector, vendor_id="101", vendor_name="repo-1", product=self.asset_a)
        rows = {row.subtype: (row.enabled, row.minimum_severity) for row in record.tests.all()}
        self.assertEqual((True, "High"), rows["code_scanning"])
        self.assertEqual((False, ""), rows["dependabot"])

        page = self.client.get(reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}))
        self.assertEqual(["code_scanning", "dependabot", "secret_scanning", "issues"],
                         [s.key for s in page.context["form"].subtype_specs])
        self.assertEqual("High", page.context["form"]["subtype_code_scanning_minimum_severity"].value())
        self.assertFalse(page.context["form"]["subtype_dependabot_enabled"].value())

    def test_subtype_override_below_the_connector_minimum_is_refused(self):
        connector = self._make_ghas_connector()
        response = self._ghas_edit_post(connector, minimum_severity="High",
                                        subtype_dependabot_minimum_severity="Low")
        self.assertEqual(200, response.status_code)
        self.assertIn("subtype_dependabot_minimum_severity", response.context["form"].errors)
        connector.refresh_from_db()
        self.assertEqual("Info", connector.minimum_severity)
        self.assertEqual({}, connector.subtype_defaults)

    def test_a_post_without_the_per_scan_type_table_keeps_the_stored_defaults(self):
        stored = {"dependabot": {"enabled": False, "minimum_severity": "High"}}
        connector = self._make_ghas_connector(subtype_defaults=stored)
        post = {key: value for key, value in self._ghas_post_data().items() if not key.startswith("subtype_")}
        form = UpstreamConnectorForm(post, spec=get_spec("github-security"), connector=connector, user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertNotIn("subtype_defaults", form.cleaned_data)
        services.save_connector(get_spec("github-security"), form.cleaned_data, user=self.admin, connector=connector)
        connector.refresh_from_db()
        self.assertEqual(stored, connector.subtype_defaults)

    def _ghas_post_data(self):
        return {"secret": "", "location": "https://api.github.com", "label": "GHAS Connector",
                "minimum_severity": "Info", "enabled": "on", "organization": "test-org", "issue_labels": "security",
                "default_issue_severity": "Medium", "discovery_interval_hours": "24", "discovery_hour": "12",
                "discovery_minute": "0", "discovery_ampm": "AM", "sync_interval_hours": "24", "sync_hour": "12",
                "sync_minute": "15", "sync_ampm": "AM"}

    def test_apply_copies_the_defaults_onto_existing_records(self):
        connector = self._make_ghas_connector()
        first = services.add_record(connector, vendor_id="101", vendor_name="repo-1", product=self.asset_a)
        second = services.add_record(connector, vendor_id="102", vendor_name="repo-2", product=self.asset_b)
        # second's code-scanning test was deleted after an import: only re-mapping re-enables it
        second.tests.filter(subtype="code_scanning").update(enabled=False, imported_at=timezone.now())
        UpstreamConnector.objects.filter(pk=connector.pk).update(subtype_defaults={
            "code_scanning": {"enabled": True, "minimum_severity": "Medium"},
            "secret_scanning": {"enabled": False, "minimum_severity": ""},
        })

        response = self.client.post(reverse("pro_connectors_upstream_apply_subtype_defaults",
                                            kwargs={"cid": connector.id}))

        self.assertRedirects(response, reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}),
                             fetch_redirect_response=False)
        rows_1 = {row.subtype: (row.enabled, row.minimum_severity) for row in first.tests.all()}
        rows_2 = {row.subtype: (row.enabled, row.minimum_severity) for row in second.tests.all()}
        self.assertEqual({"code_scanning": (True, "Medium"), "dependabot": (True, ""),
                          "secret_scanning": (False, ""), "issues": (True, "")}, rows_1)
        self.assertEqual((False, "Medium"), rows_2["code_scanning"])
        self.assertEqual((False, ""), rows_2["secret_scanning"])

    def test_apply_leaves_another_connectors_records_untouched(self):
        connector = self._make_ghas_connector()
        other = self._make_ghas_connector(label="GHAS Other")
        services.add_record(connector, vendor_id="101", vendor_name="repo-1", product=self.asset_a)
        other_record = services.add_record(other, vendor_id="101", vendor_name="repo-1", product=self.asset_b)
        other_record.tests.filter(subtype="dependabot").update(minimum_severity="Low")
        before = {row.subtype: (row.enabled, row.minimum_severity) for row in other_record.tests.all()}
        UpstreamConnector.objects.filter(pk=connector.pk).update(subtype_defaults={
            "code_scanning": {"enabled": False, "minimum_severity": ""},
            "dependabot": {"enabled": True, "minimum_severity": "Critical"},
        })

        response = self.client.post(reverse("pro_connectors_upstream_apply_subtype_defaults",
                                            kwargs={"cid": connector.id}))

        self.assertEqual(302, response.status_code)
        record = UpstreamRecord.objects.get(connector=connector)
        self.assertEqual((False, ""), (record.tests.get(subtype="code_scanning").enabled,
                                       record.tests.get(subtype="code_scanning").minimum_severity))
        self.assertEqual("Critical", record.tests.get(subtype="dependabot").minimum_severity)
        self.assertEqual(before, {row.subtype: (row.enabled, row.minimum_severity)
                                  for row in other_record.tests.all()})

    def test_closing_a_subtype_deselected_by_apply_uses_its_stricter_row_minimum(self):
        connector = self._make_fetch_connector()
        UpstreamConnector.objects.filter(pk=connector.pk).update(subtype_defaults={
            "fork": {"enabled": True, "minimum_severity": "High"}})
        connector.refresh_from_db()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))
            # The per-scan-type table now turns fork off, at the same High override, over a connector at Info
            UpstreamConnector.objects.filter(pk=connector.pk).update(subtype_defaults={
                "fork": {"enabled": False, "minimum_severity": "High"}})
            connector.refresh_from_db()
            services.apply_subtype_defaults(connector)
            self.assertEqual((False, "High"), (record.tests.get(subtype="fork").enabled,
                                               record.tests.get(subtype="fork").minimum_severity))
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        close_row = op.imports.get(subtype="fork")
        self.assertTrue(close_row.succeeded)
        self.assertTrue(close_row.reimport)
        self.assertEqual("High", close_row.test_import.import_settings["minimum_severity"])

    def test_apply_needs_the_change_permission(self):
        connector = self._make_ghas_connector()
        services.add_record(connector, vendor_id="101", vendor_name="repo-1", product=self.asset_a)
        UpstreamConnector.objects.filter(pk=connector.pk).update(subtype_defaults={
            "dependabot": {"enabled": False, "minimum_severity": ""}})
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_connectors_upstream_apply_subtype_defaults",
                                            kwargs={"cid": connector.id}))
        self.assertIn(response.status_code, (400, 403))
        self.assertTrue(UpstreamRecord.objects.get(connector=connector).tests.get(subtype="dependabot").enabled)

    # (b) The 'cannot be modified' help ----------------------------------------------------------------------------

    def test_only_fields_locked_after_creation_say_they_cannot_be_modified(self):
        locked_seen = 0
        for key, spec in SUPPORTED.items():
            form = UpstreamConnectorForm(spec=spec, user=self.admin)
            locked = {*spec.immutable_fields, *(f.name for f in spec.import_fields if f.immutable)}
            for name, field in form.fields.items():
                says_locked = str(IMMUTABLE_HELP) in str(field.help_text)
                self.assertEqual(name in locked, says_locked, f"{key}.{name}: {field.help_text}")
                locked_seen += says_locked
        self.assertGreater(locked_seen, 0)  # Wiz's Minimum Severity is locked, so the check is not vacuous

    def test_wiz_minimum_severity_says_it_cannot_be_modified(self):
        spec = get_spec("wiz")
        new_form = UpstreamConnectorForm(spec=spec, user=self.admin)
        self.assertIn(str(IMMUTABLE_HELP), str(new_form.fields["minimum_severity"].help_text))
        self.assertFalse(new_form.fields["minimum_severity"].disabled)

    # (c) GitHub Advanced Security's Minimum Severity stays editable ------------------------------------------------

    def test_github_security_minimum_severity_stays_editable(self):
        connector = self._make_ghas_connector()
        form = UpstreamConnectorForm(spec=get_spec("github-security"), connector=connector, user=self.admin)
        field = form.fields["minimum_severity"]
        self.assertFalse(field.disabled)
        self.assertNotIn(str(IMMUTABLE_HELP), str(field.help_text))

        response = self._ghas_edit_post(connector, minimum_severity="Critical")

        self.assertEqual(302, response.status_code)
        connector.refresh_from_db()
        self.assertEqual("Critical", connector.minimum_severity)
