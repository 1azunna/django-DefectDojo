"""Tests for native finding connectors (FETCH engine) and the connector framework."""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import time, timedelta
from pathlib import Path
from unittest.mock import patch

import requests
from celery.exceptions import SoftTimeLimitExceeded
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Product, Product_Type, Test
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import (
    Engine,
    OperationStatus,
    OperationType,
    RecordKind,
    RecordState,
)
from dojo.pro.connectors.fetchers.base import (
    AuthError,
    CheckResult,
    FeatureDisabled,
    Fetcher,
    FetchError,
    Report,
    ReportBuffer,
    get_json,
    graphql_pages,
    paginate_link,
)
from dojo.pro.connectors.models import (
    UpstreamConnector,
    UpstreamRecord,
    UpstreamRecordTest,
)
from dojo.pro.connectors.registry import (
    SUPPORTED,
    ConnectorSpec,
    DiscoveredRecord,
    FieldSpec,
    SecretSpec,
    SubtypeSpec,
    subtype_on,
)
from dojo.pro.connectors.ui.forms import RecordForm, UpstreamConnectorForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import ConnectorWorldMixin

CLOUDFLARE_SCAN = (
    Path(__file__).resolve().parent.parent / "scans" / "cloudflare_insights" / "many_findings.json"
)


class FakeForkParser:

    """Test-only fork parser run through ConnectorImporter."""

    raise_exc: BaseException | None = None

    def __init__(self, options: dict | None = None):
        self.options = options or {}

    def get_findings(self, filename, test):
        if self.raise_exc is not None:
            raise self.raise_exc
        finding = Finding(
            test=test,
            title="Fake Fork Finding",
            severity="Medium",
            description=f"Parser options: {json.dumps(self.options, sort_keys=True)}",
            numerical_severity="S2",
        )
        return [finding]


def fake_secret_validator(secret: str):
    if not secret.startswith("valid-"):
        msg = "Secret must start with valid-"
        raise ValidationError(msg)


def fake_field_validator(value):
    if value == "invalid-val":
        msg = "Field value is invalid"
        raise ValidationError(msg)


def fake_form_validator(cleaned_data):
    if cleaned_data.get("opt_text") == "bad_combo":
        msg = "Bad combination of fields"
        raise ValidationError(msg)


class FakeFetcher(Fetcher):

    """Test fetcher returning customizable reports and discovery records."""

    discover_records = [
        DiscoveredRecord(
            vendor_id="proj-1",
            vendor_name="Project 1",
            kind=RecordKind.PROJECT,
            attributes={"tier": "premium", "team": "security", "ignore_me": "drop"},
        ),
        DiscoveredRecord(
            vendor_id="ten-1",
            vendor_name="Tenant 1",
            kind=RecordKind.TENANT,
            attributes={"account": "acct-1", "team": "devops"},
        ),
    ]
    fetch_reports: dict[str | tuple[str, str], Report | Exception] = {}
    raise_on_check: Exception | None = None
    raise_on_discover: Exception | None = None
    fetch_calls: list[tuple[str, str]] = []

    def check(self) -> CheckResult:
        if self.raise_on_check:
            raise self.raise_on_check
        return CheckResult(visible=len(self.discover_records), warnings=())

    def discover(self):
        if self.raise_on_discover:
            raise self.raise_on_discover
        return self.discover_records

    def fetch(self, record, subtype: SubtypeSpec) -> Report:
        self.fetch_calls.append((record.vendor_id, subtype.key))
        key = (record.vendor_id, subtype.key)
        if key in self.fetch_reports:
            val = self.fetch_reports[key]
            if isinstance(val, Exception):
                raise val
            return val
        if subtype.key in self.fetch_reports:
            val = self.fetch_reports[subtype.key]
            if isinstance(val, Exception):
                raise val
            return val
        if subtype.key == "cf":
            return Report(content=CLOUDFLARE_SCAN.read_bytes(), file_name="cf.json")
        return Report(content=b'{"findings": 1}', file_name="fork.json")


FAKE_SPEC = ConnectorSpec(
    key="fake_fetch",
    display_name="Fake Fetch Tool",
    engine=Engine.FETCH,
    fetcher="unittests.pro.test_connectors_framework.FakeFetcher",
    secret=SecretSpec(
        label="API Token",
        help_text="Token for fake tool",
        widget="password",
        max_length=900,
        validate="unittests.pro.test_connectors_framework.fake_secret_validator",
    ),
    location_default="https://api.fake.example.com",
    location_hosts=("api.fake.example.com", ".fake.example.com"),
    custom_attribute_keys=("tier", "team", "account"),
    missing_grace=timedelta(hours=2),
    subtypes=(
        SubtypeSpec(
            key="cf",
            label="Cloudflare Insights",
            scan_type="Cloudflare Insights",
            empty_report=b"[]",
            file_name="cf.json",
        ),
        SubtypeSpec(
            key="fork",
            label="Fork Subtype",
            scan_type="Fake Tool:Fork - Connectors Import",
            parser="unittests.pro.test_connectors_framework.FakeForkParser",
            empty_report=b"[]",
            file_name="fork.json",
            option="enable_fork",
            attribute="tier",
            attribute_value="premium",
        ),
    ),
    import_fields=(
        FieldSpec("opt_text", "Text Option", kind="text",
                  validate="unittests.pro.test_connectors_framework.fake_field_validator"),
        FieldSpec("opt_int", "Int Option", kind="int", min_value=1, max_value=100, default=10),
        FieldSpec("opt_bool", "Bool Option", kind="bool", default=True),
        FieldSpec("opt_choice", "Choice Option", kind="choice", choices=(("a", "Alpha"), ("b", "Beta")), default="a"),
        FieldSpec("opt_textarea", "Textarea Option", kind="textarea"),
        FieldSpec("opt_json", "JSON Option", kind="json"),
        FieldSpec("enable_fork", "Enable Fork Subtype", kind="bool", default=True),
        FieldSpec("disabled_opt", "Disabled Option", kind="text", disabled_reason="Feature not available"),
        FieldSpec("choice_with_disabled", "Choice with disabled", kind="choice",
                  choices=(("c1", "Choice 1"), ("c2", "Choice 2")),
                  disabled_choices={"c2": "Choice 2 disabled"}),
    ),
    validate_form="unittests.pro.test_connectors_framework.fake_form_validator",
    tenant_covers_projects=True,
)


class GeneratorFakeFetcher(FakeFetcher):

    """discover() is a generator, as WizFetcher.discover is: it can be iterated only once."""

    def discover(self):
        yield from self.discover_records


GENERATOR_SPEC = replace(FAKE_SPEC, key="fake_gen",
                         fetcher="unittests.pro.test_connectors_framework.GeneratorFakeFetcher")


def reset_fakes():
    """Reset the class-level state of the test fakes, so one test's setup never leaks into another module."""
    FakeFetcher.discover_records = [
        DiscoveredRecord(
            vendor_id="proj-1",
            vendor_name="Project 1",
            kind=RecordKind.PROJECT,
            attributes={"tier": "premium", "team": "security", "ignore_me": "drop"},
        ),
        DiscoveredRecord(
            vendor_id="ten-1",
            vendor_name="Tenant 1",
            kind=RecordKind.TENANT,
            attributes={"account": "acct-1", "team": "devops"},
        ),
    ]
    FakeFetcher.fetch_reports = {}
    FakeFetcher.raise_on_check = None
    FakeFetcher.raise_on_discover = None
    FakeFetcher.fetch_calls = []
    FakeForkParser.raise_exc = None


class ConnectorFrameworkTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        ssrf_patcher = patch("dojo.pro.connectors.services.validate_url_for_ssrf")
        ssrf_patcher.start()
        self.addCleanup(ssrf_patcher.stop)
        reset_fakes()
        self.addCleanup(reset_fakes)

    def _make_fetch_connector(self, **options_override) -> UpstreamConnector:
        options = {
            "opt_text": "hello",
            "opt_int": 42,
            "opt_bool": True,
            "opt_choice": "a",
            "opt_textarea": "some notes",
            "opt_json": '{"mode": "test"}',
            "enable_fork": True,
        }
        options.update(options_override)
        data = {
            "label": "Fake Tool Prod",
            "location": "https://api.fake.example.com",
            "secret": "valid-secret-123",
            "minimum_severity": "Info",
            "enabled": True,
            "sync_interval_hours": 24,
            "sync_time": time(0, 15),
            "discovery_interval_hours": 24,
            "discovery_time": time(0, 0),
            **options,
        }
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            return services.save_connector(FAKE_SPEC, data, user=self.admin)

    def test_discovery_stores_kind_and_attributes(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            services.execute_operation(op)

        proj = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
        self.assertEqual(RecordKind.PROJECT, proj.kind)
        self.assertEqual("premium", proj.attributes.get("tier"))
        self.assertEqual("security", proj.attributes.get("team"))

        ten = UpstreamRecord.objects.get(connector=connector, vendor_id="ten-1")
        self.assertEqual(RecordKind.TENANT, ten.kind)
        self.assertEqual("acct-1", ten.attributes.get("account"))

    def test_auto_map_of_a_generator_discovery_keeps_asset_and_organization_names(self):
        named_org = Product_Type.objects.create(name="CF10 Named Organization")
        self.assertNotEqual(named_org.id, self.prod_type.id)
        self.assertFalse(GENERATOR_SPEC.default_organization)
        FakeFetcher.discover_records = [
            DiscoveredRecord(vendor_id="gen-1", vendor_name="gen-vendor-name", kind=RecordKind.PROJECT,
                             asset_name="CF10 Asset Name", organization_name=named_org.name),
        ]
        data = {
            "label": "Generator Tool",
            "location": "https://api.fake.example.com",
            "secret": "valid-secret-123",
            "minimum_severity": "Info",
            "enabled": True,
            "sync_interval_hours": 24,
            "sync_time": time(0, 15),
            "discovery_interval_hours": 24,
            "discovery_time": time(0, 0),
            "auto_map": True,
            "auto_map_organization": self.prod_type,
        }
        with patch.dict(SUPPORTED, {"fake_gen": GENERATOR_SPEC}):
            connector = services.save_connector(GENERATOR_SPEC, data, user=self.admin)
            op = services.execute_operation(
                services.request_operation(connector, OperationType.DISCOVER, user=self.admin))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        record = connector.records.select_related("product").get(vendor_id="gen-1")
        self.assertEqual(record.state, RecordState.GOOD)
        self.assertIsNotNone(record.product)
        self.assertEqual(record.product.name, "CF10 Asset Name")
        self.assertEqual(record.product.prod_type_id, named_org.id)
        self.assertFalse(Product.objects.filter(name="gen-vendor-name").exists())

    def test_unknown_attribute_keys_are_dropped(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            services.execute_operation(op)

        proj = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
        # 'tier' and 'team' are in custom_attribute_keys, 'ignore_me' is not
        self.assertIn("tier", proj.attributes)
        self.assertIn("team", proj.attributes)
        self.assertNotIn("ignore_me", proj.attributes)

    def test_sync_imports_each_subtype_into_its_own_test(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            services.execute_operation(op)
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)

            # Both subtypes match: cf (always) and fork (tier=premium)
            self.assertEqual(2, record.tests.count())
            sync_op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            services.execute_operation(sync_op)

        record.refresh_from_db()
        self.assertIsNotNone(record.last_synced_at)
        cf_row = record.tests.get(subtype="cf")
        fork_row = record.tests.get(subtype="fork")
        self.assertIsNotNone(cf_row.test)
        self.assertIsNotNone(fork_row.test)
        self.assertNotEqual(cf_row.test_id, fork_row.test_id)
        # cf imported findings from Cloudflare scan, fork imported from FakeForkParser
        self.assertEqual("Cloudflare Insights", cf_row.test.test_type.name)
        self.assertEqual("Fake Tool:Fork - Connectors Import", fork_row.test.test_type.name)
        self.assertGreater(Finding.objects.filter(test=cf_row.test).count(), 0)
        self.assertEqual(1, Finding.objects.filter(test=fork_row.test).count())

    def test_second_sync_reimports_without_duplicates(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)

            # 1st sync
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))
            cf_test = record.tests.get(subtype="cf").test
            findings_count_1 = Finding.objects.filter(test=cf_test).count()

            # 2nd sync
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))
            findings_count_2 = Finding.objects.filter(test=cf_test).count()

        self.assertEqual(findings_count_1, findings_count_2)

    def test_deselected_subtype_closes_its_findings(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

            cf_test = record.tests.get(subtype="cf").test
            self.assertTrue(Finding.objects.filter(test=cf_test, active=True).exists())

            # Disable cf subtype on the record
            cf_row = record.tests.get(subtype="cf")
            cf_row.enabled = False
            cf_row.save()

            # Next sync closes findings of deselected subtype using empty_report
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertFalse(Finding.objects.filter(test=cf_test, active=True).exists())
        self.assertTrue(Finding.objects.filter(test=cf_test, is_mitigated=True).exists())

    def test_auth_error_fails_the_sync_once_without_retrying_each_record(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            services.map_record(UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1"), product=self.asset_a)
            services.map_record(UpstreamRecord.objects.get(connector=connector, vendor_id="ten-1"), product=self.asset_b)
            FakeFetcher.fetch_reports["cf"] = AuthError("401")
            FakeFetcher.fetch_reports["fork"] = AuthError("401")
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1, op.errors)
        self.assertEqual(len(FakeFetcher.fetch_calls), 1, FakeFetcher.fetch_calls)

    def test_soft_time_limit_in_a_fetch_times_the_sync_out(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            services.map_record(UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1"), product=self.asset_a)
            services.map_record(UpstreamRecord.objects.get(connector=connector, vendor_id="ten-1"), product=self.asset_b)
            FakeFetcher.fetch_reports["cf"] = SoftTimeLimitExceeded()
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(op.status, OperationStatus.TIMEOUT)
        self.assertEqual(len(FakeFetcher.fetch_calls), 1, FakeFetcher.fetch_calls)

    def test_soft_time_limit_while_closing_a_deselected_subtype_times_the_sync_out(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))
            self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
            self.assertIsNotNone(record.tests.get(subtype="fork").test_id)

            connector.options = {**connector.options, "enable_fork": False}
            connector.save()
            FakeForkParser.raise_exc = SoftTimeLimitExceeded()
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(op.status, OperationStatus.TIMEOUT, op.errors)

    def test_row_minimum_severity_below_the_connector_does_not_import_lower_findings(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            # The row was set to Low, then the connector was raised to High
            record.tests.filter(subtype="fork").update(minimum_severity="Low")
            UpstreamConnector.objects.filter(pk=connector.pk).update(minimum_severity="High")
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        fork_row = record.tests.get(subtype="fork")
        self.assertIsNotNone(fork_row.test_id)
        # FakeForkParser reports one Medium finding, below the connector's High
        self.assertFalse(Finding.objects.filter(test=fork_row.test).exists())

    def test_closing_a_deselected_subtype_uses_the_stricter_minimum_severity(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))
            record.tests.filter(subtype="fork").update(minimum_severity="Low")
            UpstreamConnector.objects.filter(pk=connector.pk).update(
                minimum_severity="High", options={**connector.options, "enable_fork": False})
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        close_row = op.imports.get(subtype="fork")
        self.assertTrue(close_row.succeeded)
        self.assertEqual(close_row.test_import.import_settings["minimum_severity"], "High")

    def test_failed_close_of_a_deselected_subtype_fails_the_sync(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))
            record.refresh_from_db()
            synced_at = record.last_synced_at
            cf_test = record.tests.get(subtype="cf").test
            record.tests.filter(subtype="cf").update(enabled=False)

            real_reimport = services.reimport_scan

            def reimport(*args, **kwargs):
                if kwargs.get("test") == cf_test:
                    msg = "close-old reimport broke"
                    raise RuntimeError(msg)
                return real_reimport(*args, **kwargs)

            with patch("dojo.pro.connectors.services.reimport_scan", side_effect=reimport):
                op = services.execute_operation(
                    services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(op.errors), 1, op.errors)
        self.assertIn("close-old reimport broke", op.errors[0])
        close_row = op.imports.get(subtype="cf")
        self.assertFalse(close_row.succeeded)
        self.assertIn("close-old reimport broke", close_row.error)
        self.assertTrue(op.imports.get(subtype="fork").succeeded)
        record.refresh_from_db()
        self.assertEqual(record.last_synced_at, synced_at)
        self.assertTrue(Finding.objects.filter(test=cf_test, active=True).exists())

    def test_failed_import_cleanup_keeps_another_records_empty_test_of_the_same_title(self):
        FakeFetcher.discover_records = [
            DiscoveredRecord(vendor_id="dup-1", vendor_name="Same Name", kind=RecordKind.PROJECT),
            DiscoveredRecord(vendor_id="dup-2", vendor_name="Same Name", kind=RecordKind.PROJECT),
        ]
        FakeFetcher.fetch_reports["cf"] = Report(content=b"[]", file_name="cf.json")
        connector = self._make_fetch_connector()
        real_import = services.import_scan
        created = []

        def import_scan(*args, **kwargs):
            result = real_import(*args, **kwargs)
            created.append(result.test.id)
            if len(created) == 2:
                # The second record's import creates its test, then fails
                msg = "import broke after creating the test"
                raise RuntimeError(msg)
            return result

        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            records = list(connector.records.order_by("vendor_id"))
            for record in records:
                services.map_record(record, product=self.asset_a)
            with patch("dojo.pro.connectors.services.import_scan", side_effect=import_scan):
                op = services.execute_operation(
                    services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertEqual(len(created), 2)
        first_test = Test.objects.filter(id=created[0]).first()
        self.assertIsNotNone(first_test, "the first record's empty test was deleted")
        self.assertFalse(Finding.objects.filter(test=first_test).exists())
        self.assertFalse(Test.objects.filter(id=created[1]).exists())
        self.assertEqual(first_test.title, "Same Name (Cloudflare Insights)")

    def test_feature_disabled_skips_and_closes_nothing(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

            cf_test = record.tests.get(subtype="cf").test
            active_count = Finding.objects.filter(test=cf_test, active=True).count()
            self.assertGreater(active_count, 0)

            # FeatureDisabled raised for cf subtype
            FakeFetcher.fetch_reports["cf"] = FeatureDisabled("Cloudflare feature disabled on account")
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        # Findings are untouched, nothing closed
        self.assertEqual(active_count, Finding.objects.filter(test=cf_test, active=True).count())

    def test_failure_mid_pagination_fails_record_and_closes_nothing(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

            cf_test = record.tests.get(subtype="cf").test
            active_count = Finding.objects.filter(test=cf_test, active=True).count()

            # FetchError raised mid-fetch
            FakeFetcher.fetch_reports["cf"] = FetchError("Connection terminated mid-stream", status=500)
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            services.execute_operation(op)

        # Record subtype failed but existing findings remain intact
        self.assertEqual(active_count, Finding.objects.filter(test=cf_test, active=True).count())
        op.refresh_from_db()
        self.assertTrue(any("Connection terminated" in str(err) for err in op.errors))

    def test_oversized_report_fails_record(self):
        buf = ReportBuffer(record_label="test-record", max_bytes=100)
        with self.assertRaises(FetchError) as ctx:
            buf.write(b"a" * 150)
        self.assertIn("larger than 50 MB", str(ctx.exception))

    def test_budget_defers_remaining_records(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            proj = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            ten = UpstreamRecord.objects.get(connector=connector, vendor_id="ten-1")
            services.map_record(proj, product=self.asset_a)
            services.map_record(ten, product=self.asset_b)

            # Deadline in the past so records are deferred
            orig_fetch_context = services.fetch_context

            def expired_fetch_context(conn, sp):
                c = orig_fetch_context(conn, sp)
                return replace(c, deadline=0.0)

            with patch("dojo.pro.connectors.services.fetch_context", side_effect=expired_fetch_context):
                op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
                services.execute_operation(op)

        op.refresh_from_db()
        self.assertGreater(op.summary.get("deferred", 0), 0)
        self.assertTrue(any("deferred to the next run" in w for w in op.warnings))

    def test_missing_grace_delays_missing(self):
        connector = self._make_fetch_connector()
        now = timezone.now()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)

            # 1. Missing from discovery, but within grace period (1 hour < 2 hours grace)
            record.last_seen = now - timedelta(hours=1)
            record.save()
            FakeFetcher.discover_records = []
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record.refresh_from_db()
            self.assertEqual(RecordState.GOOD, record.state)

            # 2. Missing from discovery past grace period (3 hours > 2 hours grace)
            record.last_seen = now - timedelta(hours=3)
            record.save()
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record.refresh_from_db()
            self.assertEqual(RecordState.MISSING, record.state)

    def test_deleted_test_skips_until_remap(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

            cf_row = record.tests.get(subtype="cf")
            test_id = cf_row.test_id
            Test.objects.filter(id=test_id).delete()

            cf_row.refresh_from_db()
            self.assertIsNone(cf_row.test)
            self.assertIsNotNone(cf_row.imported_at)

            # Run sync again
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            services.execute_operation(op)

        import_row = op.imports.get(record=record, subtype="cf")
        self.assertIn("underlying test was deleted", import_row.skipped_reason)

    def test_remap_to_another_asset_re_enables_a_row_whose_test_was_deleted(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

            Test.objects.filter(id__in=record.tests.values_list("test_id", flat=True)).delete()
            cf_row = record.tests.get(subtype="cf")
            self.assertIsNone(cf_row.test_id)
            self.assertIsNotNone(cf_row.imported_at)

            # The record has no tests left, so the cross-asset remap takes its no-tests branch
            services.remap_record(record, product=self.asset_b, user=self.admin)
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        import_row = op.imports.get(record=record, subtype="cf")
        self.assertEqual(import_row.skipped_reason, "")
        self.assertTrue(import_row.succeeded)
        cf_row.refresh_from_db()
        self.assertIsNotNone(cf_row.test_id)
        self.assertEqual(cf_row.test.engagement.product_id, self.asset_b.id)

    def test_fork_parser_runs_through_connector_importer(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))

        fork_row = record.tests.get(subtype="fork")
        finding = Finding.objects.get(test=fork_row.test)
        self.assertEqual("Fake Fork Finding", finding.title)
        self.assertIn("hello", finding.description)

    def test_options_round_trip_and_secret_never_rendered(self):
        connector = self._make_fetch_connector()
        self.assertEqual("hello", connector.options.get("opt_text"))
        self.assertEqual(42, connector.options.get("opt_int"))
        self.assertEqual(True, connector.options.get("opt_bool"))
        self.assertEqual("a", connector.options.get("opt_choice"))

        self.client.force_login(self.admin)
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            response = self.client.get(reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}))

        self.assertEqual(200, response.status_code)
        self.assertContains(response, 'value="hello"')
        self.assertContains(response, 'value="42"')
        # Secret must never be in response HTML
        self.assertNotContains(response, "valid-secret-123")

    def test_secret_validator_rejects_bad_value(self):
        form_data = {
            "label": "Test Bad Secret",
            "location": "https://api.fake.example.com",
            "secret": "invalid-secret",
            "minimum_severity": "Info",
            "discovery_interval_hours": 24,
            "discovery_hour": 12,
            "discovery_minute": 0,
            "discovery_ampm": "AM",
            "sync_interval_hours": 24,
            "sync_hour": 1,
            "sync_minute": 0,
            "sync_ampm": "AM",
        }
        form = UpstreamConnectorForm(form_data, spec=FAKE_SPEC)
        self.assertFalse(form.is_valid())
        self.assertIn("Secret must start with valid-", form.errors.get("secret", []))

    def test_location_outside_allowed_hosts_is_refused(self):
        form_data = {
            "label": "Test Bad Location",
            "location": "https://evil.example.com",
            "secret": "valid-secret-123",
            "minimum_severity": "Info",
            "discovery_interval_hours": 24,
            "discovery_hour": 12,
            "discovery_minute": 0,
            "discovery_ampm": "AM",
            "sync_interval_hours": 24,
            "sync_hour": 1,
            "sync_minute": 0,
            "sync_ampm": "AM",
        }
        form = UpstreamConnectorForm(form_data, spec=FAKE_SPEC)
        self.assertFalse(form.is_valid())
        self.assertTrue(any("only sends its credentials to" in err for err in form.errors.get("location", [])))

    def test_record_test_setter_writes_the_default_row(self):
        connector = self._make_fetch_connector()
        record = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="mig-test",
            vendor_name="Migration Test",
            kind=RecordKind.PROJECT,
        )
        test_obj = Test.objects.create(
            title="Old Test",
            test_type=self.test_type,
            engagement=self.asset_a.engagement_set.first(),
            target_start=timezone.now(),
            target_end=timezone.now(),
        )
        record.test = test_obj
        self.assertEqual(test_obj, record.primary_test)
        self.assertEqual(test_obj, record.test)
        self.assertTrue(UpstreamRecordTest.objects.filter(record=record, subtype="default", test=test_obj).exists())

    def test_subtype_option_and_attribute_rules(self):
        # 1. Option rule: subtype_on
        self.assertTrue(subtype_on(FAKE_SPEC.subtypes[0], {}))
        self.assertTrue(subtype_on(FAKE_SPEC.subtypes[1], {"enable_fork": True}))
        self.assertFalse(subtype_on(FAKE_SPEC.subtypes[1], {"enable_fork": False}))

        # 2. Attribute rule in map_record:
        # proj-1 has tier="premium" -> matches fork subtype
        # ten-1 has tier="" (no tier attribute) -> does NOT match fork subtype
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            proj = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            ten = UpstreamRecord.objects.get(connector=connector, vendor_id="ten-1")
            services.map_record(proj, product=self.asset_a)
            services.map_record(ten, product=self.asset_b)

        self.assertEqual({"cf", "fork"}, set(proj.tests.values_list("subtype", flat=True)))
        self.assertEqual({"cf"}, set(ten.tests.values_list("subtype", flat=True)))

    def test_field_and_form_validators_run(self):
        # Field validator on opt_text
        form_data = {
            "label": "Test Field Validator",
            "location": "https://api.fake.example.com",
            "secret": "valid-secret-123",
            "opt_text": "invalid-val",
            "minimum_severity": "Info",
            "discovery_interval_hours": 24,
            "discovery_hour": 12,
            "discovery_minute": 0,
            "discovery_ampm": "AM",
            "sync_interval_hours": 24,
            "sync_hour": 1,
            "sync_minute": 0,
            "sync_ampm": "AM",
        }
        form = UpstreamConnectorForm(form_data, spec=FAKE_SPEC)
        self.assertFalse(form.is_valid())
        self.assertIn("Field value is invalid", form.errors.get("opt_text", []))

        # Form validator on bad_combo
        form_data["opt_text"] = "bad_combo"
        form = UpstreamConnectorForm(form_data, spec=FAKE_SPEC)
        self.assertFalse(form.is_valid())
        self.assertIn("Bad combination of fields", form.non_field_errors())

    def test_tenant_and_project_mapping_warns(self):
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            proj = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            ten = UpstreamRecord.objects.get(connector=connector, vendor_id="ten-1")

            # Map project record first
            services.map_record(proj, product=self.asset_a)

            # Map tenant record -> warning should be added
            form = RecordForm({"state": RecordState.GOOD, "product": self.asset_b.id},
                              products=self.asset_b.__class__.objects.all(), record=ten)
            self.assertTrue(form.is_valid())
            self.assertTrue(any("imports them twice" in w for w in form.warnings))

    def test_cross_host_redirect_is_refused(self):
        ctx = services.fetch_context(self._make_fetch_connector(), FAKE_SPEC)
        # Mock requests.Session.request to simulate a 302 redirect to a different host
        resp1 = requests.Response()
        resp1.status_code = 302
        resp1.headers["Location"] = "https://evil.attacker.com/steal"

        with patch.object(ctx.session, "request", return_value=resp1):
            with self.assertRaises(FetchError) as cm:
                get_json(ctx, "https://api.fake.example.com/data")
            self.assertIn("Cross-host redirect to https://evil.attacker.com/steal is refused", str(cm.exception))

    def test_fetch_context_repr_hides_secret(self):
        ctx = services.fetch_context(self._make_fetch_connector(), FAKE_SPEC)
        self.assertEqual(ctx.secret, "valid-secret-123")
        self.assertNotIn("valid-secret-123", repr(ctx))
        self.assertNotIn("valid-secret-123", str(ctx))
        self.assertIn("api.fake.example.com", repr(ctx))

    def test_paginate_link_refuses_cross_host_next_link(self):
        ctx = services.fetch_context(self._make_fetch_connector(), FAKE_SPEC)
        calls = []

        def transport(method, url, **kwargs):
            calls.append(url)
            resp = requests.Response()
            resp.status_code = 200
            resp.url = url
            resp.headers["Content-Type"] = "application/json"
            resp.headers["Link"] = '<https://evil.attacker.com/data?page=2>; rel="next"'
            resp._content = b'[{"id": 1}]'
            return resp

        with patch.object(ctx.session, "request", side_effect=transport), self.assertRaises(FetchError):
            list(paginate_link(ctx, "https://api.fake.example.com/data"))
        self.assertEqual(calls, ["https://api.fake.example.com/data"])

    def test_get_json_raises_on_html_200(self):
        ctx = services.fetch_context(self._make_fetch_connector(), FAKE_SPEC)
        resp = requests.Response()
        resp.status_code = 200
        resp.headers["Content-Type"] = "text/html"
        resp._content = b"<html><body>Access Denied - WAF</body></html>"

        with patch.object(ctx.session, "request", return_value=resp):
            with self.assertRaises(FetchError) as cm:
                get_json(ctx, "https://api.fake.example.com/data")
            self.assertIn("received non-JSON", str(cm.exception))

    def test_get_json_raises_on_redirect_missing_location(self):
        ctx = services.fetch_context(self._make_fetch_connector(), FAKE_SPEC)
        resp = requests.Response()
        resp.status_code = 302

        with patch.object(ctx.session, "request", return_value=resp):
            with self.assertRaises(FetchError) as cm:
                get_json(ctx, "https://api.fake.example.com/data")
            self.assertIn("missing Location header", str(cm.exception))

    def test_get_json_raises_on_redirect_exhaustion(self):
        ctx = services.fetch_context(self._make_fetch_connector(), FAKE_SPEC)
        resp = requests.Response()
        resp.status_code = 302
        resp.headers["Location"] = "https://api.fake.example.com/data"

        with patch.object(ctx.session, "request", return_value=resp):
            with self.assertRaises(FetchError) as cm:
                get_json(ctx, "https://api.fake.example.com/data")
            self.assertIn("Too many redirects", str(cm.exception))

    def test_graphql_pages_raises_when_connection_path_missing(self):
        ctx = services.fetch_context(self._make_fetch_connector(), FAKE_SPEC)
        resp = requests.Response()
        resp.status_code = 200
        resp.headers["Content-Type"] = "application/json"
        resp._content = json.dumps({"data": {"wrongField": {}}}).encode("utf-8")

        with patch.object(ctx.session, "request", return_value=resp):
            with self.assertRaises(FetchError) as cm:
                list(graphql_pages(ctx, "https://api.fake.example.com/graphql", "query {}", {},
                                   connection_path="repository.vulnerabilityAlerts"))
            self.assertIn("not found in response", str(cm.exception))

    def test_add_record_by_key_is_refused_for_fetch_specs(self):
        connector = self._make_fetch_connector()
        self.client.force_login(self.admin)
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            response = self.client.post(
                reverse("pro_connectors_upstream_record_add", kwargs={"cid": connector.id}),
                data={"vendor_id": "manual-1", "product": self.asset_a.id},
            )
        self.assertEqual(404, response.status_code)

    def test_views_never_call_a_fetcher(self):
        connector = self._make_fetch_connector()
        self.client.force_login(self.admin)

        with patch.object(FakeFetcher, "fetch") as mock_fetch, \
             patch.object(FakeFetcher, "discover") as mock_discover, \
             patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):

            self.client.get(reverse("pro_connectors_upstream"))
            self.client.get(reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}))
            self.client.get(reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}) + "?view=operations")
            self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "fake_fetch"}))
            self.client.get(reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}))

            with patch("dojo.pro.connectors.services.dojo_dispatch_task"):
                self.client.post(reverse("pro_connectors_upstream_run",
                                         kwargs={"cid": connector.id, "operation": "sync"}))
                self.client.post(reverse("pro_connectors_upstream_run",
                                         kwargs={"cid": connector.id, "operation": "discover"}))

            mock_fetch.assert_not_called()
            mock_discover.assert_not_called()

    def test_upstream_new_renders_all_field_kinds_and_checks_permissions(self):
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            # 1. Staff user has access
            self.client.force_login(self.staff)
            response = self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "fake_fetch"}))
            self.assertEqual(200, response.status_code)
            # Renders all field kinds:
            # text
            self.assertContains(response, 'name="opt_text"')
            # int
            self.assertContains(response, 'name="opt_int"')
            # bool
            self.assertContains(response, 'name="opt_bool"')
            # choice
            self.assertContains(response, 'name="opt_choice"')
            # textarea
            self.assertContains(response, 'name="opt_textarea"')
            # json
            self.assertContains(response, 'name="opt_json"')
            # disabled reason
            self.assertContains(response, "Feature not available")
            # disabled choice
            self.assertContains(response, "Choice 2 disabled")

            # 2. User without ADD_PERMISSION gets 403 (or 400 with custom unauthorized view)
            self.client.force_login(self.reader)
            response_forbidden = self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "fake_fetch"}))
            self.assertIn(response_forbidden.status_code, (400, 403))

    def test_record_edit_create_new_asset_post(self):
        from dojo.pro.connectors.constants import RemapMode  # noqa: PLC0415
        connector = self._make_fetch_connector()
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            proj = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")

            self.client.force_login(self.admin)
            url = reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": proj.id})
            post_data = {
                "product": "__new__",
                "asset_name": "Newly Created Asset",
                "organization": self.prod_type.id,
                "state": RecordState.GOOD,
                "remap_findings": RemapMode.MOVE,
            }
            response = self.client.post(url, post_data, follow=True)
            self.assertEqual(response.status_code, 200)
            proj.refresh_from_db()
            self.assertIsNotNone(proj.product)
            self.assertEqual(proj.product.name, "Newly Created Asset")
