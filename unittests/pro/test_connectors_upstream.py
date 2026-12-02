"""Upstream connectors: catalog, configuration (secrets), records, sync through the OSS importer, health."""
import json
from datetime import datetime, time, timedelta
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Engagement, Product_API_Scan_Configuration, Test, Test_Import, Tool_Configuration
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import Engine, Health, OperationStatus, OperationTrigger, OperationType, RecordState
from dojo.pro.connectors.models import UpstreamConnector, UpstreamOperation, UpstreamRecord
from dojo.pro.connectors.queries import connector_tiles, health_of
from dojo.pro.connectors.registry import SUPPORTED, catalog, get_spec
from dojo.tools.api_cobalt.api_client import CobaltAPI
from dojo.utils import prepare_for_view
from dojo.utils_ssrf import SSRFError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

SECRET = "cobalt-test-secret-value"
DISPATCH = "dojo.pro.connectors.services.dojo_dispatch_task"
SSRF_CHECK = "dojo.pro.connectors.egress.check_url"
COBALT_SCAN = Path(__file__).resolve().parent.parent / "scans" / "api_cobalt" / "cobalt_api_many_vul.json"


def assert_denied(test, response):
    """OSS renders PermissionDenied with the 403 page and status 400 (dojo.views.custom_unauthorized_view)."""
    test.assertIn(response.status_code, (400, 403))


def counts():
    return (UpstreamConnector.objects.count(), UpstreamRecord.objects.count(), UpstreamOperation.objects.count(),
            Tool_Configuration.objects.count(), Product_API_Scan_Configuration.objects.count(),
            Engagement.objects.count(), Test.objects.count())


def connector_data(**overrides):
    data = {"secret": SECRET, "location": "", "label": "Cobalt Prod", "minimum_severity": "Info", "enabled": "on",
            "organization_token": "org-token-1", "issue_types": ["VULNERABILITY", "HOTSPOT"],
            "discovery_interval_hours": "24", "discovery_hour": "12",
            "discovery_minute": "0", "discovery_ampm": "AM", "sync_interval_hours": "6", "sync_hour": "1",
            "sync_minute": "15", "sync_ampm": "AM"}
    data.update(overrides)
    return data


class ConnectorWorldMixin(ProWorldMixin):
    @classmethod
    def make_connector(cls, key="cobalt", label="Cobalt Prod", **extra):
        spec = get_spec(key)
        data = {"label": label, "location": spec.location_default or "https://tool.example.com",
                "secret": SECRET, "minimum_severity": "Info", "enabled": True, "sync_interval_hours": 24,
                "sync_time": time(0, 15), "discovery_interval_hours": 24, "discovery_time": time(0, 0),
                "organization_token": "org-token-1", **extra}
        return services.save_connector(spec, data, user=cls.admin)


class CatalogTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_registry_maps_every_oss_api_importer(self):
        from dojo.tool_config.factory import SCAN_APIS  # noqa: PLC0415 -- test-only import
        from dojo.tools.factory import PARSERS, requires_tool_type  # noqa: PLC0415 -- test-only import

        oss_specs = [spec for spec in SUPPORTED.values() if spec.engine == Engine.OSS_API]
        self.assertEqual(set(SCAN_APIS), {spec.tool_type_name for spec in oss_specs})
        for spec in oss_specs:
            self.assertIn(spec.scan_type, PARSERS)
            self.assertEqual(spec.tool_type_name, requires_tool_type(spec.scan_type))
        entries = catalog()
        self.assertGreater(len(entries), 140)
        self.assertEqual(len(SUPPORTED), sum(1 for e in entries if e.available))

    def test_catalog_renders_real_state_without_writes(self):
        self.make_connector()
        before = counts()
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_connectors_upstream"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "Cobalt.io Connector - Cobalt Prod")
        self.assertContains(response, "No Operations Run Yet")
        self.assertContains(response, reverse("pro_connectors_upstream_new", kwargs={"key": "sonarqube"}))
        self.assertNotContains(response, reverse("pro_connectors_upstream_new", kwargs={"key": "42crunch"}))
        self.assertContains(response, "42Crunch Connector")
        self.assertNotContains(response, SECRET)
        self.assertEqual(before, counts())

    def test_catalog_with_no_connector_says_so(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_connectors_upstream"))
        self.assertContains(response, "No configured connectors found.")
        self.assertEqual([], response.context["tiles"])

    def test_catalog_query_count_does_not_grow_with_connectors(self):
        self.client.force_login(self.admin)
        self.make_connector(label="one")
        self._count_queries()  # warm the per-process caches
        baseline = self._count_queries()
        for label in ("two", "three", "four"):
            self.make_connector(label=label)
        self.assertEqual(baseline, self._count_queries())

    def _count_queries(self):
        with CaptureQueriesContext(connection) as ctx:
            self.client.get(reverse("pro_connectors_upstream"))
        return len(ctx.captured_queries)

    def test_non_configuration_users_are_denied(self):
        connector = self.make_connector()
        before = counts()
        self.client.force_login(self.reader)
        for url in (reverse("pro_connectors_upstream"),
                    reverse("pro_connectors_upstream_new", kwargs={"key": "cobalt"}),
                    reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}),
                    reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id})):
            assert_denied(self, self.client.get(url))
        with patch(DISPATCH) as dispatch:
            assert_denied(self, self.client.post(
                reverse("pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": "sync"})))
            dispatch.assert_not_called()
        assert_denied(self, self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": "cobalt"}),
                                             connector_data(label="sneaky")))
        assert_denied(self, self.client.post(reverse("pro_connectors_upstream_delete", kwargs={"cid": connector.id})))
        self.assertEqual(before, counts())

    def test_unavailable_tool_has_no_form(self):
        self.client.force_login(self.admin)
        self.assertEqual(404, self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "datadog"})).status_code)


class ConfigurationTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def test_create_encrypts_secret_and_reuses_tool_configuration(self):
        response = self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": "cobalt"}), connector_data())
        connector = UpstreamConnector.objects.get()
        self.assertRedirects(response, reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}),
                             fetch_redirect_response=False)
        tool = connector.tool_configuration
        self.assertEqual("Cobalt Prod", tool.name)
        self.assertEqual("Cobalt.io", tool.tool_type.name)
        self.assertEqual("https://api.cobalt.io", tool.url)  # fixed for the Cobalt client
        self.assertEqual("org-token-1", tool.extras)
        self.assertIsNone(tool.api_key)  # never stored in clear in the OSS model
        self.assertNotEqual(SECRET, connector.secret)
        self.assertNotIn(SECRET, connector.secret)
        self.assertEqual(SECRET, prepare_for_view(connector.secret))
        self.assertEqual((6, time(1, 15)), (connector.sync_interval_hours, connector.sync_time))
        self.assertEqual((24, time(0, 0)), (connector.discovery_interval_hours, connector.discovery_time))

    def test_secret_is_never_rendered_and_blank_keeps_it(self):
        connector = self.make_connector()
        stored = connector.secret
        edit_url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        response = self.client.get(edit_url)
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, SECRET)
        self.assertNotContains(response, stored)
        self.assertContains(response, "A secret is stored. Leave this empty to keep it.")
        for url in (reverse("pro_connectors_upstream"),
                    reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id})):
            page = self.client.get(url)
            self.assertNotContains(page, SECRET)
            self.assertNotContains(page, stored)
        self.client.post(edit_url, connector_data(secret="", label="Renamed"))
        connector.refresh_from_db()
        self.assertEqual(stored, connector.secret)
        self.assertEqual("Renamed", connector.tool_configuration.name)
        rotated = "rotated-" + SECRET
        self.client.post(edit_url, connector_data(secret=rotated))
        connector.refresh_from_db()
        self.assertEqual(rotated, prepare_for_view(connector.secret))

    def test_invalid_location_and_missing_secret_are_rejected(self):
        before = counts()
        response = self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": "sonarqube"}),
                                    connector_data(location="file:///etc/passwd", secret=""))
        self.assertEqual(200, response.status_code)
        self.assertIn("location", response.context["form"].errors)
        self.assertIn("secret", response.context["form"].errors)
        response = self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": "sonarqube"}),
                                    connector_data(location="https://user:pw@sonar.example.com/api"))
        self.assertIn("location", response.context["form"].errors)
        self.assertEqual(before, counts())

    def test_sonarqube_options_use_the_oss_extras_format(self):
        self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": "sonarqube"}), connector_data(
            location="https://sonar.example.com/api", issue_types=["VULNERABILITY", "BUG"], organization="acme"))
        tool = UpstreamConnector.objects.get().tool_configuration
        self.assertEqual("VULNERABILITY,BUG|OrgID=acme", tool.extras)
        self.assertEqual({"issue_types": ["VULNERABILITY", "BUG"], "organization": "acme"},
                         get_spec("sonarqube").initial_from_extras(tool.extras))

    def test_delete_keeps_imported_tests(self):
        connector = self.make_connector()
        record = services.add_record(connector, vendor_id="asset-1", product=self.asset_a)
        test = Test.objects.create(engagement=self.test_a.engagement, test_type=self.test_type,
                                   target_start=timezone.now(), target_end=timezone.now(),
                                   api_scan_configuration=record.api_scan_configuration)
        self.client.post(reverse("pro_connectors_upstream_delete", kwargs={"cid": connector.id}))
        self.assertFalse(UpstreamConnector.objects.exists())
        self.assertFalse(Tool_Configuration.objects.filter(pk=connector.tool_configuration_id).exists())
        test.refresh_from_db()
        self.assertIsNone(test.api_scan_configuration)


class RecordsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_add_record_maps_asset_with_an_api_scan_configuration(self):
        connector = self.make_connector()
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_connectors_upstream_record_add", kwargs={"cid": connector.id}),
                         {"vendor_id": "asset-1", "vendor_name": "Main site", "product": self.asset_a.id})
        record = UpstreamRecord.objects.get()
        self.assertEqual(RecordState.GOOD, record.state)
        config = record.api_scan_configuration
        self.assertEqual((self.asset_a.id, connector.tool_configuration_id, "asset-1"),
                         (config.product_id, config.tool_configuration_id, config.service_key_1))
        response = self.client.get(reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}))
        self.assertContains(response, "Main site")
        self.assertContains(response, self.asset_a.name)

    def test_records_and_operations_pages_do_not_query_per_row(self):
        connector = self.make_connector()
        self.client.force_login(self.admin)

        def queries(view=""):
            url = reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}) + view
            self.client.get(url)  # warm the per-process caches
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code)
            return len(ctx.captured_queries)

        def add(n):
            record = services.add_record(connector, vendor_id=f"asset-{n}", product=self.asset_a)
            record.test = self.test_a
            record.save()
            op = UpstreamOperation.objects.create(connector=connector, operation=OperationType.SYNC,
                                                  status=OperationStatus.SUCCESS)
            op.imports.create(record=record, record_label=record.display_name, test=self.test_a, succeeded=True)

        add(0)
        records, operations = queries(), queries("?view=operations")
        for n in range(1, 5):
            add(n)
        self.assertEqual(records, queries())
        self.assertEqual(operations, queries("?view=operations"))

    def test_record_cannot_target_an_asset_the_user_cannot_edit(self):
        connector = self.make_connector()
        # A non-staff user granted the connector permissions, with access to asset A only
        self.reader.user_permissions.add(*Permission.objects.filter(
            content_type__app_label="pro_connectors", codename__in=["view_upstreamconnector",
                                                                    "change_upstreamconnector"]))
        before = counts()
        self.client.force_login(self.reader)
        self.client.post(reverse("pro_connectors_upstream_record_add", kwargs={"cid": connector.id}),
                         {"vendor_id": "asset-2", "product": self.asset_b.id})
        self.assertEqual(before, counts())
        page = self.client.get(reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}))
        self.assertEqual([self.asset_a.id], [p.id for p in page.context["products"]])
        self.client.post(reverse("pro_connectors_upstream_record_add", kwargs={"cid": connector.id}),
                         {"vendor_id": "asset-2", "product": self.asset_a.id})
        self.assertEqual(self.asset_a.id, UpstreamRecord.objects.get().product_id)

    def test_ignore_and_delete_record(self):
        connector = self.make_connector()
        record = services.add_record(connector, vendor_id="asset-1", product=self.asset_a)
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
                         {"state": RecordState.IGNORED, "product": self.asset_a.id})
        record.refresh_from_db()
        self.assertEqual(RecordState.IGNORED, record.state)
        self.assertFalse(services.syncable_records(connector).exists())
        self.client.post(reverse("pro_connectors_upstream_record_delete", kwargs={"cid": connector.id,
                                                                                  "rid": record.id}))
        self.assertFalse(UpstreamRecord.objects.exists())
        self.assertFalse(Product_API_Scan_Configuration.objects.exists())

    def test_deleted_asset_reads_as_stale(self):
        connector = self.make_connector()
        record = services.add_record(connector, vendor_id="asset-1", product=self.asset_b)
        UpstreamRecord.objects.filter(pk=record.pk).update(product=None, api_scan_configuration=None)
        record.refresh_from_db()
        self.assertEqual(RecordState.STALE, record.effective_state)


class SyncTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.connector = self.make_connector()
        self.record = services.add_record(self.connector, vendor_id="asset-1", vendor_name="Main site",
                                          product=self.asset_a)
        self.seen = []

    def fake_findings(self, client, asset_id):
        self.seen.append((client.api_token, client.org_token, asset_id))
        return json.loads(COBALT_SCAN.read_text())

    def run_sync(self):
        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        with patch.object(CobaltAPI, "get_findings", autospec=True, side_effect=self.fake_findings), \
                patch.object(CobaltAPI, "test_product_connection", autospec=True, return_value="ok"), \
                patch(SSRF_CHECK):
            return services.execute_operation(op.id)

    def test_sync_button_enqueues_a_real_operation(self):
        self.client.force_login(self.admin)
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_connectors_upstream_run",
                                                kwargs={"cid": self.connector.id, "operation": "sync"}))
        op = UpstreamOperation.objects.get()
        self.assertRedirects(response, reverse("pro_connectors_upstream_records", kwargs={"cid": self.connector.id})
                             + "?view=operations", fetch_redirect_response=False)
        self.assertEqual((OperationType.SYNC, OperationStatus.QUEUED, OperationTrigger.MANUAL, self.admin.id),
                         (op.operation, op.status, op.trigger, op.requested_by_id))
        dispatch.assert_called_once()
        self.assertEqual("dojo.pro.connectors.tasks.run_operation", dispatch.call_args.args[0].name)
        self.assertEqual(op.id, dispatch.call_args.args[1])
        # a second request while one is queued is refused
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_connectors_upstream_run",
                                     kwargs={"cid": self.connector.id, "operation": "sync"}))
        self.assertEqual(1, UpstreamOperation.objects.count())

    def test_sync_imports_through_the_oss_importer_then_reimports(self):
        with patch(DISPATCH):
            op = self.run_sync()
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual([(SECRET, "org-token-1", "asset-1")], self.seen)  # decrypted only in memory
        self.record.refresh_from_db()
        test = self.record.test
        self.assertEqual("Cobalt.io API Import", test.test_type.name)
        self.assertEqual(self.asset_a.id, test.engagement.product_id)
        self.assertEqual("Cobalt.io Connector - Cobalt Prod", test.engagement.name)
        created = test.finding_set.count()
        self.assertGreater(created, 0)
        item = op.imports.get()
        self.assertTrue(item.succeeded)
        self.assertFalse(item.reimport)
        self.assertEqual(created, item.findings_new)
        self.assertEqual(Test_Import.objects.get(test=test, type=Test_Import.IMPORT_TYPE).id, item.test_import_id)
        self.assertIsNone(Tool_Configuration.objects.get(pk=self.connector.tool_configuration_id).api_key)

        with patch(DISPATCH):
            second = self.run_sync()
        self.assertEqual(OperationStatus.SUCCESS, second.status, second.errors)
        again = second.imports.get()
        self.assertTrue(again.reimport)
        self.assertEqual(test.id, again.test_id)
        self.assertEqual(0, again.findings_new)
        self.assertEqual(1, Test.objects.filter(engagement=test.engagement).count())

        response = self.client_as_admin().get(
            reverse("pro_connectors_upstream_records", kwargs={"cid": self.connector.id}) + "?view=operations")
        self.assertContains(response, reverse("view_test", args=[test.id]))
        self.assertContains(response, "reimport")

    def test_failed_oss_api_import_cleanup_keeps_another_records_empty_test_of_the_same_title(self):
        for vendor_id in ("dup-1", "dup-2"):
            services.add_record(self.connector, vendor_id=vendor_id, vendor_name="Same Name", product=self.asset_a)
        real_import = services.import_scan
        created = []

        def import_scan(*args, **kwargs):
            result = real_import(*args, **kwargs)
            if kwargs.get("test_title") == "Same Name":
                created.append(result.test.id)
                if len(created) == 2:
                    # The second same-named record's import creates its test, then fails
                    msg = "import broke after creating the test"
                    raise RuntimeError(msg)
            return result

        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        with patch.object(CobaltAPI, "get_findings", autospec=True, return_value={"data": []}), \
                patch.object(CobaltAPI, "test_product_connection", autospec=True, return_value="ok"), \
                patch(SSRF_CHECK), patch(DISPATCH), \
                patch("dojo.pro.connectors.services.import_scan", side_effect=import_scan):
            op = services.execute_operation(op.id)

        self.assertEqual(2, len(created))
        self.assertEqual(1, len(op.errors), op.errors)
        self.assertIn("import broke after creating the test", op.errors[0])
        first_test = Test.objects.filter(id=created[0]).first()
        self.assertIsNotNone(first_test, "the first record's empty test was deleted")
        self.assertEqual("Same Name", first_test.title)
        self.assertFalse(first_test.finding_set.exists())
        self.assertFalse(Test.objects.filter(id=created[1]).exists())

    def client_as_admin(self):
        self.client.force_login(self.admin)
        return self.client

    def test_failed_tool_call_is_reported_not_hidden(self):
        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        with patch.object(CobaltAPI, "test_product_connection", autospec=True,
                          side_effect=Exception("Unable to connect due to 401 - token rejected")), \
                patch(SSRF_CHECK):
            op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("401", op.errors[0])
        self.assertFalse(op.imports.get().succeeded)
        self.assertEqual(Health.ERROR, connector_tiles([self.connector])[0].health)
        self.assertFalse(Test.objects.filter(test_type__name="Cobalt.io API Import").exists())

    def test_private_location_is_refused(self):
        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        with patch(SSRF_CHECK, side_effect=SSRFError("private address")), \
                patch.object(CobaltAPI, "get_findings") as get_findings:
            op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("refused", op.errors[0])
        get_findings.assert_not_called()

    def test_sync_without_mapped_records_is_refused(self):
        services.set_record_state(self.record, RecordState.IGNORED)
        with self.assertRaises(services.ConnectorError):
            services.request_operation(self.connector, OperationType.SYNC, user=self.admin)

    def test_discovery_creates_new_records_and_flags_missing(self):
        op = services.request_operation(self.connector, OperationType.DISCOVER, user=self.admin)
        assets = [{"resource": {"id": "asset-2", "title": "API"}}, {"resource": {"id": "asset-3", "title": "Web"}}]
        with patch.object(CobaltAPI, "get_assets", autospec=True, return_value=assets), patch(SSRF_CHECK):
            op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        states = dict(UpstreamRecord.objects.values_list("vendor_id", "state"))
        self.assertEqual({"asset-1": RecordState.MISSING, "asset-2": RecordState.NEW, "asset-3": RecordState.NEW},
                         states)
        tile = connector_tiles([self.connector])[0]
        self.assertEqual((3, 0, 2), (tile.records_total, tile.records_mapped, tile.records_unmapped))


class HealthAndScheduleTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_health_vocabulary(self):
        now = timezone.now()
        self.assertEqual(Health.NEVER_RUN, health_of(None, now))
        op = UpstreamOperation(status=OperationStatus.RUNNING, queued_at=now, start_time=now)
        self.assertEqual(Health.IN_PROGRESS, health_of(op, now))
        op.start_time = now - timedelta(hours=3)
        self.assertEqual(Health.STALLED, health_of(op, now))
        self.assertEqual(Health.OK, health_of(UpstreamOperation(status=OperationStatus.SUCCESS), now))
        self.assertEqual(Health.ERROR, health_of(UpstreamOperation(status=OperationStatus.TIMEOUT), now))

    def test_last_slot(self):
        tz = timezone.get_current_timezone()
        now = timezone.make_aware(datetime(2026, 10, 27, 13, 40), tz)
        self.assertEqual(timezone.make_aware(datetime(2026, 10, 27, 12, 15), tz),
                         services.last_slot(now, time(0, 15), 6))
        self.assertEqual(timezone.make_aware(datetime(2026, 10, 26, 23, 0), tz),
                         services.last_slot(now, time(23, 0), 24))

    def test_dispatch_due_queues_each_slot_once(self):
        connector = self.make_connector()
        services.add_record(connector, vendor_id="asset-1", product=self.asset_a)
        UpstreamConnector.objects.filter(pk=connector.pk).update(created=timezone.now() - timedelta(days=2))
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            queued = services.dispatch_due()
        self.assertEqual({OperationType.SYNC, OperationType.DISCOVER}, {op.operation for op in queued})
        self.assertTrue(all(op.trigger == OperationTrigger.SCHEDULED for op in queued))
        UpstreamOperation.objects.update(status=OperationStatus.SUCCESS)
        with patch(DISPATCH):
            self.assertEqual([], services.dispatch_due())

    def test_disabled_or_secretless_connectors_are_not_scheduled(self):
        connector = self.make_connector()
        services.add_record(connector, vendor_id="asset-1", product=self.asset_a)
        UpstreamConnector.objects.filter(pk=connector.pk).update(created=timezone.now() - timedelta(days=2),
                                                                 enabled=False)
        with patch(DISPATCH):
            self.assertEqual([], services.dispatch_due())
        UpstreamConnector.objects.filter(pk=connector.pk).update(enabled=True, secret="")
        with patch(DISPATCH):
            self.assertEqual([], services.dispatch_due())

    def test_zero_results_streak(self):
        connector = self.make_connector()
        now = timezone.now()

        def sync(found, ago):
            op = UpstreamOperation.objects.create(connector=connector, operation=OperationType.SYNC,
                                                  status=OperationStatus.SUCCESS)
            UpstreamOperation.objects.filter(pk=op.pk).update(queued_at=now - timedelta(hours=ago))
            op.imports.create(succeeded=True, findings_new=found)

        sync(4, 30)
        sync(0, 20)
        sync(0, 10)
        tile = connector_tiles([connector], now=now)[0]
        self.assertEqual(2, tile.zero_results.runs)


class SonarQubeDiscoveryTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_discovery_pages_through_components_search(self):
        connector = self.make_connector("sonarqube", label="Sonar", location="https://sonar.example.com/api",
                                        issue_types=["VULNERABILITY"], organization="acme")
        calls = []

        class FakeResponse:
            ok = True

            def __init__(self, page):
                self.page = page

            def json(self):
                if self.page == 1:
                    return {"paging": {"total": 501}, "components": [{"key": f"p{i}", "name": f"Project {i}"}
                                                                     for i in range(500)]}
                return {"paging": {"total": 501}, "components": [{"key": "p500", "name": "Last"}]}

        def fake_get(session, url, params=None, **kwargs):
            calls.append((url, params, session.auth))
            return FakeResponse(params["p"])

        op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
        with patch("requests.Session.get", autospec=True, side_effect=fake_get), patch(SSRF_CHECK):
            op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual(501, UpstreamRecord.objects.filter(connector=connector, state=RecordState.NEW).count())
        self.assertEqual(2, len(calls))
        self.assertEqual(("https://sonar.example.com/api/components/search", "acme", (SECRET, "")),
                         (calls[0][0], calls[0][1]["organization"], calls[0][2]))
