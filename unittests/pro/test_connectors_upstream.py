"""Upstream connectors: catalog, configuration (secrets), records, sync through the OSS importer, health."""
from datetime import datetime, time, timedelta
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Engagement, Test, Test_Import
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import Engine, Health, OperationStatus, OperationTrigger, OperationType, RecordState
from dojo.pro.connectors.models import UpstreamConnector, UpstreamOperation, UpstreamRecord
from dojo.pro.connectors.queries import connector_tiles, health_of
from dojo.pro.connectors.registry import SUPPORTED, DiscoveredRecord, catalog, get_spec
from dojo.utils import prepare_for_view
from dojo.utils_ssrf import SSRFError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.connector_fakes import FAKE_KEY, FAKE_SCAN_TYPE, FakeFetcher, fake_supported, finding
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

SECRET = "connector-test-secret-value"
DISPATCH = "dojo.pro.connectors.services.dojo_dispatch_task"
SSRF_CHECK = "dojo.pro.connectors.egress.check_url"
# Upstream 3.6.0 removed the OSS API importers these connectors pulled through; all five are native again (owner
# decision 2026-12-08), so none stays retired. Vulners was offered only for its OSS importer and is gone.
REBUILT_KEYS = ("blackduck", "bugcrowd", "cobalt", "edgescan", "sonarqube")


def assert_denied(test, response):
    """OSS renders PermissionDenied with the 403 page and status 400 (dojo.views.custom_unauthorized_view)."""
    test.assertIn(response.status_code, (400, 403))


def counts():
    return (UpstreamConnector.objects.count(), UpstreamRecord.objects.count(), UpstreamOperation.objects.count(),
            Engagement.objects.count(), Test.objects.count())


def connector_data(**overrides):
    data = {"secret": SECRET, "location": "https://tool.example.com", "label": "Test Prod", "minimum_severity": "Info",
            "enabled": "on", "organization_token": "org-token-1",
            "discovery_interval_hours": "24", "discovery_hour": "12",
            "discovery_minute": "0", "discovery_ampm": "AM", "sync_interval_hours": "6", "sync_hour": "1",
            "sync_minute": "15", "sync_ampm": "AM"}
    data.update(overrides)
    return data


class ConnectorWorldMixin(ProWorldMixin):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(fake_supported())
        super().setUpClass()

    def setUp(self):
        super().setUp()
        FakeFetcher.reset()

    @classmethod
    def make_connector(cls, key=FAKE_KEY, label="Test Prod", **extra):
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

    def test_every_supported_connector_pulls_through_a_fetcher(self):
        real = {key: spec for key, spec in SUPPORTED.items() if key != FAKE_KEY}
        for spec in real.values():
            self.assertIn(spec.engine, {Engine.FETCH, Engine.ASSETS}, spec.key)
            self.assertTrue(spec.available, spec.key)
        entries = catalog()
        self.assertGreater(len(entries), 140)
        self.assertEqual(len(real), sum(1 for e in entries if e.available))

    def test_tools_whose_oss_importer_upstream_removed_are_not_offered(self):
        entries = {e.key: e for e in catalog()}
        for key in REBUILT_KEYS:
            self.assertIsNotNone(get_spec(key), key)
            self.assertTrue(entries[key].available, key)
        self.assertNotIn("vulners", entries)
        self.client.force_login(self.admin)
        self.assertEqual(404, self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "vulners"}))
                         .status_code)
        # A row of a type this edition cannot pull from (a Vulners connector saved before 3.6.0) stays list/delete
        # only: listed, its edit page 404, every operation refused before anything runs
        row = UpstreamConnector.objects.create(connector_key="vulners", label="Legacy Vulners",
                                               location="https://vulners.example.com", created_by=self.admin)
        self.assertContains(self.client.get(reverse("pro_connectors_upstream")), "Legacy Vulners")
        self.assertEqual(404, self.client.get(reverse("pro_connectors_upstream_edit", kwargs={"cid": row.id}))
                         .status_code)
        for operation in (OperationType.SYNC, OperationType.DISCOVER):
            with self.assertRaisesMessage(services.ConnectorError, "This connector type is not available in this "
                                                                   "edition."):
                services.request_operation(row, operation, user=self.admin)
        self.assertFalse(UpstreamOperation.objects.filter(connector=row).exists())

    def test_catalog_renders_real_state_without_writes(self):
        self.make_connector()
        before = counts()
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_connectors_upstream"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "Test Tool Connector - Test Prod")
        self.assertContains(response, "No Operations Run Yet")
        self.assertContains(response, reverse("pro_connectors_upstream_new", kwargs={"key": "cloudflare"}))
        self.assertNotContains(response, reverse("pro_connectors_upstream_new", kwargs={"key": "42crunch"}))
        self.assertContains(response, "42Crunch Connector")
        # Upstream 3.6.0 removed the OSS API importers: availability no longer means having one
        self.assertNotContains(response, "API importer")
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
                    reverse("pro_connectors_upstream_new", kwargs={"key": FAKE_KEY}),
                    reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id}),
                    reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id})):
            assert_denied(self, self.client.get(url))
        with patch(DISPATCH) as dispatch:
            assert_denied(self, self.client.post(
                reverse("pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": "sync"})))
            dispatch.assert_not_called()
        assert_denied(self, self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": FAKE_KEY}),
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

    def test_create_encrypts_secret_and_keeps_label_and_location_on_the_connector(self):
        response = self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": FAKE_KEY}), connector_data())
        connector = UpstreamConnector.objects.get()
        self.assertRedirects(response, reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}),
                             fetch_redirect_response=False)
        self.assertEqual(("Test Prod", "https://tool.example.com"), (connector.label, connector.location))
        self.assertEqual({"organization_token": "org-token-1"}, connector.options)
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
        self.assertEqual("Renamed", connector.label)
        rotated = "rotated-" + SECRET
        self.client.post(edit_url, connector_data(secret=rotated))
        connector.refresh_from_db()
        self.assertEqual(rotated, prepare_for_view(connector.secret))

    def test_invalid_location_and_missing_secret_are_rejected(self):
        before = counts()
        response = self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": FAKE_KEY}),
                                    connector_data(location="file:///etc/passwd", secret=""))
        self.assertEqual(200, response.status_code)
        self.assertIn("location", response.context["form"].errors)
        self.assertIn("secret", response.context["form"].errors)
        response = self.client.post(reverse("pro_connectors_upstream_new", kwargs={"key": FAKE_KEY}),
                                    connector_data(location="https://user:pw@tool.example.com/api"))
        self.assertIn("location", response.context["form"].errors)
        self.assertEqual(before, counts())

    def test_delete_keeps_imported_tests(self):
        connector = self.make_connector()
        record = services.add_record(connector, vendor_id="asset-1", product=self.asset_a)
        test = Test.objects.create(engagement=self.test_a.engagement, test_type=self.test_type,
                                   target_start=timezone.now(), target_end=timezone.now())
        record.test = test
        self.client.post(reverse("pro_connectors_upstream_delete", kwargs={"cid": connector.id}))
        self.assertFalse(UpstreamConnector.objects.exists())
        self.assertFalse(UpstreamRecord.objects.exists())
        self.assertTrue(Test.objects.filter(pk=test.pk).exists())


class RecordsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_add_record_maps_asset_with_one_test_row_per_subtype(self):
        connector = self.make_connector()
        record = services.add_record(connector, vendor_id="asset-1", vendor_name="Main site", product=self.asset_a)
        self.assertEqual((RecordState.GOOD, self.asset_a.id), (record.state, record.product_id))
        self.assertEqual(["default"], list(record.tests.values_list("subtype", flat=True)))
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}))
        self.assertContains(response, "Main site")
        self.assertContains(response, self.asset_a.name)
        self.assertNotContains(response, "pro-add-record")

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
        record = UpstreamRecord.objects.create(connector=connector, vendor_id="asset-2")
        # A non-staff user granted the connector permissions, with access to asset A only
        self.reader.user_permissions.add(*Permission.objects.filter(
            content_type__app_label="pro_connectors", codename__in=["view_upstreamconnector",
                                                                    "change_upstreamconnector"]))
        before = counts()
        self.client.force_login(self.reader)
        edit = reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id})
        self.client.post(edit, {"state": RecordState.GOOD, "product": self.asset_b.id})
        self.assertEqual(before, counts())
        record.refresh_from_db()
        self.assertIsNone(record.product_id)
        page = self.client.get(reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}))
        self.assertEqual([self.asset_a.id], [p.id for p in page.context["products"]])
        self.client.post(edit, {"state": RecordState.GOOD, "product": self.asset_a.id})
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

    def test_deleted_asset_reads_as_stale(self):
        connector = self.make_connector()
        record = services.add_record(connector, vendor_id="asset-1", product=self.asset_b)
        UpstreamRecord.objects.filter(pk=record.pk).update(product=None)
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
        FakeFetcher.findings["asset-1"] = [finding("SQL injection"), finding("Reflected XSS", "Medium")]

    def run_sync(self):
        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        with patch(SSRF_CHECK):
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
        # decrypted only in memory, for the fetcher
        self.assertEqual([(SECRET, {"organization_token": "org-token-1"}, "asset-1")], FakeFetcher.calls)
        self.record.refresh_from_db()
        test = self.record.test
        self.assertEqual(FAKE_SCAN_TYPE, test.test_type.name)
        self.assertEqual(self.asset_a.id, test.engagement.product_id)
        self.assertEqual("Test Tool Connector - Test Prod", test.engagement.name)
        self.assertEqual(2, test.finding_set.count())
        item = op.imports.get()
        self.assertTrue(item.succeeded)
        self.assertFalse(item.reimport)
        self.assertEqual(2, item.findings_new)
        self.assertEqual(Test_Import.objects.get(test=test, type=Test_Import.IMPORT_TYPE).id, item.test_import_id)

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

    def test_failed_import_cleanup_keeps_another_records_empty_test_of_the_same_title(self):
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
        with patch(SSRF_CHECK), patch(DISPATCH), \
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
        FakeFetcher.error = RuntimeError("Unable to connect due to 401 - token rejected")
        op = self.run_sync()
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("401", op.errors[0])
        self.assertFalse(op.imports.get().succeeded)
        self.assertEqual(Health.ERROR, connector_tiles([self.connector])[0].health)
        self.assertFalse(Test.objects.filter(test_type__name=FAKE_SCAN_TYPE).exists())

    def test_private_location_is_refused(self):
        op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
        with patch(SSRF_CHECK, side_effect=SSRFError("private address")):
            op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("refused", op.errors[0])
        self.assertEqual([], FakeFetcher.calls)

    def test_sync_without_mapped_records_is_refused(self):
        services.set_record_state(self.record, RecordState.IGNORED)
        with self.assertRaises(services.ConnectorError):
            services.request_operation(self.connector, OperationType.SYNC, user=self.admin)

    def test_discovery_creates_new_records_and_flags_missing(self):
        FakeFetcher.records = [DiscoveredRecord("asset-2", "API"), DiscoveredRecord("asset-3", "Web")]
        op = services.request_operation(self.connector, OperationType.DISCOVER, user=self.admin)
        with patch(SSRF_CHECK):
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
