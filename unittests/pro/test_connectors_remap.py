"""Tests for upstream record remap (Move / Start Fresh), asset creation, and permissions."""
from __future__ import annotations

import json
from datetime import time
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.urls import reverse
from django.utils import timezone

from dojo.finding.models import Finding_Group
from dojo.location.feature import locations_enabled
from dojo.models import (
    Endpoint,
    Engagement,
    Finding,
    Notes,
    Product,
    Product_API_Scan_Configuration,
    Risk_Acceptance,
    Test,
    Tool_Configuration,
)
from dojo.pro.connectors import services, tasks
from dojo.pro.connectors.constants import (
    Engine,
    OperationStatus,
    OperationType,
    RecordKind,
    RecordState,
    RemapMode,
)
from dojo.pro.connectors.models import (
    UpstreamConnector,
    UpstreamOperation,
    UpstreamRecord,
)
from dojo.pro.connectors.registry import SUPPORTED, ConnectorSpec, get_spec
from dojo.tools.api_cobalt.api_client import CobaltAPI
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_framework import FAKE_SPEC, reset_fakes
from unittests.pro.test_connectors_upstream import (
    COBALT_SCAN,
    DISPATCH,
    SSRF_CHECK,
    ConnectorWorldMixin,
    assert_denied,
)


def counts():
    return (
        UpstreamConnector.objects.count(),
        UpstreamRecord.objects.count(),
        UpstreamOperation.objects.count(),
        Tool_Configuration.objects.count(),
        Product_API_Scan_Configuration.objects.count(),
        Engagement.objects.count(),
        Test.objects.count(),
        Finding.objects.count(),
    )


class ConnectorsRemapTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.ssrf_patcher = patch(SSRF_CHECK)
        self.ssrf_patcher.start()
        self.addCleanup(self.ssrf_patcher.stop)
        reset_fakes()
        self.addCleanup(reset_fakes)

    def _make_cobalt_connector(self, label="Cobalt Remap"):
        return self.make_connector("cobalt", label=label)

    def _make_fetch_connector(self, label="Fetch Remap"):
        data = {
            "label": label,
            "location": "https://api.fake.example.com",
            "secret": "valid-secret-123",
            "minimum_severity": "Info",
            "enabled": True,
            "sync_interval_hours": 24,
            "sync_time": time(0, 15),
            "discovery_interval_hours": 24,
            "discovery_time": time(0, 0),
        }
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            return services.save_connector(FAKE_SPEC, data, user=self.admin)

    def _cf7_mapped_record(self, label, vendor_id, *, with_test=True):
        connector = self._make_cobalt_connector(label)
        record = services.add_record(connector, vendor_id=vendor_id, product=self.asset_a)
        test = None
        if with_test:
            eng = services._connector_engagement(connector, get_spec("cobalt"), record, self.admin)
            test = Test.objects.create(
                engagement=eng,
                test_type=self.test_type,
                target_start=timezone.now(),
                target_end=timezone.now(),
                api_scan_configuration=record.api_scan_configuration,
            )
            record.tests.update_or_create(subtype="default", defaults={"test": test, "enabled": True})
        return connector, record, test

    def test_cf7_new_asset_with_other_assets_engagement_is_refused(self):
        connector, record, test = self._cf7_mapped_record("CF7 View", "cf7-view")
        engagement_id = test.engagement_id
        self.client.force_login(self.admin)

        resp = self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
            {
                "product": "__new__",
                "asset_name": "CF7 New Asset",
                "organization": self.prod_type.id,
                "engagement": self.test_b.engagement.id,
                "state": RecordState.GOOD,
                "remap_findings": RemapMode.MOVE,
            },
            follow=True,
        )

        messages = [str(m) for m in resp.context["messages"]]
        self.assertIn("The engagement does not belong to the selected asset.", messages)
        self.assertFalse(Product.objects.filter(name="CF7 New Asset").exists())
        test.refresh_from_db()
        self.assertEqual(test.engagement_id, engagement_id)
        record.refresh_from_db()
        self.assertEqual(record.product, self.asset_a)

    def test_cf7_remap_refuses_engagement_of_another_asset(self):
        _connector, record, test = self._cf7_mapped_record("CF7 Service", "cf7-service")
        engagement_id = test.engagement_id
        record_engagement_id = record.engagement_id

        with self.assertRaises(services.ConnectorError):
            services.remap_record(record, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin,
                                  engagement=self.test_a.engagement)

        test.refresh_from_db()
        record.refresh_from_db()
        self.assertEqual(test.engagement_id, engagement_id)
        self.assertEqual(record.product, self.asset_a)
        self.assertEqual(record.engagement_id, record_engagement_id)

    def test_cf7_remap_without_tests_refuses_engagement_of_another_asset(self):
        _connector, record, _test = self._cf7_mapped_record("CF7 No Tests", "cf7-no-tests", with_test=False)
        record_engagement_id = record.engagement_id

        with self.assertRaises(services.ConnectorError):
            services.remap_record(record, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin,
                                  engagement=self.test_a.engagement)

        record.refresh_from_db()
        self.assertEqual(record.product, self.asset_a)
        self.assertEqual(record.engagement_id, record_engagement_id)

    def test_cf7_new_asset_with_other_assets_engagement_is_refused_when_ignored(self):
        connector, record, test = self._cf7_mapped_record("CF7 Ignored", "cf7-ignored")
        engagement_id = test.engagement_id
        record_engagement_id = record.engagement_id
        record_state = record.state
        self.client.force_login(self.admin)

        resp = self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
            {
                "product": "__new__",
                "asset_name": "CF7 Ignored Asset",
                "organization": self.prod_type.id,
                "engagement": self.test_b.engagement.id,
                "state": RecordState.IGNORED,
            },
            follow=True,
        )

        messages = [str(m) for m in resp.context["messages"]]
        self.assertIn("The engagement does not belong to the selected asset.", messages)
        self.assertNotIn("Record Updated", messages)
        self.assertFalse(Product.objects.filter(name="CF7 Ignored Asset").exists())
        test.refresh_from_db()
        self.assertEqual(test.engagement_id, engagement_id)
        record.refresh_from_db()
        self.assertEqual(record.state, record_state)
        self.assertEqual(record.product, self.asset_a)
        self.assertEqual(record.engagement_id, record_engagement_id)

    def test_cf7_ignore_with_own_engagement_still_works(self):
        connector = self._make_cobalt_connector("CF7 Ignore")
        record = services.add_record(connector, vendor_id="cf7-ignore", product=self.asset_a,
                                     engagement=self.test_a.engagement)
        engagement_id = record.engagement_id
        self.client.force_login(self.admin)

        self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
            {"product": self.asset_a.id, "engagement": self.test_a.engagement.id, "state": RecordState.IGNORED},
        )

        record.refresh_from_db()
        self.assertEqual(record.state, RecordState.IGNORED)
        self.assertEqual(record.engagement_id, engagement_id)

    def _sync_reimports_into_moved_tests(self, connector, moved_tests, *, fetch=False):
        """Run one SYNC and assert it reimported into each moved test, created no test, and left them on asset B."""
        before = Test.objects.count()
        if fetch:
            with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
                op = services.execute_operation(
                    services.request_operation(connector, OperationType.SYNC, user=self.admin))
        else:
            with patch.object(CobaltAPI, "get_findings", autospec=True,
                              return_value=json.loads(COBALT_SCAN.read_text())), \
                    patch.object(CobaltAPI, "test_product_connection", autospec=True, return_value="ok"), \
                    patch(DISPATCH):
                op = services.execute_operation(
                    services.request_operation(connector, OperationType.SYNC, user=self.admin))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        imports = list(op.imports.all())
        self.assertEqual(sorted(i.test_id for i in imports), sorted(t.id for t in moved_tests))
        for outcome in imports:
            self.assertTrue(outcome.reimport, outcome.subtype)
        self.assertEqual(Test.objects.count(), before)
        for moved in moved_tests:
            moved.refresh_from_db()
            self.assertEqual(moved.engagement.product_id, self.asset_b.id)

    def _cf12_engagement(self, name, **fields):
        return Engagement.objects.create(name=name, product=self.asset_a, target_start=timezone.now().date(),
                                         target_end=timezone.now().date(), **fields)

    def _cf12_synced_record(self, label, *, engagement=None):
        """A FETCH record on asset A, synced once: its cf and fork tests exist."""
        connector = self._make_fetch_connector(label)
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a, engagement=engagement)
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        rows = {row.subtype: row for row in record.tests.select_related("test")}
        self.assertEqual(set(rows), {"cf", "fork"})
        return connector, record, rows

    def _cf12_edit(self, connector, record, data):
        self.client.force_login(self.admin)
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            return self.client.post(
                reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
                data, follow=True)

    def _cf12_assert_next_sync_reuses(self, connector, record, rows):
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            op = services.execute_operation(services.request_operation(connector, OperationType.SYNC, user=self.admin))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        for subtype, row in rows.items():
            fresh = record.tests.get(subtype=subtype)
            self.assertEqual(fresh.test_id, row.test_id, subtype)
            self.assertTrue(op.imports.get(subtype=subtype).reimport, subtype)
            self.assertEqual(Test.objects.filter(engagement__product=self.asset_a, title=row.test.title).count(), 1,
                             row.test.title)

    def test_cf12_engagement_only_edit_moves_the_tests_and_the_sync_reuses_them(self):
        connector, record, rows = self._cf12_synced_record("CF12 Move")
        active = set(Finding.objects.filter(test__in=[r.test for r in rows.values()], active=True)
                     .values_list("id", flat=True))
        self.assertTrue(active)
        other = self._cf12_engagement("CF12 Other Engagement")

        resp = self._cf12_edit(connector, record, {"product": self.asset_a.id, "engagement": other.id,
                                                   "state": RecordState.GOOD})

        self.assertIn("Record Updated", [str(m) for m in resp.context["messages"]])
        record.refresh_from_db()
        self.assertEqual(record.engagement_id, other.id)
        for subtype, row in rows.items():
            fresh = record.tests.select_related("test").get(subtype=subtype)
            self.assertEqual(fresh.test_id, row.test_id, subtype)
            self.assertEqual(fresh.test.engagement_id, other.id, subtype)
            self.assertEqual(fresh.imported_at, row.imported_at, subtype)
        self.assertEqual(set(Finding.objects.filter(id__in=active, active=True).values_list("id", flat=True)), active)
        self._cf12_assert_next_sync_reuses(connector, record, rows)

    def test_cf12_clearing_the_engagement_moves_the_tests_into_the_connector_engagement(self):
        chosen = self._cf12_engagement("CF12 Chosen Engagement")
        connector, record, rows = self._cf12_synced_record("CF12 Clear", engagement=chosen)
        self.assertTrue(all(row.test.engagement_id == chosen.id for row in rows.values()))
        self.assertIsNone(services.connector_engagement(connector, FAKE_SPEC, self.asset_a, self.admin, create=False))

        self._cf12_edit(connector, record, {"product": self.asset_a.id, "engagement": "",
                                            "state": RecordState.GOOD})

        connector_eng = services.connector_engagement(connector, FAKE_SPEC, self.asset_a, self.admin, create=False)
        self.assertIsNotNone(connector_eng)
        record.refresh_from_db()
        self.assertIsNone(record.engagement_id)
        for subtype, row in rows.items():
            fresh = record.tests.select_related("test").get(subtype=subtype)
            self.assertEqual(fresh.test_id, row.test_id, subtype)
            self.assertEqual(fresh.test.engagement_id, connector_eng.id, subtype)
        self.assertTrue(Engagement.objects.filter(id=chosen.id).exists())
        self._cf12_assert_next_sync_reuses(connector, record, rows)

    def test_cf12_start_fresh_on_the_same_asset_closes_nothing_and_moves_the_tests(self):
        connector, record, rows = self._cf12_synced_record("CF12 Fresh")
        active = set(Finding.objects.filter(test__in=[r.test for r in rows.values()], active=True)
                     .values_list("id", flat=True))
        other = self._cf12_engagement("CF12 Fresh Engagement")

        with patch("dojo.pro.connectors.services.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            self._cf12_edit(connector, record, {"product": self.asset_a.id, "engagement": other.id,
                                                "state": RecordState.GOOD, "remap_findings": RemapMode.START_FRESH})

        self.assertNotIn(tasks.close_remapped_findings, [c.args[0] for c in dispatch.call_args_list if c.args])
        self.assertEqual(set(Finding.objects.filter(id__in=active, active=True).values_list("id", flat=True)), active)
        for subtype, row in rows.items():
            fresh = record.tests.select_related("test").get(subtype=subtype)
            self.assertEqual(fresh.test_id, row.test_id, subtype)
            self.assertEqual(fresh.test.engagement_id, other.id, subtype)

    def test_cf12_engagement_only_edit_refuses_a_mixed_risk_acceptance(self):
        _connector, record, rows = self._cf12_synced_record("CF12 Mixed RA")
        cf_test = rows["cf"].test
        old_engagement_id = cf_test.engagement_id
        record.refresh_from_db()
        record_engagement_id = record.engagement_id
        self.assertEqual(record_engagement_id, old_engagement_id)
        other_test = Test.objects.create(engagement=cf_test.engagement, test_type=self.test_type,
                                         target_start=timezone.now(), target_end=timezone.now())
        ra = Risk_Acceptance.objects.create(name="CF12 Mixed Acceptance", owner=self.admin)
        ra.accepted_findings.add(Finding.objects.filter(test=cf_test).first(),
                                 self.make_finding(test=other_test, title="CF12 Other Finding"))
        cf_test.engagement.risk_acceptance.add(ra)
        other = self._cf12_engagement("CF12 RA Engagement")

        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}), self.assertRaises(services.ConnectorError) as cm:
            services.remap_record(record, product=self.asset_a, user=self.admin, engagement=other)

        self.assertIn("A risk acceptance covers findings of other records", str(cm.exception))
        record.refresh_from_db()
        self.assertEqual(record.engagement_id, record_engagement_id)
        for subtype, row in rows.items():
            fresh = record.tests.select_related("test").get(subtype=subtype)
            self.assertEqual(fresh.test_id, row.test_id, subtype)
            self.assertEqual(fresh.test.engagement_id, old_engagement_id, subtype)
        self.assertTrue(cf_test.engagement.risk_acceptance.filter(id=ra.id).exists())

    def test_cf12_record_dialog_offers_the_records_closed_engagement(self):
        closed = self._cf12_engagement("CF12 Closed Engagement", active=False, status="Completed")
        connector, _record, _rows = self._cf12_synced_record("CF12 Closed", engagement=closed)
        self.client.force_login(self.admin)
        with patch.dict(SUPPORTED, {"fake_fetch": FAKE_SPEC}):
            resp = self.client.get(reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}))
        self.assertEqual(resp.status_code, 200)
        self.assertIn(closed.id, [e.id for e in resp.context["engagements"]])

    def test_move_carries_test_findings_notes_and_endpoints(self):
        connector = self._make_cobalt_connector("Move Test 1")
        record = services.add_record(connector, vendor_id="rec-1", product=self.asset_a)
        spec = get_spec("cobalt")
        eng = services._connector_engagement(connector, spec, record, self.admin)
        test = Test.objects.create(
            engagement=eng,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=record.api_scan_configuration,
        )
        record.tests.update_or_create(subtype="default", defaults={"test": test, "enabled": True})

        finding = self.make_finding(test=test, title="Test Finding")
        note = Notes.objects.create(entry="Finding Note Entry", author=self.admin)
        finding.notes.add(note)

        if locations_enabled():
            from dojo.location.models import LocationFindingReference, LocationProductReference  # noqa: PLC0415
            from dojo.url.models import URL  # noqa: PLC0415
            loc = URL.create_location_from_value("https://move.example.com/").location
            loc.associate_with_product(self.asset_a)
            LocationFindingReference.objects.create(location=loc, finding=finding)
        else:
            ep = Endpoint.objects.create(protocol="https", host="move.example.com", product=self.asset_a)
            finding.endpoints.add(ep)

        fg = Finding_Group.objects.create(name="Move Group", test=test, creator=self.admin)
        fg.findings.add(finding)

        services.remap_record(record, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin)

        record.refresh_from_db()
        self.assertEqual(self.asset_b, record.product)
        test.refresh_from_db()
        self.assertEqual(self.asset_b, test.engagement.product)
        finding.refresh_from_db()
        self.assertEqual(self.asset_b, finding.test.engagement.product)
        if locations_enabled():
            self.assertTrue(LocationProductReference.objects.filter(location=loc, product=self.asset_b).exists())
            self.assertFalse(LocationProductReference.objects.filter(location=loc, product=self.asset_a).exists())
        else:
            ep.refresh_from_db()
            self.assertEqual(self.asset_b, ep.product)
        fg.refresh_from_db()
        self.assertEqual(test, fg.test)
        self.assertEqual(1, test.finding_set.count())
        self.assertEqual(1, finding.notes.count())
        self.assertEqual(self.asset_b, record.api_scan_configuration.product)
        self.assertEqual(record.api_scan_configuration, test.api_scan_configuration)
        self._sync_reimports_into_moved_tests(connector, [test])

    def test_move_carries_every_subtype_test(self):
        connector = self._make_fetch_connector("Fetch Move Multi")
        spec = FAKE_SPEC
        with patch.dict(SUPPORTED, {"fake_fetch": spec}):
            # Discovered with tier=premium, so map_record selects both subtypes
            services.execute_operation(services.request_operation(connector, OperationType.DISCOVER, user=self.admin))
            record = UpstreamRecord.objects.get(connector=connector, vendor_id="proj-1")
            services.map_record(record, product=self.asset_a)
            self.assertEqual({"cf", "fork"}, set(record.tests.values_list("subtype", flat=True)))
            eng = services._connector_engagement(connector, spec, record, self.admin)
            test_cf = Test.objects.create(
                engagement=eng,
                test_type=self.test_type,
                target_start=timezone.now(),
                target_end=timezone.now(),
            )
            test_fork = Test.objects.create(
                engagement=eng,
                test_type=self.test_type,
                target_start=timezone.now(),
                target_end=timezone.now(),
            )
            record.tests.update_or_create(subtype="cf", defaults={"test": test_cf, "enabled": True})
            record.tests.update_or_create(subtype="fork", defaults={"test": test_fork, "enabled": True})

            services.remap_record(record, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin)

            record.refresh_from_db()
            self.assertEqual(self.asset_b, record.product)
            test_cf.refresh_from_db()
            self.assertEqual(self.asset_b, test_cf.engagement.product)
            test_fork.refresh_from_db()
            self.assertEqual(self.asset_b, test_fork.engagement.product)
        self._sync_reimports_into_moved_tests(connector, [test_cf, test_fork], fetch=True)

    def test_remap_of_asset_record_only_changes_the_asset(self):
        spec = ConnectorSpec(
            key="fake_asset_tool",
            display_name="Fake Asset Tool",
            engine=Engine.ASSETS,
            fetcher="unittests.pro.test_connectors_framework.FakeFetcher",
        )
        data = {
            "label": "Asset Conn",
            "location": "https://asset.example.com",
            "secret": "valid-secret-123",
            "enabled": True,
        }
        with patch.dict(SUPPORTED, {"fake_asset_tool": spec}):
            connector = services.save_connector(spec, data, user=self.admin)
            record = UpstreamRecord.objects.create(
                connector=connector,
                vendor_id="asset-1",
                vendor_name="Host 1",
                kind=RecordKind.ASSET,
                product=self.asset_a,
                state=RecordState.GOOD,
            )
            services.remap_record(record, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin)
            record.refresh_from_db()
            self.assertEqual(self.asset_b, record.product)
            self.assertEqual(RecordState.GOOD, record.state)

    def test_move_into_existing_connector_engagement(self):
        connector = self._make_cobalt_connector("Move Into Existing")
        record = services.add_record(connector, vendor_id="rec-exist-1", product=self.asset_a)
        spec = get_spec("cobalt")
        eng_a = services._connector_engagement(connector, spec, record, self.admin)
        test = Test.objects.create(
            engagement=eng_a,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=record.api_scan_configuration,
        )
        record.tests.update_or_create(subtype="default", defaults={"test": test, "enabled": True})

        # Target asset already has a connector engagement
        eng_b = services.connector_engagement(connector, spec, self.asset_b, self.admin, create=True)
        self.assertNotEqual(eng_a, eng_b)

        services.remap_record(record, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin)

        test.refresh_from_db()
        self.assertEqual(eng_b, test.engagement)
        self.assertEqual(self.asset_b, test.engagement.product)
        self._sync_reimports_into_moved_tests(connector, [test])

    def test_move_refuses_mixed_risk_acceptance(self):
        connector = self._make_cobalt_connector("Mixed RA")
        record = services.add_record(connector, vendor_id="rec-ra-1", product=self.asset_a)
        spec = get_spec("cobalt")
        eng = services._connector_engagement(connector, spec, record, self.admin)

        test_1 = Test.objects.create(
            engagement=eng,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=record.api_scan_configuration,
        )
        record.tests.update_or_create(subtype="default", defaults={"test": test_1, "enabled": True})
        test_2 = Test.objects.create(
            engagement=eng,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
        )

        f1 = self.make_finding(test=test_1, title="Finding 1")
        f2 = self.make_finding(test=test_2, title="Finding 2")

        ra = Risk_Acceptance.objects.create(name="Mixed Acceptance", owner=self.admin)
        ra.accepted_findings.add(f1, f2)
        eng.risk_acceptance.add(ra)

        with self.assertRaises(services.ConnectorError) as cm:
            services.remap_record(record, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin)

        self.assertIn("A risk acceptance covers findings of other records", str(cm.exception))

    def test_move_removes_empty_old_engagement_but_keeps_one_with_notes(self):
        connector = self._make_cobalt_connector("Clean Eng")
        spec = get_spec("cobalt")

        # 1. Empty engagement is removed after move
        rec1 = services.add_record(connector, vendor_id="rec-clean-1", product=self.asset_a)
        eng1 = services._connector_engagement(connector, spec, rec1, self.admin)
        eng1_id = eng1.id
        test1 = Test.objects.create(
            engagement=eng1,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=rec1.api_scan_configuration,
        )
        rec1.tests.update_or_create(subtype="default", defaults={"test": test1, "enabled": True})
        # Pre-create target engagement on asset_b so tests move out of eng1, leaving it empty to be cleaned up
        services.connector_engagement(connector, spec, self.asset_b, self.admin, create=True)
        services.remap_record(rec1, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin)
        self.assertFalse(Engagement.objects.filter(id=eng1_id).exists())

        # 2. Engagement with notes is preserved
        rec2 = services.add_record(connector, vendor_id="rec-clean-2", product=self.asset_a)
        eng2 = services._connector_engagement(connector, spec, rec2, self.admin)
        eng2_id = eng2.id
        test2 = Test.objects.create(
            engagement=eng2,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=rec2.api_scan_configuration,
        )
        rec2.tests.update_or_create(subtype="default", defaults={"test": test2, "enabled": True})
        note = Notes.objects.create(entry="Important engagement note", author=self.admin)
        eng2.notes.add(note)

        # Pre-create connector engagement on asset_b to test the staging move path
        services.remap_record(rec2, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin)
        self.assertTrue(Engagement.objects.filter(id=eng2_id).exists())

    def test_start_fresh_closes_old_findings_with_a_note(self):
        connector = self._make_cobalt_connector("Start Fresh")
        spec = get_spec("cobalt")
        record = services.add_record(connector, vendor_id="rec-fresh-1", product=self.asset_a)
        eng = services._connector_engagement(connector, spec, record, self.admin)
        test = Test.objects.create(
            engagement=eng,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=record.api_scan_configuration,
        )
        record.tests.update_or_create(subtype="default", defaults={"test": test, "enabled": True})

        f1 = self.make_finding(test=test, title="F1 Active", active=True)
        f2 = self.make_finding(test=test, title="F2 Active", active=True)

        services.remap_record(record, product=self.asset_b, mode=RemapMode.START_FRESH, user=self.admin)

        # Run task directly
        tasks.close_remapped_findings([f1.id, f2.id], self.admin.id, record.id)

        record.refresh_from_db()
        self.assertEqual(self.asset_b, record.product)
        test.refresh_from_db()
        self.assertEqual(self.asset_a, test.engagement.product)

        f1.refresh_from_db()
        f2.refresh_from_db()
        self.assertFalse(f1.active)
        self.assertTrue(f1.is_mitigated)
        self.assertFalse(f2.active)
        self.assertTrue(f2.is_mitigated)

        f1_notes = [n.entry for n in f1.notes.all()]
        self.assertTrue(any("Closed by Start Fresh" in n for n in f1_notes))
        self.assertTrue(any(self.asset_b.name in n for n in f1_notes))

        # Subtype tests are cleared for next sync
        self.assertFalse(record.tests.filter(test__isnull=False).exists())

    def test_remap_requires_edit_on_both_assets(self):
        connector = self._make_cobalt_connector("Permissions Test")
        perm = Permission.objects.get(codename="change_upstreamconnector")
        self.reader.user_permissions.add(perm)
        record_b = services.add_record(connector, vendor_id="rec-perm-b", product=self.asset_b)

        # 1. User without edit permission on current asset is denied (400 or 403)
        self.client.force_login(self.reader)
        response = self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record_b.id}),
            data={"product": self.asset_a.id, "state": RecordState.GOOD, "remap_findings": RemapMode.MOVE},
        )
        assert_denied(self, response)

        # 2. User trying to map to an asset they cannot edit gets form error
        record_a = services.add_record(connector, vendor_id="rec-perm-a", product=self.asset_a)
        response2 = self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record_a.id}),
            data={"product": self.asset_b.id, "state": RecordState.GOOD, "remap_findings": RemapMode.MOVE},
        )
        self.assertEqual(302, response2.status_code)
        record_a.refresh_from_db()
        # Still on asset_a
        self.assertEqual(self.asset_a, record_a.product)

    def test_create_asset_requires_add_product_on_organization(self):
        connector = self._make_cobalt_connector("Create Asset Perms")
        # Reader does not have Product_Type_Add_Product on prod_type
        with self.assertRaises(services.ConnectorError) as cm:
            services.create_asset(name="Forbidden Asset", organization=self.prod_type, user=self.reader, connector=connector)
        self.assertIn("You are not allowed to add an asset", str(cm.exception))

        # Admin creates successfully
        p = services.create_asset(name="Allowed Asset", organization=self.prod_type, user=self.admin, connector=connector)
        self.assertEqual("Allowed Asset", p.name)
        self.assertEqual(self.prod_type, p.prod_type)
        self.assertIn("Created by the", p.description)

    def test_get_records_page_has_no_writes(self):
        connector = self._make_cobalt_connector("Read Only Check")
        services.add_record(connector, vendor_id="rec-ro-1", product=self.asset_a)
        self.client.force_login(self.admin)
        before = counts()
        response = self.client.get(reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}))
        self.assertEqual(200, response.status_code)
        self.assertEqual(before, counts())

    def test_upstream_record_edit_permissions(self):
        connector = self._make_cobalt_connector("Edit Perms")
        record = services.add_record(connector, vendor_id="rec-perm-1", product=self.asset_a)

        # User without change permission gets denied
        self.client.force_login(self.outsider)
        response = self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
            data={"product": self.asset_a.id, "state": RecordState.GOOD},
        )
        assert_denied(self, response)

        # Admin gets 302 redirect and success
        self.client.force_login(self.admin)
        response2 = self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
            data={"product": self.asset_b.id, "state": RecordState.GOOD, "remap_findings": RemapMode.MOVE},
        )
        self.assertEqual(302, response2.status_code)
        record.refresh_from_db()
        self.assertEqual(self.asset_b, record.product)

    def test_remap_record_refused_during_running_sync(self):
        connector = self._make_cobalt_connector("Sync Running")
        record = services.add_record(connector, vendor_id="rec-sync-1", product=self.asset_a)
        # Create a RUNNING sync operation
        UpstreamOperation.objects.create(
            connector=connector,
            operation=OperationType.SYNC,
            status=OperationStatus.RUNNING,
        )

        with self.assertRaises(services.ConnectorError) as cm:
            services.remap_record(record, product=self.asset_b, mode=RemapMode.MOVE, user=self.admin)
        self.assertIn("while a sync operation is running", str(cm.exception))

        # View-level post also fails and shows error message
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
            data={"product": self.asset_b.id, "state": RecordState.GOOD, "remap_findings": RemapMode.MOVE},
            follow=True,
        )
        self.assertEqual(200, response.status_code)
        messages = [str(m) for m in response.context["messages"]]
        self.assertTrue(any("while a sync operation is running" in m for m in messages))
        record.refresh_from_db()
        self.assertEqual(self.asset_a, record.product)

    def test_refused_remap_to_a_new_asset_leaves_no_orphan_asset(self):
        connector = self._make_cobalt_connector("Orphan Asset")
        record = services.add_record(connector, vendor_id="rec-orphan-1", product=self.asset_a)
        UpstreamOperation.objects.create(
            connector=connector,
            operation=OperationType.SYNC,
            status=OperationStatus.RUNNING,
            start_time=timezone.now(),
        )
        self.client.force_login(self.admin)

        response = self.client.post(
            reverse("pro_connectors_upstream_record_edit", kwargs={"cid": connector.id, "rid": record.id}),
            data={"product": "__new__", "asset_name": "Orphan Asset New", "organization": self.prod_type.id,
                  "state": RecordState.GOOD, "remap_findings": RemapMode.MOVE},
            follow=True,
        )

        messages = [str(m) for m in response.context["messages"]]
        self.assertTrue(any("while a sync operation is running" in m for m in messages), messages)
        self.assertFalse(Product.objects.filter(name="Orphan Asset New").exists())
        record.refresh_from_db()
        self.assertEqual(self.asset_a, record.product)
