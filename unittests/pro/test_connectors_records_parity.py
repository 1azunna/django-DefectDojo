"""Tests for connector records table parity: finalization, state filtering, and subtypes."""
from __future__ import annotations

from dataclasses import replace
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.urls import reverse
from django.utils import timezone

from dojo.pro.connectors import services
from dojo.pro.connectors.constants import RecordState
from dojo.pro.connectors.models import UpstreamRecord
from dojo.pro.connectors.registry import SubtypeSpec, get_spec
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.connector_fakes import FAKE_KEY
from unittests.pro.test_connectors_upstream import (
    SSRF_CHECK,
    ConnectorWorldMixin,
    assert_denied,
)


class ConnectorsRecordsParityTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.connector = cls.make_connector(
            FAKE_KEY,
            label="Generic Parity",
            minimum_severity="Medium",
        )

    def setUp(self):
        super().setUp()
        self.ssrf_patcher = patch(SSRF_CHECK)
        self.ssrf_patcher.start()

    def tearDown(self):
        self.ssrf_patcher.stop()
        super().tearDown()

    def test_manual_mapping_finalizes_record(self):
        record = UpstreamRecord.objects.create(
            connector=self.connector,
            vendor_id="p-1",
            vendor_name="Project 1",
            state=RecordState.NEW,
        )
        self.assertIsNone(record.finalized_at)
        self.assertIsNone(record.finalized_by)

        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_record_edit", kwargs={"cid": self.connector.id, "rid": record.id})
        res = self.client.post(url, {
            "product": self.asset_a.id,
            "state": RecordState.GOOD,
            "remap_findings": "move",
        })
        self.assertEqual(302, res.status_code)

        record.refresh_from_db()
        self.assertEqual(record.product, self.asset_a)
        self.assertEqual(record.state, RecordState.GOOD)
        self.assertIsNotNone(record.finalized_at)
        self.assertEqual(record.finalized_by, self.admin)

        # Setting state to IGNORED via edit also updates finalized fields
        prior_finalized_at = record.finalized_at
        res = self.client.post(url, {
            "product": self.asset_a.id,
            "state": RecordState.IGNORED,
            "remap_findings": "move",
        })
        self.assertEqual(302, res.status_code)
        record.refresh_from_db()
        self.assertEqual(record.state, RecordState.IGNORED)
        self.assertGreaterEqual(record.finalized_at, prior_finalized_at)
        self.assertEqual(record.finalized_by, self.admin)

    def test_auto_mapping_does_not_finalize(self):
        connector = self.make_connector(
            FAKE_KEY,
            label="AutoMap Finalize Test",
            auto_map=True,
            auto_map_organization=self.prod_type,
        )
        record = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="p-auto",
            vendor_name=self.asset_a.name,
            state=RecordState.NEW,
        )
        result = services.auto_map_record(record, user=self.admin)
        self.assertEqual("matched", result)

        record.refresh_from_db()
        self.assertEqual(record.product, self.asset_a)
        self.assertEqual(record.state, RecordState.GOOD)
        self.assertIsNone(record.finalized_at)
        self.assertIsNone(record.finalized_by)

    def test_state_filter_accepts_several_states(self):
        self.client.force_login(self.admin)
        r_good = services.add_record(self.connector, vendor_id="p-good", product=self.asset_a)
        r_good.state = RecordState.GOOD
        r_good.save()

        r_ignored = services.add_record(self.connector, vendor_id="p-ignored", product=self.asset_a)
        r_ignored.state = RecordState.IGNORED
        r_ignored.save()

        r_stale = services.add_record(self.connector, vendor_id="p-stale", product=self.asset_a)
        r_stale.state = RecordState.STALE
        r_stale.save()

        url = reverse("pro_connectors_upstream_records", kwargs={"cid": self.connector.id})
        res = self.client.get(f"{url}?state=GOOD&state=IGNORED")
        self.assertEqual(200, res.status_code)

        mapped_records = list(res.context["mapped"].object_list)
        mapped_ids = {r.id for r in mapped_records}
        self.assertIn(r_good.id, mapped_ids)
        self.assertIn(r_ignored.id, mapped_ids)
        self.assertNotIn(r_stale.id, mapped_ids)

    def test_unknown_state_is_ignored(self):
        self.client.force_login(self.admin)
        r_good = services.add_record(self.connector, vendor_id="p-known", product=self.asset_a)
        r_good.state = RecordState.GOOD
        r_good.save()

        url = reverse("pro_connectors_upstream_records", kwargs={"cid": self.connector.id})

        # Only unknown state: ignored, all records shown
        res = self.client.get(f"{url}?state=INVALID_STATE")
        self.assertEqual(200, res.status_code)
        mapped_records = list(res.context["mapped"].object_list)
        mapped_ids = {r.id for r in mapped_records}
        self.assertIn(r_good.id, mapped_ids)

        # Known + unknown state: unknown ignored, filters by known
        r_stale = services.add_record(self.connector, vendor_id="p-stale-2", product=self.asset_a)
        r_stale.state = RecordState.STALE
        r_stale.save()

        res = self.client.get(f"{url}?state=GOOD&state=INVALID_STATE")
        self.assertEqual(200, res.status_code)
        mapped_records = list(res.context["mapped"].object_list)
        mapped_ids = {r.id for r in mapped_records}
        self.assertIn(r_good.id, mapped_ids)
        self.assertNotIn(r_stale.id, mapped_ids)

    def test_subtype_toggle_and_severity_override(self):
        fake_subtypes = (
            SubtypeSpec("sast", "SAST", "SonarQube Scan"),
            SubtypeSpec("sca", "SCA", "Dependency-Track"),
        )
        patched_spec = replace(get_spec(FAKE_KEY), subtypes=fake_subtypes)
        record = services.add_record(self.connector, vendor_id="p-sub", product=self.asset_a)
        self.client.force_login(self.admin)

        with patch.dict("dojo.pro.connectors.registry.SUPPORTED", {FAKE_KEY: patched_spec}):
            url = reverse(
                "pro_connectors_upstream_record_subtype",
                kwargs={"cid": self.connector.id, "rid": record.id, "subtype": "sast"},
            )

            # Severity lower than connector's "Medium" is rejected
            res = self.client.post(url, {"minimum_severity": "Low"})
            self.assertEqual(302, res.status_code)
            test_row = record.tests.get(subtype="sast")
            self.assertNotEqual("Low", test_row.minimum_severity)

            # Severity at or above connector's "Medium" is accepted
            res = self.client.post(url, {"minimum_severity": "High"})
            self.assertEqual(302, res.status_code)
            test_row.refresh_from_db()
            self.assertEqual("High", test_row.minimum_severity)

            # Toggle enabled off
            res = self.client.post(url, {"_submitted": "1"})
            self.assertEqual(302, res.status_code)
            test_row.refresh_from_db()
            self.assertFalse(test_row.enabled)

            # Toggle enabled on
            res = self.client.post(url, {"enabled": "on", "_submitted": "1"})
            self.assertEqual(302, res.status_code)
            test_row.refresh_from_db()
            self.assertTrue(test_row.enabled)

            # Deleted underlying test cannot be re-enabled
            test_row.imported_at = timezone.now()
            test_row.test = None
            test_row.enabled = False
            test_row.save()

            res = self.client.post(url, {"enabled": "on", "_submitted": "1"})
            self.assertEqual(302, res.status_code)
            test_row.refresh_from_db()
            self.assertFalse(test_row.enabled)

    def test_subtype_change_requires_edit_on_asset(self):
        fake_subtypes = (
            SubtypeSpec("sast", "SAST", "SonarQube Scan"),
        )
        patched_spec = replace(get_spec(FAKE_KEY), subtypes=fake_subtypes)
        # Give reader configuration permissions only
        self.reader.user_permissions.add(*Permission.objects.filter(
            content_type__app_label="pro_connectors",
            codename__in=["view_upstreamconnector", "change_upstreamconnector"],
        ))
        record_b = services.add_record(self.connector, vendor_id="p-asset-b", product=self.asset_b)

        self.client.force_login(self.reader)
        with patch.dict("dojo.pro.connectors.registry.SUPPORTED", {FAKE_KEY: patched_spec}):
            url = reverse(
                "pro_connectors_upstream_record_subtype",
                kwargs={"cid": self.connector.id, "rid": record_b.id, "subtype": "sast"},
            )
            # Reader cannot edit asset B -> 403 / PermissionDenied
            res = self.client.post(url, {"minimum_severity": "High"})
            assert_denied(self, res)

            # Admin on nonexistent subtype -> 404
            self.client.force_login(self.admin)
            bad_url = reverse(
                "pro_connectors_upstream_record_subtype",
                kwargs={"cid": self.connector.id, "rid": record_b.id, "subtype": "unknown_subtype"},
            )
            res = self.client.post(bad_url, {"minimum_severity": "High"})
            self.assertEqual(404, res.status_code)
