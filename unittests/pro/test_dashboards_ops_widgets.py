"""
The Scan Cadence and Ingestion Health Status dashboard widgets: counts over the viewer's own data only (hidden and
archived assets never counted), "unavailable" (never 0) when the numbers cannot be computed, bounded queries, and
their place in the widget registry (palette, settings dialog, layout save).
"""
from datetime import timedelta
from unittest.mock import patch

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Dojo_User, Product
from dojo.pro.compliance import services as cadence
from dojo.pro.compliance.constants import Scope
from dojo.pro.dashboards import forms, services, widgets
from dojo.pro.dashboards.constants import DEFAULT_SIZES, WIDGET_TYPES
from dojo.pro.dashboards.filtering import WidgetConfigError
from dojo.pro.ingestion import services as ingestion
from dojo.pro.ingestion.constants import AnomalyKind, SourceKind, SourceStatus
from dojo.pro.ingestion.models import IngestionAnomaly, IngestionHealthSettings, IngestionSource
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedRulesListenerMixin
from unittests.pro.test_compliance_scan_cadence import ScanCadenceWorld
from unittests.pro.test_ingestion_health import NOTIFY, IngestionWorld


def data(user, widget_type, **config):
    return widgets.widget_data({"id": "w", "type": widget_type, "config": config}, user)


def fresh(user):
    return Dojo_User.objects.get(pk=user.pk)  # no permission cache carried between widget computations


class WidgetRegistryTest(DojoTestCase):
    def test_both_widgets_are_registered_with_settings_and_sizes(self):
        for widget_type in ("scan_cadence", "ingestion_health"):
            with self.subTest(widget_type=widget_type):
                self.assertIn(widget_type, WIDGET_TYPES)
                self.assertIn(widget_type, DEFAULT_SIZES)
                keys = [field["key"] for field in forms.get_widget_schemas()[widget_type]]
                self.assertEqual(["title", "limit", "refresh_interval"], keys)
                widgets.validate_config(widget_type, {"limit": 5})
                services.clean_widget_config(widget_type, {"limit": 5})
                with self.assertRaises(WidgetConfigError):
                    widgets.validate_config(widget_type, {"limit": "many"})
        self.assertEqual("Ingestion Health Status", str(WIDGET_TYPES["ingestion_health"][0]))
        self.assertEqual("Scan Cadence", str(WIDGET_TYPES["scan_cadence"][0]))


class ScanCadenceWidgetTest(PinnedRulesListenerMixin, ScanCadenceWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        now = timezone.now()
        cls.scan(cls.asset_a, now - timedelta(days=1))
        cls.scan(cls.asset_b, now - timedelta(days=30))
        cls.weekly = cls.policy(name="SC Weekly")
        cls.hidden_only = cls.policy(name="SC Hidden Only", scope_type=Scope.ASSET, product=cls.asset_b)
        for policy in (cls.weekly, cls.hidden_only):
            cadence.evaluate_policy(policy, now)

    def test_counts_are_the_viewers_status_rows_worst_first(self):
        admin = data(self.admin, "scan_cadence")
        self.assertEqual("live", admin["availability"])
        self.assertEqual({"overdue": 2, "never_scanned": 1, "due": 0, "compliant": 1}, admin["counts"])
        self.assertEqual(["overdue", "never_scanned", "due", "compliant"], [row["status"] for row in admin["rows"]])
        self.assertEqual((4, 3, 2), (admin["total"], admin["assets"], admin["policies"]))
        self.assertEqual(reverse("pro_scan_cadence"), admin["url"])
        reader = data(self.reader, "scan_cadence")
        self.assertEqual({"overdue": 0, "never_scanned": 0, "due": 0, "compliant": 1}, reader["counts"])
        self.assertEqual((1, 1, 1), (reader["total"], reader["assets"], reader["policies"]))
        self.assertEqual([], reader["items"])
        self.assertNotIn("SC Hidden", str(reader))
        self.assertEqual(f"{reverse('pro_scan_cadence')}?status=overdue", admin["rows"][0]["url"])

    def test_most_overdue_assets_are_listed_and_limited(self):
        payload = data(self.admin, "scan_cadence", limit=1)
        self.assertEqual(1, len(payload["items"]))
        item = payload["items"][0]
        self.assertEqual((self.asset_b.id, "SC Hidden Asset B", "overdue"),
                         (item["product_id"], item["product_name"], item["status"]))
        self.assertEqual(f"{reverse('pro_scan_cadence')}?asset={self.asset_b.id}&policy={item['policy_id']}",
                         item["url"])
        self.assertEqual(2, len(data(self.admin, "scan_cadence")["items"]))

    def test_archived_assets_and_disabled_policies_are_not_counted(self):
        Product.objects.filter(pk=self.asset_b.pk).update(archived_at=timezone.now())
        payload = data(self.admin, "scan_cadence")
        self.assertEqual({"overdue": 0, "never_scanned": 1, "due": 0, "compliant": 1}, payload["counts"])
        self.assertEqual([], payload["items"])
        self.weekly.enabled = False
        self.weekly.save()
        self.hidden_only.enabled = False
        self.hidden_only.save()
        off = data(self.admin, "scan_cadence")
        self.assertEqual("unavailable", off["availability"])
        self.assertNotIn("counts", off)
        self.assertTrue(off["reason"])

    def test_unavailable_not_zero_without_an_enabled_policy_the_viewer_can_see(self):
        self.weekly.delete()
        reader = data(self.reader, "scan_cadence")  # the only policy names a hidden asset
        self.assertEqual("unavailable", reader["availability"])
        self.assertNotIn("counts", reader)
        self.assertNotIn("total", reader)
        self.assertEqual("live", data(self.admin, "scan_cadence")["availability"])

    def test_query_count_is_bounded(self):
        def count():
            with CaptureQueriesContext(connection) as captured:
                data(fresh(self.reader), "scan_cadence", limit=50)
            return len(captured.captured_queries)

        before = count()
        now = timezone.now()
        for index in range(25):
            product = Product.objects.create(name=f"SC W {index}", prod_type=self.org, description="x")
            product.authorized_users.add(self.reader)
            self.scan(product, now - timedelta(days=20 + index))
        for index in range(4):
            cadence.evaluate_policy(self.policy(name=f"SC W Policy {index}"), now)
        cadence.evaluate_policy(self.weekly, now)
        self.assertGreater(len(data(self.reader, "scan_cadence", limit=50)["items"]), 25)
        self.assertEqual(before, count())


class IngestionHealthWidgetTest(PinnedRulesListenerMixin, IngestionWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_ingestion_world()
        now = timezone.now()
        for product in (cls.asset_a, cls.asset_b):
            for days, findings in ((4, 10), (3, 12), (2, 11), (1, 0)):
                cls.api_import(product, now - timedelta(days=days), findings)
        cls.cobalt = cls.make_connector(label="IH Cobalt")
        cls.rule = cls.scheduled_rule()
        with patch(NOTIFY):
            ingestion.check_all(now)
        cls.source_a = IngestionSource.objects.get(product=cls.asset_a)
        cls.connector_source = IngestionSource.objects.get(connector=cls.cobalt)
        IngestionAnomaly.objects.create(source=cls.connector_source, kind=AnomalyKind.STALE, detected_at=now,
                                        observed_value=4)
        ingestion.refresh_statuses()

    def statuses(self, payload):
        return {status: count for status, count in payload["counts"].items() if count}

    def test_counts_only_the_sources_the_viewer_may_see(self):
        admin = data(self.admin, "ingestion_health")
        self.assertEqual("live", admin["availability"])
        self.assertEqual({"zero_result": 2, "stale": 1, "never_ran": 1}, self.statuses(admin))
        self.assertEqual((4, 3), (admin["total"], admin["open_anomalies"]))
        self.assertEqual(set(SourceStatus.values), set(admin["counts"]))
        self.assertEqual(reverse("pro_ingestion_health"), admin["url"])
        viewer = data(self.viewer, "ingestion_health")
        self.assertEqual({"zero_result": 1, "stale": 1}, self.statuses(viewer))
        self.assertEqual((2, 2), (viewer["total"], viewer["open_anomalies"]))
        self.assertEqual({self.connector_source.id, self.source_a.id}, {item["id"] for item in viewer["items"]})
        self.assertNotIn(self.asset_b.name, str(viewer))
        self.assertNotIn("IH Nightly", str(viewer))
        # Worst first: Stale before Zero Result.
        self.assertEqual([self.connector_source.id, self.source_a.id], [item["id"] for item in viewer["items"]])
        self.assertEqual(reverse("pro_ingestion_anomalies", args=[self.source_a.id]), viewer["items"][1]["url"])

    def test_archived_assets_are_not_counted(self):
        Product.objects.filter(pk=self.asset_a.pk).update(archived_at=timezone.now())
        viewer = data(self.viewer, "ingestion_health")
        self.assertEqual({"stale": 1}, self.statuses(viewer))
        self.assertEqual(1, viewer["total"])

    def test_unavailable_not_zero_without_permission_or_while_switched_off(self):
        reader = data(self.reader, "ingestion_health")  # can see asset A, has no connector view permission
        self.assertEqual("unavailable", reader["availability"])
        self.assertNotIn("counts", reader)
        IngestionHealthSettings.objects.create(enabled=False)
        off = data(self.admin, "ingestion_health")
        self.assertEqual("unavailable", off["availability"])
        self.assertNotIn("counts", off)
        self.assertNotIn("total", off)

    def test_query_count_is_bounded(self):
        def count():
            with CaptureQueriesContext(connection) as captured:
                data(fresh(self.viewer), "ingestion_health", limit=50)
            return len(captured.captured_queries)

        before = count()
        for index in range(30):
            product = Product.objects.create(name=f"IH W {index}", prod_type=self.asset_a.prod_type, description="x")
            product.authorized_users.add(self.viewer)
            source = IngestionSource.objects.create(kind=SourceKind.API_IMPORT, product=product,
                                                    scan_type=f"IH W {index}", status=SourceStatus.STALE,
                                                    open_anomalies=1)
            IngestionAnomaly.objects.create(source=source, kind=AnomalyKind.STALE, detected_at=timezone.now())
        self.assertGreater(len(data(self.viewer, "ingestion_health", limit=50)["items"]), 30)
        self.assertEqual(before, count())
