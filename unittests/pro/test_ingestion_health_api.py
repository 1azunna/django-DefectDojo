"""
Ingestion Health REST API (Pro's /api/v2/ingestion_health/sources/, its detail and anomalies/): read-only, Pro's
shapes, authentication, per-kind visibility (hidden and archived assets), filters, read-only mode and bounded queries.
"""
import re
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.core.cache import cache
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, Product, System_Settings
from dojo.pro.identity import service_users
from dojo.pro.ingestion import queries, services
from dojo.pro.ingestion.constants import STATUS_ORDER, AnomalyKind, AnomalyStatus, SourceKind, SourceStatus
from dojo.pro.ingestion.models import IngestionAnomaly, IngestionSource
from dojo.urls import v2_api
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_ingestion_health import NOTIFY, IngestionWorld
from unittests.test_rest_framework import get_open_api3_json_schema

SOURCES = "/api/v2/ingestion_health/sources/"
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
# Pro's IngestionSource and IngestionAnomaly (Pro demo v2 OpenAPI schema, 3.6.0, read 2026-12-14).
SOURCE_FIELDS = {"id", "kind", "name", "connector_id", "rule_id", "product_id", "scan_type", "status", "last_run_at",
                 "last_run_status", "last_result_count", "baseline_median", "baseline_sample_size",
                 "expected_interval_seconds", "next_expected_at", "open_anomalies", "acknowledged_anomalies",
                 "thresholds", "can_edit"}
ANOMALY_FIELDS = {"id", "kind", "status", "detected_at", "observed_value", "baseline_value", "reason",
                  "acknowledged_at", "acknowledged_by", "resolved_at"}


def api_for(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def detail(pk):
    return f"{SOURCES}{pk}/"


def anomalies(pk):
    return f"{SOURCES}{pk}/anomalies/"


def ids(response):
    return {row["id"] for row in response.json()["results"]}


class IngestionHealthApiTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, IngestionWorld, DojoTestCase):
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
            services.check_all(now)
        cls.source_a = IngestionSource.objects.get(product=cls.asset_a)
        cls.source_b = IngestionSource.objects.get(product=cls.asset_b)
        cls.anomaly_a = cls.source_a.anomalies.get()
        cls.connector_source = IngestionSource.objects.get(connector=cls.cobalt)
        cls.rule_source = IngestionSource.objects.get(rule=cls.rule)
        IngestionAnomaly.objects.create(source=cls.connector_source, kind=AnomalyKind.STALE, detected_at=now,
                                        observed_value=4, status=AnomalyStatus.ACKNOWLEDGED, acknowledged_at=now,
                                        acknowledged_by=cls.admin, reason="Vendor outage")
        services.refresh_statuses()

    def setUp(self):
        super().setUp()
        System_Settings.objects.update(read_only_mode=False)
        cache.clear()
        reset_l1_cache()

    def test_routes_are_off_the_v2_router(self):
        self.assertFalse({prefix for prefix, _viewset, _basename in v2_api.registry if "ingestion" in prefix})
        self.assertEqual(200, api_for(self.admin).get(SOURCES).status_code)

    def test_source_and_anomaly_shapes_match_pro(self):
        admin = api_for(self.admin)
        listed = admin.get(SOURCES).json()
        self.assertEqual({"count", "next", "previous", "results"}, set(listed))
        row = admin.get(detail(self.source_a.id)).json()
        self.assertEqual(SOURCE_FIELDS, set(row))
        self.assertEqual(("api_import", f"{self.asset_a.name} / IH Unit Scan", None, None, self.asset_a.id,
                          "IH Unit Scan", "zero_result", 0, 11.0, 3, 1, True),
                         (row["kind"], row["name"], row["connector_id"], row["rule_id"], row["product_id"],
                          row["scan_type"], row["status"], row["last_result_count"], row["baseline_median"],
                          row["baseline_sample_size"], row["open_anomalies"], row["can_edit"]))
        self.assertEqual({"volume_drop_percent": 50, "stale_after_missed_runs": 3, "snooze_until": None,
                          "alert_on_zero_results": True}, row["thresholds"])
        connector = admin.get(detail(self.connector_source.id)).json()
        self.assertEqual(("connector", "IH Cobalt", self.cobalt.id, None, None, "", 1),
                         (connector["kind"], connector["name"], connector["connector_id"], connector["product_id"],
                          connector["rule_id"], connector["scan_type"], connector["acknowledged_anomalies"]))
        rule = admin.get(detail(self.rule_source.id)).json()
        self.assertEqual(("scheduled_rule", "IH Nightly", self.rule.id), (rule["kind"], rule["name"],
                                                                         rule["rule_id"]))
        history = admin.get(anomalies(self.source_a.id))
        self.assertEqual(200, history.status_code)
        self.assertIsInstance(history.json(), list)
        self.assertEqual(ANOMALY_FIELDS, set(history.json()[0]))
        self.assertEqual((self.anomaly_a.id, "zero_result", "open", 0, 11.0),
                         tuple(history.json()[0][key] for key in ("id", "kind", "status", "observed_value",
                                                                  "baseline_value")))
        acknowledged = admin.get(anomalies(self.connector_source.id)).json()[0]
        self.assertEqual(("acknowledged", "Vendor outage", self.admin.username),
                         (acknowledged["status"], acknowledged["reason"], acknowledged["acknowledged_by"]))

    def test_unauthenticated_is_401_and_tokens_read_their_scope(self):
        for url in (SOURCES, detail(self.source_a.id), anomalies(self.source_a.id)):
            with self.subTest(url=url):
                response = APIClient().get(url)
                self.assertEqual((401, "not_authenticated"), (response.status_code, response.json()["code"]))
        token = APIClient()
        token.credentials(HTTP_AUTHORIZATION=f"Token {Token.objects.create(user=self.viewer).key}")
        self.assertEqual({self.source_a.id, self.connector_source.id}, ids(token.get(SOURCES)))
        su, key = service_users.create(label="IH CI", username="svc-ih-ci", acting_user=self.admin)
        response = Client().get(SOURCES, HTTP_AUTHORIZATION=f"Token {key}")
        self.assertEqual(403, response.status_code)  # no connector view permission: Pro's 403
        self.assertEqual("permission_denied", response.json()["code"])
        su.user.user_permissions.add(Permission.objects.get(content_type__app_label="pro_connectors",
                                                            codename="view_upstreamconnector"))
        self.asset_b.authorized_users.add(su.user)
        response = Client().get(SOURCES, HTTP_AUTHORIZATION=f"Token {key}")
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({self.source_b.id, self.connector_source.id}, ids(response))

    def test_each_kind_needs_its_permission_and_hidden_or_archived_assets_never_show(self):
        self.assertEqual({self.source_a.id, self.source_b.id, self.connector_source.id, self.rule_source.id},
                         ids(api_for(self.admin).get(SOURCES)))
        viewer = api_for(self.viewer)
        listed = viewer.get(SOURCES)
        self.assertEqual({self.source_a.id, self.connector_source.id}, ids(listed))
        self.assertEqual(2, listed.json()["count"])
        self.assertNotIn(self.asset_b.name, listed.content.decode())
        self.assertNotIn("IH Nightly", listed.content.decode())
        for url in (detail(self.source_b.id), anomalies(self.source_b.id), detail(self.rule_source.id),
                    detail(999999)):
            with self.subTest(url=url):
                self.assertEqual(404, viewer.get(url).status_code)
        self.assertEqual(set(), ids(viewer.get(SOURCES, {"search": "Asset B"})))
        self.assertEqual(403, api_for(self.reader).get(SOURCES).status_code)  # asset access, no connector view
        Product.objects.filter(pk=self.asset_a.pk).update(archived_at=timezone.now())
        for user in (self.admin, self.viewer):
            with self.subTest(user=user.username):
                self.assertNotIn(self.source_a.id, ids(api_for(user).get(SOURCES)))
                self.assertEqual(404, api_for(user).get(detail(self.source_a.id)).status_code)
                self.assertEqual(404, api_for(user).get(anomalies(self.source_a.id)).status_code)

    def test_can_edit_follows_edit_access(self):
        viewer = api_for(self.viewer)
        rows = {row["id"]: row["can_edit"] for row in viewer.get(SOURCES).json()["results"]}
        # The asset's authorized user may edit it (OSS Product_Edit), but holds no connector change permission.
        self.assertEqual({self.source_a.id: True, self.connector_source.id: False}, rows)
        for source in IngestionSource.objects.filter(id__in=rows):
            with self.subTest(source=source.id):
                self.assertEqual(queries.can_edit(self.viewer, source), rows[source.id])
        self.assertFalse(api_for(self.viewer).get(detail(self.connector_source.id)).json()["can_edit"])
        self.assertTrue(api_for(self.viewer).get(detail(self.source_a.id)).json()["can_edit"])
        admin_rows = {row["id"]: row["can_edit"] for row in api_for(self.admin).get(SOURCES).json()["results"]}
        self.assertTrue(all(admin_rows.values()))
        self.assertEqual(4, len(admin_rows))

    def test_filters_search_and_order(self):
        admin = api_for(self.admin)
        self.assertEqual({self.connector_source.id}, ids(admin.get(SOURCES, {"kind": SourceKind.CONNECTOR})))
        self.assertEqual({self.source_a.id, self.source_b.id},
                         ids(admin.get(SOURCES, {"status": SourceStatus.ZERO_RESULT})))
        self.assertEqual({self.rule_source.id}, ids(admin.get(SOURCES, {"search": "nightly"})))
        ascending = [row["id"] for row in admin.get(SOURCES, {"o": "name"}).json()["results"]]
        descending = [row["id"] for row in admin.get(SOURCES, {"o": "-name"}).json()["results"]]
        self.assertEqual(4, len(ascending))
        self.assertEqual(list(reversed(descending)), ascending)
        self.assertNotEqual(ascending, descending)
        # Pro's default order: most open anomalies, then the worst status, then the name.
        rows = admin.get(SOURCES).json()["results"]
        rank = {status: index for index, status in enumerate(STATUS_ORDER)}
        default = [row["id"] for row in rows]
        expected = sorted(rows, key=lambda row: (-row["open_anomalies"], rank[row["status"]], row["name"]))
        self.assertEqual([row["id"] for row in expected], default)
        self.assertEqual({self.source_a.id, self.source_b.id}, set(default[:2]))
        self.assertNotIn(default, (sorted(default), sorted(default, reverse=True)))  # the data tells it from id order
        for params in ({"kind": "bogus"}, {"status": "bogus"}, {"o": "connector__secret"}):
            with self.subTest(params=params):
                self.assertEqual(400, admin.get(SOURCES, params).status_code)

    def test_read_only_api_has_no_writes(self):
        admin = api_for(self.admin)
        for method, url in (("post", SOURCES), ("put", detail(self.source_a.id)), ("patch", detail(self.source_a.id)),
                            ("delete", detail(self.source_a.id)), ("post", anomalies(self.source_a.id))):
            with self.subTest(method=method, url=url):
                self.assertEqual(405, getattr(admin, method)(url, {}, format="json").status_code)
        self.assertTrue(IngestionSource.objects.filter(pk=self.source_a.id).exists())
        System_Settings.objects.update(read_only_mode=True)
        cache.clear()
        reset_l1_cache()
        self.assertEqual(200, admin.get(SOURCES).status_code)

    def test_gets_write_nothing(self):
        admin = api_for(self.admin)
        for url in (SOURCES, detail(self.source_a.id), anomalies(self.source_a.id)):
            with self.subTest(url=url), CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, admin.get(url).status_code)
            self.assertEqual([], [q["sql"] for q in queries.captured_queries if WRITE.search(q["sql"])])

    def test_list_query_count_is_bounded(self):
        def counts():
            out = []
            for user in (self.admin, self.viewer):
                with CaptureQueriesContext(connection) as captured:
                    fresh = Dojo_User.objects.get(pk=user.pk)  # no permission cache carried between requests
                    self.assertEqual(200, api_for(fresh).get(SOURCES, {"limit": 100}).status_code)
                out.append(len(captured.captured_queries))
            return out

        before = counts()
        now = timezone.now()
        for index in range(30):
            product = Product.objects.create(name=f"IH Extra {index}", prod_type=self.asset_a.prod_type,
                                             description="x")
            product.authorized_users.add(self.viewer)
            IngestionSource.objects.create(kind=SourceKind.API_IMPORT, product=product, scan_type=f"IH Scan {index}",
                                           status=SourceStatus.HEALTHY, last_run_at=now)
        for index in range(5):
            connector = self.make_connector(label=f"IH Extra Connector {index}")
            IngestionSource.objects.create(kind=SourceKind.CONNECTOR, connector=connector, status=SourceStatus.STALE,
                                           open_anomalies=1, last_run_at=now)
        self.assertGreater(api_for(self.viewer).get(SOURCES, {"limit": 100}).json()["count"], 30)
        self.assertEqual(before, counts())

    def test_page_size_is_capped(self):
        for index in range(110):
            product = Product.objects.create(name=f"IH Cap {index}", prod_type=self.asset_a.prod_type,
                                             description="x")
            IngestionSource.objects.create(kind=SourceKind.API_IMPORT, product=product, scan_type="IH Cap")
        response = api_for(self.admin).get(SOURCES, {"limit": 1000}).json()
        self.assertEqual(100, len(response["results"]))
        self.assertGreater(response["count"], 100)


class IngestionHealthApiSchemaTest(DojoTestCase):

    """The API appears in the generated OpenAPI schema with Pro's read-only operations, and generates no warning."""

    def test_schema_has_pros_operations_and_no_warnings(self):
        from drf_spectacular.drainage import GENERATOR_STATS  # noqa: PLC0415 -- test-only import

        GENERATOR_STATS.reset()
        with GENERATOR_STATS.silence():
            paths = get_open_api3_json_schema()["paths"]
        for path in (SOURCES, SOURCES + "{id}/", SOURCES + "{id}/anomalies/"):
            with self.subTest(path=path):
                self.assertIn(path, paths)
                self.assertEqual({"get"}, set(paths[path]) - {"parameters"})
        self.assertLessEqual({"kind", "status", "search", "o", "limit", "offset"},
                             {p["name"] for p in paths[SOURCES]["get"]["parameters"]})
        anomalies_schema = paths[SOURCES + "{id}/anomalies/"]["get"]["responses"]["200"]["content"]["application/json"]
        self.assertEqual("array", anomalies_schema["schema"]["type"])
        mine = re.compile(r"IngestionSource|IngestionAnomaly|ingestion_health|Thresholds")
        noise = [message for message in (*GENERATOR_STATS._warn_cache, *GENERATOR_STATS._error_cache)
                 if mine.search(message)]
        self.assertEqual([], noise)
