"""
Scan Cadence REST API (Pro's /api/v2/scan_cadence_policies/, /api/v2/scan_cadence_status/ and its attestation/):
shapes, authentication, scoping (hidden and archived assets), write permissions with RBAC off and on, read-only mode,
CSRF, mounting off the v2 router and bounded query counts.
"""
import csv
import io
import re
from datetime import timedelta
from unittest.mock import patch

from django.core.cache import cache
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, Product, System_Settings
from dojo.pro.compliance import services
from dojo.pro.compliance.constants import CadenceStatus, Scope
from dojo.pro.compliance.models import ScanCadencePolicy, ScanCadenceStatus
from dojo.pro.identity import service_users
from dojo.urls import v2_api
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_compliance_scan_cadence import ScanCadenceWorld
from unittests.test_rest_framework import get_open_api3_json_schema

POLICIES = "/api/v2/scan_cadence_policies/"
STATUS = "/api/v2/scan_cadence_status/"
ATTESTATION = "/api/v2/scan_cadence_status/attestation/"
DISPATCH = "dojo.pro.compliance.signals.dojo_dispatch_task"
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)

# Pro's ScanCadencePolicy and ProductCadenceStatus fields (Pro demo v2 OpenAPI schema, 3.6.0, read 2026-12-14).
POLICY_FIELDS = {"id", "name", "enabled", "scope_type", "product_type", "regulation", "product", "business_criticality",
                 "critical_functions_only", "required_test_types", "interval_days", "grace_days", "notify",
                 "created_by", "created_at", "updated_at", "product_name", "product_type_name", "regulation_name",
                 "test_type_details"}
STATUS_FIELDS = {"id", "product", "product_name", "policy", "policy_name", "status", "last_test_at", "last_test_type",
                 "last_test_type_name", "overdue_since", "computed_at", "interval_days", "grace_days"}


def api_for(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def detail(base, pk):
    return f"{base}{pk}/"


def results(response):
    return [row["id"] for row in response.json()["results"]]


def read_only(*, on):
    System_Settings.objects.update(read_only_mode=on)
    cache.clear()
    reset_l1_cache()


class ScanCadenceApiTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ScanCadenceWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        now = timezone.now()
        cls.scan(cls.asset_a, now - timedelta(days=1), cls.pentest)
        cls.scan(cls.asset_b, now - timedelta(days=30))
        cls.everything = cls.policy(name="SC All Assets")
        cls.hidden_only = cls.policy(name="SC Hidden Asset Only", scope_type=Scope.ASSET, product=cls.asset_b)
        for policy in (cls.everything, cls.hidden_only):
            services.evaluate_policy(policy, now)

    def setUp(self):
        super().setUp()
        read_only(on=False)

    def tearDown(self):
        read_only(on=False)
        super().tearDown()

    def row(self, policy, product):
        return ScanCadenceStatus.objects.get(policy=policy, product=product)

    def test_routes_are_off_the_v2_router(self):
        registered = {prefix for prefix, _viewset, _basename in v2_api.registry}
        self.assertFalse({"scan_cadence_policies", "scan_cadence_status"} & registered)
        self.assertEqual(200, api_for(self.admin).get(POLICIES).status_code)
        self.assertEqual(200, api_for(self.admin).get(STATUS).status_code)

    def test_policy_and_status_shapes_match_pro(self):
        self.everything.required_test_types.add(self.pentest)
        policy = api_for(self.admin).get(detail(POLICIES, self.everything.id)).json()
        self.assertEqual(POLICY_FIELDS, set(policy))
        self.assertEqual(("SC All Assets", "all", [self.pentest.id], [{"id": self.pentest.id, "name": "SC Pen Test"}],
                          7, 2, True, True, None),
                         (policy["name"], policy["scope_type"], policy["required_test_types"],
                          policy["test_type_details"], policy["interval_days"], policy["grace_days"], policy["notify"],
                          policy["enabled"], policy["business_criticality"]))
        asset = api_for(self.admin).get(detail(POLICIES, self.hidden_only.id)).json()
        self.assertEqual(("product", self.asset_b.id, "SC Hidden Asset B"),
                         (asset["scope_type"], asset["product"], asset["product_name"]))
        row = self.row(self.everything, self.asset_a)
        status = api_for(self.admin).get(detail(STATUS, row.id)).json()
        self.assertEqual(STATUS_FIELDS, set(status))
        self.assertEqual((self.asset_a.id, "SC Asset A", self.everything.id, "SC All Assets", "compliant",
                          self.pentest.id, "SC Pen Test", None, 7, 2),
                         (status["product"], status["product_name"], status["policy"], status["policy_name"],
                          status["status"], status["last_test_type"], status["last_test_type_name"],
                          status["overdue_since"], status["interval_days"], status["grace_days"]))
        listed = api_for(self.admin).get(STATUS, {"limit": 1}).json()
        self.assertEqual({"count", "next", "previous", "results"}, set(listed))
        self.assertEqual(1, len(listed["results"]))

    def test_unauthenticated_is_401_and_a_token_or_service_user_reads_its_scope(self):
        for url in (POLICIES, STATUS, ATTESTATION, detail(POLICIES, self.everything.id)):
            with self.subTest(url=url):
                response = APIClient().get(url)
                self.assertEqual(401, response.status_code)
                self.assertEqual("not_authenticated", response.json()["code"])
        self.assertEqual(401, APIClient().post(POLICIES, {"name": "x"}, format="json").status_code)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token not-a-token")
        self.assertEqual((401, "authentication_failed"),
                         (client.get(STATUS).status_code, client.get(STATUS).json()["code"]))
        token = APIClient()
        token.credentials(HTTP_AUTHORIZATION=f"Token {Token.objects.create(user=self.reader).key}")
        self.assertEqual({self.asset_a.id}, {row["product"] for row in token.get(STATUS).json()["results"]})
        su, key = service_users.create(label="SC CI", username="svc-sc-ci", acting_user=self.admin)
        self.asset_c.authorized_users.add(su.user)
        service = Client()
        response = service.get(STATUS, HTTP_AUTHORIZATION=f"Token {key}")
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({self.asset_c.id}, {row["product"] for row in response.json()["results"]})
        self.assertEqual(403, service.post(POLICIES, {"name": "x"}, content_type="application/json",
                                           HTTP_AUTHORIZATION=f"Token {key}").status_code)

    def test_reader_never_sees_hidden_or_archived_assets_or_policies_naming_them(self):
        reader = api_for(self.reader)
        self.assertEqual([self.everything.id], results(reader.get(POLICIES)))
        self.assertEqual(404, reader.get(detail(POLICIES, self.hidden_only.id)).status_code)
        rows = reader.get(STATUS).json()
        self.assertEqual({self.asset_a.id}, {row["product"] for row in rows["results"]})
        self.assertEqual(1, rows["count"])
        self.assertNotIn("SC Hidden Asset B", reader.get(STATUS).content.decode())
        hidden_row = self.row(self.everything, self.asset_b)
        self.assertEqual(404, reader.get(detail(STATUS, hidden_row.id)).status_code)
        for params in ({"product": self.asset_b.id}, {"product_type": self.hidden_org.id},
                       {"policy": self.hidden_only.id}):
            with self.subTest(params=params):
                self.assertEqual([], results(reader.get(STATUS, params)))
        # The admin sees every row; an archived asset leaves every list, count and detail, the admin's included.
        self.assertEqual(4, api_for(self.admin).get(STATUS).json()["count"])
        Product.objects.filter(pk=self.asset_a.pk).update(archived_at=timezone.now())
        for user in (self.admin, self.reader):
            with self.subTest(user=user.username):
                listed = api_for(user).get(STATUS).json()
                self.assertNotIn(self.asset_a.id, {row["product"] for row in listed["results"]})
                self.assertEqual(404, api_for(user).get(detail(STATUS, self.row(self.everything, self.asset_a).id))
                                 .status_code)
        self.assertEqual(3, api_for(self.admin).get(STATUS).json()["count"])
        self.assertEqual(0, api_for(self.reader).get(STATUS).json()["count"])

    def test_status_filters_and_worst_first_order(self):
        admin = api_for(self.admin)
        statuses = [row["status"] for row in admin.get(STATUS).json()["results"]]
        self.assertEqual([CadenceStatus.OVERDUE, CadenceStatus.OVERDUE, CadenceStatus.NEVER_SCANNED,
                          CadenceStatus.COMPLIANT], statuses)
        self.assertEqual({self.asset_c.id}, {row["product"] for row in admin.get(STATUS, {"status": "never_scanned"})
                                             .json()["results"]})
        self.assertEqual({self.asset_a.id}, {row["product"] for row in admin.get(STATUS, {"regulation":
                                                                                         self.regulation.id})
                                             .json()["results"]})
        self.assertEqual(2, admin.get(STATUS, {"product_type": self.org.id}).json()["count"])
        self.assertEqual(400, admin.get(STATUS, {"status": "bogus"}).status_code)

    def test_maintainer_creates_updates_and_deletes_through_the_ui_rules(self):
        api = api_for(self.maintainer)
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            created = api.post(POLICIES, {"name": "SC Via API", "scope_type": "product", "product": self.asset_c.id,
                                          "regulation": self.regulation.id, "required_test_types": [self.pentest.id],
                                          "interval_days": 30, "grace_days": 5, "notify": False}, format="json")
        self.assertEqual(201, created.status_code, created.content)
        body = created.json()
        policy = ScanCadencePolicy.objects.get(pk=body["id"])
        # The selectors of other scopes are cleared, as the dialog does; the creator is recorded.
        self.assertEqual((self.asset_c.id, None, self.maintainer.id, [self.pentest.id], 30, 5, False),
                         (policy.product_id, policy.regulation_id, policy.created_by_id,
                          list(policy.required_test_types.values_list("id", flat=True)), policy.interval_days,
                          policy.grace_days, policy.notify))
        self.assertEqual(1, dispatch.call_count)
        self.assertEqual({"policy_id": policy.id}, dispatch.call_args.kwargs)
        # The chosen scope's selector is required, bounds hold, and a hidden asset is refused without naming it.
        for payload, field in (({"name": "x", "scope_type": "product"}, "product"),
                               ({"name": "x", "scope_type": "criticality"}, "business_criticality"),
                               ({"name": "x", "interval_days": 0}, "interval_days"),
                               ({"name": "x", "grace_days": 36501}, "grace_days"),
                               ({"name": "", "scope_type": "all"}, "name")):
            with self.subTest(payload=payload):
                refused = api.post(POLICIES, payload, format="json")
                self.assertEqual(400, refused.status_code)
                self.assertIn(field, refused.json())
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            patched = api.patch(detail(POLICIES, policy.id), {"scope_type": "criticality",
                                                              "business_criticality": "high"}, format="json")
        self.assertEqual(200, patched.status_code, patched.content)
        policy.refresh_from_db()
        self.assertEqual(("criticality", "high", None), (policy.scope_type, policy.business_criticality,
                                                          policy.product_id))
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(200, api.patch(detail(POLICIES, policy.id), {"interval_days": 9}, format="json")
                             .status_code)
        policy.refresh_from_db()
        self.assertEqual(("criticality", "high", 9), (policy.scope_type, policy.business_criticality,
                                                       policy.interval_days))
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            put = api.put(detail(POLICIES, policy.id), {"name": "SC Put", "scope_type": "all"}, format="json")
        self.assertEqual(200, put.status_code, put.content)
        policy.refresh_from_db()
        self.assertEqual(("SC Put", "all", ""), (policy.name, policy.scope_type, policy.business_criticality))
        services.evaluate_policy(policy, timezone.now())
        self.assertTrue(ScanCadenceStatus.objects.filter(policy=policy).exists())
        self.assertEqual(204, api.delete(detail(POLICIES, policy.id)).status_code)
        self.assertFalse(ScanCadencePolicy.objects.filter(pk=policy.id).exists())
        self.assertFalse(ScanCadenceStatus.objects.filter(policy_id=policy.id).exists())

    def test_reader_writes_are_refused_and_change_nothing(self):
        reader = api_for(self.reader)
        url = detail(POLICIES, self.everything.id)
        before = ScanCadencePolicy.objects.count()
        with patch(DISPATCH) as dispatch:
            self.assertEqual(403, reader.post(POLICIES, {"name": "SC Reader", "scope_type": "all"},
                                              format="json").status_code)
            self.assertEqual(403, reader.patch(url, {"interval_days": 1}, format="json").status_code)
            self.assertEqual(403, reader.put(url, {"name": "SC Reader", "scope_type": "all"}, format="json")
                             .status_code)
            self.assertEqual(403, reader.delete(url).status_code)
        self.assertEqual(0, dispatch.call_count)
        self.everything.refresh_from_db()
        self.assertEqual((before, 7, "SC All Assets"), (ScanCadencePolicy.objects.count(),
                                                        self.everything.interval_days, self.everything.name))
        # Statuses and attestation have no write methods at all.
        admin = api_for(self.admin)
        row = self.row(self.everything, self.asset_a)
        self.assertEqual(405, admin.post(STATUS, {}, format="json").status_code)
        self.assertEqual(405, admin.patch(detail(STATUS, row.id), {"status": "compliant"}, format="json").status_code)
        self.assertEqual(405, admin.delete(detail(STATUS, row.id)).status_code)
        self.assertEqual(405, admin.post(ATTESTATION, {}, format="json").status_code)

    def test_session_writes_need_csrf(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        refused = client.post(POLICIES, {"name": "SC No CSRF", "scope_type": "all"}, content_type="application/json")
        self.assertEqual(403, refused.status_code)
        self.assertFalse(ScanCadencePolicy.objects.filter(name="SC No CSRF").exists())
        self.assertEqual(403, client.delete(detail(POLICIES, self.everything.id)).status_code)
        self.assertTrue(ScanCadencePolicy.objects.filter(pk=self.everything.id).exists())

    def test_read_only_mode_refuses_writes_and_keeps_reads(self):
        read_only(on=True)
        admin = api_for(self.admin)
        with patch(DISPATCH) as dispatch:
            self.assertEqual(423, admin.post(POLICIES, {"name": "SC RO", "scope_type": "all"}, format="json")
                             .status_code)
            self.assertEqual(423, admin.patch(detail(POLICIES, self.everything.id), {"interval_days": 1},
                                              format="json").status_code)
            self.assertEqual(423, admin.delete(detail(POLICIES, self.everything.id)).status_code)
        self.assertEqual(0, dispatch.call_count)
        self.assertEqual(2, ScanCadencePolicy.objects.count())
        self.assertEqual(200, admin.get(POLICIES).status_code)
        self.assertEqual(200, admin.get(STATUS).status_code)

    def test_attestation_is_scoped_validated_and_writes_nothing(self):
        today = services.utc_today()
        params = {"policy": self.everything.id, "start": (today - timedelta(days=30)).isoformat(),
                  "end": today.isoformat(), "format": "csv"}
        with CaptureQueriesContext(connection) as queries:
            response = api_for(self.reader).get(ATTESTATION, params)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual([], [q["sql"] for q in queries.captured_queries if WRITE.search(q["sql"])])
        self.assertIn("attachment;", response["Content-Disposition"])
        text = response.content.decode()
        self.assertIn("SC Asset A", text)
        self.assertNotIn("SC Hidden Asset B", text)
        self.assertTrue(list(csv.reader(io.StringIO(text))))
        xlsx = api_for(self.admin).get(ATTESTATION, {**params, "format": "xlsx"})
        self.assertEqual(200, xlsx.status_code)
        self.assertTrue(xlsx.content.startswith(b"PK"))
        reader = api_for(self.reader)
        for bad, field in (({**params, "policy": self.hidden_only.id}, "policy"),
                           ({**params, "end": (today + timedelta(days=1)).isoformat()}, None),
                           ({**params, "start": "not-a-date"}, "start"),
                           ({**params, "format": "pdf"}, "format")):
            with self.subTest(bad=bad):
                refused = reader.get(ATTESTATION, bad)
                self.assertEqual(400, refused.status_code)
                if field:
                    self.assertIn(field, refused.json())
                self.assertNotIn("SC Hidden Asset", refused.content.decode())

    def test_gets_write_nothing(self):
        admin = api_for(self.admin)
        row = self.row(self.everything, self.asset_a)
        for url in (POLICIES, STATUS, detail(POLICIES, self.everything.id), detail(STATUS, row.id)):
            with self.subTest(url=url), CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, admin.get(url).status_code)
            self.assertEqual([], [q["sql"] for q in queries.captured_queries if WRITE.search(q["sql"])])

    def test_list_query_counts_are_bounded(self):
        def counts():
            out = []
            for user, url in ((self.admin, POLICIES), (self.admin, STATUS), (self.reader, POLICIES),
                              (self.reader, STATUS)):
                client = api_for(Dojo_User.objects.get(pk=user.pk))  # no permission cache carried between requests
                with CaptureQueriesContext(connection) as captured:
                    self.assertEqual(200, client.get(url, {"limit": 100}).status_code)
                out.append(len(captured.captured_queries))
            return out

        before = counts()
        now = timezone.now()
        for index in range(20):
            product = Product.objects.create(name=f"SC Extra {index}", prod_type=self.org, description="x")
            product.authorized_users.add(self.reader)
            self.scan(product, now - timedelta(days=index), self.pentest)
        for index in range(5):
            policy = self.policy(name=f"SC Extra Policy {index}")
            policy.required_test_types.add(self.pentest, self.scan_type)
            services.evaluate_policy(policy, now)
        self.assertGreater(api_for(self.reader).get(STATUS, {"limit": 100}).json()["count"], 100 - 1)
        self.assertEqual(before, counts())

    def test_page_size_is_capped(self):
        now = timezone.now()
        for index in range(110):
            Product.objects.create(name=f"SC Cap {index}", prod_type=self.org, description="x")
        services.evaluate_policy(self.everything, now)
        response = api_for(self.admin).get(STATUS, {"limit": 1000})
        self.assertEqual(100, len(response.json()["results"]))
        self.assertGreater(response.json()["count"], 100)


@override_settings(PRO_RBAC_ENABLED=True)
class ScanCadenceApiUnderRbacTest(PinnedRulesListenerMixin, RbacShadowMixin, RbacWorld, DojoTestCase):

    """
    With RBAC on, policies are written by holders of a global Maintainer or Owner role (directly or through a group),
    as on the page; an asset-level Maintainer and an asset Reader read only their asset's statuses.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world("scapi")
        cls.policy = ScanCadencePolicy.objects.create(name="SCR All", scope_type=Scope.ALL, interval_days=7)
        services.evaluate_policy(cls.policy, timezone.now())

    def test_global_maintainers_write_asset_roles_only_read_their_asset(self):
        url = detail(POLICIES, self.policy.id)
        for user in (self.global_owner, self.global_group_maintainer):
            with self.subTest(user=user.username), patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
                response = api_for(user).patch(url, {"interval_days": 11}, format="json")
                self.assertEqual(200, response.status_code, response.content)
        for user in (self.direct["Maintainer"], self.direct["Owner"], self.direct["Reader"], self.global_reader,
                     self.outsider):
            with self.subTest(user=user.username), patch(DISPATCH) as dispatch:
                self.assertEqual(403, api_for(user).patch(url, {"interval_days": 1}, format="json").status_code)
                self.assertEqual(403, api_for(user).post(POLICIES, {"name": "SCR x", "scope_type": "all"},
                                                         format="json").status_code)
                self.assertEqual(0, dispatch.call_count)
        self.policy.refresh_from_db()
        self.assertEqual(11, self.policy.interval_days)
        for user in (self.direct["Reader"], self.direct["Maintainer"]):
            with self.subTest(user=user.username):
                rows = api_for(user).get(STATUS).json()
                self.assertEqual({self.a1.id}, {row["product"] for row in rows["results"]})
        self.assertEqual([], api_for(self.outsider).get(STATUS).json()["results"])
        self.assertLessEqual({self.a1.id, self.a2.id, self.b1.id},
                             {row["product"] for row in api_for(self.global_reader).get(STATUS).json()["results"]})


class ScanCadenceApiSchemaTest(DojoTestCase):

    """The API appears in the generated OpenAPI schema with Pro's operations, and generates no schema warning."""

    def test_schema_has_pros_operations_and_no_warnings(self):
        from drf_spectacular.drainage import GENERATOR_STATS  # noqa: PLC0415 -- test-only import

        GENERATOR_STATS.reset()
        with GENERATOR_STATS.silence():
            paths = get_open_api3_json_schema()["paths"]
        expected = {
            POLICIES: {"get", "post"}, POLICIES + "{id}/": {"get", "put", "patch", "delete"},
            STATUS: {"get"}, STATUS + "{id}/": {"get"}, ATTESTATION: {"get"},
        }
        for path, methods in expected.items():
            with self.subTest(path=path):
                self.assertIn(path, paths)
                self.assertEqual(methods, set(paths[path]) - {"parameters"})
        status_params = {p["name"] for p in paths[STATUS]["get"]["parameters"]}
        self.assertLessEqual({"limit", "offset", "policy", "product", "product_type", "regulation", "status"},
                             status_params)
        self.assertLessEqual({"end", "format", "policy", "start"},
                             {p["name"] for p in paths[ATTESTATION]["get"]["parameters"]})
        mine = re.compile(r"ScanCadence|scan_cadence|ProductCadenceStatus|TestTypeDetail")
        noise = [message for message in (*GENERATOR_STATS._warn_cache, *GENERATOR_STATS._error_cache)
                 if mine.search(message)]
        self.assertEqual([], noise)
