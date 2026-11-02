"""Governance: the audit log over upstream's pghistory event stream (queries, page, drawer, export, gating)."""
import csv
import io
from datetime import timedelta
from unittest import TestCase

import pghistory
from django.db import connection
from django.http import QueryDict
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.governance import audit
from unittests.dojo_test_case import DojoTestCase


def assert_denied(test, response, msg=None):
    """OSS renders PermissionDenied with the 403 page and status 400 (dojo.views.custom_unauthorized_view)."""
    test.assertIn(response.status_code, (400, 403), msg)
    test.assertTemplateUsed(response, "403.html")


class RedactionTest(TestCase):
    def test_sensitive_keys_are_masked_recursively(self):
        clean = audit.redact({"password": "pbkdf2$x", "api_key": "k", "name": "n", "nested": {"client_secret": "s"},
                              "header_value": "Bearer t", "empty_token": ""})
        self.assertEqual({"password": "[redacted]", "api_key": "[redacted]", "name": "n",
                          "nested": {"client_secret": "[redacted]"}, "header_value": "[redacted]", "empty_token": ""},
                         clean)

    def test_changed_secrets_show_that_they_changed_not_the_values(self):
        self.assertEqual([("password", "[redacted]", "[redacted]"), ("name", "a", "b")],
                         audit._redact_changes([("password", "old-hash", "new-hash"), ("name", "a", "b")]))

    def test_changes_shapes(self):
        self.assertEqual([("a", None, 1)], audit._changes("insert", {"a": 1, "b": None, "c": ""}, None))
        self.assertEqual([("b", 1, 2)], audit._changes("update", {"a": 1, "b": 2}, {"a": 1, "b": 1}))
        self.assertEqual([], audit._changes("update", {"a": 1}, None))
        self.assertEqual([], audit._changes("delete", {"a": 1}, None))

    def test_display_value(self):
        self.assertEqual(["None", "true", "false", '{"a": 1}', "x"],
                         [audit.display_value(v) for v in (None, True, False, {"a": 1}, "x")])


class AuditWorldMixin:
    @classmethod
    def build_audit_world(cls):
        cls.admin = Dojo_User.objects.create(username="gov-admin", first_name="Gov", last_name="Admin",
                                             is_superuser=True, is_staff=True)
        cls.staff = Dojo_User.objects.create(username="gov-staff", is_staff=True)
        cls.reader = Dojo_User.objects.create(username="gov-reader")
        with pghistory.context(user=cls.admin.id, url="/gov/test/", remote_addr="10.1.2.3"):
            cls.prod_type = Product_Type.objects.create(name="Gov PT")
            cls.asset = Product.objects.create(name="Gov Asset", prod_type=cls.prod_type, description="before")
            cls.asset.description = "after"
            cls.asset.save()
            user = Dojo_User.objects.create(username="gov-secret-user")
            user.set_password("Sup3r-Secret-Passw0rd!")
            user.save()

    def params(self, query=""):
        return audit.parse_filters(QueryDict(query))


class AuditQueryTest(AuditWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_audit_world()

    def keys(self, query=""):
        qs = audit.event_keys(self.params(query))
        return [] if qs is None else list(qs)

    def asset_keys(self, query=""):
        return [k for k in self.keys(query) if k["model_key"] == "product" and k["pgh_obj_id"] == self.asset.id]

    def test_events_are_recorded_and_listed_newest_first(self):
        keys = self.asset_keys()
        self.assertEqual(["update", "insert"], [k["pgh_label"] for k in keys])

    def test_action_model_object_and_field_filters(self):
        self.assertEqual(["insert"], [k["pgh_label"] for k in self.asset_keys("action=Create")])
        only_products = self.keys(f"model=product&object_id={self.asset.id}")
        self.assertEqual({"product"}, {k["model_key"] for k in only_products})
        self.assertEqual(2, len(only_products))
        changed = self.asset_keys("field=description")
        self.assertEqual(["update", "insert"], [k["pgh_label"] for k in changed])
        self.assertEqual(["update"], [k["pgh_label"] for k in self.asset_keys("field=description&action=Update")])
        self.assertEqual([], self.asset_keys("field=prod_type_id&action=Update"))

    def test_unknown_values_are_dropped(self):
        filters = self.params("model=nope&action=Drop&field=a;drop&sort=password")
        self.assertEqual(((), (), "", "timestamp"), (filters.models, filters.actions, filters.changed_field, filters.sort))

    def test_keyword_user_and_window(self):
        self.assertTrue(self.asset_keys("q=Gov Asset"))
        self.assertTrue(self.asset_keys("q=10.1.2"))
        self.assertTrue(self.asset_keys("user=gov-adm"))
        self.assertEqual([], self.asset_keys("user=nobody-like-this"))
        past = (timezone.localdate() - timedelta(days=90)).isoformat()
        self.assertEqual([], self.asset_keys(f"date_from={past}&date_to={past}"))

    def test_hydrate_builds_pro_rows(self):
        update = self.asset_keys("action=Update")[0]
        row = audit.hydrate([update])[0]
        self.assertEqual(("Update", "Asset", self.asset.id, "Gov Asset"), (row.action, row.model_label, row.object_id, row.object_name))
        self.assertIn(("description", "before", "after"), row.changes)
        self.assertEqual(("Gov Admin (gov-admin)", "/gov/test/", "10.1.2.3"), (row.user_display, row.url, row.remote_addr))
        self.assertEqual(reverse("view_product", args=[self.asset.id]), row.object_url)
        insert = audit.hydrate(self.asset_keys("action=Create"))[0]
        self.assertIn(("name", "None", "Gov Asset"), insert.changes)
        self.assertIn("prod_type_id", [c[0] for c in insert.changes])
        prod_type_change = next(c for c in insert.changes if c[0] == "prod_type_id")
        self.assertEqual(f"{self.prod_type.id} (Gov PT)", prod_type_change[2])

    def test_password_hash_never_appears(self):
        keys = [k for k in self.keys("model=dojo_user") if k["pgh_obj_id"] == Dojo_User.objects.get(username="gov-secret-user").id]
        self.assertTrue(keys)
        user = Dojo_User.objects.get(username="gov-secret-user")
        for row in audit.hydrate(keys):
            self.assertNotIn("password", row.data)
            self.assertNotIn(user.password, row.data_json)
            self.assertNotIn(user.password, str(row.changes))

    def test_hydrate_query_budget_is_independent_of_page_size(self):
        keys = self.keys()
        with CaptureQueriesContext(connection) as ctx:
            audit.hydrate(keys[:25])
        self.assertLess(len(ctx.captured_queries), 20)

    def test_model_names_contract(self):
        names = audit.model_names()
        for name in ("finding", "product", "product_type", "test", "engagement", "dojo_user", "risk_acceptance"):
            self.assertIn(name, names)
        self.assertEqual(names, sorted(names))


class AuditViewTest(AuditWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_audit_world()

    def test_superuser_sees_the_page_with_data(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_audit_log"), {"model": "product", "page_size": 25})
        self.assertEqual(200, response.status_code)
        content = response.content.decode()
        for text in ("All Audit Logs", "Gov Asset", "Gov Admin (gov-admin)", "/gov/test/", "10.1.2.3", "description:"):
            self.assertIn(text, content)
        self.assertTemplateUsed(response, "pro/governance/audit_log.html")

    def test_staff_may_view_and_others_may_not(self):
        self.client.force_login(self.staff)
        self.assertEqual(200, self.client.get(reverse("pro_audit_log")).status_code)
        self.client.force_login(self.reader)
        for name, args in (("pro_audit_log", []), ("pro_audit_log_export", []), ("pro_audit_log_model_names", []),
                           ("pro_audit_log_event", ["product", 1])):
            assert_denied(self, self.client.get(reverse(name, args=args)), name)

    def test_anonymous_is_sent_to_login(self):
        response = self.client.get(reverse("pro_audit_log"))
        self.assertEqual(302, response.status_code)
        self.assertIn("login", response["Location"])

    def test_get_writes_nothing_but_the_session(self):
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            self.client.get(reverse("pro_audit_log"), {"page_size": 100})
        writes = [q["sql"] for q in ctx.captured_queries
                  if q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE")) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertLess(len(ctx.captured_queries), 60)

    def test_post_is_not_allowed(self):
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.post(reverse("pro_audit_log")).status_code)

    def test_event_drawer_fragment(self):
        self.client.force_login(self.admin)
        key = next(k for k in audit.event_keys(self.params("model=product&action=Update")) if k["pgh_obj_id"] == self.asset.id)
        response = self.client.get(reverse("pro_audit_log_event", args=["product", key["pgh_id"]]))
        self.assertEqual(200, response.status_code)
        content = response.content.decode()
        self.assertNotIn("<html", content)
        for text in ("description", "before", "after", "View object history"):
            self.assertIn(text, content)
        self.assertEqual(404, self.client.get(reverse("pro_audit_log_event", args=["nope", 1])).status_code)
        self.assertEqual(404, self.client.get(reverse("pro_audit_log_event", args=["product", 99999999])).status_code)

    def test_export_is_csv_without_secrets(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_audit_log_export"), {"model": ["product", "dojo_user"]})
        self.assertEqual(200, response.status_code)
        self.assertEqual("text/csv", response["Content-Type"])
        body = b"".join(response.streaming_content).decode()
        rows = list(csv.reader(io.StringIO(body)))
        self.assertEqual(["Timestamp", "User", "Action", "Model", "Object ID", "Object Name", "Changes", "Data", "Context",
                          "URL", "IP Address"], rows[0])
        self.assertTrue(any(r[5] == "Gov Asset" for r in rows[1:]))
        self.assertNotIn(Dojo_User.objects.get(username="gov-secret-user").password, body)

    def test_model_names_endpoint(self):
        self.client.force_login(self.admin)
        payload = self.client.get(reverse("pro_audit_log_model_names")).json()
        self.assertIn("product", payload["model_names"])
