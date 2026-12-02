"""Governance: the audit log over upstream's pghistory event stream (queries, page, drawer, export, gating)."""
import csv
import io
from datetime import timedelta
from unittest import TestCase

import pghistory
from django.contrib.auth.models import Permission
from django.db import connection
from django.http import QueryDict
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.governance import audit
from dojo.pro.governance.constants import AUDIT_SIGN_IN_FIELD
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin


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


class AuditQueryTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, AuditWorldMixin, DojoTestCase):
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


class AuditViewTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, AuditWorldMixin, DojoTestCase):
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

    def test_explicit_audit_permission_lets_a_non_staff_user_view(self):
        # identity.md ("Deliberately not planned"): Audit Logs keep their configuration-permission check, which
        # grants staff, superusers and an explicit pro_governance.view_audit_log grant
        granted = Dojo_User.objects.create(username="gov-granted")
        granted.user_permissions.add(Permission.objects.get(content_type__app_label="pro_governance",
                                                            codename="view_audit_log"))
        self.client.force_login(granted)
        for name, args in (("pro_audit_log", []), ("pro_audit_log_export", []), ("pro_audit_log_model_names", [])):
            self.assertEqual(200, self.client.get(reverse(name, args=args)).status_code, name)

    def test_export_cells_cannot_start_a_formula(self):
        author = Dojo_User.objects.create(username="gov-formula", first_name="+Plus", last_name="Author")
        with pghistory.context(user=author.id, url="-gov/formula", remote_addr="@10.9.9.9"):
            asset = Product.objects.create(name='=HYPERLINK("http://x","y")', prod_type=self.prod_type,
                                           description="d")
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_audit_log_export"), {"model": "product", "action": "Create"})
        rows = list(csv.reader(io.StringIO(b"".join(response.streaming_content).decode())))
        row = next(r for r in rows[1:] if r[4] == str(asset.id))
        self.assertEqual(("'+Plus Author (gov-formula)", '\'=HYPERLINK("http://x","y")', "'-gov/formula", "'@10.9.9.9"),
                         (row[1], row[5], row[9], row[10]))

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


class AuditSignInTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, DojoTestCase):

    """
    #31: sign-ins attributed to the user who signed in, and deleted users shown by their last known name.

    No pghistory.context in setUpTestData: pghistory sets its context with transaction-local set_config, so a
    context entered there would stay on every later statement of the class transaction, unlike in production.
    """

    PASSWORD = "Sign-In-Passw0rd!"

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="gov-admin", first_name="Gov", last_name="Admin",
                                             is_superuser=True, is_staff=True)
        cls.member = Dojo_User.objects.create(username="gov-member", first_name="Mia", last_name="Member")
        cls.member.set_password(cls.PASSWORD)
        cls.member.save()
        cls.asset = Product.objects.create(name="Gov Asset", prod_type=Product_Type.objects.create(name="Gov PT"),
                                           description="before")

    def params(self, query=""):
        return audit.parse_filters(QueryDict(query))

    def user_events(self, user_id):
        return audit._registry()["dojo_user"].event_model.objects.filter(pgh_obj_id=user_id).order_by("-pgh_id")

    def key_of(self, event):
        return {"model_key": "dojo_user", "pgh_id": event.pgh_id}

    def asset_updates(self):
        return [k for k in audit.event_keys(self.params("model=product&action=Update"))
                if k["pgh_obj_id"] == self.asset.id]

    def test_sign_in_is_attributed_to_the_user(self):
        self.client.post(reverse("login"), {"username": "gov-member", "password": self.PASSWORD})
        self.assertEqual(str(self.member.id), self.client.session.get("_auth_user_id"), "the sign-in itself must succeed")
        newest = self.user_events(self.member.id).first()
        self.assertEqual("update", newest.pgh_label)
        row = audit.hydrate([self.key_of(newest)])[0]
        self.assertIn("last_login", [name for name, _old, _new in row.changes])
        self.assertEqual((self.member.id, True, "Mia Member (gov-member)", reverse("view_user", args=[self.member.id])),
                         (row.user_id, row.sign_in, row.user_display, row.user_url))
        self.assertNotIn(Dojo_User.objects.get(id=self.member.id).password, row.data_json + str(row.changes))
        self.client.force_login(self.admin)
        content = self.client.get(reverse("pro_audit_log_event", args=["dojo_user", newest.pgh_id])).content.decode()
        self.assertIn('title="Recorded when this user signed in">Mia Member (gov-member)</a>', content)

    def test_unattributed_sign_in_is_attributed_to_the_user(self):
        # A sign-in outside the request middleware (no pghistory context), as the dev database holds.
        self.assertTrue(self.client.login(username="gov-member", password=self.PASSWORD))
        newest = self.user_events(self.member.id).first()
        self.assertIsNone(newest.pgh_context_id)
        row = audit.hydrate([self.key_of(newest)])[0]
        self.assertEqual((self.member.id, True, "Mia Member (gov-member)"), (row.user_id, row.sign_in, row.user_display))
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_audit_log_export"), {"model": "dojo_user", "user": "gov-member"})
        body = b"".join(response.streaming_content).decode()
        exported = [r for r in csv.reader(io.StringIO(body)) if r[4] == str(self.member.id) and "last_login" in r[6]]
        self.assertEqual(["Mia Member (gov-member)"], [r[1] for r in exported])
        self.assertNotIn(Dojo_User.objects.get(id=self.member.id).password, body)

    def test_user_filter_finds_sign_ins(self):
        self.assertTrue(self.client.login(username="gov-member", password=self.PASSWORD))
        sign_in = self.user_events(self.member.id).first()
        member = Dojo_User.objects.get(id=self.member.id)  # fresh: a stale last_login would be written back
        member.first_name = "Mira"  # an unattributed change that is not a sign-in
        member.save()
        system_change = self.user_events(self.member.id).first()
        found = {k["pgh_id"] for k in audit.event_keys(self.params("user=gov-member&model=dojo_user"))}
        self.assertIn(sign_in.pgh_id, found)
        self.assertNotIn(system_change.pgh_id, found)
        self.assertNotIn(sign_in.pgh_id, {k["pgh_id"] for k in audit.event_keys(self.params("user=gov-admin&model=dojo_user"))})
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_audit_log"), {"user": "gov-member", "page_size": 100})
        self.assertIn(reverse("pro_audit_log_event", args=["dojo_user", sign_in.pgh_id]), response.content.decode())

    def test_deleted_user_shows_last_known_name(self):
        gone = Dojo_User.objects.create(username="gov-gone", first_name="Gina", last_name="Gone")
        gone.set_password(self.PASSWORD)
        gone.save()
        password_hash = gone.password
        with pghistory.context(user=gone.id, url="/gov/gone/"):
            self.asset.description = "by gone"
            self.asset.save()
        with pghistory.context(user=987654321, url="/gov/ghost/"):
            self.asset.description = "by ghost"
            self.asset.save()
        gone_id = gone.id
        gone.delete()
        rows = {row.url: row for row in audit.hydrate(self.asset_updates())}
        deleted = rows["/gov/gone/"]
        self.assertEqual((gone_id, "Gina Gone (gov-gone)", None, True),
                         (deleted.user_id, deleted.user_display, deleted.user_url, deleted.user_deleted))
        ghost = rows["/gov/ghost/"]
        self.assertEqual(("#987654321", None, False), (ghost.user_display, ghost.user_url, ghost.user_deleted))
        self.client.force_login(self.admin)
        content = self.client.get(reverse("pro_audit_log"), {"model": "product", "page_size": 100}).content.decode()
        self.assertIn('<span title="This user has been deleted">Gina Gone (gov-gone)</span>', content)
        self.assertNotIn(password_hash, content)
        export = self.client.get(reverse("pro_audit_log_export"), {"model": ["product", "dojo_user"]})
        body = b"".join(export.streaming_content).decode()
        self.assertIn("Gina Gone (gov-gone)", body)
        self.assertNotIn(password_hash, body)

    def test_unattributed_update_still_shows_system(self):
        self.member.last_name = "Changed"
        self.member.save()
        row = audit.hydrate([self.key_of(self.user_events(self.member.id).first())])[0]
        self.assertEqual([("last_name", "Member", "Changed")], row.changes)
        self.assertEqual((None, False, "", None), (row.user_id, row.sign_in, row.user_display, row.user_url))
        with pghistory.context(user=self.admin.id, url="/gov/admin-edit/"):
            self.member.last_login = timezone.now()
            self.member.save()
        row = audit.hydrate([self.key_of(self.user_events(self.member.id).first())])[0]
        self.assertEqual((self.admin.id, False, "Gov Admin (gov-admin)"), (row.user_id, row.sign_in, row.user_display))

    def test_self_attributed_edit_with_other_fields_is_not_a_sign_in(self):
        # Attributed to the member on the login URL, but first_name changed too: update_last_login saves last_login only
        with pghistory.context(user=self.member.id, url=reverse("login")):
            self.member.last_login = timezone.now()
            self.member.first_name = "Mira"
            self.member.save()
        row = audit.hydrate([self.key_of(self.user_events(self.member.id).first())])[0]
        self.assertEqual({"last_login", "first_name"}, {name for name, _old, _new in row.changes})
        self.assertEqual((self.member.id, False), (row.user_id, row.sign_in))

    def test_unattributed_edit_with_other_fields_is_not_a_sign_in(self):
        self.member.last_login = timezone.now()
        self.member.first_name = "Mira"
        self.member.save()
        edit = self.user_events(self.member.id).first()
        row = audit.hydrate([self.key_of(edit)])[0]
        self.assertEqual((None, False, ""), (row.user_id, row.sign_in, row.user_display))
        self.assertNotIn(edit.pgh_id, {k["pgh_id"] for k in audit.event_keys(self.params("user=gov-member&model=dojo_user"))})

    def test_last_login_edit_from_another_url_is_not_a_sign_in(self):
        with pghistory.context(user=self.member.id, url="/user/profile"):
            self.member.last_login = timezone.now()
            self.member.save(update_fields=["last_login"])
        row = audit.hydrate([self.key_of(self.user_events(self.member.id).first())])[0]
        self.assertEqual([AUDIT_SIGN_IN_FIELD], [name for name, _old, _new in row.changes])
        self.assertEqual((self.member.id, False), (row.user_id, row.sign_in))

    def test_anonymous_last_login_edit_from_another_url_is_not_a_sign_in(self):
        with pghistory.context(user=None, url="/user/profile"):
            self.member.last_login = timezone.now()
            self.member.save(update_fields=["last_login"])
        edit = self.user_events(self.member.id).first()
        row = audit.hydrate([self.key_of(edit)])[0]
        self.assertEqual((None, False), (row.user_id, row.sign_in))
        self.assertNotIn(edit.pgh_id, {k["pgh_id"] for k in audit.event_keys(self.params("user=gov-member&model=dojo_user"))})

    def test_deleted_user_lookup_costs_one_query_only_when_referenced(self):
        gone = Dojo_User.objects.create(username="gov-gone-2", first_name="G", last_name="Two")
        with pghistory.context(user=self.admin.id, url="/gov/live/"):
            self.asset.description = "by admin"
            self.asset.save()
        with pghistory.context(user=gone.id, url="/gov/dead/"):
            self.asset.description = "by gone"
            self.asset.save()
        gone.delete()
        by_url = {row.url: {"model_key": "product", "pgh_id": row.pgh_id} for row in audit.hydrate(self.asset_updates())}
        with CaptureQueriesContext(connection) as live:
            audit.hydrate([by_url["/gov/live/"]])
        with CaptureQueriesContext(connection) as dead:
            row = audit.hydrate([by_url["/gov/dead/"]])[0]
        self.assertEqual("G Two (gov-gone-2)", row.user_display)
        self.assertEqual(len(live.captured_queries) + 1, len(dead.captured_queries))

    def test_signed_in_user_cannot_read_audit_rows(self):
        self.assertTrue(self.client.login(username="gov-member", password=self.PASSWORD))
        sign_in = self.user_events(self.member.id).first()
        for name, args in (("pro_audit_log", []), ("pro_audit_log_export", []),
                           ("pro_audit_log_event", ["dojo_user", sign_in.pgh_id])):
            assert_denied(self, self.client.get(reverse(name, args=args), {"user": "gov-member"}), name)
