"""
Saved table views (P5 5.5): the shared store behind the "Default" picker on Pro tables.

A view stores columns, density and the query string (sort and filters) of one registered table. Personal views are
their owner's; shared views are published by superusers and holders of the configuration permission, and anyone may
use them. A shared view never reveals what its viewer cannot see: its query is re-checked for each viewer (hidden
object ids and object-name filters are dropped before anything is rendered) and applying it re-runs the page's own
authorized query. Defaults follow P5 5.1: own choice unless restricted > Default Profile > instance > built-in.
"""
import json
import re
from urllib.parse import parse_qs, urlsplit

from django.contrib.auth.models import Permission
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import NoReverseMatch, reverse

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Dojo_User, Engagement, Product, Product_Type
from dojo.pro.explorer.ui import filters as explorer_filters
from dojo.pro.remediation.ui.views import COLUMNS as REMEDIATION_COLUMNS
from dojo.pro.shell import defaults, table_views
from dojo.pro.shell.constants import MAX_TABLE_VIEWS_PER_TABLE, TABLES, UI_DEFAULTS_CACHE_KEY
from dojo.pro.shell.models import DefaultProfile, TableView, TableViewDefault, UiDefaults
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

# pghistory prefixes each audited write with "SELECT set_config(...);", so match after a semicolon too.
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
STATE = {"columns": ["name", "cause_type", "risk"], "density": "compact", "query": "o=-max_priority&cause_type=Component"}


def fresh(user):
    return Dojo_User.objects.get(pk=user.pk)


class TableViewsTest(SeededBehaviourSettingsMixin, PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        # Asset C sits in an organization the reader cannot see; asset B in the reader's organization but not theirs.
        cls.hidden_type = Product_Type.objects.create(name="TV Hidden Org")
        cls.asset_c = Product.objects.create(name="TV Secret Asset", prod_type=cls.hidden_type, description="c")
        cls.test_c = cls.make_test(cls.asset_c)
        cls.test_c.title = "TV secret test"
        cls.test_c.save()
        cls.test_c.tags.add("tv-secret-tag")
        cls.test_a.title = "TV reader test"
        cls.test_a.save()
        cls.test_a.tags.add("tv-open-tag")
        Engagement.objects.filter(pk=cls.test_c.engagement_id).update(name="TV Secret Engagement")
        cls.publisher = Dojo_User.objects.create(username="tv-publisher")
        cls.publisher.user_permissions.add(Permission.objects.get(codename="change_tableview",
                                                                  content_type__app_label="pro_shell"))
        cls.asset_a.authorized_users.add(cls.publisher)

    def setUp(self):
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def tearDown(self):
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def _client(self, user, **kwargs):
        client = Client(**kwargs)
        client.force_login(user)
        return client

    def _post(self, client, url, body):
        return client.post(url, data=json.dumps(body), content_type="application/json")

    def _create(self, user, table="root_causes", name="Mine", *, shared=False, state=None):
        return table_views.create_view(fresh(user), table, name=name, shared=shared, state=state or dict(STATE))

    def _restrict(self, *, on=True):
        UiDefaults.objects.update_or_create(pk=1, defaults={"restrict_layout_customization": on})
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    # --- the store ----------------------------------------------------------

    def test_crud_own_views(self):
        client = self._client(self.reader)
        url = reverse("pro_table_views", args=["root_causes"])
        response = self._post(client, url, {"name": "  My   triage ", "state": STATE})
        self.assertEqual(201, response.status_code, response.content)
        view = TableView.objects.get(owner=self.reader)
        self.assertEqual(("root_causes", "My triage", False), (view.table, view.name, view.shared))
        self.assertEqual({"columns": ["name", "cause_type", "risk"], "density": "compact",
                          "query": "o=-max_priority&cause_type=Component"}, view.state)
        listing = client.get(url).json()
        self.assertEqual([view.pk], [item["id"] for item in listing["mine"]])
        self.assertEqual([], listing["shared"])
        self.assertFalse(listing["can_share"])

        detail = reverse("pro_table_view", args=["root_causes", view.pk])
        new_state = {**STATE, "columns": ["risk", "name"], "density": "comfortable"}
        response = self._post(client, detail, {"name": "Renamed", "state": new_state})
        self.assertEqual(200, response.status_code, response.content)
        view.refresh_from_db()
        self.assertEqual(("Renamed", ["risk", "name"], "comfortable"),
                         (view.name, view.state["columns"], view.state["density"]))
        # A duplicate name is refused, not a 500.
        self._create(self.reader, name="Other")
        self.assertEqual(400, self._post(client, detail, {"name": "Other"}).status_code)
        self.assertEqual({"deleted": True}, self._post(client, detail, {"op": "delete"}).json())
        self.assertFalse(TableView.objects.filter(pk=view.pk).exists())

    def test_shared_views_visible_read_only(self):
        shared = self._create(self.admin, name="Team triage", shared=True)
        personal = self._create(self.admin, name="Admin only")
        client = self._client(self.reader)
        listing = client.get(reverse("pro_table_views", args=["root_causes"])).json()
        self.assertEqual([], listing["mine"])
        self.assertEqual([shared.pk], [item["id"] for item in listing["shared"]])
        self.assertNotIn("Admin only", json.dumps(listing))
        # The reader may use the shared view but not change it; someone else's personal view does not exist for them.
        detail = reverse("pro_table_view", args=["root_causes", shared.pk])
        self.assertEqual(403, self._post(client, detail, {"name": "Hijack"}).status_code)
        self.assertEqual(403, self._post(client, detail, {"op": "delete"}).status_code)
        self.assertEqual(404, self._post(client, reverse("pro_table_view", args=["root_causes", personal.pk]),
                                         {"op": "delete"}).status_code)
        # Holding the publish permission does not make someone else's shared view yours.
        publisher = self._client(self.publisher)
        self.assertEqual(403, self._post(publisher, detail, {"name": "Hijack"}).status_code)
        self.assertEqual(403, self._post(publisher, detail, {"op": "delete"}).status_code)
        shared.refresh_from_db()
        self.assertEqual("Team triage", shared.name)
        self.assertTrue(TableView.objects.filter(pk=personal.pk).exists())
        # A personal view's ?tv= link is not applied for anyone else.
        response = client.get(reverse("pro_root_causes") + f"?tv={personal.pk}")
        self.assertEqual(200, response.status_code)

    def test_publish_shared_requires_permission(self):
        url = reverse("pro_table_views", args=["root_causes"])
        response = self._post(self._client(self.reader), url, {"name": "Everyone", "shared": True, "state": STATE})
        self.assertEqual(403, response.status_code)
        self.assertFalse(TableView.objects.filter(owner=self.reader).exists())
        own = self._create(self.reader, name="Private")
        response = self._post(self._client(self.reader), reverse("pro_table_view", args=["root_causes", own.pk]),
                              {"shared": True})
        self.assertEqual(403, response.status_code)
        own.refresh_from_db()
        self.assertFalse(own.shared)
        # The configuration permission (no staff, no superuser) and superusers may publish.
        self.assertFalse(self.publisher.is_staff or self.publisher.is_superuser)
        for user in (self.publisher, self.admin):
            response = self._post(self._client(user), url, {"name": f"From {user.username}", "shared": True,
                                                            "state": STATE})
            self.assertEqual(201, response.status_code, response.content)
            self.assertTrue(TableView.objects.get(owner=user).shared)

    def test_unknown_table_rejected(self):
        self.assertEqual("/shell/table-views/root_causes", reverse("pro_table_views", args=["root_causes"]))
        client = self._client(self.admin)
        self.assertEqual(404, client.get("/shell/table-views/not_a_table").status_code)
        self.assertEqual(404, self._post(client, "/shell/table-views/not_a_table",
                                         {"name": "x", "state": STATE}).status_code)
        self.assertEqual(404, self._post(client, "/shell/table-views/not_a_table/default", {"view": None}).status_code)
        with self.assertRaises(NoReverseMatch):
            reverse("pro_table_views", args=["Root-Causes"])
        self.assertFalse(TableView.objects.exists())

    def test_state_validation(self):
        client = self._client(self.admin)
        url = reverse("pro_table_views", args=["root_causes"])
        bad = {
            "unknown state key": {**STATE, "sort": "x"},
            "unknown column": {**STATE, "columns": ["name", "nope"]},
            "duplicate column": {**STATE, "columns": ["name", "name"]},
            "no column": {**STATE, "columns": []},
            "unknown density": {**STATE, "density": "huge"},
            "unknown filter": {**STATE, "query": "cause_type=Component&evil=1"},
            "unknown sort": {**STATE, "query": "o=password"},
            "bad number": {**STATE, "query": "max_priority=abc"},
            "bad op": {**STATE, "query": "max_priority=1&max_priority_op=drop"},
            "full url": {**STATE, "query": "https://evil.example/?o=risk_rank"},
            "path": {**STATE, "query": "/root-cause/all?o=risk_rank"},
            "long value": {**STATE, "query": "search=" + "a" * 300},
            "state not object": ["name"],
        }
        for label, state in bad.items():
            with self.subTest(label):
                response = self._post(client, url, {"name": label, "state": state})
                self.assertEqual(400, response.status_code, response.content)
        self.assertEqual(400, self._post(client, url, {"name": "", "state": STATE}).status_code)
        self.assertEqual(400, self._post(client, url, {"name": "x" * 101, "state": STATE}).status_code)
        self.assertEqual(400, client.post(url, data="not json", content_type="application/json").status_code)
        self.assertEqual(413, self._post(client, url, {"name": "big", "state": {**STATE, "query": "a" * 9000}})
                         .status_code)
        self.assertFalse(TableView.objects.exists())
        # The page and tv parameters are navigation, not state; a leading "?" is fine.
        response = self._post(client, url, {"name": "ok", "state": {**STATE, "query": "?page=3&tv=9&o=risk_rank"}})
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual("o=risk_rank", TableView.objects.get(name="ok").state["query"])
        for i in range(MAX_TABLE_VIEWS_PER_TABLE - 1):
            self._create(self.admin, name=f"v{i}")
        self.assertEqual(400, self._post(client, url, {"name": "one too many", "state": STATE}).status_code)
        self.assertEqual(MAX_TABLE_VIEWS_PER_TABLE, TableView.objects.filter(owner=self.admin).count())

    def test_author_cannot_store_objects_they_cannot_see(self):
        client = self._client(self.reader)
        url = reverse("pro_table_views", args=["root_causes"])
        for query in (f"product={self.asset_c.pk}", f"product={self.asset_a.pk}&product={self.asset_b.pk}",
                      f"prod_type={self.hidden_type.pk}", "product=99999999"):
            with self.subTest(query):
                response = self._post(client, url, {"name": query, "state": {**STATE, "query": query}})
                self.assertEqual(400, response.status_code, response.content)
                self.assertNotIn("TV Secret", response.content.decode())
        response = self._post(client, url, {"name": "ok", "state": {**STATE, "query": f"product={self.asset_a.pk}"}})
        self.assertEqual(201, response.status_code)

    # --- what a shared view shows each viewer -------------------------------------------------

    def test_shared_view_drops_objects_viewer_cannot_see(self):
        query = (f"product={self.asset_a.pk}&product={self.asset_c.pk}&prod_type={self.hidden_type.pk}"
                 "&cause_type=Component&o=risk_rank")
        view = self._create(self.admin, name="Spans orgs", shared=True, state={**STATE, "query": query})
        admin_item = self._client(self.admin).get(reverse("pro_table_views", args=["root_causes"])).json()["mine"][0]
        self.assertEqual(query, admin_item["query"])
        self.assertFalse(admin_item["partial"])

        client = self._client(self.reader)
        item = client.get(reverse("pro_table_views", args=["root_causes"])).json()["shared"][0]
        self.assertEqual(view.pk, item["id"])
        self.assertEqual({"product": [str(self.asset_a.pk)], "cause_type": ["Component"], "o": ["risk_rank"]},
                         parse_qs(item["query"]))
        self.assertTrue(item["partial"])
        # The page's picker never renders the hidden ids either.
        page = client.get(reverse("pro_root_causes") + f"?{item['query']}&tv={view.pk}")
        self.assertEqual(200, page.status_code)
        body = page.content.decode()
        self.assertIn('data-pro-table-views="root_causes"', body)
        self.assertNotIn(f"product={self.asset_c.pk}", body)
        self.assertNotIn(f"prod_type={self.hidden_type.pk}", body)
        self.assertIn("data-pro-tv-partial", body)

    def test_shared_view_drops_name_filters_viewer_cannot_match(self):
        query = "tags=tv-secret-tag&engagement=TV Secret Engagement&search=scan"
        view = self._create(self.admin, table="explorer_tests", name="Secret tests", shared=True,
                            state={"columns": ["id", "title"], "density": "comfortable", "query": query})
        admin_item = table_views.state_for([view], fresh(self.admin), "explorer_tests")[0]
        self.assertEqual({"tags": ["tv-secret-tag"], "engagement": ["TV Secret Engagement"], "search": ["scan"]},
                         parse_qs(admin_item["query"]))
        client = self._client(self.reader)
        item = client.get(reverse("pro_table_views", args=["explorer_tests"])).json()["shared"][0]
        self.assertEqual({"search": ["scan"]}, parse_qs(item["query"]))
        self.assertNotIn("Secret", json.dumps(item["query"]))
        # A name filter the reader's own tests match is kept.
        open_view = self._create(self.admin, table="explorer_tests", name="Open", shared=True,
                                 state={"columns": ["id"], "density": "comfortable", "query": "tags=tv-open-tag"})
        self.assertEqual("tags=tv-open-tag", table_views.state_for([open_view], fresh(self.reader),
                                                                   "explorer_tests")[0]["query"])

    def test_applying_shared_view_reruns_viewer_query(self):
        view = self._create(self.admin, table="explorer_tests", name="All titled", shared=True,
                            state={"columns": ["id", "title"], "density": "comfortable",
                                   "query": f"asset={self.asset_c.pk}&asset={self.asset_a.pk}&o=title"})
        client = self._client(self.reader)
        response = client.get(reverse("pro_tests") + f"?tv={view.pk}")
        self.assertEqual(302, response.status_code)
        target = urlsplit(response["Location"])
        self.assertEqual(reverse("pro_tests"), target.path)
        self.assertEqual({"asset": [str(self.asset_a.pk)], "o": ["title"], "tv": [str(view.pk)]},
                         parse_qs(target.query))
        page = client.get(response["Location"])
        self.assertEqual([self.test_a.id], [row["test"].id for row in page.context["rows"]])
        self.assertNotContains(page, "TV secret test")
        # Even a hand-made URL carrying the hidden id shows only the reader's rows.
        page = client.get(reverse("pro_tests") + f"?asset={self.asset_c.pk}&tv={view.pk}")
        self.assertNotContains(page, "TV secret test")

    # --- request safety ---------------------------------------------------------------------

    def test_csrf_required(self):
        strict = self._client(self.admin, enforce_csrf_checks=True)
        url = reverse("pro_table_views", args=["root_causes"])
        self.assertEqual(403, self._post(strict, url, {"name": "x", "state": STATE}).status_code)
        view = self._create(self.admin, name="Keep")
        self.assertEqual(403, self._post(strict, reverse("pro_table_view", args=["root_causes", view.pk]),
                                         {"op": "delete"}).status_code)
        self.assertEqual(403, self._post(strict, reverse("pro_table_view_default", args=["root_causes"]),
                                         {"view": view.pk}).status_code)
        self.assertEqual(["Keep"], list(TableView.objects.values_list("name", flat=True)))
        self.assertFalse(TableViewDefault.objects.exists())

    def test_get_does_not_write(self):
        view = self._create(self.admin, name="Shared", shared=True)
        TableViewDefault.objects.create(table="root_causes", view=view)
        client = self._client(self.reader)
        for target in (reverse("pro_table_views", args=["root_causes"]), reverse("pro_root_causes"),
                       reverse("pro_root_causes") + f"?tv={view.pk}", reverse("pro_root_causes") + "?tv=default",
                       reverse("pro_remediation_actions")):
            with CaptureQueriesContext(connection) as ctx:
                response = client.get(target)
            with self.subTest(target=target):
                self.assertIn(response.status_code, {200, 302})
                self.assertEqual([], [q["sql"][:120] for q in ctx.captured_queries
                                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]])
        self.assertEqual(405, client.get(reverse("pro_table_view", args=["root_causes", view.pk])).status_code)

    # --- defaults (P5 5.1) ------------------------------------------------------------------

    def test_default_resolution_order(self):
        instance_view = self._create(self.admin, name="Instance", shared=True)
        profile_view = self._create(self.admin, name="Profile", shared=True)
        own_view = self._create(self.reader, name="Own")
        page = reverse("pro_root_causes")
        client = self._client(self.reader)
        self.assertEqual(200, client.get(page).status_code)  # built-in: nothing to apply

        defaults.update_instance(fresh(self.admin), restrict=False, landing_page="", sidebar_preset="",
                                 dashboard="", table_views={"root_causes": str(instance_view.pk)})
        self.assertEqual((instance_view.pk, "instance"), self._resolved(self.reader))
        self.assertIn(f"tv={instance_view.pk}", client.get(page)["Location"])

        profile = defaults.create_profile(fresh(self.admin), {
            "name": "Readers", "users": [self.reader.username], "table_views": {"root_causes": str(profile_view.pk)}})
        self.assertEqual((profile_view.pk, "profile"), self._resolved(self.reader))
        self.assertIn(f"tv={profile_view.pk}", client.get(page)["Location"])

        response = self._post(client, reverse("pro_table_view_default", args=["root_causes"]), {"view": own_view.pk})
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual((own_view.pk, "user"), self._resolved(self.reader))
        self.assertIn(f"tv={own_view.pk}", client.get(page)["Location"])
        # ?tv=default keeps the built-in layout, and an explicit query is never redirected.
        self.assertEqual(200, client.get(page + "?tv=default").status_code)
        self.assertEqual(200, client.get(page + "?o=risk_rank").status_code)

        # Restricted by the profile: the own choice is skipped, the profile's default applies.
        DefaultProfile.objects.filter(pk=profile.pk).update(layout_customization="restricted")
        self.assertEqual((profile_view.pk, "profile"), self._resolved(self.reader))
        # A profile or instance default whose view stops being shared no longer applies.
        TableView.objects.filter(pk=profile_view.pk).update(shared=False)
        self.assertEqual((instance_view.pk, "instance"), self._resolved(self.reader))
        TableView.objects.filter(pk=instance_view.pk).update(shared=False)
        self.assertEqual((None, "built_in"), self._resolved(self.reader))
        self.assertEqual(200, client.get(page).status_code)

    def test_unshared_view_is_no_instance_or_profile_default_even_for_its_author(self):
        view = self._create(self.admin, name="Was shared", shared=True)
        defaults.update_instance(fresh(self.admin), restrict=False, landing_page="", sidebar_preset="",
                                 dashboard="", table_views={"root_causes": str(view.pk)})
        defaults.create_profile(fresh(self.admin), {"name": "Admins", "users": [self.admin.username],
                                                    "table_views": {"root_causes": str(view.pk)}})
        self.assertEqual((view.pk, "profile"), self._resolved(self.admin))
        TableView.objects.filter(pk=view.pk).update(shared=False)
        # The author has no personal default: the now-private view is not served as their profile/instance default.
        self.assertEqual((None, "built_in"), self._resolved(self.admin))
        self.assertEqual(200, self._client(self.admin).get(reverse("pro_root_causes")).status_code)
        # Chosen as the author's own default, their personal view still applies.
        table_views.set_user_default(fresh(self.admin), "root_causes", view.pk)
        self.assertEqual((view.pk, "user"), self._resolved(self.admin))

    def _resolved(self, user):
        view, source = table_views.resolve_default(fresh(user), "root_causes")
        return (view.pk if view else None), source

    def test_instance_and_profile_defaults_take_shared_views_only(self):
        personal = self._create(self.admin, name="Personal")
        shared = self._create(self.admin, name="Shared", shared=True)
        admin = self._client(self.admin)
        url = reverse("pro_layout_defaults")
        response = admin.post(url, {"form": "instance", "table_view__root_causes": str(personal.pk)})
        self.assertEqual(400, response.status_code)
        self.assertFalse(TableViewDefault.objects.exists())
        response = admin.post(url, {"form": "instance", "table_view__root_causes": str(shared.pk)})
        self.assertEqual(302, response.status_code)
        self.assertEqual({"root_causes": shared.pk}, table_views.scope_defaults())
        response = admin.post(reverse("pro_default_profile_create"), {
            "name": "P", "users": self.reader.username, "table_view__root_causes": str(personal.pk)})
        self.assertEqual(400, response.status_code)
        self.assertFalse(DefaultProfile.objects.exists())
        # A reader may not set instance defaults at all.
        reader = self._client(self.reader)
        self.assertEqual(403, reader.post(url, {"form": "instance", "table_view__root_causes": ""}).status_code)
        self.assertEqual({"root_causes": shared.pk}, table_views.scope_defaults())
        # Clearing works.
        admin.post(url, {"form": "instance", "table_view__root_causes": ""})
        self.assertEqual({}, table_views.scope_defaults())

    def test_restricted_user_cannot_write_personal_views(self):
        own = self._create(self.reader, name="Own")
        shared = self._create(self.admin, name="Shared", shared=True)
        self._restrict()
        client = self._client(self.reader)
        url = reverse("pro_table_views", args=["root_causes"])
        self.assertEqual(403, self._post(client, url, {"name": "New", "state": STATE}).status_code)
        self.assertEqual(403, self._post(client, reverse("pro_table_view", args=["root_causes", own.pk]),
                                         {"name": "Renamed"}).status_code)
        self.assertEqual(403, self._post(client, reverse("pro_table_view_default", args=["root_causes"]),
                                         {"view": shared.pk}).status_code)
        listing = client.get(url).json()
        self.assertTrue(listing["restricted"])
        self.assertEqual([], listing["mine"])
        self.assertEqual([shared.pk], [item["id"] for item in listing["shared"]])
        self.assertIsNone(table_views.usable_view(fresh(self.reader), "root_causes", own.pk))
        own.refresh_from_db()
        self.assertEqual("Own", own.name)  # kept for when the restriction is lifted
        # Superusers are never restricted.
        self.assertEqual(201, self._post(self._client(self.admin), url, {"name": "Admin", "state": STATE})
                         .status_code)
        self._restrict(on=False)
        self.assertEqual([own.pk], [item["id"] for item in client.get(url).json()["mine"]])

    # --- registry and pages -----------------------------------------------------------------

    def test_registry_matches_the_tables(self):
        explorer = {
            "vulnerability_explorer": explorer_filters.vulnerability_columns([]),
            "root_causes": explorer_filters.root_cause_columns([], []),
            "explorer_tests": explorer_filters.test_columns({"test_type": [], "asset": [], "environment": [],
                                                             "lead": []}),
            "explorer_risk_acceptances": explorer_filters.risk_acceptance_columns([]),
        }
        for key, columns in explorer.items():
            with self.subTest(key):
                self.assertEqual(tuple(c.key for c in columns), TABLES[key]["columns"])
                self.assertEqual(tuple(c.sort for c in columns if c.sort), TABLES[key]["sorts"])
                for column in columns:
                    for param in column.params if column.kind else ():
                        self.assertIn(param, TABLES[key]["params"])
        for key in ("remediation_actions", "remediation_campaign_actions"):
            self.assertEqual(tuple(c[0] for c in REMEDIATION_COLUMNS), TABLES[key]["columns"])

    def test_picker_renders_on_every_registered_table(self):
        pages = {
            "vulnerability_explorer": reverse("pro_vulnerability_explorer"),
            "root_causes": reverse("pro_root_causes"),
            "assets_needing_attention": reverse("pro_assets_needs_attention"),
            "explorer_tests": reverse("pro_tests"),
            "explorer_risk_acceptances": reverse("pro_risk_acceptances"),
            "remediation_actions": reverse("pro_remediation_actions"),
        }
        self.assertEqual(set(TABLES) - {"remediation_campaign_actions"}, set(pages))
        client = self._client(self.reader)
        for key, url in pages.items():
            with self.subTest(key):
                response = client.get(url)
                self.assertEqual(200, response.status_code)
                self.assertContains(response, f'data-pro-table-views="{key}"')
                self.assertContains(response, f'id="pro-tv-config-{key}"')
