"""
Defaults (P5 5.1) and the Default Landing Page (P5 5.2).

Resolution order: the user's own choice (unless layout customization is restricted for them) > their top-ranked
Default Profile > the Instance Defaults > built-in behaviour. Restriction is enforced on the server (prefs endpoint,
sidebar presets, dashboard views), never only by hiding controls, and never applies to superusers. The site root
keeps rendering Home; only the first visit after sign-in and /landing use the landing page, which is always a page of
the viewer's own navigation.
"""
import re

from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Dojo_User, Product, Product_Type, UserContactInfo
from dojo.pro.dashboards import services as dash_services
from dojo.pro.dashboards.models import DashboardLayout, DashboardPreference
from dojo.pro.shell import defaults, presets, services
from dojo.pro.shell.constants import LANDING_AFTER_LOGIN_SECONDS, LANDING_SESSION_KEY, PREFS_KEY, UI_DEFAULTS_CACHE_KEY
from dojo.pro.shell.models import DefaultProfile, SidebarPreset, UiDefaults
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin

# pghistory prefixes each audited write with "SELECT set_config(...);", so match after a semicolon too.
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
PASSWORD = "not-a-real-secret"


def fresh(user):
    """A new user object: ``defaults.effective`` caches on the object for the request."""
    return Dojo_User.objects.get(pk=user.pk)


@versioned_fixtures
class LayoutDefaultsTests(SeededBehaviourSettingsMixin, PinnedRulesListenerMixin, PinnedMfaClockMixin, DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.admin.set_password(PASSWORD)
        cls.admin.save()
        cls.reader = Dojo_User.objects.create_user(username="ld_reader", password=PASSWORD)
        cls.other = Dojo_User.objects.create_user(username="ld_other", password=PASSWORD)
        prod_type = Product_Type.objects.create(name="Layout Defaults PT")
        product = Product.objects.create(name="Layout Defaults Product", description="x", prod_type=prod_type)
        product.authorized_users.add(cls.reader)
        cls.shared_layout = DashboardLayout.objects.create(owner=cls.admin, name="LD Shared Board", is_shared=True)
        cls.private_layout = DashboardLayout.objects.create(owner=cls.admin, name="LD Private Board")

    def setUp(self):
        # The Instance Defaults are cached per request or task (dojo.caching L1), not per test.
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def tearDown(self):
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def _client(self, user):
        client = Client()
        client.force_login(user)
        session = client.session
        session.pop(LANDING_SESSION_KEY, None)  # force_login fires user_logged_in; these tests are not post-login
        session.save()
        return client

    def _restrict(self, *, on=True, **values):
        UiDefaults.objects.update_or_create(pk=1, defaults={"restrict_layout_customization": on, **values})
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def _stored(self, user):
        contact = UserContactInfo.objects.filter(user=user).first()
        return (contact.user_state_details or {}).get(PREFS_KEY) if contact else None

    def _href(self, user, key):
        return next(c["href"] for c in defaults.landing_choices(fresh(user)) if c["key"] == key)

    # --- the page ---------------------------------------------------------

    def test_page_access(self):
        admin = self._client(self.admin)
        reader = self._client(self.reader)
        url = reverse("pro_layout_defaults")
        self.assertEqual(200, admin.get(url).status_code)
        self.assertEqual(200, admin.get(url + "?tab=profiles").status_code)
        self.assertEqual(200, reader.get(url).status_code)  # My Defaults
        self.assertEqual(403, reader.get(url + "?tab=instance").status_code)
        self.assertEqual(403, reader.get(url + "?tab=profiles").status_code)
        self.assertEqual(403, reader.post(url, {"form": "instance", "restrict": "on"}).status_code)
        self.assertEqual(403, reader.post(reverse("pro_default_profile_create"), {"name": "x"}).status_code)
        self.assertFalse(UiDefaults.objects.exists())
        self.assertFalse(DefaultProfile.objects.exists())
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        self.assertEqual(403, strict.post(url, {"form": "instance", "restrict": "on"}).status_code)
        self.assertFalse(UiDefaults.objects.exists())

    def test_get_has_no_writes(self):
        admin = self._client(self.admin)
        reader = self._client(self.reader)
        url = reverse("pro_layout_defaults")
        profile = defaults.create_profile(self.admin, {"name": "Analysts", "users": ["ld_reader"]})
        for client, target in ((admin, url), (admin, url + "?tab=profiles"), (admin, url + "?tab=mine"),
                               (admin, reverse("pro_default_profile", args=[profile.pk])),
                               (admin, reverse("pro_default_profile_create")), (reader, url)):
            with CaptureQueriesContext(connection) as ctx:
                response = client.get(target)
            with self.subTest(target=target):
                self.assertEqual(200, response.status_code)
                self.assertEqual([], [q["sql"][:120] for q in ctx.captured_queries
                                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]])

    def test_unavailable_defaults_are_shown_not_faked(self):
        response = self._client(self.admin).get(reverse("pro_layout_defaults"))
        # Page layouts exist since P5 5.5 part 2: the instance picks a default shared layout per page instead, and
        # since part 3 every object page has layouts (none is listed as coming later).
        self.assertNotContains(response, 'data-ld-unavailable="page_layouts"')
        self.assertContains(response, "data-ld-page-layouts")
        self.assertContains(response, 'name="page_layout__organization"')
        self.assertNotContains(response, "data-ld-pl-later")
        # Saved table views exist since P5 5.5: the instance picks a default shared view per table instead.
        self.assertNotContains(response, 'data-ld-unavailable="table_views"')
        self.assertContains(response, "data-ld-table-views")
        response = self._client(self.admin).get(reverse("pro_default_profile_create"))
        self.assertContains(response, "data-ld-groups-unavailable")
        self.assertNotContains(response, 'name="groups"')

    # --- restriction ------------------------------------------------------

    def test_restricted_user_cannot_pin(self):
        services.update_shell_prefs(fresh(self.reader), {"pins": [{"to": reverse("open_findings"), "query": {}}]})
        self._restrict()
        with self.assertRaisesMessage(services.ShellPrefsError, str(defaults.RESTRICTED_MESSAGE)):
            services.update_shell_prefs(fresh(self.reader), {"pins": []})
        response = self._client(self.reader).post(reverse("pro_shell_prefs"), data='{"pins": []}',
                                                  content_type="application/json")
        self.assertEqual(400, response.status_code)
        self.assertEqual(str(defaults.RESTRICTED_MESSAGE), response.json()["error"])
        # The stored pin is kept, hidden from the rail, and the rail has no pin toggles.
        self.assertEqual(1, len(self._stored(self.reader)["pins"]))
        nav = services.build_nav(user=fresh(self.reader))
        self.assertTrue(nav["pins_locked"])
        self.assertEqual([], nav["pinned"])
        self.assertEqual([], nav["prefs"]["pins"])
        page = self._client(self.reader).get(reverse("open_findings"))
        self.assertNotContains(page, "data-dd-pin=")

    def test_restricted_user_cannot_change_dashboards(self):
        own = DashboardLayout.objects.create(owner=self.reader, name="Mine")
        self._restrict()
        client = self._client(self.reader)
        self.assertEqual(403, client.post(reverse("pro_dashboard_create"), {"name": "New"}).status_code)
        for action in ("rename", "share", "delete", "default", "duplicate", "use"):
            with self.subTest(action=action):
                response = client.post(reverse("pro_dashboard_action", args=[own.pk, action]), {"name": "Renamed"},
                                       HTTP_X_REQUESTED_WITH="XMLHttpRequest")
                self.assertEqual(403, response.status_code)
                self.assertEqual(str(defaults.RESTRICTED_MESSAGE), response.json()["message"])
        response = client.post(reverse("pro_dashboard_save", args=[own.pk]), data='{"widgets": [], "layout": {}}',
                               content_type="application/json")
        self.assertEqual(403, response.status_code)
        own.refresh_from_db()
        self.assertEqual("Mine", own.name)
        self.assertFalse(own.is_shared)
        self.assertEqual(1, DashboardLayout.objects.filter(owner=self.reader).count())
        self.assertFalse(DashboardPreference.objects.filter(user=self.reader).exists())
        page = client.get(reverse("pro_dashboard", args=[own.pk]))
        self.assertContains(page, "data-dash-locked")
        self.assertFalse(page.context["layout_json"]["can_manage"])

    def test_restricted_user_cannot_change_sidebar_presets(self):
        mine = presets.create_preset(fresh(self.reader), name="Mine", hidden_keys=["findings.all"])
        shared = presets.create_preset(self.admin, name="Team", is_shared=True, hidden_keys=["findings.active"])
        self._restrict(sidebar_preset=shared)
        for call in (lambda u: presets.create_preset(u, name="Another"),
                     lambda u: presets.update_preset(u, mine, name="Renamed"),
                     lambda u: presets.delete_preset(u, mine),
                     lambda u: presets.duplicate_preset(u, shared)):
            with self.assertRaisesMessage(presets.SidebarPresetError, str(defaults.RESTRICTED_MESSAGE)):
                call(fresh(self.reader))
        with self.assertRaisesMessage(services.ShellPrefsError, str(defaults.RESTRICTED_MESSAGE)):
            presets.use_preset(fresh(self.reader), mine)
        self.assertEqual(1, SidebarPreset.objects.filter(owner=self.reader).count())
        response = self._client(self.reader).get(reverse("pro_sidebar_presets"))
        self.assertContains(response, "data-sp-locked")

    def test_superuser_unaffected(self):
        self._restrict()
        admin = fresh(self.admin)
        self.assertFalse(defaults.is_restricted(admin))
        services.update_shell_prefs(admin, {"pins": [{"to": reverse("open_findings"), "query": {}}]})
        self.assertEqual(1, len(self._stored(self.admin)["pins"]))
        self.assertFalse(services.build_nav(user=fresh(self.admin))["pins_locked"])
        response = self._client(self.admin).post(reverse("pro_dashboard_create"), {"name": "Admin Board"})
        self.assertEqual(302, response.status_code)
        self.assertTrue(DashboardLayout.objects.filter(owner=self.admin, name="Admin Board").exists())
        presets.create_preset(fresh(self.admin), name="Admin Preset")

    def test_personal_layouts_return_when_off(self):
        own = DashboardLayout.objects.create(owner=self.reader, name="Reader Board")
        DashboardPreference.objects.create(user=self.reader, default_layout=own)
        mine = presets.create_preset(fresh(self.reader), name="Mine", hidden_keys=["findings.all"])
        shared = presets.create_preset(self.admin, name="Team", is_shared=True, hidden_keys=["findings.active"])
        services.update_shell_prefs(fresh(self.reader), {
            "pins": [{"to": reverse("open_findings"), "query": {}}], "sidebar_preset": mine.pk,
            "landing_page": "findings.all"})
        stored = self._stored(self.reader)

        self._restrict(sidebar_preset=shared)
        dash_services.set_global_default(self.shared_layout)
        self.assertEqual(self.shared_layout, dash_services.resolve_default(fresh(self.reader)))
        nav = services.build_nav(user=fresh(self.reader))
        keys = {n["key"] for s in nav["sections"] for n in services._walk(s["items"])}
        self.assertIn("findings.all", keys)  # their own preset no longer applies
        self.assertNotIn("findings.active", keys)  # the instance preset does
        self.assertEqual([], nav["pinned"])
        self.assertEqual(defaults.SOURCE_BUILT_IN, defaults.resolve_landing(fresh(self.reader))["source"])
        self.assertEqual(stored, self._stored(self.reader))  # nothing personal was touched

        self._restrict(on=False, sidebar_preset=shared)
        self.assertEqual(own, dash_services.resolve_default(fresh(self.reader)))
        nav = services.build_nav(user=fresh(self.reader))
        keys = {n["key"] for s in nav["sections"] for n in services._walk(s["items"])}
        self.assertNotIn("findings.all", keys)
        self.assertIn("findings.active", keys)
        self.assertEqual(["findings.active"], [n["key"] for n in nav["pinned"]])
        self.assertEqual(defaults.SOURCE_USER, defaults.resolve_landing(fresh(self.reader))["source"])

    def test_default_dashboard_select_sets_global_default(self):
        client = self._client(self.admin)
        url = reverse("pro_layout_defaults")
        response = client.post(url, {"form": "instance", "dashboard": str(self.shared_layout.pk)})
        self.assertEqual(302, response.status_code)
        self.shared_layout.refresh_from_db()
        self.assertTrue(self.shared_layout.is_global_default)
        self.assertEqual(self.shared_layout, dash_services.resolve_default(fresh(self.reader)))
        # A private layout cannot be everyone's default: refused, nothing changes.
        response = client.post(url, {"form": "instance", "dashboard": str(self.private_layout.pk)})
        self.assertEqual(400, response.status_code)
        self.assertTrue(DashboardLayout.objects.get(pk=self.shared_layout.pk).is_global_default)
        self.assertFalse(DashboardLayout.objects.get(pk=self.private_layout.pk).is_global_default)
        # "Built-in Default" clears it.
        client.post(url, {"form": "instance", "dashboard": ""})
        self.assertFalse(DashboardLayout.objects.filter(is_global_default=True).exists())

    def test_profile_customization_overrides_instance(self):
        profile = defaults.create_profile(self.admin, {"name": "Strict", "layout_customization": "restricted",
                                                       "users": ["ld_reader"]})
        self.assertTrue(defaults.is_restricted(fresh(self.reader)))
        self.assertEqual("profile", defaults.effective(fresh(self.reader))["restricted_by"])
        self.assertFalse(defaults.is_restricted(fresh(self.other)))
        self._restrict()
        defaults.update_profile(self.admin, profile, {"name": "Strict", "layout_customization": "allowed",
                                                      "users": ["ld_reader"]})
        self.assertFalse(defaults.is_restricted(fresh(self.reader)))
        self.assertTrue(defaults.is_restricted(fresh(self.other)))

    # --- landing page -----------------------------------------------------

    def test_landing_resolution_order(self):
        reader = fresh(self.reader)
        self.assertEqual({"href": reverse("pro_home"), "source": "built_in"},
                         {k: defaults.resolve_landing(reader)[k] for k in ("href", "source")})
        self._restrict(on=False, landing_page="findings.all")
        self.assertEqual(("findings.all", "instance"), self._landing(self.reader))
        defaults.create_profile(self.admin, {"name": "Low", "landing_page": "findings.all", "users": ["ld_reader"]})
        top = defaults.create_profile(self.admin, {"name": "Top", "landing_page": "findings.active",
                                                   "users": ["ld_reader"]})
        self.assertEqual(("findings.all", "profile"), self._landing(self.reader))  # "Low" is ranked first
        defaults.move_profile(self.admin, top, "up")
        self.assertEqual(("findings.active", "profile"), self._landing(self.reader))
        services.update_shell_prefs(fresh(self.reader), {"landing_page": "findings.all"})
        self.assertEqual(("findings.all", "user"), self._landing(self.reader))
        self._restrict(on=True, landing_page="findings.all")
        self.assertEqual(("findings.active", "profile"), self._landing(self.reader))
        response = self._client(self.reader).get(reverse("pro_landing"))
        self.assertRedirects(response, self._href(self.reader, "findings.active"), fetch_redirect_response=False)

    def _landing(self, user):
        result = defaults.resolve_landing(fresh(user))
        return result["key"], result["source"]

    def test_landing_never_reveals_or_sends_to_a_hidden_page(self):
        # A superuser-only page as the instance landing: a reader falls back to Home and never sees it named.
        self._restrict(on=False, landing_page="system.settings")
        self.assertEqual(("system.settings", "instance"), self._landing(self.admin))
        self.assertEqual(("", "built_in"), self._landing(self.reader))
        client = self._client(self.reader)
        response = client.get(reverse("pro_landing"))
        self.assertRedirects(response, reverse("pro_home"), fetch_redirect_response=False)
        page = client.get(reverse("pro_layout_defaults"))
        self.assertNotContains(page, reverse("system_settings"))
        self.assertNotContains(page, "system.settings")

    def test_landing_accepts_only_nav_keys(self):
        reader = fresh(self.reader)
        for bad in ("https://evil.example/", "//evil.example", "/finding/open", "system.settings", "x" * 500, 7):
            with self.subTest(value=bad), self.assertRaises(services.ShellPrefsError):
                services.update_shell_prefs(reader, {"landing_page": bad})
            if bad == "system.settings":
                continue  # a superuser may make a page only superusers see the instance landing (others fall back)
            with self.subTest(instance=bad), self.assertRaises(defaults.DefaultsError):
                defaults.update_instance(self.admin, restrict=False, landing_page=bad, sidebar_preset="", dashboard="")
        response = self._client(self.reader).post(reverse("pro_layout_defaults"),
                                                  {"form": "mine", "landing_page": "https://evil.example/"})
        self.assertEqual(400, response.status_code)
        self.assertIsNone((self._stored(self.reader) or {}).get("landing_page"))
        # /landing takes no input: a next parameter is ignored.
        response = self._client(self.reader).get(reverse("pro_landing") + "?next=https://evil.example/")
        self.assertEqual(reverse("pro_home"), response["Location"])

    def test_restricted_user_cannot_set_landing(self):
        services.update_shell_prefs(fresh(self.reader), {"landing_page": "findings.all"})
        self._restrict()
        response = self._client(self.reader).post(reverse("pro_layout_defaults"),
                                                  {"form": "mine", "landing_page": "findings.active"})
        self.assertEqual(400, response.status_code)
        self.assertContains(response, str(defaults.RESTRICTED_MESSAGE), status_code=400)
        self.assertEqual("findings.all", self._stored(self.reader)["landing_page"])

    def test_root_renders_home_except_right_after_sign_in(self):
        self._restrict(on=False, landing_page="findings.active")
        client = Client()
        response = client.post(reverse("login"), {"username": "ld_reader", "password": PASSWORD})
        self.assertEqual(302, response.status_code)
        self.assertEqual(reverse("pro_home"), response["Location"])
        response = client.get(reverse("pro_home"))
        self.assertRedirects(response, self._href(self.reader, "findings.active"), fetch_redirect_response=False)
        # Every later visit to the root renders Home (kiosks, bookmarks).
        self.assertEqual(200, client.get(reverse("pro_home")).status_code)
        self.assertEqual(200, client.get(reverse("pro_home")).status_code)

    def test_post_login_mark_expires(self):
        self._restrict(on=False, landing_page="findings.active")
        client = Client()
        client.post(reverse("login"), {"username": "ld_reader", "password": PASSWORD})
        session = client.session
        session[LANDING_SESSION_KEY] -= LANDING_AFTER_LOGIN_SECONDS + 1
        session.save()
        self.assertEqual(200, client.get(reverse("pro_home")).status_code)

    def test_sign_in_next_is_kept(self):
        self._restrict(on=False, landing_page="findings.active")
        client = Client()
        response = client.post(reverse("login"), {"username": "ld_reader", "password": PASSWORD,
                                                  "next": reverse("all_findings")})
        self.assertEqual(reverse("all_findings"), response["Location"])
        self.assertNotIn(LANDING_SESSION_KEY, client.session)
        self.assertEqual(200, client.get(reverse("pro_home")).status_code)

    # --- profiles ---------------------------------------------------------

    def test_profiles_crud_validation_and_rank(self):
        client = self._client(self.admin)
        shared = presets.create_preset(self.admin, name="Team", is_shared=True)
        personal = presets.create_preset(self.admin, name="Admin Only")
        create = reverse("pro_default_profile_create")
        for data, field in (({"name": ""}, "A profile needs a name."),
                            ({"name": "A", "users": "nobody_here"}, "No active user is named nobody_here."),
                            ({"name": "A", "sidebar_preset": str(personal.pk)}, "Choose a shared sidebar preset."),
                            ({"name": "A", "dashboard": str(self.private_layout.pk)},
                             "Choose a template or a shared dashboard."),
                            ({"name": "A", "layout_customization": "anything"}, "Unknown layout customization setting."),
                            ({"name": "A", "landing_page": "https://evil.example/"}, "Unknown landing page."),
                            ({"name": "A", "users": "\n".join(f"u{i}" for i in range(201))},
                             "Assign at most 200 users to a profile.")):
            with self.subTest(data=data):
                response = client.post(create, data)
                self.assertEqual(400, response.status_code)
                self.assertContains(response, field, status_code=400)
        self.assertFalse(DefaultProfile.objects.exists())
        response = client.post(create, {"name": "First", "users": "ld_reader", "sidebar_preset": str(shared.pk),
                                        "dashboard": str(self.shared_layout.pk), "layout_customization": "allowed"})
        self.assertEqual(302, response.status_code)
        client.post(create, {"name": "Second", "users": "ld_reader ld_other"})
        first, second = DefaultProfile.objects.order_by("rank")
        self.assertEqual((1, 2), (first.rank, second.rank))
        self.assertEqual("First", defaults.profile_for(fresh(self.reader))["name"])
        self.assertEqual(self.shared_layout, dash_services.resolve_default(fresh(self.reader)))
        self.assertEqual((shared.pk, "profile"), defaults.default_sidebar_preset(fresh(self.reader)))
        client.post(reverse("pro_default_profile_move", args=[second.pk]), {"direction": "up"})
        self.assertEqual("Second", defaults.profile_for(fresh(self.reader))["name"])
        client.post(reverse("pro_default_profile_delete", args=[second.pk]))
        self.assertEqual([(first.pk, 1)], list(DefaultProfile.objects.values_list("pk", "rank")))
        self.assertIsNone(defaults.profile_for(fresh(self.other)))
        # A profile dashboard that stops being shared is skipped, never shown to someone who cannot see it.
        DashboardLayout.objects.filter(pk=self.shared_layout.pk).update(is_shared=False)
        self.assertIsNone(defaults.default_dashboard(fresh(self.reader)))
