"""
Sidebar Presets (P5 5.3): named sets of hidden nav keys, personal or shared.

Hiding is cosmetic and never grants: a preset removes entries from a user's own permission-filtered rail and palette,
hidden pages stay reachable by URL, and the settings hub still lists them.
"""
import json
import re

from django.apps import apps
from django.db import connection
from django.test import Client, RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import resolve, reverse

from dojo.models import Dojo_User, Product, Product_Type, UserContactInfo
from dojo.pro.governance import audit
from dojo.pro.shell import presets, services
from dojo.pro.shell.constants import PREFS_KEY
from dojo.pro.shell.models import SidebarPreset
from dojo.pro.shell.navigation import ALWAYS_SHOWN_KEYS, SECTION_KEY_PREFIX, preset_keys
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_read_only_mcp import set_read_only_mode

# pghistory prefixes each audited write with "SELECT set_config(...);", so match after a semicolon too.
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


def _rail_keys(nav):
    keys = set()
    for section in nav["sections"]:
        keys.add(SECTION_KEY_PREFIX + section["key"])
        keys.update(node["key"] for node in services._walk(section["items"]))
    return keys


@versioned_fixtures
class SidebarPresetTests(PinnedRulesListenerMixin, PinnedMfaClockMixin, DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.reader = Dojo_User.objects.create_user(username="sp_reader", password="not-a-real-secret")  # noqa: S106
        cls.other = Dojo_User.objects.create_user(username="sp_other", password="not-a-real-secret")  # noqa: S106
        prod_type = Product_Type.objects.create(name="Sidebar Preset PT")
        product = Product.objects.create(name="Sidebar Preset Product", description="x", prod_type=prod_type)
        product.authorized_users.add(cls.reader)

    def _use(self, user, preset):
        return services.update_shell_prefs(user, {"sidebar_preset": preset.pk if preset else None})

    def _stored(self, user):
        contact = UserContactInfo.objects.filter(user=user).first()
        return (contact.user_state_details or {}).get(PREFS_KEY) if contact else None

    # --- the rail ---------------------------------------------------------

    def test_preset_hides_entries_from_rail_and_palette(self):
        nav = services.build_nav(user=self.reader)
        before = _rail_keys(nav)
        self.assertTrue({"findings.all", "findings.active", "section:sensei", "sensei"} <= before)
        sensei = {n["key"] for s in nav["sections"] if s["key"] == "sensei" for n in services._walk(s["items"])}
        preset = presets.create_preset(self.reader, name="Lean", hidden_keys=["findings.all", "section:sensei"])
        self._use(self.reader, preset)
        nav = services.build_nav(user=self.reader)
        after = _rail_keys(nav)
        self.assertEqual(before - {"findings.all", "section:sensei"} - sensei, after)
        palette = {entry["k"] for entry in services.palette_entries(nav)}
        self.assertNotIn("findings.all", palette)
        self.assertNotIn("sensei", palette)
        self.assertIn("findings.active", palette)
        # Another user's rail is untouched.
        self.assertIn("findings.all", _rail_keys(services.build_nav(user=self.other)))

    def test_hidden_never_means_granted(self):
        # A shared preset made by a superuser, hiding entries only the superuser sees and one the reader sees.
        preset = presets.create_preset(self.admin, name="Team", is_shared=True,
                                       hidden_keys=["system.settings", "operations.celery", "findings.all"])
        permitted = _rail_keys(services.build_nav(user=self.reader, apply_preset=False))
        self.assertNotIn("system.settings", permitted)
        self._use(self.reader, preset)
        shown = _rail_keys(services.build_nav(user=self.reader))
        self.assertLessEqual(shown, permitted)
        self.assertEqual(permitted - {"findings.all"}, shown)
        # An empty preset shows exactly what permissions allow, never more.
        presets.update_preset(self.admin, preset, name="Team", hidden_keys=[])
        self.assertEqual(permitted, _rail_keys(services.build_nav(user=self.reader)))
        # A hidden page stays reachable: hiding is not authorization.
        presets.update_preset(self.admin, preset, name="Team", hidden_keys=["findings.all", "tests"])
        self.client.force_login(self.reader)
        for name in ("all_findings", "pro_tests"):
            self.assertEqual(200, self.client.get(reverse(name)).status_code, name)
        # The settings hub still lists every settings page the user may open.
        presets.update_preset(self.admin, preset, name="Team", hidden_keys=["section:settings"])
        hub = self.client.get(reverse("pro_settings_all"))
        self.assertContains(hub, reverse("pro_settings_appearance"))

    def test_hidden_section_and_group_keep_always_shown_entries(self):
        preset = presets.create_preset(self.reader, name="Bare", hidden_keys=["section:settings", "section:overview"])
        self._use(self.reader, preset)
        nav = services.build_nav(user=self.reader)
        by_section = {s["key"]: s for s in nav["sections"]}
        self.assertIn("overview", by_section)
        self.assertIn("settings", by_section)
        settings_keys = {n["key"] for n in services._walk(by_section["settings"]["items"])}
        self.assertEqual({"all_settings", "ui_defaults", "ui_defaults.sidebar_presets"}, settings_keys)
        self.assertEqual(["home"], [n["key"] for n in by_section["overview"]["items"]])

    def test_pinned_page_hidden_by_preset_leaves_pinned_and_returns(self):
        pin = {"to": reverse("all_findings"), "query": {}}
        services.update_shell_prefs(self.reader, {"pins": [pin]})
        preset = presets.create_preset(self.reader, name="No All", hidden_keys=["findings"])
        self._use(self.reader, preset)
        nav = services.build_nav(user=self.reader)
        self.assertEqual([], nav["pinned"])
        self.assertEqual([pin], nav["prefs"]["pins"])
        # Saving another preference (what the rail does when the rail collapses) keeps the hidden pin stored.
        services.update_shell_prefs(self.reader, {"rail_collapsed": True})
        self.assertEqual([pin], self._stored(self.reader)["pins"])
        self._use(self.reader, None)
        self.assertEqual(["findings.all"], [n["key"] for n in services.build_nav(user=self.reader)["pinned"]])

    def test_current_page_hidden_by_preset_keeps_its_breadcrumb(self):
        preset = presets.create_preset(self.reader, name="No Tests", hidden_keys=["tests"])
        self._use(self.reader, preset)
        request = RequestFactory().get(reverse("pro_tests"))
        request.user = self.reader
        request.session = {}
        request.resolver_match = resolve(reverse("pro_tests"))
        nav = services.build_nav(request)
        self.assertNotIn("tests", _rail_keys(nav))
        self.assertEqual([{"title": "Tests", "url": None, "current": True}], services.build_breadcrumbs(request, nav))

    def test_build_nav_queries_do_not_grow_with_the_preset(self):
        few = presets.create_preset(self.reader, name="Few", hidden_keys=["tests"])
        many = presets.create_preset(self.reader, name="Many", hidden_keys=sorted(preset_keys())[:120])
        counts = []
        for preset in (few, many):
            self._use(self.reader, preset)
            with CaptureQueriesContext(connection) as ctx:
                services.build_nav(user=self.reader)
            counts.append(len(ctx.captured_queries))
        self.assertEqual(counts[0], counts[1])
        self._use(self.reader, None)
        with CaptureQueriesContext(connection) as ctx:
            services.build_nav(user=self.reader)
        # One query reads the preset.
        self.assertEqual(counts[0], len(ctx.captured_queries) + 1)

    # --- keys -------------------------------------------------------------

    def test_preset_keys_come_from_the_registry(self):
        keys = preset_keys()
        self.assertIn("section:sensei", keys)
        self.assertIn("sensei", keys)
        self.assertIn("psirt", keys)  # locked features can be hidden too
        self.assertFalse(ALWAYS_SHOWN_KEYS & keys)
        with self.assertRaisesMessage(presets.SidebarPresetError, "Unknown sidebar entry."):
            presets.create_preset(self.reader, name="Bad", hidden_keys=["tests", "no.such.entry"])
        with self.assertRaisesMessage(presets.SidebarPresetError, "always shown"):
            presets.create_preset(self.reader, name="Bad", hidden_keys=["home"])
        self.assertFalse(SidebarPreset.objects.filter(name="Bad").exists())

    def test_stale_hidden_keys_are_ignored_then_dropped_and_new_unknown_refused(self):
        preset = SidebarPreset.objects.create(name="Old", owner=self.reader, hidden_keys=["tests", "gone.page"])
        self._use(self.reader, preset)
        self.assertNotIn("tests", _rail_keys(services.build_nav(user=self.reader)))
        # The editor echoes the stored stale key back: it is dropped, not refused.
        presets.update_preset(self.reader, preset, name="Old", hidden_keys=["tests", "gone.page"])
        preset.refresh_from_db()
        self.assertEqual(["tests"], preset.hidden_keys)
        with self.assertRaisesMessage(presets.SidebarPresetError, "Unknown sidebar entry."):
            presets.update_preset(self.reader, preset, name="Old", hidden_keys=["tests", "gone.page"])
        with self.assertRaisesMessage(presets.SidebarPresetError, "Unknown sidebar entry."):
            presets.update_preset(self.reader, preset, name="Old", hidden_keys=["another.gone"])

    def test_preset_choice_is_validated_like_pins(self):
        mine = presets.create_preset(self.reader, name="Mine", hidden_keys=["tests"])
        theirs = presets.create_preset(self.other, name="Theirs", hidden_keys=["tests"])
        url = reverse("pro_shell_prefs")
        self.client.force_login(self.reader)

        def post(payload):
            return self.client.post(url, data=json.dumps(payload), content_type="application/json")

        self.assertEqual(400, post({"sidebar_preset": theirs.pk}).status_code)
        self.assertEqual(400, post({"sidebar_preset": "1"}).status_code)
        self.assertEqual(400, post({"sidebar_preset": True}).status_code)
        self.assertEqual(200, post({"sidebar_preset": mine.pk}).status_code)
        self.assertEqual(mine.pk, self._stored(self.reader)["sidebar_preset"])
        # The chosen preset is deleted: the full sidebar, and an echoed stale choice is dropped silently.
        mine_pk = mine.pk
        mine.delete()
        self.assertIsNone(services.get_shell_prefs(self.reader)["sidebar_preset"])
        self.assertIn("tests", _rail_keys(services.build_nav(user=self.reader)))
        response = post({"sidebar_preset": mine_pk, "theme": "dark"})
        self.assertEqual(200, response.status_code, response.content)
        self.assertIsNone(self._stored(self.reader)["sidebar_preset"])
        self.assertEqual(400, post({"sidebar_preset": mine_pk}).status_code)

    # --- who may do what --------------------------------------------------

    def test_only_superusers_manage_shared_presets(self):
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_sidebar_presets"), {"name": "Mine", "is_shared": "on"})
        self.assertEqual(400, response.status_code)
        self.assertFalse(SidebarPreset.objects.filter(name="Mine").exists())
        response = self.client.post(reverse("pro_sidebar_presets"), {"name": "Mine", "listed": ["tests"]})
        self.assertEqual(302, response.status_code)
        mine = SidebarPreset.objects.get(name="Mine")
        self.assertEqual((self.reader.pk, False, ["tests"]), (mine.owner_id, mine.is_shared, mine.hidden_keys))
        shared = presets.create_preset(self.admin, name="Team", is_shared=True, hidden_keys=["tests"])
        self.assertContains(self.client.get(reverse("pro_sidebar_preset", args=[shared.pk])), "data-sp-readonly")
        response = self.client.post(reverse("pro_sidebar_preset", args=[shared.pk]),
                                    {"name": "Taken Over", "listed": ["tests"], "shown": ["tests"]})
        self.assertEqual(400, response.status_code)
        self.client.post(reverse("pro_sidebar_preset_delete", args=[shared.pk]))
        shared.refresh_from_db()
        self.assertEqual(("Team", ["tests"]), (shared.name, shared.hidden_keys))
        with self.assertRaises(presets.SidebarPresetError):
            presets.update_preset(self.reader, mine, name="Mine", is_shared=True)
        # The reader may still use and duplicate it; the copy is their own personal preset.
        self.client.post(reverse("pro_sidebar_preset_use"), {"preset": shared.pk})
        self.assertEqual(shared.pk, self._stored(self.reader)["sidebar_preset"])
        self.client.post(reverse("pro_sidebar_preset_duplicate", args=[shared.pk]))
        copy = SidebarPreset.objects.get(name="Team (Copy)")
        self.assertEqual((self.reader.pk, False, ["tests"]), (copy.owner_id, copy.is_shared, copy.hidden_keys))
        # A superuser shares, edits and deletes shared presets.
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_sidebar_presets"), {"name": "Org", "is_shared": "on"})
        self.assertEqual(302, response.status_code)
        self.assertTrue(SidebarPreset.objects.get(name="Org").is_shared)
        self.client.post(reverse("pro_sidebar_preset_delete", args=[shared.pk]))
        self.assertFalse(SidebarPreset.objects.filter(pk=shared.pk).exists())

    def test_personal_presets_are_private(self):
        theirs = presets.create_preset(self.other, name="Private", hidden_keys=["tests"])
        self.client.force_login(self.reader)
        self.assertEqual(404, self.client.get(reverse("pro_sidebar_preset", args=[theirs.pk])).status_code)
        self.assertEqual(404, self.client.post(reverse("pro_sidebar_preset_use"), {"preset": theirs.pk}).status_code)
        self.assertEqual(404, self.client.post(reverse("pro_sidebar_preset_delete", args=[theirs.pk])).status_code)
        self.assertEqual(404, self.client.post(reverse("pro_sidebar_preset_duplicate", args=[theirs.pk])).status_code)
        self.assertNotContains(self.client.get(reverse("pro_sidebar_presets")), "Private")
        self.assertIsNone(self._stored(self.reader))
        # Only the owner may change or delete a personal preset, whoever asks the service.
        for user in (self.reader, self.admin):
            with self.assertRaises(presets.SidebarPresetError):
                presets.update_preset(user, theirs, name="Taken", hidden_keys=[])
            with self.assertRaises(presets.SidebarPresetError):
                presets.delete_preset(user, theirs)
        theirs.refresh_from_db()
        self.assertEqual(("Private", ["tests"]), (theirs.name, theirs.hidden_keys))
        # Superusers do not see other users' personal presets either.
        self.client.force_login(self.admin)
        self.assertEqual(404, self.client.get(reverse("pro_sidebar_preset", args=[theirs.pk])).status_code)
        self.assertTrue(SidebarPreset.objects.filter(pk=theirs.pk).exists())

    def test_editor_marks_entries_the_viewer_cannot_see(self):
        rows = {row["key"]: row for section in presets.catalog(self.reader) for row in section["rows"]}
        self.assertFalse(rows["system.settings"]["visible_to_viewer"])
        self.assertTrue(rows["findings.all"]["visible_to_viewer"])
        self.assertTrue(rows["home"]["always_shown"])

    def test_editor_marks_entries_new_since_last_saved(self):
        preset = presets.create_preset(self.reader, name="Fresh", hidden_keys=["tests"])
        editor = presets.editor_sections(self.reader, preset.hidden_keys, preset.known_keys)
        self.assertEqual(0, editor["new"])
        preset.known_keys = [key for key in preset.known_keys if key != "archived"]
        editor = presets.editor_sections(self.reader, preset.hidden_keys, preset.known_keys)
        new = [row["key"] for section in editor["sections"] for row in section["rows"] if row["is_new"]]
        self.assertEqual((1, ["archived"]), (editor["new"], new))

    # --- the requests -----------------------------------------------------

    def test_writes_need_csrf(self):
        preset = presets.create_preset(self.reader, name="Mine", hidden_keys=["tests"])
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.reader)
        for url, data in ((reverse("pro_sidebar_presets"), {"name": "New"}),
                          (reverse("pro_sidebar_preset", args=[preset.pk]), {"name": "Renamed"}),
                          (reverse("pro_sidebar_preset_use"), {"preset": preset.pk}),
                          (reverse("pro_sidebar_preset_duplicate", args=[preset.pk]), {}),
                          (reverse("pro_sidebar_preset_delete", args=[preset.pk]), {})):
            self.assertEqual(403, client.post(url, data).status_code, url)
        self.assertEqual(["Mine"], list(SidebarPreset.objects.values_list("name", flat=True)))
        self.assertIsNone(self._stored(self.reader))

    def test_read_only_mode_refuses_writes(self):
        preset = presets.create_preset(self.reader, name="Mine", hidden_keys=["tests"])
        set_read_only_mode(enabled=True)
        self.addCleanup(set_read_only_mode, enabled=False)
        self.client.force_login(self.reader)
        self.client.post(reverse("pro_sidebar_presets"), {"name": "New"})
        self.client.post(reverse("pro_sidebar_preset", args=[preset.pk]), {"name": "Renamed"})
        self.client.post(reverse("pro_sidebar_preset_use"), {"preset": preset.pk})
        self.client.post(reverse("pro_sidebar_preset_delete", args=[preset.pk]))
        self.assertEqual(["Mine"], list(SidebarPreset.objects.values_list("name", flat=True)))
        self.assertIsNone(self._stored(self.reader))
        page = self.client.get(reverse("pro_sidebar_preset", args=[preset.pk]))
        self.assertNotContains(page, "data-sp-save")

    def test_get_has_no_writes(self):
        preset = presets.create_preset(self.reader, name="Mine", hidden_keys=["tests"])
        self.client.force_login(self.reader)
        for url in (reverse("pro_sidebar_presets"), reverse("pro_sidebar_presets") + "?new=1",
                    reverse("pro_sidebar_preset", args=[preset.pk])):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)

    def test_preset_changes_are_audited(self):
        event_model = apps.get_model("pro_shell", "SidebarPresetEvent")
        preset = presets.create_preset(self.admin, name="Team", is_shared=True, hidden_keys=["tests"])
        presets.update_preset(self.admin, preset, name="Team", hidden_keys=["tests", "archived"])
        preset_pk = preset.pk
        presets.delete_preset(self.admin, preset)
        self.assertIn("sidebarpreset", audit.audit_models())
        labels = list(event_model.objects.filter(pgh_obj_id=preset_pk).order_by("pgh_id").values_list(
            "pgh_label", "hidden_keys"))
        self.assertEqual([("insert", ["tests"]), ("update", ["tests", "archived"]), ("delete", ["tests", "archived"])],
                         labels)
