"""Appearance instance colours (PRO-FEATURE-MAP.md P5 5.6; platform-settings.md "Appearance")."""
import json
import re

from django.apps import apps
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User
from dojo.pro.shell import appearance, services
from dojo.pro.shell.models import InstanceTheme
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin

COLORS = reverse("pro_settings_appearance_colors")
PAGE = reverse("pro_settings_appearance")
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)
STYLE = re.compile(r'<style id="dd-instance-theme">(.*?)</style>', re.DOTALL)
INJECTION = "#fff;}body{display:none"


def post(client, body):
    return client.post(COLORS, json.dumps(body), content_type="application/json")


@versioned_fixtures
class AppearanceColorsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.reader = Dojo_User.objects.create(username="wn_reader", is_active=True)
        cls.staff = Dojo_User.objects.create(username="wn_staff", is_active=True, is_staff=True)
        cls.admin2 = Dojo_User.objects.create(username="wn_admin2", is_active=True, is_superuser=True)

    def setUp(self):
        super().setUp()
        reset_l1_cache()

    def test_validate_rejects_css_injection(self):
        for value in (INJECTION, "#ffff", "red", "#ff6b35;", "ff6b35", "#ff6b35 !important", "#ff6b3g", 0xff6b35, None):
            with self.subTest(value=value), self.assertRaises(appearance.AppearanceError):
                appearance.validate({"shared": {"severity_critical": value}})
        for theme in ({"shared": {"--dd-bg": "#ffffff"}}, {"light": {"primary": "#ffffff"}},
                      {"shared": {"app_frame": "#ffffff"}}, {"page;}body{": {}}):
            with self.subTest(theme=theme), self.assertRaises(appearance.AppearanceError):
                appearance.validate(theme)
        # A stored value is never trusted: one written past the service is dropped before it reaches CSS.
        InstanceTheme.objects.create(pk=1, colors={"shared": {"severity_critical": INJECTION, "severity_high": "#123456"},
                                                   "light": {"cards": "#fff}html{x:y", "app_frame": "#ABCDEF"}})
        reset_l1_cache()
        css = services.instance_theme_css()
        self.assertNotIn("display", css)
        self.assertNotIn("x:y", css)
        self.assertIn("--dojo-severity-high:#123456", css)
        self.assertIn("html:not(.dojo-dark){--dd-bg:#abcdef}", css)
        self.assertEqual(set(css) - set("abcdefghijklmnopqrstuvwxyz0123456789#:;{}()-.,% "), set())
        self.client.force_login(self.admin)
        response = post(self.client, {"mode": "light", "colors": {"severity_critical": INJECTION}})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(InstanceTheme.objects.get(pk=1).colors["shared"]["severity_critical"], INJECTION)  # unchanged

    def test_contrast_matches_wcag(self):
        self.assertEqual(appearance.contrast("#000000", "#ffffff"), 21.0)
        self.assertEqual(appearance.contrast("#ffffff", "#000000"), 21.0)
        self.assertEqual(appearance.contrast("#777777", "#ffffff"), 4.48)
        self.assertEqual(appearance.contrast("#ff6b35", "#ff6b35"), 1.0)
        # Pro's light preset on the demo: Button Text on the Primary Color is 4.78:1 (spec, platform-settings.md).
        self.assertEqual(appearance.contrast("#fff8f0", "#cc3a00"), 4.78)

    def test_legibility_flags_failures(self):
        preset = appearance.legibility(appearance.empty_theme())
        self.assertEqual([len(preset[m]) for m in appearance.MODES], [7, 7])
        self.assertTrue(all(row["passes"] for mode in appearance.MODES for row in preset[mode]), preset)
        theme = appearance.validate({"light": {"secondary_text": "#cccccc", "body_text": "#777777"},
                                     "shared": {"primary": "#ffd9c7"}})
        checks = appearance.legibility(theme)
        light = {row["label"]: row for row in checks["light"]}
        self.assertFalse(light["Secondary Text on Cards"]["passes"])
        self.assertFalse(light["Body Text on Cards"]["passes"])  # 4.48:1 is below 4.5:1
        self.assertFalse(light["Navigation Text on the App Frame"]["passes"])  # body text drives the navigation
        self.assertFalse(light["Primary Color Against the Page"]["passes"])  # non-text: below 3:1
        self.assertTrue(light["Button Text on the Primary Color"]["passes"])  # the button text follows the primary
        self.assertTrue(all(row["passes"] for row in checks["dark"] if "Primary" not in row["label"]))
        # The primary is a non-text colour: 3:1 is enough against the page (Pro passes it at 4.23:1).
        three = appearance.validate({"shared": {"primary": "#c06a30"}})
        row = next(r for r in appearance.legibility(three)["light"] if r["label"] == "Primary Color Against the Page")
        self.assertTrue(3.0 <= row["ratio"] < 4.5 and row["passes"], row)
        # The page shows the failures, read-only, to every signed-in user.
        services.update_instance_theme(self.admin, mode="light", colors={"secondary_text": "#cccccc"})
        self.client.force_login(self.reader)
        page = self.client.get(PAGE).content.decode()
        self.assertIn("dd-legibility__row is-failing", page)
        self.assertNotIn("data-dd-appearance", page)

    def test_saved_colors_render_in_every_page_head(self):
        self.client.force_login(self.admin)
        response = post(self.client, {"mode": "dark", "colors": {"cards": "#102030", "severity_critical": "#AA0011"}})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()["colors"]["dark"]["cards"], "#102030")
        self.assertEqual(response.json()["colors"]["light"]["cards"], "#ffffff")  # the other mode keeps its own
        expected = ":root{--dojo-severity-critical:#aa0011}html.dojo-dark{--dd-panel:#102030;--dd-card-bg:#102030}"
        self.assertTrue(response.json()["css"].startswith(expected), response.json()["css"])
        reader = Client()
        reader.force_login(self.reader)
        for client in (self.client, reader):
            for url in (reverse("open_findings"), reverse("product"), reverse("pro_settings_all"), PAGE):
                with self.subTest(user=client.session.get("_auth_user_id"), url=url):
                    content = client.get(url).content.decode()
                    blocks = STYLE.findall(content)
                    self.assertEqual(len(blocks), 1)
                    self.assertTrue(blocks[0].startswith(expected), blocks[0])
                    self.assertIn(".dd-tag--critical{--dd-tag-bg:color-mix(in srgb,#aa0011 18%,var(--dd-panel))", blocks[0])
                    # in the shell, before the page content
                    self.assertLess(content.index('id="dd-instance-theme"'), content.index('id="base-content"'))
        services.update_instance_theme(self.admin, mode="light", reset="all")
        self.assertEqual(STYLE.findall(self.client.get(reverse("open_findings")).content.decode()), [""])

    def test_reset_card_restores_preset(self):
        self.client.force_login(self.admin)
        for mode in ("light", "dark"):
            self.assertEqual(post(self.client, {"mode": mode, "colors": {"app_frame": "#111111", "borders": "#222222",
                                                                         "body_text": "#333333"}}).status_code, 200)
        self.assertEqual(post(self.client, {"mode": "light", "colors": {"severity_low": "#444444"}}).status_code, 200)
        response = post(self.client, {"mode": "light", "reset": "surfaces"})
        self.assertEqual(response.status_code, 200)
        state = response.json()
        self.assertEqual(state["colors"]["light"]["app_frame"], "#fff8f0")  # the preset again
        self.assertIsNone(state["overrides"]["light"]["borders"])
        self.assertEqual(state["overrides"]["light"]["body_text"], "#333333")  # another card is untouched
        self.assertEqual(state["overrides"]["dark"]["app_frame"], "#111111")  # the other mode is untouched
        self.assertEqual(state["overrides"]["dark"]["severity_low"], "#444444")
        response = post(self.client, {"mode": "dark", "colors": {"body_text": None}})  # "Use Preset" on one swatch
        self.assertEqual(response.json()["colors"]["dark"]["body_text"], "#fff8f0")
        self.assertEqual(post(self.client, {"mode": "light", "reset": "severity"}).json()["overrides"]["dark"]["severity_low"],
                         None)  # a shared card resets in both modes
        response = post(self.client, {"mode": "dark", "reset": "all"})
        self.assertEqual(response.json()["css"], "")
        self.assertEqual(InstanceTheme.objects.get(pk=1).colors, appearance.empty_theme())
        for body in ({"mode": "light", "reset": "neutral"}, {"mode": "dim", "reset": "all"},
                     {"mode": "light", "reset": "all", "colors": {"primary": "#ffffff"}}, {"mode": "light"},
                     {"mode": "light", "colors": {"primary": "#ffffff"}, "extra": 1}):
            with self.subTest(body=body):
                self.assertEqual(post(self.client, body).status_code, 400)

    def test_non_superuser_cannot_save(self):
        for user in (self.reader, self.staff):
            client = Client()
            client.force_login(user)
            with self.subTest(user=user.username):
                self.assertEqual(client.get(PAGE).status_code, 200)
                self.assertEqual(post(client, {"mode": "light", "colors": {"primary": "#123456"}}).status_code, 403)
                self.assertEqual(post(client, {"mode": "light", "reset": "all"}).status_code, 403)
        self.assertFalse(InstanceTheme.objects.exists())
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(COLORS).status_code, 405)
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.admin)
        self.assertEqual(post(csrf_client, {"mode": "light", "colors": {"primary": "#123456"}}).status_code, 403)
        for colors in ({"--dd-bg": "#123456"}, {"neutral_tint": "#123456"}, {"primary": "#12345"}, {"primary": "blue"}):
            with self.subTest(colors=colors):
                self.assertEqual(post(self.client, {"mode": "light", "colors": colors}).status_code, 400)
        self.assertEqual(self.client.post(COLORS, b"x" * 5000, content_type="application/json").status_code, 413)
        self.assertFalse(InstanceTheme.objects.exists())

    def test_get_has_no_writes(self):
        for saved in (False, True):
            if saved:
                services.update_instance_theme(self.admin, mode="light", colors={"primary": "#123456"})
            for user in (self.admin, self.reader):
                self.client.force_login(user)
                self.client.get(PAGE)  # warm the session and prefs rows outside the capture
                with CaptureQueriesContext(connection) as ctx:
                    response = self.client.get(PAGE)
                with self.subTest(user=user.username, saved=saved):
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual([q["sql"][:120] for q in ctx.captured_queries if WRITES.search(q["sql"])], [])
                    self.assertEqual(InstanceTheme.objects.exists(), saved)  # reading never creates the row
        self.client.force_login(self.admin)
        page = self.client.get(PAGE).content.decode()
        self.assertIn("data-dd-appearance", page)
        self.assertIn('id="dd-appearance-state"', page)

    def test_changes_are_audited_and_an_unchanged_save_writes_nothing(self):
        events = apps.get_model("pro_shell", "InstanceThemeEvent").objects
        self.client.force_login(self.admin)
        self.assertEqual(post(self.client, {"mode": "light", "colors": {"grade_a": "#00aa00"}}).status_code, 200)
        self.assertEqual(post(self.client, {"mode": "light", "colors": {"cvss_high": "#aa5500"}}).status_code, 200)
        self.assertEqual(events.count(), 2)
        row = InstanceTheme.objects.get(pk=1)
        self.assertEqual(row.updated_by, self.admin)
        self.assertEqual(row.colors["shared"], {"grade_a": "#00aa00", "cvss_high": "#aa5500"})
        # Another superuser sends what is already saved: nothing is written, so the row still names the last editor.
        other = Client()
        other.force_login(self.admin2)
        self.assertEqual(post(other, {"mode": "light", "colors": {"grade_a": "#00AA00"}}).status_code, 200)
        self.assertEqual(post(other, {"mode": "dark", "reset": "surfaces"}).status_code, 200)
        self.assertEqual(events.count(), 2)
        self.assertEqual(InstanceTheme.objects.get(pk=1).updated_by, self.admin)
