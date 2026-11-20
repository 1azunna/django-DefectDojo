"""Shell preferences: validation, persistence in user_state_details, isolation, CSRF, server rendering."""
import json

from django.test import Client
from django.urls import reverse

from dojo.models import Dojo_User, UserContactInfo
from dojo.pro.shell import services
from dojo.pro.shell.constants import MAX_PINS, PREFS_KEY
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class ShellPrefsEndpointTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = Dojo_User.objects.get(username="admin")
        self.reader = Dojo_User.objects.create_user(username="shell_prefs_reader", password="not-a-real-secret")  # noqa: S106
        self.url = reverse("pro_shell_prefs")

    def _post(self, payload, user=None):
        self.client.force_login(user or self.admin)
        body = payload if isinstance(payload, str) else json.dumps(payload)
        return self.client.post(self.url, data=body, content_type="application/json")

    def _stored(self, user):
        contact = UserContactInfo.objects.filter(user=user).first()
        return (contact.user_state_details or {}).get(PREFS_KEY) if contact else None

    def test_valid_patch_is_stored_and_other_state_keys_survive(self):
        UserContactInfo.objects.update_or_create(user=self.admin, defaults={"user_state_details": {"os_message_dismissed": "abc"}})
        pin = {"to": reverse("open_findings"), "query": {}}
        response = self._post({"pins": [pin], "collapsed_sections": ["act"], "rail_collapsed": True,
                               "theme": "dark", "unknown_key": 1})
        self.assertEqual(200, response.status_code, response.content)
        prefs = response.json()["prefs"]
        self.assertEqual([pin], prefs["pins"])
        self.assertEqual(["act"], prefs["collapsed_sections"])
        self.assertTrue(prefs["rail_collapsed"])
        self.assertEqual("dark", prefs["theme"])
        self.assertNotIn("unknown_key", prefs)
        contact = UserContactInfo.objects.get(user=self.admin)
        self.assertEqual("abc", contact.user_state_details["os_message_dismissed"])
        self.assertEqual(prefs, contact.user_state_details[PREFS_KEY])

    def test_partial_patch_merges(self):
        self._post({"theme": "light"})
        self._post({"rail_collapsed": True})
        stored = self._stored(self.admin)
        self.assertEqual("light", stored["theme"])
        self.assertTrue(stored["rail_collapsed"])

    def test_pins_with_query_strings_match_nav_items(self):
        metrics = {"to": reverse("metrics"), "query": {"date": "5", "view": "dashboard"}}
        self.assertEqual(200, self._post({"pins": [metrics]}).status_code)
        self.assertEqual(400, self._post({"pins": [{"to": reverse("metrics"), "query": {"date": "6"}}]}).status_code)

    def test_invalid_values_are_rejected(self):
        bad_payloads = [
            {"theme": "neon"},
            {"rail_collapsed": "yes"},
            {"collapsed_sections": ["nope"]},
            {"collapsed_sections": "act"},
            {"pins": "not-a-list"},
            {"pins": [{"to": "https://evil.example.com/finding/open", "query": {}}]},
            {"pins": [{"to": "//evil.example.com/finding/open", "query": {}}]},
            {"pins": [{"to": "/definitely/not/a/page", "query": {}}]},
            {"pins": [{"to": reverse("view_profile"), "query": {}}]},  # resolves, but is not a nav item
            {"pins": [{"to": reverse("open_findings"), "query": {"a": {"nested": 1}}}]},
            {"pins": [{"to": reverse("open_findings"), "query": {}}] * (MAX_PINS + 1)},
            ["not", "an", "object"],
        ]
        for payload in bad_payloads:
            response = self._post(payload)
            self.assertEqual(400, response.status_code, payload)
            self.assertIn("error", response.json())
        self.assertEqual(400, self._post("{not json").status_code)
        self.assertIsNone(self._stored(self.admin))

    def test_user_cannot_pin_a_page_they_cannot_open(self):
        response = self._post({"pins": [{"to": reverse("system_settings"), "query": {}}]}, user=self.reader)
        self.assertEqual(400, response.status_code)
        response = self._post({"pins": [{"to": reverse("system_settings"), "query": {}}]}, user=self.admin)
        self.assertEqual(200, response.status_code)

    def test_stale_stored_pin_does_not_lock_the_user_out(self):
        # The reader once pinned System Settings; it has since left their nav (not permitted).
        stale = {"to": reverse("system_settings"), "query": {}}
        UserContactInfo.objects.update_or_create(user=self.reader, defaults={"user_state_details": {PREFS_KEY: {"pins": [stale]}}})
        self.client.force_login(self.reader)
        self.assertEqual([], self.client.get(self.url).json()["prefs"]["pins"])
        content = self.client.get(reverse("dashboard")).content.decode()
        self.assertNotIn(reverse("system_settings"), content.split("data-dd-pinned-list", 1)[1].split("</ul>", 1)[0])
        # The client echoes back what it holds plus the new pin, then the new list without it.
        pin = {"to": reverse("open_findings"), "query": {}}
        response = self._post({"pins": [stale, pin]}, user=self.reader)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual([pin], response.json()["prefs"]["pins"])
        self.assertEqual([pin], self._stored(self.reader)["pins"])
        UserContactInfo.objects.filter(user=self.reader).update(user_state_details={PREFS_KEY: {"pins": [stale, pin]}})
        response = self._post({"pins": [stale]}, user=self.reader)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual([], self._stored(self.reader)["pins"])
        # Any other save also drops it.
        UserContactInfo.objects.filter(user=self.reader).update(user_state_details={PREFS_KEY: {"pins": [stale, pin]}})
        self.assertEqual(200, self._post({"theme": "dark"}, user=self.reader).status_code)
        self.assertEqual([pin], self._stored(self.reader)["pins"])

    def test_new_pin_outside_the_nav_is_still_refused_alongside_a_stale_one(self):
        stale = {"to": reverse("system_settings"), "query": {}}
        UserContactInfo.objects.update_or_create(user=self.reader, defaults={"user_state_details": {PREFS_KEY: {"pins": [stale]}}})
        for new in ({"to": reverse("view_profile"), "query": {}}, {"to": reverse("system_settings"), "query": {"x": "1"}}):
            response = self._post({"pins": [stale, new]}, user=self.reader)
            self.assertEqual(400, response.status_code, new)
            self.assertEqual("Only pages in the navigation can be pinned.", response.json()["error"])
        self.assertEqual([stale], self._stored(self.reader)["pins"])

    def test_duplicate_pins_are_collapsed(self):
        pin = {"to": reverse("open_findings"), "query": {}}
        prefs = self._post({"pins": [pin, pin]}).json()["prefs"]
        self.assertEqual([pin], prefs["pins"])

    def test_preferences_are_per_user(self):
        self._post({"theme": "dark", "rail_collapsed": True}, user=self.admin)
        self.client.force_login(self.reader)
        prefs = self.client.get(self.url).json()["prefs"]
        self.assertEqual("system", prefs["theme"])
        self.assertFalse(prefs["rail_collapsed"])
        self.assertIsNone(self._stored(self.reader))

    def test_get_never_writes(self):
        self.client.force_login(self.reader)
        self.assertEqual(200, self.client.get(self.url).status_code)
        self.assertFalse(UserContactInfo.objects.filter(user=self.reader).exists())

    def test_post_requires_csrf_and_login(self):
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.admin)
        response = csrf_client.post(self.url, data=json.dumps({"theme": "dark"}), content_type="application/json")
        self.assertEqual(403, response.status_code)
        self.assertIsNone(self._stored(self.admin))
        anonymous = Client()
        response = anonymous.post(self.url, data=json.dumps({"theme": "dark"}), content_type="application/json")
        self.assertIn(response.status_code, {302, 403})

    def test_pinned_block_folds_like_a_section(self):
        response = self._post({"collapsed_sections": ["pinned", "act"]})
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(["pinned", "act"], self._stored(self.admin)["collapsed_sections"])
        self.assertEqual(["pinned", "act"], services.get_shell_prefs(self.admin)["collapsed_sections"])
        self.assertEqual(200, self._post({"collapsed_sections": ["act"]}).status_code)
        self.assertEqual(["act"], self._stored(self.admin)["collapsed_sections"])
        self.assertEqual(400, self._post({"collapsed_sections": ["pinned", "pins"]}).status_code)

    def test_stored_garbage_is_ignored_when_reading(self):
        UserContactInfo.objects.update_or_create(user=self.reader, defaults={"user_state_details": {PREFS_KEY: {
            "pins": [{"to": 5}, "x"], "collapsed_sections": ["act", "bogus"], "rail_collapsed": "true", "theme": "neon",
            "whats_new_seen": "<script>", "landing_page": 7}}})
        prefs = services.get_shell_prefs(self.reader)
        self.assertEqual({"pins": [], "collapsed_sections": ["act"], "rail_collapsed": False, "theme": "system",
                          "sidebar_preset": None, "whats_new_seen": None, "landing_page": None}, prefs)


@versioned_fixtures
class ShellPrefsRenderTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def test_preferences_are_server_rendered(self):
        admin = Dojo_User.objects.get(username="admin")
        services.update_shell_prefs(admin, {
            "theme": "dark", "rail_collapsed": True, "collapsed_sections": ["sensei"],
            "pins": [{"to": reverse("all_findings"), "query": {}}],
        })
        self.client.force_login(admin)
        content = self.client.get(reverse("dashboard")).content.decode()
        self.assertIn('class="dd-has-rail dd-rail-collapsed dojo-dark"', content)
        self.assertIn('data-theme-pref="dark"', content)
        self.assertIn('class="dd-nav-section is-collapsed" data-section="sensei"', content)
        pinned_block = content.split("data-dd-pinned-list", 1)[1].split("</ul>", 1)[0]
        self.assertIn(f'href="{reverse("all_findings")}"', pinned_block)
        self.assertIn("Findings &rsaquo; All", pinned_block)

    def test_pinned_block_renders_its_fold_state(self):
        admin = Dojo_User.objects.get(username="admin")
        services.update_shell_prefs(admin, {"pins": [{"to": reverse("all_findings"), "query": {}}]})
        self.client.force_login(admin)

        def pinned_header():
            content = self.client.get(reverse("dashboard")).content.decode()
            return content.split("data-dd-pinned ", 1)[0].rsplit("<div ", 1)[1], content.split("data-dd-pinned ", 1)[1].split("data-dd-pinned-list", 1)[0]

        wrapper, header = pinned_header()
        self.assertIn('class="dd-pinned dd-nav-section"', wrapper)
        self.assertIn('data-section="pinned"', wrapper)
        self.assertIn('aria-expanded="true" aria-controls="dd-section-pinned"', header)
        services.update_shell_prefs(admin, {"collapsed_sections": ["pinned"]})
        wrapper, header = pinned_header()
        self.assertIn('class="dd-pinned dd-nav-section is-collapsed"', wrapper)
        self.assertIn('aria-expanded="false" aria-controls="dd-section-pinned"', header)
        services.update_shell_prefs(admin, {"pins": []})
        wrapper, _header = pinned_header()
        self.assertIn('class="dd-pinned dd-nav-section is-collapsed is-empty"', wrapper)

    def test_default_theme_is_left_to_the_browser(self):
        self.client.force_login(Dojo_User.objects.get(username="admin"))
        content = self.client.get(reverse("dashboard")).content.decode()
        self.assertIn('data-theme-pref="system"', content)
        self.assertNotIn('dojo-dark"', content.split("<head>", 1)[0])


@versioned_fixtures
class ShellLanguageTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.user = Dojo_User.objects.get(username="admin")
        self.client.force_login(self.user)
        self.url = reverse("pro_shell_language")

    def test_language_is_saved_like_the_profile_page(self):
        response = self.client.post(self.url, {"language": "fr", "next": reverse("open_findings")})
        self.assertRedirects(response, reverse("open_findings"), fetch_redirect_response=False)
        self.assertEqual("fr", UserContactInfo.objects.get(user=self.user).language)
        self.assertEqual("fr", response.cookies["django_language"].value)

    def test_unknown_language_is_rejected(self):
        self.assertEqual(400, self.client.post(self.url, {"language": "xx"}).status_code)

    def test_offsite_next_is_not_followed(self):
        response = self.client.post(self.url, {"language": "en", "next": "https://evil.example.com/"})
        self.assertEqual(reverse("home"), response["Location"])

    def test_get_is_not_allowed(self):
        self.assertEqual(405, self.client.get(self.url).status_code)
