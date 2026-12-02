"""What's New panel (PRO-FEATURE-MAP.md P5 5.6; owner answer Q25): bundled release notes, seen state, no fetch."""
import json
import re
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Dojo_User, UserContactInfo
from dojo.pro.shell import services, whats_new
from dojo.pro.shell.constants import PREFS_KEY
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin

PANEL = reverse("pro_shell_whats_new")
PREFS = reverse("pro_shell_prefs")
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)
CONFIG = re.compile(r'<script id="dd-shell-config" type="application/json">(.*?)</script>', re.DOTALL)


def bundle(**overrides):
    data = {"schema": 1, "version": "9.9.9-pro.2", "date": "2026-12-01",
            "entries": [{"area": "Findings", "text": "Plain words.", "nav_key": "findings.active"}]}
    data.update(overrides)
    return data


class BundleFileMixin:

    """Point the loader at a test file: the code reads it exactly as it reads the bundled one."""

    def use_bundle(self, data):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "whats_new.json"
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        patcher = patch.object(whats_new, "BUNDLE_PATH", path)
        patcher.start()
        self.addCleanup(patcher.stop)
        return path


@versioned_fixtures
class WhatsNewTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, BundleFileMixin, DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.reader = Dojo_User.objects.create(username="wn_notes_reader", is_active=True)

    def config(self, client, url=None):
        match = CONFIG.search(client.get(url or reverse("pro_settings_all")).content.decode())
        return json.loads(match[1])

    def test_bundled_release_notes_match_the_schema(self):
        data = json.loads(whats_new.BUNDLE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(whats_new.validate(data), [])
        self.assertEqual(whats_new.current(), data)
        self.assertTrue(data["version"].startswith("3.5.100-pro."))
        self.assertTrue(all("nav_key" in entry for entry in data["entries"]))
        self.assertEqual(len({entry["area"] for entry in data["entries"]}), len(data["entries"]))  # one per area

    def test_schema_rejects_markup_and_malformed_bundles(self):
        entry = {"area": "Findings", "text": "Plain words."}
        bad = {
            "html": bundle(entries=[{**entry, "text": "Click <a href='x'>here</a>"}]),
            "script": bundle(entries=[{**entry, "area": "<script>"}]),
            "markdown link": bundle(entries=[{**entry, "text": "See [docs](https://example.com)."}]),
            "markdown bold": bundle(entries=[{**entry, "text": "The **Merge** node."}]),
            "control": bundle(entries=[{**entry, "text": "a\x07b"}]),
            "padded": bundle(entries=[{**entry, "area": " Findings"}]),
            "long text": bundle(entries=[{**entry, "text": "x" * (whats_new.MAX_TEXT + 1)}]),
            "long area": bundle(entries=[{**entry, "area": "x" * (whats_new.MAX_AREA + 1)}]),
            "extra entry key": bundle(entries=[{**entry, "html": "<b>"}]),
            "missing text": bundle(entries=[{"area": "Findings"}]),
            "unknown nav key": bundle(entries=[{**entry, "nav_key": "nowhere"}]),
            "group nav key": bundle(entries=[{**entry, "nav_key": "operations"}]),
            "no entries": bundle(entries=[]),
            "too many": bundle(entries=[entry] * (whats_new.MAX_ENTRIES + 1)),
            "version": bundle(version="latest"),
            "date": bundle(date="19/11/2026"),
            "schema": bundle(schema=2),
            "extra key": {**bundle(), "url": "https://example.com/notes.json"},
            "not an object": [],
        }
        for name, data in bad.items():
            with self.subTest(name):
                self.assertNotEqual(whats_new.validate(data), [])
        self.assertEqual(whats_new.validate(bundle(entries=[{**entry, "text": "CVSS < 4 & 'a' \"b\""}])), [])
        # An invalid file is never shown: the menu item and the panel content go away, nothing raises.
        self.use_bundle(bundle(entries=[{**entry, "text": "<img src=x onerror=alert(1)>"}]))
        with self.assertLogs("dojo.pro.shell.whats_new", "ERROR"):
            self.assertIsNone(whats_new.current())
        self.client.force_login(self.admin)
        self.assertNotIn("whatsNew", self.config(self.client))
        response = self.client.get(PANEL)
        self.assertContains(response, "No release notes are bundled with this version.")
        self.assertNotContains(response, "onerror")
        self.use_bundle("{not json")
        with self.assertLogs("dojo.pro.shell.whats_new", "ERROR"):
            self.assertIsNone(whats_new.current())

    def test_panel_renders_entries_as_escaped_text(self):
        self.use_bundle(bundle(entries=[
            {"area": "Q&A", "text": "CVSS < 4 & 'quoted' \"double\"", "nav_key": "operations.audit_logs"},
            {"area": "Findings", "text": "Plain words.", "nav_key": "findings.all"},
            {"area": "Other", "text": "No page."},
        ]))
        self.client.force_login(self.admin)
        response = self.client.get(PANEL)
        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertIn("CVSS &lt; 4 &amp; &#x27;quoted&#x27; &quot;double&quot;", content)
        self.assertIn(">Q&amp;A<", content)
        self.assertIn("Version 9.9.9-pro.2", content)
        self.assertIn('datetime="2026-12-01"', content)
        self.assertIn("Showing the release notes bundled with this version.", content)
        self.assertEqual(content.count('class="dd-whats-new__open"'), 2)
        self.assertIn(f'href="{reverse("pro_audit_log")}"', content)
        # "Open" links only to pages in the viewer's own navigation: the audit log is for admins.
        reader = Client()
        reader.force_login(self.reader)
        content = reader.get(PANEL).content.decode()
        self.assertNotIn(reverse("pro_audit_log"), content)
        self.assertEqual(content.count('class="dd-whats-new__open"'), 1)
        self.assertIn("CVSS &lt; 4", content)
        self.assertEqual(Client().get(PANEL).status_code, 302)  # signed out: to the login page

    def test_seen_state_is_stored_in_shell_prefs(self):
        version = whats_new.current()["version"]
        self.client.force_login(self.reader)
        self.assertTrue(self.config(self.client)["whatsNew"]["unseen"])
        self.client.get(PANEL)  # reading the notes does not mark them seen
        self.assertTrue(self.config(self.client)["whatsNew"]["unseen"])
        for value in ("9.9.9", "<script>", None, 3, version + " "):
            with self.subTest(value=value):
                response = self.client.post(PREFS, json.dumps({"whats_new_seen": value}), content_type="application/json")
                self.assertEqual(response.status_code, 400)
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.reader)
        response = csrf_client.post(PREFS, json.dumps({"whats_new_seen": version}), content_type="application/json")
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(services.get_shell_prefs(self.reader)["whats_new_seen"])
        response = self.client.post(PREFS, json.dumps({"whats_new_seen": version}), content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["prefs"]["whats_new_seen"], version)
        state = UserContactInfo.objects.get(user=self.reader).user_state_details
        self.assertEqual(state[PREFS_KEY]["whats_new_seen"], version)
        config = self.config(self.client)["whatsNew"]
        self.assertFalse(config["unseen"])
        self.assertEqual(config["version"], version)
        # Another user still has it unread.
        self.client.force_login(self.admin)
        self.assertTrue(self.config(self.client)["whatsNew"]["unseen"])
        # A new release is unread again; a tab from before the upgrade may echo the stored value back.
        self.use_bundle(bundle())
        self.client.force_login(self.reader)
        self.assertTrue(self.config(self.client)["whatsNew"]["unseen"])
        response = self.client.post(PREFS, json.dumps({"whats_new_seen": version}), content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["prefs"]["whats_new_seen"], version)

    def test_unseen_badge_is_bounded(self):
        self.client.force_login(self.reader)
        entries = [{"area": f"Area {i}", "text": "Plain words."} for i in range(whats_new.MAX_ENTRIES)]
        for count, badge in ((1, "1"), (9, "9"), (10, "9+"), (whats_new.MAX_ENTRIES, "9+")):
            self.use_bundle(bundle(entries=entries[:count]))
            with self.subTest(count=count):
                config = self.config(self.client)["whatsNew"]
                self.assertEqual(config["badge"], badge)
                self.assertEqual((config["url"], config["version"], config["unseen"]), (PANEL, "9.9.9-pro.2", True))

    def test_nothing_is_fetched_and_get_writes_nothing(self):
        self.client.force_login(self.admin)
        self.client.get(PANEL)
        refuse = AssertionError("What's New must not reach the network")
        with patch("requests.sessions.Session.request", side_effect=refuse), \
             patch("urllib.request.urlopen", side_effect=refuse), \
             patch("http.client.HTTPConnection.request", side_effect=refuse), \
             CaptureQueriesContext(connection) as ctx:
            panel = self.client.get(PANEL)
            page = self.client.get(reverse("pro_settings_all"))
        self.assertEqual((panel.status_code, page.status_code), (200, 200))
        self.assertEqual([q["sql"][:120] for q in ctx.captured_queries if WRITES.search(q["sql"])], [])
        self.assertEqual(self.client.post(PANEL).status_code, 405)
