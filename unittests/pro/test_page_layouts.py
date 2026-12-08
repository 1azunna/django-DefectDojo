"""
Customizable page layouts (P5 5.5 part 2): the store behind the "Page Layout" button on object pages (Finding first).

A layout arranges the cards a page already renders (order, width, height, hidden) and keeps Pro's ``widgets`` /
``layout`` JSON shape, checked against the page's card registry. Personal layouts are their owner's; shared ones are
published by superusers and holders of the configuration permission, and anyone may use them. The page's server
rendering never changes: a layout carries card keys and positions only, so it cannot show what the OSS view did not
authorize. Defaults follow P5 5.1: own choice unless restricted > Default Profile > instance > built-in.
"""
import json
import re
from pathlib import Path

from django.contrib.auth.models import Permission
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Dojo_User
from dojo.pro.shell import defaults, page_layouts
from dojo.pro.shell.constants import (
    MAX_PAGE_LAYOUT_BODY,
    MAX_PAGE_LAYOUTS_PER_PAGE,
    PAGE_LAYOUT_PAGES,
    UI_DEFAULTS_CACHE_KEY,
)
from dojo.pro.shell.models import DefaultProfile, PageLayout, PageLayoutDefault, UiDefaults
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

# pghistory prefixes each audited write with "SELECT set_config(...);", so match after a semicolon too.
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
CARDS = list(PAGE_LAYOUT_PAGES["finding"]["cards"])
CARD_ATTR = re.compile(r'data-pro-card="([a-z_]+)"')
TEMPLATES = Path(__file__).resolve().parents[2] / "dojo" / "templates"
# The Pro cards the finding page renders through Pro template tags carry their attribute in their own templates.
PRO_CARD_TEMPLATES = ("pro/prioritization/_finding_risk_panel.html", "pro/explorer/_finding_root_causes.html",
                      "pro/workflow/_finding_policy_card.html", "pro/custom_fields/_record_card.html")


def fresh(user):
    return Dojo_User.objects.get(pk=user.pk)


def widget(card, *, widget_id=None, title=None):
    return {"id": widget_id or f"card-{card}", "type": "card", "config": {"card": card}, "title": title, "icon": None}


def position(x=0, y=0, w=12, h=2):
    return {"x": x, "y": y, "w": w, "h": h, "min_w": 1, "min_h": 1, "max_w": 12, "max_h": 24}


def content(*cards, hidden=()):
    """Cards one under the other, full width; every other registry card hidden unless ``hidden`` is given."""
    hidden = list(hidden) if hidden != () else [c for c in CARDS if c not in cards]
    return {"widgets": [widget(c) for c in cards], "layout": {f"card-{c}": position(y=2 * i) for i, c in enumerate(cards)},
            "hidden": hidden}


class PageLayoutsTest(SeededBehaviourSettingsMixin, PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding_a = cls.make_finding(cls.test_a, title="PL reader finding")
        cls.publisher = Dojo_User.objects.create(username="pl-publisher")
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

    def _create(self, user, name="Mine", *, shared=False, start="default"):
        return page_layouts.create_layout(fresh(user), "finding", name=name, start=start, shared=shared)

    def _restrict(self, *, on=True):
        UiDefaults.objects.update_or_create(pk=1, defaults={"restrict_layout_customization": on})
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def _resolved(self, user):
        layout, source = page_layouts.resolve_default(fresh(user), "finding")
        return (layout.pk if layout else None), source

    def _page_config(self, client):
        response = client.get(reverse("view_finding", args=[self.finding_a.id]))
        self.assertEqual(200, response.status_code)
        match = re.search(r'<script id="pro-pl-config-finding" type="application/json">(.*?)</script>',
                          response.content.decode(), re.DOTALL)
        self.assertIsNotNone(match, "the page layout config is rendered on the finding page")
        return response, json.loads(match.group(1))

    # --- the store ---------------------------------------------------------------------------

    def test_crud_own_layouts(self):
        client = self._client(self.reader)
        url = reverse("pro_page_layouts", args=["finding"])
        response = self._post(client, url, {"name": "  My   Finding Layout ", "start": "default"})
        self.assertEqual(201, response.status_code, response.content)
        item = response.json()
        self.assertEqual("My Finding Layout", item["name"])
        self.assertFalse(item["shared"])
        # Copy of Default: every card of the page, in the page's order, full width, nothing hidden.
        self.assertEqual(CARDS, [w["config"]["card"] for w in item["widgets"]])
        self.assertEqual([], item["hidden"])
        self.assertEqual({12}, {p["w"] for p in item["layout"].values()})

        blank = self._post(client, url, {"name": "Empty", "start": "blank"}).json()
        self.assertEqual([], blank["widgets"])
        self.assertEqual(CARDS, blank["hidden"])

        detail = reverse("pro_page_layout", args=["finding", item["id"]])
        body = content("notes", "description", hidden=[c for c in CARDS if c not in {"notes", "description"}])
        body["widgets"][0]["title"] = "  Team   notes "
        body["layout"]["card-description"] = position(x=6, y=0, w=6, h=3)
        body["layout"]["card-notes"] = position(x=0, y=0, w=6, h=4)
        response = self._post(client, detail, body)
        self.assertEqual(200, response.status_code, response.content)
        stored = PageLayout.objects.get(pk=item["id"])
        self.assertEqual(["notes", "description"], [w["config"]["card"] for w in stored.widgets])
        self.assertEqual("Team notes", stored.widgets[0]["title"])
        self.assertEqual({"x": 6, "y": 0, "w": 6, "h": 3}, {k: stored.layout["card-description"][k] for k in "xywh"})
        self.assertEqual(sorted(set(CARDS) - {"notes", "description"}), sorted(stored.hidden))

        self.assertEqual(200, self._post(client, detail, {"name": "Renamed"}).status_code)
        self.assertEqual("Renamed", PageLayout.objects.get(pk=item["id"]).name)
        clone = self._post(client, reverse("pro_page_layout_clone", args=["finding", item["id"]]), {"name": "Copy"})
        self.assertEqual(201, clone.status_code, clone.content)
        copied = PageLayout.objects.get(pk=clone.json()["id"])
        self.assertEqual((self.reader.pk, False), (copied.owner_id, copied.shared))
        self.assertEqual(stored.widgets, copied.widgets)
        self.assertEqual(stored.hidden, copied.hidden)
        # Names are unique per owner and page.
        self.assertEqual(400, self._post(client, url, {"name": "Copy"}).status_code)

        listing = client.get(url).json()
        self.assertEqual(["Copy", "Empty", "Renamed"], [entry["name"] for entry in listing["mine"]])
        self.assertEqual(200, self._post(client, detail, {"op": "delete"}).status_code)
        self.assertFalse(PageLayout.objects.filter(pk=item["id"]).exists())

    def test_content_validation(self):
        layout = self._create(self.reader)
        client = self._client(self.reader)
        detail = reverse("pro_page_layout", args=["finding", layout.pk])
        good = content("notes")
        bad = {
            "unknown card": {**good, "widgets": [widget("ai_verdict")], "layout": {"card-ai_verdict": position()}},
            "unknown widget key": {**good, "widgets": [{**widget("notes"), "html": "<b>x</b>"}]},
            "unknown widget type": {**good, "widgets": [{**widget("notes"), "type": "field"}]},
            "config beyond the card": {**good, "widgets": [{**widget("notes"), "config": {"card": "notes", "x": 1}}]},
            "icon": {**good, "widgets": [{**widget("notes"), "icon": "fa-solid fa-skull"}]},
            "card twice": {**good, "widgets": [widget("notes"), widget("notes", widget_id="w2")],
                           "layout": {"card-notes": position(), "w2": position(y=2)}},
            "missing position": {**good, "layout": {}},
            "position for no widget": {**good, "layout": {**good["layout"], "ghost": position()}},
            "unknown position key": {**good, "layout": {"card-notes": {**position(), "z": 1}}},
            "too wide": {**good, "layout": {"card-notes": position(x=6, w=8)}},
            "not a number": {**good, "layout": {"card-notes": {**position(), "h": "2"}}},
            "too tall": {**good, "layout": {"card-notes": position(h=99)}},
            "unknown hidden card": {**good, "hidden": [*good["hidden"], "ai_verdict"]},
            "shown and hidden": {**good, "hidden": [*good["hidden"], "notes"]},
            "bad widget id": {**good, "widgets": [widget("notes", widget_id="<x>")], "layout": {"<x>": position()}},
            "partial content": {"widgets": good["widgets"]},
        }
        for label, body in bad.items():
            with self.subTest(label):
                response = self._post(client, detail, body)
                self.assertEqual(400, response.status_code, response.content)
        layout.refresh_from_db()
        self.assertEqual(page_layouts.copy_of_default("finding")["widgets"], layout.widgets)
        self.assertEqual(200, self._post(client, detail, good).status_code)
        self.assertEqual(400, self._post(client, reverse("pro_page_layouts", args=["finding"]),
                                         {"name": "x", "start": "everything"}).status_code)

    def test_read_drops_unknown_cards_and_appends_new_ones(self):
        layout = self._create(self.reader, start="blank")
        # A stored layout from before a card was removed from, and another added to, the page.
        PageLayout.objects.filter(pk=layout.pk).update(
            widgets=[widget("retired_card"), widget("notes", title="Notes first"), widget("description")],
            layout={"card-retired_card": position(), "card-notes": position(y=0), "card-description": "junk"},
            hidden=["impact", "retired_too"])
        layout.refresh_from_db()
        shown = page_layouts.content_for("finding", layout)
        cards = [w["config"]["card"] for w in shown["widgets"]]
        self.assertNotIn("retired_card", cards)
        self.assertEqual(["notes", "description"], cards[:2])
        self.assertEqual("Notes first", shown["widgets"][0]["title"])
        self.assertEqual(["impact"], shown["hidden"])
        # Every registry card the layout neither shows nor hides is appended, so new cards never disappear.
        self.assertEqual(set(CARDS) - {"impact"}, set(cards))
        self.assertEqual(set(cards), {w["config"]["card"] for w in shown["widgets"]})
        self.assertEqual({w["id"] for w in shown["widgets"]}, set(shown["layout"]))
        self.assertTrue(all(isinstance(p, dict) and p["w"] >= 1 for p in shown["layout"].values()))

    def test_size_and_count_caps(self):
        client = self._client(self.reader)
        url = reverse("pro_page_layouts", args=["finding"])
        response = client.post(url, data=json.dumps({"name": "x" * (MAX_PAGE_LAYOUT_BODY + 10)}),
                               content_type="application/json")
        self.assertEqual(413, response.status_code)
        for n in range(MAX_PAGE_LAYOUTS_PER_PAGE):
            self._create(self.reader, name=f"L{n}")
        self.assertEqual(400, self._post(client, url, {"name": "One too many"}).status_code)
        self.assertEqual(MAX_PAGE_LAYOUTS_PER_PAGE, PageLayout.objects.filter(owner=self.reader).count())

    def test_unknown_page_rejected(self):
        client = self._client(self.reader)
        self.assertEqual(404, client.get(reverse("pro_page_layouts", args=["dashboard"])).status_code)
        self.assertEqual(404, self._post(client, reverse("pro_page_layouts", args=["product_list"]), {"name": "x"})
                         .status_code)
        with self.assertRaises(page_layouts.PageLayoutError):
            page_layouts.create_layout(fresh(self.reader), "product_list", name="x")

    # --- who may use and change a layout -----------------------------------------------------

    def test_others_personal_layouts_answer_404(self):
        private = self._create(self.admin, name="Admin private")
        client = self._client(self.reader)
        for url, body in ((reverse("pro_page_layout", args=["finding", private.pk]), {"name": "x"}),
                          (reverse("pro_page_layout", args=["finding", private.pk]), {"op": "delete"}),
                          (reverse("pro_page_layout_clone", args=["finding", private.pk]), {"name": "Mine now"})):
            with self.subTest(url=url, body=body):
                self.assertEqual(404, self._post(client, url, body).status_code)
        self.assertEqual(404, self._post(client, reverse("pro_page_layout_default", args=["finding"]),
                                         {"layout": private.pk}).status_code)
        self.assertEqual(["Admin private"], list(PageLayout.objects.values_list("name", flat=True)))
        self.assertFalse(PageLayoutDefault.objects.exists())
        self.assertNotIn(private.pk, [entry["id"] for entry in client.get(
            reverse("pro_page_layouts", args=["finding"])).json()["shared"]])
        _response, config = self._page_config(client)
        self.assertNotIn(str(private.pk), config["layouts"])

    def test_shared_layouts_usable_read_only(self):
        shared = self._create(self.admin, name="Team layout", shared=True)
        client = self._client(self.reader)
        listing = client.get(reverse("pro_page_layouts", args=["finding"])).json()
        self.assertEqual([shared.pk], [entry["id"] for entry in listing["shared"]])
        self.assertFalse(listing["shared"][0]["can_manage"])
        detail = reverse("pro_page_layout", args=["finding", shared.pk])
        self.assertEqual(403, self._post(client, detail, {"name": "Hijacked"}).status_code)
        self.assertEqual(403, self._post(client, detail, content("notes")).status_code)
        self.assertEqual(403, self._post(client, detail, {"op": "delete"}).status_code)
        # The reader may use it: choose it as their default, or clone a personal copy.
        self.assertEqual(200, self._post(client, reverse("pro_page_layout_default", args=["finding"]),
                                         {"layout": shared.pk}).status_code)
        clone = self._post(client, reverse("pro_page_layout_clone", args=["finding", shared.pk]), {"name": "Mine"})
        self.assertEqual(201, clone.status_code, clone.content)
        shared.refresh_from_db()
        self.assertEqual(("Team layout", True), (shared.name, shared.shared))

    def test_publish_shared_requires_permission(self):
        url = reverse("pro_page_layouts", args=["finding"])
        reader = self._client(self.reader)
        self.assertEqual(403, self._post(reader, url, {"name": "Shared", "shared": True}).status_code)
        own = self._create(self.reader)
        self.assertEqual(403, self._post(reader, reverse("pro_page_layout", args=["finding", own.pk]),
                                         {"shared": True}).status_code)
        self.assertFalse(PageLayout.objects.filter(shared=True).exists())
        publisher = self._client(self.publisher)
        response = self._post(publisher, url, {"name": "Published", "shared": True})
        self.assertEqual(201, response.status_code, response.content)
        self.assertTrue(PageLayout.objects.get(pk=response.json()["id"]).shared)
        self.assertEqual(400, self._post(publisher, url, {"name": "Odd", "shared": "yes"}).status_code)

    def test_csrf_required(self):
        strict = self._client(self.reader, enforce_csrf_checks=True)
        layout = self._create(self.reader, name="Keep")
        for url, body in ((reverse("pro_page_layouts", args=["finding"]), {"name": "x"}),
                          (reverse("pro_page_layout", args=["finding", layout.pk]), {"op": "delete"}),
                          (reverse("pro_page_layout_clone", args=["finding", layout.pk]), {"name": "y"}),
                          (reverse("pro_page_layout_default", args=["finding"]), {"layout": layout.pk})):
            with self.subTest(url=url):
                self.assertEqual(403, self._post(strict, url, body).status_code)
        self.assertEqual(["Keep"], list(PageLayout.objects.values_list("name", flat=True)))
        self.assertFalse(PageLayoutDefault.objects.exists())

    def test_get_does_not_write(self):
        shared = self._create(self.admin, name="Shared", shared=True)
        PageLayoutDefault.objects.create(page_key="finding", layout=shared)
        client = self._client(self.reader)
        for target in (reverse("pro_page_layouts", args=["finding"]),
                       reverse("view_finding", args=[self.finding_a.id])):
            with CaptureQueriesContext(connection) as ctx:
                response = client.get(target)
            with self.subTest(target=target):
                self.assertEqual(200, response.status_code)
                self.assertEqual([], [q["sql"][:120] for q in ctx.captured_queries
                                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]])
        for name in ("pro_page_layout", "pro_page_layout_clone"):
            self.assertEqual(405, client.get(reverse(name, args=["finding", shared.pk])).status_code)

    def test_restricted_user_cannot_write(self):
        own = self._create(self.reader, name="Own")
        shared = self._create(self.admin, name="Shared", shared=True)
        self._restrict()
        client = self._client(self.reader)
        url = reverse("pro_page_layouts", args=["finding"])
        self.assertEqual(403, self._post(client, url, {"name": "New"}).status_code)
        self.assertEqual(404, self._post(client, reverse("pro_page_layout_clone", args=["finding", own.pk]),
                                         {"name": "Clone"}).status_code)  # their own is not usable while restricted
        self.assertEqual(403, self._post(client, reverse("pro_page_layout_clone", args=["finding", shared.pk]),
                                         {"name": "Clone"}).status_code)
        self.assertEqual(403, self._post(client, reverse("pro_page_layout", args=["finding", own.pk]),
                                         {"name": "Renamed"}).status_code)
        self.assertEqual(403, self._post(client, reverse("pro_page_layout", args=["finding", own.pk]),
                                         {"op": "delete"}).status_code)
        self.assertEqual(403, self._post(client, reverse("pro_page_layout_default", args=["finding"]),
                                         {"layout": shared.pk}).status_code)
        listing = client.get(url).json()
        self.assertTrue(listing["restricted"])
        self.assertEqual([], listing["mine"])
        self.assertEqual([shared.pk], [entry["id"] for entry in listing["shared"]])
        _response, config = self._page_config(client)
        self.assertEqual({str(shared.pk)}, set(config["layouts"]))
        self.assertTrue(config["restricted"])
        own.refresh_from_db()
        self.assertEqual("Own", own.name)  # kept for when the restriction is lifted
        self.assertEqual(1, PageLayout.objects.filter(owner=self.reader).count())
        # Superusers are never restricted.
        self.assertEqual(201, self._post(self._client(self.admin), url, {"name": "Admin"}).status_code)
        self._restrict(on=False)
        self.assertEqual([own.pk], [entry["id"] for entry in client.get(url).json()["mine"]])

    # --- defaults (P5 5.1) ------------------------------------------------------------------

    def test_default_resolution_order(self):
        instance_layout = self._create(self.admin, name="Instance", shared=True)
        profile_layout = self._create(self.admin, name="Profile", shared=True)
        own_layout = self._create(self.reader, name="Own")
        self.assertEqual((None, "built_in"), self._resolved(self.reader))

        defaults.update_instance(fresh(self.admin), restrict=False, landing_page="", sidebar_preset="",
                                 dashboard="", page_layouts={"finding": str(instance_layout.pk)})
        self.assertEqual((instance_layout.pk, "instance"), self._resolved(self.reader))

        profile = defaults.create_profile(fresh(self.admin), {
            "name": "Readers", "users": [self.reader.username], "page_layouts": {"finding": str(profile_layout.pk)}})
        self.assertEqual((profile_layout.pk, "profile"), self._resolved(self.reader))

        client = self._client(self.reader)
        response = self._post(client, reverse("pro_page_layout_default", args=["finding"]), {"layout": own_layout.pk})
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({"id": own_layout.pk, "source": "user"}, response.json()["default"])
        self.assertEqual((own_layout.pk, "user"), self._resolved(self.reader))
        _response, config = self._page_config(client)
        self.assertEqual(own_layout.pk, config["defaultId"])

        # Restricted by the profile: the own choice is skipped, the profile's default applies.
        DefaultProfile.objects.filter(pk=profile.pk).update(layout_customization="restricted")
        self.assertEqual((profile_layout.pk, "profile"), self._resolved(self.reader))
        # A profile or instance default whose layout stops being shared no longer applies.
        PageLayout.objects.filter(pk=profile_layout.pk).update(shared=False)
        self.assertEqual((instance_layout.pk, "instance"), self._resolved(self.reader))
        PageLayout.objects.filter(pk=instance_layout.pk).update(shared=False)
        self.assertEqual((None, "built_in"), self._resolved(self.reader))
        # Clearing the own choice.
        DefaultProfile.objects.filter(pk=profile.pk).update(layout_customization="inherit")
        self.assertEqual(200, self._post(client, reverse("pro_page_layout_default", args=["finding"]),
                                         {"layout": None}).status_code)
        self.assertFalse(PageLayoutDefault.objects.filter(user=self.reader).exists())

    def test_unshared_layout_is_no_instance_or_profile_default_even_for_its_author(self):
        layout = self._create(self.admin, name="Was shared", shared=True)
        defaults.update_instance(fresh(self.admin), restrict=False, landing_page="", sidebar_preset="",
                                 dashboard="", page_layouts={"finding": str(layout.pk)})
        defaults.create_profile(fresh(self.admin), {"name": "Admins", "users": [self.admin.username],
                                                    "page_layouts": {"finding": str(layout.pk)}})
        self.assertEqual((layout.pk, "profile"), self._resolved(self.admin))
        PageLayout.objects.filter(pk=layout.pk).update(shared=False)
        # The author has no personal default: the now-private layout is not served as their profile/instance default.
        self.assertEqual((None, "built_in"), self._resolved(self.admin))
        page_layouts.set_user_default(fresh(self.admin), "finding", layout.pk)
        self.assertEqual((layout.pk, "user"), self._resolved(self.admin))

    def test_instance_and_profile_defaults_take_shared_layouts_only(self):
        personal = self._create(self.admin, name="Personal")
        shared = self._create(self.admin, name="Shared", shared=True)
        admin = self._client(self.admin)
        url = reverse("pro_layout_defaults")
        self.assertEqual(400, admin.post(url, {"form": "instance", "page_layout__finding": str(personal.pk)})
                         .status_code)
        self.assertFalse(PageLayoutDefault.objects.exists())
        self.assertEqual(302, admin.post(url, {"form": "instance", "page_layout__finding": str(shared.pk)})
                         .status_code)
        self.assertEqual({"finding": shared.pk}, page_layouts.scope_defaults())
        response = admin.post(reverse("pro_default_profile_create"), {
            "name": "P", "users": self.reader.username, "page_layout__finding": str(personal.pk)})
        self.assertEqual(400, response.status_code)
        self.assertFalse(DefaultProfile.objects.exists())
        response = admin.post(reverse("pro_default_profile_create"), {
            "name": "P", "users": self.reader.username, "page_layout__finding": str(shared.pk)})
        self.assertEqual(302, response.status_code)
        profile = DefaultProfile.objects.get()
        self.assertEqual({"finding": shared.pk}, page_layouts.scope_defaults(profile))
        # Saving the profile with the Finding row removed (nothing posted) clears its page default.
        admin.post(reverse("pro_default_profile", args=[profile.pk]), {"name": "P", "users": self.reader.username})
        self.assertEqual({}, page_layouts.scope_defaults(profile))
        # A reader may not set instance defaults at all.
        reader = self._client(self.reader)
        self.assertEqual(403, reader.post(url, {"form": "instance", "page_layout__finding": ""}).status_code)
        self.assertEqual({"finding": shared.pk}, page_layouts.scope_defaults())
        admin.post(url, {"form": "instance", "page_layout__finding": ""})
        self.assertEqual({}, page_layouts.scope_defaults())

    def test_instance_default_from_layout_menu_is_superuser_only(self):
        personal = self._create(self.admin, name="Personal")
        shared = self._create(self.admin, name="Shared", shared=True)
        url = reverse("pro_page_layout_instance_default", args=["finding"])
        self.assertEqual(403, self._post(self._client(self.publisher), url, {"layout": shared.pk}).status_code)
        self.assertEqual({}, page_layouts.scope_defaults())
        admin = self._client(self.admin)
        self.assertEqual(400, self._post(admin, url, {"layout": personal.pk}).status_code)
        response = self._post(admin, url, {"layout": shared.pk})
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(shared.pk, response.json()["instance_default"])
        self.assertEqual((shared.pk, "instance"), self._resolved(self.reader))
        self.assertEqual(200, self._post(admin, url, {"layout": None}).status_code)
        self.assertEqual({}, page_layouts.scope_defaults())

    def test_defaults_page_offers_page_layouts(self):
        shared = self._create(self.admin, name="Team layout", shared=True)
        admin = self._client(self.admin)
        page = admin.get(reverse("pro_layout_defaults") + "?tab=instance").content.decode()
        self.assertNotIn('data-ld-unavailable="page_layouts"', page)
        self.assertIn('name="page_layout__finding"', page)
        self.assertIn(f'<option value="{shared.pk}">Team layout</option>', page)
        for key, _label in page_layouts.later_pages():
            self.assertIn(f'data-ld-pl-later="{key}"', page)
        form = admin.get(reverse("pro_default_profile_create")).content.decode()
        self.assertIn("data-ld-pl-profile", form)
        self.assertIn('name="page_layout__finding"', form)
        mine = self._client(self.reader).get(reverse("pro_layout_defaults") + "?tab=mine").content.decode()
        self.assertIn("data-ld-my-page-layouts", mine)

    # --- the finding page ---------------------------------------------------------------------

    def test_registry_matches_the_finding_page_cards(self):
        page = (TEMPLATES / "dojo" / "view_finding.html").read_text()
        oss_keys = CARD_ATTR.findall(page)
        self.assertEqual(len(oss_keys), len(set(oss_keys)), "each card is marked once")
        pro_keys = [key for name in PRO_CARD_TEMPLATES for key in CARD_ATTR.findall((TEMPLATES / name).read_text())]
        self.assertEqual(sorted(CARDS), sorted([*oss_keys, *pro_keys]))
        self.assertIn('{% pro_page_layout "finding" %}', page)

    def test_layout_never_changes_what_the_page_renders(self):
        client = self._client(self.reader)
        response, config = self._page_config(client)
        built_in = sorted(CARD_ATTR.findall(response.content.decode()))
        self.assertIsNone(config["defaultId"])
        # A shared blank layout (every card hidden) as the instance default: the server still renders every card the
        # OSS view authorized; hiding happens in the browser and a layout carries card keys and positions only.
        blank = self._create(self.admin, name="Blank", shared=True, start="blank")
        PageLayoutDefault.objects.create(page_key="finding", layout=blank)
        response, config = self._page_config(client)
        self.assertEqual(built_in, sorted(CARD_ATTR.findall(response.content.decode())))
        self.assertEqual(blank.pk, config["defaultId"])
        entry = config["layouts"][str(blank.pk)]
        self.assertEqual(set(CARDS), set(entry["hidden"]))
        self.assertEqual({"name", "shared", "mine", "can_manage", "widgets", "layout", "hidden"}, set(entry))
        self.assertEqual(set(CARDS), set(config["cards"]))
        self.assertEqual("pageLayout:finding", config["storageKey"])
