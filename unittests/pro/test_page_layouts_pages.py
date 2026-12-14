"""
Customizable page layouts on the other five object pages (P5 5.5 part 3): Organization, Asset, Engagement, Test and
Risk Acceptance, on the engine the Finding page uses (unittests.pro.test_page_layouts).

Each page's template marks its top-level cards with ``data-pro-card`` and renders the "Page Layout" button once; the
registry and the templates must agree both ways. A layout is per page: it is checked against that page's registry
and only offered on that page. The server renders each page exactly as before whatever layout is active.
"""
import json
import re
from pathlib import Path

from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Dojo_User, Risk_Acceptance
from dojo.pro.shell import page_layouts
from dojo.pro.shell.constants import PAGE_LAYOUT_PAGES, UI_DEFAULTS_CACHE_KEY
from dojo.pro.shell.models import DefaultProfile, PageLayout, PageLayoutDefault
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
CARD_ATTR = re.compile(r'data-pro-card="([a-z_]+)"')
TEMPLATES = Path(__file__).resolve().parents[2] / "dojo" / "templates"
CUSTOM_FIELDS_CARD = "pro/custom_fields/_record_card.html"
REGULATORY_PROFILE_CARD = "pro/compliance/_regulatory_profile_card.html"
EXPOSURE_CARD = "pro/prioritization/_asset_exposure_card.html"  # rendered by record_custom_fields on asset pages
# Per page: its OSS template, and the Pro card templates its Pro template tags render (they carry their own attribute).
PAGES = {
    "organization": ("dojo/view_product_type.html", ()),
    "asset": ("dojo/view_product_details.html", (CUSTOM_FIELDS_CARD, EXPOSURE_CARD, REGULATORY_PROFILE_CARD)),
    "engagement": ("dojo/view_eng.html", (CUSTOM_FIELDS_CARD,)),
    "test": ("dojo/view_test.html", ()),
    "risk_acceptance": ("dojo/view_risk_acceptance.html", ()),
}


def fresh(user):
    return Dojo_User.objects.get(pk=user.pk)


class PageLayoutPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.engagement_a = cls.test_a.engagement
        cls.finding_a = cls.make_finding(cls.test_a, title="PM finding")
        cls.acceptance = Risk_Acceptance.objects.create(name="PM acceptance", owner=cls.admin)
        cls.acceptance.accepted_findings.add(cls.finding_a)
        cls.engagement_a.risk_acceptance.add(cls.acceptance)

    def setUp(self):
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def tearDown(self):
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def _client(self, user):
        client = Client()
        client.force_login(user)
        return client

    def _post(self, client, url, body):
        return client.post(url, data=json.dumps(body), content_type="application/json")

    def _url(self, page):
        return {
            "organization": reverse("view_product_type", args=[self.prod_type.id]),
            "asset": reverse("view_product", args=[self.asset_a.id]),
            "engagement": reverse("view_engagement", args=[self.engagement_a.id]),
            "test": reverse("view_test", args=[self.test_a.id]),
            "risk_acceptance": reverse("view_risk_acceptance", args=[self.engagement_a.id, self.acceptance.id]),
        }[page]

    def _page_config(self, client, page):
        response = client.get(self._url(page))
        self.assertEqual(200, response.status_code)
        html = response.content.decode()
        found = re.findall(rf'<script id="pro-pl-config-{page}" type="application/json">(.*?)</script>', html, re.DOTALL)
        self.assertEqual(1, len(found), f"the {page} page renders one page layout config")
        return html, json.loads(found[0])

    def test_registry_matches_each_page_cards(self):
        self.assertEqual({"organization", "asset", "engagement", "test", "finding", "risk_acceptance"},
                         set(PAGE_LAYOUT_PAGES))
        self.assertEqual((), page_layouts.later_pages())
        for page, (template, pro_templates) in PAGES.items():
            with self.subTest(page=page):
                source = (TEMPLATES / template).read_text()
                oss_keys = CARD_ATTR.findall(source)
                self.assertEqual(len(oss_keys), len(set(oss_keys)), "each card is marked once")
                pro_keys = [key for name in pro_templates for key in CARD_ATTR.findall((TEMPLATES / name).read_text())]
                self.assertEqual(sorted(PAGE_LAYOUT_PAGES[page]["cards"]), sorted([*oss_keys, *pro_keys]))
                self.assertEqual(1, source.count(f'{{% pro_page_layout "{page}" %}}'))

    def test_each_page_renders_unchanged_whatever_the_layout(self):
        client = self._client(self.admin)
        for page in PAGES:
            with self.subTest(page=page):
                html, config = self._page_config(client, page)
                built_in = sorted(CARD_ATTR.findall(html))
                self.assertTrue(built_in, "the page renders its cards")
                self.assertTrue(set(built_in) <= set(PAGE_LAYOUT_PAGES[page]["cards"]))
                self.assertIsNone(config["defaultId"])
                self.assertEqual(f"pageLayout:{page}", config["storageKey"])
                self.assertEqual(set(PAGE_LAYOUT_PAGES[page]["cards"]), set(config["cards"]))
                # A shared blank layout (every card hidden) as the instance default: the server renders the same
                # cards; the layout carries card keys and positions only.
                blank = page_layouts.create_layout(fresh(self.admin), page, name="Blank", start="blank", shared=True)
                PageLayoutDefault.objects.create(page_key=page, layout=blank)
                with CaptureQueriesContext(connection) as ctx:
                    html, config = self._page_config(client, page)
                self.assertEqual([], [q["sql"][:120] for q in ctx.captured_queries
                                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]])
                self.assertEqual(built_in, sorted(CARD_ATTR.findall(html)))
                self.assertEqual(blank.pk, config["defaultId"])
                self.assertEqual(set(PAGE_LAYOUT_PAGES[page]["cards"]), set(config["layouts"][str(blank.pk)]["hidden"]))

    def test_layouts_belong_to_one_page(self):
        client = self._client(self.reader)
        response = self._post(client, reverse("pro_page_layouts", args=["asset"]), {"name": "Mine", "start": "default"})
        self.assertEqual(201, response.status_code, response.content)
        item = response.json()
        # Copy of Default: the Asset page's cards in its order.
        self.assertEqual(list(PAGE_LAYOUT_PAGES["asset"]["cards"]), [w["config"]["card"] for w in item["widgets"]])
        detail = reverse("pro_page_layout", args=["asset", item["id"]])
        # Another page's card is refused; the Asset page's own cards are accepted.
        foreign = {"widgets": [{"id": "w1", "type": "card", "config": {"card": "steps_to_reproduce"}, "title": None,
                                "icon": None}],
                   "layout": {"w1": {"x": 0, "y": 0, "w": 12, "h": 2}}, "hidden": []}
        self.assertEqual(400, self._post(client, detail, foreign).status_code)
        own = {"widgets": [{"id": "w1", "type": "card", "config": {"card": "metrics"}, "title": None, "icon": None}],
               "layout": {"w1": {"x": 0, "y": 0, "w": 6, "h": 3}},
               "hidden": [key for key in PAGE_LAYOUT_PAGES["asset"]["cards"] if key != "metrics"]}
        self.assertEqual(200, self._post(client, detail, own).status_code)
        # The layout is the Asset page's only: not listed, not usable and not found on the Engagement page.
        listed = client.get(reverse("pro_page_layouts", args=["engagement"])).json()
        self.assertEqual([], [entry["id"] for entry in (*listed["mine"], *listed["shared"])])
        self.assertEqual(404, self._post(client, reverse("pro_page_layout", args=["engagement", item["id"]]),
                                         {"name": "x"}).status_code)
        self.assertEqual(404, self._post(client, reverse("pro_page_layout_default", args=["engagement"]),
                                         {"layout": item["id"]}).status_code)
        _html, config = self._page_config(client, "engagement")
        self.assertNotIn(str(item["id"]), config["layouts"])
        _html, config = self._page_config(client, "asset")
        self.assertIn(str(item["id"]), config["layouts"])
        self.assertEqual(["Mine"], list(PageLayout.objects.values_list("name", flat=True)))

    def test_defaults_offer_all_six_pages(self):
        shared = {page: page_layouts.create_layout(fresh(self.admin), page, name=f"Team {page}", shared=True)
                  for page in PAGES}
        admin = self._client(self.admin)
        url = reverse("pro_layout_defaults")
        page = admin.get(url + "?tab=instance").content.decode()
        self.assertNotIn("data-ld-pl-later", page)
        self.assertNotIn("coming later", page.lower())
        for key in PAGE_LAYOUT_PAGES:
            self.assertIn(f'name="page_layout__{key}"', page)
        # Instance defaults for the five pages, through the Defaults form; a personal layout is refused.
        personal = page_layouts.create_layout(fresh(self.admin), "test", name="Personal")
        self.assertEqual(400, admin.post(url, {"form": "instance", "page_layout__test": str(personal.pk)}).status_code)
        posted = {f"page_layout__{key}": str(layout.pk) for key, layout in shared.items()}
        self.assertEqual(302, admin.post(url, {"form": "instance", **posted}).status_code)
        self.assertEqual({key: layout.pk for key, layout in shared.items()}, page_layouts.scope_defaults())
        for key, layout in shared.items():
            layout_found, source = page_layouts.resolve_default(fresh(self.reader), key)
            self.assertEqual((layout.pk, "instance"), (layout_found.pk, source))
        # The Default Profile form: every row's Page select offers the six pages; a profile default per page.
        form = admin.get(reverse("pro_default_profile_create")).content.decode()
        for key in PAGE_LAYOUT_PAGES:
            self.assertIn(f'data-ld-pl-row="{key}"', form)
        selects = re.findall(r"<select[^>]*data-ld-pl-page[^>]*>(.*?)</select>", form, re.DOTALL)
        self.assertEqual(len(PAGE_LAYOUT_PAGES), len(selects))
        for options in selects:
            self.assertEqual(list(PAGE_LAYOUT_PAGES), re.findall(r'<option value="([a-z_]+)"', options))
            self.assertNotIn("disabled", options)
        response = admin.post(reverse("pro_default_profile_create"), {
            "name": "P", "users": self.reader.username, "page_layout__engagement": str(shared["engagement"].pk)})
        self.assertEqual(302, response.status_code)
        self.assertEqual({"engagement": shared["engagement"].pk},
                         page_layouts.scope_defaults(DefaultProfile.objects.get()))
        layout_found, source = page_layouts.resolve_default(fresh(self.reader), "engagement")
        self.assertEqual((shared["engagement"].pk, "profile"), (layout_found.pk, source))
