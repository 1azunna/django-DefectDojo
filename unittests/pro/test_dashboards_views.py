"""Dashboard pages and endpoints: render with data, read-only GETs, ownership checks, CSRF and scoping."""
import json

from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.pro.dashboards import services
from dojo.pro.dashboards.models import DashboardLayout, DashboardPreference
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_dashboards_widgets import DashboardWorldMixin


def table_counts():
    return DashboardLayout.objects.count(), DashboardPreference.objects.count()


def denied(response):
    # OSS renders PermissionDenied as the 403 page (status 400 or 403, dojo.views.custom_unauthorized_view).
    return response.status_code in {400, 403}


class DashboardViewsTest(DashboardWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_dashboard_world()
        cls.catalog = DashboardLayout.objects.get(catalog_key="default-dashboard")
        cls.mine = services.clone_layout(cls.admin, cls.catalog)
        cls.reader_private = services.create_layout(cls.reader, "Reader private")

    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def widget_id(self, layout, title):
        return next(w["id"] for w in layout.widgets if w["title"] == title)

    def test_landing_renders_default_without_writes(self):
        self.client.force_login(self.outsider)
        before = table_counts()
        response = self.client.get(reverse("pro_dashboards"))
        self.assertEqual(200, response.status_code)
        self.assertEqual(self.catalog.pk, response.context["layout"].pk)
        self.assertContains(response, "Use Layout")
        self.assertContains(response, 'id="dd-dash-layout"')
        self.assertContains(response, "Manage Layouts")
        self.assertEqual(before, table_counts())

    def test_layout_page_query_budget(self):
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("pro_dashboard", args=[self.mine.pk]))
        self.assertEqual(200, response.status_code)
        own = [q["sql"] for q in queries.captured_queries if "pro_dashboards_" in q["sql"]]
        self.assertLessEqual(len(own), 6, own)  # layout, preference, own, shared, catalog (+ palette)
        self.assertLessEqual(len(queries.captured_queries), 40)
        payload = response.context["layout_json"]
        self.assertTrue(payload["can_manage"])
        self.assertEqual(16, len(payload["widgets"]))

    def test_private_layouts_of_others_are_not_found(self):
        self.assertEqual(404, self.client.get(reverse("pro_dashboard", args=[self.reader_private.pk])).status_code)
        wid = "a"
        url = reverse("pro_dashboard_widget_data", args=[self.reader_private.pk, wid])
        self.assertEqual(404, self.client.get(url).status_code)

    def test_widget_data_is_computed_for_the_viewer(self):
        services.set_shared(self.mine, shared=True)
        url = reverse("pro_dashboard_widget_data", args=[self.mine.pk, self.widget_id(self.mine, "Active Critical Findings")])
        self.assertGreaterEqual(self.client.get(url).json()["count"], 2)
        self.client.force_login(self.reader)
        before = table_counts()
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertEqual({"type", "generated_at", "count", "model", "unit", "drill", "availability"}, set(body))
        self.assertEqual(1, body["count"])
        self.assertIn("no-store", response["Cache-Control"])
        self.client.force_login(self.outsider)
        self.assertEqual(0, self.client.get(url).json()["count"])
        self.assertEqual(before, table_counts())

    def test_widget_data_errors(self):
        self.assertEqual(404, self.client.get(reverse("pro_dashboard_widget_data", args=[self.mine.pk, "nope"])).status_code)
        url = reverse("pro_dashboard_widget_data", args=[self.mine.pk, self.widget_id(self.mine, "Passing Products")])
        self.assertEqual(405, self.client.post(url).status_code)
        self.assertEqual("unavailable", self.client.get(url).json()["availability"])
        bad = services.create_layout(self.admin, "Bad")
        bad.widgets = [{"id": "x", "type": "count", "title": "x", "config": {"model": "finding", "filters": {"title__regex": ".*"}}}]
        bad.save()
        response = self.client.get(reverse("pro_dashboard_widget_data", args=[bad.pk, "x"]))
        self.assertEqual(400, response.status_code)
        self.assertIn("Unsupported finding filter", response.json()["error"])

    def test_use_creates_a_personal_copy(self):
        response = self.client.post(reverse("pro_dashboard_action", args=[self.catalog.pk, "use"]))
        copy = DashboardLayout.objects.filter(owner=self.admin).latest("id")
        self.assertRedirects(response, reverse("pro_dashboard", args=[copy.pk]), fetch_redirect_response=False)
        self.assertEqual(self.catalog.pk, copy.cloned_from_id)

    def test_actions_require_post(self):
        before = table_counts()
        for action in ("use", "duplicate", "rename", "delete", "share", "default"):
            self.assertEqual(405, self.client.get(reverse("pro_dashboard_action", args=[self.mine.pk, action])).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_dashboard_create")).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_dashboard_save", args=[self.mine.pk])).status_code)
        self.assertEqual(before, table_counts())

    def test_csrf_is_enforced(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        response = client.post(reverse("pro_dashboard_action", args=[self.mine.pk, "delete"]))
        self.assertEqual(403, response.status_code)
        self.assertTrue(DashboardLayout.objects.filter(pk=self.mine.pk).exists())

    def test_owner_actions(self):
        url = reverse("pro_dashboard_action", args=[self.mine.pk, "rename"])
        self.client.post(url, {"name": "Ops wall"})
        self.mine.refresh_from_db()
        self.assertEqual("Ops wall", self.mine.name)
        self.client.post(reverse("pro_dashboard_action", args=[self.mine.pk, "share"]))
        self.mine.refresh_from_db()
        self.assertTrue(self.mine.is_shared)
        self.client.post(reverse("pro_dashboard_action", args=[self.mine.pk, "default"]))
        self.assertEqual(self.mine.pk, DashboardPreference.objects.get(user=self.admin).default_layout_id)
        response = self.client.post(reverse("pro_dashboard_action", args=[self.mine.pk, "delete"]))
        self.assertRedirects(response, reverse("pro_dashboards"), fetch_redirect_response=False)
        self.assertFalse(DashboardLayout.objects.filter(pk=self.mine.pk).exists())
        self.assertIsNone(DashboardPreference.objects.get(user=self.admin).default_layout_id)

    def test_non_owners_cannot_change_layouts(self):
        services.set_shared(self.mine, shared=True)
        self.client.force_login(self.reader)
        for action, body in (("rename", {"name": "Hacked"}), ("delete", {}), ("unshare", {}), ("global-default", {})):
            with self.subTest(action=action):
                self.assertTrue(denied(self.client.post(reverse("pro_dashboard_action", args=[self.mine.pk, action]), body)))
        self.assertTrue(denied(self.client.post(reverse("pro_dashboard_action", args=[self.catalog.pk, "rename"]),
                                                {"name": "x"})))
        response = self.client.post(reverse("pro_dashboard_save", args=[self.mine.pk]), data="{}",
                                    content_type="application/json")
        self.assertTrue(denied(response))
        self.mine.refresh_from_db()
        self.assertEqual(("Default Dashboard", True), (self.mine.name, self.mine.is_shared))
        # A shared layout can still be duplicated and picked as one's default.
        self.client.post(reverse("pro_dashboard_action", args=[self.mine.pk, "duplicate"]))
        self.assertTrue(DashboardLayout.objects.filter(owner=self.reader, cloned_from=self.mine).exists())
        self.client.post(reverse("pro_dashboard_action", args=[self.mine.pk, "default"]))
        self.assertEqual(self.mine.pk, DashboardPreference.objects.get(user=self.reader).default_layout_id)
        # ...but not someone's private layout.
        self.assertEqual(404, self.client.post(reverse("pro_dashboard_action", args=[self.mine.pk + 10_000, "default"])).status_code)

    def test_global_default_needs_a_superuser(self):
        self.client.post(reverse("pro_dashboard_action", args=[self.catalog.pk, "global-default"]))
        self.catalog.refresh_from_db()
        self.assertTrue(self.catalog.is_global_default)

    def test_create_and_save_layout(self):
        response = self.client.post(reverse("pro_dashboard_create"), {"name": "Blank"})
        blank = DashboardLayout.objects.get(owner=self.admin, name="Blank")
        self.assertRedirects(response, reverse("pro_dashboard", args=[blank.pk]) + "?edit=1", fetch_redirect_response=False)
        self.assertEqual([], blank.widgets)
        body = {"widgets": [{"id": "n1", "type": "count", "title": "Open", "config": {"model": "finding"}}],
                "layout": {"n1": {"x": 0, "y": 0, "w": 3, "h": 2}}, "updated": blank.updated.isoformat()}
        response = self.client.post(reverse("pro_dashboard_save", args=[blank.pk]), data=json.dumps(body),
                                    content_type="application/json")
        self.assertEqual(200, response.status_code)
        self.assertTrue(response.json()["ok"])
        blank.refresh_from_db()
        self.assertEqual(["n1"], [w["id"] for w in blank.widgets])
        body["layout"]["n1"]["w"] = 13
        body["updated"] = blank.updated.isoformat()
        response = self.client.post(reverse("pro_dashboard_save", args=[blank.pk]), data=json.dumps(body),
                                    content_type="application/json")
        self.assertEqual(400, response.status_code)
        response = self.client.post(reverse("pro_dashboard_save", args=[blank.pk]), data="not json",
                                    content_type="application/json")
        self.assertEqual(400, response.status_code)
        self.assertEqual(400, self.client.post(reverse("pro_dashboard_create"), {"name": ""},
                                               HTTP_X_REQUESTED_WITH="XMLHttpRequest").status_code)

    def test_kiosk_shows_only_visible_layouts(self):
        self.client.force_login(self.reader)
        url = reverse("pro_dashboard_kiosk") + f"?layouts={self.mine.pk},{self.reader_private.pk},{self.catalog.pk}&theme=dark&rotate=60"
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        ids = [layout["id"] for layout in response.context["kiosk_json"]["layouts"]]
        self.assertEqual([self.reader_private.pk, self.catalog.pk], ids)  # admin's private layout is skipped
        self.assertEqual(60, response.context["kiosk_json"]["rotate"])
        self.assertContains(response, 'class="dojo-dark"')

    def test_pages_require_login(self):
        self.client.logout()
        response = self.client.get(reverse("pro_dashboards"))
        self.assertEqual(302, response.status_code)
        url = reverse("pro_dashboard_widget_data", args=[self.catalog.pk, self.widget_id(self.catalog, "Last 7 Days")])
        self.assertEqual(302, self.client.get(url).status_code)
