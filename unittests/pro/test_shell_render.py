"""The shell renders around OSS and Pro pages in both themes, plus the settings hub, appearance and toasts."""
from crum import impersonate
from django.contrib.messages import constants as message_constants
from django.test import RequestFactory
from django.urls import NoReverseMatch, Resolver404, resolve, reverse

from dojo.models import Dojo_User, Engagement, Finding, Product, Test
from dojo.pro.shell import services
from dojo.pro.shell.templatetags.pro_shell import toast_severity
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class ShellRenderOssPagesTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = Dojo_User.objects.get(username="admin")
        self.client.force_login(self.admin)

    def _pages(self):
        product = Product.objects.first()
        engagement = Engagement.objects.first()
        test = Test.objects.first()
        finding = Finding.objects.first()
        return [
            reverse("dashboard"), reverse("open_findings"), reverse("all_findings"), reverse("product"),
            reverse("product_type"), reverse("view_product", args=[product.id]),
            reverse("view_engagement", args=[engagement.id]), reverse("view_test", args=[test.id]),
            reverse("view_finding", args=[finding.id]), reverse("system_settings"), reverse("users"),
            reverse("metrics"), reverse("view_profile"), reverse("alerts"),
        ]

    def test_oss_pages_render_with_the_shell_in_both_themes(self):
        for theme in ("light", "dark"):
            services.update_shell_prefs(self.admin, {"theme": theme})
            for url in self._pages():
                with self.subTest(theme=theme, url=url):
                    response = self.client.get(url)
                    self.assertEqual(200, response.status_code)
                    content = response.content.decode()
                    self.assertIn('id="dd-sidebar"', content)
                    self.assertIn(f'data-theme-pref="{theme}"', content)
                    self.assertEqual(theme == "dark", "dojo-dark" in content.split("<head>", 1)[0])
                    self.assertNotIn("dd-topbar__legacy", content)

    def test_product_tab_bar_is_kept(self):
        product = Product.objects.first()
        response = self.client.get(reverse("view_product", args=[product.id]))
        self.assertContains(response, 'data-testid="product-tab-findings"')
        self.assertNotContains(response, 'class="dd-breadcrumbs"')

    def test_breadcrumb_bar_replaces_the_duplicate_home_crumb(self):
        response = self.client.get(reverse("open_findings"))
        content = response.content.decode()
        self.assertIn('class="dd-breadcrumbs"', content)
        self.assertIn('class="dd-breadcrumbs__home"', content)
        bar = content.split('class="dd-breadcrumbs"', 1)[1].split("</ol>", 1)[0]
        self.assertNotIn(">Home<", bar)

    def test_signed_out_pages_have_no_rail(self):
        self.client.logout()
        response = self.client.get(reverse("login"))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, 'id="dd-sidebar"')
        self.assertNotContains(response, 'data-theme-pref="')
        self.assertContains(response, "localStorage.getItem(key)")

    def test_view_rendered_without_middleware_still_renders(self):
        # Views exercised through RequestFactory (no resolver_match, dict session) must not break.
        from dojo.home.views import dashboard  # noqa: PLC0415 -- local to the test
        request = RequestFactory().get(reverse("dashboard"))
        request.user = self.admin
        request.session = {}
        with impersonate(self.admin):
            response = dashboard(request)
        self.assertEqual(200, response.status_code)
        self.assertIn(b'id="dd-sidebar"', response.content)


@versioned_fixtures
class ShellToastTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def test_messages_render_as_toasts(self):
        self.client.force_login(Dojo_User.objects.get(username="admin"))
        response = self.client.post(reverse("pro_settings_appearance"), {"theme": "light"}, follow=True)
        content = response.content.decode()
        self.assertIn('class="dd-toast-stack"', content)
        self.assertIn('class="dd-toast dd-toast--success alert-success"', content)
        self.assertIn("Theme preference saved.", content)

    def test_severity_mapping(self):
        class Msg:
            def __init__(self, level, extra_tags=""):
                self.level = level
                self.extra_tags = extra_tags
        self.assertEqual("error", toast_severity(Msg(message_constants.INFO, "alert-danger")))
        self.assertEqual("warn", toast_severity(Msg(message_constants.INFO, "alert-warning")))
        self.assertEqual("success", toast_severity(Msg(message_constants.SUCCESS)))
        self.assertEqual("error", toast_severity(Msg(message_constants.ERROR)))
        self.assertEqual("info", toast_severity(Msg(message_constants.INFO)))


@versioned_fixtures
class ShellSettingsPagesTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = Dojo_User.objects.get(username="admin")
        self.reader = Dojo_User.objects.create_user(username="shell_settings_reader", password="not-a-real-secret")  # noqa: S106

    def test_settings_hub_lists_every_permitted_settings_page(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_settings_all"))
        self.assertEqual(200, response.status_code)
        hub = response.context["hub"]
        tiles = [t for g in hub["groups"] for t in g["tiles"]]
        self.assertEqual(hub["total"], len(tiles))
        self.assertContains(response, f"Every available settings page: {hub['total']} in total.")
        titles = {str(t["title"]) for t in tiles}
        for title in ("System Settings", "Appearance", "Users", "Note Types", "Personal Notifications", "Celery Status"):
            self.assertIn(title, titles)
        self.assertTrue(all(t["href"] for t in tiles))
        self.assertContains(response, f'href="{reverse("system_settings")}"')

    def test_settings_hub_for_plain_user_only_lists_their_pages(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_settings_all"))
        self.assertEqual(200, response.status_code)
        titles = {str(t["title"]) for g in response.context["hub"]["groups"] for t in g["tiles"]}
        self.assertIn("Appearance", titles)
        self.assertIn("Personal Notifications", titles)
        self.assertNotIn("System Settings", titles)
        self.assertNotIn("Users", titles)
        self.assertNotContains(response, f'href="{reverse("system_settings")}"')

    def test_settings_hub_is_get_only(self):
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.post(reverse("pro_settings_all")).status_code)

    def test_appearance_page_and_no_js_fallback(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_settings_appearance"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, 'aria-checked="true"')
        self.assertContains(response, 'data-theme-value="system"')
        response = self.client.post(reverse("pro_settings_appearance"), {"theme": "dark"})
        self.assertRedirects(response, reverse("pro_settings_appearance"), fetch_redirect_response=False)
        self.assertEqual("dark", services.get_shell_prefs(self.reader)["theme"])
        self.assertEqual(400, self.client.post(reverse("pro_settings_appearance"), {"theme": "neon"}).status_code)


@versioned_fixtures
class AccountMenuNoGetProTests(DojoTestCase):

    """Owner decision 2026-12-08: the account menu has no "Get Pro" (OSS) or "Book a Pro demo" (upstream 3.6.0) item."""

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(Dojo_User.objects.get(username="admin"))

    def test_account_menu_never_offers_get_pro_or_a_pro_demo(self):
        for enabled in (True, False):
            with self.subTest(SHOW_PLG_LINK=enabled), self.settings(OS_MESSAGE_ENABLED=enabled):
                response = self.client.get(reverse("dashboard"))
                self.assertEqual(200, response.status_code)
                # The flag the OSS item was rendered behind is what the setting says
                self.assertIs(enabled, response.context["SHOW_PLG_LINK"])
                menu = response.content.decode().split('id="dd-account-menu"', 1)[1].split("</form>", 1)[0]
                self.assertIn(reverse("logout"), menu)
                for text in ("Get Pro", "$100/mo", "cloud.defectdojo.com/onboarding", "Book a Pro demo",
                             "fa-level-up"):
                    self.assertNotIn(text, menu)
                    self.assertNotContains(response, text)


@versioned_fixtures
class SupportPageRemovedTests(DojoTestCase):

    """Owner decision 2026-12-09: the fork has no OSS Support page: no route, no view, no template and no link to it."""

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = Dojo_User.objects.get(username="admin")
        self.client.force_login(self.admin)

    def test_support_route_does_not_resolve_and_404s(self):
        with self.assertRaises(NoReverseMatch):
            reverse("support")
        with self.assertRaises(Resolver404):
            resolve("/support")
        self.assertEqual(404, self.client.get("/support").status_code)

    def test_no_page_or_nav_item_links_to_support(self):
        nodes = [node for section in services.build_nav(user=self.admin)["sections"]
                 for node in services._walk(section["items"])]
        self.assertFalse([node["key"] for node in nodes if node["key"].startswith("license_support")])
        self.assertFalse([node["key"] for node in nodes if (node.get("href") or "").rstrip("/").endswith("/support")])
        for url in (reverse("dashboard"), reverse("pro_settings_all"), reverse("open_findings")):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(200, response.status_code)
                content = response.content.decode()
                self.assertNotRegex(content, r'href="[^"]*/support"')
                self.assertNotIn("License &amp; Support", content)
