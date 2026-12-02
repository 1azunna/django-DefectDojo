"""
External Tools page (connectors-import.md "External Tools page", P9 9.3).

The page lists only DefectDojo-maintained, openly available tools from a static registry (owner decision
2026-11-29): no third-party clients and none of Pro's proprietary binaries. It is open to every signed-in user,
makes no outbound request, and never renders the viewer's API token.
"""
import dataclasses
import re
from html.parser import HTMLParser
from importlib import import_module
from pathlib import Path
from types import ModuleType
from unittest.mock import patch
from urllib.parse import urlsplit

from django.contrib.auth.models import AnonymousUser
from django.db import connection
from django.template import Context, Template
from django.template.loader import get_template
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import path, reverse
from django.utils.html import escape
from rest_framework.authtoken.models import Token

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin

# Searched, not anchored: inside a request pghistory prefixes each write with "SELECT set_config(...);"
WRITE_SQL = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)


def registry():
    # Imported per test so that each test reports its own failure while the module does not exist yet
    return import_module("dojo.pro.connectors.external_tools")


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []
        self.anchors = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.hrefs.extend(value for name, value in attrs if name == "href" and value)
            self.anchors.append(dict(attrs))


def page_hrefs(content):
    parser = _Links()
    parser.feed(content)
    return parser.hrefs


def page_anchors(content):
    parser = _Links()
    parser.feed(content)
    return parser.anchors


def token_alert(content):
    """The markup of the API key alert at the top of the page."""
    start = content.index('id="pro-external-tools-token"')
    return content[start:content.index("</div>", start)]


def tool_section(content, key):
    """The markup of one tool card, from its id to the end of its section."""
    start = content.index(f'id="pro-external-tool-{key}"')
    return content[start:content.index("</section>", start)]


class ExternalToolsTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.reader = Dojo_User.objects.create(username="ext-tools-reader")
        cls.token = Token.objects.create(user=cls.reader)

    def get(self, user=None):
        self.client.force_login(user or self.reader)
        return self.client.get(reverse("pro_external_tools"))

    def test_page_renders_for_any_signed_in_user(self):
        # A user with no role, no asset and no staff flag
        response = self.get()
        self.assertEqual(200, response.status_code)
        self.assertTemplateUsed(response, "pro/base_pro.html")
        content = response.content.decode()
        tools = registry().registered_tools()
        self.assertEqual(["rest_api", "github_action", "mcp_server"], [tool.key for tool in tools])
        for tool in tools:
            card = tool_section(content, tool.key)
            self.assertIn(escape(str(tool.name)), card)
            self.assertIn(escape(str(tool.description)), card)
            self.assertIn(f'href="{tool.repository_url}"', card)
            for snippet in tool.snippets:
                self.assertIn(escape(str(snippet.label)), card)
                self.assertIn(escape(snippet.code), card)
            self.assertEqual(len(tool.snippets), card.count('class="pro-external-tools__code'), tool.key)
        # Pro's proprietary binaries are not offered, and say so
        self.assertContains(response, "Pro CLI binaries are not distributed with the open-source build.")
        self.assertNotContains(response, "download.tar.gz")

    def test_anonymous_is_redirected(self):
        response = self.client.get(reverse("pro_external_tools"))
        self.assertEqual(302, response.status_code)
        self.assertIn(reverse("login"), response["Location"])

    def test_post_is_refused(self):
        self.client.force_login(self.reader)
        self.assertEqual(405, self.client.post(reverse("pro_external_tools")).status_code)

    def test_no_token_is_rendered(self):
        response = self.get()
        content = response.content.decode()
        self.assertNotIn(self.token.key, content)
        # Examples carry a placeholder, and the page sends the user to the existing API key page instead
        self.assertIn("YOUR_API_KEY", content)
        self.assertIn(f'href="{reverse("api_v2_key")}"', content)
        self.assertIn(f'href="{reverse("swagger-ui_oa3")}"', content)

    def test_get_has_no_writes(self):
        self.client.force_login(self.reader)
        tokens = Token.objects.count()
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("pro_external_tools"))
        self.assertEqual(200, response.status_code)
        # The session OSS saves is the only write a page may cause
        writes = [query["sql"] for query in queries.captured_queries
                  if WRITE_SQL.search(query["sql"]) and "django_session" not in query["sql"]]
        self.assertEqual([], writes)
        self.assertEqual(tokens, Token.objects.count())

    def test_every_link_is_https_or_in_app(self):
        hrefs = page_hrefs(self.get().content.decode())
        external = [href for href in hrefs if urlsplit(href).scheme or href.startswith("//")]
        self.assertTrue(external)  # the tool links are there to check
        for href in external:
            parts = urlsplit(href)
            self.assertEqual("https", parts.scheme, href)
            self.assertFalse(parts.username or parts.password, href)
        for tool in registry().registered_tools():
            for url in (tool.repository_url, tool.docs_url):
                self.assertEqual("https", urlsplit(url).scheme, url)

    def test_registry_lists_only_defectdojo_maintained_tools(self):
        module = registry()
        for tool in module.registered_tools():
            self.assertEqual(module.MAINTAINER_DEFECTDOJO, tool.maintainer, tool.key)
            parts = urlsplit(tool.repository_url)
            self.assertEqual(("https", "github.com"), (parts.scheme, parts.hostname), tool.key)
            self.assertEqual("DefectDojo", parts.path.strip("/").split("/")[0], tool.key)
            self.assertNotIn(str(tool.name), ("Universal Importer", "DefectDojo CLI"))

    def test_registry_refuses_third_party_or_plain_http_entries(self):
        module = registry()
        good = module.registered_tools()[1]
        bad_entries = {
            "third-party maintainer": dataclasses.replace(good, maintainer="Someone Else"),
            "repository outside the DefectDojo org": dataclasses.replace(
                good, repository_url="https://github.com/someone/defectdojo-importer"),
            "lookalike org": dataclasses.replace(good, repository_url="https://github.com/DefectDojo-fork/tool"),
            "plain http repository": dataclasses.replace(good, repository_url="http://github.com/DefectDojo/tool"),
            "plain http docs": dataclasses.replace(good, docs_url="http://docs.defectdojo.com/tool"),
            "credentials in a link": dataclasses.replace(
                good, docs_url="https://user:pass@github.com/DefectDojo/tool"),
        }
        for reason, entry in bad_entries.items():
            with self.subTest(reason), self.assertRaises(ValueError):
                module.validate_tools((entry,))
        self.assertEqual(module.TOOLS, module.validate_tools(module.TOOLS))

    def test_registry_text_is_escaped(self):
        module = registry()
        hostile = dataclasses.replace(module.TOOLS[0], name="<b>Bold</b>", description="<script>alert(1)</script>")
        with patch.object(module, "TOOLS", (hostile,)):
            response = self.get()
        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertContains(response, "&lt;script&gt;alert(1)&lt;/script&gt;")
        self.assertContains(response, "&lt;b&gt;Bold&lt;/b&gt;")

    def test_nav_item_is_shown_to_any_signed_in_user_and_opens(self):
        import_group = next(node for section in shell_services.build_nav(user=self.reader)["sections"]
                            for node in section["items"] if node["key"] == "import")
        keys = [child["key"] for child in import_group["children"]]
        self.assertIn("import.external_tools", keys)
        # Pro's position: after Smart Upload and Unassigned Findings, before Universal Parser. Those three show only
        # with their pro_ingest permissions (P9 9.1, 9.2), so their places are read in a superuser's rail
        superuser = Dojo_User.objects.create(username="ext-tools-superuser", is_superuser=True, is_staff=True)
        admin_group = next(node for section in shell_services.build_nav(user=superuser)["sections"]
                           for node in section["items"] if node["key"] == "import")
        admin_keys = [child["key"] for child in admin_group["children"]]
        self.assertLess(admin_keys.index("import.smart_upload"), admin_keys.index("import.unassigned"))
        self.assertLess(admin_keys.index("import.unassigned"), admin_keys.index("import.external_tools"))
        self.assertLess(admin_keys.index("import.external_tools"), admin_keys.index("import.universal_parser"))
        node = import_group["children"][keys.index("import.external_tools")]
        self.assertFalse(node["locked"])
        self.assertEqual(reverse("pro_external_tools"), node["href"])
        self.assertEqual(200, self.get().status_code)

    def test_query_count_does_not_grow_with_data(self):
        self.client.force_login(self.reader)
        self.client.get(reverse("pro_external_tools"))  # warm per-process caches
        with CaptureQueriesContext(connection) as before:
            self.assertEqual(200, self.client.get(reverse("pro_external_tools")).status_code)
        prod_type = Product_Type.objects.create(name="Ext Tools PT")
        for index in range(5):
            product = Product.objects.create(name=f"Ext Tools Asset {index}", prod_type=prod_type, description="x")
            product.authorized_users.add(self.reader)
        for index in range(5):
            Token.objects.create(user=Dojo_User.objects.create(username=f"ext-tools-other-{index}"))
        with CaptureQueriesContext(connection) as after:
            self.assertEqual(200, self.client.get(reverse("pro_external_tools")).status_code)
        self.assertEqual(len(before), len(after), [query["sql"] for query in after.captured_queries])
        self.assertLessEqual(len(after), 14)  # session, user, MFA and nav checks; the page itself reads nothing

    def test_mcp_check_needs_no_api_key_and_the_page_says_where_keys_belong(self):
        module = registry()
        mcp = next(tool for tool in module.registered_tools() if tool.key == "mcp_server")
        check = next(snippet for snippet in mcp.snippets if str(snippet.label) == "Check that it starts")
        # --help is answered by argparse before the server reads its configuration, so it needs no key
        self.assertNotIn("DEFECTDOJO_API_KEY", check.code)
        self.assertNotIn(module.PLACEHOLDER_TOKEN, check.code)
        self.assertIn("uvx defectdojo-mcp-server --help", check.code)
        self.assertIn("environment variable", str(mcp.note))
        self.assertIn("${DEFECTDOJO_API_KEY}", str(mcp.note))
        self.assertIn(escape(str(mcp.note)), tool_section(self.get().content.decode(), "mcp_server"))

    def test_api_key_link_follows_api_tokens_enabled(self):
        alert = token_alert(self.get().content.decode())
        self.assertIn(f'href="{reverse("api_v2_key")}"', alert)
        # The route stays in the URLconf once loaded; the page reads the setting itself
        with override_settings(API_TOKENS_ENABLED=False):
            alert = token_alert(self.get().content.decode())
        self.assertNotIn(f'href="{reverse("api_v2_key")}"', alert)
        self.assertNotIn("Get your API key", alert)
        self.assertIn("REST API tokens are disabled on this instance", alert)

    def test_registry_refuses_empty_userinfo_and_non_repository_paths(self):
        module = registry()
        good = module.registered_tools()[1]
        bad_repositories = {
            "empty userinfo": "https://@github.com/DefectDojo/tool",
            "empty user and password": "https://:@github.com/DefectDojo/tool",
            "organization root": "https://github.com/DefectDojo",
            "organization root with slash": "https://github.com/DefectDojo/",
            "path below the repository": "https://github.com/DefectDojo/tool/tree/main",
            "empty repository segment": "https://github.com/DefectDojo//tool",
            "query string": "https://github.com/DefectDojo/tool?tab=readme",
            "fragment": "https://github.com/DefectDojo/tool#readme",
            "explicit port": "https://github.com:8443/DefectDojo/tool",
        }
        for reason, url in bad_repositories.items():
            with self.subTest(reason), self.assertRaises(ValueError):
                module.validate_tools((dataclasses.replace(good, repository_url=url),))
        with self.subTest("empty userinfo in docs"), self.assertRaises(ValueError):
            module.validate_tools((dataclasses.replace(good, docs_url="https://@docs.defectdojo.com/tool"),))
        self.assertEqual(module.TOOLS, module.validate_tools(module.TOOLS))

    def test_view_itself_refuses_anonymous_users(self):
        from dojo.pro.connectors.ui import views  # noqa: PLC0415 -- the view function, without middleware

        request = RequestFactory().get(reverse("pro_external_tools"))
        request.user = AnonymousUser()
        response = views.external_tools(request)
        self.assertEqual(302, response.status_code)
        self.assertIn(reverse("login"), response["Location"])

    def test_new_tab_links_carry_noopener(self):
        anchors = [anchor for anchor in page_anchors(self.get().content.decode())
                   if anchor.get("target") == "_blank"]
        self.assertTrue(anchors)  # the repository and documentation links open in a new tab
        for anchor in anchors:
            self.assertIn("noopener", (anchor.get("rel") or "").split(), anchor.get("href"))


def account_menu_line():
    """The `Pro:` line of dojo/templates/base.html's account menu (owner approval 2026-12-02), to render on its own."""
    with Path(get_template("base.html").origin.name).open(encoding="utf-8") as source:
        lines = [line.strip() for line in source if "{# Pro: External Tools (P9 9.3) #}" in line]
    if len(lines) != 1:
        msg = f"base.html carries {len(lines)} External Tools lines"
        raise AssertionError(msg)
    return "{% load i18n %}" + lines[0]


def account_menu(content):
    """The markup of the rail's account menu, from its id to the end of its Logout form."""
    start = content.index('id="dd-account-menu"')
    return content[start:content.index("</form>", start)]


class ExternalToolsAccountMenuTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, DojoTestCase):

    """Owner decision 2026-12-02: the account menu links External Tools for any signed-in user, as the page allows."""

    @classmethod
    def setUpTestData(cls):
        cls.reader = Dojo_User.objects.create(username="ext-tools-menu-reader")
        cls.admin = Dojo_User.objects.create(username="ext-tools-menu-admin", is_superuser=True, is_staff=True)

    def test_account_menu_links_external_tools_for_any_signed_in_user(self):
        link = f'href="{reverse("pro_external_tools")}"'
        for user in (self.reader, self.admin):
            for page in (reverse("view_profile"), reverse("pro_external_tools")):
                with self.subTest(user=user.username, page=page):
                    self.client.force_login(user)
                    response = self.client.get(page)
                    self.assertEqual(200, response.status_code)
                    menu = account_menu(response.content.decode())
                    self.assertEqual(1, menu.count(link), menu)
                    self.assertIn("External Tools", menu)
        # The link opens: the page itself allows any signed-in user
        self.client.force_login(self.reader)
        self.assertEqual(200, self.client.get(reverse("pro_external_tools")).status_code)

    def test_anonymous_pages_have_no_link(self):
        response = self.client.get(reverse("login"))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, 'id="dd-account-menu"')
        self.assertNotContains(response, reverse("pro_external_tools"))

    def test_the_line_renders_nothing_without_the_pro_route(self):
        request = RequestFactory().get("/")
        request.user = self.reader
        self.assertIn(f'href="{reverse("pro_external_tools")}"', Template(account_menu_line()).render(
            Context({"request": request})))
        no_pro = ModuleType("no_pro_urls")  # an instance without the Pro app's routes
        no_pro.urlpatterns = [path("login", lambda _request: None, name="login")]
        with override_settings(ROOT_URLCONF=no_pro):
            self.assertEqual("", Template(account_menu_line()).render(Context({"request": request})).strip())
