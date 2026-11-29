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
from unittest.mock import patch
from urllib.parse import urlsplit

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils.html import escape
from rest_framework.authtoken.models import Token

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin

WRITE_SQL = re.compile(r"^\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


def registry():
    # Imported per test so that each test reports its own failure while the module does not exist yet
    return import_module("dojo.pro.connectors.external_tools")


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.hrefs.extend(value for name, value in attrs if name == "href" and value)


def page_hrefs(content):
    parser = _Links()
    parser.feed(content)
    return parser.hrefs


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
        writes = [query["sql"] for query in queries.captured_queries if WRITE_SQL.match(query["sql"])]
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
        # Pro's position: after Smart Upload (and Unassigned Findings), before Universal Parser
        self.assertLess(keys.index("import.smart_upload"), keys.index("import.external_tools"))
        self.assertLess(keys.index("import.external_tools"), keys.index("import.universal_parser"))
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
