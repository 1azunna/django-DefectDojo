"""Navigation registry: permission gating per role, locked items, hidden Pro routes, active state."""
from dataclasses import replace
from unittest import mock

from django.test import RequestFactory
from django.urls import resolve, reverse

from dojo import deprecations
from dojo.deprecations import Deprecation
from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.shell import services
from dojo.pro.shell.navigation import NavItem, NavSection
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


def _leaf_keys(nav):
    return {node["key"] for _section, node in services.iter_leaves(nav)}


def _all_nodes(nav):
    for section in nav["sections"]:
        yield from services._walk(section["items"])


def _request(path, user):
    request = RequestFactory().get(path)
    request.user = user
    request.session = {}
    request.resolver_match = resolve(path)
    return request


@versioned_fixtures
class ShellNavGatingTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.reader = Dojo_User.objects.create_user(username="shell_nav_reader", password="not-a-real-secret")  # noqa: S106
        prod_type = Product_Type.objects.create(name="Shell Nav PT")
        cls.product = Product.objects.create(name="Shell Nav Product", description="x", prod_type=prod_type)
        cls.product.authorized_users.add(cls.reader)

    def test_superuser_sees_configuration_pages(self):
        keys = _leaf_keys(services.build_nav(user=self.admin))
        for key in (
            "system.settings", "users_permissions.users", "operations.celery",
            "configuration.note_types", "configuration.insights_estimates", "findings.templates",
            "attack_surface.migrate", "notifications.system", "all_settings", "system.appearance",
            "findings.active", "engagements.active", "assets.all",
        ):
            self.assertIn(key, keys)

    def test_migrate_endpoints_is_in_the_attack_surface_group_for_superusers_only(self):
        # Explore > Attack Surface > Migrate Endpoints links to the OSS page, whose view is superuser only.
        migrate = reverse("endpoint_migrate")
        group = next(node for node in _all_nodes(services.build_nav(user=self.admin)) if node["key"] == "attack_surface")
        items = [(child["label"], child["href"]) for child in group["children"] if child["key"] == "attack_surface.migrate"]
        self.assertEqual([("Migrate Endpoints", migrate)], items)
        nodes = list(_all_nodes(services.build_nav(user=self.reader)))
        self.assertNotIn("attack_surface.migrate", {node["key"] for node in nodes})
        self.assertFalse([node for node in nodes if node["href"] == migrate or node["label"] == "Migrate Endpoints"])

    def test_configuration_attribute_items(self):
        # Settings > Configuration lists upstream's Platforms, Lifecycles and Origins right after Environments, in Pro's
        # order, for every signed-in user: their lists need only a sign-in (add/edit check the configuration permission).
        expected = [
            ("configuration.platforms", "Platforms", reverse("product_platforms")),
            ("configuration.lifecycles", "Lifecycles", reverse("product_lifecycles")),
            ("configuration.origins", "Origins", reverse("product_origins")),
        ]
        for user in (self.admin, self.reader):
            with self.subTest(user=user.username):
                group = next(node for node in _all_nodes(services.build_nav(user=user)) if node["key"] == "configuration")
                items = [(child["key"], child["label"], child["href"]) for child in group["children"]]
                start = [key for key, _label, _href in items].index("configuration.environments") + 1
                self.assertEqual(expected, items[start:start + 3])
                self.client.force_login(user)
                for _key, _label, href in expected:
                    self.assertEqual(200, self.client.get(href).status_code, href)
        for name, key in (("add_product_platform", "configuration.platforms"),
                          ("add_product_lifecycle", "configuration.lifecycles"),
                          ("add_product_origin", "configuration.origins")):
            nav = services.build_nav(_request(reverse(name), self.admin))
            self.assertEqual([key], [node["key"] for node in _all_nodes(nav) if node["active"]])

    def test_attack_surface_images_label(self):
        # Pro labels the container images page "Images" (owner answer Q20).
        group = next(node for node in _all_nodes(services.build_nav(user=self.admin)) if node["key"] == "attack_surface")
        items = [(child["label"], child["href"]) for child in group["children"]
                 if child["key"] == "attack_surface.container_images"]
        self.assertEqual([("Images", reverse("pro_container_images"))], items)
        self.assertNotIn("Container Images", {node["label"] for node in _all_nodes(services.build_nav(user=self.admin))})

    def test_plain_user_only_sees_what_their_views_allow(self):
        keys = _leaf_keys(services.build_nav(user=self.reader))
        # Configuration and superuser-only pages are hidden (their views would 403).
        for key in (
            "system.settings", "users_permissions.users", "operations.celery",
            "configuration.note_types", "configuration.cicd",
            "configuration.insights_estimates", "findings.templates", "attack_surface.migrate",
            "notifications.system", "notifications.template", "system.announcement", "system.login_banner",
        ):
            self.assertNotIn(key, keys, key)
        # Product-scoped lists and personal pages stay.
        for key in ("findings.active", "findings.all", "engagements.active", "assets.all", "organizations",
                    "notifications.personal", "system.appearance", "all_settings"):
            self.assertIn(key, keys, key)

    def test_insights_estimates_entry_visible_to_configurers(self):
        from django.contrib.auth.models import Permission  # noqa: PLC0415
        keys = _leaf_keys(services.build_nav(user=self.admin))
        self.assertIn("configuration.insights_estimates", keys)
        perm = Permission.objects.get(codename="change_insightssettings", content_type__app_label="pro_insights")
        user = Dojo_User.objects.create_user(username="shell_nav_configurer", password="not-a-real-secret")  # noqa: S106
        user.user_permissions.add(perm)
        user = Dojo_User.objects.get(pk=user.pk)
        keys_user = _leaf_keys(services.build_nav(user=user))
        self.assertIn("configuration.insights_estimates", keys_user)

    def test_insights_estimates_entry_hidden_from_readers(self):
        keys = _leaf_keys(services.build_nav(user=self.reader))
        self.assertNotIn("configuration.insights_estimates", keys)
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_insights_estimates"))
        self.assertIn(response.status_code, {400, 403})

    def test_admin_only_pro_items_are_hidden_from_plain_users(self):
        # Pro configuration items are gated even when their app is installed.
        fake = NavSection("settings", "Settings", (
            NavItem("x.admin", "Admin page", "fa-gear", ("pro_settings_all",), visible=lambda ctx: ctx.is_admin),
        ))
        with mock.patch.object(services, "registry", return_value=(fake,)):
            self.assertIn("x.admin", _leaf_keys(services.build_nav(user=self.admin)))
            self.assertNotIn("x.admin", _leaf_keys(services.build_nav(user=self.reader)))

    def test_pro_route_that_does_not_reverse_is_hidden(self):
        fake = NavSection("overview", "Overview", (
            NavItem("x.missing", "Missing", "fa-house", ("pro_route_that_does_not_exist",)),
            NavItem("x.group", "Group", "fa-list", children=(
                NavItem("x.group.missing", "Missing child", "fa-list", ("pro_also_missing",)),
            )),
            NavItem("x.fallback", "Home", "fa-house", ("pro_route_that_does_not_exist", "dashboard")),
        ))
        with mock.patch.object(services, "registry", return_value=(fake,)):
            nav = services.build_nav(user=self.admin)
        keys = {node["key"] for node in _all_nodes(nav)}
        self.assertNotIn("x.missing", keys)
        self.assertNotIn("x.group", keys, "a group with no reachable child is hidden")
        fallback = next(n for n in _all_nodes(nav) if n["key"] == "x.fallback")
        self.assertEqual(reverse("dashboard"), fallback["href"])

    def test_locked_features_render_as_non_links(self):
        nav = services.build_nav(user=self.reader)
        locked = {n["key"]: n for n in _all_nodes(nav) if n["locked"]}
        for key in ("psirt", "psirt.triage.cases"):  # a locked group and a locked leaf
            self.assertIn(key, locked)
            self.assertIsNone(locked[key]["href"])
        self.assertEqual("locked", locked["psirt"]["tag"])
        self.assertEqual("Not available in this edition", locked["psirt"]["tag_title"])
        # Children of a locked group keep the tooltip but not a second LOCKED tag.
        self.assertIsNone(locked["psirt.triage.cases"]["tag"])

    def test_reachability_probe_is_locked_with_its_reason_for_everyone_who_sees_finding_workflow(self):
        # Q9 (PRO-FEATURE-MAP §4 "Keep locked"): no network probe in this edition, so Pro's Settings > Finding
        # Workflow > Reachability Probe is a non-link with its reason, in Pro's position after Matching Configuration.
        workflow = next(item for section in services.registry() for item in section.items
                        if item.key == "finding_workflow")
        keys = [child.key for child in workflow.children]
        self.assertIn("finding_workflow.reachability_probe", keys)
        self.assertEqual(keys.index("finding_workflow.matching_configuration") + 1,
                         keys.index("finding_workflow.reachability_probe"))
        for user in (self.admin, self.reader):
            with self.subTest(user=user.username):
                nodes = {n["key"]: n for n in _all_nodes(services.build_nav(user=user))}
                self.assertIn("finding_workflow", nodes)
                probe = nodes["finding_workflow.reachability_probe"]
                self.assertEqual(("Reachability Probe", True, None, "locked"),
                                 (probe["label"], probe["locked"], probe["href"], probe["tag"]))
                self.assertEqual("Needs a deployed network probe, which this edition does not have.",
                                 probe["tag_title"])

    def test_jira_link_follows_the_feature_flag(self):
        self.system_settings(enable_jira=False)
        self.assertNotIn("configuration.jira", _leaf_keys(services.build_nav(user=self.admin)))
        self.system_settings(enable_jira=True)
        self.assertIn("configuration.jira", _leaf_keys(services.build_nav(user=self.admin)))

    def test_deprecated_items_carry_the_oss_deprecation_notice(self):
        # Upstream 3.6.0 removed every registered deprecation (Tool Types and Tool Configurations with it), so this
        # registers a stand-in for the nav item that names one.
        notice = Deprecation(key="pro_nav_test", title="Widgets", removal_version="3.7.0", notice_url="https://x.test")
        item = NavItem("configuration.widgets", "Widgets", "fa-hammer", ("note_type",), deprecation="pro_nav_test")
        with mock.patch.dict(deprecations._DEPRECATIONS, {"pro_nav_test": notice}):
            self.assertEqual(("deprecated", notice.message()), services._tag_for(item))
            self.assertIn("Widgets are deprecated", notice.message())
        with mock.patch.dict(deprecations._DEPRECATIONS, {"pro_nav_test": replace(notice, removed=True)}):
            self.assertEqual((None, ""), services._tag_for(item))
        self.assertEqual((None, ""), services._tag_for(item))  # not registered


@versioned_fixtures
class ShellNavActiveStateTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = Dojo_User.objects.get(username="admin")

    def _active(self, path):
        nav = services.build_nav(_request(path, self.admin))
        return [n["key"] for n in _all_nodes(nav) if n["active"]]

    def test_active_item_resolves_by_url_name(self):
        self.assertEqual(["findings.active"], self._active(reverse("open_findings")))
        self.assertEqual(["findings.all"], self._active(reverse("all_findings")))

    def test_similar_paths_do_not_activate_each_other(self):
        # /finding_group/open must not light up Findings > Active (no substring matching).
        self.assertEqual(["findings.groups"], self._active(reverse("open_finding_groups")))
        self.assertEqual(["findings.groups"], self._active(reverse("closed_finding_groups")))
        self.assertEqual(["organizations"], self._active(reverse("product_type")))
        self.assertEqual(["assets.all"], self._active(reverse("product")))

    def test_group_holding_the_current_page_is_open(self):
        nav = services.build_nav(_request(reverse("open_findings"), self.admin))
        findings = next(n for n in _all_nodes(nav) if n["key"] == "findings")
        engagements = next(n for n in _all_nodes(nav) if n["key"] == "engagements")
        self.assertTrue(findings["open"])
        self.assertFalse(engagements["open"])

    def test_pages_outside_the_registry_have_no_active_item(self):
        self.assertEqual([], self._active(reverse("view_profile")))

    def test_breadcrumb_falls_back_to_the_registry_path(self):
        request = _request(reverse("pro_settings_all"), self.admin)
        nav = services.build_nav(request)
        crumbs = services.build_breadcrumbs(request, nav)
        self.assertEqual(["All Settings"], [c["title"] for c in crumbs])
        self.assertTrue(crumbs[-1]["current"])
        request = _request(reverse("users"), self.admin)
        crumbs = services.build_breadcrumbs(request, services.build_nav(request))
        self.assertEqual(["Users"], [str(c["title"]) for c in crumbs])

    def test_home_has_no_breadcrumb_bar(self):
        request = _request(reverse("dashboard"), self.admin)
        self.assertEqual([], services.build_breadcrumbs(request, services.build_nav(request)))

    def test_breadcrumb_uses_the_session_trail_when_it_ends_here(self):
        path = reverse("open_findings")
        request = _request(path, self.admin)
        request.session = {"dojo_breadcrumbs": [
            {"title": "Home", "url": reverse("home")},
            {"title": "Custom Trail", "url": path},
        ]}
        crumbs = services.build_breadcrumbs(request, services.build_nav(request))
        self.assertEqual(["Custom Trail"], [c["title"] for c in crumbs])


@versioned_fixtures
class ShellNavRenderTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def test_rail_keeps_ids_existing_tests_rely_on(self):
        self.client.force_login(Dojo_User.objects.get(username="admin"))
        response = self.client.get(reverse("dashboard"))
        self.assertEqual(200, response.status_code)
        for marker in ('id="id_user_menu"', 'id="menu_configuration"', 'id="product_component_view"',
                       'id="alert_count"', 'id="alerts-dropdown"', 'id="simple_search"', 'id="simple_search_submit"',
                       'id="dd-nav-index"', 'id="dd-shell-config"'):
            self.assertContains(response, marker)

    def test_locked_items_have_no_link_and_plain_user_gets_no_admin_links(self):
        user = Dojo_User.objects.create_user(username="shell_nav_render_reader", password="not-a-real-secret")  # noqa: S106
        self.client.force_login(user)
        response = self.client.get(reverse("open_findings"))
        self.assertEqual(200, response.status_code)
        content = response.content.decode()
        self.assertIn("Not available in this edition", content)
        self.assertNotIn(f'href="{reverse("system_settings")}"', content)
        self.assertNotIn(f'href="{reverse("users")}"', content)
        self.assertNotIn(f'href="{reverse("celery_status")}"', content)
        self.assertNotIn('id="id_user_menu"', content)
