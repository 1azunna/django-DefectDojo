"""
Ticket Routing via Jira and the Two-Way Sync card (connectors-import.md "Ticket Routing", P9 9.5; owner decision
2026-12-02).

A read-mostly overview over the OSS ``JIRA_Project`` rows: one row per Jira instance and project key, with the assets
and engagements mapped to it that the viewer may see (archived ones hidden), the stored settings read-only, the push
error count of 9.5 and Edit links to the OSS asset and engagement pages. No Pro-owned Jira configuration and no writes.
The Two-Way Sync card shows whether the OSS Jira webhook is enabled (System Settings) and links to the OSS page.
"""
import re

from django.contrib.auth.models import Permission
from django.db import connection
from django.db.models.signals import post_init
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import resolve, reverse
from django.utils import timezone

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.jira.models import JIRA_Instance, JIRA_Project
from dojo.models import Dojo_User, Engagement, Product, System_Settings
from dojo.pro import hooks
from dojo.pro.connectors import jira_errors
from dojo.pro.rbac.models import Product_Member, Role, RolePermission
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_connectors_jira_errors import (
    JIRA_PASSWORD,
    JIRA_USER,
    WRITE_SQL,
    JiraErrorsWorld,
    assert_denied,
    push_error_model,
)

ROUTING = "pro_connectors_downstream_jira_routing"
MAPPING = "pro_connectors_downstream_jira_mapping"
WEBHOOK_SECRET = "mock-webhook-secret-5be1"  # a test placeholder, not a credential


def routing_url(**query):
    url = reverse(ROUTING)
    return url + ("?" + "&".join(f"{key}={value}" for key, value in query.items()) if query else "")


def mapping_url(iid, key):
    return reverse(MAPPING, args=[iid, key])


def rows_of(response):
    """{(instance id, project key): row} of the overview page."""
    return {(row["instance"].id, row["project_key"]): row for row in response.context["page"].object_list}


def per_request_noise_removed(content):
    """A page without what differs per request anyway: CSRF tokens, the session-timeout time, the request path."""
    content = re.sub(r"/connections/downstream/jira/\d+/mapping/[^\"'<\s]*", "<path>", content)
    content = re.sub(r'warningTime = "[0-9.]+"', "<time>", content)
    return re.sub(r"[A-Za-z0-9]{64}", "<csrf>", content)


def assignment_names(response):
    return [row["name"] for row in response.context["page"].object_list]


class RoutingWorld(JiraErrorsWorld):

    """
    JiraErrorsWorld (asset A seen by ``reader``, asset B hidden from it, both on instance "Acme Jira" key SEC) plus:
    A's engagement on key OPS, B alone on key HID, and A on key SEC of a second instance.
    """

    @classmethod
    def build_routing(cls):
        cls.build_jira()
        cls.engagement_a = cls.tests[cls.asset_a.pk].engagement
        cls.engagement_b = cls.tests[cls.asset_b.pk].engagement
        cls.project_ops = JIRA_Project.objects.create(jira_instance=cls.instance, project_key="OPS",
                                                      engagement=cls.engagement_a, enabled=True, component="Backend",
                                                      push_all_issues=True, push_notes=True,
                                                      close_transition_fields={"resolution": {"name": "Done"}})
        cls.project_hid = JIRA_Project.objects.create(jira_instance=cls.instance, project_key="HID",
                                                      engagement=cls.engagement_b, enabled=True)
        cls.other = JIRA_Instance.objects.create(
            configuration_name="Other Jira", url="https://other.example.com", username="u", password="p",  # noqa: S106 -- a test placeholder
            default_issue_type="Bug", epic_name_id=1, open_status_key=21, close_status_key=41,
            info_mapping_severity="Lowest", low_mapping_severity="Low", medium_mapping_severity="Medium",
            high_mapping_severity="High", critical_mapping_severity="Highest")
        # Asset C (seen by reader) pushes to the second instance; a product has one Jira project in OSS
        cls.asset_c = Product.objects.create(name="Jira Routing C", prod_type=cls.asset_a.prod_type, description="c")
        cls.asset_c.authorized_users.add(cls.reader)
        cls.project_other = JIRA_Project.objects.create(jira_instance=cls.other, project_key="SEC",
                                                        product=cls.asset_c, enabled=False)
        JIRA_Project.objects.filter(id=cls.project_a.id).update(component="Web", reopen_transition_fields={
            "labels": ["reopened"]})


class TicketRoutingPagesTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, RoutingWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_routing()

    def setUp(self):
        super().setUp()
        self.enable_jira()

    def test_rows_are_one_per_instance_and_key_and_scoped(self):
        self.client.force_login(self.reader)
        response = self.client.get(routing_url())
        self.assertEqual(200, response.status_code)
        rows = rows_of(response)
        self.assertEqual({(self.instance.id, "SEC"), (self.instance.id, "OPS"), (self.other.id, "SEC")}, set(rows))
        sec = rows[self.instance.id, "SEC"]
        self.assertEqual((1, 1, 0), (sec["assignments"], sec["assets"], sec["engagements"]))
        self.assertEqual([self.asset_a.name], [target["name"] for target in sec["targets"]])
        ops = rows[self.instance.id, "OPS"]
        self.assertEqual((1, 0, 1), (ops["assignments"], ops["assets"], ops["engagements"]))
        content = response.content.decode()
        for hidden in (self.asset_b.name, self.engagement_b.name, ">HID<"):
            self.assertNotIn(hidden, content)
        # A superuser sees both assets on SEC and the hidden key
        self.client.force_login(self.admin)
        rows = rows_of(self.client.get(routing_url()))
        self.assertEqual((2, 2, 0), (rows[self.instance.id, "SEC"]["assignments"],
                                     rows[self.instance.id, "SEC"]["assets"],
                                     rows[self.instance.id, "SEC"]["engagements"]))
        self.assertIn((self.instance.id, "HID"), rows)

    def test_instance_filter_and_tampering(self):
        self.client.force_login(self.reader)
        rows = rows_of(self.client.get(routing_url(instance=self.other.id)))
        self.assertEqual({(self.other.id, "SEC")}, set(rows))
        for bad in ("999999", "abc", "-1"):
            with self.subTest(instance=bad):
                self.assertEqual(404, self.client.get(routing_url(instance=bad)).status_code)

    def test_hidden_or_unknown_key_is_404_with_parity(self):
        self.client.force_login(self.reader)
        self.assertEqual(200, self.client.get(mapping_url(self.instance.id, "SEC")).status_code)
        responses = {
            "hidden key": self.client.get(mapping_url(self.instance.id, "HID")),
            "unknown key": self.client.get(mapping_url(self.instance.id, "NOPE")),
            "key of another instance": self.client.get(mapping_url(self.other.id, "OPS")),
            "unknown instance": self.client.get(mapping_url(999999, "SEC")),
            "overlong key": self.client.get(mapping_url(self.instance.id, "K" * 201)),
        }
        bodies = set()
        for name, response in responses.items():
            with self.subTest(name):
                self.assertEqual(404, response.status_code)
                bodies.add(per_request_noise_removed(response.content.decode()))
        self.assertEqual(1, len(bodies), "a hidden key must answer exactly like an unknown one")

    def test_assignments_are_scoped_and_show_the_stored_settings(self):
        self.client.force_login(self.reader)
        response = self.client.get(mapping_url(self.instance.id, "SEC"))
        self.assertEqual([self.asset_a.name], assignment_names(response))
        self.assertNotContains(response, self.asset_b.name)
        row = response.context["page"].object_list[0]
        self.assertEqual(("Web", False, True), (row["project"].component, row["project"].push_all_issues,
                                                row["project"].enabled))
        self.assertContains(response, "Only Explicitly Publish Changes to Target")
        self.assertContains(response, "reopened")  # the stored reopen transition fields
        self.assertContains(response, "Reopen Transition ID")
        self.assertEqual(user_has_permission(self.reader, self.asset_a, Permissions.Product_Edit),
                         reverse("edit_product", args=[self.asset_a.id]) in response.content.decode())
        # The engagement mapping: push-all, push notes, component and close fields as stored
        self.client.force_login(self.admin)
        response = self.client.get(mapping_url(self.instance.id, "OPS"))
        self.assertEqual([f"{self.asset_a.name} / {self.engagement_a.name}"], assignment_names(response))
        self.assertContains(response, "Automatically Link New and Update Existing Link on Finding Edit")
        self.assertContains(response, "Backend")
        self.assertContains(response, "Done")
        self.assertContains(response, reverse("edit_engagement", args=[self.engagement_a.id]))
        response = self.client.get(mapping_url(self.instance.id, "SEC"))
        self.assertEqual(sorted([self.asset_a.name, self.asset_b.name]), sorted(assignment_names(response)))
        self.assertContains(response, reverse("edit_product", args=[self.asset_b.id]))
        self.assertContains(response, reverse("edit_jira", args=[self.instance.id]))

    def test_instance_edit_link_needs_the_oss_change_permission(self):
        self.client.force_login(self.reader)  # holds dojo.view_jira_instance, not dojo.change_jira_instance
        response = self.client.get(mapping_url(self.instance.id, "SEC"))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, reverse("edit_jira", args=[self.instance.id]))
        self.reader.user_permissions.add(Permission.objects.get(codename="change_jira_instance"))
        self.reader = Dojo_User.objects.get(id=self.reader.id)  # drop the cached permissions
        self.client.force_login(self.reader)
        self.assertContains(self.client.get(mapping_url(self.instance.id, "SEC")),
                            reverse("edit_jira", args=[self.instance.id]))

    def test_archived_assets_engagements_and_projects_are_hidden(self):
        self.client.force_login(self.reader)
        Engagement.objects.filter(id=self.engagement_a.id).update(archived_at=timezone.now())
        self.assertNotIn((self.instance.id, "OPS"), rows_of(self.client.get(routing_url())))
        self.assertEqual(404, self.client.get(mapping_url(self.instance.id, "OPS")).status_code)
        JIRA_Project.objects.filter(id=self.project_other.id).update(archived_at=timezone.now())
        self.assertNotIn((self.other.id, "SEC"), rows_of(self.client.get(routing_url())))
        Product.objects.filter(id=self.asset_a.id).update(archived_at=timezone.now())
        self.assertEqual({}, rows_of(self.client.get(routing_url())))
        self.assertEqual(404, self.client.get(mapping_url(self.instance.id, "SEC")).status_code)
        # The superuser still sees the live asset B on SEC, never the archived asset A
        self.client.force_login(self.admin)
        sec = rows_of(self.client.get(routing_url()))[self.instance.id, "SEC"]
        self.assertEqual(([self.asset_b.name], 1), ([target["name"] for target in sec["targets"]], sec["assets"]))
        self.assertEqual([self.asset_b.name], assignment_names(self.client.get(mapping_url(self.instance.id, "SEC"))))

    def test_error_counts_are_the_viewers_push_errors(self):
        # OSS pushes a finding through its engagement's Jira project when there is one: OPS for A, HID for B
        hooks.jira_push_failed("JiraError HTTP 400", self.finding(self.asset_a, "Visible"), kind="push_failed")
        hooks.jira_push_failed("JiraError HTTP 400", self.finding(self.asset_b, "Hidden"), kind="push_failed")
        self.client.force_login(self.reader)
        response = self.client.get(routing_url())
        rows = rows_of(response)
        self.assertEqual((1, 0), (rows[self.instance.id, "OPS"]["errors"], rows[self.instance.id, "SEC"]["errors"]))
        self.assertContains(response, reverse("pro_connectors_downstream_jira_errors", args=[self.instance.id, "OPS"]))
        self.assertEqual(1, self.client.get(mapping_url(self.instance.id, "OPS")).context["errors"])
        self.client.force_login(self.admin)
        rows = rows_of(self.client.get(routing_url()))
        self.assertEqual((1, 1), (rows[self.instance.id, "OPS"]["errors"], rows[self.instance.id, "HID"]["errors"]))

    def test_pages_need_the_jira_view_permission(self):
        self.client.force_login(self.no_page)
        for url in (routing_url(), mapping_url(self.instance.id, "SEC")):
            with self.subTest(url=url):
                assert_denied(self, self.client.get(url))

    def test_nav_visibility_is_the_page_check(self):
        def downstream_node(user, url):
            request = RequestFactory().get(url)
            request.user, request.session, request.resolver_match = user, {}, resolve(url)
            nav = shell_services.build_nav(request)
            nodes = [node for section in nav["sections"] for node in section["items"]]
            while any(node.get("children") for node in nodes):
                nodes = [child for node in nodes for child in (node.get("children") or [node])]
            return {node["key"]: node for node in nodes}.get("downstream")

        for user in (self.reader, self.no_page, self.admin):
            for url in (routing_url(), mapping_url(self.instance.id, "SEC")):
                with self.subTest(user=user.username, url=url):
                    self.client.force_login(user)
                    opened = self.client.get(url).status_code == 200
                    node = downstream_node(user, url)
                    self.assertEqual(opened, node is not None)
                    if node is not None:
                        self.assertTrue(node["active"])

    def test_downstream_tile_links_to_ticket_routing(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_connectors_downstream"))
        self.assertContains(response, routing_url(instance=self.instance.id))
        self.assertContains(response, "Manage Mappings and Assignments")

    def test_get_pages_have_no_writes(self):
        self.client.force_login(self.reader)
        for url in (routing_url(), routing_url(instance=self.instance.id), mapping_url(self.instance.id, "SEC")):
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [query["sql"] for query in queries.captured_queries
                      if WRITE_SQL.search(query["sql"]) and "django_session" not in query["sql"]]
            self.assertEqual([], writes, url)
        for method in ("post", "put", "delete"):
            with self.subTest(method=method):
                self.assertEqual(405, getattr(self.client, method)(routing_url()).status_code)
                self.assertEqual(405, getattr(self.client, method)(mapping_url(self.instance.id, "SEC")).status_code)

    def test_query_counts_do_not_grow_with_mappings(self):
        self.client.force_login(self.reader)
        urls = (routing_url(), mapping_url(self.instance.id, "SEC"))
        for url in urls:
            self.client.get(url)  # warm per-process caches
        before = {}
        for url in urls:
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, self.client.get(url).status_code)
            before[url] = len(queries)
        for index in range(6):
            asset = Product.objects.create(name=f"Routing More {index}", prod_type=self.asset_a.prod_type,
                                           description="m")
            asset.authorized_users.add(self.reader)
            JIRA_Project.objects.create(jira_instance=self.instance, project_key="SEC", product=asset, enabled=True)
            JIRA_Project.objects.create(jira_instance=self.other, project_key=f"K{index}", product=asset)
            engagement = Engagement.objects.create(name=f"Routing E {index}", product=asset,
                                                   target_start=timezone.now(), target_end=timezone.now())
            JIRA_Project.objects.create(jira_instance=self.instance, project_key="OPS", engagement=engagement)
        for url in urls:
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, self.client.get(url).status_code)
            self.assertEqual(before[url], len(queries), [query["sql"] for query in queries.captured_queries])


def query_echo_removed(response):
    """A 404 page without the request's own ``?instance=`` value, which the page echoes."""
    return re.sub(r"instance=[^\"'&<\s]*", "instance=<value>", per_request_noise_removed(response.content.decode()))


def tile_menu_urls(response, instance):
    """The menu URLs of ``instance``'s tile on the Downstream page, or None when it has no tile."""
    for row in response.context["configured"]:
        if row.entry.key == "jira" and any(f"?instance={instance.id}" in item.url for item in row.menu):
            return [item.url for item in row.menu]
    return None


def tile_summary(response, instance):
    """
    {line key: (count, url)} of the summary lines ("mappings", "errors") on ``instance``'s Jira tile of the Downstream
    page, or None when it has no tile.
    """
    for row in response.context["configured"]:
        if row.entry.key == "jira" and any(f"?instance={instance.id}" in item.url for item in row.menu):
            return {line.key: (int(str(line.text).split()[0]), line.url)
                    for line in row.lines if getattr(line, "key", "") in {"mappings", "errors"}}
    return None


def errors_url(iid, key):
    return reverse("pro_connectors_downstream_jira_errors", args=[iid, key])


def fresh_get(test, user, *urls):
    """Each URL fetched by ``user`` in a new session, so breadcrumbs an earlier page stored cannot differ."""
    responses = []
    for url in urls:
        test.client.logout()
        test.client.force_login(user)
        responses.append(test.client.get(url))
    return responses


class TicketRoutingDecisionsTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, RoutingWorld, DojoTestCase):

    """
    Owner decisions 2026-12-08: the Jira tile summarizes (mappings the viewer can see, open push errors) and links to
    Ticket Routing instead of listing mappings; archived Jira projects hide their errors page and their errors.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_routing()

    def setUp(self):
        super().setUp()
        self.enable_jira()

    def downstream(self, user):
        self.client.force_login(user)
        response = self.client.get(reverse("pro_connectors_downstream"))
        self.assertEqual(200, response.status_code)
        return response

    def test_tile_counts_the_viewers_mappings_and_errors_and_links_to_ticket_routing(self):
        # OSS pushes a finding through its engagement's Jira project: OPS for A (seen), HID for B (hidden)
        hooks.jira_push_failed("JiraError HTTP 400", self.finding(self.asset_a, "Visible"), kind="push_failed")
        hooks.jira_push_failed("JiraError HTTP 400", self.finding(self.asset_b, "Hidden"), kind="push_failed")
        acme, other = routing_url(instance=self.instance.id), routing_url(instance=self.other.id)
        response = self.downstream(self.reader)
        self.assertEqual({"mappings": (2, acme), "errors": (1, acme)}, tile_summary(response, self.instance))
        self.assertEqual({"mappings": (1, other), "errors": (0, other)}, tile_summary(response, self.other))
        # Rendered as links to Ticket Routing
        self.assertContains(response, f'<a href="{acme}">2 Issue Tracker Mappings</a>')
        self.assertContains(response, f'<a href="{acme}">1 Error</a>')
        self.assertContains(response, f'<a href="{other}">1 Issue Tracker Mapping</a>')
        # The superuser also sees B's key HID and its error
        self.assertEqual({"mappings": (3, acme), "errors": (2, acme)},
                         tile_summary(self.downstream(self.admin), self.instance))

    def test_tile_lists_no_mapping_and_loads_no_jira_project(self):
        loaded = []

        def count(sender, instance, **kwargs):
            loaded.append(instance)

        post_init.connect(count, sender=JIRA_Project)
        try:
            response = self.downstream(self.reader)
        finally:
            post_init.disconnect(count, sender=JIRA_Project)
        self.assertEqual([], loaded)
        content = response.content.decode()
        for listed in (self.asset_a.name, self.asset_c.name, self.engagement_a.name, "data-pro-jira-errors"):
            self.assertNotIn(listed, content)

    def test_tile_mapping_count_leaves_out_archived_and_keyless_projects(self):
        JIRA_Project.objects.filter(id=self.project_other.id).update(archived_at=timezone.now())
        asset = Product.objects.create(name="Routing Keyless", prod_type=self.asset_a.prod_type, description="k")
        asset.authorized_users.add(self.reader)
        JIRA_Project.objects.create(jira_instance=self.instance, project_key="", product=asset, enabled=True)
        response = self.downstream(self.reader)
        self.assertEqual(2, tile_summary(response, self.instance)["mappings"][0])
        self.assertEqual(0, tile_summary(response, self.other)["mappings"][0])

    def test_downstream_query_count_does_not_grow_with_mappings(self):
        self.client.force_login(self.reader)
        url = reverse("pro_connectors_downstream")
        self.client.get(url)  # warm per-process caches
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(200, self.client.get(url).status_code)
        before = len(queries)
        for index in range(6):
            asset = Product.objects.create(name=f"Tile More {index}", prod_type=self.asset_a.prod_type,
                                           description="m")
            asset.authorized_users.add(self.reader)
            JIRA_Project.objects.create(jira_instance=self.instance, project_key=f"T{index}", product=asset)
            JIRA_Project.objects.create(jira_instance=self.other, project_key=f"U{index}", product=asset)
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(url)
        self.assertEqual(8, tile_summary(response, self.instance)["mappings"][0])
        self.assertEqual(before, len(queries), [query["sql"] for query in queries.captured_queries])

    def test_archived_jira_project_hides_its_errors_page_and_errors(self):
        # Reader sees asset A's SEC project only; B's SEC project is live and hidden from it
        # Different codes: the same instance, key and code would be one row (pro_conn_jira_err_unique)
        hooks.jira_push_failed("JiraError HTTP 503", self.project_a, kind="push_failed")
        hooks.jira_push_failed("JiraError HTTP 502", self.project_b, kind="push_failed")
        self.client.force_login(self.reader)
        self.assertEqual(200, self.client.get(errors_url(self.instance.id, "SEC")).status_code)
        self.assertEqual({(self.instance.id, "SEC"): 1}, jira_errors.counts_by_project(self.reader, [self.instance.id]))
        JIRA_Project.objects.filter(id=self.project_a.id).update(archived_at=timezone.now())
        archived, unknown = fresh_get(self, self.reader, errors_url(self.instance.id, "SEC"),
                                      errors_url(self.instance.id, "NOPE"))
        self.client.force_login(self.reader)
        self.assertEqual((404, 404), (archived.status_code, unknown.status_code))
        self.assertEqual(per_request_noise_removed(unknown.content.decode()),
                         per_request_noise_removed(archived.content.decode()))
        self.assertEqual({}, jira_errors.counts_by_project(self.reader, [self.instance.id]))
        self.assertEqual(0, tile_summary(self.downstream(self.reader), self.instance)["errors"][0])
        # The superuser keeps B's live SEC project: its page lists B's row only, and every count agrees
        self.client.force_login(self.admin)
        b_row = push_error_model().objects.get(jira_project=self.project_b)
        response = self.client.get(errors_url(self.instance.id, "SEC"))
        self.assertEqual(200, response.status_code)
        self.assertEqual([b_row.id], [row.id for row in response.context["page"].object_list])
        self.assertEqual({(self.instance.id, "SEC"): 1}, jira_errors.counts_by_project(self.admin, [self.instance.id]))
        self.assertEqual(1, self.client.get(mapping_url(self.instance.id, "SEC")).context["errors"])
        self.assertEqual(1, tile_summary(self.downstream(self.admin), self.instance)["errors"][0])

    def test_archived_jira_project_hides_its_finding_errors(self):
        # A finding of asset A pushes through its engagement's project OPS; archiving OPS hides its row everywhere
        finding = self.finding(self.asset_a, "On OPS")
        hooks.jira_push_failed("JiraError HTTP 400", finding, kind="push_failed")
        self.client.force_login(self.admin)
        self.assertEqual(1, len(self.client.get(errors_url(self.instance.id, "OPS")).context["page"].object_list))
        JIRA_Project.objects.filter(id=self.project_ops.id).update(archived_at=timezone.now())
        self.assertEqual(404, self.client.get(errors_url(self.instance.id, "OPS")).status_code)
        self.assertEqual([], list(jira_errors.authorized_errors(self.admin)))
        self.assertEqual(0, tile_summary(self.downstream(self.admin), self.instance)["errors"][0])
        self.assertEqual(1, push_error_model().objects.count())  # hidden, not deleted


class TicketRoutingFollowupsTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, RoutingWorld, DojoTestCase):

    """Instance id parsing, Jira projects with no instance, credentials never rendered, tile Edit/Delete links."""

    @classmethod
    def setUpTestData(cls):
        cls.build_routing()

    def setUp(self):
        super().setUp()
        self.enable_jira()
        self.client.raise_request_exception = False  # a crash must show up as a status, not as a test error

    def test_instance_query_accepts_only_ascii_digits_in_the_id_range(self):
        self.client.force_login(self.reader)
        unknown = self.client.get(reverse(ROUTING), {"instance": "999999"})
        self.assertEqual(404, unknown.status_code)
        for bad in ("\u00b2", "\u0661", "\uff11", "999999999999", "2147483648", "0", " 1", "+1"):
            with self.subTest(instance=bad):
                response = self.client.get(reverse(ROUTING), {"instance": bad})
                self.assertEqual(404, response.status_code)
                self.assertEqual(query_echo_removed(unknown), query_echo_removed(response))
        self.assertEqual(200, self.client.get(reverse(ROUTING), {"instance": str(self.other.id)}).status_code)

    def test_instance_id_in_the_path_out_of_range_is_404(self):
        self.client.force_login(self.reader)
        unknown = self.client.get(mapping_url(999999, "SEC"))
        self.assertEqual(404, unknown.status_code)
        for iid in (999999999999, 2147483648, 0):
            with self.subTest(iid=iid):
                response = self.client.get(mapping_url(iid, "SEC"))
                self.assertEqual(404, response.status_code)
                self.assertEqual(per_request_noise_removed(unknown.content.decode()),
                                 per_request_noise_removed(response.content.decode()))
                errors = self.client.get(reverse("pro_connectors_downstream_jira_errors", args=[iid, "SEC"]))
                self.assertEqual(404, errors.status_code)

    def test_jira_project_with_no_instance_is_left_out(self):
        asset = Product.objects.create(name="Routing No Instance", prod_type=self.asset_a.prod_type, description="n")
        asset.authorized_users.add(self.reader)
        JIRA_Project.objects.create(jira_instance=None, project_key="NOI", product=asset, enabled=True)
        for user in (self.reader, self.admin):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.get(routing_url())
                self.assertEqual(200, response.status_code)
                self.assertNotIn("NOI", {key for _iid, key in rows_of(response)})
                self.assertEqual(200, self.client.get(routing_url(instance=self.instance.id)).status_code)

    def test_instance_credentials_and_url_path_are_never_rendered(self):
        JIRA_Instance.objects.filter(id=self.instance.id).update(
            url="https://svc-login:url-secret-9c1e@acme.example.com/jira-path-secret-4d2/?token=q-secret-77")
        secrets = (JIRA_PASSWORD, JIRA_USER, "svc-login", "url-secret-9c1e", "jira-path-secret-4d2", "q-secret-77")
        for user in (self.reader, self.admin):
            self.client.force_login(user)
            for url in (routing_url(), routing_url(instance=self.instance.id), mapping_url(self.instance.id, "SEC"),
                        mapping_url(self.instance.id, "OPS")):
                with self.subTest(user=user.username, url=url):
                    response = self.client.get(url)
                    self.assertEqual(200, response.status_code)
                    content = response.content.decode()
                    for secret in secrets:
                        self.assertNotIn(secret, content)

    def test_tile_edit_and_delete_follow_the_oss_jira_permissions(self):
        edit, delete = reverse("edit_jira", args=[self.instance.id]), reverse("delete_jira", args=[self.instance.id])

        def links(user):
            self.client.force_login(Dojo_User.objects.get(id=user.id))  # fresh permission cache
            urls = tile_menu_urls(self.client.get(reverse("pro_connectors_downstream")), self.instance)
            self.assertIsNotNone(urls, "no Jira tile for the instance")
            return (edit in urls, delete in urls)

        self.assertEqual((False, False), links(self.reader))
        self.reader.user_permissions.add(Permission.objects.get(codename="change_jira_instance"))
        self.assertEqual((True, False), links(self.reader))
        self.reader.user_permissions.add(Permission.objects.get(codename="delete_jira_instance"))
        self.assertEqual((True, True), links(self.reader))
        self.reader.user_permissions.remove(Permission.objects.get(codename="change_jira_instance"))
        self.assertEqual((False, True), links(self.reader))
        self.assertEqual((True, True), links(self.admin))


class TwoWaySyncCardTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, RoutingWorld, DojoTestCase):

    """The card shows the OSS webhook setting and links to the OSS System Settings page; it changes nothing."""

    @classmethod
    def setUpTestData(cls):
        cls.build_routing()

    def setUp(self):
        super().setUp()
        self.enable_jira()

    @staticmethod
    def set_webhook(*, enabled):
        System_Settings.objects.filter(pk=System_Settings.objects.get().pk).update(
            enable_jira_web_hook=enabled, jira_webhook_secret=WEBHOOK_SECRET)

    def card_state(self, response):
        match = re.search(r'data-pro-two-way-state="(on|off)"', response.content.decode())
        self.assertIsNotNone(match, "no Two-Way Sync card")
        return match.group(1)

    def test_card_reflects_the_oss_setting(self):
        self.client.force_login(self.reader)
        self.set_webhook(enabled=False)
        response = self.client.get(routing_url())
        self.assertEqual("off", self.card_state(response))
        self.assertContains(response, "Changes made to tickets in Jira (closed, reopened, commented) come back to "
                                      "their Findings.")
        self.set_webhook(enabled=True)
        self.assertEqual("on", self.card_state(self.client.get(routing_url())))
        self.set_webhook(enabled=False)
        self.assertEqual("off", self.card_state(self.client.get(routing_url())))

    def test_card_never_shows_the_secret_and_links_settings_for_superusers_only(self):
        self.set_webhook(enabled=True)
        settings_url = reverse("system_settings")
        self.client.force_login(self.reader)
        response = self.client.get(routing_url())
        self.assertNotContains(response, WEBHOOK_SECRET)
        self.assertNotContains(response, f'href="{settings_url}"')
        self.client.force_login(self.admin)
        response = self.client.get(routing_url())
        self.assertNotContains(response, WEBHOOK_SECRET)
        self.assertContains(response, f'href="{settings_url}"')
        # One receiver: the card offers no toggle of its own and no form that could post anywhere
        self.assertNotContains(response, "Turn On Two-Way Sync")
        card = re.search(r"<section[^>]*data-pro-two-way-sync.*?</section>", response.content.decode(), re.DOTALL)
        self.assertIsNotNone(card)
        self.assertNotIn("<form", card.group(0))


@override_settings(PRO_RBAC_ENABLED=True)
class TicketRoutingRbacTest(RbacShadowMixin, PinnedRulesListenerMixin, JiraErrorsWorld, RbacWorld, DojoTestCase):

    """With RBAC on, a Reader of A1 sees A1's assignments only; engagement rows need Engagement_View."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("jrout")
        cls.build_jira()
        cls.viewer = cls.direct["Reader"]
        cls.viewer.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        for asset in (cls.a1, cls.b1):
            JIRA_Project.objects.create(jira_instance=cls.instance, project_key="RB", product=asset, enabled=True)
        JIRA_Project.objects.create(jira_instance=cls.instance, project_key="RBE",
                                    engagement=cls.engagements[cls.a1.pk], enabled=True)

    def test_rbac_reader_sees_only_its_assets(self):
        self.client.force_login(self.viewer)
        rows = rows_of(self.client.get(routing_url()))
        self.assertEqual(([self.a1.name], 1), ([target["name"] for target in rows[self.instance.id, "RB"]["targets"]],
                                               rows[self.instance.id, "RB"]["assets"]))
        self.assertEqual([self.a1.name], assignment_names(self.client.get(mapping_url(self.instance.id, "RB"))))
        self.assertIn((self.instance.id, "RBE"), rows)
        self.client.force_login(self.outsider)
        assert_denied(self, self.client.get(routing_url()))

    def test_edit_links_follow_the_edit_permission(self):
        edit_asset = reverse("edit_product", args=[self.a1.id])
        edit_engagement = reverse("edit_engagement", args=[self.engagements[self.a1.pk].id])
        # A Reader views A1 but may not edit it: no Edit links
        self.assertFalse(user_has_permission(self.viewer, self.a1, Permissions.Product_Edit))
        self.client.force_login(self.viewer)
        self.assertNotContains(self.client.get(mapping_url(self.instance.id, "RB")), edit_asset)
        self.assertNotContains(self.client.get(mapping_url(self.instance.id, "RBE")), edit_engagement)
        # An Owner of A1 may: both links
        owner = self.direct["Owner"]
        owner.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        self.client.force_login(owner)
        self.assertContains(self.client.get(mapping_url(self.instance.id, "RB")), edit_asset)
        self.assertContains(self.client.get(mapping_url(self.instance.id, "RBE")), edit_engagement)

    def test_engagement_rows_need_engagement_view(self):
        asset_only = Role.objects.create(name="jrout Asset Viewer Only")
        RolePermission.objects.create(role=asset_only, permission=Permissions.Product_View)
        viewer = Dojo_User.objects.create(username="jrout-asset-only")
        viewer.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        Product_Member.objects.create(product=self.a1, user=viewer, role=asset_only)
        self.client.force_login(viewer)
        rows = rows_of(self.client.get(routing_url()))
        self.assertIn((self.instance.id, "RB"), rows)
        self.assertNotIn((self.instance.id, "RBE"), rows)
        self.assertEqual(404, self.client.get(mapping_url(self.instance.id, "RBE")).status_code)

    def test_dual_populated_project_needs_engagement_view(self):
        # OSS can store a Jira project with both an asset and an engagement: it is the engagement's
        engagement = Engagement.objects.create(name="jrout dual", product=self.a1, target_start=timezone.now(),
                                               target_end=timezone.now())
        JIRA_Project.objects.create(jira_instance=self.instance, project_key="RBD", product=self.a1,
                                    engagement=engagement, enabled=True)
        asset_only = Role.objects.create(name="jrout Asset Viewer Only Dual")
        RolePermission.objects.create(role=asset_only, permission=Permissions.Product_View)
        viewer = Dojo_User.objects.create(username="jrout-asset-only-dual")
        viewer.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        Product_Member.objects.create(product=self.a1, user=viewer, role=asset_only)
        self.client.force_login(viewer)
        rows = rows_of(self.client.get(routing_url()))
        self.assertIn((self.instance.id, "RB"), rows)
        self.assertNotIn((self.instance.id, "RBD"), rows)
        self.assertEqual(404, self.client.get(mapping_url(self.instance.id, "RBD")).status_code)
        self.assertEqual(404, self.client.get(
            reverse("pro_connectors_downstream_jira_errors", args=[self.instance.id, "RBD"])).status_code)
        # The Reader of A1 holds Engagement_View: it sees the row
        self.client.force_login(self.viewer)
        self.assertIn((self.instance.id, "RBD"), rows_of(self.client.get(routing_url())))
        self.assertEqual(200, self.client.get(mapping_url(self.instance.id, "RBD")).status_code)
        self.assertEqual(200, self.client.get(errors_url(self.instance.id, "RBD")).status_code)

    def asset_only_viewer(self, name):
        """A user whose custom role on A1 grants Product_View but not Engagement_View."""
        role = Role.objects.create(name=f"{name} role")
        RolePermission.objects.create(role=role, permission=Permissions.Product_View)
        viewer = Dojo_User.objects.create(username=name)
        viewer.user_permissions.add(Permission.objects.get(codename="view_jira_instance"))
        Product_Member.objects.create(product=self.a1, user=viewer, role=role)
        return viewer

    def test_dual_populated_project_errors_need_engagement_view(self):
        # A project-level error of a row stored with both an asset and an engagement is the engagement's
        engagement = Engagement.objects.create(name="jrout dual errors", product=self.a1,
                                               target_start=timezone.now(), target_end=timezone.now())
        dual = JIRA_Project.objects.create(jira_instance=self.instance, project_key="RBD", product=self.a1,
                                           engagement=engagement, enabled=True)
        hooks.jira_push_failed("JiraError HTTP 503", dual, kind="push_failed")
        row = push_error_model().objects.get(jira_project=dual)
        viewer = self.asset_only_viewer("jrout-asset-only-dual-errors")
        self.assertNotIn(row, jira_errors.authorized_errors(viewer))
        self.assertNotIn((self.instance.id, "RBD"), jira_errors.counts_by_project(viewer, [self.instance.id]))
        self.client.force_login(viewer)
        self.assertEqual(0, tile_summary(self.client.get(reverse("pro_connectors_downstream")),
                                         self.instance)["errors"][0])
        # The Reader of A1 holds Engagement_View: the errors page lists the row
        self.client.force_login(self.viewer)
        response = self.client.get(errors_url(self.instance.id, "RBD"))
        self.assertEqual(200, response.status_code)
        self.assertEqual([row.id], [item.id for item in response.context["page"].object_list])
        self.assertEqual(1, tile_summary(self.client.get(reverse("pro_connectors_downstream")),
                                         self.instance)["errors"][0])

    def test_tile_counts_follow_rbac(self):
        hooks.jira_push_failed("JiraError HTTP 400", self.findings[self.a1.pk], kind="push_failed")
        hooks.jira_push_failed("JiraError HTTP 400", self.findings[self.b1.pk], kind="push_failed")
        acme = routing_url(instance=self.instance.id)
        self.client.force_login(self.viewer)  # Reader of A1: RB and RBE, A1's error only
        self.assertEqual({"mappings": (2, acme), "errors": (1, acme)},
                         tile_summary(self.client.get(reverse("pro_connectors_downstream")), self.instance))
        self.client.force_login(self.asset_only_viewer("jrout-asset-only-tile"))  # no Engagement_View: RB only
        self.assertEqual(1, tile_summary(self.client.get(reverse("pro_connectors_downstream")),
                                         self.instance)["mappings"][0])

    def test_archived_jira_project_hides_its_errors_page_and_errors(self):
        project = JIRA_Project.objects.get(jira_instance=self.instance, project_key="RB", product=self.a1)
        hooks.jira_push_failed("JiraError HTTP 503", project, kind="push_failed")
        self.client.force_login(self.viewer)
        self.assertEqual(200, self.client.get(errors_url(self.instance.id, "RB")).status_code)
        JIRA_Project.objects.filter(id=project.id).update(archived_at=timezone.now())
        archived, unknown = fresh_get(self, self.viewer, errors_url(self.instance.id, "RB"),
                                      errors_url(self.instance.id, "NOPE"))
        self.client.force_login(self.viewer)
        self.assertEqual((404, 404), (archived.status_code, unknown.status_code))
        self.assertEqual(per_request_noise_removed(unknown.content.decode()),
                         per_request_noise_removed(archived.content.decode()))
        self.assertEqual({}, jira_errors.counts_by_project(self.viewer, [self.instance.id]))
        self.assertEqual(0, tile_summary(self.client.get(reverse("pro_connectors_downstream")),
                                         self.instance)["errors"][0])

    def test_tile_edit_and_delete_follow_the_oss_jira_permissions(self):
        edit, delete = reverse("edit_jira", args=[self.instance.id]), reverse("delete_jira", args=[self.instance.id])

        def links(user):
            self.client.force_login(Dojo_User.objects.get(id=user.id))  # fresh permission cache
            urls = tile_menu_urls(self.client.get(reverse("pro_connectors_downstream")), self.instance)
            self.assertIsNotNone(urls, "no Jira tile for the instance")
            return (edit in urls, delete in urls)

        self.assertEqual((False, False), links(self.viewer))
        self.viewer.user_permissions.add(Permission.objects.get(codename="change_jira_instance"))
        self.assertEqual((True, False), links(self.viewer))
        self.viewer.user_permissions.add(Permission.objects.get(codename="delete_jira_instance"))
        self.assertEqual((True, True), links(self.viewer))
