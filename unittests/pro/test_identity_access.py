"""
Access Administration, read-only (P4 4.4; owner answer Q7): the user Access page and the Permission Audit, computed
from OSS authorization. Parity with get_authorized_products, who may look, viewer scoping, flags, bounded reads that
write nothing, and the CSV export.
"""
import csv
import io
import operator
import re
from datetime import timedelta

from django.contrib.auth.models import Group, Permission
from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, Product, Product_Type, System_Settings
from dojo.pro.identity import access, service_users
from dojo.pro.shell import services as shell_services
from dojo.product.queries import get_authorized_products
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)


def _view_users_permission():
    return Permission.objects.get(content_type__app_label="auth", codename="view_user")


class AccessWorld(DojoTestCase):

    """
    Two Organizations (PT1: assets A, B; PT2: asset C) and an unrelated asset D in PT3. Users: a superuser, a staff
    user, a direct member of A, a member of PT1, a member of PT1 and directly of C, an outsider, a disabled member of
    A, a service user on B, and an auditor (not staff) holding auth.view_user and membership of A only.
    """

    @classmethod
    def setUpTestData(cls):
        now = timezone.now()
        cls.admin = Dojo_User.objects.create(username="ac-admin", is_superuser=True, is_staff=True, last_login=now)
        cls.staff = Dojo_User.objects.create(username="ac-staff", is_staff=True, last_login=now)
        cls.direct = Dojo_User.objects.create(username="ac-direct", last_login=now)
        cls.org_member = Dojo_User.objects.create(username="ac-org-member", last_login=now - timedelta(days=91))
        cls.mixed = Dojo_User.objects.create(username="ac-mixed", first_name="Mia", last_name="Mixed", last_login=now)
        cls.outsider = Dojo_User.objects.create(username="ac-outsider", last_login=now)
        cls.disabled = Dojo_User.objects.create(username="ac-disabled", is_active=False, last_login=now)
        cls.auditor = Dojo_User.objects.create(username="ac-auditor", last_login=now)
        cls.auditor.user_permissions.add(_view_users_permission())
        cls.pt1 = Product_Type.objects.create(name="AC Org One")
        cls.pt2 = Product_Type.objects.create(name="AC Org Two")
        cls.pt3 = Product_Type.objects.create(name="AC Org Three")
        cls.asset_a = Product.objects.create(name="AC Asset A", prod_type=cls.pt1, description="a")
        cls.asset_b = Product.objects.create(name="AC Asset B", prod_type=cls.pt1, description="b")
        cls.asset_c = Product.objects.create(name="AC Asset C", prod_type=cls.pt2, description="c")
        cls.asset_d = Product.objects.create(name="AC Asset D", prod_type=cls.pt3, description="d")
        cls.asset_a.authorized_users.add(cls.direct, cls.disabled, cls.auditor, cls.mixed)
        cls.pt1.authorized_users.add(cls.org_member, cls.mixed)
        cls.asset_c.authorized_users.add(cls.mixed)

    def setUp(self):
        super().setUp()
        System_Settings.objects.update(read_only_mode=False)
        cache.clear()
        reset_l1_cache()
        self.service_user, _token = service_users.create(label="AC Scanner", username="svc-ac-scanner",
                                                         acting_user=self.admin)
        self.asset_b.authorized_users.add(self.service_user.user)

    def access_page(self, viewer, target, **params):
        self.client.force_login(viewer)
        return self.client.get(reverse("pro_user_access", args=(target.pk,)), params)

    @staticmethod
    def all_rows(table_function, target, viewer, **kwargs):
        rows, page = [], 1
        while True:
            table = table_function(target, viewer, page=page, **kwargs)
            rows += table.rows
            if page >= table.num_pages:
                return rows
            page += 1


class AccessParityTest(AccessWorld):

    """The Access page's Assets and Organizations are what OSS authorization returns, for every kind of user."""

    def targets(self):
        # OSS 3.5 has no global roles (dojo/authorization/authorization.py), so no global-role user exists to test.
        return [self.admin, self.staff, self.direct, self.org_member, self.mixed, self.outsider, self.disabled,
                self.auditor, self.service_user.user]

    def test_asset_and_organization_tables_match_oss_authorization(self):
        product_count = Product.objects.count()
        for target in self.targets():
            with self.subTest(user=target.username):
                oss_assets = set(get_authorized_products(Permissions.Product_View, user=target)
                                 .values_list("id", flat=True))
                oss_organizations = set(access.authorized_organizations(target).values_list("id", flat=True))
                asset_rows = self.all_rows(access.asset_table, target, self.admin)
                organization_rows = self.all_rows(access.organization_table, target, self.admin)
                if access.reaches_everything(target):
                    self.assertIn(target, (self.admin, self.staff))
                    self.assertEqual(product_count, len(oss_assets))
                    # The tables list the explicit grants (none here); the summary says they reach everything.
                    self.assertEqual([], asset_rows)
                    self.assertTrue(access.summary(target).reaches_everything)
                else:
                    self.assertEqual(oss_assets, {row["id"] for row in asset_rows})
                    self.assertEqual(oss_organizations, {row["id"] for row in organization_rows})
                    self.assertFalse(access.summary(target).reaches_everything)
                    self.assertLess(len(oss_assets), product_count)
        expected = {self.direct: {self.asset_a.pk}, self.org_member: {self.asset_a.pk, self.asset_b.pk},
                    self.mixed: {self.asset_a.pk, self.asset_b.pk, self.asset_c.pk}, self.outsider: set(),
                    self.disabled: {self.asset_a.pk}, self.service_user.user: {self.asset_b.pk}}
        for target, ids in expected.items():
            self.assertEqual(ids, {row["id"] for row in self.all_rows(access.asset_table, target, self.admin)})

    def test_audit_counts_match_oss_authorization(self):
        rows = {user.pk: user for user in access.audit_users(self.admin, status="all")}
        for target in self.targets():
            with self.subTest(user=target.username):
                row = rows[target.pk]
                if access.reaches_everything(row):
                    continue
                self.assertEqual(get_authorized_products(Permissions.Product_View, user=target).count(),
                                 row.audit_assets)
                self.assertEqual(access.authorized_organizations(target).count(), row.audit_organizations)

    def test_each_way_an_asset_is_reached_is_its_own_row(self):
        rows = self.all_rows(access.asset_table, self.mixed, self.admin)
        self.assertEqual([("AC Asset A", "direct", ""), ("AC Asset A", "organization", "AC Org One"),
                          ("AC Asset B", "organization", "AC Org One"), ("AC Asset C", "direct", "")],
                         [(row["name"], row["via"], row["via_name"]) for row in rows])
        only_org = self.all_rows(access.asset_table, self.mixed, self.admin, via="organization")
        self.assertEqual({"organization"}, {row["via"] for row in only_org})
        self.assertEqual(2, len(only_org))
        searched = access.asset_table(self.mixed, self.admin, query="asset c")
        self.assertEqual(["AC Asset C"], [row["name"] for row in searched.rows])
        self.assertEqual(3, searched.total)  # distinct Assets: A is reached twice but counted once

    def test_archived_access_is_shown_and_marked(self):
        Product.objects.filter(pk=self.asset_b.pk).update(archived_at=timezone.now())
        rows = self.all_rows(access.asset_table, self.org_member, self.admin)
        self.assertEqual({self.asset_a.pk: False, self.asset_b.pk: True}, {row["id"]: row["archived"] for row in rows})
        self.assertEqual(set(get_authorized_products(Permissions.Product_View, user=self.org_member)
                             .values_list("id", flat=True)), {row["id"] for row in rows})
        response = self.access_page(self.admin, self.org_member)
        self.assertContains(response, "Archived. OSS authorization still grants this access.")


class AccessVisibilityTest(AccessWorld):

    """Pro's rule: your own page; anyone's for superusers and users who may view users; 404 for everyone else."""

    def test_who_may_open_an_access_page(self):
        cases = [(self.direct, self.direct, 200), (self.direct, self.mixed, 404), (self.outsider, self.direct, 404),
                 (self.org_member, self.admin, 404), (self.staff, self.mixed, 200), (self.admin, self.mixed, 200),
                 (self.auditor, self.mixed, 200), (self.admin, self.service_user.user, 200)]
        for viewer, target, status in cases:
            with self.subTest(viewer=viewer.username, target=target.username):
                self.assertEqual(status, self.access_page(viewer, target).status_code)
        self.client.force_login(self.admin)
        self.assertEqual(404, self.client.get(reverse("pro_user_access", args=(999999,))).status_code)
        self.client.force_login(self.direct)
        own = self.client.get(reverse("pro_my_access"))
        self.assertEqual(200, own.status_code)
        self.assertEqual(self.direct, own.context["target"])
        self.client.logout()
        response = self.client.get(reverse("pro_user_access", args=(self.direct.pk,)))
        self.assertEqual(302, response.status_code)
        self.assertIn(reverse("login"), response["Location"])

    def test_who_may_open_the_permission_audit(self):
        for viewer, status in ((self.admin, 200), (self.staff, 200), (self.auditor, 200), (self.direct, 404),
                               (self.outsider, 404)):
            with self.subTest(viewer=viewer.username):
                self.client.force_login(viewer)
                self.assertEqual(status, self.client.get(reverse("pro_permission_audit")).status_code)
                self.assertEqual(status, self.client.get(reverse("pro_permission_audit_export")).status_code)

    def test_nav_shows_the_audit_to_auditors_and_my_access_to_everyone(self):
        def keys(user):
            return {node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}
        for user, audit in ((self.admin, True), (self.staff, True), (self.auditor, True), (self.direct, False)):
            with self.subTest(user=user.username):
                self.assertEqual(audit, "users_permissions.permission_audit" in keys(user))
                self.assertIn("system.my_access", keys(user))

    def test_viewer_sees_only_their_own_reach(self):
        # The auditor reaches asset A only. ac-mixed reaches A (direct and through AC Org One), B (through AC Org
        # One) and C (direct), and is a member of AC Org One.
        response = self.access_page(self.auditor, self.mixed)
        assets, organizations = response.context["assets"], response.context["organizations"]
        self.assertEqual([("AC Asset A", "direct", None, ""), ("AC Asset A", "organization", None, "")],
                         [(row["name"], row["via"], row["via_id"], row["via_name"]) for row in assets.rows])
        self.assertEqual((2, 1), (assets.count, assets.total))
        self.assertEqual(([], 0), (organizations.rows, organizations.total))
        for name in ("AC Asset B", "AC Asset C", "AC Org One", "AC Org Two"):
            self.assertNotContains(response, name)
        self.assertContains(response, "Only access within your own reach is shown.")
        self.assertContains(response, "one you cannot see")
        # A superuser sees every row, Organization names included, and no limited-view note.
        full_response = self.access_page(self.admin, self.mixed)
        full = full_response.context["assets"]
        self.assertEqual((4, 3), (full.count, full.total))
        self.assertIn("AC Org One", {row["via_name"] for row in full.rows})
        self.assertNotContains(full_response, "Only access within your own reach is shown.")
        self.assertNotContains(self.access_page(self.mixed, self.mixed), "Only access within your own reach is shown.")
        # The audit counts only what the auditor can see.
        self.client.force_login(self.auditor)
        audit = self.client.get(reverse("pro_permission_audit"), {"q": "ac-mixed"})
        row = next(row["user"] for row in audit.context["rows"] if row["user"].pk == self.mixed.pk)
        self.assertEqual((1, 0), (row.audit_assets, row.audit_organizations))

    def test_limited_view_shows_no_count_of_hidden_access(self):
        # ac-mixed also reaches five Assets outside the auditor's reach: 9 rows, 8 Assets, 7 of them (7 rows) hidden.
        for index in range(5):
            hidden = Product.objects.create(name=f"AC Hidden {index}", prod_type=self.pt3, description="h")
            hidden.authorized_users.add(self.mixed)
        response = self.access_page(self.auditor, self.mixed)
        self.assertEqual(200, response.status_code)
        body = response.content.decode()
        self.assertNotIn("more you cannot see", body)
        self.assertNotIn("data-pro-access-hidden", body)
        for table in ("assets", "organizations"):
            self.assertFalse(hasattr(response.context[table], "hidden"), table)
        # Every number on the page's access cards is one the auditor can see: 1 Asset in 2 rows, 0 Organizations.
        cards = body[body.index("data-pro-access>"):body.index("data-pro-access-groups")]
        self.assertEqual(set(), set(re.findall(r"\d+", re.sub(r"<[^>]+>", " ", cards))) - {"0", "1", "2"})
        self.assertContains(response, "data-pro-access-total>1<")
        self.assertContains(response, "data-pro-access-total>0<")
        # No Access needs the whole of a user's access, so a limited viewer is never shown it, on either page.
        self.assertNotIn("no_access", self.access_page(self.auditor, self.outsider).context["summary"].flags)
        self.assertIn("no_access", self.access_page(self.admin, self.outsider).context["summary"].flags)
        self.client.force_login(self.auditor)
        audit = self.client.get(reverse("pro_permission_audit"), {"q": "ac-outsider"})
        self.assertEqual([("ac-outsider", [])],
                         [(row["user"].username, [flag["key"] for flag in row["flags"]]) for row in audit.context["rows"]])


class AccessSummaryTest(AccessWorld):
    def test_flags_follow_pro_definitions(self):
        now = timezone.now()
        Dojo_User.objects.filter(pk=self.outsider.pk).update(last_login=now - timedelta(days=89))
        Dojo_User.objects.filter(pk=self.disabled.pk).update(last_login=None)
        expected = {self.admin: ["elevated"], self.staff: ["elevated"], self.direct: [],
                    self.org_member: ["inactive"], self.outsider: ["no_access"], self.disabled: ["inactive"],
                    self.auditor: ["elevated"]}
        audit = {user.pk: user for user in access.audit_users(self.admin, status="all")}
        for user, flags in expected.items():
            with self.subTest(user=user.username):
                user.refresh_from_db()
                self.assertEqual(flags, access.summary(user).flags)
                self.assertEqual(flags, access.audit_flags(audit[user.pk]))
        # A member of an Organization with no Assets still has access (Pro: an Organization role).
        empty = Product_Type.objects.create(name="AC Empty Org")
        empty.authorized_users.add(self.outsider)
        self.assertEqual([], access.summary(Dojo_User.objects.get(pk=self.outsider.pk)).flags)

    def test_configuration_permissions_list_direct_and_group_sources(self):
        group = Group.objects.create(name="AC Config Group")
        add_type = Permission.objects.get(content_type__app_label="dojo", codename="add_product_type")
        group.permissions.add(add_type, _view_users_permission())
        self.direct.groups.add(group)
        rows, count = access.configuration_permissions(self.direct)
        self.assertEqual(2, count)
        self.assertEqual([("dojo", "add_product_type", "group", "AC Config Group"),
                          ("auth", "view_user", "group", "AC Config Group")],
                         sorted(((row["content_type__app_label"], row["codename"], row["via"], row["via_name"])
                                 for row in rows), key=operator.itemgetter(1)))
        rows, count = access.configuration_permissions(self.auditor)
        self.assertEqual((1, [("auth", "view_user", "direct")]), (count, [
            (row["content_type__app_label"], row["codename"], row["via"]) for row in rows]))
        self.assertEqual((None, None), access.configuration_permissions(self.staff))
        response = self.access_page(self.admin, self.direct)
        self.assertContains(response, 'data-pro-access-permissions="2"')
        self.assertContains(response, "Group: AC Config Group")


class AccessReadsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, AccessWorld):
    def test_reads_write_nothing_and_cost_the_same_whatever_a_user_holds(self):
        many = Dojo_User.objects.create(username="ac-many", last_login=timezone.now())
        organization = Product_Type.objects.create(name="AC Big Org")
        organization.authorized_users.add(many)
        for index in range(40):
            product = Product.objects.create(name=f"AC Big {index:02d}", prod_type=organization, description="x")
            product.authorized_users.add(many)
        self.access_page(self.admin, self.mixed)  # signs in; warms the session and settings caches
        counts = {}
        for target in (self.mixed, many):
            with CaptureQueriesContext(connection) as queries:
                response = self.client.get(reverse("pro_user_access", args=(target.pk,)))
            self.assertEqual(200, response.status_code)
            counts[target.username] = len(queries)
            self.assertEqual([], [q["sql"] for q in queries
                                  if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])
        self.assertEqual(counts["ac-mixed"], counts["ac-many"], counts)
        self.assertEqual((80, 40), (response.context["assets"].count, response.context["assets"].total))
        self.assertEqual(25, len(response.context["assets"].rows))
        page_four = self.access_page(self.admin, many, assets_page=4).context["assets"]
        self.assertEqual((4, 5), (page_four.page, len(page_four.rows)))

        self.client.force_login(self.admin)
        self.client.get(reverse("pro_permission_audit"))
        audit_counts = []
        for extra in (0, 30):
            for index in range(extra):
                user = Dojo_User.objects.create(username=f"ac-extra-{index:02d}")
                self.asset_c.authorized_users.add(user)
            with CaptureQueriesContext(connection) as queries:
                response = self.client.get(reverse("pro_permission_audit"), {"page_size": 100})
            self.assertEqual(200, response.status_code)
            audit_counts.append(len(queries))
            self.assertEqual([], [q["sql"] for q in queries
                                  if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])
        self.assertEqual(audit_counts[0], audit_counts[1], audit_counts)

    def test_reads_run_under_the_statement_timeout(self):
        def slow(execute, sql, params, many, context):
            if sql.lstrip().startswith("SELECT") and "dojo_product_authorized_users" in sql:
                context["cursor"].execute("SELECT pg_sleep(1)")
            return execute(sql, params, many, context)

        self.client.force_login(self.admin)
        for url in (reverse("pro_user_access", args=(self.mixed.pk,)), reverse("pro_permission_audit")):
            with self.subTest(url=url), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(slow):
                response = self.client.get(url)
            self.assertEqual(503, response.status_code)
            self.assertContains(response, "The read took too long and was stopped.", status_code=503)
        with self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), connection.execute_wrapper(slow):
            response = self.client.get(reverse("pro_permission_audit_export"))
            body = b"".join(response.streaming_content).decode()
        self.assertEqual(200, response.status_code)
        self.assertEqual([["# The read took too long and was stopped, so the file is incomplete."]],
                         list(csv.reader(io.StringIO(body)))[1:])

    def test_audit_sorts_superusers_and_staff_as_one_group(self):
        users = access.audit_users(self.admin, status="all")
        for user in users:
            self.assertEqual(access.reaches_everything(user), user.audit_everything, user.username)
        # An explicit grant would otherwise sort the superuser among the one-Asset members.
        self.asset_d.authorized_users.add(self.admin)
        descending = [user.username for user in access.audit_order(users.all(), "-assets")]
        self.assertEqual(["ac-admin", "ac-staff", "ac-mixed", "ac-org-member"], descending[:4])
        ascending = [user.username for user in access.audit_order(users.all(), "assets")]
        self.assertEqual(["ac-admin", "ac-staff"], ascending[-2:])
        self.assertEqual("ac-outsider", ascending[0])
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_permission_audit"), {"o": "-configuration", "status": "all"})
        self.assertEqual(["ac-admin", "ac-staff"], [row["user"].username for row in page.context["rows"]][:2])

    def test_access_pages_are_never_cached(self):
        self.client.force_login(self.admin)
        for url in (reverse("pro_permission_audit"), reverse("pro_permission_audit_export"),
                    reverse("pro_user_access", args=(self.mixed.pk,)), reverse("pro_my_access")):
            with self.subTest(url=url):
                self.assertIn("no-store", self.client.get(url).get("Cache-Control", ""))


class PermissionAuditExportTest(AccessWorld):
    def export(self, viewer, **params):
        self.client.force_login(viewer)
        response = self.client.get(reverse("pro_permission_audit_export"), params)
        self.assertEqual(200, response.status_code)
        self.assertEqual("text/csv; charset=utf-8", response["Content-Type"])
        return list(csv.DictReader(io.StringIO(b"".join(response.streaming_content).decode())))

    def test_export_escapes_formulas_and_follows_the_filters(self):
        Dojo_User.objects.filter(pk=self.direct.pk).update(first_name='=HYPERLINK("https://evil.example")',
                                                           last_name="@SUM(A1)")
        rows = {row["username"]: row for row in self.export(self.admin, status="all")}
        direct = rows["ac-direct"]
        self.assertEqual('\'=HYPERLINK("https://evil.example")', direct["first_name"])
        self.assertEqual("'@SUM(A1)", direct["last_name"])
        self.assertEqual(("1", "0", "0", ""), (direct["assets"], direct["organizations"],
                                               direct["configuration_permissions"], direct["flags"]))
        self.assertEqual(("All", "All", "All", "Elevated"), (rows["ac-staff"]["assets"], rows["ac-staff"]["organizations"],
                                                            rows["ac-staff"]["configuration_permissions"],
                                                            rows["ac-staff"]["flags"]))
        self.assertEqual("true", rows["svc-ac-scanner"]["service_user"])
        self.assertIn("ac-disabled", rows)
        active = {row["username"] for row in self.export(self.admin)}
        self.assertNotIn("ac-disabled", active)
        self.assertEqual({"ac-mixed"}, {row["username"] for row in self.export(self.admin, q="mixed")})
        # An auditor's export counts only what they can see.
        limited = {row["username"]: row for row in self.export(self.auditor, q="ac-mixed")}
        self.assertEqual(("1", "0"), (limited["ac-mixed"]["assets"], limited["ac-mixed"]["organizations"]))
