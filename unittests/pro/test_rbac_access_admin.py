"""
RBAC R5a, the group parts of Access Administration (P4 4.4): the Role column, Via Group, Global Roles and the Groups
table on the Access page, the Global Roles and Groups columns of the Permission Audit and its CSV, and Add To / Remove
From through member_services. A group the viewer cannot see is never named. With RBAC mode off everything stays as OSS
computes it. Also: the default group is applied once (R4 review), and Django admin's last-Owner refusal.
"""
import csv
import io
import re
from unittest import mock

from django.contrib.auth.models import Permission
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.identity import access
from dojo.pro.identity.ui import access_views
from dojo.pro.rbac import identity_sync, member_services
from dojo.pro.rbac.models import (
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
)
from dojo.product.queries import get_authorized_products
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, mark_switched_over, role

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)


def _writes(queries):
    return [q["sql"] for q in queries if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]


class AccessGroupsData(DojoTestCase):

    """
    PT1 (A1, A2), PT2 (B1). target: Writer on A1, Reader on PT1, in group G1 (A2 Reader, PT2 Maintainer) and in
    group Secret (A1 Reader). globals: own global Reader, in group Glob (global Maintainer). auditor holds auth.view_user
    and Reader on A1 only, in no group: they see A1 and no group.
    """

    @classmethod
    def setUpTestData(cls):
        mark_switched_over()
        cls.admin = Dojo_User.objects.create(username="r5a-admin", is_superuser=True, is_staff=True)
        cls.target = Dojo_User.objects.create(username="r5a-target")
        cls.globals = Dojo_User.objects.create(username="r5a-globals")
        cls.outsider = Dojo_User.objects.create(username="r5a-outsider")
        cls.auditor = Dojo_User.objects.create(username="r5a-auditor")
        cls.auditor.user_permissions.add(Permission.objects.get(content_type__app_label="auth",
                                                                codename="view_user"))
        cls.pt1 = Product_Type.objects.create(name="r5a Org One")
        cls.pt2 = Product_Type.objects.create(name="r5a Org Two")
        cls.a1 = Product.objects.create(name="r5a Asset A1", prod_type=cls.pt1, description="a1")
        cls.a2 = Product.objects.create(name="r5a Asset A2", prod_type=cls.pt1, description="a2")
        cls.b1 = Product.objects.create(name="r5a Asset B1", prod_type=cls.pt2, description="b1")
        cls.g1 = Dojo_Group.objects.create(name="r5a G1")
        cls.secret = Dojo_Group.objects.create(name="r5a Secret")
        cls.glob = Dojo_Group.objects.create(name="r5a Glob")
        Product_Member.objects.create(product=cls.a1, user=cls.target, role=role("Writer"))
        Product_Member.objects.create(product=cls.a1, user=cls.auditor, role=role("Reader"))
        Product_Member.objects.create(product=cls.a1, user=cls.admin, role=role("Owner"))
        Product_Type_Member.objects.create(product_type=cls.pt1, user=cls.target, role=role("Reader"))
        Dojo_Group_Member.objects.create(group=cls.g1, user=cls.target, role=role("Reader"))
        Dojo_Group_Member.objects.create(group=cls.secret, user=cls.target, role=role("Reader"))
        Dojo_Group_Member.objects.create(group=cls.glob, user=cls.globals, role=role("Owner"))
        Product_Group.objects.create(product=cls.a2, group=cls.g1, role=role("Reader"))
        Product_Type_Group.objects.create(product_type=cls.pt2, group=cls.g1, role=role("Maintainer"))
        Product_Group.objects.create(product=cls.a1, group=cls.secret, role=role("Reader"))
        Global_Role.objects.create(user=cls.globals, role=role("Reader"))
        Global_Role.objects.create(group=cls.glob, role=role("Maintainer"))

    def rows(self, table_function, target, viewer, **kwargs):
        rows, page = [], 1
        while True:
            table = table_function(target, viewer, page=page, **kwargs)
            rows += table.rows
            if page >= table.num_pages:
                return rows
            page += 1


class AccessGroupsWorld(RbacShadowMixin, AccessGroupsData):
    pass


@override_settings(PRO_RBAC_ENABLED=True)
class AccessRolesAndGroupsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, AccessGroupsWorld):

    def test_rows_carry_their_role_and_each_group_is_its_own_via(self):
        assets = [(r["name"], r["via"], r["via_name"], r["group_name"], r["role_name"])
                  for r in self.rows(access.asset_table, self.target, self.admin)]
        self.assertEqual([
            ("r5a Asset A1", "direct", "", "", "Writer"),
            ("r5a Asset A1", "group", "", "r5a Secret", "Reader"),
            ("r5a Asset A1", "organization", "r5a Org One", "", "Reader"),
            ("r5a Asset A2", "group", "", "r5a G1", "Reader"),
            ("r5a Asset A2", "organization", "r5a Org One", "", "Reader"),
            ("r5a Asset B1", "organization", "r5a Org Two", "r5a G1", "Maintainer"),
        ], assets)
        organizations = [(r["name"], r["via"], r["group_name"], r["role_name"])
                         for r in self.rows(access.organization_table, self.target, self.admin)]
        self.assertEqual([("r5a Org One", "direct", "", "Reader"), ("r5a Org Two", "group", "r5a G1", "Maintainer")],
                         organizations)
        # Every Asset the target can view is listed, and nothing else (RBAC's get_authorized_products)
        self.assertEqual(set(get_authorized_products(Permissions.Product_View, user=self.target)
                             .values_list("id", flat=True)), {row[0] for row in (
                                 (r["id"],) for r in self.rows(access.asset_table, self.target, self.admin))})
        table = access.asset_table(self.target, self.admin, via="group")
        self.assertEqual((3, 2), (table.total, table.count))
        self.assertEqual({"direct": 1, "group": 2, "organization": 3}, table.vias)
        self.assertEqual(["r5a G1"], [r["name"] for r in access.group_table(self.target, self.admin,
                                                                             query="G1").rows])
        self.assertEqual([("r5a G1", "Reader"), ("r5a Secret", "Reader")],
                         [(r["name"], r["role_name"]) for r in access.group_table(self.target, self.admin).rows])

    def test_global_roles_and_elevated(self):
        roles = access.global_roles(self.globals, self.admin)
        self.assertEqual([("Maintainer", "r5a Glob"), ("Reader", "")],
                         sorted((r["role"], r["group_name"]) for r in roles))
        self.assertIn(access.ELEVATED, access.summary(self.globals, viewer=self.admin).flags)
        self.assertNotIn(access.ELEVATED, access.summary(self.target, viewer=self.admin).flags)
        audit = {u.pk: u for u in access.audit_users(self.admin, status="all")}
        row = audit[self.globals.pk]
        self.assertEqual(["Maintainer", "Reader"], sorted(row.audit_global_roles))
        self.assertEqual(["r5a Glob"], row.audit_groups)
        self.assertIn(access.ELEVATED, access.audit_flags(row))
        self.assertEqual(["r5a G1", "r5a Secret"], audit[self.target.pk].audit_groups)
        self.assertNotIn(access.ELEVATED, access.audit_flags(audit[self.target.pk]))
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_user_access", args=(self.globals.pk,)))
        self.assertContains(page, 'data-global-role="Maintainer"')
        self.assertContains(page, "r5a Glob")

    def test_viewer_never_sees_a_group_they_cannot_see(self):
        rows = self.rows(access.asset_table, self.target, self.auditor)
        self.assertEqual({self.a1.pk}, {r["id"] for r in rows})
        hidden = [r for r in rows if r["via"] == "group"]
        self.assertEqual([(None, "", True)], [(r["group_id"], r["group_name"], r["group_hidden"]) for r in hidden])
        self.assertEqual([], access.group_table(self.target, self.auditor).rows)
        self.assertEqual(0, access.group_table(self.target, self.auditor).total)
        roles = access.global_roles(self.globals, self.auditor)
        self.assertEqual([("Maintainer", "", True), ("Reader", "", False)],
                         sorted((r["role"], r["group_name"], r["group_hidden"]) for r in roles))
        audit = {u.pk: u for u in access.audit_users(self.auditor, status="all")}
        self.assertEqual([], audit[self.target.pk].audit_groups or [])
        self.assertEqual(["Maintainer", "Reader"], sorted(audit[self.globals.pk].audit_global_roles))
        self.client.force_login(self.auditor)
        for user in (self.target, self.globals):
            page = self.client.get(reverse("pro_user_access", args=(user.pk,)))
            self.assertEqual(200, page.status_code)
            for name in ("r5a G1", "r5a Secret", "r5a Glob", "r5a Asset A2", "r5a Asset B1", "r5a Org Two"):
                self.assertNotContains(page, name)
        self.assertContains(self.client.get(reverse("pro_user_access", args=(self.target.pk,))), "data-via-group-hidden")
        audit_page = self.client.get(reverse("pro_permission_audit"), {"status": "all"})
        for name in ("r5a G1", "r5a Secret", "r5a Glob"):
            self.assertNotContains(audit_page, name)

    def test_csv_has_global_roles_and_groups(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_permission_audit_export"), {"status": "all", "q": "r5a-"})
        rows = list(csv.DictReader(io.StringIO(b"".join(response.streaming_content).decode())))
        self.assertEqual(list(access_views.RBAC_EXPORT_COLUMNS), list(rows[0].keys()))
        by_name = {row["username"]: row for row in rows}
        self.assertEqual(("Maintainer; Reader", "r5a Glob"), (by_name["r5a-globals"]["global_roles"],
                                                              by_name["r5a-globals"]["groups"]))
        self.assertEqual("r5a G1; r5a Secret", by_name["r5a-target"]["groups"])
        self.client.force_login(self.auditor)
        response = self.client.get(reverse("pro_permission_audit_export"), {"status": "all", "q": "r5a-"})
        content = b"".join(response.streaming_content).decode()
        self.assertNotIn("r5a G1", content)
        self.assertIn("Maintainer; Reader", content)

    def test_reads_write_nothing_and_cost_the_same_whatever_a_user_holds(self):
        self.client.force_login(self.admin)
        url = reverse("pro_user_access", args=(self.target.pk,))
        self.client.get(url)
        with CaptureQueriesContext(connection) as few:
            self.client.get(url)
        group = Dojo_Group.objects.create(name="r5a Many")
        Dojo_Group_Member.objects.create(group=group, user=self.target, role=role("Reader"))
        for n in range(30):
            product = Product.objects.create(name=f"r5a Many {n}", prod_type=self.pt2, description="m")
            Product_Member.objects.create(product=product, user=self.target, role=role("Reader"))
            Product_Group.objects.create(product=product, group=group, role=role("Writer"))
        with CaptureQueriesContext(connection) as many:
            response = self.client.get(url)
        self.assertContains(response, "r5a Many 1")
        self.assertEqual(len(few.captured_queries), len(many.captured_queries))
        self.assertEqual([], _writes(many.captured_queries))
        audit = reverse("pro_permission_audit")
        with CaptureQueriesContext(connection) as before:
            self.client.get(audit, {"status": "all", "page_size": 100})
        for n in range(20):
            user = Dojo_User.objects.create(username=f"r5a-more-{n}")
            Dojo_Group_Member.objects.create(group=group, user=user, role=role("Reader"))
            Global_Role.objects.create(user=user, role=role("Reader"))
        with CaptureQueriesContext(connection) as after:
            self.client.get(audit, {"status": "all", "page_size": 100})
        self.assertEqual(len(before.captured_queries), len(after.captured_queries))
        self.assertEqual([], _writes(after.captured_queries))


@override_settings(PRO_RBAC_ENABLED=True)
class AddToRemoveFromTest(AccessGroupsWorld):

    def post(self, actor, **data):
        self.client.force_login(actor)
        return self.client.post(reverse("pro_permission_audit_bulk"), data)

    def messages(self, response):
        return [str(m) for m in response.wsgi_request._messages]

    def test_add_to_and_remove_from_go_through_the_membership_rules(self):
        users = [self.outsider.pk, self.target.pk]
        response = self.post(self.admin, action="add", kind="group", ids=users, targets=[self.glob.pk],
                             role=role("Writer").pk)
        self.assertEqual(302, response.status_code)
        self.assertEqual({"Writer"}, set(Dojo_Group_Member.objects.filter(group=self.glob, user_id__in=users)
                                         .values_list("role__name", flat=True)))
        response = self.post(self.admin, action="add", kind="asset", ids=[self.outsider.pk, self.target.pk],
                             targets=[self.a1.pk, self.b1.pk], role=role("Reader").pk)
        messages = self.messages(response)
        self.assertIn("3 memberships added.", messages)
        self.assertIn("r5a-target, r5a Asset A1: Product_Member already exists.", messages)
        response = self.post(self.admin, action="remove", kind="asset", ids=[self.outsider.pk, self.admin.pk],
                             targets=[self.a1.pk, self.a2.pk])
        messages = self.messages(response)
        self.assertIn("1 memberships removed.", messages)
        # The last Owner stays, and a user who is not a member is named
        self.assertIn("r5a-admin, r5a Asset A1: There must be at least one owner.", messages)
        self.assertIn("r5a-outsider, r5a Asset A2: Not a member.", messages)
        self.assertTrue(Product_Member.objects.filter(product=self.a1, user=self.admin).exists())
        self.assertFalse(Product_Member.objects.filter(product=self.a1, user=self.outsider).exists())

    def test_each_pair_is_checked_and_unseen_targets_are_unknown(self):
        maintainer = Dojo_User.objects.create(username="r5a-maintainer", is_staff=True)
        Product_Member.objects.create(product=self.a1, user=maintainer, role=role("Maintainer"))
        # Maintainer may add members but not Owners, and cannot name B1 (out of sight)
        response = self.post(maintainer, action="add", kind="asset", ids=[self.outsider.pk],
                             targets=[self.a1.pk], role=role("Owner").pk)
        self.assertIn("r5a-outsider, r5a Asset A1: You are not permitted to make an Owner the member of this asset.",
                      self.messages(response))
        response = self.post(maintainer, action="add", kind="asset", ids=[self.outsider.pk], targets=[self.b1.pk],
                             role=role("Reader").pk)
        self.assertFalse(Product_Member.objects.filter(product=self.b1, user=self.outsider).exists())
        self.assertTrue(any("Choose between 1" in m for m in self.messages(response)))
        # Who may use it: auditors only, by POST only
        self.assertEqual(404, self.post(self.outsider, action="add", kind="asset", ids=[self.outsider.pk],
                                        targets=[self.a1.pk], role=role("Reader").pk).status_code)
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(reverse("pro_permission_audit_bulk")).status_code)
        page = self.client.get(reverse("pro_permission_audit"))
        self.assertContains(page, 'data-pro-selection="audit"')
        self.assertContains(page, "pro-audit-add-group")


class AccessOffTest(AccessGroupsData):

    """RBAC mode off: Access Administration computes from OSS authorization exactly as before."""

    def test_unchanged(self):
        self.a1.authorized_users.add(self.target)
        rows = self.rows(access.asset_table, self.target, self.admin)
        self.assertEqual([(self.a1.pk, "direct")], [(r["id"], r["via"]) for r in rows])
        self.assertNotIn("role_name", rows[0])
        self.assertIsNone(access.summary(self.target).global_roles)
        user = next(u for u in access.audit_users(self.admin, status="all") if u.pk == self.target.pk)
        self.assertFalse(hasattr(user, "audit_groups"))
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_permission_audit_export"), {"status": "all"})
        header = b"".join(response.streaming_content).decode().splitlines()[0]
        self.assertEqual(",".join(access_views.EXPORT_COLUMNS), header)
        page = self.client.get(reverse("pro_permission_audit"))
        self.assertNotContains(page, "data-pro-selection")
        self.assertEqual(404, self.client.post(reverse("pro_permission_audit_bulk"),
                                               {"action": "add", "kind": "group"}).status_code)


@override_settings(PRO_RBAC_ENABLED=True)
class DefaultGroupOnceTest(AccessGroupsWorld):

    def test_a_user_already_in_the_default_group_is_left_alone(self):
        identity_sync.save_default_group(self.admin, group_id=self.g1.pk, role_id=role("Reader").pk,
                                         email_pattern="")
        user = Dojo_User.objects.create(username="r5a-new", email="new@example.com")
        self.assertTrue(Dojo_Group_Member.objects.filter(group=self.g1, user=user).exists())
        with mock.patch.object(member_services, "add_membership", wraps=member_services.add_membership) as add, \
                self.assertNoLogs("dojo.pro.rbac.identity_sync", level="WARNING"):
            self.assertFalse(identity_sync.apply_default_group(user))
        add.assert_not_called()


@override_settings(PRO_RBAC_ENABLED=True, ROOT_URLCONF="unittests.pro.rbac_admin_urls")
class AdminLastOwnerTest(AccessGroupsWorld):

    def test_admin_delete_of_the_last_owner_is_a_message_not_an_error_page(self):
        owner = Dojo_User.objects.create(username="r5a-only-owner")
        product = Product.objects.create(name="r5a Owned", prod_type=self.pt1, description="o")
        Product_Member.objects.create(product=product, user=owner, role=role("Owner"))
        self.client.force_login(self.admin)
        url = reverse("admin:auth_user_delete", args=(owner.pk,))
        response = self.client.post(url, {"post": "yes"}, HTTP_REFERER="http://testserver" + url)
        self.assertEqual(302, response.status_code)
        self.assertTrue(Dojo_User.objects.filter(pk=owner.pk).exists())
        messages = [str(m) for m in response.wsgi_request._messages]
        self.assertIn('This would leave the asset "r5a Owned" without an Owner. Give it another Owner first.', messages)
