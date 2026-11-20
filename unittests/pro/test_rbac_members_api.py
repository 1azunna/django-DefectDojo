"""
RBAC R3a: ``/api/v2/`` dojo_groups, dojo_group_members, global_roles, product_members, product_groups,
product_type_members and product_type_groups.

With RBAC on: upstream's routes, basenames, filters and JSON shapes (``dojo/api_v2`` before 0268), no PATCH on the
member routes, a PUT that changes only the role; lists and detail routes limited to what the caller may see (a row on
an asset they cannot view is a 404, and naming such an asset is answered exactly like an id that does not exist); the
service rules reach the API as 403 / 400. With RBAC off every route is a 404, even for a superuser.
"""
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from dojo.models import Dojo_User
from dojo.pro.rbac.models import (
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
)
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld, role

BASENAMES = ("dojo_group", "dojo_group_member", "global_role", "product_member", "product_group",
             "product_type_member", "product_type_group")
SHAPES = {
    "product_member": {"id", "product", "user", "role"},
    "product_group": {"id", "product", "group", "role"},
    "product_type_member": {"id", "product_type", "user", "role"},
    "product_type_group": {"id", "product_type", "group", "role"},
    "dojo_group_member": {"id", "group", "user", "role"},
    "global_role": {"id", "user", "group", "role"},
    "dojo_group": {"id", "name", "description", "users", "social_provider", "configuration_permissions", "email"},
}


def url(basename, pk=None):
    return reverse(f"{basename}-list") if pk is None else reverse(f"{basename}-detail", args=(pk,))


class ApiWorld(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("r3a")
        cls.newcomer = Dojo_User.objects.create(username="r3a-newcomer")
        cls.b1_owner = Dojo_User.objects.create(username="r3a-b1-owner")
        cls.b1_row = Product_Member.objects.create(product=cls.b1, user=cls.b1_owner, role=role("Owner"))
        cls.secret_group = Dojo_Group.objects.create(name="r3a secret")
        Dojo_Group_Member.objects.create(group=cls.secret_group, user=cls.b1_owner, role=role("Owner"))
        Product_Group.objects.create(product=cls.b1, group=cls.secret_group, role=role("Reader"))
        Product_Type_Group.objects.create(product_type=cls.pt2, group=cls.secret_group, role=role("Reader"))
        Product_Type_Member.objects.create(product_type=cls.pt2, user=cls.b1_owner, role=role("Owner"))

    def api(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client

    def ids(self, caller, basename, **params):
        response = self.api(caller).get(url(basename), {"limit": 200, **params})
        self.assertEqual(response.status_code, 200, response.content)
        return {row["id"] for row in response.json()["results"]}


@override_settings(PRO_RBAC_ENABLED=True)
class MembersApiShapeTest(ApiWorld):

    def test_every_route_lists_upstreams_shape(self):
        for basename in BASENAMES:
            with self.subTest(basename=basename):
                response = self.api(self.admin).get(url(basename))
                self.assertEqual(response.status_code, 200, response.content)
                body = response.json()
                self.assertEqual(set(body), {"count", "next", "previous", "results"})
                self.assertTrue(body["results"], basename)
                for row in body["results"]:
                    self.assertEqual(set(row), SHAPES[basename])

    def test_values_are_ids_and_a_group_lists_its_members(self):
        row = self.api(self.admin).get(url("product_member", self.b1_row.pk)).json()
        self.assertEqual(row, {"id": self.b1_row.pk, "product": self.b1.pk, "user": self.b1_owner.pk,
                               "role": role("Owner").pk})
        group = self.api(self.admin).get(url("dojo_group", self.secret_group.pk)).json()
        self.assertEqual((group["name"], group["users"], group["configuration_permissions"], group["email"]),
                         ("r3a secret", [self.b1_owner.pk], [], ""))

    def test_upstream_filters(self):
        self.assertEqual(self.ids(self.admin, "product_member", product_id=self.b1.pk), {self.b1_row.pk})
        self.assertEqual(self.ids(self.admin, "product_member", user_id=self.b1_owner.pk), {self.b1_row.pk})
        self.assertEqual(self.ids(self.admin, "dojo_group", name="r3a secret"), {self.secret_group.pk})
        own = Global_Role.objects.get(user=self.global_reader)
        self.assertEqual(self.ids(self.admin, "global_role", user=self.global_reader.pk), {own.pk})

    def test_member_routes_offer_no_patch_and_put_changes_only_the_role(self):
        row = Product_Member.objects.get(product=self.a1, user=self.direct["Writer"])
        owner = self.api(self.direct["Owner"])
        self.assertEqual(owner.patch(url("product_member", row.pk), {"role": role("Reader").pk},
                                     format="json").status_code, 405)
        response = owner.put(url("product_member", row.pk), {"product": self.a1.pk, "user": row.user_id,
                                                             "role": role("Reader").pk}, format="json")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(Product_Member.objects.get(pk=row.pk).role, role("Reader"))
        # Even a caller who may view the other asset cannot move the row there.
        moved = self.api(self.admin).put(url("product_member", row.pk), {"product": self.a2.pk, "user": row.user_id,
                                                                         "role": role("Reader").pk}, format="json")
        self.assertEqual(moved.status_code, 400, moved.content)
        self.assertIn("cannot be changed", moved.json()["product"][0])
        self.assertEqual(Product_Member.objects.get(pk=row.pk).product, self.a1)


@override_settings(PRO_RBAC_ENABLED=True)
class MembersApiRulesTest(ApiWorld):

    def test_create_follows_the_manage_permission(self):
        body = {"product": self.a1.pk, "user": self.newcomer.pk, "role": role("Reader").pk}
        self.assertEqual(self.api(self.direct["Writer"]).post(url("product_member"), body,
                                                              format="json").status_code, 403)
        response = self.api(self.direct["Maintainer"]).post(url("product_member"), body, format="json")
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(set(response.json()), SHAPES["product_member"])
        self.assertEqual(self.api(self.direct["Maintainer"]).post(url("product_member"), body,
                                                                  format="json").status_code, 400)
        owner_body = {**body, "user": self.outsider.pk, "role": role("Owner").pk}
        self.assertEqual(self.api(self.direct["Maintainer"]).post(url("product_member"), owner_body,
                                                                  format="json").status_code, 403)

    def test_last_owner_and_global_role_rules_reach_the_api(self):
        owner_row = Product_Member.objects.get(product=self.a1, user=self.direct["Owner"])
        response = self.api(self.direct["Owner"]).delete(url("product_member", owner_row.pk))
        self.assertEqual(response.status_code, 400, response.content)
        self.assertIn("at least one owner", response.json()["detail"])
        body = {"user": self.staff.pk, "role": role("Owner").pk}
        self.assertEqual(self.api(self.staff).post(url("global_role"), body, format="json").status_code, 403)
        self.assertFalse(Global_Role.objects.filter(user=self.staff).exists())
        created = self.api(self.global_owner).post(url("global_role"), {"user": self.newcomer.pk,
                                                                       "role": role("Reader").pk}, format="json")
        self.assertEqual(created.status_code, 201, created.content)
        patched = self.api(self.global_owner).patch(url("global_role", created.json()["id"]),
                                                    {"role": role("Writer").pk}, format="json")
        self.assertEqual(patched.status_code, 200, patched.content)
        self.assertEqual(Global_Role.objects.get(user=self.newcomer).role, role("Writer"))
        self.assertEqual(self.api(self.global_owner).post(url("global_role"), {
            "user": self.newcomer.pk, "group": self.secret_group.pk, "role": role("Reader").pk},
            format="json").status_code, 400)

    def test_groups_create_edit_delete(self):
        response = self.api(self.staff).post(url("dojo_group"), {"name": "r3a Team", "email": "t@example.com"},
                                             format="json")
        self.assertEqual(response.status_code, 201, response.content)
        created = response.json()
        self.assertEqual((created["users"], created["email"]), ([self.staff.pk], "t@example.com"))
        self.assertEqual(self.api(self.outsider).post(url("dojo_group"), {"name": "r3a No"},
                                                      format="json").status_code, 403)
        patched = self.api(self.staff).patch(url("dojo_group", created["id"]), {"description": "new"},
                                             format="json")
        self.assertEqual((patched.status_code, patched.json()["description"]), (200, "new"))
        self.assertEqual(self.api(self.outsider).delete(url("dojo_group", created["id"])).status_code, 404)
        self.assertEqual(self.api(self.staff).delete(url("dojo_group", created["id"])).status_code, 204)
        self.assertFalse(Dojo_Group.objects.filter(pk=created["id"]).exists())

    def test_delete_preview_is_offered(self):
        row = Product_Member.objects.get(product=self.a1, user=self.direct["Writer"])
        response = self.api(self.direct["Owner"]).get(url("product_member", row.pk) + "delete_preview/")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual([item["model"] for item in response.json()["results"]], ["Product_Member"])


@override_settings(PRO_RBAC_ENABLED=True)
class MembersApiHiddenDataTest(ApiWorld):

    def test_lists_show_only_rows_on_objects_the_caller_may_view(self):
        reader = self.direct["Reader"]
        a1_rows = set(Product_Member.objects.filter(product=self.a1).values_list("id", flat=True))
        self.assertEqual(self.ids(reader, "product_member"), a1_rows)
        self.assertNotIn(self.b1_row.pk, self.ids(reader, "product_member"))
        self.assertEqual(self.ids(self.outsider, "product_member"), set())
        self.assertEqual(self.ids(self.outsider, "product_group"), set())
        self.assertEqual(self.ids(self.outsider, "product_type_member"), set())
        self.assertEqual(self.ids(self.outsider, "product_type_group"), set())
        # The PT1 writer sees PT1's memberships and its assets', not PT2's.
        self.assertEqual(self.ids(self.pt_writer, "product_type_member"),
                         set(Product_Type_Member.objects.filter(product_type=self.pt1).values_list("id", flat=True)))
        self.assertEqual(self.ids(self.pt_writer, "product_type_group"),
                         set(Product_Type_Group.objects.filter(product_type=self.pt1).values_list("id", flat=True)))
        # A global Reader views every asset, so every asset's memberships.
        self.assertIn(self.b1_row.pk, self.ids(self.global_reader, "product_member"))

    def test_groups_only_the_ones_a_user_belongs_to_or_may_view(self):
        member_groups = set(Dojo_Group_Member.objects.filter(user=self.group_product).values_list("group_id",
                                                                                                  flat=True))
        self.assertEqual(self.ids(self.group_product, "dojo_group"), member_groups)
        self.assertEqual(self.ids(self.outsider, "dojo_group"), set())
        self.assertEqual(self.ids(self.outsider, "dojo_group_member"), set())
        self.assertNotIn(self.secret_group.pk, self.ids(self.direct["Owner"], "dojo_group"))
        self.assertIn(self.secret_group.pk, self.ids(self.global_reader, "dojo_group"))
        self.assertEqual(self.api(self.outsider).get(url("dojo_group", self.secret_group.pk)).status_code, 404)

    def test_global_roles_only_ones_own_unless_a_manager(self):
        self.assertEqual(self.ids(self.global_reader, "global_role"),
                         set(Global_Role.objects.filter(user=self.global_reader).values_list("id", flat=True)))
        self.assertEqual(self.ids(self.global_group_maintainer, "global_role"),
                         set(Global_Role.objects.filter(group__members__user=self.global_group_maintainer)
                             .values_list("id", flat=True)))
        self.assertEqual(self.ids(self.outsider, "global_role"), set())
        self.assertEqual(self.ids(self.global_owner, "global_role"), set(Global_Role.objects.values_list("id",
                                                                                                         flat=True)))

    def test_rows_and_parents_out_of_sight_look_unknown(self):
        maintainer = self.api(self.direct["Maintainer"])
        self.assertEqual(maintainer.get(url("product_member", self.b1_row.pk)).status_code, 404)
        self.assertEqual(maintainer.delete(url("product_member", self.b1_row.pk)).status_code, 404)
        self.assertTrue(Product_Member.objects.filter(pk=self.b1_row.pk).exists())
        hidden = maintainer.post(url("product_member"), {"product": self.b1.pk, "user": self.newcomer.pk,
                                                         "role": role("Reader").pk}, format="json")
        missing = maintainer.post(url("product_member"), {"product": 999999, "user": self.newcomer.pk,
                                                          "role": role("Reader").pk}, format="json")
        self.assertEqual((hidden.status_code, missing.status_code), (400, 400))
        self.assertEqual(hidden.json()["product"][0].replace(str(self.b1.pk), "N"),
                         missing.json()["product"][0].replace("999999", "N"))
        unseen_group = maintainer.post(url("product_group"), {"product": self.a1.pk, "group": self.secret_group.pk,
                                                              "role": role("Reader").pk}, format="json")
        self.assertEqual(unseen_group.status_code, 400, unseen_group.content)


class MembersApiOffTest(DojoTestCase):

    """RBAC mode off (the default): every member, group and global-role route is a 404, even for a superuser."""

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="r3a-off-admin", is_superuser=True, is_staff=True)

    @override_settings(PRO_RBAC_ENABLED=False)
    def test_everything_404s(self):
        api = APIClient()
        api.force_authenticate(self.admin)
        for basename in BASENAMES:
            for method, target in (("get", url(basename)), ("post", url(basename)), ("get", url(basename, 1)),
                                   ("put", url(basename, 1)), ("delete", url(basename, 1))):
                with self.subTest(basename=basename, method=method):
                    self.assertEqual(getattr(api, method)(target, {}, format="json").status_code, 404)
