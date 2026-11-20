"""
RBAC R3a review fix: the last-Owner guard (``dojo.pro.rbac.owner_guard``). While RBAC is on no delete leaves an asset,
organization or group without an Owner: deleting a group holding the only Owner grant is refused (service, API and
delete preview), and so is deleting a user who is the only Owner (OSS user page, OSS API, service-user delete), cleanly
(a message and a redirect, or a 400), with nothing deleted. Deleting the owned object itself still works, as do the
switch-over and a role reassign; with RBAC off nothing is guarded.

The refusal is raised inside the delete's own transaction. Requests run without an outer transaction in production, so
the delete rolls back; a test case is one outer transaction, so each refused request here runs in a savepoint
(``transaction.atomic()``) to keep the test's transaction usable afterwards.
"""
from django.db import transaction
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.identity import service_users
from dojo.pro.rbac import member_services, mirror, services, shadow
from dojo.pro.rbac.member_services import MembershipError
from dojo.pro.rbac.models import (
    Dojo_Group,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
    RbacState,
    Role,
    RoleDetail,
    RolePermission,
)
from dojo.pro.rbac.owner_guard import LastOwnerError
from dojo.pro.rbac.switch_over import switch_over
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, mark_switched_over, role


class GuardWorld(RbacShadowMixin, DojoTestCase):

    """Organization X (asset P), organization Y (asset Q); the staff user creates group G (and owns it)."""

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="r3g-admin", is_superuser=True, is_staff=True)
        cls.staff = Dojo_User.objects.create(username="r3g-staff", is_staff=True)
        cls.owner = Dojo_User.objects.create(username="r3g-owner")
        cls.other = Dojo_User.objects.create(username="r3g-other")
        cls.org_x = Product_Type.objects.create(name="r3g X")
        cls.org_y = Product_Type.objects.create(name="r3g Y")
        cls.asset_p = Product.objects.create(name="r3g P", prod_type=cls.org_x, description="p")
        cls.asset_q = Product.objects.create(name="r3g Q", prod_type=cls.org_y, description="q")

    def setUp(self):
        super().setUp()
        mark_switched_over()
        self.group = member_services.create_group(self.staff, name="r3g G")

    def api(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client


@override_settings(PRO_RBAC_ENABLED=True)
class GroupDeletionTest(GuardWorld):

    def test_a_group_holding_an_assets_only_owner_grant_cannot_be_deleted(self):
        Product_Group.objects.create(product=self.asset_p, group=self.group, role=role("Owner"))
        with self.assertRaisesRegex(MembershipError, 'only Owner of the asset "r3g P"'):
            member_services.delete_group(self.staff, self.group)
        with transaction.atomic():
            response = self.api(self.staff).delete(reverse("dojo_group-detail", args=(self.group.pk,)))
        self.assertEqual(response.status_code, 400, response.content)
        self.assertIn("only Owner", response.json()["detail"])
        preview = self.api(self.staff).get(reverse("dojo_group-delete-preview", args=(self.group.pk,)))
        self.assertEqual(preview.status_code, 400, preview.content)
        self.assertIn("only Owner", preview.json()["detail"])
        self.assertTrue(Dojo_Group.objects.filter(pk=self.group.pk).exists())
        self.assertTrue(Product_Group.objects.filter(group=self.group, product=self.asset_p).exists())

    def test_a_group_holding_an_organizations_only_owner_grant_cannot_be_deleted(self):
        Product_Type_Group.objects.create(product_type=self.org_y, group=self.group, role=role("Owner"))
        with self.assertRaisesRegex(MembershipError, 'only Owner of the organization "r3g Y"'):
            member_services.delete_group(self.staff, self.group)
        self.assertTrue(Product_Type_Group.objects.filter(group=self.group).exists())

    def test_a_direct_orm_delete_is_refused_too(self):
        Product_Group.objects.create(product=self.asset_p, group=self.group, role=role("Owner"))
        with transaction.atomic(), self.assertRaises(LastOwnerError):
            Dojo_Group.objects.get(pk=self.group.pk).delete()
        self.assertTrue(Dojo_Group.objects.filter(pk=self.group.pk).exists())

    def test_allowed_when_another_owner_exists(self):
        Product_Group.objects.create(product=self.asset_p, group=self.group, role=role("Owner"))
        Product_Type_Group.objects.create(product_type=self.org_y, group=self.group, role=role("Owner"))
        Product_Member.objects.create(product=self.asset_p, user=self.owner, role=role("Owner"))
        Product_Type_Member.objects.create(product_type=self.org_y, user=self.owner, role=role("Owner"))
        self.assertEqual(self.api(self.staff).get(reverse("dojo_group-delete-preview",
                                                          args=(self.group.pk,))).status_code, 200)
        member_services.delete_group(self.staff, self.group)
        self.assertFalse(Dojo_Group.objects.filter(pk=self.group.pk).exists())

    def test_deleting_the_owned_object_itself_is_allowed(self):
        Product_Group.objects.create(product=self.asset_p, group=self.group, role=role("Owner"))
        Product_Type_Group.objects.create(product_type=self.org_y, group=self.group, role=role("Owner"))
        Product.objects.get(pk=self.asset_p.pk).delete()
        Product_Type.objects.get(pk=self.org_y.pk).delete()
        self.assertFalse(Product_Group.objects.filter(group=self.group).exists())
        self.assertFalse(Product_Type_Group.objects.filter(group=self.group).exists())


@override_settings(PRO_RBAC_ENABLED=True)
class UserDeletionTest(GuardWorld):

    def setUp(self):
        super().setUp()
        Product_Member.objects.create(product=self.asset_p, user=self.owner, role=role("Owner"))

    def test_the_user_page_refuses_with_a_message(self):
        self.client.force_login(self.admin)
        url = reverse("delete_user", args=(self.owner.pk,))
        with transaction.atomic():
            response = self.client.post(url, {"id": self.owner.pk}, HTTP_REFERER=url)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, url)
        messages = [str(m) for m in response.wsgi_request._messages]
        self.assertTrue(any("without an Owner" in m and "r3g P" in m for m in messages), messages)
        self.assertTrue(Dojo_User.objects.filter(pk=self.owner.pk).exists())

    def test_the_api_refuses_with_a_400(self):
        with transaction.atomic():
            response = self.api(self.admin).delete(reverse("user-detail", args=(self.owner.pk,)))
        self.assertEqual(response.status_code, 400, response.content)
        self.assertIn("without an Owner", response.json()["detail"])
        self.assertTrue(Dojo_User.objects.filter(pk=self.owner.pk).exists())

    def test_allowed_once_the_asset_has_another_owner(self):
        Product_Member.objects.create(product=self.asset_p, user=self.other, role=role("Owner"))
        response = self.api(self.admin).delete(reverse("user-detail", args=(self.owner.pk,)))
        self.assertEqual(response.status_code, 204, response.content)
        self.assertFalse(Dojo_User.objects.filter(pk=self.owner.pk).exists())

    def test_the_last_owner_of_a_group_counts(self):
        # The staff user created G and is its only Owner.
        with transaction.atomic():
            response = self.api(self.admin).delete(reverse("user-detail", args=(self.staff.pk,)))
        self.assertEqual(response.status_code, 400, response.content)
        self.assertIn('the group "r3g G"', response.json()["detail"])

    def test_a_service_user_that_is_the_last_owner_is_refused_cleanly(self):
        service_user, _token = service_users.create(label="r3g Scanner", username="svc-r3g-scanner",
                                                    acting_user=self.admin)
        Product_Type_Member.objects.create(product_type=self.org_y, user=service_user.user, role=role("Owner"))
        with self.assertRaisesRegex(service_users.ServiceUserError, 'only Owner of the organization "r3g Y"'):
            service_users.delete(service_user, acting_user=self.admin)
        self.assertTrue(Dojo_User.objects.filter(pk=service_user.user_id).exists())


@override_settings(PRO_RBAC_ENABLED=True)
class MachineryTest(GuardWorld):

    def test_the_switch_over_still_prunes_an_unbacked_owner(self):
        RbacState.objects.all().delete()
        # A stale pre-0268 Owner row: not backed by authorized_users (written without the mirror), the asset's only one.
        with mirror.suspended():
            Product_Member.objects.create(product=self.asset_q, user=self.other, role=role("Owner"))
        switch_over(by="r3g test")
        self.assertFalse(Product_Member.objects.filter(product=self.asset_q, user=self.other).exists())
        self.assertTrue(RbacState.objects.exists())

    def test_a_role_reassign_still_moves_the_only_owner_row(self):
        legacy = Role.objects.create(name="r3g legacy owner", is_owner=True)
        RoleDetail.objects.create(role=legacy, name=legacy.name, is_system=False)
        RolePermission.objects.create(role=legacy, permission=1102, scope=1)
        row = Product_Member.objects.create(product=self.asset_q, user=self.other, role=legacy)
        services.delete_role(self.admin, legacy, reassign_to=role("Owner"))
        self.assertEqual(Product_Member.objects.get(pk=row.pk).role, role("Owner"))
        self.assertFalse(Role.objects.filter(pk=legacy.pk).exists())


class GuardOffTest(DojoTestCase):

    """RBAC off: no guard is connected; a user who is a membership table's only Owner is deleted as in OSS."""

    def test_nothing_is_guarded(self):
        if shadow.is_installed():
            shadow.uninstall()
            self.addCleanup(shadow.install)
        user = Dojo_User.objects.create(username="r3g-off-owner")
        org = Product_Type.objects.create(name="r3g off")
        asset = Product.objects.create(name="r3g off P", prod_type=org, description="p")
        Product_Member.objects.create(product=asset, user=user, role=role("Owner"))
        group = Dojo_Group.objects.create(name="r3g off G")
        Product_Group.objects.create(product=asset, group=group, role=role("Owner"))
        group.delete()
        user.delete()
        self.assertFalse(Product_Member.objects.filter(product=asset).exists())
