"""
RBAC on, after the switch-over (R1b; build plan §3.3): ``authorized_users`` follows every kind of membership one way;
writes to it from the OSS pages and the API are refused cleanly (a message and a redirect, or a 400 before anything is
saved), and with RBAC off the same pages work as in OSS; a membership change evicts the cached access, so a later check
in the same request sees it.
"""
import crum
from django.contrib.messages import get_messages
from django.db import transaction
from django.test import RequestFactory, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from dojo.authorization import authorization as oss_authorization
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.rbac.mirror import MANAGED_BY_RBAC_MESSAGE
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
from dojo.request_cache.middleware import RequestCache
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, add_group, mark_switched_over, role


def product_users(product):
    return set(Product.authorized_users.through.objects.filter(product=product).values_list("dojo_user_id", flat=True))


def type_users(product_type):
    return set(Product_Type.authorized_users.through.objects.filter(product_type=product_type).values_list(
        "dojo_user_id", flat=True))


class MirrorWorld:

    @classmethod
    def build_mirror_world(cls, prefix):
        mark_switched_over()
        cls.admin = Dojo_User.objects.create(username=f"{prefix}-admin", is_superuser=True, is_staff=True)
        cls.ann = Dojo_User.objects.create(username=f"{prefix}-ann")
        cls.ben = Dojo_User.objects.create(username=f"{prefix}-ben")
        cls.pt = Product_Type.objects.create(name=f"{prefix} PT")
        cls.pt_other = Product_Type.objects.create(name=f"{prefix} PT other")
        cls.product = Product.objects.create(name=f"{prefix} P", prod_type=cls.pt, description="p")
        cls.other = Product.objects.create(name=f"{prefix} P other", prod_type=cls.pt, description="o")


@override_settings(PRO_RBAC_ENABLED=True)
class MirrorTest(RbacShadowMixin, MirrorWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_mirror_world("rcm")

    def test_direct_product_membership_both_directions(self):
        row = Product_Member.objects.create(product=self.product, user=self.ann, role=role("Writer"))
        self.assertEqual(product_users(self.product), {self.ann.pk})
        # Moving the row to another asset moves the entry.
        row.product = self.other
        row.save()
        self.assertEqual(product_users(self.product), set())
        self.assertEqual(product_users(self.other), {self.ann.pk})
        row.delete()
        self.assertEqual(product_users(self.other), set())

    def test_direct_organization_membership_both_directions(self):
        row = Product_Type_Member.objects.create(product_type=self.pt, user=self.ann, role=role("Reader"))
        self.assertEqual(type_users(self.pt), {self.ann.pk})
        row.user = self.ben
        row.save()
        self.assertEqual(type_users(self.pt), {self.ben.pk})
        row.delete()
        self.assertEqual(type_users(self.pt), set())

    def test_group_grants_on_assets_and_organizations_both_directions(self):
        group = add_group("rcm G", self.ann, self.ben)
        product_grant = Product_Group.objects.create(product=self.product, group=group, role=role("Writer"))
        type_grant = Product_Type_Group.objects.create(product_type=self.pt, group=group, role=role("Reader"))
        self.assertEqual(product_users(self.product), {self.ann.pk, self.ben.pk})
        self.assertEqual(type_users(self.pt), {self.ann.pk, self.ben.pk})
        type_grant.product_type = self.pt_other
        type_grant.save()
        self.assertEqual(type_users(self.pt), set())
        self.assertEqual(type_users(self.pt_other), {self.ann.pk, self.ben.pk})
        product_grant.delete()
        type_grant.delete()
        self.assertEqual(product_users(self.product), set())
        self.assertEqual(type_users(self.pt_other), set())

    def test_group_membership_both_directions(self):
        group = add_group("rcm G2")
        Product_Group.objects.create(product=self.product, group=group, role=role("Writer"))
        Product_Type_Group.objects.create(product_type=self.pt, group=group, role=role("Reader"))
        member = Dojo_Group_Member.objects.create(group=group, user=self.ann, role=role("Reader"))
        self.assertEqual(product_users(self.product), {self.ann.pk})
        self.assertEqual(type_users(self.pt), {self.ann.pk})
        member.delete()
        self.assertEqual(product_users(self.product), set())
        self.assertEqual(type_users(self.pt), set())

    def test_an_entry_stays_while_another_membership_grants_it(self):
        group = add_group("rcm G3", self.ann)
        Product_Group.objects.create(product=self.product, group=group, role=role("Reader"))
        direct = Product_Member.objects.create(product=self.product, user=self.ann, role=role("Writer"))
        direct.delete()
        self.assertEqual(product_users(self.product), {self.ann.pk})
        # Deleting the group cascades to its members and grants: the entry goes with the last of them.
        Dojo_Group.objects.filter(pk=group.pk).delete()
        self.assertEqual(product_users(self.product), set())

    def test_global_roles_are_never_mirrored(self):
        Global_Role.objects.create(user=self.ann, role=role("Owner"))
        self.assertEqual(product_users(self.product), set())
        self.assertEqual(type_users(self.pt), set())
        self.ann.refresh_from_db()
        self.assertEqual((self.ann.is_staff, self.ann.is_superuser), (False, False))


class OssWritesWorld(MirrorWorld):

    @classmethod
    def build_oss_world(cls, prefix):
        cls.build_mirror_world(prefix)

    def post(self, name, args, data=None):
        self.client.force_login(self.admin)
        # A request runs in autocommit, outside any transaction, and a refused add() rolls back the atomic block
        # Django wraps it in. Inside the test's transaction that block has no savepoint of its own, so give the
        # request one.
        with transaction.atomic():
            return self.client.post(reverse(name, args=args), data or {}, HTTP_REFERER="http://testserver/referer")

    def assert_refused(self, response):
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], "http://testserver/referer")
        self.assertIn(str(MANAGED_BY_RBAC_MESSAGE), [str(m) for m in get_messages(response.wsgi_request)])


@override_settings(PRO_RBAC_ENABLED=True)
class OssWritesRefusedTest(RbacShadowMixin, OssWritesWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_oss_world("rcw")

    def setUp(self):
        super().setUp()
        # ben holds both lists through memberships, so removing him is a real change too.
        Product_Member.objects.create(product=self.product, user=self.ben, role=role("Reader"))
        Product_Type_Member.objects.create(product_type=self.pt, user=self.ben, role=role("Reader"))

    def assert_lists_unchanged(self):
        self.assertEqual(product_users(self.product), {self.ben.pk})
        self.assertEqual(type_users(self.pt), {self.ben.pk})

    def test_asset_and_organization_member_pages_refuse_with_a_message(self):
        self.assert_refused(self.post("add_product_authorized_users", (self.product.pk,), {"users": [self.ann.pk]}))
        self.assert_refused(self.post("delete_product_authorized_user", (self.product.pk, self.ben.pk)))
        self.assert_refused(self.post("add_product_type_authorized_users", (self.pt.pk,), {"users": [self.ann.pk]}))
        self.assert_refused(self.post("delete_product_type_authorized_user", (self.pt.pk, self.ben.pk)))
        self.assert_lists_unchanged()

    def test_user_page_authorize_and_revoke_refuse_with_a_message(self):
        self.assert_refused(self.post("authorize_user_for_products", (self.ann.pk,), {"products": [self.product.pk]}))
        self.assert_refused(self.post("authorize_user_for_product_types", (self.ann.pk,),
                                      {"product_types": [self.pt.pk]}))
        self.assert_refused(self.post("revoke_user_from_product", (self.ben.pk, self.product.pk)))
        self.assert_refused(self.post("revoke_user_from_product_type", (self.ben.pk, self.pt.pk)))
        self.assert_lists_unchanged()

    def test_api_refuses_a_change_with_400_before_saving_anything(self):
        api = APIClient()
        api.force_authenticate(self.admin)
        for route, obj in (("product", self.product), ("product_type", self.pt)):
            response = api.patch(reverse(f"{route}-detail", args=(obj.pk,)),
                                 {"authorized_users": [self.ann.pk, self.ben.pk], "description": "changed"},
                                 format="json")
            self.assertEqual(response.status_code, 400, response.content)
            self.assertEqual(response.json()["authorized_users"], [str(MANAGED_BY_RBAC_MESSAGE)])
            obj.refresh_from_db()
            self.assertNotEqual(obj.description, "changed")
            # Echoing the current list back (a full PUT does) is not a change and passes.
            response = api.patch(reverse(f"{route}-detail", args=(obj.pk,)),
                                 {"authorized_users": [self.ben.pk], "description": "changed"}, format="json")
            self.assertEqual(response.status_code, 200, response.content)
        self.assert_lists_unchanged()


@override_settings(PRO_RBAC_ENABLED=False)
class OssWritesWithRbacOffTest(OssWritesWorld, DojoTestCase):

    """With RBAC off nothing is installed: the same pages and API write authorized_users as in OSS."""

    @classmethod
    def setUpTestData(cls):
        cls.build_oss_world("rco")

    def test_pages_and_api_write_the_list(self):
        response = self.post("add_product_authorized_users", (self.product.pk,), {"users": [self.ann.pk]})
        self.assertRedirects(response, reverse("view_product", args=(self.product.pk,)), fetch_redirect_response=False)
        self.post("add_product_type_authorized_users", (self.pt.pk,), {"users": [self.ann.pk]})
        self.assertEqual(product_users(self.product), {self.ann.pk})
        self.assertEqual(type_users(self.pt), {self.ann.pk})
        self.post("delete_product_authorized_user", (self.product.pk, self.ann.pk))
        self.assertEqual(product_users(self.product), set())
        api = APIClient()
        api.force_authenticate(self.admin)
        response = api.patch(reverse("product-detail", args=(self.product.pk,)), {"authorized_users": [self.ben.pk]},
                             format="json")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(product_users(self.product), {self.ben.pk})
        # No membership was made from those writes: the mirror is one-way and off.
        self.assertFalse(Product_Member.objects.exists())


@override_settings(PRO_RBAC_ENABLED=True)
class CacheEvictionTest(RbacShadowMixin, MirrorWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_mirror_world("rce")

    def setUp(self):
        super().setUp()
        request = RequestFactory().get("/")
        request.cache = RequestCache()
        crum.set_current_request(request)
        self.addCleanup(crum.set_current_request, None)
        self.cache = request.cache

    def can_view(self, user):
        return oss_authorization.user_has_permission(user, self.product, Permissions.Product_View)

    def listed(self, user):
        return set(get_authorized_products(Permissions.Product_View, user=user))

    def test_a_check_after_a_membership_change_in_the_same_request_sees_it(self):
        self.assertFalse(self.can_view(self.ann))
        self.assertEqual(self.listed(self.ann), set())
        self.assertFalse(self.can_view(self.ben))
        Product_Member.objects.create(product=self.product, user=self.ann, role=role("Reader"))
        self.assertTrue(self.can_view(self.ann))
        self.assertEqual(self.listed(self.ann), {self.product})

    def test_group_and_global_role_changes_reach_every_cached_user(self):
        group = add_group("rce G")
        Product_Group.objects.create(product=self.product, group=group, role=role("Reader"))
        self.assertFalse(self.can_view(self.ann))
        self.assertFalse(self.can_view(self.ben))
        Dojo_Group_Member.objects.create(group=group, user=self.ann, role=role("Reader"))
        self.assertTrue(self.can_view(self.ann))
        Global_Role.objects.create(user=self.ben, role=role("Reader"))
        self.assertTrue(self.can_view(self.ben))
        Global_Role.objects.filter(user=self.ben).delete()
        self.assertFalse(self.can_view(self.ben))
