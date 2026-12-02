"""
RBAC resolver (R1a), through the shadowed OSS entry points: each grant path (direct product member, product-type
member, product group, product-type group, global role, superuser), role granularity (Reader cannot edit,
API_Importer can reimport), staff semantics, the action -> permission mapping and a constant query count.
"""
from django.db import connection
from django.test.utils import CaptureQueriesContext

from dojo.authorization import authorization as oss_authorization
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Product
from dojo.pro.rbac.models import Product_Member
from dojo.product.queries import get_authorized_products
from dojo.request_cache import begin_task_cache, end_task_cache
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld, role


def can(user, obj, permission):
    # Looked up at call time: the shadow replaces the module attribute.
    return oss_authorization.user_has_permission(user, obj, permission)


class ResolverPathsTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("rbr")

    def test_each_grant_path_reaches_its_scope_only(self):
        a1_finding, a2_finding, b1_finding = (self.findings[p.pk] for p in self.products)
        paths = {
            "direct product member": (self.direct["Reader"], {a1_finding}),
            "product-type member": (self.pt_writer, {a1_finding, a2_finding}),
            "product group": (self.group_product, {a1_finding}),
            "product-type group": (self.group_pt, {a1_finding, a2_finding}),
            "global role": (self.global_reader, {a1_finding, a2_finding, b1_finding}),
            "global role through a group": (self.global_group_maintainer, {a1_finding, a2_finding, b1_finding}),
            "superuser": (self.admin, {a1_finding, a2_finding, b1_finding}),
            "no grant": (self.outsider, set()),
            "staff without a role": (self.staff, set()),
        }
        for label, (user, visible) in paths.items():
            with self.subTest(label):
                for finding in (a1_finding, a2_finding, b1_finding):
                    self.assertEqual(can(user, finding, Permissions.Finding_View), finding in visible, finding.title)
                    self.assertEqual(can(user, finding, "view"), finding in visible, finding.title)
                    self.assertEqual(can(user, finding.test.engagement, "view"), finding in visible)

    def test_reader_views_but_cannot_edit_or_delete(self):
        reader, a1 = self.direct["Reader"], self.a1
        engagement, test, finding = self.engagements[a1.pk], self.tests[a1.pk], self.findings[a1.pk]
        for obj in (a1, engagement, test, finding):
            self.assertTrue(can(reader, obj, "view"), obj)
            self.assertFalse(can(reader, obj, "edit"), obj)
            self.assertFalse(can(reader, obj, "delete"), obj)
        for permission in (Permissions.Product_Edit, Permissions.Engagement_Edit, Permissions.Test_Edit,
                           Permissions.Finding_Edit, Permissions.Import_Scan_Result, Permissions.Engagement_Add):
            self.assertFalse(can(reader, a1, permission), permission)
        # Reader's one non-view grant: adding a note ("add" on a finding means Note_Add).
        self.assertTrue(can(reader, finding, "add"))
        self.assertTrue(can(self.group_pt, finding, Permissions.Note_Add))

    def test_api_importer_can_reimport(self):
        importer, a1 = self.direct["API_Importer"], self.a1
        engagement, test = self.engagements[a1.pk], self.tests[a1.pk]
        self.assertTrue(can(importer, engagement, Permissions.Engagement_Edit))
        self.assertTrue(can(importer, test, Permissions.Test_Edit))
        self.assertTrue(can(importer, test, "edit"))
        self.assertTrue(can(importer, engagement, "import"))
        self.assertTrue(can(importer, a1, Permissions.Engagement_Add))
        # ... and nothing a Writer adds beyond reimport.
        self.assertFalse(can(importer, self.findings[a1.pk], "edit"))
        self.assertFalse(can(importer, a1, "edit"))
        self.assertFalse(can(importer, self.engagements[self.b1.pk], Permissions.Engagement_Edit))

    def test_role_granularity_on_deletes_and_members(self):
        a1 = self.a1
        self.assertFalse(can(self.direct["Writer"], self.engagements[a1.pk], "delete"))
        self.assertTrue(can(self.direct["Maintainer"], self.engagements[a1.pk], "delete"))
        self.assertFalse(can(self.direct["Maintainer"], a1, "delete"))
        self.assertTrue(can(self.direct["Owner"], a1, "delete"))
        self.assertTrue(can(self.direct["Maintainer"], a1, "staff_only"))
        self.assertFalse(can(self.direct["Writer"], a1, "staff_only"))
        # A member may remove themselves, except the last Owner.
        reader_row = Product_Member.objects.get(product=a1, user=self.direct["Reader"])
        owner_row = Product_Member.objects.get(product=a1, user=self.direct["Owner"])
        self.assertTrue(can(self.direct["Reader"], reader_row, "delete"))
        self.assertFalse(can(self.direct["Writer"], reader_row, "delete"))
        self.assertTrue(can(self.direct["Maintainer"], reader_row, "delete"))
        self.assertFalse(can(self.direct["Owner"], owner_row, "delete"))
        Product_Member.objects.create(product=a1, user=self.direct["Writer"], role=role("Owner"))
        self.assertTrue(can(self.direct["Owner"], owner_row, "delete"))

    def test_product_type_view_through_one_of_its_products(self):
        reader = self.direct["Reader"]
        self.assertTrue(can(reader, self.pt1, "view"))
        self.assertFalse(can(reader, self.pt1, "edit"))
        self.assertFalse(can(reader, self.pt2, "view"))
        self.assertTrue(can(self.pt_writer, self.pt1, Permissions.Product_Type_View))
        self.assertFalse(can(self.pt_writer, self.pt3, Permissions.Product_Type_View))

    def test_global_permissions_and_global_owner(self):
        global_has = oss_authorization.user_has_global_permission
        owner_check = oss_authorization.user_is_superuser_or_global_owner
        self.assertTrue(global_has(self.global_owner, "add"))
        self.assertTrue(global_has(self.global_group_maintainer, Permissions.Product_Type_Add))
        self.assertFalse(global_has(self.global_reader, "add"))
        self.assertTrue(global_has(self.global_reader, Permissions.Product_View))
        self.assertFalse(global_has(self.global_reader, Permissions.Product_Edit))
        self.assertFalse(global_has(self.direct["Owner"], Permissions.Product_View))
        self.assertTrue(owner_check(self.global_owner))
        self.assertTrue(owner_check(self.admin))
        self.assertFalse(owner_check(self.global_group_maintainer))
        self.assertFalse(owner_check(self.direct["Owner"]))

    def test_staff_keep_only_the_configuration_bypass(self):
        self.assertTrue(oss_authorization.user_has_configuration_permission(self.staff, "auth.view_user"))
        self.assertFalse(oss_authorization.user_has_configuration_permission(self.direct["Owner"], "auth.view_user"))
        self.assertFalse(oss_authorization.user_has_global_permission(self.staff, Permissions.Product_View))
        self.assertFalse(oss_authorization.user_is_superuser_or_global_owner(self.staff))
        for product in self.products:
            self.assertFalse(can(self.staff, product, "view"))
            self.assertFalse(can(self.staff, product, "delete"))
        self.assertEqual(list(get_authorized_products(Permissions.Product_View, user=self.staff)), [])

    def test_unknown_class_raises_like_oss(self):
        with self.assertRaises(oss_authorization.NoAuthorizationImplementedError):
            can(self.direct["Reader"], self.direct["Reader"], "view")


class ResolverQueryCountTest(PinnedRulesListenerMixin, RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("rbq")

    def _count(self, function):
        with CaptureQueriesContext(connection) as ctx:
            function()
        return len(ctx.captured_queries)

    def test_object_checks_cost_the_resolver_queries_once_per_request(self):
        user = self.direct["Writer"]
        many = [self.a1] * 25 + [self.a2] * 25
        begin_task_cache()
        self.addCleanup(end_task_cache)
        # Role map + the membership UNION, then nothing more for any number of checks.
        self.assertEqual(self._count(lambda: [can(user, p, Permissions.Product_View) for p in many]), 2)
        self.assertEqual(self._count(lambda: [can(user, p, "edit") for p in many]), 0)

    def test_list_query_count_does_not_grow_with_visible_products(self):
        user = self.direct["Reader"]
        listing = lambda: list(get_authorized_products(Permissions.Product_View, user=user))  # noqa: E731
        one = self._count(listing)
        self.assertEqual(len(listing()), 1)
        for i in range(24):
            product = Product.objects.create(name=f"rbq extra {i}", prod_type=self.pt2, description="x")
            Product_Member.objects.create(product=product, user=user, role=role("Reader"))
        self.assertEqual(len(listing()), 25)
        self.assertEqual(self._count(listing), one)
        # Role map, membership UNION, the list itself.
        self.assertEqual(one, 3)
