"""
RBAC adopted tables (R1a): pro_rbac's models share their tables with the dojo managed=False shells, and deleting a
user, asset, organization or Django group must behave exactly as in OSS: each row is collected once (the delete
preview lists it once) and is deleted.
"""
from django.contrib.admin.utils import NestedObjects
from django.contrib.auth.models import Group
from django.db import DEFAULT_DB_ALIAS

from dojo.models import Dojo_User, Product, Product_Type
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
from unittests.pro.rbac_world import role

ADOPTED_TABLES = {
    "dojo_dojo_group", "dojo_dojo_group_member", "dojo_global_role", "dojo_product_member", "dojo_product_group",
    "dojo_product_type_member", "dojo_product_type_group",
}


def _flatten(nested):
    for item in nested:
        if isinstance(item, list):
            yield from _flatten(item)
        else:
            yield item


def _collected(obj):
    collector = NestedObjects(using=DEFAULT_DB_ALIAS)
    collector.collect([obj])
    return sorted((o._meta.db_table, o.pk) for o in _flatten(collector.nested())
                  if o._meta.db_table in ADOPTED_TABLES)


class AdoptedTablesDeletionTest(DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.user = Dojo_User.objects.create(username="rbt-user")
        cls.auth_group = Group.objects.create(name="rbt auth group")
        cls.pt = Product_Type.objects.create(name="rbt Org")
        cls.product = Product.objects.create(name="rbt Asset", prod_type=cls.pt, description="x")
        cls.group = Dojo_Group.objects.create(name="rbt group", auth_group=cls.auth_group)
        cls.group_member = Dojo_Group_Member.objects.create(group=cls.group, user=cls.user, role=role("Reader"))
        cls.global_role = Global_Role.objects.create(user=cls.user, role=role("Reader"))
        cls.product_member = Product_Member.objects.create(product=cls.product, user=cls.user, role=role("Writer"))
        cls.pt_member = Product_Type_Member.objects.create(product_type=cls.pt, user=cls.user, role=role("Reader"))
        cls.product_group = Product_Group.objects.create(product=cls.product, group=cls.group, role=role("Reader"))
        cls.pt_group = Product_Type_Group.objects.create(product_type=cls.pt, group=cls.group, role=role("Reader"))

    def test_deleting_a_user_collects_and_deletes_each_row_once(self):
        self.assertEqual(_collected(self.user), sorted([
            ("dojo_dojo_group_member", self.group_member.pk), ("dojo_global_role", self.global_role.pk),
            ("dojo_product_member", self.product_member.pk), ("dojo_product_type_member", self.pt_member.pk),
        ]))
        self.user.delete()
        self.assertFalse(Product_Member.objects.filter(pk=self.product_member.pk).exists())
        self.assertFalse(Global_Role.objects.filter(pk=self.global_role.pk).exists())
        self.assertFalse(Dojo_Group_Member.objects.filter(pk=self.group_member.pk).exists())

    def test_deleting_an_asset_or_organization_collects_each_row_once(self):
        self.assertEqual(_collected(self.product), sorted([
            ("dojo_product_member", self.product_member.pk), ("dojo_product_group", self.product_group.pk),
        ]))
        self.assertEqual(_collected(self.pt), sorted([
            ("dojo_product_member", self.product_member.pk), ("dojo_product_group", self.product_group.pk),
            ("dojo_product_type_member", self.pt_member.pk), ("dojo_product_type_group", self.pt_group.pk),
        ]))
        self.pt.delete()
        self.assertFalse(Product_Type_Member.objects.filter(pk=self.pt_member.pk).exists())
        self.assertFalse(Product_Group.objects.filter(pk=self.product_group.pk).exists())

    def test_deleting_a_django_group_collects_the_dojo_group_once(self):
        collected = _collected(self.auth_group)
        self.assertEqual(collected.count(("dojo_dojo_group", self.group.pk)), 1)
        self.assertEqual(len(collected), len(set(collected)))
        self.auth_group.delete()
        self.assertFalse(Dojo_Group.objects.filter(pk=self.group.pk).exists())
