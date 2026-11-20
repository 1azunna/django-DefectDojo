"""
Shared by the RBAC tests (unittests/pro/test_rbac_*.py): the shadow mixin and a small world of organizations, assets,
their children and one user per grant path.
"""
from django.utils import timezone

from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Product,
    Product_Type,
    Test,
    Test_Type,
)
from dojo.pro.rbac import shadow
from dojo.pro.rbac.models import (
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
    RbacState,
    Role,
)


class RbacShadowMixin:

    """
    Installs the shadow for each test and uninstalls it afterwards, as ready() does once per process when RBAC is on.
    In a run with DD_PRO_RBAC_ENABLED set, ready() has installed it already, and it stays installed.
    """

    def setUp(self):
        super().setUp()
        if not shadow.is_installed():
            shadow.install()
            self.addCleanup(shadow.uninstall)


def mark_switched_over():
    """The switch-over has run (RBAC fails closed without it), without running it."""
    RbacState.objects.get_or_create(pk=RbacState.SINGLETON_ID, defaults={"switched_over_at": timezone.now()})


def role(name):
    return Role.objects.get(name=name)


def add_group(name, *users):
    group = Dojo_Group.objects.create(name=name)
    for user in users:
        Dojo_Group_Member.objects.create(group=group, user=user, role=role("Reader"))
    return group


class RbacWorld:

    """
    Organizations PT1 (assets A1, A2), PT2 (asset B1) and PT3 (no assets); one engagement, test and finding per asset.
    One user per grant path, each granting only on A1 or PT1 unless global:

    direct_<role> (a Product_Member of A1 per built-in role), pt_writer (Product_Type_Member of PT1),
    group_product (member of a group with Product_Group A1 Writer), group_pt (member of a group with
    Product_Type_Group PT1 Reader), global_reader / global_owner (Global_Role), global_group_maintainer (member of a
    group holding the global Maintainer role), staff (is_staff, no role), admin (superuser), outsider. The instance
    counts as switched over.
    """

    @classmethod
    def build_world(cls, prefix):
        now = timezone.now()
        mark_switched_over()
        cls.admin = Dojo_User.objects.create(username=f"{prefix}-admin", is_superuser=True, is_staff=True)
        cls.staff = Dojo_User.objects.create(username=f"{prefix}-staff", is_staff=True)
        cls.outsider = Dojo_User.objects.create(username=f"{prefix}-outsider")
        cls.pt1 = Product_Type.objects.create(name=f"{prefix} Org One")
        cls.pt2 = Product_Type.objects.create(name=f"{prefix} Org Two")
        cls.pt3 = Product_Type.objects.create(name=f"{prefix} Org Three")
        cls.a1 = Product.objects.create(name=f"{prefix} Asset A1", prod_type=cls.pt1, description="a1")
        cls.a2 = Product.objects.create(name=f"{prefix} Asset A2", prod_type=cls.pt1, description="a2")
        cls.b1 = Product.objects.create(name=f"{prefix} Asset B1", prod_type=cls.pt2, description="b1")
        cls.products = (cls.a1, cls.a2, cls.b1)
        test_type, _ = Test_Type.objects.get_or_create(name=f"{prefix} Scan")
        cls.engagements, cls.tests, cls.findings = {}, {}, {}
        for product in cls.products:
            engagement = Engagement.objects.create(name=f"{product.name} E", product=product, target_start=now,
                                                   target_end=now)
            test = Test.objects.create(engagement=engagement, test_type=test_type, target_start=now, target_end=now)
            finding = Finding.objects.create(title=f"{product.name} F", test=test, severity="High",
                                             reporter=cls.admin)
            cls.engagements[product.pk], cls.tests[product.pk], cls.findings[product.pk] = engagement, test, finding

        cls.direct = {}
        for name in ("Reader", "API_Importer", "Writer", "Maintainer", "Owner"):
            user = Dojo_User.objects.create(username=f"{prefix}-direct-{name.lower()}")
            Product_Member.objects.create(product=cls.a1, user=user, role=role(name))
            cls.direct[name] = user
        cls.pt_writer = Dojo_User.objects.create(username=f"{prefix}-pt-writer")
        Product_Type_Member.objects.create(product_type=cls.pt1, user=cls.pt_writer, role=role("Writer"))
        cls.group_product = Dojo_User.objects.create(username=f"{prefix}-group-product")
        Product_Group.objects.create(product=cls.a1, group=add_group(f"{prefix} G product", cls.group_product),
                                     role=role("Writer"))
        cls.group_pt = Dojo_User.objects.create(username=f"{prefix}-group-pt")
        Product_Type_Group.objects.create(product_type=cls.pt1, group=add_group(f"{prefix} G pt", cls.group_pt),
                                          role=role("Reader"))
        cls.global_reader = Dojo_User.objects.create(username=f"{prefix}-global-reader")
        Global_Role.objects.create(user=cls.global_reader, role=role("Reader"))
        cls.global_owner = Dojo_User.objects.create(username=f"{prefix}-global-owner")
        Global_Role.objects.create(user=cls.global_owner, role=role("Owner"))
        cls.global_group_maintainer = Dojo_User.objects.create(username=f"{prefix}-global-group-maintainer")
        Global_Role.objects.create(group=add_group(f"{prefix} G global", cls.global_group_maintainer),
                                   role=role("Maintainer"))

    @classmethod
    def world_users(cls):
        return [cls.admin, cls.staff, cls.outsider, *cls.direct.values(), cls.pt_writer, cls.group_product,
                cls.group_pt, cls.global_reader, cls.global_owner, cls.global_group_maintainer]
