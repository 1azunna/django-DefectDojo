"""
RBAC R3a, the items R1 carried (rbac.md §5): the Pro readers of ``authorized_users`` read memberships in RBAC mode
(Access Administration, service users; the remediation My Teams scope already reads the group tables), and the system
check ``pro_rbac.E001`` stops a process whose ``DD_PRO_RBAC_ENABLED`` does not match a switched-over database.

The world's memberships are written while the mirror is off, so ``authorized_users`` stays empty: a reader that still
used it would find nothing.
"""
from django.core import checks
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User, Engagement, Product, Product_Type
from dojo.pro.identity import access, service_users
from dojo.pro.rbac import checks as rbac_checks
from dojo.pro.rbac import member_services, mirror
from dojo.pro.rbac.models import (
    Dojo_Group_Member,
    Global_Role,
    Product_Group,
    Product_Member,
    Product_Type_Member,
    RbacState,
)
from dojo.pro.remediation.queries import team_product_q
from dojo.product.queries import get_authorized_products
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, add_group, mark_switched_over, role


class CarriedWorld(RbacShadowMixin, DojoTestCase):

    """
    PT1 (assets A, B), PT2 (asset C), PT3 (asset D). direct: Reader on A; org: Writer on PT1; grouped: member of a group
    holding Reader on C; mixed: Reader on A and on PT2; global_reader: global Reader; staff: is_staff, no role.
    """

    @classmethod
    def setUpTestData(cls):
        mark_switched_over()
        now = timezone.now()
        cls.admin = Dojo_User.objects.create(username="r3c-admin", is_superuser=True, is_staff=True, last_login=now)
        cls.staff = Dojo_User.objects.create(username="r3c-staff", is_staff=True, last_login=now)
        cls.direct = Dojo_User.objects.create(username="r3c-direct", last_login=now)
        cls.org = Dojo_User.objects.create(username="r3c-org", last_login=now)
        cls.grouped = Dojo_User.objects.create(username="r3c-grouped", last_login=now)
        cls.mixed = Dojo_User.objects.create(username="r3c-mixed", last_login=now)
        cls.global_reader = Dojo_User.objects.create(username="r3c-global-reader", last_login=now)
        cls.outsider = Dojo_User.objects.create(username="r3c-outsider", last_login=now)
        cls.pt1 = Product_Type.objects.create(name="r3c Org One")
        cls.pt2 = Product_Type.objects.create(name="r3c Org Two")
        cls.pt3 = Product_Type.objects.create(name="r3c Org Three")
        cls.a = Product.objects.create(name="r3c A", prod_type=cls.pt1, description="a")
        cls.b = Product.objects.create(name="r3c B", prod_type=cls.pt1, description="b")
        cls.c = Product.objects.create(name="r3c C", prod_type=cls.pt2, description="c")
        cls.d = Product.objects.create(name="r3c D", prod_type=cls.pt3, description="d")
        Product_Member.objects.create(product=cls.a, user=cls.direct, role=role("Reader"))
        Product_Type_Member.objects.create(product_type=cls.pt1, user=cls.org, role=role("Writer"))
        cls.team = add_group("r3c team", cls.grouped)
        Product_Group.objects.create(product=cls.c, group=cls.team, role=role("Reader"))
        Product_Member.objects.create(product=cls.a, user=cls.mixed, role=role("Reader"))
        Product_Type_Member.objects.create(product_type=cls.pt2, user=cls.mixed, role=role("Reader"))
        Global_Role.objects.create(user=cls.global_reader, role=role("Reader"))

    def users(self):
        return [self.admin, self.staff, self.direct, self.org, self.grouped, self.mixed, self.global_reader,
                self.outsider]


@override_settings(PRO_RBAC_ENABLED=True)
class AccessAdministrationUnderRbacTest(CarriedWorld):

    def test_tables_and_audit_follow_the_memberships(self):
        everything = {user.pk for user in access.audit_users(self.admin, status="all").filter(audit_everything=True)}
        audit = {user.pk: user for user in access.audit_users(self.admin, status="all")}
        for target in self.users():
            with self.subTest(user=target.username):
                reaches = access.reaches_everything(target)
                self.assertEqual(reaches, target.pk in everything)
                if reaches:
                    continue
                assets = set(get_authorized_products(Permissions.Product_View, user=target).values_list("id",
                                                                                                         flat=True))
                rows = access.asset_table(target, self.admin).rows
                self.assertEqual({row["id"] for row in rows}, assets)
                self.assertEqual(audit[target.pk].audit_assets, len(assets))
        self.assertEqual(everything, {self.admin.pk, self.global_reader.pk})
        self.assertFalse(access.reaches_everything(self.staff))
        rows = access.asset_table(self.mixed, self.admin).rows
        self.assertEqual(sorted((row["id"], row["via"]) for row in rows),
                         sorted([(self.a.pk, "direct"), (self.c.pk, "organization")]))
        self.assertEqual({row["id"] for row in access.asset_table(self.grouped, self.admin).rows}, {self.c.pk})
        self.assertEqual({row["id"] for row in access.organization_table(self.org, self.admin).rows}, {self.pt1.pk})
        self.assertEqual((audit[self.org.pk].audit_organizations, audit[self.org.pk].audit_assets), (1, 2))
        self.assertNotIn(access.NO_ACCESS, access.summary(self.grouped).flags)
        self.assertIn(access.NO_ACCESS, access.summary(self.outsider).flags)


@override_settings(PRO_RBAC_ENABLED=True)
class ServiceUsersUnderRbacTest(CarriedWorld):

    def setUp(self):
        super().setUp()
        self.service_user, _token = service_users.create(label="r3c Scanner", username="svc-r3c-scanner",
                                                         acting_user=self.admin)
        user = self.service_user.user
        # Written with the mirror suspended (as the switch-over writes), so authorized_users does not list them: the
        # page and the delete rules must read the memberships themselves.
        with mirror.suspended():
            Product_Member.objects.create(product=self.b, user=user, role=role("API_Importer"))
            Dojo_Group_Member.objects.create(group=self.team, user=user, role=role("Reader"))
            Product_Type_Member.objects.create(product_type=self.pt3, user=user, role=role("Reader"))
            Global_Role.objects.create(user=user, role=role("Reader"))
        self.assertFalse(Product.objects.filter(authorized_users=user).exists())

    def test_the_service_user_page_lists_its_memberships(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_service_user", args=(self.service_user.pk,)))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(list(response.context["organizations"]), [self.pt3])
        self.assertEqual(set(response.context["assets"]), {self.b, self.c})

    def test_its_memberships_do_not_block_deleting_it(self):
        self.assertEqual(service_users.delete_blockers(self.service_user), [])
        user_id = self.service_user.user_id
        service_users.delete(self.service_user, acting_user=self.admin)
        self.assertFalse(Dojo_User.objects.filter(pk=user_id).exists())
        self.assertFalse(Product_Member.objects.filter(user_id=user_id).exists())
        self.assertFalse(Global_Role.objects.filter(user_id=user_id).exists())


@override_settings(PRO_RBAC_ENABLED=True)
class MyTeamsUnderRbacTest(CarriedWorld):

    def test_my_teams_reads_group_grants_made_through_the_services(self):
        now = timezone.now()
        engagements = {product: Engagement.objects.create(name=f"{product.name} E", product=product,
                                                          target_start=now, target_end=now)
                       for product in (self.a, self.b, self.c, self.d)}
        teams = Engagement.objects.filter(team_product_q(self.grouped))
        self.assertEqual(set(teams), {engagements[self.c]})
        member_services.add_membership(self.admin, Product_Group, self.d, self.team, role("Reader"))
        self.assertEqual(set(Engagement.objects.filter(team_product_q(self.grouped))),
                         {engagements[self.c], engagements[self.d]})


class SettingMatchesStateCheckTest(DojoTestCase):

    def errors(self):
        return [m.id for m in checks.run_checks(include_deployment_checks=False) if m.id.startswith("pro_rbac.")]

    @override_settings(PRO_RBAC_ENABLED=False)
    def test_e001_when_rbac_is_off_on_a_switched_over_database(self):
        self.assertEqual(self.errors(), [])
        mark_switched_over()
        self.assertEqual(self.errors(), ["pro_rbac.E001"])
        message = rbac_checks.check_setting_matches_state()[0]
        self.assertEqual(message.level, checks.ERROR)
        self.assertIn("pro_rbac_switch_back", message.hint)
        RbacState.objects.all().delete()
        self.assertEqual(self.errors(), [])

    @override_settings(PRO_RBAC_ENABLED=True)
    def test_no_e001_when_rbac_is_on(self):
        mark_switched_over()
        self.assertEqual(self.errors(), [])
