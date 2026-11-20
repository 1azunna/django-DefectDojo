"""
RBAC switch-over and switch-back (R1b; build plan §3.2-3.4), on fixtures shaped like the dev database's findings:
stale pre-0268 Owner rows that ``authorized_users`` does not back (an organization Owner row for a superuser and one for
a regular user), a backed row above Reader, group and global grants, staff users, and ``authorized_users`` entries on
assets and organizations with no membership.
"""
import threading
import time
import uuid
from io import StringIO

from django.core.management import CommandError, call_command
from django.db import connection
from django.db.models.signals import post_save
from django.test import SimpleTestCase, override_settings
from django.utils import timezone

from dojo.models import Dojo_User, Notifications, Product, Product_Type
from dojo.pro.rbac import switch_over as service
from dojo.pro.rbac.models import (
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    LegacyRbacSnapshot,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
    RbacState,
)
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import add_group, role

GRANT_MODELS = (Product_Member, Product_Type_Member, Product_Group, Product_Type_Group, Global_Role, Dojo_Group,
                Dojo_Group_Member)


def authorized_pairs():
    return (set(Product.authorized_users.through.objects.values_list("product_id", "dojo_user_id")),
            set(Product_Type.authorized_users.through.objects.values_list("product_type_id", "dojo_user_id")))


def database_state():
    """Every row the switch-over may touch, so a dry run can be shown to write nothing."""
    state = {model._meta.db_table: sorted(map(repr, model.objects.order_by("pk").values())) for model in GRANT_MODELS}
    state["pairs"] = authorized_pairs()
    state["snapshots"] = LegacyRbacSnapshot.objects.count()
    state["rbac_state"] = RbacState.objects.count()
    state["flags"] = sorted(Dojo_User.objects.values_list("id", "is_staff", "is_superuser"))
    return state


class LegacyWorld:

    """The legacy instance the switch-over converts (see the module docstring)."""

    @classmethod
    def build_legacy(cls, prefix):
        make = Dojo_User.objects.create
        cls.admin = make(username=f"{prefix}-admin", is_superuser=True, is_staff=True)
        cls.staff = make(username=f"{prefix}-staff", is_staff=True)
        cls.scoped = make(username=f"{prefix}-scoped")
        cls.alice = make(username=f"{prefix}-alice")
        cls.bob = make(username=f"{prefix}-bob")
        cls.carol = make(username=f"{prefix}-carol")
        cls.pt1 = Product_Type.objects.create(name=f"{prefix} PT1")
        cls.pt5 = Product_Type.objects.create(name=f"{prefix} PT5")
        cls.pt7 = Product_Type.objects.create(name=f"{prefix} PT7")
        cls.p1 = Product.objects.create(name=f"{prefix} P1", prod_type=cls.pt7, description="p1")
        cls.p2 = Product.objects.create(name=f"{prefix} P2", prod_type=cls.pt1, description="p2")
        # authorized_users, the current state since upstream 0268.
        cls.pt7.authorized_users.add(cls.alice)
        cls.p1.authorized_users.add(cls.bob, cls.carol)
        cls.p2.authorized_users.add(cls.alice)
        # Stale pre-0268 rows that authorized_users does not back (the dev database's pt1/admin and pt5/test_scoped).
        cls.stale_admin = Product_Type_Member.objects.create(product_type=cls.pt1, user=cls.admin, role=role("Owner"))
        cls.stale_scoped = Product_Type_Member.objects.create(product_type=cls.pt5, user=cls.scoped,
                                                              role=role("Owner"))
        cls.stale_product = Product_Member.objects.create(product=cls.p2, user=cls.bob, role=role("Writer"))
        # A backed row above Reader, and a duplicate of it.
        cls.backed_owner = Product_Member.objects.create(product=cls.p1, user=cls.bob, role=role("Owner"))
        cls.backed_twin = Product_Member.objects.create(product=cls.p1, user=cls.bob, role=role("Writer"))
        # Group and global grants, which 0268 flattened.
        cls.group = add_group(f"{prefix} G", cls.carol)
        Product_Group.objects.create(product=cls.p1, group=cls.group, role=role("Maintainer"))
        Product_Type_Group.objects.create(product_type=cls.pt7, group=cls.group, role=role("Owner"))
        Global_Role.objects.create(user=cls.carol, role=role("Owner"))
        Global_Role.objects.create(group=cls.group, role=role("Writer"))


class SwitchOverTest(LegacyWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_legacy("rcs")

    def test_switch_over_converts_the_legacy_state(self):
        rows_before = {model._meta.db_table: list(model.objects.order_by("pk").values()) for model in GRANT_MODELS}
        pairs_before = authorized_pairs()

        result = service.switch_over(by="test")

        self.assertIsNone(result["already"])
        counts = result["counts"]
        # 1. Snapshot: one row per table, holding every row as it was.
        snapshots = {s.table: s.rows for s in LegacyRbacSnapshot.objects.all()}
        self.assertEqual(set(snapshots), set(rows_before))
        for table, rows in rows_before.items():
            self.assertEqual(snapshots[table], rows, table)
        # 2. Stale rows authorized_users does not back are gone, the duplicate too; 3. the kept row is a Reader.
        for stale in (self.stale_admin, self.stale_scoped, self.stale_product, self.backed_twin):
            self.assertFalse(type(stale).objects.filter(pk=stale.pk).exists(), stale)
        self.backed_owner.refresh_from_db()
        self.assertEqual(self.backed_owner.role, role("Reader"))
        # 4. Group and global grants are deleted; the group and its members stay.
        self.assertFalse(Product_Group.objects.exists())
        self.assertFalse(Product_Type_Group.objects.exists())
        self.assertTrue(Dojo_Group_Member.objects.filter(group=self.group, user=self.carol).exists())
        # 5. Every authorized_users entry is now exactly one Reader membership, and nothing else is.
        self.assertEqual(
            sorted(Product_Member.objects.values_list("product_id", "user_id", "role__name")),
            sorted((p, u, "Reader") for p, u in pairs_before[0]))
        self.assertEqual(
            sorted(Product_Type_Member.objects.values_list("product_type_id", "user_id", "role__name")),
            sorted((pt, u, "Reader") for pt, u in pairs_before[1]))
        self.assertEqual(authorized_pairs(), pairs_before)
        # 6. Only the non-superuser staff user holds a global role: Maintainer.
        self.assertEqual(list(Global_Role.objects.values_list("user_id", "group_id", "role__name")),
                         [(self.staff.pk, None, "Maintainer")])
        # 7. The state records the run.
        state = RbacState.objects.get()
        self.assertEqual(state.switched_over_by, "test")
        self.assertEqual(state.counts, counts)
        self.assertEqual(counts["product_type_members_pruned"], 2)
        self.assertEqual(counts["product_members_pruned"], 1)
        self.assertEqual(counts["product_members_duplicates_removed"], 1)
        self.assertEqual(counts["product_members_capped_at_reader"], 1)
        self.assertEqual(counts["product_reader_members_created"], 2)
        self.assertEqual(counts["product_type_reader_members_created"], 1)
        self.assertEqual(counts["global_roles_deleted"], 2)
        self.assertEqual(counts["staff_to_global_maintainer"], 1)

    def test_second_run_changes_nothing(self):
        service.switch_over(by="first")
        before = database_state()
        result = service.switch_over(by="second")
        self.assertEqual(result["counts"], {})
        self.assertEqual(result["already"].switched_over_by, "first")
        self.assertEqual(database_state(), before)

    def test_dry_run_writes_nothing_and_counts_what_the_run_does(self):
        before = database_state()
        dry = service.switch_over(by="dry", dry_run=True)
        self.assertEqual(database_state(), before)
        self.assertIsNone(dry["already"])
        real = service.switch_over(by="real")
        self.assertEqual(dry["counts"], real["counts"])


class SwitchOverCommandTest(LegacyWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_legacy("rcc")

    def run_command(self, name, *args):
        out = StringIO()
        call_command(name, *args, stdout=out)
        return out.getvalue()

    @override_settings(PRO_RBAC_ENABLED=False)
    def test_refuses_when_the_setting_is_unset_unless_if_enabled(self):
        before = database_state()
        with self.assertRaisesMessage(CommandError, "DD_PRO_RBAC_ENABLED is not set"):
            self.run_command("pro_rbac_switch_over")
        self.assertIn("nothing to do", self.run_command("pro_rbac_switch_over", "--if-enabled"))
        self.assertEqual(database_state(), before)

    @override_settings(PRO_RBAC_ENABLED=True)
    def test_dry_run_then_run_then_rerun(self):
        before = database_state()
        out = self.run_command("pro_rbac_switch_over", "--dry-run")
        self.assertIn("Dry run, nothing written", out)
        self.assertIn("staff_to_global_maintainer: 1", out)
        self.assertEqual(database_state(), before)
        out = self.run_command("pro_rbac_switch_over", "--if-enabled")
        self.assertIn("Switched over:", out)
        self.assertIn("product_type_members_pruned: 2", out)
        self.assertTrue(RbacState.objects.exists())
        self.assertIn("Already switched over", self.run_command("pro_rbac_switch_over"))


class SwitchBackTest(LegacyWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_legacy("rcb")

    def test_switch_over_then_back_leaves_authorized_users_as_they_were(self):
        before = authorized_pairs()
        service.switch_over(by="test")
        counts = service.switch_back()
        self.assertEqual(authorized_pairs(), before)
        self.assertFalse(RbacState.objects.exists())
        self.assertEqual(counts["product_authorized_users_added"] + counts["product_authorized_users_removed"], 0)
        # Every converted entry is a Reader, which gains write access under OSS: reported.
        self.assertEqual(counts["product_read_only_members"], 3)
        self.assertEqual(counts["product_type_read_only_members"], 1)

    def test_switch_back_rederives_authorized_users_from_the_memberships(self):
        service.switch_over(by="test")
        # Membership changes made after the switch-over (with the mirror off, so the list has drifted) ...
        Product_Member.objects.create(product=self.p2, user=self.carol, role=role("Writer"))
        Product_Member.objects.filter(product=self.p1, user=self.bob).delete()
        group = add_group("rcb late", self.scoped)
        Product_Type_Group.objects.create(product_type=self.pt5, group=group, role=role("Reader"))
        # ... and a row written straight into the list, which no membership backs.
        Product_Type.authorized_users.through.objects.create(product_type_id=self.pt1.pk, dojo_user_id=self.bob.pk)

        counts = service.switch_back()

        products, product_types = authorized_pairs()
        self.assertEqual(products, {(self.p1.pk, self.carol.pk), (self.p2.pk, self.alice.pk),
                                    (self.p2.pk, self.carol.pk)})
        self.assertEqual(product_types, {(self.pt7.pk, self.alice.pk), (self.pt5.pk, self.scoped.pk)})
        self.assertEqual(counts["product_authorized_users_added"], 1)
        self.assertEqual(counts["product_authorized_users_removed"], 1)
        self.assertEqual(counts["product_type_authorized_users_added"], 1)
        self.assertEqual(counts["product_type_authorized_users_removed"], 1)

    def test_global_roles_reach_the_flags_only_when_asked(self):
        service.switch_over(by="test")
        owner = Dojo_User.objects.create(username="rcb-global-owner")
        Global_Role.objects.create(user=owner, role=role("Owner"))
        group_writer = Dojo_User.objects.create(username="rcb-group-writer")
        Global_Role.objects.create(group=add_group("rcb writers", group_writer), role=role("Writer"))
        reader = Dojo_User.objects.create(username="rcb-global-reader")
        Global_Role.objects.create(user=reader, role=role("Reader"))
        flags = lambda user: Dojo_User.objects.values_list("is_staff", "is_superuser").get(pk=user.pk)  # noqa: E731

        service.switch_back()
        self.assertEqual([flags(u) for u in (owner, group_writer, reader)], [(False, False)] * 3)

        service.switch_over(by="again")
        Global_Role.objects.create(user=owner, role=role("Owner"))
        Global_Role.objects.create(group=Dojo_Group.objects.get(name="rcb writers"), role=role("Writer"))
        Global_Role.objects.create(user=reader, role=role("Reader"))
        counts = service.switch_back(apply_global_roles=True)
        self.assertEqual(flags(owner), (False, True))
        self.assertEqual(flags(group_writer), (True, False))
        self.assertEqual(flags(reader), (False, False))
        self.assertEqual(counts["users_made_superuser"], 1)


class SwitchOverConcurrencyTest(SimpleTestCase):

    """
    Two switch-overs at once, each in its own thread and connection, so they really overlap. A TestCase cannot do this
    (its rows are invisible to a second connection) and a TransactionTestCase's flush would empty the shared --keepdb
    test database, so this test commits its own rows and removes everything afterwards.
    """

    databases = {"default"}

    def setUp(self):
        super().setUp()
        for model in (*GRANT_MODELS[:5], RbacState, LegacyRbacSnapshot):
            # The switch-over works on the whole database: it must hold only this test's rows.
            self.assertFalse(model.objects.exists(), f"{model.__name__} has committed rows")
        suffix = uuid.uuid4().hex[:10]
        self.notifications_before = set(Notifications.objects.values_list("id", flat=True))
        self.user = Dojo_User.objects.create(username=f"rcx-user-{suffix}")
        self.staff = Dojo_User.objects.create(username=f"rcx-staff-{suffix}", is_staff=True)
        self.pt = Product_Type.objects.create(name=f"rcx PT {suffix}")
        self.product = Product.objects.create(name=f"rcx P {suffix}", prod_type=self.pt, description="x")
        self.product.authorized_users.add(self.user)
        self.addCleanup(self.remove_rows)

    def remove_rows(self):
        # setUp found these tables empty, so every row in them now is the switch-over's.
        for model in (RbacState, LegacyRbacSnapshot, Product_Member, Product_Type_Member, Global_Role):
            model.objects.all().delete()
        Product.objects.filter(pk=self.product.pk).delete()
        Product_Type.objects.filter(pk=self.pt.pk).delete()
        Dojo_User.objects.filter(pk__in=[self.user.pk, self.staff.pk]).delete()
        Notifications.objects.exclude(id__in=self.notifications_before).delete()

    def test_concurrent_runs_switch_over_once(self):
        holding, release = threading.Event(), threading.Event()
        results = {}

        def hold_first_run(sender, instance, created, **kwargs):
            # Test-only receiver: the first run waits here, after inserting RbacState and before committing.
            if threading.current_thread().name == "first":
                holding.set()
                release.wait(20)

        post_save.connect(hold_first_run, sender=RbacState, dispatch_uid="rcx-hold")
        self.addCleanup(post_save.disconnect, sender=RbacState, dispatch_uid="rcx-hold")

        def run(name):
            try:
                results[name] = service.switch_over(by=name)
            except Exception as error:
                results[name] = error
            finally:
                connection.close()

        first = threading.Thread(target=run, args=("first",), name="first", daemon=True)
        second = threading.Thread(target=run, args=("second",), name="second", daemon=True)
        first.start()
        self.assertTrue(holding.wait(20))
        second.start()
        time.sleep(1)  # the second run is now waiting on the first one's uncommitted RbacState row
        self.assertTrue(second.is_alive())
        release.set()
        first.join(30)
        second.join(30)

        self.assertIsNone(results["first"]["already"], results["first"])
        self.assertIsInstance(results["second"], dict, results["second"])
        self.assertEqual(results["second"]["already"].switched_over_by, "first")
        self.assertEqual(results["second"]["counts"], {})
        self.assertEqual(RbacState.objects.count(), 1)
        self.assertEqual(LegacyRbacSnapshot.objects.count(), len(GRANT_MODELS))
        self.assertEqual(list(Product_Member.objects.values_list("product_id", "user_id", "role__name")),
                         [(self.product.pk, self.user.pk, "Reader")])
        self.assertEqual(list(Global_Role.objects.values_list("user_id", "role__name")),
                         [(self.staff.pk, "Maintainer")])
        self.assertLessEqual(RbacState.objects.get().switched_over_at, timezone.now())
