"""
RBAC R3a: the membership, group and global-role services (``dojo.pro.rbac.member_services``; identity.md "RBAC mode
with Roles and Groups pages", build plan §5 R3).

With RBAC on, after the switch-over: each membership kind checks its own OSS ``Permissions`` ids on the parent (add,
edit, delete, Add_Owner); an actor who cannot view the parent gets a 404; nobody grants a role holding permissions they
lack on that object, themselves included, directly or by joining a group; the last Owner of an asset, organization or
group cannot be removed or demoted; a user may leave on their own; global roles are written only by superusers and
built-in global Owners; the creator of a group becomes its Owner and the creator of an organization its Owner; and
every write goes through the ``authorized_users`` mirror, evicts the cached access of the request and records a
history event with the actor (no trigger on the adopted tables).
"""
import crum
from django.apps import apps
from django.contrib.auth.models import Group, Permission
from django.db import connection
from django.test import RequestFactory, override_settings
from rest_framework.test import APIClient

from dojo.authorization import authorization as oss_authorization
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User, Product_Type
from dojo.pro.rbac import builtins, member_services, services, shadow
from dojo.pro.rbac.member_services import (
    KINDS,
    MembershipError,
    MembershipForbiddenError,
    MembershipNotFoundError,
)
from dojo.pro.rbac.models import (
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    GroupDetail,
    Product_Group,
    Product_Member,
    Product_Type_Member,
    Role,
    RoleDetail,
    RolePermission,
)
from dojo.request_cache.middleware import RequestCache
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld, add_group, role

P = Permissions


def custom_role(name, permissions, *, is_owner=False):
    """A custom role written straight to the tables (as a pre-0268 row could be), object scope only."""
    created = Role.objects.create(name=name, is_owner=is_owner)
    RoleDetail.objects.create(role=created, name=name, is_system=False)
    RolePermission.objects.bulk_create([RolePermission(role=created, permission=int(p), scope=builtins.OBJECT)
                                        for p in set(permissions)])
    return created


def authorized_user_ids(obj):
    return set(obj.authorized_users.values_list("id", flat=True))


def events(model):
    return apps.get_model("pro_rbac", f"{model.__name__}Event").objects.order_by("pgh_id")


class MembersWorld(RbacShadowMixin, RbacWorld, DojoTestCase):

    """RbacWorld (prefix r3), plus a group G with its own Owner, and a fresh user to add."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("r3")
        cls.newcomer = Dojo_User.objects.create(username="r3-newcomer")
        cls.group_owner = Dojo_User.objects.create(username="r3-group-owner")
        cls.group = Dojo_Group.objects.create(name="r3 G")
        Dojo_Group_Member.objects.create(group=cls.group, user=cls.group_owner, role=role("Owner"))

    def parent_of(self, kind):
        return {"product": self.a1, "product_type": self.pt1, "group": self.group}[kind.parent_attr]

    def grant(self, kind, user, granted_role):
        """Give ``user`` ``granted_role`` on the kind's parent through the kind's own direct membership table."""
        model = {"product": Product_Member, "product_type": Product_Type_Member,
                 "group": Dojo_Group_Member}[kind.parent_attr]
        return model.objects.create(role=granted_role, user=user, **{kind.parent_attr: self.parent_of(kind)})

    def principal(self, kind, actor, name):
        """A new user, or a group ``actor`` belongs to (so they may name it), to add on the kind's parent."""
        if kind.principal_attr == "user":
            return Dojo_User.objects.create(username=f"r3-{name}")
        return add_group(f"r3 {name}", actor)


@override_settings(PRO_RBAC_ENABLED=True)
class MembershipPermissionIdsTest(MembersWorld):

    """Every kind enforces its own add / edit / delete / Add_Owner ids, read from a custom role holding just one."""

    def test_each_kind_checks_its_own_permission_ids(self):
        for model, kind in KINDS.items():
            with self.subTest(kind=model.__name__):
                parent = self.parent_of(kind)
                reader = role("Reader")
                base = set(builtins.READER) | {kind.view}
                adder = custom_role(f"r3 {model.__name__} add", base | {kind.add})
                editor = custom_role(f"r3 {model.__name__} edit", base | {kind.edit})
                deleter = custom_role(f"r3 {model.__name__} delete", base | {kind.delete})
                plain = Dojo_User.objects.create(username=f"r3-plain-{model.__name__}")
                self.grant(kind, plain, custom_role(f"r3 {model.__name__} plain", base))
                actors = {}
                for name, held in (("add", adder), ("edit", editor), ("delete", deleter)):
                    actors[name] = Dojo_User.objects.create(username=f"r3-{name}-{model.__name__}")
                    self.grant(kind, actors[name], held)

                # Add: only the holder of the kind's add id.
                with self.assertRaises(MembershipForbiddenError):
                    member_services.add_membership(plain, model, parent, self.principal(kind, plain, f"p1-{model.__name__}"), reader)
                row = member_services.add_membership(actors["add"], model, parent,
                                                     self.principal(kind, actors["add"], f"{model.__name__}-a"),
                                                     reader)
                # Change the role: only the holder of the edit id (when it differs from add).
                writer = custom_role(f"r3 {model.__name__} target", builtins.READER)
                if kind.edit != kind.add:
                    with self.assertRaises(MembershipForbiddenError):
                        member_services.change_membership_role(actors["add"], row, writer)
                member_services.change_membership_role(actors["edit"], row, writer)
                self.assertEqual(model.objects.get(pk=row.pk).role, writer)
                # Delete: only the holder of the delete id.
                with self.assertRaises(MembershipForbiddenError):
                    member_services.remove_membership(actors["add"], row)
                member_services.remove_membership(actors["delete"], row)
                self.assertFalse(model.objects.filter(pk=row.pk).exists())

    def test_an_owner_role_needs_the_kinds_add_owner_id(self):
        # A legacy custom role flagged is_owner (no permission beyond Reader), so the escalation guard passes and only
        # the Add_Owner gate decides.
        legacy_owner = custom_role("r3 legacy owner", builtins.READER, is_owner=True)
        for model, kind in KINDS.items():
            with self.subTest(kind=model.__name__):
                parent = self.parent_of(kind)
                base = set(builtins.READER) | {kind.view, kind.add}
                without = Dojo_User.objects.create(username=f"r3-noowner-{model.__name__}")
                self.grant(kind, without, custom_role(f"r3 {model.__name__} no owner", base))
                with_owner = Dojo_User.objects.create(username=f"r3-owner-{model.__name__}")
                self.grant(kind, with_owner, custom_role(f"r3 {model.__name__} owner", base | {kind.add_owner}))
                with self.assertRaises(MembershipForbiddenError):
                    member_services.add_membership(without, model, parent, self.principal(kind, without, f"o1-{model.__name__}"),
                                                   legacy_owner)
                member_services.add_membership(with_owner, model, parent,
                                               self.principal(kind, with_owner, f"o2-{model.__name__}"), legacy_owner)

    def test_a_parent_the_actor_cannot_view_is_a_404_and_a_visible_one_a_403(self):
        with self.assertRaises(MembershipNotFoundError):
            member_services.add_membership(self.outsider, Product_Member, self.a1, self.newcomer, role("Reader"))
        with self.assertRaises(MembershipNotFoundError):
            member_services.add_membership(self.direct["Maintainer"], Product_Member, self.b1, self.newcomer,
                                           role("Reader"))
        with self.assertRaises(MembershipForbiddenError):
            member_services.add_membership(self.direct["Reader"], Product_Member, self.a1, self.newcomer,
                                           role("Reader"))
        row = Product_Member.objects.get(product=self.a1, user=self.direct["Writer"])
        with self.assertRaises(MembershipNotFoundError):
            member_services.remove_membership(self.outsider, row)
        with self.assertRaises(MembershipNotFoundError):
            member_services.change_membership_role(self.outsider, row, role("Reader"))

    def test_a_duplicate_membership_is_refused(self):
        member_services.add_membership(self.direct["Maintainer"], Product_Member, self.a1, self.newcomer,
                                       role("Reader"))
        with self.assertRaisesRegex(MembershipError, "already exists"):
            member_services.add_membership(self.direct["Maintainer"], Product_Member, self.a1, self.newcomer,
                                           role("Writer"))


@override_settings(PRO_RBAC_ENABLED=True)
class EscalationTest(MembersWorld):

    def test_a_role_holding_more_than_the_actor_holds_on_the_object_is_refused(self):
        deleter = custom_role("r3 asset deleter", set(builtins.READER) | {P.Product_Delete})
        with self.assertRaisesRegex(MembershipForbiddenError, "permissions you do not hold"):
            member_services.add_membership(self.direct["Maintainer"], Product_Member, self.a1, self.newcomer,
                                           deleter)
        with self.assertRaises(MembershipForbiddenError):
            member_services.add_membership(self.direct["Maintainer"], Product_Member, self.a1, self.newcomer,
                                           role("Owner"))
        # The Owner holds Product_Delete on A1, so the same grant is theirs to give; a superuser is exempt.
        member_services.add_membership(self.direct["Owner"], Product_Member, self.a1, self.newcomer, deleter)
        member_services.add_membership(self.admin, Product_Member, self.a2, self.newcomer, role("Owner"))

    def test_nobody_raises_their_own_role(self):
        own = Product_Member.objects.get(product=self.a1, user=self.direct["Maintainer"])
        for target in (role("Owner"), custom_role("r3 more", set(builtins.MAINTAINER) | {P.Product_Delete})):
            with self.assertRaises(MembershipForbiddenError):
                member_services.change_membership_role(self.direct["Maintainer"], own, target)
        self.assertEqual(Product_Member.objects.get(pk=own.pk).role, role("Maintainer"))
        # Lowering it is allowed.
        member_services.change_membership_role(self.direct["Maintainer"], own, role("Writer"))
        self.assertEqual(Product_Member.objects.get(pk=own.pk).role, role("Writer"))

    def test_joining_a_group_cannot_bring_a_grant_the_actor_could_not_give(self):
        # A global Maintainer (through a group) may manage every group's members, but holds no Owner permission on A1.
        # Group H holds Owner on A1, so adding anyone to H, themselves included, would hand out Owner on A1. (A member
        # who manages H already holds H's grants, so for them the check passes.)
        manager = self.global_group_maintainer
        group = Dojo_Group.objects.create(name="r3 H")
        Dojo_Group_Member.objects.create(group=group, user=self.group_owner, role=role("Owner"))
        Product_Group.objects.create(product=self.a1, group=group, role=role("Owner"))
        for user in (manager, self.newcomer):
            with self.assertRaisesRegex(MembershipForbiddenError, "cannot add members"):
                member_services.add_membership(manager, Dojo_Group_Member, group, user, role("Reader"))
        self.assertFalse(Dojo_Group_Member.objects.filter(group=group, user__in=(manager, self.newcomer)).exists())
        # A group whose grant they could give themselves is fine.
        Product_Group.objects.filter(group=group).update(role=role("Writer"))
        member_services.add_membership(manager, Dojo_Group_Member, group, self.newcomer, role("Reader"))
        # A group holding a global role: only a global-role manager may add to it.
        Global_Role.objects.create(group=group, role=role("Reader"))
        with self.assertRaisesRegex(MembershipForbiddenError, "global roles"):
            member_services.add_membership(manager, Dojo_Group_Member, group, self.outsider, role("Reader"))


@override_settings(PRO_RBAC_ENABLED=True)
class LastOwnerTest(MembersWorld):

    def test_the_last_owner_cannot_be_removed_or_demoted_by_anyone(self):
        owner_row = Product_Member.objects.get(product=self.a1, user=self.direct["Owner"])
        for actor in (self.admin, self.direct["Owner"]):
            with self.assertRaisesRegex(MembershipError, "at least one owner"):
                member_services.remove_membership(actor, owner_row)
            with self.assertRaisesRegex(MembershipError, "at least one owner"):
                member_services.change_membership_role(actor, owner_row, role("Maintainer"))
        self.assertEqual(Product_Member.objects.get(pk=owner_row.pk).role, role("Owner"))

    def test_an_owner_through_a_group_counts(self):
        owner_row = Product_Member.objects.get(product=self.a1, user=self.direct["Owner"])
        Product_Group.objects.create(product=self.a1, group=self.group, role=role("Owner"))
        member_services.change_membership_role(self.direct["Owner"], owner_row, role("Maintainer"))
        self.assertEqual(Product_Member.objects.get(pk=owner_row.pk).role, role("Maintainer"))

    def test_last_owner_of_an_organization_and_of_a_group(self):
        pt_owner = Dojo_User.objects.create(username="r3-pt-owner")
        pt_row = Product_Type_Member.objects.create(product_type=self.pt2, user=pt_owner, role=role("Owner"))
        with self.assertRaisesRegex(MembershipError, "at least one owner"):
            member_services.remove_membership(self.admin, pt_row)
        group_row = Dojo_Group_Member.objects.get(group=self.group, user=self.group_owner)
        with self.assertRaisesRegex(MembershipError, "at least one owner"):
            member_services.remove_membership(self.group_owner, group_row)
        with self.assertRaisesRegex(MembershipError, "at least one owner"):
            member_services.change_membership_role(self.admin, group_row, role("Reader"))

    def test_a_member_may_leave_without_the_delete_permission(self):
        row = Product_Member.objects.get(product=self.a1, user=self.direct["Reader"])
        member_services.remove_membership(self.direct["Reader"], row)
        self.assertFalse(Product_Member.objects.filter(pk=row.pk).exists())
        other = Product_Member.objects.get(product=self.a1, user=self.direct["Writer"])
        with self.assertRaises(MembershipForbiddenError):
            member_services.remove_membership(self.direct["API_Importer"], other)


@override_settings(PRO_RBAC_ENABLED=True)
class GlobalRoleRulesTest(MembersWorld):

    def test_only_superusers_and_global_owners_assign_global_roles(self):
        for actor in (self.staff, self.global_reader, self.global_group_maintainer, self.direct["Owner"]):
            with self.assertRaises(MembershipForbiddenError):
                member_services.set_global_role(actor, role("Reader"), user=self.newcomer)
        self.assertFalse(Global_Role.objects.filter(user=self.newcomer).exists())
        member_services.set_global_role(self.global_owner, role("Maintainer"), user=self.newcomer)
        self.assertEqual(Global_Role.objects.get(user=self.newcomer).role, role("Maintainer"))
        member_services.set_global_role(self.admin, role("Owner"), user=self.newcomer)
        self.assertEqual(Global_Role.objects.get(user=self.newcomer).role, role("Owner"))

    def test_a_staff_user_cannot_make_themselves_global_owner(self):
        with self.assertRaises(MembershipForbiddenError):
            member_services.set_global_role(self.staff, role("Owner"), user=self.staff)
        self.assertFalse(Global_Role.objects.filter(user=self.staff).exists())
        self.assertFalse(oss_authorization.user_is_superuser_or_global_owner(self.staff))

    def test_a_global_maintainer_cannot_edit_or_remove_global_roles(self):
        row = Global_Role.objects.get(user=self.global_reader)
        with self.assertRaises(MembershipForbiddenError):
            member_services.remove_global_role(self.global_group_maintainer, row)
        member_services.remove_global_role(self.global_owner, row)
        self.assertFalse(Global_Role.objects.filter(pk=row.pk).exists())


@override_settings(PRO_RBAC_ENABLED=True)
class GroupRulesTest(MembersWorld):

    def test_the_creator_becomes_owner_with_a_django_group_and_details(self):
        group = member_services.create_group(self.staff, name="r3 New", description="d", email="team@example.com")
        self.assertEqual(list(Dojo_Group_Member.objects.filter(group=group).values_list("user_id", "role__name")),
                         [(self.staff.pk, "Owner")])
        self.assertIsNotNone(group.auth_group_id)
        self.assertEqual(list(group.auth_group.user_set.values_list("id", flat=True)), [self.staff.pk])
        detail = GroupDetail.objects.get(group=group)
        self.assertEqual((detail.email, detail.created_by_id), ("team@example.com", self.staff.pk))

    def test_creating_needs_the_add_group_configuration_permission(self):
        with self.assertRaises(MembershipForbiddenError):
            member_services.create_group(self.global_owner, name="r3 Nope")
        self.global_owner.user_permissions.add(Permission.objects.get(codename="add_group",
                                                                      content_type__app_label="auth"))
        holder = Dojo_User.objects.get(pk=self.global_owner.pk)  # fresh: Django caches permissions per instance
        member_services.create_group(holder, name="r3 Yes")
        with self.assertRaisesRegex(MembershipError, "already exists"):
            member_services.create_group(self.admin, name="R3 YES")

    def test_edit_and_delete_follow_the_group_role(self):
        reader = Dojo_User.objects.create(username="r3-group-reader")
        maintainer = Dojo_User.objects.create(username="r3-group-maintainer")
        Dojo_Group_Member.objects.create(group=self.group, user=reader, role=role("Reader"))
        Dojo_Group_Member.objects.create(group=self.group, user=maintainer, role=role("Maintainer"))
        with self.assertRaises(MembershipForbiddenError):
            member_services.update_group(reader, self.group, description="x")
        member_services.update_group(maintainer, self.group, description="edited")
        self.assertEqual(Dojo_Group.objects.get(pk=self.group.pk).description, "edited")
        with self.assertRaises(MembershipForbiddenError):
            member_services.delete_group(maintainer, self.group)
        with self.assertRaises(MembershipNotFoundError):
            member_services.delete_group(self.outsider, self.group)
        doomed = member_services.create_group(self.staff, name="r3 Doomed")
        auth_group_id = doomed.auth_group_id
        member_services.delete_group(self.staff, doomed)
        self.assertFalse(Dojo_Group.objects.filter(name="r3 Doomed").exists())
        self.assertFalse(Group.objects.filter(pk=auth_group_id).exists())

    def test_configuration_permissions_only_from_an_actor_holding_them(self):
        add_finding_template = Permission.objects.get(codename="add_finding_template")
        group = member_services.create_group(self.staff, name="r3 Config")
        Dojo_Group_Member.objects.create(group=group, user=self.group_owner, role=role("Owner"))
        with self.assertRaisesRegex(MembershipForbiddenError, "hold yourself"):
            member_services.update_group(self.group_owner, group, configuration_permissions=[add_finding_template.pk])
        # Staff hold every configuration permission (they keep the OSS configuration bypass).
        member_services.update_group(self.staff, group, configuration_permissions=[add_finding_template.pk])
        self.assertEqual(member_services.group_configuration_permission_ids(group), [add_finding_template.pk])
        # Adding a member hands them the group's configuration permissions: refused to an actor without them.
        with self.assertRaisesRegex(MembershipForbiddenError, "configuration permissions"):
            member_services.add_membership(self.group_owner, Dojo_Group_Member, group, self.newcomer,
                                           role("Reader"))
        member_services.add_membership(self.staff, Dojo_Group_Member, group, self.newcomer, role("Reader"))
        self.assertTrue(Dojo_User.objects.get(pk=self.newcomer.pk).has_perm("dojo.add_finding_template"))
        row = Dojo_Group_Member.objects.get(group=group, user=self.newcomer)
        member_services.remove_membership(self.staff, row)
        self.assertFalse(Dojo_User.objects.get(pk=self.newcomer.pk).has_perm("dojo.add_finding_template"))


@override_settings(PRO_RBAC_ENABLED=True)
class WriteEffectsTest(MembersWorld):

    """Mirror, cache eviction and history for writes through the services."""

    def in_request(self):
        request = RequestFactory().get("/")
        request.cache = RequestCache()
        crum.set_current_request(request)
        self.addCleanup(crum.set_current_request, None)

    def test_authorized_users_follows_service_writes(self):
        row = member_services.add_membership(self.direct["Maintainer"], Product_Member, self.a1, self.newcomer,
                                             role("Reader"))
        self.assertIn(self.newcomer.pk, authorized_user_ids(self.a1))
        member_services.remove_membership(self.direct["Maintainer"], row)
        self.assertNotIn(self.newcomer.pk, authorized_user_ids(self.a1))
        grant = member_services.add_membership(self.admin, Product_Group, self.a1, self.group, role("Reader"))
        self.assertIn(self.group_owner.pk, authorized_user_ids(self.a1))
        member_services.remove_membership(self.admin, grant)
        self.assertNotIn(self.group_owner.pk, authorized_user_ids(self.a1))

    def test_a_check_later_in_the_same_request_sees_the_change(self):
        self.in_request()
        self.assertFalse(oss_authorization.user_has_permission(self.newcomer, self.a1, P.Product_View))
        row = member_services.add_membership(self.direct["Maintainer"], Product_Member, self.a1, self.newcomer,
                                             role("Reader"))
        self.assertTrue(oss_authorization.user_has_permission(self.newcomer, self.a1, P.Product_View))
        self.assertFalse(oss_authorization.user_has_permission(self.newcomer, self.a1, P.Finding_Edit))
        member_services.change_membership_role(self.direct["Maintainer"], row, role("Writer"))
        self.assertTrue(oss_authorization.user_has_permission(self.newcomer, self.a1, P.Finding_Edit))
        self.assertFalse(oss_authorization.user_has_permission(self.outsider, self.b1, P.Product_View))
        member_services.set_global_role(self.admin, role("Reader"), user=self.outsider)
        self.assertTrue(oss_authorization.user_has_permission(self.outsider, self.b1, P.Product_View))
        member_services.add_membership(self.group_owner, Dojo_Group_Member, self.group, self.newcomer,
                                       role("Reader"))
        self.assertFalse(oss_authorization.user_has_permission(self.newcomer, self.b1, P.Product_View))
        Product_Group.objects.create(product=self.b1, group=self.group, role=role("Reader"))
        self.assertTrue(oss_authorization.user_has_permission(self.newcomer, self.b1, P.Product_View))

    def test_every_write_records_a_history_event_with_the_actor(self):
        before = events(Product_Member).count()
        row = member_services.add_membership(self.direct["Maintainer"], Product_Member, self.a1, self.newcomer,
                                             role("Reader"))
        member_services.change_membership_role(self.direct["Maintainer"], row, role("Writer"))
        member_services.remove_membership(self.direct["Maintainer"], row)
        recorded = list(events(Product_Member).select_related("pgh_context")[before:])
        self.assertEqual([(e.pgh_label, e.pgh_obj_id, e.user_id, e.role_id) for e in recorded], [
            ("insert", row.pk, self.newcomer.pk, role("Reader").pk),
            ("update", row.pk, self.newcomer.pk, role("Writer").pk),
            ("delete", row.pk, self.newcomer.pk, role("Writer").pk),
        ])
        self.assertEqual([(e.pgh_context.metadata["user"], e.pgh_context.metadata["rbac_action"]) for e in recorded],
                         [(self.direct["Maintainer"].pk, "add_membership"),
                          (self.direct["Maintainer"].pk, "change_membership"),
                          (self.direct["Maintainer"].pk, "remove_membership")])
        group = member_services.create_group(self.staff, name="r3 Hist")
        self.assertEqual(list(events(Dojo_Group).filter(pgh_obj_id=group.pk).values_list("pgh_label", "name")),
                         [("insert", "r3 Hist")])
        self.assertTrue(events(Dojo_Group_Member).filter(group_id=group.pk, user_id=self.staff.pk,
                                                         pgh_label="insert").exists())
        member_services.set_global_role(self.admin, role("Reader"), user=self.newcomer)
        self.assertTrue(events(Global_Role).filter(user_id=self.newcomer.pk, pgh_label="insert").exists())

    def test_reassigning_a_deleted_role_records_each_moved_row(self):
        doomed = services.create_role(self.admin, name="r3 Doomed role", permissions=[{"permission": 1102}])
        row = Product_Member.objects.create(product=self.a2, user=self.newcomer, role=doomed)
        services.delete_role(self.admin, doomed, reassign_to=role("Reader"))
        self.assertEqual(Product_Member.objects.get(pk=row.pk).role, role("Reader"))
        last = events(Product_Member).filter(pgh_obj_id=row.pk).last()
        self.assertEqual((last.pgh_label, last.role_id), ("update", role("Reader").pk))

    def test_no_trigger_is_installed_on_the_adopted_tables(self):
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT event_object_table FROM information_schema.triggers WHERE event_object_table = ANY(%s)",
                [["dojo_role", "dojo_dojo_group", "dojo_dojo_group_member", "dojo_global_role",
                  "dojo_product_member", "dojo_product_group", "dojo_product_type_member",
                  "dojo_product_type_group"]],
            )
            self.assertEqual(cursor.fetchall(), [])


@override_settings(PRO_RBAC_ENABLED=True)
class CreatorBecomesOwnerTest(MembersWorld):

    def test_a_non_superuser_creating_an_organization_becomes_its_owner(self):
        Global_Role.objects.create(user=self.newcomer, role=role("Maintainer"))  # holds Organization Add (1008)
        client = APIClient()
        client.force_authenticate(self.newcomer)
        response = client.post("/api/v2/product_types/", {"name": "r3 Created Org"}, format="json")
        self.assertEqual(response.status_code, 201, response.content)
        created = Product_Type.objects.get(name="r3 Created Org")
        self.assertEqual(list(Product_Type_Member.objects.filter(product_type=created).values_list(
            "user_id", "role__name")), [(self.newcomer.pk, "Owner")])
        self.assertIn(self.newcomer.pk, authorized_user_ids(created))
        self.assertTrue(oss_authorization.user_has_permission(self.newcomer, created, P.Product_Type_Delete))

    def test_a_superuser_or_no_user_gets_no_membership(self):
        client = APIClient()
        client.force_authenticate(self.admin)
        self.assertEqual(client.post("/api/v2/product_types/", {"name": "r3 Admin Org"},
                                     format="json").status_code, 201)
        self.assertFalse(Product_Type_Member.objects.filter(product_type__name="r3 Admin Org").exists())
        Product_Type.objects.create(name="r3 Script Org")
        self.assertFalse(Product_Type_Member.objects.filter(product_type__name="r3 Script Org").exists())


class CreatorBecomesOwnerOffTest(DojoTestCase):

    """RBAC off: nothing is connected, so creating an organization adds no membership."""

    def test_no_membership_with_rbac_off(self):
        if shadow.is_installed():
            # A run with DD_PRO_RBAC_ENABLED set: take this process back to OSS authorization for the test.
            shadow.uninstall()
            self.addCleanup(shadow.install)
        user = Dojo_User.objects.create(username="r3-off-creator", is_staff=True)
        client = APIClient()
        client.force_authenticate(user)
        self.assertEqual(client.post("/api/v2/product_types/", {"name": "r3 Off Org"}, format="json").status_code,
                         201)
        self.assertFalse(Product_Type_Member.objects.filter(product_type__name="r3 Off Org").exists())
