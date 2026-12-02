"""
RBAC R3b: the Groups pages, the asset and organization Members and Groups cards, the user page's Global Role card and
the Roles page's Users link (identity.md "RBAC mode with Roles and Groups pages"; build plan §5 R3b).

With RBAC on: every page reads through the R3a services and every write goes through them, so a Reader cannot
manage, Owner needs the kind's Add_Owner, the last Owner cannot be removed (a message, never a 500), and nothing the
viewer cannot see is named or counted. Writes are POST only and CSRF-protected; a GET writes nothing. Each page reads
a fixed number of queries whatever its row count. With RBAC off: every new route is a 404, the nav has no Groups item
and the OSS asset, organization and user pages render byte for byte as upstream's, even with the overlay on the path.
"""
import re

from django.contrib.auth.models import Permission
from django.contrib.messages import get_messages
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Dojo_User, Product, Product_Type
from dojo.pro.rbac import member_services, overlay, shadow
from dojo.pro.rbac.builtins import OBJECT, READER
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
    RoleDetail,
    RolePermission,
)
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld, role

# Per-response values: the masked CSRF token (form fields, the meta tag, inline scripts) and the session timeout
# notification time.
CSRF = re.compile(r'(name="csrfmiddlewaretoken" value="|name="csrf-token" content=")[^"]*"|\b[A-Za-z0-9]{64}\b'
                  r'|var warningTime = "[^"]*"')


def nav_keys(user):
    return {node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}


def flashed(response):
    return [str(m) for m in get_messages(response.wsgi_request)]


def membership_counts():
    return tuple(model.objects.count() for model in (Dojo_Group, Dojo_Group_Member, Global_Role, Product_Member,
                                                      Product_Group, Product_Type_Member, Product_Type_Group))


class PagesWorld(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("r3b")
        cls.team = member_services.create_group(cls.admin, name="r3b Team", description="the team",
                                                email="team@example.com")
        cls.team_reader = Dojo_User.objects.create(username="r3b-team-reader")
        cls.team_maintainer = Dojo_User.objects.create(username="r3b-team-maintainer")
        Dojo_Group_Member.objects.create(group=cls.team, user=cls.team_reader, role=role("Reader"))
        Dojo_Group_Member.objects.create(group=cls.team, user=cls.team_maintainer, role=role("Maintainer"))
        # The team's grants: one on A1 (visible to A1's members), one on B1 and PT2 (visible to nobody but superusers,
        # global roles and the team itself).
        Product_Group.objects.create(product=cls.a1, group=cls.team, role=role("Reader"))
        Product_Group.objects.create(product=cls.b1, group=cls.team, role=role("Reader"))
        Product_Type_Group.objects.create(product_type=cls.pt2, group=cls.team, role=role("Reader"))
        cls.lonely = Dojo_User.objects.create(username="r3b-lonely-owner")

    def post(self, user, name, args=(), data=None):
        # A fresh client per write, so the messages it flashes are the only ones in its session.
        client = Client()
        client.force_login(user)
        return client.post(reverse(name, args=args), data or {})

    def get(self, user, name, args=(), data=None):
        self.client.force_login(user)
        return self.client.get(reverse(name, args=args), data or {})

    def html(self, user, name, args=(), data=None):
        response = self.get(user, name, args, data)
        self.assertEqual(response.status_code, 200, response.content[:500])
        return response.content.decode()


@override_settings(PRO_RBAC_ENABLED=True)
class GroupsListTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, PagesWorld):

    def test_lists_only_visible_groups(self):
        html = self.html(self.admin, "pro_groups")
        for name in ("r3b Team", "r3b G product", "r3b G pt", "r3b G global"):
            self.assertIn(name, html)
        html = self.html(self.group_product, "pro_groups")
        self.assertIn("r3b G product", html)
        self.assertNotIn("r3b Team", html)
        self.assertNotIn("r3b G pt", html)
        self.assertIn("No groups found.", self.html(self.outsider, "pro_groups"))

    def row(self, html, group):
        match = re.search(rf'<tr data-group-id="{group.pk}">(.*?)</tr>', html, re.DOTALL)
        self.assertIsNotNone(match, group.name)
        return {col: re.sub(r"<[^>]+>", "", cell).strip()
                for col, cell in re.findall(r'<td data-col="(\w+)"[^>]*>(.*?)</td>', match.group(1), re.DOTALL)}

    def test_counts_never_count_what_the_viewer_cannot_see(self):
        full = self.row(self.html(self.admin, "pro_groups"), self.team)
        self.assertEqual((full["members"], full["organizations"], full["assets"]), ("3", "1", "2"))
        self.assertEqual(full["email"], "team@example.com")
        # Staff see every group (auth.view_group) but hold no object role: the team's assets and organization are out
        # of their sight, so neither is counted.
        staff = self.row(self.html(self.staff, "pro_groups"), self.team)
        self.assertEqual((staff["members"], staff["organizations"], staff["assets"]), ("3", "0", "0"))
        # A member sees the grants through the group itself.
        member = self.row(self.html(self.team_reader, "pro_groups"), self.team)
        self.assertEqual((member["organizations"], member["assets"]), ("1", "2"))

    def test_global_role_column_follows_visible_global_roles(self):
        Global_Role.objects.create(group=self.team, role=role("Reader"))
        self.assertEqual(self.row(self.html(self.admin, "pro_groups"), self.team)["global_role"], "Reader")
        self.assertEqual(self.row(self.html(self.team_reader, "pro_groups"), self.team)["global_role"], "Reader")
        # Staff may see the group, but not another group's global role (the global_roles API rule).
        self.assertEqual(self.row(self.html(self.staff, "pro_groups"), self.team)["global_role"], "")

    def test_new_group_needs_add_group_and_makes_the_creator_owner(self):
        self.assertNotIn('id="pro-group-new"', self.html(self.outsider, "pro_groups"))
        before = membership_counts()
        response = self.post(self.outsider, "pro_group_create", data={"name": "r3b nope"})
        self.assertEqual(response.status_code, 302)
        self.assertIn("You are not permitted to create groups.", flashed(response))
        self.assertEqual(membership_counts(), before)
        self.assertIn('id="pro-group-new"', self.html(self.staff, "pro_groups"))
        response = self.post(self.staff, "pro_group_create", data={"name": "r3b Staff Group", "email": "s@x.io"})
        created = Dojo_Group.objects.get(name="r3b Staff Group")
        self.assertRedirects(response, reverse("pro_group", args=(created.pk,)), fetch_redirect_response=False)
        self.assertEqual(Dojo_Group_Member.objects.get(group=created).user, self.staff)
        self.assertTrue(Dojo_Group_Member.objects.get(group=created).role.is_owner)
        # A duplicate name is refused with the service's message.
        response = self.post(self.staff, "pro_group_create", data={"name": "r3b staff group"})
        self.assertIn('A group named "r3b staff group" already exists.', flashed(response))

    def test_new_group_global_role_only_for_global_role_managers(self):
        self.assertNotIn('name="global_role"', self.html(self.staff, "pro_groups"))
        response = self.post(self.staff, "pro_group_create",
                             data={"name": "r3b Escalate", "global_role": role("Owner").pk})
        self.assertIn("Only superusers and global Owners may assign global roles.", flashed(response))
        self.assertFalse(Dojo_Group.objects.filter(name="r3b Escalate").exists())
        self.assertIn('name="global_role"', self.html(self.admin, "pro_groups"))

    def test_delete_refused_while_the_group_is_the_last_owner_of_an_asset(self):
        Product_Group.objects.filter(group=self.team, product=self.b1).update(role=role("Owner"))
        response = self.post(self.admin, "pro_group_delete", (self.team.pk,), {"next": reverse("pro_groups")})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(Dojo_Group.objects.filter(pk=self.team.pk).exists())
        self.assertIn(f'The group is the only Owner of the asset "{self.b1.name}". Give it another Owner first.',
                      flashed(response))

    def test_blockers_redact_assets_the_viewer_cannot_view(self):
        Product_Group.objects.filter(group=self.team, product=self.b1).update(role=role("Owner"))
        blockers = member_services.group_delete_blockers(self.team, viewer=self.direct["Owner"])
        self.assertEqual(blockers, [("The group is the only Owner of an asset you cannot view. Give it another Owner "
                                     "first.")])
        self.assertNotIn(self.b1.name, " ".join(blockers))

    def test_delete_works_and_reader_cannot_delete(self):
        before = membership_counts()
        response = self.post(self.team_reader, "pro_group_delete", (self.team.pk,))
        self.assertIn("You are not permitted to delete this group.", flashed(response))
        self.assertEqual(membership_counts(), before)
        response = self.post(self.admin, "pro_group_delete", (self.team.pk,))
        self.assertRedirects(response, reverse("pro_groups"), fetch_redirect_response=False)
        self.assertFalse(Dojo_Group.objects.filter(pk=self.team.pk).exists())

    def test_row_menu_shows_writes_to_those_who_may(self):
        html = self.html(self.team_reader, "pro_groups")
        self.assertNotIn(reverse("pro_group_delete", args=(self.team.pk,)), html)
        self.assertIn(reverse("pro_group_history", args=(self.team.pk,)), html)
        html = self.html(self.admin, "pro_groups")
        self.assertIn(reverse("pro_group_delete", args=(self.team.pk,)), html)

    def test_query_count_does_not_grow_with_rows(self):
        def count(user):
            self.client.force_login(user)
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(self.client.get(reverse("pro_groups"), {"page_size": 100}).status_code, 200)
            return len(ctx)

        few = count(self.admin)
        for n in range(6):
            group = member_services.create_group(self.admin, name=f"r3b extra {n}")
            Product_Group.objects.create(product=self.a2, group=group, role=role("Reader"))
        self.assertEqual(count(self.admin), few)

    def test_nav_has_groups(self):
        self.assertIn("users_permissions.groups", nav_keys(self.outsider))


@override_settings(PRO_RBAC_ENABLED=True)
class GroupPageTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, PagesWorld):

    def test_a_group_out_of_sight_is_a_404_for_every_route(self):
        gid = self.team.pk
        before = membership_counts()
        for name in ("pro_group", "pro_group_history"):
            self.assertEqual(self.get(self.outsider, name, (gid,)).status_code, 404, name)
        for name in ("pro_group_edit", "pro_group_delete", "pro_group_permissions", "pro_group_global_role"):
            self.assertEqual(self.post(self.outsider, name, (gid,), {"name": "x"}).status_code, 404, name)
        self.assertEqual(self.post(self.outsider, "pro_membership_add", ("group_member",),
                                   {"parent": gid, "principal": self.outsider.pk,
                                    "role": role("Owner").pk}).status_code, 404)
        row = Dojo_Group_Member.objects.get(group=self.team, user=self.team_reader)
        for name in ("pro_membership_role", "pro_membership_remove"):
            self.assertEqual(self.post(self.outsider, name, ("group_member", row.pk),
                                       {"role": role("Owner").pk}).status_code, 404, name)
        self.assertEqual(membership_counts(), before)

    def test_overview_members_and_access_tabs(self):
        html = self.html(self.admin, "pro_group", (self.team.pk,))
        for text in ("r3b Team", "team@example.com", "Configuration Permissions", "Members Count"):
            self.assertIn(text, html)
        members = self.html(self.admin, "pro_group", (self.team.pk,), {"tab": "members"})
        self.assertIn("r3b-team-reader", members)
        self.assertIn('id="pro-group-add-member"', members)
        access = self.html(self.admin, "pro_group", (self.team.pk,), {"tab": "access"})
        for name in (self.a1.name, self.b1.name, self.pt2.name):
            self.assertIn(name, access)

    def test_access_tab_names_only_what_the_viewer_may_see(self):
        # Staff see the group (auth.view_group) but no asset or organization: none is named, nothing is offered.
        access = self.html(self.staff, "pro_group", (self.team.pk,), {"tab": "access"})
        for name in (self.a1.name, self.b1.name, self.pt2.name, self.a2.name):
            self.assertNotIn(name, access)
        self.assertNotIn("pro-group-add-assets", access)

    def test_reader_cannot_manage_members(self):
        html = self.html(self.team_reader, "pro_group", (self.team.pk,), {"tab": "members"})
        self.assertNotIn('id="pro-group-add-member"', html)
        self.assertNotIn("data-pro-rbac-edit-role", html)
        before = membership_counts()
        response = self.post(self.team_reader, "pro_membership_add", ("group_member",),
                             {"parent": self.team.pk, "principal": self.direct["Writer"].pk,
                              "role": role("Reader").pk})
        self.assertIn("You are not permitted to add a member of this group.", flashed(response))
        other = Dojo_Group_Member.objects.get(group=self.team, user=self.team_maintainer)
        response = self.post(self.team_reader, "pro_membership_remove", ("group_member", other.pk))
        self.assertIn("You are not permitted to remove a member of this group.", flashed(response))
        self.assertEqual(membership_counts(), before)

    def test_owner_needs_group_add_owner(self):
        html = self.html(self.team_maintainer, "pro_group", (self.team.pk,), {"tab": "members"})
        picker = re.search(r'id="pro-group-add-member".*?</dialog>', html, re.DOTALL).group(0)
        self.assertIn(">Maintainer<", picker)
        self.assertNotIn(">Owner<", picker)
        response = self.post(self.team_maintainer, "pro_membership_add", ("group_member",),
                             {"parent": self.team.pk, "principal": self.direct["Writer"].pk,
                              "role": role("Owner").pk})
        self.assertIn("You are not permitted to make an Owner the member of this group.", flashed(response))
        self.assertFalse(Dojo_Group_Member.objects.filter(group=self.team, user=self.direct["Writer"]).exists())
        response = self.post(self.team_maintainer, "pro_membership_add", ("group_member",),
                             {"parent": self.team.pk, "principal": self.direct["Reader"].pk,
                              "role": role("Reader").pk, "next": reverse("pro_group", args=(self.team.pk,))})
        self.assertEqual(flashed(response), ["Access added."])
        self.assertTrue(Dojo_Group_Member.objects.filter(group=self.team, user=self.direct["Reader"]).exists())

    def test_last_owner_refused_with_a_message(self):
        owner_row = Dojo_Group_Member.objects.get(group=self.team, user=self.admin)
        response = self.post(self.admin, "pro_membership_remove", ("group_member", owner_row.pk),
                             {"next": reverse("pro_group", args=(self.team.pk,))})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(flashed(response), ["There must be at least one owner."])
        self.assertTrue(Dojo_Group_Member.objects.filter(pk=owner_row.pk).exists())
        response = self.post(self.admin, "pro_membership_role", ("group_member", owner_row.pk),
                             {"role": role("Reader").pk})
        self.assertEqual(flashed(response), ["There must be at least one owner."])
        self.assertTrue(Dojo_Group_Member.objects.get(pk=owner_row.pk).role.is_owner)

    def test_edit_group_details(self):
        response = self.post(self.team_reader, "pro_group_edit", (self.team.pk,), {"name": "r3b Hijack"})
        self.assertIn("You are not permitted to edit this group.", flashed(response))
        self.post(self.admin, "pro_group_edit", (self.team.pk,),
                  {"name": "r3b Team Renamed", "description": "new", "email": "new@example.com"})
        team = Dojo_Group.objects.select_related("detail").get(pk=self.team.pk)
        self.assertEqual((team.name, team.description, team.detail.email),
                         ("r3b Team Renamed", "new", "new@example.com"))

    def test_configuration_permissions_only_those_the_actor_holds(self):
        view_group = Permission.objects.get(content_type__app_label="auth", codename="view_group")
        add_user = Permission.objects.get(content_type__app_label="auth", codename="add_user")
        self.team_maintainer.user_permissions.add(view_group)
        # Group Owner without any configuration permission but view_group: only that cell is editable.
        Dojo_Group_Member.objects.filter(group=self.team, user=self.team_maintainer).update(role=role("Owner"))
        self.team_maintainer = Dojo_User.objects.get(pk=self.team_maintainer.pk)
        html = self.html(self.team_maintainer, "pro_group", (self.team.pk,))
        self.assertRegex(html, rf'value="{view_group.pk}" aria-label="Groups View">')
        self.assertRegex(html, rf'value="{add_user.pk}" aria-label="Users Add" disabled>')
        response = self.post(self.team_maintainer, "pro_group_permissions", (self.team.pk,),
                             {"permission": [view_group.pk, add_user.pk]})
        self.assertEqual(flashed(response), ["Configuration permissions updated."])
        # The disabled cell was ignored, not applied, and the held one was given.
        self.assertEqual(member_services.group_configuration_permission_ids(self.team), [view_group.pk])
        # A superuser gives add_user; the Owner's later save (which cannot submit that disabled cell) keeps it.
        self.post(self.admin, "pro_group_permissions", (self.team.pk,), {"permission": [view_group.pk, add_user.pk]})
        self.post(self.team_maintainer, "pro_group_permissions", (self.team.pk,), {"permission": []})
        self.assertEqual(member_services.group_configuration_permission_ids(self.team), [add_user.pk])
        # A Reader has no Group_Edit: every cell is disabled, and a POST is refused.
        html = self.html(self.team_reader, "pro_group", (self.team.pk,))
        self.assertNotIn("Update Configuration Permissions", html)
        response = self.post(self.team_reader, "pro_group_permissions", (self.team.pk,), {"permission": []})
        self.assertIn("You are not permitted to edit this group.", flashed(response))
        self.assertEqual(member_services.group_configuration_permission_ids(self.team), [add_user.pk])

    def test_group_grants_add_edit_remove_follow_the_services(self):
        owner = self.direct["Owner"]
        Dojo_Group_Member.objects.create(group=self.team, user=owner, role=role("Reader"))
        access = self.html(owner, "pro_group", (self.team.pk,), {"tab": "access"})
        # A1's direct Owner may offer A1 to the group only if not granted already; A2 is out of their sight.
        self.assertNotIn(self.a2.name, access)
        grant = Product_Group.objects.get(group=self.team, product=self.a1)
        response = self.post(owner, "pro_membership_role", ("product_group", grant.pk), {"role": role("Owner").pk})
        self.assertEqual(flashed(response), ["Role changed."])
        self.assertTrue(Product_Group.objects.get(pk=grant.pk).role.is_owner)
        response = self.post(owner, "pro_membership_remove", ("product_group", grant.pk))
        self.assertEqual(flashed(response), ["Access removed."])
        self.assertFalse(Product_Group.objects.filter(pk=grant.pk).exists())
        response = self.post(owner, "pro_membership_add", ("product_group",),
                             {"parent": self.a1.pk, "principal": self.team.pk, "role": role("Writer").pk})
        self.assertEqual(flashed(response), ["Access added."])
        # The A1 Maintainer cannot give Owner (no Product_Group_Add_Owner) and cannot reach B1 at all.
        maintainer = self.direct["Maintainer"]
        Dojo_Group_Member.objects.create(group=self.team, user=maintainer, role=role("Reader"))
        Product_Group.objects.filter(group=self.team, product=self.a1).delete()
        response = self.post(maintainer, "pro_membership_add", ("product_group",),
                             {"parent": self.a1.pk, "principal": self.team.pk, "role": role("Owner").pk})
        self.assertIn("You are not permitted to make an Owner the group of this asset.", flashed(response))
        self.assertEqual(self.post(maintainer, "pro_membership_add", ("product_group",),
                                   {"parent": self.a2.pk, "principal": self.team.pk,
                                    "role": role("Reader").pk}).status_code, 404)

    def test_group_history_hides_objects_out_of_sight(self):
        member_services.add_membership(self.admin, Dojo_Group_Member, self.team, self.outsider, role("Reader"))
        member_services.add_membership(self.admin, Product_Group, self.a2, self.team, role("Reader"))
        html = self.html(self.admin, "pro_group_history", (self.team.pk,))
        self.assertIn("r3b-outsider", html)
        self.assertIn(self.a2.name, html)
        self.assertIn("add_membership", html)
        # Staff see the group (auth.view_group) but cannot view A2: the event is left out, so its name never shows.
        html = self.html(self.staff, "pro_group_history", (self.team.pk,))
        self.assertIn("r3b-outsider", html)
        self.assertNotIn(self.a2.name, html)

    def test_query_count_does_not_grow_with_rows(self):
        Dojo_Group_Member.objects.filter(group=self.team, user=self.team_maintainer).update(role=role("Owner"))

        def count():
            self.client.force_login(self.team_maintainer)
            total = 0
            for tab in ("overview", "members", "access"):
                with CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(self.client.get(reverse("pro_group", args=(self.team.pk,)),
                                                     {"tab": tab}).status_code, 200)
                total += len(ctx)
            return total

        few = count()
        for n in range(5):
            Dojo_Group_Member.objects.create(group=self.team, user=Dojo_User.objects.create(username=f"r3b-m{n}"),
                                             role=role("Writer"))
        Product_Group.objects.create(product=self.a2, group=self.team, role=role("Writer"))
        Product_Type_Group.objects.create(product_type=self.pt1, group=self.team, role=role("Writer"))
        self.assertEqual(count(), few)


@override_settings(PRO_RBAC_ENABLED=True)
class AccessCardsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, PagesWorld):

    def asset(self, user, product=None):
        return self.html(user, "view_product", ((product or self.a1).pk,))

    def test_asset_page_shows_rbac_cards_instead_of_authorized_users(self):
        html = self.asset(self.direct["Owner"])
        self.assertIn('data-pro-card="rbac_members"', html)
        self.assertIn('data-pro-card="rbac_groups"', html)
        self.assertNotIn('data-pro-card="authorized_users"', html)
        self.assertNotIn(reverse("add_product_authorized_users", args=(self.a1.pk,)), html)
        for name in self.direct.values():
            self.assertIn(name.username, html)
        self.assertIn('id="pro-rbac-add-member"', html)
        org = self.html(self.pt_writer, "view_product_type", (self.pt1.pk,))
        self.assertIn('data-pro-card="rbac_members"', org)
        self.assertNotIn('data-pro-card="authorized_users"', org)
        self.assertIn("r3b-pt-writer", org)

    def test_reader_sees_members_but_cannot_manage(self):
        html = self.asset(self.direct["Reader"])
        self.assertIn("r3b-direct-owner", html)
        self.assertNotIn('id="pro-rbac-add-member"', html)
        self.assertNotIn("data-pro-rbac-edit-role", html)
        before = membership_counts()
        response = self.post(self.direct["Reader"], "pro_membership_add", ("product_member",),
                             {"parent": self.a1.pk, "principal": self.pt_writer.pk, "role": role("Reader").pk})
        self.assertIn("You are not permitted to add a member of this asset.", flashed(response))
        owner_row = Product_Member.objects.get(product=self.a1, user=self.direct["Owner"])
        response = self.post(self.direct["Reader"], "pro_membership_remove", ("product_member", owner_row.pk))
        self.assertIn("You are not permitted to remove a member of this asset.", flashed(response))
        self.assertEqual(membership_counts(), before)

    def test_role_picker_and_owner_gate(self):
        # An owner role holding only Reader's ids: the Maintainer holds all of them, so only the Add_Owner gate keeps
        # it out of their picker (a legacy is_owner custom role, as in test_rbac_members).
        legacy_owner = Role.objects.create(name="r3b Legacy Owner", is_owner=True)
        RoleDetail.objects.create(role=legacy_owner, name=legacy_owner.name, is_system=False)
        RolePermission.objects.bulk_create([RolePermission(role=legacy_owner, permission=p, scope=OBJECT)
                                            for p in READER])
        html = self.asset(self.direct["Maintainer"])
        self.assertNotIn(">r3b Legacy Owner<", re.search(r'id="pro-rbac-add-member".*?</dialog>', html,
                                                        re.DOTALL).group(0))
        self.assertIn(">r3b Legacy Owner<", re.search(r'id="pro-rbac-add-member".*?</dialog>',
                                                     self.asset(self.direct["Owner"]), re.DOTALL).group(0))
        html = self.asset(self.direct["Maintainer"])
        picker = re.search(r'id="pro-rbac-add-member".*?</dialog>', html, re.DOTALL).group(0)
        self.assertIn(">Maintainer<", picker)
        self.assertNotIn(">Owner<", picker)
        response = self.post(self.direct["Maintainer"], "pro_membership_add", ("product_member",),
                             {"parent": self.a1.pk, "principal": self.pt_writer.pk, "role": role("Owner").pk})
        self.assertIn("You are not permitted to make an Owner the member of this asset.", flashed(response))
        self.assertFalse(Product_Member.objects.filter(product=self.a1, user=self.pt_writer).exists())
        picker = re.search(r'id="pro-rbac-add-member".*?</dialog>', self.asset(self.direct["Owner"]), re.DOTALL).group(0)
        self.assertIn(">Owner<", picker)
        response = self.post(self.direct["Owner"], "pro_membership_add", ("product_member",),
                             {"parent": self.a1.pk, "principal": self.pt_writer.pk, "role": role("Owner").pk,
                              "next": reverse("view_product", args=(self.a1.pk,))})
        self.assertRedirects(response, reverse("view_product", args=(self.a1.pk,)), fetch_redirect_response=False)
        self.assertTrue(Product_Member.objects.get(product=self.a1, user=self.pt_writer).role.is_owner)

    def test_last_owner_cannot_be_removed_from_an_asset(self):
        Product_Member.objects.filter(product=self.a1, user=self.direct["Owner"]).update(user=self.lonely)
        row = Product_Member.objects.get(product=self.a1, user=self.lonely)
        response = self.post(self.lonely, "pro_membership_remove", ("product_member", row.pk),
                             {"next": reverse("view_product", args=(self.a1.pk,))})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(flashed(response), ["There must be at least one owner."])
        self.assertTrue(Product_Member.objects.filter(pk=row.pk).exists())

    def test_groups_card_hides_groups_the_viewer_cannot_see(self):
        html = self.asset(self.admin)
        self.assertIn("r3b G product", html)
        self.assertIn("r3b Team", html)
        # A1's direct Reader belongs to no group: a group grant on A1 names a group they cannot see.
        html = self.asset(self.direct["Reader"])
        self.assertNotIn("r3b G product", html)
        self.assertNotIn("r3b Team", html)
        groups_card = re.search(r'data-pro-card="rbac_groups".*?</section>', html, re.DOTALL).group(0)
        self.assertIn('<span class="dd-tag ml-1">0</span>', groups_card)
        # Add Member offers only users the actor may see.
        html = self.asset(self.direct["Owner"])
        picker = re.search(r'id="pro-rbac-add-member".*?</dialog>', html, re.DOTALL).group(0)
        self.assertNotIn("r3b-outsider", picker)
        self.assertIn("r3b-pt-writer", picker)
        response = self.post(self.direct["Owner"], "pro_membership_add", ("product_member",),
                             {"parent": self.a1.pk, "principal": self.lonely.pk, "role": role("Reader").pk})
        self.assertIn("Choose a user or group and a role.", flashed(response))

    def test_add_a_group_to_an_asset(self):
        owner = self.direct["Owner"]
        Dojo_Group_Member.objects.create(group=self.team, user=owner, role=role("Reader"))
        Product_Group.objects.filter(group=self.team, product=self.a1).delete()
        html = self.asset(owner)
        self.assertIn('id="pro-rbac-add-group"', html)
        response = self.post(owner, "pro_membership_add", ("product_group",),
                             {"parent": self.a1.pk, "principal": self.team.pk, "role": role("Writer").pk})
        self.assertEqual(flashed(response), ["Access added."])
        # A group the actor cannot see looks unknown.
        response = self.post(owner, "pro_membership_add", ("product_group",),
                             {"parent": self.a1.pk, "principal": Dojo_Group.objects.get(name="r3b G pt").pk,
                              "role": role("Writer").pk})
        self.assertIn("Choose a user or group and a role.", flashed(response))

    def test_query_count_does_not_grow_with_members(self):
        def count():
            self.client.force_login(self.direct["Owner"])
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(self.client.get(reverse("view_product", args=(self.a1.pk,))).status_code, 200)
            return len(ctx)

        few = count()
        for n in range(5):
            Product_Member.objects.create(product=self.a1, user=Dojo_User.objects.create(username=f"r3b-pm{n}"),
                                          role=role("Reader"))
        Product_Group.objects.create(product=self.a1, group=Dojo_Group.objects.get(name="r3b G pt"),
                                     role=role("Reader"))
        self.assertEqual(count(), few)


@override_settings(PRO_RBAC_ENABLED=True)
class GlobalRoleAndRoleUsersTest(PagesWorld):

    def test_user_page_global_role_card(self):
        html = self.html(self.admin, "view_user", (self.global_reader.pk,))
        self.assertIn('data-pro-card="rbac_global_role"', html)
        self.assertIn(reverse("pro_user_global_role", args=(self.global_reader.pk,)), html)
        response = self.post(self.admin, "pro_user_global_role", (self.global_reader.pk,),
                             {"role": role("Writer").pk})
        self.assertEqual(flashed(response), ["Global role saved."])
        self.assertEqual(Global_Role.objects.get(user=self.global_reader).role, role("Writer"))
        # Staff are not global role managers: no card for someone else's role, and a POST is refused.
        html = self.html(self.staff, "view_user", (self.global_reader.pk,))
        self.assertNotIn('data-pro-card="rbac_global_role"', html)
        response = self.post(self.staff, "pro_user_global_role", (self.global_reader.pk,),
                             {"role": role("Owner").pk})
        self.assertIn("Only superusers and global Owners may assign global roles.", flashed(response))
        self.assertEqual(Global_Role.objects.get(user=self.global_reader).role, role("Writer"))
        # Removing it.
        response = self.post(self.global_owner, "pro_user_global_role", (self.global_reader.pk,), {"role": ""})
        self.assertEqual(flashed(response), ["Global role removed."])
        self.assertFalse(Global_Role.objects.filter(user=self.global_reader).exists())

    def test_roles_page_links_to_visible_holders(self):
        html = self.html(self.outsider, "pro_roles")
        self.assertIn(reverse("pro_role_users", args=(role("Reader").pk,)), html)
        holders = self.html(self.outsider, "pro_role_users", (role("Reader").pk,))
        self.assertNotIn("r3b-global-reader", holders)
        holders = self.html(self.global_owner, "pro_role_users", (role("Reader").pk,))
        self.assertIn("r3b-global-reader", holders)
        holders = self.html(self.global_group_maintainer, "pro_role_users", (role("Maintainer").pk,))
        self.assertIn("r3b G global", holders)
        self.assertIn("r3b-global-group-maintainer", holders)


@override_settings(PRO_RBAC_ENABLED=True)
class CsrfAndMethodsTest(PagesWorld):

    def test_posts_need_csrf_and_gets_write_nothing(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        before = membership_counts()
        owner_row = Dojo_Group_Member.objects.get(group=self.team, user=self.admin)
        posts = [
            reverse("pro_group_create"), reverse("pro_group_edit", args=(self.team.pk,)),
            reverse("pro_group_delete", args=(self.team.pk,)), reverse("pro_group_permissions", args=(self.team.pk,)),
            reverse("pro_group_global_role", args=(self.team.pk,)),
            reverse("pro_user_global_role", args=(self.outsider.pk,)),
            reverse("pro_membership_add", args=("product_member",)),
            reverse("pro_membership_role", args=("group_member", owner_row.pk)),
            reverse("pro_membership_remove", args=("group_member", self.team.members.exclude(
                pk=owner_row.pk).first().pk)),
        ]
        for url in posts:
            self.assertEqual(client.post(url, {"name": "r3b csrf", "role": role("Owner").pk,
                                               "parent": self.a1.pk, "principal": self.outsider.pk}).status_code,
                             403, url)
            self.assertEqual(client.get(url).status_code, 405, url)
        self.assertEqual(membership_counts(), before)
        self.assertFalse(Dojo_Group.objects.filter(name="r3b csrf").exists())

    def test_unknown_kind_is_a_404(self):
        self.assertEqual(self.post(self.admin, "pro_membership_add", ("global_role",), {}).status_code, 404)


class PagesOffTest(DojoTestCase):

    """RBAC mode off (the default): every new route is a 404, and the OSS pages are upstream's, byte for byte."""

    @classmethod
    def setUpTestData(cls):
        RbacState.objects.all().delete()
        cls.admin = Dojo_User.objects.create(username="r3b-off-admin", is_superuser=True, is_staff=True)
        cls.group = Dojo_Group.objects.create(name="r3b off group")
        cls.product_type = Product_Type.objects.create(name="r3b off org")
        cls.product = Product.objects.create(name="r3b off asset", prod_type=cls.product_type, description="x")
        cls.product_type.authorized_users.add(cls.admin)

    def test_everything_404s(self):
        self.assertFalse(shadow.is_installed())
        self.client.force_login(self.admin)
        for name, args in (("pro_groups", ()), ("pro_group", (self.group.pk,)),
                           ("pro_group_history", (self.group.pk,)), ("pro_role_users", (role("Reader").pk,))):
            self.assertEqual(self.client.get(reverse(name, args=args)).status_code, 404, name)
        before = membership_counts()
        for name, args in (("pro_group_create", ()), ("pro_group_edit", (self.group.pk,)),
                           ("pro_group_delete", (self.group.pk,)), ("pro_group_permissions", (self.group.pk,)),
                           ("pro_group_global_role", (self.group.pk,)), ("pro_user_global_role", (self.admin.pk,)),
                           ("pro_membership_add", ("product_member",)),
                           ("pro_membership_role", ("product_member", 1)),
                           ("pro_membership_remove", ("product_member", 1))):
            self.assertEqual(self.client.post(reverse(name, args=args), {"name": "x", "role": "1"}).status_code,
                             404, name)
        self.assertEqual(membership_counts(), before)

    def test_nav_has_no_groups_item(self):
        self.assertNotIn("users_permissions.groups", nav_keys(self.admin))

    def render(self, name, args):
        # Signed in once by the caller: force_login updates last_login, which the user page shows.
        response = self.client.get(reverse(name, args=args))
        self.assertEqual(response.status_code, 200)
        return CSRF.sub("", response.content.decode())

    def test_oss_pages_are_byte_identical_and_the_overlay_is_off(self):
        self.assertFalse(overlay.is_installed())
        self.client.force_login(self.admin)
        pages = [("view_product_type", (self.product_type.pk,)), ("view_user", (self.admin.pk,)),
                 ("view_product", (self.product.pk,))]
        for name, args in pages:
            upstream = self.render(name, args)
            self.assertNotIn("data-pro-rbac", upstream)
            # Even with the overlay on the path, RBAC off renders every overridden block as upstream's.
            overlay.install()
            try:
                self.assertEqual(self.render(name, args), upstream, name)
            finally:
                overlay.uninstall()
        self.assertFalse(overlay.is_installed())
