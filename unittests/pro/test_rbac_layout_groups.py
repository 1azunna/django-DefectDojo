"""
RBAC R4: per-group Default Profiles (P5 5.1) and "Specific Groups" sharing and Transfer for saved page layouts and table
views (P5 5.5), in RBAC mode only (platform-settings.md "Defaults", "Customizable Page Layouts"; build plan §5 R4).

Resolution order of every default: the user's own choice, then the top-ranked profile assigned to the user, then the
top-ranked profile of a group they belong to, then the Instance Defaults, then the built-in behaviour. A layout or
view shared with specific groups is visible to their members only; one transferred to a group is managed by its
Owners and Maintainers. A viewer never sees a group they cannot see, or an item shared with groups they are not in.
With RBAC mode off, all of it is unavailable as before and stored group fields are ignored.
"""
import json

from django.test import Client, override_settings
from django.urls import reverse

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Dojo_User
from dojo.pro.rbac.models import Dojo_Group, Dojo_Group_Member
from dojo.pro.shell import defaults, page_layouts, table_views
from dojo.pro.shell.constants import UI_DEFAULTS_CACHE_KEY
from dojo.pro.shell.models import DefaultProfile, PageLayout, TableView
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, mark_switched_over, role

TABLE = "root_causes"
VIEW_STATE = {"columns": ["name"], "density": "comfortable", "query": ""}


def fresh(user):
    return Dojo_User.objects.get(pk=user.pk)


class GroupsWorld(RbacShadowMixin, DojoTestCase):

    """
    Group "Team" (owner_user its Maintainer, member a Reader) and group "Secret" (secret_member only). author belongs
    to Team as a Reader; outsider to no group.
    """

    @classmethod
    def setUpTestData(cls):
        mark_switched_over()
        cls.admin = Dojo_User.objects.create(username="r4l-admin", is_superuser=True, is_staff=True)
        cls.author = Dojo_User.objects.create(username="r4l-author")
        cls.maintainer = Dojo_User.objects.create(username="r4l-maintainer")
        cls.member = Dojo_User.objects.create(username="r4l-member")
        cls.secret_member = Dojo_User.objects.create(username="r4l-secret")
        cls.outsider = Dojo_User.objects.create(username="r4l-outsider")
        cls.team = Dojo_Group.objects.create(name="r4l Team")
        cls.secret = Dojo_Group.objects.create(name="r4l Secret")
        for group, user, name in ((cls.team, cls.maintainer, "Maintainer"), (cls.team, cls.member, "Reader"),
                                  (cls.team, cls.author, "Reader"), (cls.secret, cls.secret_member, "Owner")):
            Dojo_Group_Member.objects.create(group=group, user=user, role=role(name))

    def setUp(self):
        super().setUp()
        invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)

    def client_for(self, user):
        client = Client()
        client.force_login(user)
        return client

    def post(self, client, url, body):
        return client.post(url, data=json.dumps(body), content_type="application/json")


@override_settings(PRO_RBAC_ENABLED=True)
class GroupDefaultProfilesTest(GroupsWorld):

    def make_profile(self, name, rank, *, users=(), groups=(), landing="findings"):
        profile = DefaultProfile.objects.create(name=name, rank=rank, landing_page=landing)
        profile.users.set(users)
        profile.groups.set(groups)
        return profile

    def test_resolution_order_user_profile_then_group_profiles_by_rank(self):
        team_low = self.make_profile("Team low", 3, groups=[self.team])
        team_high = self.make_profile("Team high", 1, groups=[self.team])
        direct = self.make_profile("Direct", 9, users=[self.member])
        # A directly assigned profile wins whatever the ranks
        self.assertEqual(direct.pk, defaults.profile_for(fresh(self.member))["pk"])
        # Without one, the top-ranked profile of the user's groups
        self.assertEqual(team_high.pk, defaults.profile_for(fresh(self.maintainer))["pk"])
        team_high.groups.clear()
        self.assertEqual(team_low.pk, defaults.profile_for(fresh(self.maintainer))["pk"])
        # A user in no profiled group falls through to the instance
        self.assertIsNone(defaults.profile_for(fresh(self.outsider)))
        self.assertIsNone(defaults.profile_for(fresh(self.secret_member)))

    def test_superuser_assigns_groups_on_the_profile_page(self):
        client = self.client_for(self.admin)
        url = reverse("pro_default_profile_create")
        data = {"name": "Group profile", "layout_customization": "inherit", "groups": "r4l Team\n"}
        self.assertEqual(302, client.post(url, data).status_code)
        profile = DefaultProfile.objects.get(name="Group profile")
        self.assertEqual([self.team.pk], list(profile.groups.values_list("pk", flat=True)))
        response = client.post(url, {**data, "name": "Other", "groups": "No such group"})
        self.assertEqual(400, response.status_code)
        self.assertContains(response, "No group is named No such group", status_code=400)
        page = client.get(reverse("pro_layout_defaults") + "?tab=profiles")
        self.assertContains(page, "r4l Team")
        self.assertNotContains(page, "data-ld-groups-unavailable")


@override_settings(PRO_RBAC_ENABLED=True)
class SpecificGroupsLayoutsTest(GroupsWorld):

    def make_layout(self, owner=None, name="Team layout"):
        return page_layouts.create_layout(owner or self.author, "finding", name=name)

    def detail(self, layout):
        return reverse("pro_page_layout", args=["finding", layout.pk])

    def listed(self, user):
        data = page_layouts.listing(fresh(user), "finding")
        return {layout.pk for layout in [*data["mine"], *data["shared"]]}

    def test_shared_with_groups_is_visible_to_members_only(self):
        layout = self.make_layout()
        response = self.post(self.client_for(self.author), self.detail(layout),
                             {"visible": "groups", "groups": [self.team.pk]})
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(("groups", [{"id": self.team.pk, "name": "r4l Team"}]),
                         (response.json()["sharing"]["visible"], response.json()["sharing"]["groups"]))
        layout.refresh_from_db()
        self.assertFalse(layout.shared)
        self.assertIn(layout.pk, self.listed(self.member))
        self.assertNotIn(layout.pk, self.listed(self.outsider))
        self.assertNotIn(layout.pk, self.listed(self.secret_member))
        clone = reverse("pro_page_layout_clone", args=["finding", layout.pk])
        self.assertEqual(201, self.post(self.client_for(self.member), clone, {"name": "Mine"}).status_code)
        self.assertEqual(404, self.post(self.client_for(self.outsider), clone, {"name": "Mine"}).status_code)
        # A member may pick it as their own default
        page_layouts.set_user_default(fresh(self.member), "finding", layout.pk)
        self.assertEqual(layout.pk, page_layouts.resolve_default(fresh(self.member), "finding")[0].pk)

    def test_author_names_only_groups_they_can_see(self):
        layout = self.make_layout()
        response = self.post(self.client_for(self.author), self.detail(layout),
                             {"visible": "groups", "groups": [self.secret.pk]})
        self.assertEqual(404, response.status_code)
        self.assertFalse(PageLayout.objects.get(pk=layout.pk).shared_groups.exists())
        # Shared by a superuser with both groups, a Team member is told about Team only
        page_layouts.update_layout(self.admin, layout, visible="groups", groups=[self.team.pk, self.secret.pk])
        item = page_layouts.item(PageLayout.objects.get(pk=layout.pk), fresh(self.member))
        self.assertEqual(["r4l Team"], [g["name"] for g in item["sharing"]["groups"]])
        self.assertNotIn("r4l Secret", json.dumps(item))

    def test_everyone_still_needs_the_publish_permission(self):
        layout = self.make_layout()
        response = self.post(self.client_for(self.author), self.detail(layout), {"visible": "everyone"})
        self.assertEqual(403, response.status_code)
        self.assertFalse(PageLayout.objects.get(pk=layout.pk).shared)

    def test_transfer_to_a_group_hands_management_to_its_maintainers(self):
        layout = self.make_layout(owner=self.maintainer)
        # Only a group Owner or Maintainer may take ownership for it
        refused = self.post(self.client_for(self.author), self.detail(self.make_layout(name="Other")),
                            {"owner_group": self.team.pk})
        self.assertEqual(403, refused.status_code)
        response = self.post(self.client_for(self.maintainer), self.detail(layout), {"owner_group": self.team.pk})
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({"id": self.team.pk, "name": "r4l Team"}, response.json()["sharing"]["owner_group"])
        # Members use it; a Reader member cannot change it; the original author (a Reader) has lost management
        self.assertIn(layout.pk, self.listed(self.member))
        self.assertEqual(403, self.post(self.client_for(self.member), self.detail(layout), {"name": "x"}).status_code)
        self.assertNotIn(layout.pk, self.listed(self.outsider))
        # Another Maintainer of the group (a superuser here) and the Maintainer manage it
        self.assertEqual(200, self.post(self.client_for(self.maintainer), self.detail(layout),
                                        {"name": "Renamed"}).status_code)
        self.assertEqual(200, self.post(self.client_for(self.admin), self.detail(layout),
                                        {"name": "Renamed again"}).status_code)
        # The author of a layout a superuser transferred to Team (where the author is a Reader) loses management
        authored = self.make_layout(name="Authored")
        page_layouts.update_layout(self.admin, authored, owner_group=self.team.pk)
        self.assertEqual(403, self.post(self.client_for(self.author), self.detail(authored),
                                        {"name": "Mine again"}).status_code)
        self.assertEqual("Authored", PageLayout.objects.get(pk=authored.pk).name)


@override_settings(PRO_RBAC_ENABLED=True)
class SpecificGroupsTableViewsTest(GroupsWorld):

    def list_url(self):
        return reverse("pro_table_views", args=[TABLE])

    def detail(self, view):
        return reverse("pro_table_view", args=[TABLE, view.pk])

    def listed(self, user):
        data = table_views.listing(fresh(user), TABLE)
        return {item["id"] for item in [*data["mine"], *data["shared"]]}

    def test_create_shared_with_groups_and_transfer(self):
        response = self.post(self.client_for(self.author), self.list_url(),
                             {"name": "Team view", "state": VIEW_STATE, "visible": "groups",
                              "groups": [self.team.pk]})
        self.assertEqual(201, response.status_code, response.content)
        view = TableView.objects.get(pk=response.json()["id"])
        self.assertEqual((False, [self.team.pk]), (view.shared, list(view.shared_groups.values_list("pk",
                                                                                                  flat=True))))
        self.assertIn(view.pk, self.listed(self.member))
        self.assertNotIn(view.pk, self.listed(self.outsider))
        self.assertIsNone(table_views.usable_view(fresh(self.outsider), TABLE, view.pk))
        # The outsider cannot even find it to change it
        self.assertEqual(404, self.post(self.client_for(self.outsider), self.detail(view), {"name": "x"}).status_code)
        # Transfer by the author (a Reader of Team) is refused; the Maintainer of Team may take it over
        self.assertEqual(403, self.post(self.client_for(self.author), self.detail(view),
                                        {"owner_group": self.team.pk}).status_code)
        TableView.objects.filter(pk=view.pk).update(owner=self.maintainer)
        self.assertEqual(200, self.post(self.client_for(self.maintainer), self.detail(view),
                                        {"owner_group": self.team.pk}).status_code)
        self.assertEqual(403, self.post(self.client_for(self.member), self.detail(view), {"name": "x"}).status_code)
        # The author of a view a superuser transferred to Team (where the author is a Reader) loses management
        authored = table_views.create_view(self.author, TABLE, name="Authored", state=VIEW_STATE)
        table_views.update_view(self.admin, authored, owner_group=self.team.pk)
        self.assertEqual(403, self.post(self.client_for(self.author), self.detail(authored),
                                        {"name": "Mine again"}).status_code)
        self.assertEqual(404, self.post(self.client_for(self.author), self.list_url(),
                                        {"name": "Secret view", "state": VIEW_STATE, "visible": "groups",
                                         "groups": [self.secret.pk]}).status_code)


class GroupSharingOffTest(GroupsWorld):

    """RBAC mode off: group profiles, group sharing and transfer are unavailable, and stored group fields ignored."""

    def test_everything_is_inert(self):
        profile = DefaultProfile.objects.create(name="Team profile", rank=1, landing_page="findings")
        profile.groups.set([self.team])
        self.assertIsNone(defaults.profile_for(fresh(self.member)))
        layout = page_layouts.create_layout(self.author, "finding", name="Leftover")
        layout.shared_groups.set([self.team])
        PageLayout.objects.filter(pk=layout.pk).update(owner_group=self.team)
        data = page_layouts.listing(fresh(self.member), "finding")
        self.assertNotIn(layout.pk, [entry.pk for entry in [*data["mine"], *data["shared"]]])
        detail = reverse("pro_page_layout", args=["finding", layout.pk])
        # The author still manages their own layout; group sharing and transfer are refused
        client = self.client_for(self.author)
        self.assertEqual(400, self.post(client, detail, {"visible": "groups", "groups": [self.team.pk]}).status_code)
        self.assertEqual(400, self.post(client, detail, {"owner_group": self.team.pk}).status_code)
        self.assertEqual(200, self.post(client, detail, {"name": "Still mine"}).status_code)
        view = table_views.create_view(self.author, TABLE, name="Mine", state=VIEW_STATE)
        view.shared_groups.set([self.team])
        self.assertIsNone(table_views.usable_view(fresh(self.member), TABLE, view.pk))
        admin = self.client_for(self.admin)
        page = admin.get(reverse("pro_layout_defaults") + "?tab=profiles")
        self.assertContains(page, str(defaults.GROUPS_UNAVAILABLE))
