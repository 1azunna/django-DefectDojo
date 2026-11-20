"""
RBAC R2: the Roles page and /api/v2/roles/ (identity.md "RBAC mode with Roles and Groups pages"; build plan §5 R2).

With RBAC on: Pro's list, detail and catalog shapes; reads for anyone signed in, writes for superusers and built-in
global Owners only; built-ins read-only (clone only); case-insensitive unique names; gates and scopes enforced by the
server; delete of a role in use only with a valid reassign; the global tier rule (a custom role never ranks as Owner);
the escalation guard (a non-superuser grants only what they hold globally); Role History from pghistory; and a role
change seen by a later check in the same request. With RBAC off: every page and endpoint is a 404 and the nav has no
Roles item.

``global_user_count`` is shown to every reader, as Pro does: it is a number, never who holds the role
(``test_counts_never_name_the_holders``).
"""
import crum
from django.test import RequestFactory, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from dojo.authorization import authorization as oss_authorization
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User
from dojo.pro.rbac import builtins, catalog, services, tiers
from dojo.pro.rbac.models import (
    Dojo_Group_Member,
    Global_Role,
    Product_Member,
    RbacState,
    Role,
    RolePermission,
)
from dojo.pro.rbac.switch_over import switch_back
from dojo.pro.shell import services as shell_services
from dojo.request_cache.middleware import RequestCache
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld, add_group, role

LIST = reverse("roles-list")
CATALOG = reverse("roles-permissions-catalog")
CONTRACT_KEYS = {"id", "name", "description", "is_owner", "is_owner_tier", "is_system", "cloned_from",
                 "global_user_count", "permissions"}


def detail(pk):
    return reverse("roles-detail", args=(pk,))


def perms(*ids):
    return [{"permission": int(p)} for p in ids]


def pairs_of(role_obj):
    return set(RolePermission.objects.filter(role=role_obj).values_list("permission", "scope"))


def nav_keys(user):
    return {node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}


class RolesWorld(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("r2")

    def api(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client

    def make_role(self, name, *ids, actor=None):
        return services.create_role(actor or self.admin, name=name, permissions=perms(*ids))


@override_settings(PRO_RBAC_ENABLED=True)
class RolesApiShapeTest(RolesWorld):

    def test_list_matches_the_contract(self):
        response = self.api(self.outsider).get(LIST, {"limit": 50})
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertEqual(set(body), {"count", "next", "previous", "results"})
        by_name = {row["name"]: row for row in body["results"]}
        for row in body["results"]:
            self.assertEqual(set(row), CONTRACT_KEYS)
        for name, (_pid, object_perms, global_perms, is_owner) in builtins.BUILTIN_ROLES.items():
            row = by_name[name]
            self.assertTrue(row["is_system"], name)
            self.assertIsNone(row["description"], name)
            self.assertIsNone(row["cloned_from"], name)
            self.assertEqual(row["is_owner"], is_owner, name)
            self.assertEqual(row["is_owner_tier"], is_owner, name)
            self.assertEqual({(p["permission"], p["scope"]) for p in row["permissions"]},
                             {(p, 1) for p in object_perms} | {(p, 2) for p in global_perms}, name)
        # Global holders: Owner directly, Maintainer through a group, Reader directly; memberships do not count.
        self.assertEqual({name: by_name[name]["global_user_count"] for name in builtins.BUILTIN_ROLES},
                         {"Reader": 1, "API_Importer": 0, "Writer": 0, "Maintainer": 1, "Owner": 1})

    def test_counts_never_name_the_holders(self):
        body = self.api(self.outsider).get(LIST).content.decode()
        for user in (self.global_owner, self.global_reader, self.global_group_maintainer):
            self.assertNotIn(user.username, body)

    def test_retrieve_and_search(self):
        reader = role("Reader")
        response = self.api(self.outsider).get(detail(reader.pk))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["name"], "Reader")
        found = self.api(self.outsider).get(LIST, {"search": "maint"}).json()
        self.assertEqual([row["name"] for row in found["results"]], ["Maintainer"])

    def test_catalog_uses_oss_ids_and_every_builtin_passes_its_gates(self):
        response = self.api(self.outsider).get(CATALOG)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(set(body), {"object_permissions", "group_member_permissions", "global_permissions",
                                     "standalone"})
        oss_ids = {int(p) for p in Permissions}
        rows = body["object_permissions"] + body["group_member_permissions"]
        ids = {p["value"] for row in rows for p in row["permissions"]} | {p["value"] for p in body["standalone"]}
        self.assertLessEqual(ids, oss_ids)
        self.assertEqual({row["group"] for row in body["object_permissions"]},
                         {"Product_Type", "Product", "Engagement", "Test", "Finding", "Finding_Group", "Location",
                          "Component", "Note", "Benchmark", "Language", "Technology",
                          "Product_API_Scan_Configuration", "Product_Tracking_Files", "Group"})
        self.assertEqual(body["global_permissions"], [])
        self.assertEqual({p["value"] for p in body["standalone"]}, {1106, 1404, 1802})
        # Every built-in set fits the catalog: known ids, own scopes, gates held.
        for name, (_pid, object_perms, global_perms, _owner) in builtins.BUILTIN_ROLES.items():
            pairs = {(p, 1) for p in object_perms} | {(p, 2) for p in global_perms}
            self.assertEqual(catalog.validate(pairs), [], name)


@override_settings(PRO_RBAC_ENABLED=True)
class RolesWriteRulesTest(RolesWorld):

    def test_reads_for_anyone_writes_for_superusers_and_global_owners_only(self):
        body = {"name": "r2 Triage", "permissions": perms(1402, 1406)}
        self.assertIn(APIClient().get(LIST).status_code, {401, 403})
        for user in (self.outsider, self.staff, self.global_reader, self.global_group_maintainer, self.direct["Owner"]):
            self.assertEqual(self.api(user).get(LIST).status_code, 200, user)
            self.assertEqual(self.api(user).post(LIST, body, format="json").status_code, 403, user)
        self.assertFalse(Role.objects.filter(name="r2 Triage").exists())
        created = self.api(self.global_owner).post(LIST, body, format="json")
        self.assertEqual(created.status_code, 201, created.content)
        row = created.json()
        self.assertEqual((row["name"], row["is_system"], row["is_owner"], row["is_owner_tier"]),
                         ("r2 Triage", False, False, False))
        self.assertEqual(row["permissions"], [{"permission": 1402, "scope": 1}, {"permission": 1406, "scope": 1}])
        self.assertEqual(self.api(self.admin).post(LIST, {**body, "name": "r2 Triage 2"}, format="json").status_code,
                         201)

    def test_names_are_unique_case_insensitively(self):
        self.make_role("r2 Custom", 1402)
        api = self.api(self.admin)
        for name in ("r2 custom", "R2 CUSTOM ", "reader", "OWNER", "   "):
            response = api.post(LIST, {"name": name, "permissions": perms(1402)}, format="json")
            self.assertEqual(response.status_code, 400, name)
        other = self.make_role("r2 Other", 1402)
        self.assertEqual(api.patch(detail(other.pk), {"name": "R2 custom"}, format="json").status_code, 400)
        # Renaming a role to its own name in another case is fine.
        self.assertEqual(api.patch(detail(other.pk), {"name": "R2 OTHER"}, format="json").status_code, 200)

    def test_server_refuses_a_permission_without_its_gate_and_bad_ids_or_scopes(self):
        api = self.api(self.admin)
        cases = {
            "no gate": perms(1406),
            "member row without Manage": perms(1103),
            "unknown id": perms(99999),
            "global-only id at object scope": [{"permission": 1008, "scope": 1}],
            "object id at global scope": [{"permission": 1402, "scope": 2}],
        }
        for label, items in cases.items():
            response = api.post(LIST, {"name": f"r2 bad {label}", "permissions": items}, format="json")
            self.assertEqual(response.status_code, 400, (label, response.content))
        self.assertIn("Finding_Edit requires Finding_View",
                      api.post(LIST, {"name": "r2 x", "permissions": perms(1406)}, format="json").json()["detail"])
        ok = api.post(LIST, {"name": "r2 ok", "permissions": perms(1008, 1104, 1103, 1606)}, format="json")
        self.assertEqual(ok.status_code, 201, ok.content)
        self.assertEqual({(p["permission"], p["scope"]) for p in ok.json()["permissions"]},
                         {(1008, 2), (1104, 1), (1103, 1), (1606, 1)})
        custom = Role.objects.get(name="r2 ok")
        self.assertEqual(api.patch(detail(custom.pk), {"permissions": perms(1103)}, format="json").status_code, 400)
        self.assertEqual(pairs_of(custom), {(1008, 2), (1104, 1), (1103, 1), (1606, 1)})

    def test_builtins_are_read_only_and_clone_only(self):
        api = self.api(self.admin)
        reader = role("Reader")
        self.assertEqual(api.patch(detail(reader.pk), {"description": "x"}, format="json").status_code, 403)
        self.assertEqual(api.patch(detail(reader.pk), {"permissions": perms(1002)}, format="json").status_code, 403)
        self.assertEqual(api.delete(detail(reader.pk)).status_code, 403)
        writer = role("Writer")
        self.assertEqual(api.delete(f"{detail(reader.pk)}?reassign_to={writer.pk}").status_code, 403)
        self.assertEqual(pairs_of(reader), {(p, 1) for p in builtins.READER})
        first = api.post(reverse("roles-clone", args=(reader.pk,)))
        second = api.post(reverse("roles-clone", args=(reader.pk,)))
        self.assertEqual((first.status_code, second.status_code), (201, 201))
        self.assertEqual((first.json()["name"], second.json()["name"]), ("Reader (copy)", "Reader (copy 2)"))
        self.assertEqual(first.json()["cloned_from"], reader.pk)
        self.assertFalse(first.json()["is_system"])
        self.assertEqual(pairs_of(Role.objects.get(name="Reader (copy)")), pairs_of(reader))
        # A clone is a custom role: it may be edited.
        clone_id = first.json()["id"]
        self.assertEqual(api.patch(detail(clone_id), {"description": "mine"}, format="json").status_code, 200)
        # Non-managers cannot clone.
        self.assertEqual(self.api(self.global_group_maintainer).post(reverse("roles-clone", args=(reader.pk,)))
                         .status_code, 403)

    def test_delete_of_a_role_in_use_needs_a_valid_reassign(self):
        api = self.api(self.admin)
        custom = self.make_role("r2 In Use", 1102, 1107)
        unused = self.make_role("r2 Unused", 1102)
        user = Dojo_User.objects.create(username="r2-holder")
        member = Product_Member.objects.create(product=self.a1, user=user, role=custom)
        holder = Global_Role.objects.create(user=Dojo_User.objects.create(username="r2-global"), role=custom)
        group_member = Dojo_Group_Member.objects.create(group=add_group("r2 G"), user=user, role=custom)
        refused = api.delete(detail(custom.pk))
        self.assertEqual(refused.status_code, 409, refused.content)
        self.assertIn("reassign", refused.json()["detail"])
        for target in (custom.pk, 99999, "abc"):
            self.assertEqual(api.delete(f"{detail(custom.pk)}?reassign_to={target}").status_code, 400, target)
        self.assertTrue(Role.objects.filter(pk=custom.pk).exists())
        writer = role("Writer")
        self.assertEqual(api.delete(f"{detail(custom.pk)}?reassign_to={writer.pk}").status_code, 204)
        self.assertFalse(Role.objects.filter(pk=custom.pk).exists())
        for row in (member, holder, group_member):
            row.refresh_from_db()
            self.assertEqual(row.role_id, writer.pk)
        self.assertEqual(api.delete(detail(unused.pk)).status_code, 204)

    def test_reassign_target_must_be_a_role_the_actor_may_grant(self):
        maintainer_holder = self.global_group_maintainer
        owner = role("Owner")
        self.assertFalse(services.may_grant(maintainer_holder, owner))
        self.assertTrue(services.may_grant(maintainer_holder, role("Reader")))
        self.assertTrue(services.may_grant(self.global_owner, owner))
        self.assertTrue(services.may_grant(self.admin, owner))
        self.assertFalse(services.may_grant(self.outsider, role("Reader")))
        # Through delete: a global Owner may not move holders to a role carrying an id they do not hold globally.
        RolePermission.objects.filter(role=owner, permission=int(Permissions.Group_Delete)).delete()
        target = self.make_role("r2 Has Group Delete", 2202, 2207)
        doomed = self.make_role("r2 Doomed", 1102)
        Product_Member.objects.create(product=self.a1, user=self.outsider, role=doomed)
        response = self.api(self.global_owner).delete(f"{detail(doomed.pk)}?reassign_to={target.pk}")
        self.assertEqual(response.status_code, 403, response.content)
        self.assertTrue(Role.objects.filter(pk=doomed.pk).exists())


@override_settings(PRO_RBAC_ENABLED=True)
class RolesEscalationTest(RolesWorld):

    def test_a_non_superuser_grants_only_what_they_hold_globally(self):
        # Every catalog id is in the built-in Owner set, so a global Owner normally holds all of them. Take one away
        # from the Owner role (as a drifted database would) to reach the guard.
        RolePermission.objects.filter(role=role("Owner"), permission=int(Permissions.Group_Delete)).delete()
        api = self.api(self.global_owner)
        refused = api.post(LIST, {"name": "r2 Escalate", "permissions": perms(2202, 2207)}, format="json")
        self.assertEqual(refused.status_code, 403, refused.content)
        self.assertIn("2207", refused.json()["detail"])
        self.assertFalse(Role.objects.filter(name="r2 Escalate").exists())
        mine = api.post(LIST, {"name": "r2 Mine", "permissions": perms(2202)}, format="json")
        self.assertEqual(mine.status_code, 201)
        self.assertEqual(api.patch(detail(mine.json()["id"]), {"permissions": perms(2202, 2207)}, format="json")
                         .status_code, 403)
        self.assertEqual(pairs_of(Role.objects.get(name="r2 Mine")), {(2202, 1)})
        holder_role = self.make_role("r2 With Delete", 2202, 2207)
        self.assertEqual(api.post(reverse("roles-clone", args=(holder_role.pk,))).status_code, 403)
        # A superuser is exempt.
        self.assertEqual(self.api(self.admin).post(LIST, {"name": "r2 Escalate", "permissions": perms(2202, 2207)},
                                                   format="json").status_code, 201)

    def test_staff_and_global_maintainers_cannot_write_even_a_role_they_hold(self):
        held = self.make_role("r2 Held", 1102)
        Product_Member.objects.create(product=self.a1, user=self.staff, role=held)
        Dojo_Group_Member.objects.create(group=Global_Role.objects.get(role=role("Maintainer")).group,
                                         user=self.staff, role=role("Reader"))
        for user in (self.staff, self.global_group_maintainer):
            api = self.api(user)
            self.assertEqual(api.patch(detail(held.pk), {"permissions": perms(1102, 1107, 1108)}, format="json")
                             .status_code, 403, user)
            self.assertEqual(api.post(LIST, {"name": "r2 Mine", "permissions": perms(1102)}, format="json")
                             .status_code, 403, user)
            self.assertEqual(api.post(reverse("roles-clone", args=(role("Owner").pk,))).status_code, 403, user)
            self.assertEqual(api.delete(detail(held.pk)).status_code, 403, user)
        self.assertEqual(pairs_of(held), {(1102, 1)})


@override_settings(PRO_RBAC_ENABLED=True)
class GlobalTierTest(RolesWorld):

    def setUp(self):
        super().setUp()
        self.owner_copy = services.clone_role(self.admin, role("Owner"))
        self.holder = Dojo_User.objects.create(username="r2-owner-copy")
        Global_Role.objects.create(user=self.holder, role=self.owner_copy)

    def test_a_custom_role_never_ranks_as_owner(self):
        self.assertEqual(pairs_of(self.owner_copy), pairs_of(role("Owner")))
        self.assertEqual(tiers.tier_of(self.owner_copy.name, pairs_of(self.owner_copy), is_system=False), "Maintainer")
        self.assertFalse(oss_authorization.user_is_superuser_or_global_owner(self.holder))
        self.assertFalse(services.can_manage_roles(self.holder))
        # They hold every Owner permission globally, yet may not hand out the Owner role.
        self.assertFalse(services.may_grant(self.holder, role("Owner")))
        self.assertTrue(services.may_grant(self.holder, role("Maintainer")))
        self.assertEqual(self.api(self.holder).post(LIST, {"name": "r2 x", "permissions": perms(1102)},
                                                    format="json").status_code, 403)
        row = self.api(self.holder).get(detail(self.owner_copy.pk)).json()
        self.assertEqual((row["is_owner"], row["is_owner_tier"]), (False, False))
        # Even with the is_owner column forced on (the API never sets it), a custom role does not rank as Owner.
        Role.objects.filter(pk=self.owner_copy.pk).update(is_owner=True)
        self.assertFalse(oss_authorization.user_is_superuser_or_global_owner(self.holder))
        self.assertTrue(oss_authorization.user_is_superuser_or_global_owner(self.global_owner))
        # Configuration permissions do not follow the tier.
        self.assertFalse(oss_authorization.user_has_configuration_permission(self.holder, "dojo.change_system_settings"))

    def test_tiers_of_custom_roles(self):
        reader_copy = services.clone_role(self.admin, role("Reader"))
        partial = self.make_role("r2 Partial", 1102, 1107)
        self.assertEqual(tiers.tier_of(reader_copy.name, pairs_of(reader_copy), is_system=False), "Reader")
        self.assertIsNone(tiers.tier_of(partial.name, pairs_of(partial), is_system=False))
        self.assertEqual(tiers.tier_of("Owner", pairs_of(role("Owner")), is_system=True), "Owner")

    def test_switch_back_maps_global_roles_by_tier(self):
        reader_holder = Dojo_User.objects.create(username="r2-reader-copy")
        Global_Role.objects.create(user=reader_holder, role=services.clone_role(self.admin, role("Reader")))
        switch_back(apply_global_roles=True)
        for user in (self.holder, reader_holder, self.global_owner):
            user.refresh_from_db()
        self.assertEqual((self.holder.is_superuser, self.holder.is_staff), (False, True))
        self.assertEqual((reader_holder.is_superuser, reader_holder.is_staff), (False, False))
        self.assertTrue(self.global_owner.is_superuser)


@override_settings(PRO_RBAC_ENABLED=True)
class RoleHistoryTest(RolesWorld):

    def test_history_records_who_changed_what(self):
        api = self.api(self.admin)
        created = api.post(LIST, {"name": "r2 Hist", "description": "first", "permissions": perms(1402)},
                           format="json").json()
        self.assertEqual(api.patch(detail(created["id"]), {"name": "r2 Hist 2", "description": "second",
                                                           "permissions": perms(1402, 1406)},
                                   format="json").status_code, 200)
        response = self.api(self.outsider).get(reverse("roles-history", args=(created["id"],)))
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["count"], 2)
        update, create = body["results"]
        self.assertEqual((update["action"], update["name"], update["description"]), ("update", "r2 Hist 2", "second"))
        self.assertEqual(update["added"], [{"permission": 1406, "scope": 1}])
        self.assertEqual(update["removed"], [])
        self.assertEqual(update["user"], {"id": self.admin.pk, "username": self.admin.username})
        self.assertEqual((create["action"], create["name"], create["description"]), ("create", "r2 Hist", "first"))
        self.assertEqual(create["added"], [{"permission": 1402, "scope": 1}])
        self.assertEqual(create["user"]["id"], self.admin.pk)
        api.patch(detail(created["id"]), {"permissions": perms(1402)}, format="json")
        latest = self.api(self.outsider).get(reverse("roles-history", args=(created["id"],))).json()["results"][0]
        self.assertEqual(latest["removed"], [{"permission": 1406, "scope": 1}])


@override_settings(PRO_RBAC_ENABLED=True)
class RoleCacheTest(RolesWorld):

    def setUp(self):
        super().setUp()
        request = RequestFactory().get("/")
        request.cache = RequestCache()
        crum.set_current_request(request)
        self.addCleanup(crum.set_current_request, None)
        self.user = Dojo_User.objects.create(username="r2-cached")
        self.custom = self.make_role("r2 Cached", 1102)
        Product_Member.objects.create(product=self.a1, user=self.user, role=self.custom)

    def can_edit(self):
        return oss_authorization.user_has_permission(self.user, self.a1, Permissions.Product_Edit)

    def test_a_role_edit_is_seen_by_the_next_check_in_the_same_request(self):
        self.assertFalse(self.can_edit())
        services.update_role(self.admin, self.custom, permissions=perms(1102, 1107))
        self.assertTrue(self.can_edit())
        services.update_role(self.admin, self.custom, permissions=perms(1102))
        self.assertFalse(self.can_edit())

    def test_a_reassign_is_seen_by_the_next_check_in_the_same_request(self):
        editor = self.make_role("r2 Editor", 1102, 1107)
        Product_Member.objects.filter(user=self.user).update(role=editor)
        self.assertTrue(self.can_edit())
        services.delete_role(self.admin, editor, reassign_to=role("Reader"))
        self.assertFalse(self.can_edit())


@override_settings(PRO_RBAC_ENABLED=True)
class RolesPageTest(RolesWorld):

    def test_page_lists_roles_and_shows_writes_to_managers_only(self):
        self.make_role("r2 Page Custom", 1402)
        self.client.force_login(self.outsider)
        page = self.client.get(reverse("pro_roles"))
        self.assertEqual(page.status_code, 200)
        html = page.content.decode()
        for name in ("Reader", "Owner", "r2 Page Custom"):
            self.assertIn(name, html)
        self.assertIn("16 Permissions", html)
        self.assertNotIn("data-pro-role-new", html)
        self.assertNotIn("data-pro-role-edit", html)
        self.assertNotIn('id="pro-role-editor"', html)
        self.client.force_login(self.global_owner)
        html = self.client.get(reverse("pro_roles")).content.decode()
        self.assertIn("data-pro-role-new", html)
        custom = Role.objects.get(name="r2 Page Custom")
        self.assertIn(f'data-pro-role-edit="{custom.pk}"', html)
        self.assertNotIn(f'data-pro-role-edit="{role("Reader").pk}"', html)
        self.assertIn(f'data-pro-role-clone="{role("Reader").pk}"', html)
        found = self.client.get(reverse("pro_roles"), {"q": "page custom"}).content.decode()
        self.assertIn("r2 Page Custom", found)
        self.assertNotIn(">Maintainer<", found)

    def test_json_endpoints(self):
        self.client.force_login(self.outsider)
        data = self.client.get(reverse("pro_roles_data")).json()
        self.assertFalse(data["can_manage"])
        self.assertEqual({row["name"] for row in data["results"]}, set(builtins.BUILTIN_ROLES))
        self.assertEqual(self.client.get(reverse("pro_roles_catalog")).json(), catalog.catalog())

    def test_nav_shows_roles_while_rbac_is_on(self):
        self.assertIn("users_permissions.roles", nav_keys(self.outsider))


class RolesOffTest(DojoTestCase):

    """RBAC mode off (the default): every Roles page and endpoint is a 404, even for a superuser."""

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="r2-off-admin", is_superuser=True, is_staff=True)
        RbacState.objects.all().delete()

    def test_everything_404s(self):
        reader = Role.objects.get(name="Reader")
        self.client.force_login(self.admin)
        for name in ("pro_roles", "pro_roles_data", "pro_roles_catalog"):
            self.assertEqual(self.client.get(reverse(name)).status_code, 404, name)
        api = APIClient()
        api.force_authenticate(self.admin)
        calls = [
            ("get", LIST), ("post", LIST), ("get", CATALOG), ("get", detail(reader.pk)), ("patch", detail(reader.pk)),
            ("delete", detail(reader.pk)), ("post", reverse("roles-clone", args=(reader.pk,))),
            ("get", reverse("roles-history", args=(reader.pk,))),
        ]
        for method, url in calls:
            self.assertEqual(getattr(api, method)(url, {}, format="json").status_code, 404, (method, url))
        self.assertEqual(Role.objects.count(), len(builtins.BUILTIN_ROLES))

    def test_nav_has_no_roles_item(self):
        self.assertNotIn("users_permissions.roles", nav_keys(self.admin))
