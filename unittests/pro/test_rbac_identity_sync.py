"""
RBAC R4: sign-in providers' group mapping and the default group of new users (``dojo.pro.rbac.identity_sync``;
identity.md "SSO core", "SAML 2.0 provider", "LDAP provider", build plan §5 R4).

With RBAC mode on and a provider's Enable Group Mapping ticked, each sign-in makes the user a member of the mapped
groups the provider reports, through ``member_services`` with the superuser who saved the mapping as the actor of
record: only listed groups, never the Owner role, never while the group holds grants that superuser did not approve or
once they are no longer an active superuser; and it removes only memberships it created itself, never a last Owner.
The default group of new users joins a user created by any path under the same rules. With RBAC mode off all of it is
inert and the pages show it unavailable, as before R4.
"""
from types import SimpleNamespace

import pghistory.models
from django.apps import apps
from django.contrib.auth.models import AnonymousUser
from django.contrib.sessions.middleware import SessionMiddleware
from django.db import transaction
from django.test import Client, RequestFactory, override_settings
from django.urls import reverse

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User
from dojo.pro.governance.models import LoginSettings
from dojo.pro.identity import providers
from dojo.pro.identity.models import IdentityProviderConfig
from dojo.pro.identity.scim import service as scim_service
from dojo.pro.identity.sso import pipeline, saml_views
from dojo.pro.rbac import identity_sync, member_services
from dojo.pro.rbac.models import (
    DefaultGroupSettings,
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    GroupMapping,
    Product_Group,
    SyncedMembership,
)
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld, mark_switched_over, role
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_identity_ldap import READER_DN, LdapWorld
from unittests.pro.test_identity_sso import SSOWorld


def member_role(group, user):
    row = Dojo_Group_Member.objects.filter(group=group, user=user).select_related("role").first()
    return row.role.name if row is not None else None


def refresh_rows():
    reset_l1_cache()
    from dojo.caching import invalidate_dojo_settings_cache  # noqa: PLC0415 -- the test reads rows it just wrote

    invalidate_dojo_settings_cache(providers.ROWS_CACHE_KEY)


class SyncWorld(RbacShadowMixin, RbacWorld):

    """RbacWorld (prefix r4), three groups D (devs), O (ops) and X (not mapped), each with its own Owner."""

    @classmethod
    def build_sync_world(cls):
        cls.build_world("r4")
        cls.group_owner = Dojo_User.objects.create(username="r4-group-owner")
        cls.devs, cls.ops, cls.unmapped = (Dojo_Group.objects.create(name=f"r4 {name}") for name in
                                           ("devs", "ops", "unmapped"))
        for group in (cls.devs, cls.ops, cls.unmapped):
            Dojo_Group_Member.objects.create(group=group, user=cls.group_owner, role=role("Owner"))
        cls.alice = Dojo_User.objects.create(username="r4-alice", email="alice@example.com")

    def map_groups(self, provider="oidc", *, claim="groups", remove_stale=True, filter_regex="", rows=None,
                   actor=None):
        rows = rows if rows is not None else [("devs", self.devs.pk, role("Reader").pk),
                                              ("ops", self.ops.pk, role("Writer").pk)]
        identity_sync.save_group_mapping(actor or self.admin, provider, enabled=True, claim=claim,
                                         filter_regex=filter_regex, remove_stale=remove_stale, rows=rows)
        refresh_rows()

    def sync(self, groups, provider="oidc", user=None):
        refresh_rows()
        return identity_sync.sync_groups(provider, user or self.alice, identity_sync.reported_groups(groups))


@override_settings(PRO_RBAC_ENABLED=True)
class GroupSyncTest(SyncWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_sync_world()

    def test_sync_adds_only_mapped_groups_with_the_mapped_role(self):
        self.map_groups()
        result = self.sync(["devs", "ops", "r4 unmapped", "admins"])
        self.assertEqual(sorted([self.devs.pk, self.ops.pk]), sorted(result["added"]))
        self.assertEqual(("Reader", "Writer", None), (member_role(self.devs, self.alice),
                                                      member_role(self.ops, self.alice),
                                                      member_role(self.unmapped, self.alice)))
        self.assertEqual({self.devs.pk, self.ops.pk},
                         set(SyncedMembership.objects.filter(provider="oidc", user=self.alice)
                             .values_list("group_id", flat=True)))
        # Audited: the membership's history event carries the sync and the superuser who configured it
        event = apps.get_model("pro_rbac", "Dojo_Group_MemberEvent").objects.filter(
            group_id=self.devs.pk, user_id=self.alice.pk, pgh_label="insert").latest("pgh_id")
        context = pghistory.models.Context.objects.get(pk=event.pgh_context_id).metadata
        self.assertEqual(("oidc", self.admin.pk, "add_membership"),
                         (context.get("identity_sync"), context.get("user"), context.get("rbac_action")))
        # A second sign-in changes nothing
        self.assertEqual({"added": [], "removed": [], "skipped": []}, self.sync(["devs", "ops"]))

    def test_owner_role_is_never_given(self):
        with self.assertRaisesMessage(identity_sync.IdentitySyncError, "Owner role is never given"):
            self.map_groups(rows=[("devs", self.devs.pk, role("Owner").pk)])
        self.assertFalse(GroupMapping.objects.exists())
        # A row that holds the Owner role anyway (written past the service) is skipped
        self.map_groups(rows=[("devs", self.devs.pk, role("Reader").pk)])
        GroupMapping.objects.filter(provider="oidc").update(role=role("Owner"))
        self.assertEqual([self.devs.pk], self.sync(["devs"])["skipped"])
        self.assertIsNone(member_role(self.devs, self.alice))

    def test_group_given_more_access_after_approval_adds_nobody(self):
        self.map_groups()
        # After the mapping was approved, the devs group gets a global Owner role and the ops group an asset grant
        Global_Role.objects.create(group=self.devs, role=role("Owner"))
        Product_Group.objects.create(product=self.a1, group=self.ops, role=role("Maintainer"))
        result = self.sync(["devs", "ops"])
        self.assertEqual(sorted([self.devs.pk, self.ops.pk]), sorted(result["skipped"]))
        self.assertEqual((None, None), (member_role(self.devs, self.alice), member_role(self.ops, self.alice)))
        # A superuser who saves the mapping again approves what the groups hold now
        self.map_groups()
        self.assertEqual(sorted([self.devs.pk, self.ops.pk]), sorted(self.sync(["devs", "ops"])["added"]))

    def test_mapping_is_inert_once_its_superuser_is_not_one(self):
        self.map_groups()
        # No longer a superuser, though still a global Owner who could add members by hand: the mapping is inert
        Dojo_User.objects.filter(pk=self.admin.pk).update(is_superuser=False, is_staff=False)
        Global_Role.objects.create(user=self.admin, role=role("Owner"))
        self.assertEqual(sorted([self.devs.pk, self.ops.pk]), sorted(self.sync(["devs", "ops"])["skipped"]))
        self.assertFalse(Dojo_Group_Member.objects.filter(user=self.alice).exists())

    def test_removes_only_memberships_it_created(self):
        self.map_groups()
        self.sync(["devs"])
        # Alice was added to ops by hand; the sync never created that membership
        member_services.add_membership(self.admin, Dojo_Group_Member, self.ops, self.alice, role("Reader"))
        # Reported in ops while already a member: the membership stays the hand-added one
        self.assertEqual({"added": [], "removed": [], "skipped": []}, self.sync(["devs", "ops"]))
        # A sign-in without a group claim leaves everything as it is
        self.assertEqual({"added": [], "removed": [], "skipped": []}, self.sync(None))
        result = self.sync([])
        self.assertEqual([self.devs.pk], result["removed"])
        self.assertEqual((None, "Reader"), (member_role(self.devs, self.alice), member_role(self.ops, self.alice)))
        self.assertFalse(SyncedMembership.objects.filter(user=self.alice).exists())
        # Remove Stale Group Memberships off: a sync never removes
        self.map_groups(remove_stale=False)
        self.sync(["devs"])
        self.assertEqual([], self.sync([])["removed"])
        self.assertEqual("Reader", member_role(self.devs, self.alice))

    def test_a_role_changed_by_hand_is_kept(self):
        self.map_groups()
        self.sync(["devs"])
        member_services.change_membership_role(self.admin, Dojo_Group_Member.objects.get(group=self.devs,
                                                                                          user=self.alice),
                                               role("Maintainer"))
        self.sync(["devs"])
        self.assertEqual("Maintainer", member_role(self.devs, self.alice))

    def test_last_owner_is_never_removed(self):
        self.map_groups()
        self.sync(["devs"])
        # An administrator makes Alice the only Owner of devs since
        Dojo_Group_Member.objects.filter(group=self.devs, user=self.alice).update(role=role("Owner"))
        Dojo_Group_Member.objects.filter(group=self.devs, user=self.group_owner).delete()
        result = self.sync([])
        self.assertEqual(([], [self.devs.pk]), (result["removed"], result["skipped"]))
        self.assertEqual("Owner", member_role(self.devs, self.alice))
        self.assertTrue(SyncedMembership.objects.filter(group=self.devs, user=self.alice).exists())

    def test_limiter_regex_and_provider_scope(self):
        self.map_groups(filter_regex="^dev")
        self.assertEqual([self.devs.pk], self.sync(["devs", "ops"])["added"])
        # Another provider's mapping never applies to this one, and vice versa
        self.assertEqual({"added": [], "removed": [], "skipped": []}, self.sync(["devs", "ops"], provider="okta"))

    def test_save_rules(self):
        for kwargs, message in (({"rows": [("", self.devs.pk, role("Reader").pk)]}, "needs the identity provider"),
                                ({"rows": [("x", 0, role("Reader").pk)]}, "Choose a group"),
                                ({"filter_regex": "("}, "Not a valid regular expression"),
                                ({"claim": ""}, "Name where the provider sends"),
                                ({"rows": [("x", self.devs.pk, role("Reader").pk)] * 2}, "twice")):
            with self.subTest(message), self.assertRaisesMessage(identity_sync.IdentitySyncError, message):
                self.map_groups(**kwargs)
        with self.assertRaisesMessage(identity_sync.IdentitySyncError, "Only a superuser"):
            self.map_groups(actor=self.staff)
        with self.assertRaisesMessage(identity_sync.IdentitySyncError, "has no group mapping"):
            self.map_groups(provider="scim")


@override_settings(PRO_RBAC_ENABLED=True)
class ProviderSignInSyncTest(RbacShadowMixin, SSOWorld):

    """An OIDC sign-in through the real social-core pipeline applies the group claim of the validated ID token."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        mark_switched_over()
        cls.devs = Dojo_Group.objects.create(name="r4 sso devs")

    def test_oidc_sign_in_syncs_the_group_claim(self):
        self.configure_oidc()
        identity_sync.save_group_mapping(self.admin, "oidc", enabled=True, claim="roles", filter_regex="",
                                         remove_stale=True, rows=[("devs", self.devs.pk, role("Reader").pk)])
        refresh_rows()
        self.claims.update({"sub": "reader-sub", "roles": ["devs", "other"]})
        self.assertEqual(302, self.sign_in().status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual("Reader", member_role(self.devs, self.reader))
        # The next sign-in without the group removes the membership it created
        self.client.logout()
        self.claims["roles"] = ["other"]
        self.assertEqual(302, self.sign_in().status_code)
        self.assertIsNone(member_role(self.devs, self.reader))


@override_settings(PRO_RBAC_ENABLED=True)
class LdapSignInSyncTest(RbacShadowMixin, LdapWorld):

    """An LDAP sign-in searches the Group Search Base as the service account and syncs the groups listing the user."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        mark_switched_over()
        cls.devs = Dojo_Group.objects.create(name="r4 ldap devs")
        cls.ops = Dojo_Group.objects.create(name="r4 ldap ops")

    def test_ldap_sign_in_syncs_directory_groups(self):
        self.configure()
        groups_base = "ou=groups,dc=example,dc=com"
        self.directory.add(f"cn=devs,{groups_base}", "-", objectClass="groupOfNames", cn="devs", member=READER_DN)
        self.directory.add(f"cn=ops,{groups_base}", "-", objectClass="groupOfNames", cn="ops",
                           member="uid=someone-else,dc=example,dc=com")
        identity_sync.save_group_mapping(self.admin, "ldap", enabled=True, claim=groups_base, filter_regex="",
                                         remove_stale=True, group_type="groupOfNames",
                                         rows=[("devs", self.devs.pk, role("Writer").pk),
                                               ("ops", self.ops.pk, role("Reader").pk)])
        refresh_rows()
        response = self.login()
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual(("Writer", None), (member_role(self.devs, self.reader), member_role(self.ops, self.reader)))
        group_search = next(s for s in self.directory.searches if s["base"] == groups_base)
        self.assertIn("(member=", group_search["filter"])
        self.assertEqual(["cn"], group_search["attrlist"])


@override_settings(PRO_RBAC_ENABLED=True)
class SamlSignInSyncTest(SyncWorld, DojoTestCase):

    """A SAML sign-in (the validated assertion's facts) syncs the values of the Group Attribute Name."""

    @classmethod
    def setUpTestData(cls):
        cls.build_sync_world()

    def test_saml_sign_in_syncs_the_group_attribute(self):
        IdentityProviderConfig.objects.create(key="saml", enabled=True, claim_mapping=[
            {"claim": "mail", "field": "email"}], settings={"entity_id": "https://sp.example.com"})
        self.map_groups(provider="saml", claim="memberOf")
        request = RequestFactory().post(reverse("pro_saml_acs"))
        SessionMiddleware(lambda _request: None).process_request(request)
        request.user = AnonymousUser()
        facts = {"issuer": "https://idp.example.com", "name_id": "alice-nid", "name_id_format": "persistent",
                 "attributes": {"mail": ["alice@example.com"], "memberOf": ["ops", "unknown"]},
                 "assertion_id": "a1", "request_id": "r1", "came_from": "/"}
        with transaction.atomic():
            saml_views._sign_in(request, facts)
        self.assertEqual((None, "Writer"), (member_role(self.devs, self.alice), member_role(self.ops, self.alice)))


@override_settings(PRO_RBAC_ENABLED=True)
class DefaultGroupTest(SyncWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_sync_world()

    def set_default(self, group=None, role_name="Reader", pattern="", actor=None):
        identity_sync.save_default_group(actor or self.admin, group_id=(group or self.devs).pk,
                                         role_id=role(role_name).pk if role_name else "", email_pattern=pattern)

    def test_local_user_joins_the_default_group(self):
        self.set_default(pattern=r".*@example\.com")
        matching = Dojo_User.objects.create(username="r4-new-1", email="new@example.com")
        other = Dojo_User.objects.create(username="r4-new-2", email="new@example.org")
        prefix = Dojo_User.objects.create(username="r4-new-3", email="new@example.com.evil.org")
        self.assertEqual(("Reader", None, None), (member_role(self.devs, matching), member_role(self.devs, other),
                                                  member_role(self.devs, prefix)))
        # Saving an existing user again adds nothing
        other.email = "new@example.com"
        other.save()
        self.assertIsNone(member_role(self.devs, other))

    def test_scim_created_user_joins_the_default_group(self):
        self.set_default(role_name="Writer")
        IdentityProviderConfig.objects.update_or_create(key="scim", defaults={"enabled": True})
        token, _secret = scim_service.create_token(name="r4", provider="okta", acting_user=self.admin)
        user = scim_service.create_user(token, scim_service.UserValues(user_name="r4.scim", email="s@example.com"))
        self.assertEqual("Writer", member_role(self.devs, user))

    def test_sso_created_user_joins_the_default_group(self):
        self.set_default()
        backend = SimpleNamespace(name="oidc", pro_key="oidc")
        LoginSettings.objects.update_or_create(pk=1, defaults={"session_age": 1209600, "create_user": True})
        reset_l1_cache()
        created = pipeline.pro_create_user(None, {"username": "r4.sso", "email": "sso@example.com"}, backend)
        self.assertEqual("Reader", member_role(self.devs, created["user"]))

    def test_never_owner_and_only_while_approved(self):
        with self.assertRaisesMessage(identity_sync.IdentitySyncError, "Owner role is never given"):
            self.set_default(role_name="Owner")
        with self.assertRaisesMessage(identity_sync.IdentitySyncError, "or neither"):
            self.set_default(role_name="")
        self.set_default()
        # Written past the service: the Owner role is still never given
        DefaultGroupSettings.objects.update(role=role("Owner"))
        self.assertIsNone(member_role(self.devs, Dojo_User.objects.create(username="r4-o1")))
        self.set_default()
        Global_Role.objects.create(group=self.devs, role=role("Maintainer"))
        self.assertIsNone(member_role(self.devs, Dojo_User.objects.create(username="r4-o2")))
        self.set_default()  # approved again
        self.assertEqual("Reader", member_role(self.devs, Dojo_User.objects.create(username="r4-o3")))
        Dojo_User.objects.filter(pk=self.admin.pk).update(is_superuser=False, is_staff=False)
        Global_Role.objects.create(user=self.admin, role=role("Owner"))
        self.assertIsNone(member_role(self.devs, Dojo_User.objects.create(username="r4-o4")))


@override_settings(PRO_RBAC_ENABLED=True)
class IdentitySyncPagesTest(SyncWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_sync_world()

    def test_group_mapping_card_and_route_superuser_only(self):
        url = reverse("pro_sso_group_mapping", args=["oidc"])
        data = {"group_mapping_enabled": "on", "group_claim": "groups", "remove_stale_groups": "on",
                "idp_group": ["devs"], "group": [str(self.devs.pk)], "role": [str(role("Reader").pk)]}
        for user in (self.staff, self.global_owner, self.direct["Owner"]):
            self.client.force_login(user)
            assert_denied(self, self.client.post(url, data), user.username)
        self.assertFalse(GroupMapping.objects.exists())
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        self.assertEqual(403, client.post(url, data).status_code)  # no CSRF token
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(url).status_code)
        response = self.client.post(url, data)
        self.assertEqual(302, response.status_code)
        row = GroupMapping.objects.get()
        self.assertEqual(("devs", self.devs.pk, "Reader", self.admin.pk),
                         (row.idp_group, row.group_id, row.role.name, row.configured_by_id))
        refresh_rows()
        page = self.client.get(reverse("pro_sso_oidc_settings"))
        self.assertContains(page, 'id="pro-group-mapping"')
        self.assertContains(page, 'value="devs"')
        self.assertNotContains(page, f'<option value="{role("Owner").pk}"')
        self.assertEqual(404, self.client.post(reverse("pro_sso_group_mapping", args=["scim"]), data).status_code)

    def test_default_group_card_superuser_only(self):
        url = reverse("pro_group_default")
        data = {"group": str(self.devs.pk), "role": str(role("Reader").pk), "email_pattern": ""}
        self.client.force_login(self.staff)
        self.assertNotContains(self.client.get(reverse("pro_groups")), 'id="pro-default-group"')
        assert_denied(self, self.client.post(url, data), "staff")
        self.assertFalse(DefaultGroupSettings.objects.exists())
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("pro_groups")), 'id="pro-default-group"')
        self.assertEqual(302, self.client.post(url, data).status_code)
        self.assertEqual((self.devs.pk, self.admin.pk), DefaultGroupSettings.objects.values_list(
            "group_id", "configured_by_id").get())


class IdentitySyncOffTest(RbacWorld, DojoTestCase):

    """RBAC mode off (no shadow, no setting): every R4 identity path is inert and the pages are as before."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("r4off")
        cls.devs = Dojo_Group.objects.create(name="r4off devs")
        GroupMapping.objects.create(provider="oidc", idp_group="devs", group=cls.devs, role=role("Reader"),
                                    configured_by=cls.admin, approved_grants=identity_sync.group_grants(cls.devs))
        IdentityProviderConfig.objects.create(key="oidc", group_mapping_enabled=True, group_claim="groups")
        DefaultGroupSettings.objects.create(pk=1, group=cls.devs, role=role("Reader"), configured_by=cls.admin,
                                            approved_grants=identity_sync.group_grants(cls.devs))

    def test_everything_is_inert(self):
        refresh_rows()
        user = Dojo_User.objects.create(username="r4off-new", email="n@example.com")
        self.assertIsNone(member_role(self.devs, user))
        backend = SimpleNamespace(name="oidc", pro_key="oidc", id_token={"groups": ["devs"]})
        pipeline.pro_sync_groups(backend, user=user, response={})
        self.assertEqual({"added": [], "removed": [], "skipped": []},
                         identity_sync.sync_groups("oidc", user, {"devs"}))
        self.assertIsNone(member_role(self.devs, user))
        with self.assertRaisesMessage(identity_sync.IdentitySyncError, "legacy authorization"):
            identity_sync.save_group_mapping(self.admin, "oidc", enabled=True, claim="g", filter_regex="",
                                             remove_stale=False, rows=[])
        self.client.force_login(self.admin)
        self.assertEqual(404, self.client.post(reverse("pro_sso_group_mapping", args=["oidc"])).status_code)
        self.assertEqual(404, self.client.post(reverse("pro_group_default")).status_code)
        page = self.client.get(reverse("pro_sso_oidc_settings"))
        self.assertNotContains(page, 'id="pro-group-mapping"')
        self.assertContains(page, "Groups grant no access while this instance runs legacy authorization.")
