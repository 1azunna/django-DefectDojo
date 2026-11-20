"""
SCIM 2.0 provisioning (P4 4.6, BETA): the settings page and tokens, the bearer-token-only endpoints, the ownership and
linking rules, deactivation, read-only mode, the limits and the Diagnostics records.

Every request goes through the real middleware stack with a CSRF-enforcing test client, as an identity provider would
send it: a bearer token, no cookie (unless a test adds one on purpose).
"""
import json
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import urlencode

from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone
from oauth2_provider.models import AccessToken, Application
from rest_framework.authtoken.models import Token
from social_django.models import UserSocialAuth

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, Product, Product_Type, System_Settings, UserContactInfo
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.identity import providers, service_users
from dojo.pro.identity.models import (
    IdentityProviderConfig,
    LdapIdentity,
    ScimGroup,
    ScimIdentity,
    ScimToken,
    SSOLinkedAccount,
)
from dojo.pro.identity.scim import service
from dojo.pro.rbac import member_services
from dojo.pro.rbac.models import Dojo_Group, Dojo_Group_Member, Product_Group, Role
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, mark_switched_over
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_read_only_mcp import set_read_only_mode

PASSWORD = "correct-horse-battery-staple"
SCIM_JSON = "application/scim+json"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"


def user_body(user_name, *, email=None, given="Pat", family="Doe", active=True, external_id=None, **extra):
    body = {"schemas": [USER_SCHEMA], "userName": user_name, "name": {"givenName": given, "familyName": family},
            "active": active, **extra}
    if email is not None:
        body["emails"] = [{"value": email, "type": "work", "primary": True}]
    if external_id is not None:
        body["externalId"] = external_id
    return body


def patch_body(*operations):
    return {"schemas": [PATCH_SCHEMA], "Operations": list(operations)}


class ScimWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = cls.make_user("scim-admin", is_superuser=True, is_staff=True, email="admin@example.com")
        cls.staff = cls.make_user("scim-staff", is_staff=True, email="staff@example.com")
        cls.reader = cls.make_user("scim-reader", email="rita@example.com")

    @staticmethod
    def make_user(username, **fields):
        user = Dojo_User.objects.create(username=username, **fields)
        user.set_password(PASSWORD)
        user.save()
        UserContactInfo.objects.get_or_create(user=user)
        return user

    def setUp(self):
        super().setUp()
        cache.clear()
        reset_l1_cache()
        self.enterContext(patch("dojo.announcement.os_message.fetch_os_message", return_value=None))
        self.okta_row, self.okta = service.create_token(name="Okta app", provider="okta", acting_user=self.admin)
        self.entra_row, self.entra = service.create_token(name="Entra app", provider="azuread",
                                                          acting_user=self.admin)
        self.enable()

    def enable(self, *, enabled=True):
        service.save_settings(enabled=enabled, user=self.admin)
        reset_l1_cache()

    def scim(self, method, name, *args, body=None, token=None, raw=None, query="", content_type=SCIM_JSON,
             client=None, **extra):
        if token is not False:
            extra.setdefault("HTTP_AUTHORIZATION", f"Bearer {token or self.okta}")
        path = reverse(name, args=args) + (f"?{query}" if query else "")
        data = raw if raw is not None else (json.dumps(body) if body is not None else "")
        reset_l1_cache()
        return (client or Client(enforce_csrf_checks=True)).generic(method, path, data, content_type=content_type,
                                                                    **extra)

    def create(self, user_name, token=None, **fields):
        response = self.scim("POST", "pro_scim_users", body=user_body(user_name, **fields), token=token)
        self.assertEqual(201, response.status_code, response.content)
        return Dojo_User.objects.get(pk=int(response.json()["id"]))

    def assert_scim_error(self, response, status, scim_type=None):
        self.assertEqual(status, response.status_code, response.content)
        self.assertEqual(SCIM_JSON, response["Content-Type"])
        body = response.json()
        self.assertEqual([ERROR_SCHEMA], body["schemas"])
        self.assertEqual(str(status), body["status"])
        if scim_type is not None:
            self.assertEqual(scim_type, body.get("scimType"))
        return body


class ScimSettingsTest(ScimWorld):
    def test_settings_page_superuser_only(self):
        urls = [("GET", reverse("pro_sso_scim_settings")), ("POST", reverse("pro_sso_scim_settings")),
                ("POST", reverse("pro_sso_scim_token_create")),
                ("POST", reverse("pro_sso_scim_token_rotate", args=[self.okta_row.pk])),
                ("POST", reverse("pro_sso_scim_token_revoke", args=[self.okta_row.pk]))]
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            for method, url in urls:
                assert_denied(self, self.client.generic(method, url), f"{user.username} {method} {url}")
        self.assertIsNotNone(ScimToken.objects.get(pk=self.okta_row.pk).lookup)
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_sso_scim_settings"))
        self.assertEqual(200, page.status_code)
        for text in ("SCIM Settings", "Beta", "Enable SCIM Provisioning", "Tenant URL", "SCIM Tokens",
                     "Generate Token", "Okta app", "Entra app", "http://testserver/scim/v2/"):
            self.assertContains(page, text)
        self.assertNotContains(page, self.okta)
        self.assertNotContains(page, self.okta_row.token_hash)

    def test_token_stored_hashed_shown_once_and_last_used_updated(self):
        self.client.force_login(self.admin)
        created = self.client.post(reverse("pro_sso_scim_token_create"), {"name": "Keycloak", "provider": "keycloak"})
        self.assertEqual(200, created.status_code)
        row = ScimToken.objects.get(name="Keycloak")
        token = created.context["new_token"]
        self.assertContains(created, token)
        self.assertTrue(token.startswith(f"ddscim_{row.lookup}_"))
        self.assertEqual(service.token_hash(token), row.token_hash)
        self.assertNotIn(token.split("_", 2)[2], json.dumps(list(ScimToken.objects.values()), default=str))
        self.assertNotContains(self.client.get(reverse("pro_sso_scim_settings")), token)
        self.assertIsNone(row.last_used_at)
        self.assertEqual(200, self.scim("GET", "pro_scim_users", token=token).status_code)
        row.refresh_from_db()
        self.assertIsNotNone(row.last_used_at)
        # pghistory: the audit trail never holds the hash
        self.assertFalse(any(row.token_hash in json.dumps(event, default=str)
                             for event in ScimToken.pgh_event_model.objects.values()))

    def test_rotate_and_revoke(self):
        self.client.force_login(self.admin)
        rotated = self.client.post(reverse("pro_sso_scim_token_rotate", args=[self.okta_row.pk]))
        new_token = rotated.context["new_token"]
        self.assertNotEqual(self.okta, new_token)
        self.assert_scim_error(self.scim("GET", "pro_scim_users"), 401)
        self.assertEqual(200, self.scim("GET", "pro_scim_users", token=new_token).status_code)
        self.client.post(reverse("pro_sso_scim_token_revoke", args=[self.okta_row.pk]))
        self.assert_scim_error(self.scim("GET", "pro_scim_users", token=new_token), 401)
        row = ScimToken.objects.get(pk=self.okta_row.pk)
        self.assertEqual((None, ""), (row.lookup, row.token_hash))
        self.assertIsNotNone(row.revoked_at)

    def test_enable_switch_and_gallery(self):
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_sso_scim_settings"), {})
        reset_l1_cache()
        self.assertFalse(service.enabled())
        self.assert_scim_error(self.scim("GET", "pro_scim_users"), 404)
        self.assert_scim_error(self.scim("GET", "pro_scim_service_provider_config"), 404)
        self.client.post(reverse("pro_sso_scim_settings"), {"enabled": "on"})
        reset_l1_cache()
        self.assertTrue(service.enabled())
        state = providers.get_provider("scim")
        self.assertEqual((True, True, True), (state.installed, state.configured, state.enabled))
        page = self.client.get(reverse("pro_authorization_providers")).content.decode()
        self.assertIn(f'href="{reverse("pro_sso_scim_settings")}"', page)
        # Provisioning never signs anyone in: no login button, no Validate Config
        self.assertNotIn("scim", [p.key for p in providers.enabled_sso_providers()])
        self.assertEqual(404, self.client.post(reverse("pro_sso_validate", args=["scim"])).status_code)


class ScimAuthenticationTest(ScimWorld):
    def test_disabled_answers_404_even_with_a_valid_token(self):
        self.enable(enabled=False)
        for name, args in (("pro_scim_users", ()), ("pro_scim_service_provider_config", ()),
                           ("pro_scim_groups", ())):
            self.assert_scim_error(self.scim("GET", name, *args), 404)

    def test_revoked_token_401(self):
        service.revoke_token(self.okta_row, acting_user=self.admin)
        body = self.assert_scim_error(self.scim("GET", "pro_scim_users"), 401)
        self.assertNotIn(self.okta, json.dumps(body))
        self.assertEqual('Bearer realm="SCIM"', self.scim("GET", "pro_scim_users")["WWW-Authenticate"])

    def test_session_cookie_alone_is_401(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        self.assert_scim_error(self.scim("GET", "pro_scim_users", token=False, client=client), 401)
        self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body("via-session"), token=False,
                                         client=client), 401)
        self.assertFalse(Dojo_User.objects.filter(username="via-session").exists())

    def test_api_token_basic_and_other_schemes_refused(self):
        api_token = Token.objects.create(user=self.admin)
        wrong_secret = self.okta[:-1] + ("A" if self.okta[-1] != "A" else "B")  # well-formed: the real lookup
        for header in (f"Bearer {wrong_secret}", f"Token {api_token.key}", f"Bearer {api_token.key}", "Basic c2NpbS1hZG1pbjpjb3JyZWN0",
                       f"Token {self.okta}", f"Bearer {self.okta}x", "Bearer", ""):
            with self.subTest(header=header):
                self.assert_scim_error(self.scim("GET", "pro_scim_users", HTTP_AUTHORIZATION=header), 401)

    def test_token_request_not_redirected_to_login(self):
        response = self.scim("POST", "pro_scim_users", body=user_body("no-redirect", email="nr@example.com"))
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(SCIM_JSON, response["Content-Type"])
        self.assertEqual(response.json()["meta"]["location"], response["Location"])
        # No trailing slash and a trailing slash are both served; unknown paths are SCIM 404s, not HTML
        self.assertEqual(200, Client().get("/scim/v2/Users/", HTTP_AUTHORIZATION=f"Bearer {self.okta}").status_code)
        self.assert_scim_error(Client().get("/scim/v2/Nope", HTTP_AUTHORIZATION=f"Bearer {self.okta}"), 404)
        self.assert_scim_error(Client().get("/scim/v2/Users"), 401)

    def test_rejected_call_recorded(self):
        self.scim("GET", "pro_scim_users", HTTP_AUTHORIZATION=f"Bearer {self.okta}x", REMOTE_ADDR="198.51.100.7")
        events = list(DiagnosticEvent.objects.filter(source="scim", operation="authenticate"))
        self.assertEqual([("failed", "198.51.100.7")], [(e.status, e.remote_ip) for e in events])
        event = events[0]
        self.assertNotIn(self.okta, json.dumps([event.summary, event.detail]))

    @override_settings(PRO_SCIM_FAILURE_RATE="3/m")
    def test_failed_tokens_rate_limited_per_address(self):
        for _ in range(3):
            self.assert_scim_error(self.scim("GET", "pro_scim_users", token="ddscim_wrong"), 401)  # noqa: S106 -- test values
        self.assert_scim_error(self.scim("GET", "pro_scim_users"), 429)  # the valid token too, from that address
        self.assertEqual(200, self.scim("GET", "pro_scim_users", REMOTE_ADDR="192.0.2.9").status_code)

    @override_settings(PRO_SCIM_RATE_PER_TOKEN="2/m", PRO_SCIM_RATE_PER_ADDRESS="5/m")  # noqa: S106 -- test values
    def test_rate_limits_per_token_and_per_address(self):
        self.assertEqual(200, self.scim("GET", "pro_scim_users").status_code)
        self.assertEqual(200, self.scim("GET", "pro_scim_users").status_code)
        limited = self.scim("GET", "pro_scim_users")
        self.assert_scim_error(limited, 429)
        self.assertEqual("60", limited["Retry-After"])
        self.assertEqual(200, self.scim("GET", "pro_scim_users", token=self.entra).status_code)  # its own budget
        self.assertEqual(200, self.scim("GET", "pro_scim_users", token=self.entra).status_code)
        self.assert_scim_error(self.scim("GET", "pro_scim_users", token=self.entra), 429)  # the address's sixth
        # The token's budget follows it to another address; another token from there has its own
        self.assert_scim_error(self.scim("GET", "pro_scim_users", token=self.entra, REMOTE_ADDR="192.0.2.10"), 429)
        _row, fresh = service.create_token(name="Fresh", provider="okta", acting_user=self.admin)
        self.assertEqual(200, self.scim("GET", "pro_scim_users", token=fresh, REMOTE_ADDR="192.0.2.10").status_code)

    def test_csrf_not_required(self):
        # The test client enforces CSRF; a bearer-token write with no CSRF cookie or header is accepted
        self.assertEqual(201, self.scim("POST", "pro_scim_users", body=user_body("csrf-free")).status_code)


class ScimUsersTest(ScimWorld):
    def test_create_user_from_scim(self):
        response = self.scim("POST", "pro_scim_users", body=user_body(
            "pat.doe@example.com", email="pat@example.com", external_id="00u1", nickName="ignored"))
        self.assertEqual(201, response.status_code, response.content)
        body = response.json()
        user = Dojo_User.objects.get(pk=int(body["id"]))
        self.assertEqual(("pat.doe@example.com", "Pat", "Doe", "pat@example.com", True),
                         (user.username, user.first_name, user.last_name, user.email, user.is_active))
        self.assertEqual(("okta", "00u1"), (user.pro_scim_identity.provider, user.pro_scim_identity.external_id))
        self.assertEqual(("pat.doe@example.com", "00u1", True, [{"value": "pat@example.com", "type": "work",
                                                                  "primary": True}]),
                         (body["userName"], body["externalId"], body["active"], body["emails"]))
        self.assertEqual(f"http://testserver/scim/v2/Users/{user.pk}", body["meta"]["location"])
        self.assertFalse(SSOLinkedAccount.objects.filter(user=user).exists())  # SSO can still link it by email
        fetched = self.scim("GET", "pro_scim_user", str(user.pk))
        self.assertEqual(body["userName"], fetched.json()["userName"])

    def test_never_sets_password_staff_or_superuser(self):
        response = self.scim("POST", "pro_scim_users", body=user_body(
            "sneaky", password="P@ssw0rd-123", is_superuser=True, is_staff=True, groups=[{"value": "1"}],  # noqa: S106 -- test values
            roles=[{"value": "admin"}], **{"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {}}))
        self.assertEqual(201, response.status_code, response.content)
        user = Dojo_User.objects.get(username="sneaky")
        self.assertFalse(user.has_usable_password())
        self.assertFalse(user.check_password("P@ssw0rd-123"))
        self.assertEqual((False, False, 0, 0), (user.is_superuser, user.is_staff, user.groups.count(),
                                                user.user_permissions.count()))
        self.scim("PUT", "pro_scim_user", str(user.pk), body=user_body("sneaky", password="x", is_staff=True))  # noqa: S106 -- test values
        self.scim("PATCH", "pro_scim_user", str(user.pk), body=patch_body(
            {"op": "replace", "path": "password", "value": "P@ssw0rd-123"},
            {"op": "replace", "value": {"is_superuser": True, "is_staff": True, "password": "P@ssw0rd-123"}}))
        user.refresh_from_db()
        self.assertEqual((False, False, False), (user.is_superuser, user.is_staff, user.has_usable_password()))

    def test_invalid_username_rejected(self):
        for user_name in ("bad name", "semi;colon", "", "x" * 151, None, 42):
            with self.subTest(user_name=user_name):
                body = self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body(user_name)), 400,
                                              "invalidValue")
                self.assertIn("userName", body["detail"])
                self.assertIn("letters, digits and @ . + - _", body["detail"])
        body = self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body("ok", email="not-an-email")),
                                      400, "invalidValue")
        self.assertIn("emails", body["detail"])
        self.assertFalse(Dojo_User.objects.filter(username="ok").exists())

    def test_update_user_fields(self):
        user = self.create("upd", email="upd@example.com", external_id="e1")
        put = self.scim("PUT", "pro_scim_user", str(user.pk), body=user_body(
            "upd2", email="new@example.com", given="New", family="Name", external_id="e2"))
        self.assertEqual(200, put.status_code, put.content)
        user.refresh_from_db()
        self.assertEqual(("upd2", "New", "Name", "new@example.com", "e2"), (
            user.username, user.first_name, user.last_name, user.email, user.pro_scim_identity.external_id))
        patched = self.scim("PATCH", "pro_scim_user", str(user.pk), body=patch_body(
            {"op": "replace", "path": "name.givenName", "value": "Patched"},
            {"op": "Replace", "path": 'emails[type eq "work"].value', "value": "p@example.com"},
            {"op": "remove", "path": "name.familyName"},
            {"op": "add", "value": {"userName": "upd3", "displayName": "ignored"}}))
        self.assertEqual(200, patched.status_code, patched.content)
        user.refresh_from_db()
        self.assertEqual(("upd3", "Patched", "", "p@example.com"),
                         (user.username, user.first_name, user.last_name, user.email))
        self.assert_scim_error(self.scim("PATCH", "pro_scim_user", str(user.pk), body=patch_body(
            {"op": "remove", "path": "userName"})), 400, "mutability")
        self.assert_scim_error(self.scim("PATCH", "pro_scim_user", str(user.pk), body={"Operations": []}), 400,
                               "invalidSyntax")

    def test_username_and_external_id_unique(self):
        self.create("first", external_id="dup")
        self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body("second", external_id="dup")), 409,
                               "uniqueness")
        self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body("FIRST")), 409, "uniqueness")
        # A username collision with an account SCIM does not own is the same refusal, and leaves it untouched
        self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body("scim-admin")), 409, "uniqueness")
        self.admin.refresh_from_db()
        self.assertEqual(("scim-admin", "", True), (self.admin.username, self.admin.first_name, self.admin.is_superuser))
        # The same externalId under another provider is that provider's own
        self.assertEqual(201, self.scim("POST", "pro_scim_users", body=user_body("third", external_id="dup"),
                                        token=self.entra).status_code)

    def test_patch_active_false_then_true(self):
        user = self.create("toggle", email="toggle@example.com")
        Token.objects.create(user=user)
        response = self.scim("PATCH", "pro_scim_user", str(user.pk), body=patch_body(
            {"op": "replace", "path": "active", "value": False}))
        self.assertEqual(200, response.status_code, response.content)
        self.assertFalse(response.json()["active"])
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        self.assertFalse(Token.objects.filter(user=user).exists())
        # Entra ID's form: no path, the value as a string
        response = self.scim("PATCH", "pro_scim_user", str(user.pk), body=patch_body(
            {"op": "Replace", "value": {"active": "True"}}))
        self.assertEqual(200, response.status_code, response.content)
        self.assertTrue(response.json()["active"])
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assert_scim_error(self.scim("PATCH", "pro_scim_user", str(user.pk), body=patch_body(
            {"op": "replace", "path": "active", "value": "maybe"})), 400, "invalidValue")

    def test_deactivate_keeps_user_and_revokes_api_token(self):
        user = self.create("leaver", email="leaver@example.com")
        Token.objects.create(user=user)
        application = Application.objects.create(name="mcp", client_type="public",
                                                 authorization_grant_type="authorization-code")
        AccessToken.objects.create(user=user, application=application, token="oauth-access-1",  # noqa: S106 -- test values
                                   expires=timezone.now() + timedelta(hours=1))
        session_client = Client()
        session_client.force_login(user)
        other_client = Client()
        other_client.force_login(self.reader)
        self.assertEqual(2, Session.objects.count())
        with self.captureOnCommitCallbacks(execute=True):
            response = self.scim("DELETE", "pro_scim_user", str(user.pk))
        self.assertEqual(204, response.status_code)
        self.assertEqual(b"", response.content)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        self.assertFalse(Token.objects.filter(user=user).exists())
        self.assertFalse(AccessToken.objects.filter(user=user).exists())
        self.assertEqual(1, Session.objects.count())  # the reader's session is kept
        self.assertTrue(Dojo_User.objects.filter(pk=user.pk).exists())
        self.assertEqual(False, self.scim("GET", "pro_scim_user", str(user.pk)).json()["active"])

    def test_filter_eq_subset_only(self):
        alpha = self.create("alpha", external_id="ext-a")
        self.create("beta", external_id="ext-b")
        self.create("gamma", token=self.entra, external_id="ext-g")  # another provider's
        for expression, expected in (('userName eq "ALPHA"', [alpha.pk]), ('externalId eq "ext-a"', [alpha.pk]),
                                     (f'id eq "{alpha.pk}"', [alpha.pk]), ('userName eq "nobody"', []),
                                     ('externalId eq "EXT-A"', []), ('userName eq "gamma"', []),
                                     ('externalId eq "ext-g"', [])):
            with self.subTest(expression=expression):
                response = self.scim("GET", "pro_scim_users", query=urlencode({"filter": expression}))
                self.assertEqual(200, response.status_code, response.content)
                self.assertEqual(expected, [int(r["id"]) for r in response.json()["Resources"]])
                self.assertEqual(len(expected), response.json()["totalResults"])
        for expression in ('userName co "a"', 'emails eq "x"', 'userName eq "a" and active eq true', "garbage",
                           'displayName eq "a"'):
            with self.subTest(expression=expression):
                self.assert_scim_error(self.scim("GET", "pro_scim_users", query=urlencode({"filter": expression})), 400,
                                       "invalidFilter")

    def test_paging_has_a_hard_maximum(self):
        users = Dojo_User.objects.bulk_create([Dojo_User(username=f"page{index:03}") for index in range(205)])
        ScimIdentity.objects.bulk_create([ScimIdentity(user=user, provider="okta") for user in users])
        response = self.scim("GET", "pro_scim_users", query="startIndex=2&count=2").json()
        self.assertEqual((205, 2, 2), (response["totalResults"], response["startIndex"], response["itemsPerPage"]))
        self.assertEqual(["page001", "page002"], [r["userName"] for r in response["Resources"]])
        self.assertEqual(0, self.scim("GET", "pro_scim_users", query="count=0").json()["itemsPerPage"])
        response = self.scim("GET", "pro_scim_users", query="count=100000").json()
        self.assertEqual((205, 200), (response["totalResults"], response["itemsPerPage"]))
        self.assert_scim_error(self.scim("GET", "pro_scim_users", query="count=abc"), 400, "invalidValue")


class ScimOwnershipTest(ScimWorld):
    def test_other_providers_and_local_users_are_hidden(self):
        mine = self.create("mine")
        theirs = self.create("theirs", token=self.entra)
        listed = [r["userName"] for r in self.scim("GET", "pro_scim_users").json()["Resources"]]
        self.assertEqual(["mine"], listed)
        for target in (theirs, self.reader, self.admin, self.staff):
            for method, body in (("GET", None), ("PUT", user_body("taken")), ("DELETE", None),
                                 ("PATCH", patch_body({"op": "replace", "path": "active", "value": False}))):
                with self.subTest(user=target.username, method=method):
                    body_404 = self.assert_scim_error(self.scim(method, "pro_scim_user", str(target.pk), body=body),
                                                      404)
                    self.assertEqual("Resource not found.", body_404["detail"])
        for target in (theirs, self.reader, self.admin, self.staff):
            target.refresh_from_db()
            self.assertTrue(target.is_active)
        self.assert_scim_error(self.scim("GET", "pro_scim_user", "999999"), 404)
        self.assert_scim_error(self.scim("GET", "pro_scim_user", "abc"), 404)
        self.assertEqual(200, self.scim("GET", "pro_scim_user", str(mine.pk)).status_code)

    def test_superuser_staff_and_service_users_never_touched(self):
        # Even an account SCIM provisioned is out of reach once it is made staff or superuser
        promoted = self.create("promoted")
        Dojo_User.objects.filter(pk=promoted.pk).update(is_staff=True)
        crowned = self.create("crowned")
        Dojo_User.objects.filter(pk=crowned.pk).update(is_superuser=True)
        service_user, _token = service_users.create(label="CI", username="svc-ci", acting_user=self.admin)
        ScimIdentity.objects.create(user=service_user.user, provider="okta")
        for target in (promoted, crowned, service_user.user):
            with self.subTest(user=target.username):
                self.assert_scim_error(self.scim("DELETE", "pro_scim_user", str(target.pk)), 404)
                target.refresh_from_db()
                self.assertTrue(target.is_active)
        self.assertEqual([], self.scim("GET", "pro_scim_users").json()["Resources"])

    def test_user_linked_to_another_provider_is_hidden(self):
        user = self.create("hopper")
        # bulk_create sends no post_save, so no SSOLinkedAccount marker: the association alone must hide the account
        UserSocialAuth.objects.bulk_create([UserSocialAuth(user=user, provider="google-oauth2", uid="g-1")])
        self.assertFalse(SSOLinkedAccount.objects.filter(user=user).exists())
        self.assert_scim_error(self.scim("GET", "pro_scim_user", str(user.pk)), 404)
        marked = self.create("marked")
        SSOLinkedAccount.objects.create(user=marked, provider="saml")  # an association since deleted
        self.assert_scim_error(self.scim("GET", "pro_scim_user", str(marked.pk)), 404)
        linked_here = self.create("okta-linked")
        UserSocialAuth.objects.create(user=linked_here, provider="okta-oauth2", uid="o-1")
        self.assertEqual(200, self.scim("GET", "pro_scim_user", str(linked_here.pk)).status_code)

    def test_link_by_email_follows_the_sso_rule(self):
        # A never-linked, active, unprivileged local account is taken over by its email, keeping its password
        response = self.scim("POST", "pro_scim_users", body=user_body("rita.r", email="RITA@example.com"))
        self.assertEqual(201, response.status_code, response.content)
        self.assertEqual(self.reader.pk, int(response.json()["id"]))
        self.reader.refresh_from_db()
        self.assertEqual("rita.r", self.reader.username)
        self.assertTrue(self.reader.check_password(PASSWORD))
        # Refused: superuser or staff, inactive, linked to another provider, several accounts with the email
        lou = self.make_user("lou", email="lou@example.com")
        LdapIdentity.objects.create(user=lou, identity_key="k" * 64, server="ldap", entry_id="e")
        sleepy = self.make_user("sleepy", email="sleepy@example.com", is_active=False)
        self.make_user("twin1", email="twin@example.com")
        self.make_user("twin2", email="twin@example.com")
        for user_name, email in (("a1", "admin@example.com"), ("a2", "staff@example.com"),
                                 ("a3", "lou@example.com"), ("a4", "sleepy@example.com"), ("a5", "twin@example.com")):
            with self.subTest(email=email):
                self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body(user_name, email=email)),
                                       409, "uniqueness")
        self.assertFalse(ScimIdentity.objects.filter(user__in=[self.admin, self.staff, lou, sleepy]).exists())
        # A username alone never links: the same username, another email, is a collision
        self.make_user("local-only", email="local@example.com")
        self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body("local-only",
                                                                                  email="else@example.com")),
                               409, "uniqueness")
        self.assertFalse(ScimIdentity.objects.filter(user__username="local-only").exists())


class ScimProtocolTest(ScimWorld):
    def test_read_only_mode_refuses_writes_and_serves_reads(self):
        user = self.create("ro")
        set_read_only_mode(enabled=True)
        try:
            for method, name, args, body in (
                    ("POST", "pro_scim_users", (), user_body("ro2")),
                    ("PUT", "pro_scim_user", (str(user.pk),), user_body("ro3")),
                    ("PATCH", "pro_scim_user", (str(user.pk),),
                     patch_body({"op": "replace", "path": "active", "value": False})),
                    ("DELETE", "pro_scim_user", (str(user.pk),), None)):
                with self.subTest(method=method):
                    response = self.scim(method, name, *args, body=body)
                    self.assert_scim_error(response, 503)
                    self.assertEqual("60", response["Retry-After"])
            self.assertEqual(200, self.scim("GET", "pro_scim_user", str(user.pk)).status_code)
            self.assertEqual(200, self.scim("GET", "pro_scim_users").status_code)
        finally:
            set_read_only_mode(enabled=False)
        user.refresh_from_db()
        self.assertEqual(("ro", True), (user.username, user.is_active))
        self.assertFalse(Dojo_User.objects.filter(username="ro2").exists())
        self.assertTrue(System_Settings.objects.get(no_cache=True).read_only_mode is False)

    def test_body_limits_and_bad_json(self):
        big = json.dumps(user_body("big", title="x" * (64 * 1024)))
        self.assert_scim_error(self.scim("POST", "pro_scim_users", raw=big), 413)
        self.assert_scim_error(self.scim("POST", "pro_scim_users", raw="{not json"), 400, "invalidSyntax")
        self.assert_scim_error(self.scim("POST", "pro_scim_users", raw="[1, 2]"), 400, "invalidSyntax")
        self.assert_scim_error(self.scim("POST", "pro_scim_users", raw='{"userName": NaN}'), 400, "invalidSyntax")
        deep = {"userName": "deep"}
        cursor = deep
        for _ in range(20):
            cursor["x"] = {}
            cursor = cursor["x"]
        self.assert_scim_error(self.scim("POST", "pro_scim_users", body=deep), 400, "invalidSyntax")
        self.assert_scim_error(self.scim("POST", "pro_scim_users", body=user_body("form"),
                                         content_type="application/x-www-form-urlencoded"), 415)
        self.assertFalse(Dojo_User.objects.filter(username__in=["big", "deep", "form"]).exists())

    def test_groups_unsupported_and_discovery(self):
        config = self.scim("GET", "pro_scim_service_provider_config")
        self.assertEqual((200, SCIM_JSON), (config.status_code, config["Content-Type"]))
        body = config.json()
        self.assertEqual((True, False, True, 200), (body["patch"]["supported"], body["bulk"]["supported"],
                                                    body["filter"]["supported"], body["filter"]["maxResults"]))
        self.assertEqual("oauthbearertoken", body["authenticationSchemes"][0]["type"])
        types = self.scim("GET", "pro_scim_resource_types").json()
        self.assertEqual(["User"], [r["name"] for r in types["Resources"]])
        self.assert_scim_error(self.scim("GET", "pro_scim_resource_type", "Group"), 404)
        self.assertEqual(USER_SCHEMA, self.scim("GET", "pro_scim_resource_type", "User").json()["schema"])
        schemas = self.scim("GET", "pro_scim_schemas").json()
        self.assertEqual([USER_SCHEMA], [r["id"] for r in schemas["Resources"]])
        self.assertEqual(200, self.scim("GET", "pro_scim_schema", USER_SCHEMA).status_code)
        for method in ("GET", "POST", "PATCH"):
            body = self.assert_scim_error(Client().generic(method, "/scim/v2/Groups/1", "{}", content_type=SCIM_JSON,
                                                           HTTP_AUTHORIZATION=f"Bearer {self.okta}"), 501)
            self.assertIn("RBAC", body["detail"])
        self.assert_scim_error(self.scim("GET", "pro_scim_groups"), 501)
        self.assert_scim_error(self.scim("POST", "pro_scim_service_provider_config", body={}), 405)

    def test_writes_audited_without_pii(self):
        user = self.create("audited.user", email="audited@example.com", external_id="ext-pii")
        self.scim("PATCH", "pro_scim_user", str(user.pk), body=patch_body(
            {"op": "replace", "path": "active", "value": False}))
        self.scim("POST", "pro_scim_users", body=user_body("audited.user"))  # refused: username taken
        events = list(DiagnosticEvent.objects.filter(source="scim").order_by("id"))
        self.assertEqual([("create_user", "success"), ("patch_user", "success"), ("create_user", "failed")],
                         [(e.operation, e.status) for e in events])
        self.assertEqual(user.pk, events[0].detail["user_id"])
        self.assertEqual(self.okta_row.pk, events[0].config_id)
        dumped = json.dumps([[e.summary, e.detail, e.object_label, e.detail_message] for e in events])
        for pii in ("audited.user", "audited@example.com", "ext-pii", "Pat", "Doe"):
            self.assertNotIn(pii, dumped)

    def test_settings_row_is_the_scim_switch(self):
        self.assertTrue(IdentityProviderConfig.objects.get(key="scim").enabled)
        IdentityProviderConfig.objects.filter(key="scim").update(enabled=False)
        reset_l1_cache()
        from dojo.caching import invalidate_dojo_settings_cache  # noqa: PLC0415 -- the queryset update sends no signal

        invalidate_dojo_settings_cache(providers.ROWS_CACHE_KEY)
        self.assert_scim_error(self.scim("GET", "pro_scim_users"), 404)


GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"


def group_body(name, *member_ids, external_id=None):
    body = {"schemas": [GROUP_SCHEMA], "displayName": name, "members": [{"value": str(pk)} for pk in member_ids]}
    if external_id is not None:
        body["externalId"] = external_id
    return body


@override_settings(PRO_RBAC_ENABLED=True)
class ScimGroupsTest(RbacShadowMixin, ScimWorld):

    """
    SCIM Groups in RBAC mode (R4): a token's provider manages only the groups it created, lists only its own users as
    members, gives new members the Reader role, keeps roles changed in DefectDojo, removes members added by hand when
    it sets the member list, never removes a last Owner and never deletes a user. Membership changes go through
    member_services with the token's creator as the actor of record.
    """

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        mark_switched_over()

    def setUp(self):
        super().setUp()
        self.alice = self.create("alice", email="alice@example.com")
        self.bob = self.create("bob", email="bob@example.com")
        self.hand_group = member_services.create_group(self.admin, name="Hand made")

    def create_group(self, name, *members, token=None, **kwargs):
        response = self.scim("POST", "pro_scim_groups", body=group_body(name, *[m.pk for m in members], **kwargs),
                             token=token)
        self.assertEqual(201, response.status_code, response.content)
        return Dojo_Group.objects.get(pk=int(response.json()["id"])), response.json()

    def roles_of(self, group):
        return {row.user.username: row.role.name for row in Dojo_Group_Member.objects.filter(group=group)
                .select_related("user", "role")}

    def test_groups_endpoint_manages_only_scim_groups(self):
        group, body = self.create_group("Engineering", self.alice, external_id="okta-eng")
        self.assertEqual(("Engineering", "okta-eng", [str(self.alice.pk)]),
                         (body["displayName"], body["externalId"], [m["value"] for m in body["members"]]))
        self.assertTrue(ScimGroup.objects.filter(group=group, provider="okta").exists())
        listed = self.scim("GET", "pro_scim_groups").json()
        self.assertEqual([str(group.pk)], [r["id"] for r in listed["Resources"]])
        hand = str(self.hand_group.pk)
        for method, body in (("GET", None), ("PUT", group_body("Renamed")), ("DELETE", None),
                             ("PATCH", patch_body({"op": "add", "path": "members", "value": [{"value": "1"}]}))):
            with self.subTest(method):
                self.assert_scim_error(self.scim(method, "pro_scim_group", hand, body=body), 404)
        self.hand_group.refresh_from_db()
        self.assertEqual("Hand made", self.hand_group.name)
        # Another provider's token sees nothing of okta's groups
        self.assertEqual([], self.scim("GET", "pro_scim_groups", token=self.entra).json()["Resources"])
        self.assert_scim_error(self.scim("GET", "pro_scim_group", str(group.pk), token=self.entra), 404)
        self.assert_scim_error(self.scim("DELETE", "pro_scim_group", str(group.pk), token=self.entra), 404)
        self.assertTrue(Dojo_Group.objects.filter(pk=group.pk).exists())
        # Filters
        found = self.scim("GET", "pro_scim_groups", query=urlencode({"filter": 'displayName eq "Engineering"'}))
        self.assertEqual([str(group.pk)], [r["id"] for r in found.json()["Resources"]])
        self.assert_scim_error(self.scim("GET", "pro_scim_groups", query=urlencode(
            {"filter": 'displayName co "Eng"'})), 400, "invalidFilter")

    def test_members_get_reader_roles_kept_and_hand_added_removed(self):
        group, _body = self.create_group("Engineering", self.alice)
        self.assertEqual({"alice": "Reader"}, self.roles_of(group))
        # In DefectDojo: Alice becomes a Maintainer, and a local user is added by hand
        member_services.change_membership_role(self.admin, Dojo_Group_Member.objects.get(group=group,
                                                                                          user=self.alice),
                                               Role.objects.get(name="Maintainer"))
        member_services.add_membership(self.admin, Dojo_Group_Member, group, self.reader,
                                       Role.objects.get(name="Reader"))
        # The hand-added local user is not this provider's: never listed
        members = self.scim("GET", "pro_scim_group", str(group.pk)).json()["members"]
        self.assertEqual([str(self.alice.pk)], [m["value"] for m in members])
        # PATCH add keeps everyone; PUT sets the list: the hand-added member goes, Alice keeps her role
        self.scim("PATCH", "pro_scim_group", str(group.pk), body=patch_body(
            {"op": "add", "path": "members", "value": [{"value": str(self.bob.pk)}]}))
        self.assertEqual({"alice": "Maintainer", "bob": "Reader", "scim-reader": "Reader"}, self.roles_of(group))
        response = self.scim("PUT", "pro_scim_group", str(group.pk),
                             body=group_body("Engineering", self.alice.pk, self.bob.pk))
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({"alice": "Maintainer", "bob": "Reader"}, self.roles_of(group))
        # PATCH remove by filter, and rename
        self.scim("PATCH", "pro_scim_group", str(group.pk), body=patch_body(
            {"op": "remove", "path": f'members[value eq "{self.bob.pk}"]'},
            {"op": "replace", "path": "displayName", "value": "Platform"}))
        group.refresh_from_db()
        self.assertEqual(("Platform", {"alice": "Maintainer"}), (group.name, self.roles_of(group)))

    def test_never_owner_and_last_owner_kept(self):
        group, _body = self.create_group("Engineering", self.alice, self.bob)
        self.assertNotIn("Owner", self.roles_of(group).values())
        # An administrator makes Alice the group's only Owner; SCIM empties the group
        Dojo_Group_Member.objects.filter(group=group, user=self.alice).update(role=Role.objects.get(name="Owner"))
        response = self.scim("PUT", "pro_scim_group", str(group.pk), body=group_body("Engineering"))
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual({"alice": "Owner"}, self.roles_of(group))

    def test_members_must_be_this_providers_users(self):
        entra_user = self.create("eve", token=self.entra, email="eve@example.com")
        for member in (self.reader, entra_user, self.admin):
            with self.subTest(member.username):
                self.assert_scim_error(self.scim("POST", "pro_scim_groups", body=group_body("X", member.pk)), 400,
                                       "invalidValue")
        self.assertFalse(ScimGroup.objects.exists())
        self.assert_scim_error(self.scim("POST", "pro_scim_groups", body=group_body("Hand made")), 409, "uniqueness")

    def test_delete_keeps_users_and_the_last_owner_grant(self):
        group, _body = self.create_group("Engineering", self.alice)
        self.assertEqual(204, self.scim("DELETE", "pro_scim_group", str(group.pk)).status_code)
        self.assertFalse(Dojo_Group.objects.filter(pk=group.pk).exists())
        self.assertTrue(Dojo_User.objects.filter(pk=self.alice.pk, is_active=True).exists())
        # A group holding an asset's only Owner grant is not deleted
        group, _body = self.create_group("Owners", self.alice)
        product_type = Product_Type.objects.create(name="r4 scim org")
        product = Product.objects.create(name="r4 scim asset", prod_type=product_type, description="x")
        Product_Group.objects.create(product=product, group=group, role=Role.objects.get(name="Owner"))
        self.assert_scim_error(self.scim("DELETE", "pro_scim_group", str(group.pk)), 400)
        self.assertTrue(Dojo_Group.objects.filter(pk=group.pk).exists())

    def test_token_creator_must_still_be_a_superuser(self):
        Dojo_User.objects.filter(pk=self.admin.pk).update(is_superuser=False)
        self.assert_scim_error(self.scim("POST", "pro_scim_groups", body=group_body("X", self.alice.pk)), 403)
        self.assertFalse(ScimGroup.objects.exists())

    def test_discovery_advertises_groups(self):
        types = self.scim("GET", "pro_scim_resource_types").json()
        self.assertEqual(["User", "Group"], [r["name"] for r in types["Resources"]])
        self.assertEqual(GROUP_SCHEMA, self.scim("GET", "pro_scim_resource_type", "Group").json()["schema"])
        schemas = self.scim("GET", "pro_scim_schemas").json()
        self.assertEqual([USER_SCHEMA, GROUP_SCHEMA], [r["id"] for r in schemas["Resources"]])
        self.assertEqual(200, self.scim("GET", "pro_scim_schema", GROUP_SCHEMA).status_code)
        self.assertEqual(405, self.scim("POST", "pro_scim_group", "1", body={}).status_code)
