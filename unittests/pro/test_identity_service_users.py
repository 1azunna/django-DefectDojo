"""
Service Users (P4 4.1, owner answer Q6): the ddsu_ token and its authentication class, every interactive path that
refuses a service user, and the superuser-only pages and API.
"""
import base64
import hashlib
import logging
import re
from datetime import timedelta

from django.apps import apps
from django.contrib.auth.hashers import make_password
from django.contrib.auth.tokens import default_token_generator
from django.core import mail
from django.core.cache import cache
from django.db import connection
from django.test import Client, override_settings
from django.test.client import RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from drf_spectacular.drainage import GENERATOR_STATS
from drf_spectacular.settings import spectacular_settings
from rest_framework.authtoken.models import Token
from rest_framework.exceptions import AuthenticationFailed
from social_django.models import UserSocialAuth

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, Finding, System_Settings
from dojo.pro.connectors.mcp import McpTokenAuthentication
from dojo.pro.connectors.models import McpServiceSettings
from dojo.pro.governance.models import LoginSettings
from dojo.pro.identity import service_users
from dojo.pro.identity.models import ServiceUser
from dojo.pro.identity.signals import ServiceUserRefused
from dojo.user.authentication import ExpiringTokenAuthentication
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

PASSWORD = "correct-horse-battery-staple"
PROFILE = "/api/v2/user_profile/"
API = "/api/v2/service_users/"
TOKEN_RE = re.compile(r"^ddsu_[A-Za-z0-9]{12}_[A-Za-z0-9_-]{43}$")
TOKEN_IN_PAGE = re.compile(r"ddsu_[A-Za-z0-9]{12}_[A-Za-z0-9_-]{43}")
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)


def secret_of(token):
    return token.split("_", 2)[2]


@override_settings(RATE_LIMITER_BLOCK=False, RATE_LIMITER_RATE="100/m")
class ServiceUserWorld(ProWorldMixin, DojoTestCase):

    """ProWorldMixin (a superuser, staff, a reader of asset A only, an outsider) and one service user."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        System_Settings.objects.update(read_only_mode=False)
        cache.clear()
        reset_l1_cache()
        self.su, self.token = service_users.create(label="CI Pipeline", username="svc-ci-pipeline",
                                                   acting_user=self.admin, description="Imports the nightly scan")

    def tearDown(self):
        cache.clear()
        super().tearDown()

    @staticmethod
    def api(path, token, method="get", address="10.0.0.1", **kwargs):
        return getattr(Client(), method)(path, HTTP_AUTHORIZATION=f"Token {token}", REMOTE_ADDR=address, **kwargs)

    def give_usable_password(self):
        """What no form or API can do (keep_service_user_rules): only a raw UPDATE skips the pre_save rules."""
        Dojo_User.objects.filter(pk=self.su.user_id).update(password=make_password(PASSWORD))


class ServiceUserTokenTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ServiceUserWorld):
    def test_token_is_hashed_shown_once_and_high_entropy(self):
        self.assertRegex(self.token, TOKEN_RE)
        row = ServiceUser.objects.get(pk=self.su.pk)
        self.assertEqual(hashlib.sha256(self.token.encode()).hexdigest(), row.token_hash)
        self.assertEqual(self.token.split("_")[1], row.lookup)
        values = [str(getattr(row, field.attname)) for field in ServiceUser._meta.fields]
        self.assertEqual([v for v in values if secret_of(self.token) in v], [])
        _other, other_token = service_users.create(label="Scanner", username="svc-scanner", acting_user=self.admin)
        self.assertNotEqual(secret_of(self.token), secret_of(other_token))
        self.client.force_login(self.admin)
        for path in (reverse("pro_service_users"), reverse("pro_service_user", args=(self.su.pk,)), API,
                     f"{API}{self.su.pk}/"):
            body = self.client.get(path).content.decode()
            self.assertIsNone(TOKEN_IN_PAGE.search(body), path)
            self.assertNotIn(secret_of(self.token), body, path)
        self.assertIn(f"ddsu_{row.lookup}", self.client.get(reverse("pro_service_users")).content.decode())

    def test_token_authenticates_as_the_service_user_with_oss_access(self):
        self.asset_a.authorized_users.add(self.su.user)
        response = self.api(PROFILE, self.token)
        self.assertEqual(200, response.status_code)
        self.assertEqual("svc-ci-pipeline", response.json()["user"]["username"])
        products = self.api("/api/v2/products/", self.token)
        self.assertEqual(200, products.status_code)
        self.assertEqual(["Pro Asset A"], [p["name"] for p in products.json()["results"]])
        self.assertEqual(404, self.api(f"/api/v2/products/{self.asset_b.pk}/", self.token).status_code)

    def test_wrong_regenerated_revoked_and_malformed_tokens_are_refused(self):
        lookup = self.token.split("_")[1]
        wrong_secret = f"ddsu_{lookup}_{'A' * 43}"
        unknown = f"ddsu_{'Z' * 12}_{secret_of(self.token)}"
        for token in (wrong_secret, unknown, "ddsu_short", f"{self.token}x", self.token[:-1] + "!"):
            response = self.api(PROFILE, token)
            self.assertEqual((403, {"detail": "Invalid token."}), (response.status_code, response.json()), token)
        new_token = service_users.regenerate(self.su, acting_user=self.admin)
        self.assertEqual(403, self.api(PROFILE, self.token).status_code)
        self.assertEqual(200, self.api(PROFILE, new_token).status_code)
        service_users.revoke(self.su, acting_user=self.admin)
        response = self.api(PROFILE, new_token)
        self.assertEqual((403, {"detail": "Invalid token."}), (response.status_code, response.json()))

    def test_disabled_user_and_expired_token_are_refused(self):
        service_users.set_active(self.su, active=False, acting_user=self.admin)
        response = self.api(PROFILE, self.token)
        self.assertEqual((403, {"detail": "User inactive or deleted."}), (response.status_code, response.json()))
        service_users.set_active(self.su, active=True, acting_user=self.admin)
        self.assertEqual(200, self.api(PROFILE, self.token).status_code)
        # Deactivated through the OSS user (the Users page), not the Service Users page
        user = Dojo_User.objects.get(pk=self.su.user_id)
        user.is_active = False
        user.save()
        self.assertEqual(403, self.api(PROFILE, self.token).status_code)
        Dojo_User.objects.filter(pk=self.su.user_id).update(is_active=True)
        ServiceUser.objects.filter(pk=self.su.pk).update(expires_at=timezone.now() - timedelta(seconds=1))
        response = self.api(PROFILE, self.token)
        self.assertEqual((403, {"detail": "API token has expired."}), (response.status_code, response.json()))

    def test_oss_token_and_service_token_are_not_interchangeable(self):
        # The OSS token class never accepts a service token
        with self.assertRaises(AuthenticationFailed):
            ExpiringTokenAuthentication().authenticate_credentials(self.token)
        # The MCP endpoint's token class (OSS tokens only) refuses it as well
        request = RequestFactory().post("/mcp", HTTP_AUTHORIZATION=f"Bearer {self.token}")
        with self.assertRaises(AuthenticationFailed):
            McpTokenAuthentication().authenticate(request)
        # An OSS token still works, through the OSS class
        oss = Token.objects.create(user=self.reader)
        response = self.api(PROFILE, oss.key)
        self.assertEqual((200, "pro-reader"), (response.status_code, response.json()["user"]["username"]))
        # A service user never gets an OSS token: not from the ORM, not from the users API
        with self.assertRaises(ServiceUserRefused):
            Token.objects.create(user=self.su.user)
        self.client.force_login(self.admin)
        response = self.client.post(f"/api/v2/users/{self.su.user_id}/reset_api_token/")
        self.assertEqual(403, response.status_code)
        self.assertFalse(Token.objects.filter(user_id=self.su.user_id).exists())

    @override_settings(PRO_SERVICE_USER_FAILURE_RATE="3/m")
    def test_failed_tokens_are_rate_limited_per_address(self):
        bad = f"ddsu_{'Z' * 12}_{'A' * 43}"
        for _ in range(3):
            self.assertEqual(403, self.api(PROFILE, bad).status_code)
        self.assertEqual(429, self.api(PROFILE, bad).status_code)
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(429, self.api(PROFILE, self.token).status_code)
        self.assertEqual([q["sql"] for q in queries.captured_queries if "pro_identity_serviceuser" in q["sql"]], [])
        self.assertEqual(200, self.api(PROFILE, self.token, address="10.0.0.2").status_code)

    def test_successful_tokens_are_not_rate_limited(self):
        with override_settings(PRO_SERVICE_USER_FAILURE_RATE="2/m"):
            for _ in range(5):
                self.assertEqual(200, self.api(PROFILE, self.token).status_code)

    def test_last_used_is_throttled_and_skipped_in_read_only_mode(self):
        self.assertEqual(200, self.api(PROFILE, self.token, address="10.1.2.3").status_code)
        self.su.refresh_from_db()
        first = self.su.last_used_at
        self.assertIsNotNone(first)
        self.assertEqual("10.1.2.3", self.su.last_used_ip)
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(200, self.api(PROFILE, self.token).status_code)
        self.assertEqual([q["sql"] for q in queries.captured_queries if WRITES.search(q["sql"])], [])
        ServiceUser.objects.filter(pk=self.su.pk).update(last_used_at=first - timedelta(minutes=2))
        self.api(PROFILE, self.token, address="10.9.9.9")
        self.su.refresh_from_db()
        self.assertEqual("10.9.9.9", self.su.last_used_ip)
        System_Settings.objects.update(read_only_mode=True)
        reset_l1_cache()
        ServiceUser.objects.filter(pk=self.su.pk).update(last_used_at=None, last_used_ip=None)
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(200, self.api(PROFILE, self.token).status_code)
        self.assertEqual([q["sql"] for q in queries.captured_queries if WRITES.search(q["sql"])], [])
        self.su.refresh_from_db()
        self.assertIsNone(self.su.last_used_at)

    def test_token_is_never_logged(self):
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))

        handler = Collect(level=logging.DEBUG)
        loggers = [logging.getLogger(), logging.getLogger("django.request"), logging.getLogger("django.security"),
                   logging.getLogger("dojo"), logging.getLogger("dojo.pro")]
        levels = [lg.level for lg in loggers]
        for lg in loggers:
            lg.addHandler(handler)
            lg.setLevel(logging.DEBUG)
        try:
            su, token = service_users.create(label="Logged", username="svc-logged", acting_user=self.admin)
            self.api(PROFILE, token)
            new_token = service_users.regenerate(su, acting_user=self.admin)
            self.api(PROFILE, token)  # regenerated: refused
            self.api(PROFILE, new_token[:-1] + "!")  # malformed
            service_users.set_active(su, active=False, acting_user=self.admin)
            self.api(PROFILE, new_token)  # disabled
        finally:
            for lg, level in zip(loggers, levels, strict=True):
                lg.removeHandler(handler)
                lg.setLevel(level)
        self.assertTrue(any("regenerated" in r for r in records), records)
        leaked = [r for r in records if any(secret_of(t) in r for t in (token, new_token))]
        self.assertEqual(leaked, [])


class ServiceUserSignInTest(ServiceUserWorld):

    """Every interactive path refuses a service user: no password, and no session even with one."""

    def signed_in_as(self, client=None):
        return (client or self.client).session.get("_auth_user_id")

    def test_account_rules_hold_on_every_save(self):
        user = Dojo_User.objects.get(pk=self.su.user_id)
        self.assertFalse(user.has_usable_password())
        self.assertEqual(("", False, False), (user.email, user.is_staff, user.is_superuser))
        user.set_password(PASSWORD)
        user.email = "svc@example.com"
        user.is_superuser = user.is_staff = True
        user.save()
        user.refresh_from_db()
        self.assertFalse(user.has_usable_password())
        self.assertEqual(("", False, False), (user.email, user.is_staff, user.is_superuser))
        # The users API (superuser) cannot make it a superuser either
        self.client.force_login(self.admin)
        self.client.patch(f"/api/v2/users/{user.pk}/", {"is_superuser": True, "email": "x@example.com"},
                          content_type="application/json")
        user.refresh_from_db()
        self.assertEqual(("", False), (user.email, user.is_superuser))

    def test_login_form_refuses_service_user(self):
        response = self.client.post(reverse("login"), {"username": "svc-ci-pipeline", "password": ""})
        self.assertIsNone(self.signed_in_as())
        self.assertNotEqual(302, response.status_code)
        # Even with a usable password (only a raw UPDATE can give one), the sign-in is refused and leaves no session
        self.give_usable_password()
        response = self.client.post(reverse("login"), {"username": "svc-ci-pipeline", "password": PASSWORD})
        assert_denied(self, response)
        self.assertIsNone(self.signed_in_as())
        self.assertEqual(403, self.client.get(PROFILE).status_code)

    def test_break_glass_login_refuses_service_user(self):
        LoginSettings.objects.create(pk=1, session_age=1209600, classic_auth_enabled=False)
        self.give_usable_password()
        # Break-glass admits active superusers only: a raw UPDATE, so the sign-in reaches login() and its refusal
        Dojo_User.objects.filter(pk=self.su.user_id).update(is_superuser=True, is_staff=True)
        self.client.post(reverse("login") + "?force_login_form",
                         {"username": "svc-ci-pipeline", "password": PASSWORD})
        self.assertIsNone(self.signed_in_as())

    @override_settings(ROOT_URLCONF="unittests.pro.admin_login_urls")
    def test_admin_login_refuses_service_user(self):
        self.give_usable_password()
        Dojo_User.objects.filter(pk=self.su.user_id).update(is_staff=True)  # the admin form also needs staff
        # Signed in first, as in the MFA admin test: LoginRequiredMiddleware sends an anonymous POST to /login instead
        self.client.force_login(self.reader)
        response = self.client.post(reverse("admin:login"), {"username": "svc-ci-pipeline", "password": PASSWORD,
                                                              "next": "/admin/"})
        assert_denied(self, response)
        self.assertIsNone(self.signed_in_as())

    def test_every_session_sign_in_is_refused(self):
        """django.contrib.auth.login is what every sign-in (form, admin, SSO, remote user) ends in."""
        with self.assertRaises(ServiceUserRefused):
            self.client.force_login(self.su.user)
        self.assertIsNone(self.signed_in_as())
        self.client.force_login(self.reader)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())

    def test_password_reset_cannot_give_a_password(self):
        Dojo_User.objects.filter(pk=self.su.user_id).update(email="svc@example.com")
        self.client.post(reverse("password_reset"), {"email": "svc@example.com"})
        self.assertEqual([], mail.outbox)
        user = Dojo_User.objects.get(pk=self.su.user_id)
        uid = urlsafe_base64_encode(force_bytes(user.pk))
        url = reverse("password_reset_confirm", kwargs={"uidb64": uid,
                                                        "token": default_token_generator.make_token(user)})
        set_password_url = self.client.get(url).url
        new_password = "N3w-Password-For-Svc!2026"
        self.client.post(set_password_url, {"new_password1": new_password, "new_password2": new_password})
        user.refresh_from_db()
        self.assertFalse(user.has_usable_password())
        self.client.post(reverse("login"), {"username": "svc-ci-pipeline", "password": new_password})
        self.assertIsNone(self.signed_in_as())

    def test_api_token_auth_and_basic_auth_refuse_service_user(self):
        self.give_usable_password()
        response = self.client.post("/api/v2/api-token-auth/", {"username": "svc-ci-pipeline", "password": PASSWORD})
        self.assertNotEqual(200, response.status_code)
        self.assertFalse(Token.objects.filter(user_id=self.su.user_id).exists())
        credentials = base64.b64encode(f"svc-ci-pipeline:{PASSWORD}".encode()).decode()
        response = Client().get(PROFILE, HTTP_AUTHORIZATION=f"Basic {credentials}")
        self.assertEqual(403, response.status_code)

    def test_sso_never_links_a_service_user(self):
        with self.assertRaises(ServiceUserRefused):
            UserSocialAuth.objects.create(user=self.su.user, provider="oidc", uid="svc-uid")
        self.assertFalse(UserSocialAuth.objects.filter(user_id=self.su.user_id).exists())

    def test_mcp_consent_and_endpoint_refuse_the_service_token(self):
        """The consent page needs a session (none can exist), and the MCP endpoint accepts OSS tokens only."""
        McpServiceSettings.objects.create(enabled=True)
        response = Client().get(reverse("pro_mcp_oauth_authorize"), {"response_type": "code", "client_id": "x"},
                                HTTP_AUTHORIZATION=f"Token {self.token}")
        self.assertEqual(302, response.status_code)
        self.assertTrue(response.url.startswith(reverse("login")), response.url)
        for keyword in ("Token", "Bearer"):
            response = Client().post(reverse("pro_mcp_endpoint"), "{}", content_type="application/json",
                                     HTTP_AUTHORIZATION=f"{keyword} {self.token}")
            self.assertEqual(401, response.status_code, keyword)


class ServiceUserManagementTest(ServiceUserWorld):
    def test_only_superusers_manage_service_users(self):
        pages = [reverse("pro_service_users"), reverse("pro_service_user_add"),
                 reverse("pro_service_user", args=(self.su.pk,)), reverse("pro_service_user_edit", args=(self.su.pk,))]
        posts = [reverse(name, args=(self.su.pk,)) for name in (
            "pro_service_user_regenerate", "pro_service_user_revoke", "pro_service_user_status",
            "pro_service_user_delete")]
        for user in (self.staff, self.reader, self.outsider):
            self.client.force_login(user)
            for path in pages:
                assert_denied(self, self.client.get(path), path)
            for path in posts:
                assert_denied(self, self.client.post(path, {"active": "0"}), path)
            self.assertEqual(403, self.client.get(API).status_code)
            self.assertEqual(403, self.client.post(API, {"label": "x", "username": "svc-x"}).status_code)
            self.assertEqual(403, self.client.post(f"{API}{self.su.pk}/regenerate_token/").status_code)
        self.su.refresh_from_db()
        self.assertTrue(self.su.lookup)
        self.assertEqual(1, ServiceUser.objects.count())
        self.client.force_login(self.admin)
        for path in pages:
            self.assertEqual(200, self.client.get(path).status_code, path)
        self.assertEqual(200, self.client.get(API).status_code)

    def test_pages_create_edit_regenerate_disable_revoke_and_delete(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_service_user_add"), {
            "label": "Nightly Scanner", "username": "svc-nightly", "description": "Trivy", "expires_in_days": "30"})
        self.assertEqual(200, response.status_code)
        self.assertIn("no-store", response["Cache-Control"])
        token = TOKEN_IN_PAGE.search(response.content.decode())[0]
        su = ServiceUser.objects.get(user__username="svc-nightly")
        self.assertEqual(30, su.expires_in_days)
        self.assertAlmostEqual(su.token_issued_at + timedelta(days=30), su.expires_at, delta=timedelta(seconds=1))
        self.assertEqual(200, self.api(PROFILE, token).status_code)
        listing = self.client.get(reverse("pro_service_users"), {"q": "trivy"}).content.decode()
        self.assertIn("Nightly Scanner", listing)
        self.assertNotIn("CI Pipeline", listing)
        response = self.client.post(reverse("pro_service_user_edit", args=(su.pk,)), {
            "label": "Nightly Trivy", "description": "", "expires_in_days": ""})
        self.assertRedirects(response, reverse("pro_service_user", args=(su.pk,)))
        su.refresh_from_db()
        self.assertEqual(("Nightly Trivy", None, None), (su.label, su.expires_in_days, su.expires_at))
        response = self.client.post(reverse("pro_service_user_regenerate", args=(su.pk,)))
        new_token = TOKEN_IN_PAGE.search(response.content.decode())[0]
        self.assertNotEqual(token, new_token)
        self.assertEqual(403, self.api(PROFILE, token).status_code)
        self.assertEqual(200, self.api(PROFILE, new_token).status_code)
        self.client.post(reverse("pro_service_user_status", args=(su.pk,)), {"active": "0"})
        self.assertEqual(403, self.api(PROFILE, new_token).status_code)
        self.assertIn("Disabled", self.client.get(reverse("pro_service_user", args=(su.pk,))).content.decode())
        self.client.post(reverse("pro_service_user_status", args=(su.pk,)), {"active": "1"})
        self.assertEqual(200, self.api(PROFILE, new_token).status_code)
        self.client.post(reverse("pro_service_user_revoke", args=(su.pk,)))
        self.assertEqual(403, self.api(PROFILE, new_token).status_code)
        su.refresh_from_db()
        self.assertEqual((None, ""), (su.lookup, su.token_hash))
        response = self.client.post(reverse("pro_service_user_delete", args=(su.pk,)))
        self.assertRedirects(response, reverse("pro_service_users"))
        self.assertFalse(Dojo_User.objects.filter(username="svc-nightly").exists())

    def test_form_rejects_bad_and_taken_usernames(self):
        self.client.force_login(self.admin)
        for username in ("pro-reader", "svc-", "svc-Upper", "svc-a b", "svc-ci-pipeline", "SVC-CI-PIPELINE"):
            response = self.client.post(reverse("pro_service_user_add"), {
                "label": "X", "username": username, "expires_in_days": "90"})
            self.assertEqual(200, response.status_code, username)
            self.assertIsNone(TOKEN_IN_PAGE.search(response.content.decode()), username)
        self.assertEqual(1, ServiceUser.objects.count())

    def test_api_contract(self):
        self.client.force_login(self.admin)
        response = self.client.post(API, {"label": "Deployer", "username": "svc-deployer", "expires_in_days": 180},
                                    content_type="application/json")
        self.assertEqual(201, response.status_code)
        body = response.json()
        self.assertRegex(body["token"], TOKEN_RE)
        self.assertEqual(("token", None, None, "svc-deployer", "Deployer (svc-deployer)", True, "Active", 180),
                         (body["kind"], body["group"], body["global_role"], body["username"], body["display_name"],
                          body["is_active"], body["status"], body["expires_in_days"]))
        self.assertEqual("_".join(body["token"].split("_")[:2]), body["token_prefix"])
        su_id = body["id"]
        detail = self.client.get(f"{API}{su_id}/").json()
        self.assertNotIn("token", detail)
        self.assertEqual("pro-admin", detail["created_by"])
        response = self.client.patch(f"{API}{su_id}/", {"is_active": False, "label": "Deployer 2",
                                                        "expires_in_days": None}, content_type="application/json")
        self.assertEqual((200, False, "Disabled", None), (response.status_code, response.json()["is_active"],
                                                          response.json()["status"], response.json()["expires_at"]))
        self.assertEqual(403, self.api(PROFILE, body["token"]).status_code)
        self.assertEqual([su_id], [r["id"] for r in self.client.get(API, {"is_active": "false"}).json()["results"]])
        regenerated = self.client.post(f"{API}{su_id}/regenerate_token/").json()
        self.assertNotEqual(body["token"], regenerated["token"])
        self.assertEqual(405, self.client.put(f"{API}{su_id}/", {}, content_type="application/json").status_code)
        for bad in ({"label": "x", "username": "deployer"}, {"label": "x", "username": "svc-deployer"},
                    {"label": "x", "username": "svc-new", "expires_in_days": 45}, {"username": "svc-nolabel"}):
            self.assertEqual(400, self.client.post(API, bad, content_type="application/json").status_code, bad)
        self.assertEqual(204, self.client.delete(f"{API}{su_id}/").status_code)
        self.assertFalse(Dojo_User.objects.filter(username="svc-deployer").exists())

    def test_delete_is_refused_while_records_refer_to_it(self):
        self.asset_a.authorized_users.add(self.su.user)
        finding = self.make_finding(self.test_a)
        Finding.objects.filter(pk=finding.pk).update(reporter=self.su.user)
        self.client.force_login(self.admin)
        response = self.client.delete(f"{API}{self.su.pk}/")
        self.assertEqual(409, response.status_code)
        self.assertIn("Disable it instead", response.json().get("detail", ""))
        self.assertTrue(Finding.objects.filter(pk=finding.pk).exists())
        self.assertTrue(Dojo_User.objects.filter(pk=self.su.user_id).exists())
        finding.delete()
        self.assertEqual(204, self.client.delete(f"{API}{self.su.pk}/").status_code)
        self.assertFalse(Dojo_User.objects.filter(pk=self.su.user_id).exists())
        self.assertFalse(self.asset_a.authorized_users.filter(username="svc-ci-pipeline").exists())

    def test_audit_trail_records_changes_without_the_hash_or_last_used(self):
        events = apps.get_model("pro_identity", "ServiceUserEvent")
        self.assertNotIn("token_hash", {f.name for f in events._meta.fields})
        self.assertEqual(["insert"], list(events.objects.filter(pgh_obj_id=self.su.pk).values_list("pgh_label",
                                                                                                    flat=True)))
        service_users.regenerate(self.su, acting_user=self.admin)
        regenerated = events.objects.filter(pgh_obj_id=self.su.pk, pgh_label="update").get()
        self.assertEqual({"service_user_action": "regenerate_token", "by": "pro-admin"},
                         {k: v for k, v in regenerated.pgh_context.metadata.items() if k in {"service_user_action",
                                                                                              "by"}})
        count = events.objects.filter(pgh_obj_id=self.su.pk).count()
        token = service_users.regenerate(self.su, acting_user=self.admin)
        count += 1
        self.assertEqual(200, self.api(PROFILE, token).status_code)  # writes Last Used
        self.su.refresh_from_db()
        self.assertIsNotNone(self.su.last_used_at)
        self.assertEqual(count, events.objects.filter(pgh_obj_id=self.su.pk).count())

    def test_schema_keeps_one_token_scheme_and_lists_the_routes(self):
        """The service token shares OSS's tokenAuth scheme: no new scheme, no duplicate requirement, no warning."""
        GENERATOR_STATS.reset()
        schema = spectacular_settings.DEFAULT_GENERATOR_CLASS().get_schema(request=None, public=True)
        self.assertEqual([], [str(w) for w in GENERATOR_STATS._warn_cache if "tokenAuth" in str(w)])
        self.assertEqual({"type": "apiKey", "in": "header", "name": "Authorization",
                          "description": 'Token-based authentication with required prefix "Token"'},
                         schema["components"]["securitySchemes"]["tokenAuth"])
        for path in ("/api/v2/findings/", API):
            security = schema["paths"][path]["get"]["security"]
            self.assertEqual(1, sum("tokenAuth" in requirement for requirement in security), path)
        self.assertEqual({"get", "post"}, set(schema["paths"][API]) & {"get", "post", "put", "patch", "delete"})
        self.assertEqual({"get", "patch", "delete"},
                         set(schema["paths"][f"{API}{{id}}/"]) & {"get", "post", "put", "patch", "delete"})
        self.assertIn(f"{API}{{id}}/regenerate_token/", schema["paths"])
