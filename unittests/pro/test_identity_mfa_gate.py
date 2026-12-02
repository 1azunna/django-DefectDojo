"""MFA sign-in gate (#32): the challenge, forced set-up, and no way around them (token, Basic, admin, break-glass, reset)."""
import base64
from unittest.mock import patch
from urllib.parse import quote

from django.conf import settings
from django.contrib.auth.tokens import default_token_generator
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode
from rest_framework.authtoken.models import Token

from dojo.pro.governance.models import LoginSettings
from dojo.pro.identity import mfa
from dojo.pro.identity.constants import CHALLENGE, OK, SESSION_STATE, SETUP
from dojo.pro.identity.models import MFADevice, MFARecoveryCode, MFASettings
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_identity_mfa import CODES, KEY, PASSWORD, MFAWorld, totp_code

TOKEN_URL = "/api/v2/api-token-auth/"
PROFILE_URL = "/api/v2/user_profile/"
MFA_REQUIRED = {"detail": "Multi-factor authentication required."}


class MFAGateTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, MFAWorld):
    def sign_in(self, username, password=PASSWORD, url=None):
        return self.client.post(url or reverse("login"), {"username": username, "password": password})

    def state(self):
        return self.client.session.get(SESSION_STATE)

    def signed_in_as(self):
        return self.client.session.get("_auth_user_id")

    def assert_sent_to(self, response, name, path):
        self.assertEqual(302, response.status_code, path)
        self.assertEqual(f"{reverse(name)}?next={quote(path, safe='')}", response.url, path)

    def test_password_login_with_mfa_requires_challenge(self):
        secret, _codes = self.enrol(self.reader)
        self.assertEqual(302, self.sign_in("mfa-reader").status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual(CHALLENGE, self.state())
        for path in ("/", reverse("pro_mfa_settings"), reverse("view_user", args=(self.reader.pk,)),
                     reverse("pro_mfa_forced_setup"), "/no-such-page"):
            self.assert_sent_to(self.client.get(path), "pro_mfa_challenge", path)
        self.assert_sent_to(self.client.post(reverse("pro_mfa_disable"), {"code": "x"}), "pro_mfa_challenge",
                            reverse("pro_mfa_disable"))
        for path in (PROFILE_URL, "/api/v2/findings/"):
            response = self.client.get(path)
            self.assertEqual((403, MFA_REQUIRED), (response.status_code, response.json()), path)
        self.assertEqual(200, self.client.get(reverse("pro_mfa_challenge")).status_code)
        response = self.client.post(reverse("pro_mfa_challenge") + "?next=/alerts", {"code": totp_code(secret)})
        self.assertRedirects(response, "/alerts", fetch_redirect_response=False)
        self.assertEqual(OK, self.state())
        self.assertEqual(200, self.client.get("/").status_code)
        self.assertEqual(200, self.client.get(PROFILE_URL).status_code)

    def test_unenrolled_user_signs_in_unchallenged(self):
        self.assertEqual(302, self.sign_in("mfa-admin").status_code)
        self.assertEqual(OK, self.state())
        self.assertEqual(200, self.client.get("/").status_code)
        self.assertEqual(200, self.client.get(reverse("pro_mfa_settings")).status_code)

    def test_session_key_rotated_after_challenge(self):
        secret, _codes = self.enrol(self.reader)
        self.sign_in("mfa-reader")
        challenged_key = self.client.session.session_key
        self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret)})
        self.assertEqual(OK, self.state())
        self.assertNotEqual(challenged_key, self.client.session.session_key)
        # The key captured during the challenge is no longer a session
        stale = Client()
        stale.cookies[settings.SESSION_COOKIE_NAME] = challenged_key
        self.assertEqual(302, stale.get("/").status_code)
        self.assertIsNone(stale.session.get("_auth_user_id"))

    def test_five_wrong_codes_log_the_session_out(self):
        secret, _codes = self.enrol(self.reader)
        self.sign_in("mfa-reader")
        wrong = "000000" if totp_code(secret) != "000000" else "111111"
        for _ in range(4):
            self.assertEqual(400, self.client.post(reverse("pro_mfa_challenge"), {"code": wrong}).status_code)
            self.assertEqual(str(self.reader.pk), self.signed_in_as())
        response = self.client.post(reverse("pro_mfa_challenge"), {"code": wrong})
        self.assertRedirects(response, reverse("login"), fetch_redirect_response=False)
        self.assertIsNone(self.signed_in_as())

    def test_session_without_state_is_evaluated(self):
        """A session signed in before MFA was deployed (no state yet) is challenged at its next request."""
        self.enrol(self.reader)
        self.client.force_login(self.reader)
        session = self.client.session
        del session[SESSION_STATE]
        session.save()
        self.assert_sent_to(self.client.get("/"), "pro_mfa_challenge", "/")

    def test_global_requirement_forces_setup(self):
        self.assertEqual(302, self.sign_in("mfa-other").status_code)
        self.assertEqual(200, self.client.get("/").status_code)
        # Turned on while that session is open: its next request is sent to set-up
        MFASettings.objects.create(pk=1, global_mfa_required=True)
        self.assert_sent_to(self.client.get("/"), "pro_mfa_forced_setup", "/")
        self.client.logout()
        self.sign_in("mfa-reader")
        self.assertEqual(SETUP, self.state())
        self.assert_sent_to(self.client.get("/alerts"), "pro_mfa_forced_setup", "/alerts")
        self.assertEqual((403, MFA_REQUIRED), (self.client.get(PROFILE_URL).status_code, self.client.get(PROFILE_URL).json()))
        self.assert_sent_to(self.client.get(reverse("pro_mfa_challenge")), "pro_mfa_forced_setup", reverse("pro_mfa_challenge"))
        page = self.client.get(reverse("pro_mfa_forced_setup") + "?next=/alerts")
        self.assertEqual(200, page.status_code)
        step1 = self.client.post(reverse("pro_mfa_setup"), {"password": PASSWORD, "next": "/alerts"})
        secret = KEY.search(step1.content.decode()).group(1)
        step2 = self.client.post(reverse("pro_mfa_verify"), {"code": totp_code(secret), "next": "/alerts"})
        self.assertEqual(10, len(CODES.findall(step2.content.decode())))
        self.assertContains(step2, 'href="/alerts" id="pro-mfa-continue"')
        self.assertEqual(OK, self.state())
        self.assertEqual(200, self.client.get("/alerts").status_code)

    def test_forced_password_reset_user_is_challenged_first_without_redirect_loop(self):
        secret, _codes = self.enrol(self.reader)
        self.reader.enable_force_password_reset()
        self.sign_in("mfa-reader")
        self.assert_sent_to(self.client.get("/"), "pro_mfa_challenge", "/")
        self.assert_sent_to(self.client.get(reverse("change_password")), "pro_mfa_challenge", reverse("change_password"))
        self.assertEqual(200, self.client.get(reverse("pro_mfa_challenge")).status_code)
        response = self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret), "next": "/"})
        self.assertRedirects(response, "/", fetch_redirect_response=False)
        self.assertRedirects(self.client.get("/"), reverse("change_password"), fetch_redirect_response=False)
        self.assertEqual(200, self.client.get(reverse("change_password")).status_code)

    def test_challenge_post_without_csrf_is_rejected(self):
        secret, _codes = self.enrol(self.reader)
        self.client = Client(enforce_csrf_checks=True)
        self.client.force_login(self.reader)
        self.assertEqual(CHALLENGE, self.state())
        response = self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret)})
        self.assertEqual(403, response.status_code)
        self.assertEqual(CHALLENGE, self.state())
        self.client.get(reverse("pro_mfa_challenge"))
        token = self.client.cookies[settings.CSRF_COOKIE_NAME].value
        response = self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret, 1),
                                                                    "csrfmiddlewaretoken": token})
        self.assertEqual(302, response.status_code)
        self.assertEqual(OK, self.state())

    def test_token_auth_requires_mfa_code(self):
        secret, codes = self.enrol(self.reader)
        bad_password = self.client.post(TOKEN_URL, {"username": "mfa-reader", "password": "wrong"})
        self.assertEqual(400, bad_password.status_code)
        for data in ({}, {"mfa_code": ""}, {"mfa_code": "000000" if totp_code(secret) != "000000" else "111111"},
                     {"mfa_code": "ABCDE-ABCDE"}):
            response = self.client.post(TOKEN_URL, {"username": "mfa-reader", "password": PASSWORD, **data})
            self.assertEqual((400, bad_password.json()), (response.status_code, response.json()), data)
        self.assertFalse(Token.objects.filter(user=self.reader).exists())
        response = self.client.post(TOKEN_URL, {"username": "mfa-reader", "password": PASSWORD, "mfa_code": codes[0]})
        self.assertEqual(200, response.status_code)
        self.assertEqual(Token.objects.get(user=self.reader).key, response.json()["token"])
        self.assertIsNotNone(MFARecoveryCode.objects.filter(user=self.reader, used_at__isnull=False).first())
        reused = self.client.post(TOKEN_URL, {"username": "mfa-reader", "password": PASSWORD, "mfa_code": codes[0]})
        self.assertEqual((400, bad_password.json()), (reused.status_code, reused.json()))
        response = self.client.post(TOKEN_URL, {"username": "mfa-reader", "password": PASSWORD,
                                                "mfa_code": totp_code(secret)}, content_type="application/json")
        self.assertEqual(200, response.status_code)
        # Accounts without MFA are unchanged
        self.assertEqual(200, self.client.post(TOKEN_URL, {"username": "mfa-other", "password": PASSWORD}).status_code)

    def test_basic_auth_refused_for_enrolled_user(self):
        def basic(username, password=PASSWORD):
            credentials = base64.b64encode(f"{username}:{password}".encode()).decode()
            return Client().get(PROFILE_URL, HTTP_AUTHORIZATION=f"Basic {credentials}")

        self.assertEqual(200, basic("mfa-reader").status_code)
        self.enrol(self.reader)
        # 403, not 401: DRF answers with the first authentication class's header, and SessionAuthentication has none
        response = basic("mfa-reader")
        self.assertEqual(403, response.status_code)
        self.assertIn("Use an API token.", response.json()["detail"])
        self.assertEqual(403, basic("mfa-reader", "wrong").status_code)
        self.assertEqual(200, basic("mfa-other").status_code)

    def test_existing_tokens_keep_working(self):
        token = Token.objects.create(user=self.reader)
        self.enrol(self.reader)
        response = Client().get(PROFILE_URL, HTTP_AUTHORIZATION=f"Token {token.key}")
        self.assertEqual(200, response.status_code)

    @override_settings(ROOT_URLCONF="unittests.pro.admin_login_urls")
    def test_admin_login_requires_challenge(self):
        secret, _codes = self.enrol(self.admin)
        self.client.force_login(self.other)
        response = self.client.post(reverse("admin:login"), {"username": "mfa-admin", "password": PASSWORD,
                                                              "next": "/admin/"})
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.admin.pk), self.signed_in_as())
        self.assertEqual(CHALLENGE, self.state())
        self.assert_sent_to(self.client.get("/admin/"), "pro_mfa_challenge", "/admin/")
        self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret)})
        self.assertEqual(200, self.client.get("/admin/").status_code)

    @override_settings(RATE_LIMITER_RATE="100/m")
    def test_break_glass_superuser_still_challenged(self):
        """#33: with password login off, a superuser's break-glass sign-in is still challenged for its MFA."""
        self.enrol(self.admin)
        LoginSettings.objects.create(pk=1, session_age=1209600, classic_auth_enabled=False)
        self.assertEqual(302, self.sign_in("mfa-admin", url=reverse("login") + "?force_login_form").status_code)
        self.assertEqual(str(self.admin.pk), self.signed_in_as())
        self.assertEqual(CHALLENGE, self.state())
        self.assert_sent_to(self.client.get("/"), "pro_mfa_challenge", "/")
        self.assertEqual(403, self.client.get(PROFILE_URL).status_code)

    def test_password_reset_does_not_bypass_mfa(self):
        self.enrol(self.reader)
        new_password = "N3w-Password-For-Mfa!2026"
        uid = urlsafe_base64_encode(force_bytes(self.reader.pk))
        url = reverse("password_reset_confirm", kwargs={"uidb64": uid,
                                                        "token": default_token_generator.make_token(self.reader)})
        set_password_url = self.client.get(url).url
        response = self.client.post(set_password_url, {"new_password1": new_password, "new_password2": new_password})
        self.assertEqual(302, response.status_code)
        self.reader.refresh_from_db()
        self.assertTrue(self.reader.check_password(new_password))
        self.assertIsNone(self.signed_in_as())
        self.sign_in("mfa-reader", new_password)
        self.assertEqual(CHALLENGE, self.state())
        self.assert_sent_to(self.client.get("/"), "pro_mfa_challenge", "/")
        self.assertTrue(MFADevice.objects.filter(user=self.reader).exists())

    def test_settings_stamp_read_at_most_once_per_interval(self):
        """A signed-in user without MFA costs no MFA query per request; another process's change applies within 10 s."""
        self.sign_in("mfa-other")
        for _ in range(3):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(PROFILE_URL).status_code)
            self.assertEqual([], [q["sql"] for q in ctx.captured_queries if "pro_identity_" in q["sql"]])
        # Saved by another process: bulk_create sends no post_save here, so this process notices it only once the
        # interval has passed
        MFASettings.objects.bulk_create([MFASettings(pk=1, global_mfa_required=True, updated_at=mfa.timezone.now())])
        self.assertEqual(200, self.client.get(PROFILE_URL).status_code)
        with patch("dojo.pro.identity.mfa.monotonic", return_value=mfa.monotonic() + mfa.STAMP_TTL_SECONDS + 1):
            self.assertEqual((403, MFA_REQUIRED), (self.client.get(PROFILE_URL).status_code,
                                                   self.client.get(PROFILE_URL).json()))

    # A session that passed the second factor is evaluated again when the user's own MFA changes (disabled, reset)
    # or the policy changes: in this process at once, from another process within STAMP_TTL_SECONDS.
    def sign_in_with_challenge(self, client, username, secret):
        self.assertEqual(302, client.post(reverse("login"), {"username": username, "password": PASSWORD}).status_code)
        self.assertEqual(302, client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret)}).status_code)
        self.assertEqual(OK, client.session.get(SESSION_STATE))
        self.assertEqual(200, client.get("/").status_code)

    def later(self):
        return patch("dojo.pro.identity.mfa.monotonic", return_value=mfa.monotonic() + mfa.STAMP_TTL_SECONDS + 1)

    def test_disabling_own_device_sends_verified_session_to_setup(self):
        MFASettings.objects.create(pk=1, global_mfa_required=True)
        secret, codes = self.enrol(self.reader)
        self.sign_in_with_challenge(self.client, "mfa-reader", secret)
        self.assertEqual(302, self.client.post(reverse("pro_mfa_disable"), {"code": codes[0]}).status_code)
        self.assertFalse(MFADevice.objects.filter(user=self.reader).exists())
        self.assert_sent_to(self.client.get("/"), "pro_mfa_forced_setup", "/")
        self.assertEqual((403, MFA_REQUIRED), (self.client.get(PROFILE_URL).status_code,
                                               self.client.get(PROFILE_URL).json()))

    def test_admin_reset_sends_the_users_live_session_to_setup(self):
        MFASettings.objects.create(pk=1, global_mfa_required=True)
        reader_secret, _codes = self.enrol(self.reader)
        admin_secret, _codes = self.enrol(self.admin)
        reader = Client()
        self.sign_in_with_challenge(reader, "mfa-reader", reader_secret)
        self.sign_in_with_challenge(self.client, "mfa-admin", admin_secret)
        response = self.client.post(reverse("pro_mfa_reset", args=(self.reader.pk,)))
        self.assertEqual(302, response.status_code)
        self.assertFalse(MFADevice.objects.filter(user=self.reader).exists())
        response = reader.get("/")
        self.assertEqual(302, response.status_code)
        self.assertEqual(f"{reverse('pro_mfa_forced_setup')}?next=%2F", response.url)
        # The administrator's own verified session is not challenged again by another user's change
        self.assertEqual(200, self.client.get("/").status_code)

    def test_reset_by_another_process_applies_within_the_interval(self):
        secret, _codes = self.enrol(self.reader)
        MFASettings.objects.create(pk=1, global_mfa_required=True)
        self.sign_in_with_challenge(self.client, "mfa-reader", secret)
        # Removed by another process: the delete trigger writes the audit event, but no signal reaches this one
        devices = MFADevice.objects.filter(user=self.reader)
        devices._raw_delete(devices.db)
        self.assertEqual(200, self.client.get("/").status_code)
        with self.later():
            self.assert_sent_to(self.client.get("/"), "pro_mfa_forced_setup", "/")

    def test_policy_turned_on_after_sign_in_gates_within_the_interval(self):
        secret, _codes = self.enrol(self.reader)
        verified = Client()
        self.sign_in_with_challenge(verified, "mfa-reader", secret)
        self.assertEqual(302, self.sign_in("mfa-other").status_code)
        self.assertEqual(200, self.client.get("/").status_code)
        # Saved by another process (bulk_create sends no post_save)
        MFASettings.objects.bulk_create([MFASettings(pk=1, global_mfa_required=True, updated_at=mfa.timezone.now())])
        self.assertEqual(200, self.client.get("/").status_code)
        with self.later():
            self.assert_sent_to(self.client.get("/"), "pro_mfa_forced_setup", "/")
            # A session that passed the second factor with its still-enrolled device stays signed in
            self.assertEqual(200, verified.get("/").status_code)
            self.assertEqual(OK, verified.session.get(SESSION_STATE))

    def test_sign_in_starts_a_fresh_stamp_interval(self):
        """
        A sign-in reads the stamp even while this process's copy is fresh, so the requests that follow it get a whole
        interval: a query-count measure right after signing in never pays for the stamp's expiry.
        """
        start = mfa.monotonic()
        mfa.forget_settings_stamp()
        with patch("dojo.pro.identity.mfa.monotonic", return_value=start):
            mfa.settings_stamp()
        with patch("dojo.pro.identity.mfa.monotonic", return_value=start + mfa.STAMP_TTL_SECONDS - 1):
            self.assertEqual(302, self.sign_in("mfa-other").status_code)
        # The read before the sign-in has expired; the sign-in's has not
        with patch("dojo.pro.identity.mfa.monotonic", return_value=start + mfa.STAMP_TTL_SECONDS + 1), \
                CaptureQueriesContext(connection) as ctx:
            self.assertEqual(200, self.client.get(PROFILE_URL).status_code)
        self.assertEqual([], [q["sql"] for q in ctx.captured_queries if "pro_identity_" in q["sql"]])
