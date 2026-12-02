"""
The login attempt ledger beyond SSO (owner's decision): password sign-in at /login and /admin/login/, break-glass,
the MFA challenge, api-token-auth and the MCP OAuth consent, each as a row of its own ``kind``; the Login Settings
page's Login Attempts card listing every kind.

Privacy: a failed attempt naming no existing account stores no username (``unknown_account``), and no password,
code or token is ever stored. No test reaches the network: every connect and name lookup is refused and recorded
(``NoNetwork``; the MCP world has its own guard) and the OSS announcement banner is not fetched.
"""
import json
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.contrib.auth import authenticate
from django.db import connection
from django.db.models.signals import pre_save
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from oauth2_provider.models import Application
from rest_framework.authtoken.models import Token

import dojo
from dojo.models import System_Settings, UserContactInfo
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.governance.models import LoginSettings
from dojo.pro.identity import ledger
from dojo.pro.identity.models import LoginAttempt
from dojo.pro.identity.tasks import purge_login_attempts
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.sensei_fakes import ConnectRecorder
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_governance_login_settings_edit import PASSWORD, LoginSettingsWorld
from unittests.pro.test_identity_mfa import MFAWorld, totp_code
from unittests.pro.test_mcp_oauth import McpOAuthWorld
from unittests.pro.test_read_only_mcp import set_read_only_mode

# What a user might type into the username field by mistake: their password
PASTED_SECRET = "Tr0ub4dor&3-pasted-into-username"
WRONG_PASSWORD = "wrong-password-never-stored"
TOKEN_URL = "/api/v2/api-token-auth/"
IDENTITY_JS = Path(dojo.__file__).parent / "static" / "dojo" / "js" / "pro" / "identity.js"
KINDS = {"sso", "password", "break_glass", "mfa", "api_token", "mcp_consent"}
FIELDS = ("kind", "backend", "outcome", "user_id", "username", "unknown_account", "error")


def rows():
    return [tuple(row) for row in LoginAttempt.objects.order_by("id").values_list(*FIELDS)]


def ledger_text():
    """Every column of every ledger row, as one string."""
    return json.dumps(list(LoginAttempt.objects.values()), default=str)


def diagnostics_text():
    return json.dumps(list(DiagnosticEvent.objects.values()), default=str)


class NoNetwork:

    """Every outbound connect and name lookup refused and recorded (none may happen); no OSS banner fetch."""

    def setUp(self):
        super().setUp()
        self.recorder = ConnectRecorder()
        self.enterContext(self.recorder.installed())
        self.lookups = []
        self.enterContext(patch("socket.getaddrinfo", side_effect=self.refuse_lookup))
        self.addCleanup(lambda: self.assertEqual(([], []), (self.recorder.addresses, self.lookups)))
        self.enterContext(patch("dojo.announcement.os_message.fetch_os_message", return_value=None))

    def refuse_lookup(self, host, *args, **kwargs):
        self.lookups.append(host)
        message = "name lookups are refused by the test"
        raise OSError(message)


class FailingLedgerWrite:

    """A test-only pre_save receiver that makes every LoginAttempt INSERT fail in PostgreSQL (value too long)."""

    def __init__(self, test):
        def overlong_backend(sender, instance, **kwargs):
            instance.backend = "x" * 40

        pre_save.connect(overlong_backend, sender=LoginAttempt, weak=False, dispatch_uid="test-ledger-sign-ins-insert-fails")
        test.addCleanup(pre_save.disconnect, sender=LoginAttempt, dispatch_uid="test-ledger-sign-ins-insert-fails")


@override_settings(ROOT_URLCONF="unittests.pro.admin_login_urls", RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class PasswordLedgerTest(NoNetwork, LoginSettingsWorld):
    def admin_login(self, username, password, *, force=False):
        url = reverse("admin:login") + ("?force_login_form" if force else "")
        return self.client.post(url, {"username": username, "password": password, "next": "/admin/"})

    def test_password_sign_in_success_and_failure(self):
        self.assertEqual(302, self.post_login("ls-reader", PASSWORD, force=False).status_code)
        self.client.logout()
        self.assertEqual(200, self.post_login("ls-reader", WRONG_PASSWORD, force=False).status_code)
        self.assertIsNone(self.signed_in_as())
        self.assertEqual([("password", "login", "success", self.reader.id, "ls-reader", False, ""),
                          ("password", "login", "failure", self.reader.id, "ls-reader", False, "invalid_credentials")],
                         rows())
        self.assertEqual({"127.0.0.1"}, set(LoginAttempt.objects.values_list("ip", flat=True)))
        # Test-client sign-ins and an authenticate() outside a sign-in view are not attempts
        self.client.force_login(self.admin)
        self.client.login(username="ls-reader", password=PASSWORD)
        authenticate(RequestFactory().post("/"), username="ls-reader", password=WRONG_PASSWORD)
        self.assertEqual(2, LoginAttempt.objects.count())
        self.assertFalse(DiagnosticEvent.objects.exists())

    def test_admin_login_recorded(self):
        self.client.force_login(self.reader)  # LoginRequiredMiddleware sends an anonymous POST to /login
        self.assertEqual(302, self.admin_login("ls-admin", PASSWORD).status_code)
        self.assertEqual(str(self.admin.pk), self.signed_in_as())
        self.client.force_login(self.reader)
        self.assertEqual(200, self.admin_login("ls-admin", WRONG_PASSWORD).status_code)
        self.assertEqual([("password", "admin", "success", self.admin.id, "ls-admin", False, ""),
                          ("password", "admin", "failure", self.admin.id, "ls-admin", False, "invalid_credentials")],
                         rows())

    def test_refused_because_password_login_off(self):
        self.save_row(classic_auth_enabled=False)
        self.assertEqual(403, self.post_login("ls-reader", PASSWORD, force=False).status_code)
        self.client.force_login(self.reader)
        self.assertEqual(403, self.admin_login("ls-admin", PASSWORD).status_code)
        self.assertEqual([("password", "login", "failure", self.reader.id, "ls-reader", False, "password_login_off"),
                          ("password", "admin", "failure", self.admin.id, "ls-admin", False, "password_login_off")],
                         rows())

    def test_break_glass_success_and_every_refusal(self):
        self.save_row(classic_auth_enabled=False)
        cases = (
            ("ls-admin", PASSWORD, 302),
            ("ls-nobody", WRONG_PASSWORD, 403),
            ("ls-staff", PASSWORD, 403),
            ("ls-staff", WRONG_PASSWORD, 403),
            ("ls-admin", WRONG_PASSWORD, 403),
            ("ls-inactive-admin", PASSWORD, 403),
        )
        for username, password, status in cases:
            self.client.logout()
            self.assertEqual(status, self.post_login(username, password).status_code, username)
        self.client.force_login(self.reader)
        self.assertEqual(403, self.admin_login("ls-staff", PASSWORD, force=True).status_code)
        self.assertEqual([
            ("break_glass", "login", "success", self.admin.id, "ls-admin", False, ""),
            ("break_glass", "login", "failure", None, "", True, "invalid_credentials"),
            ("break_glass", "login", "failure", self.staff.id, "ls-staff", False, "not_superuser"),
            ("break_glass", "login", "failure", self.staff.id, "ls-staff", False, "invalid_credentials"),
            ("break_glass", "login", "failure", self.admin.id, "ls-admin", False, "invalid_credentials"),
            ("break_glass", "login", "failure", self.inactive_admin.id, "ls-inactive-admin", False,
             "invalid_credentials"),
            ("break_glass", "admin", "failure", self.staff.id, "ls-staff", False, "not_superuser"),
        ], rows())

    def test_break_glass_rate_limited_refusals(self):
        self.save_row(classic_auth_enabled=False)
        with override_settings(RATE_LIMITER_RATE="1/m"):
            self.post_login("ls-admin", WRONG_PASSWORD)
            self.assertEqual(403, self.post_login("ls-admin", PASSWORD).status_code)
            with override_settings(RATE_LIMITER_BLOCK=True):
                self.assertEqual(403, self.post_login("ls-admin", PASSWORD).status_code)
        self.assertIsNone(self.signed_in_as())
        self.assertEqual(["invalid_credentials", "rate_limited", "rate_limited"],
                         [row[-1] for row in rows()])
        self.assertEqual({("break_glass", self.admin.id)}, {(row[0], row[3]) for row in rows()})

    def test_unknown_username_is_not_stored(self):
        self.post_login(PASTED_SECRET, WRONG_PASSWORD, force=False)
        self.client.force_login(self.reader)
        self.admin_login(PASTED_SECRET, WRONG_PASSWORD)
        self.client.logout()
        self.save_row(classic_auth_enabled=False)
        self.post_login(PASTED_SECRET, WRONG_PASSWORD, force=False)
        self.post_login(PASTED_SECRET, WRONG_PASSWORD)
        self.assertEqual([("password", "login", "failure", None, "", True, "invalid_credentials"),
                          ("password", "admin", "failure", None, "", True, "invalid_credentials"),
                          ("password", "login", "failure", None, "", True, "password_login_off"),
                          ("break_glass", "login", "failure", None, "", True, "invalid_credentials")], rows())
        for text in (ledger_text(), diagnostics_text()):
            self.assertNotIn(PASTED_SECRET, text)
            self.assertNotIn(PASTED_SECRET[:12], text)
        self.client.force_login(self.admin)
        listed = self.client.get(reverse("pro_login_attempts_all")).content.decode()
        self.assertNotIn(PASTED_SECRET, listed)
        self.assertEqual({True}, {row["unknown_account"] for row in json.loads(listed)["results"]})

    def test_password_is_never_stored(self):
        self.post_login("ls-reader", PASSWORD, force=False)
        self.client.logout()
        self.post_login("ls-reader", WRONG_PASSWORD, force=False)
        self.client.force_login(self.reader)
        self.admin_login("ls-admin", WRONG_PASSWORD)
        self.client.logout()
        self.save_row(classic_auth_enabled=False)
        self.post_login("ls-reader", PASSWORD, force=False)
        self.post_login("ls-staff", PASSWORD)
        self.post_login("ls-admin", WRONG_PASSWORD)
        self.post_login("ls-admin", PASSWORD)
        self.assertEqual(7, LoginAttempt.objects.count())
        stored = ledger_text()
        for secret in (PASSWORD, WRONG_PASSWORD, "correct-horse", "never-stored"):
            self.assertNotIn(secret, stored)

    def test_ledger_write_failure_never_breaks_password_sign_in(self):
        FailingLedgerWrite(self)
        with self.assertLogs("dojo.pro.identity.ledger", level="ERROR"):
            response = self.post_login("ls-reader", PASSWORD, force=False)
        self.assertEqual((302, str(self.reader.pk)), (response.status_code, self.signed_in_as()))
        self.assertEqual(200, self.client.get(reverse("view_profile")).status_code)
        self.client.logout()
        with self.assertLogs("dojo.pro.identity.ledger", level="ERROR"):
            self.assertEqual(200, self.post_login("ls-reader", WRONG_PASSWORD, force=False).status_code)
        self.save_row(classic_auth_enabled=False)
        with self.assertLogs("dojo.pro.identity.ledger", level="ERROR"):
            self.assertEqual(302, self.post_login("ls-admin", PASSWORD).status_code)
        self.assertEqual(str(self.admin.pk), self.signed_in_as())
        self.assertFalse(LoginAttempt.objects.exists())


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class MFALedgerTest(NoNetwork, MFAWorld):
    def sign_in(self, username):
        response = self.client.post(reverse("login"), {"username": username, "password": PASSWORD})
        self.assertEqual(302, response.status_code)

    def challenge(self, code):
        return self.client.post(reverse("pro_mfa_challenge"), {"code": code})

    def test_challenge_passed_failed_and_recovery_code(self):
        secret, codes = self.enrol(self.reader)
        self.sign_in("mfa-reader")
        current = totp_code(secret)
        wrong = "000000" if current != "000000" else "111111"
        self.assertEqual(400, self.challenge(wrong).status_code)
        self.assertEqual(302, self.challenge(current).status_code)
        self.client.logout()
        self.sign_in("mfa-reader")
        self.assertEqual(400, self.challenge("ABCDE-ABCDE").status_code)
        self.assertEqual(302, self.challenge(codes[0]).status_code)
        reader = (self.reader.id, "mfa-reader", False)
        self.assertEqual([("password", "login", "success", *reader, ""),
                          ("mfa", "totp", "failure", *reader, "wrong_code"),
                          ("mfa", "totp", "success", *reader, ""),
                          ("password", "login", "success", *reader, ""),
                          ("mfa", "recovery_code", "failure", *reader, "wrong_code"),
                          ("mfa", "recovery_code", "success", *reader, "")], rows())
        stored = ledger_text()
        for code in (current, wrong, codes[0], codes[0].replace("-", ""), "ABCDE", PASSWORD):
            self.assertNotIn(code, stored)

    def test_rate_limited_challenge_is_recorded(self):
        secret, _codes = self.enrol(self.reader)
        self.sign_in("mfa-reader")
        with override_settings(RATE_LIMITER_RATE="1/m"):
            self.challenge("12345")
            self.assertEqual(400, self.challenge(totp_code(secret)).status_code)
        self.assertEqual([("mfa", "recovery_code", "failure", self.reader.id, "mfa-reader", False, "wrong_code"),
                          ("mfa", "totp", "failure", self.reader.id, "mfa-reader", False, "rate_limited")],
                         rows()[1:])

    def test_ledger_write_failure_never_breaks_mfa_challenge(self):
        secret, _codes = self.enrol(self.reader)
        self.sign_in("mfa-reader")
        FailingLedgerWrite(self)
        with self.assertLogs("dojo.pro.identity.ledger", level="ERROR"):
            response = self.challenge(totp_code(secret))
        self.assertEqual(302, response.status_code)
        self.assertEqual(200, self.client.get(reverse("view_profile")).status_code)
        self.assertEqual(1, LoginAttempt.objects.count())  # the password sign-in before the failing writes


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class ApiTokenLedgerTest(NoNetwork, MFAWorld):
    def token(self, username, password=PASSWORD, **data):
        return self.client.post(TOKEN_URL, {"username": username, "password": password, **data})

    def test_api_token_success_and_failures(self):
        secret, codes = self.enrol(self.reader)
        self.assertEqual(200, self.token("mfa-other").status_code)
        self.assertEqual(400, self.token("mfa-other", WRONG_PASSWORD).status_code)
        self.assertEqual(400, self.token("mfa-reader").status_code)
        current = totp_code(secret)
        wrong = "000000" if current != "000000" else "111111"
        self.assertEqual(400, self.token("mfa-reader", mfa_code=wrong).status_code)
        self.assertEqual(200, self.token("mfa-reader", mfa_code=codes[0]).status_code)
        UserContactInfo.objects.filter(user=self.staff).update(force_password_reset=True)
        self.assertEqual(400, self.token("mfa-staff").status_code)
        self.assertEqual(400, self.token(PASTED_SECRET, WRONG_PASSWORD).status_code)
        other, reader, staff = ((u.id, u.username, False) for u in (self.other, self.reader, self.staff))
        self.assertEqual([("api_token", "api-token-auth", "success", *other, ""),
                          ("api_token", "api-token-auth", "failure", *other, "invalid_credentials"),
                          ("api_token", "api-token-auth", "failure", *reader, "mfa_required"),
                          ("api_token", "api-token-auth", "failure", *reader, "wrong_mfa_code"),
                          ("api_token", "api-token-auth", "success", *reader, ""),
                          ("api_token", "api-token-auth", "failure", *staff, "password_reset_required"),
                          ("api_token", "api-token-auth", "failure", None, "", True, "invalid_credentials")], rows())
        stored = ledger_text()
        for secret_value in (PASSWORD, WRONG_PASSWORD, PASTED_SECRET, current, wrong, codes[0],
                             *Token.objects.values_list("key", flat=True)):
            self.assertNotIn(secret_value, stored)
        self.assertNotIn(PASTED_SECRET, diagnostics_text())

    def test_ledger_write_failure_never_breaks_api_token(self):
        FailingLedgerWrite(self)
        with self.assertLogs("dojo.pro.identity.ledger", level="ERROR"):
            response = self.token("mfa-other")
        self.assertEqual(200, response.status_code)
        self.assertEqual(Token.objects.get(user=self.other).key, response.json()["token"])
        with self.assertLogs("dojo.pro.identity.ledger", level="ERROR"):
            self.assertEqual(400, self.token("mfa-other", WRONG_PASSWORD).status_code)
        self.assertFalse(LoginAttempt.objects.exists())


class McpConsentLedgerTest(McpOAuthWorld):
    def consent_rows(self):
        return list(LoginAttempt.objects.filter(kind="mcp_consent").order_by("id").values_list(
            "backend", "outcome", "user_id", "error", "client_id", "client_name"))

    def test_consent_granted_denied_and_refused(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        granted = self.consent(self.authorize_url(client_id))
        code = parse_qs(urlsplit(granted["Location"]).query)["code"][0]
        denied = self.consent(self.authorize_url(client_id), allow=False)
        self.assertEqual(["access_denied"], parse_qs(urlsplit(denied["Location"]).query)["error"])
        # A consent POST naming a client nobody registered stores no client
        page = self.client.get(self.authorize_url(client_id))
        forged = {k: v for k, v in page.context["form"].initial.items() if v is not None}
        self.assertEqual(400, self.client.post(self.authorize_url(client_id),
                                               {**forged, "client_id": PASTED_SECRET, "allow": "Authorize"}).status_code)
        name = Application.objects.get(client_id=client_id).pro_mcp_client.name
        self.assertEqual([("mcp", "success", self.reader.id, "", client_id, name),
                          ("mcp", "failure", self.reader.id, "access_denied", client_id, name),
                          ("mcp", "failure", self.reader.id, "invalid_request", "", "")], self.consent_rows())
        stored = ledger_text()
        for secret in (code, self.verifier, self.challenge, "st-123", PASTED_SECRET, PASSWORD):
            self.assertNotIn(secret, stored)

    def test_break_glass_session_consent_refused(self):
        LoginSettings.objects.create(pk=1, session_age=1209600, classic_auth_enabled=False)
        from dojo.caching import reset_l1_cache  # noqa: PLC0415 -- the test world imports it lazily too
        reset_l1_cache()
        client_id = self.client_id()
        response = self.client.post(reverse("login") + "?force_login_form",
                                    {"username": self.admin.username, "password": PASSWORD})
        self.assertEqual(302, response.status_code)
        url = self.authorize_url(client_id)
        self.assertEqual(403, self.client.post(url, {"allow": "Authorize", "client_id": client_id}).status_code)
        name = Application.objects.get(client_id=client_id).pro_mcp_client.name
        self.assertEqual([("mcp", "failure", self.admin.id, "break_glass_session", client_id, name)],
                         self.consent_rows())
        self.assertEqual(("break_glass", "success"), LoginAttempt.objects.values_list("kind", "outcome").first())


class LoginSettingsCardTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, NoNetwork, LoginSettingsWorld):
    def all_url(self, **params):
        query = "&".join(f"{key}={value}" for key, value in params.items())
        return reverse("pro_login_attempts_all") + (f"?{query}" if query else "")

    def request(self, address="198.51.100.7", **headers):
        return RequestFactory().post("/", REMOTE_ADDR=address, **headers)

    def one_of_each(self, user):
        request = self.request(HTTP_X_FORWARDED_FOR="203.0.113.9")
        ledger.record_login_attempt(request, "oidc", "success", user=user)
        for kind, backend in (("password", "login"), ("break_glass", "login"), ("mfa", "totp"),
                              ("api_token", "api-token-auth")):
            ledger.record_sign_in(request, kind, backend, "success", user=user)
        ledger.record_sign_in(request, "mcp_consent", "mcp", "success", user=user,
                              client=("client-1", "Assistant <b>1</b>"))

    def test_card_on_login_settings_page(self):
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_login_settings"))
        self.assertContains(page, 'id="pro-login-attempts-all-title"')
        self.assertContains(page, f'data-url="{reverse("pro_login_attempts_all")}"')
        self.assertContains(page, "Forwarded for (client-supplied)")
        for value in KINDS:
            self.assertContains(page, f'<option value="{value}">')
        self.assertContains(page, "dojo/js/pro/identity.js")
        script = IDENTITY_JS.read_text()
        card = script[script.index(" * Login Attempts card of the Login Settings page"):]
        self.assertIn("cell(attempt.forwarded_for_client_supplied)", card)
        self.assertIn("cell(attempt.ip)", card)
        self.assertNotIn("innerHTML", card)
        self.assertNotIn("insertAdjacentHTML", card)

    def test_all_attempts_contract_and_kind_filter(self):
        self.one_of_each(self.reader)
        self.client.force_login(self.admin)
        data = self.client.get(self.all_url()).json()
        self.assertEqual({"results", "count"}, set(data))
        self.assertEqual(6, data["count"])
        self.assertEqual(["mcp_consent", "api_token", "mfa", "break_glass", "password", "sso"],
                         [row["kind"] for row in data["results"]])
        consent = data["results"][0]
        self.assertEqual({"id", "timestamp", "kind", "backend", "outcome", "user", "username", "unknown_account",
                          "client", "ip", "forwarded_for_client_supplied", "error", "details"}, set(consent))
        self.assertEqual(({"id": "client-1", "name": "Assistant <b>1</b>"}, "198.51.100.7", "203.0.113.9",
                          {"id": self.reader.id, "username": "ls-reader"}, False),
                         (consent["client"], consent["ip"], consent["forwarded_for_client_supplied"],
                          consent["user"], consent["unknown_account"]))
        self.assertIsNone(data["results"][1]["client"])
        for kind in KINDS:
            kinds = {row["kind"] for row in self.client.get(self.all_url(kind=kind)).json()["results"]}
            self.assertEqual({kind}, kinds)
        for bad in (self.all_url(kind="nope"), self.all_url(limit="x"), self.all_url(offset=-1),
                    self.all_url(ip="nope")):
            self.assertEqual(400, self.client.get(bad).status_code, bad)
        # Filtering is on REMOTE_ADDR only
        self.assertEqual(6, self.client.get(self.all_url(ip="198.51.100.7")).json()["count"])
        self.assertEqual(0, self.client.get(self.all_url(ip="203.0.113.9")).json()["count"])
        # Paging: 25 by default, at most 100
        for _ in range(101):
            LoginAttempt.objects.create(kind="password", backend="login", outcome="failure", unknown_account=True)
        self.assertEqual(25, len(self.client.get(self.all_url()).json()["results"]))
        self.assertEqual(100, len(self.client.get(self.all_url(limit=500)).json()["results"]))
        self.assertEqual(["sso"], [row["kind"] for row in self.client.get(self.all_url(offset=106)).json()["results"]])

    def test_all_attempts_superuser_only(self):
        self.one_of_each(self.reader)
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            assert_denied(self, self.client.get(self.all_url()))
            assert_denied(self, self.client.get(reverse("pro_login_settings")))
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(self.all_url()).status_code)
        self.assertEqual(405, self.client.post(self.all_url()).status_code)

    def test_all_attempts_query_count_is_constant(self):
        users = [self.make_user(f"ledger-card-{n}") for n in range(12)]
        self.client.force_login(self.admin)

        def queries():
            with CaptureQueriesContext(connection) as ctx:
                data = self.client.get(self.all_url(limit=100)).json()
            return len(ctx.captured_queries), len(data["results"])

        for user in users[:2]:
            self.one_of_each(user)
        few, count = queries()
        self.assertEqual(12, count)
        for user in users[2:6]:
            self.one_of_each(user)
        many, count = queries()
        self.assertEqual(36, count)
        self.assertEqual(few, many)

    def test_provider_card_lists_only_its_sso_rows(self):
        sso = ledger.record_login_attempt(self.request(), "oidc", "failure")
        LoginAttempt.objects.create(kind="password", backend="oidc", outcome="failure")
        ledger.record_sign_in(self.request(), "password", "login", "failure", typed_username="ls-reader")
        self.client.force_login(self.admin)
        data = self.client.get(reverse("pro_login_attempts") + "?backend=oidc").json()
        self.assertEqual(([sso.id], 1), ([row["id"] for row in data["results"]], data["count"]))
        self.assertEqual("sso", sso.kind)

    def test_purge_covers_every_kind(self):
        now = timezone.now()
        for kind in KINDS:
            LoginAttempt.objects.create(kind=kind, backend="login", outcome="failure", timestamp=now - timedelta(days=91))
            LoginAttempt.objects.create(kind=kind, backend="login", outcome="failure", timestamp=now - timedelta(days=89))
        self.assertEqual({"deleted": 6, "cleared": 0}, purge_login_attempts())
        self.assertEqual(KINDS, set(LoginAttempt.objects.values_list("kind", flat=True)))
        self.assertFalse(LoginAttempt.objects.filter(timestamp__lt=now - timedelta(days=90)).exists())

    def test_get_of_the_card_writes_nothing(self):
        self.one_of_each(self.reader)
        self.client.force_login(self.admin)
        for url in (self.all_url(), reverse("pro_login_settings")):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code)
            writes = [q["sql"] for q in ctx.captured_queries if "django_session" not in q["sql"] and any(
                s.strip().upper().startswith(("INSERT", "UPDATE", "DELETE")) for s in q["sql"].split(";"))]
            self.assertEqual([], writes, url)
        self.assertEqual(6, LoginAttempt.objects.count())


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class ReadOnlyModeLedgerTest(NoNetwork, MFAWorld):

    """
    Sign-in attempts are auth-lifecycle writes, like the session, MFA's used time step and api-token-auth's token:
    upstream's ReadOnlyModeMiddleware lets the sign-in paths through, so the ledger keeps recording them.
    """

    def test_sign_ins_are_recorded_while_read_only(self):
        secret, _codes = self.enrol(self.reader)
        set_read_only_mode(enabled=True)
        self.assertEqual(302, self.client.post(reverse("login"), {"username": "mfa-other",
                                                                  "password": PASSWORD}).status_code)
        self.client.logout()
        self.assertEqual(200, self.client.post(reverse("login"), {"username": "mfa-other",
                                                                  "password": WRONG_PASSWORD}).status_code)
        self.assertEqual(200, self.client.post(TOKEN_URL, {"username": "mfa-other", "password": PASSWORD}).status_code)
        self.client.post(reverse("login"), {"username": "mfa-reader", "password": PASSWORD})
        self.assertEqual(302, self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret)}).status_code)
        other, reader = (self.other.id, "mfa-other", False), (self.reader.id, "mfa-reader", False)
        self.assertEqual([("password", "login", "success", *other, ""),
                          ("password", "login", "failure", *other, "invalid_credentials"),
                          ("api_token", "api-token-auth", "success", *other, ""),
                          ("password", "login", "success", *reader, ""),
                          ("mfa", "totp", "success", *reader, "")], rows())
        self.assertTrue(System_Settings.objects.get(no_cache=True).read_only_mode)


class ReadOnlyModeConsentLedgerTest(McpOAuthWorld):
    def test_consent_post_refused_by_read_only_mode_writes_no_row(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        url = self.authorize_url(client_id)
        data = {k: v for k, v in self.client.get(url).context["form"].initial.items() if v is not None}
        set_read_only_mode(enabled=True)
        response = self.client.post(url, {**data, "allow": "Authorize"})
        self.assertNotIn("code=", response.get("Location", ""))
        # Refused by ReadOnlyModeMiddleware before the consent view: no consent was attempted, none is recorded
        self.assertEqual(["password"], list(LoginAttempt.objects.values_list("kind", flat=True)))
