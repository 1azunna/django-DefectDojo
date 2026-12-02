"""
The login attempt ledger: rows written by SSO sign-ins (success and failure), the debug capture, the Login Attempts
data contract and capture switch, and the daily purge.

Sign-ins go through the SSO tests' fake identity provider (``SSOWorld``: requests.Session.request faked, a fake
resolver, every socket connect refused and recorded), so no test reaches the network.
"""
import json
from datetime import timedelta
from pathlib import Path

from django.db import connection
from django.db.models.signals import pre_save
from django.test import Client, RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

import dojo
from dojo.models import Dojo_User
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.identity import ledger
from dojo.pro.identity.models import DebugCapture, LoginAttempt
from dojo.pro.identity.tasks import purge_login_attempts
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_identity_sso import WRITES, SSOWorld

CLIENT_ADDRESS = "198.51.100.7"
SPOOFED_ADDRESS = "203.0.113.9"
FORWARDED = f"{SPOOFED_ADDRESS}, 10.0.0.1"
FORWARDED_LABEL = "Forwarded for (client-supplied)"
IDENTITY_JS = Path(dojo.__file__).parent / "static" / "dojo" / "js" / "pro" / "identity.js"  # the source, not collectstatic's copy


def writes_in(ctx):
    """
    The writes among captured queries, session writes aside. Inside a request pghistory sends each write as
    ``SELECT set_config(...); INSERT ...``, so every statement of a query is checked, not only its start.
    """
    return [q["sql"] for q in ctx.captured_queries if "django_session" not in q["sql"]
            and any(statement.strip().upper().startswith(WRITES) for statement in q["sql"].split(";"))]


class LedgerTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SSOWorld):
    def request(self, address=CLIENT_ADDRESS, **headers):
        return RequestFactory().get("/", REMOTE_ADDR=address, HTTP_USER_AGENT="Browser/1.0", **headers)

    def attempts_url(self, backend="oidc", **params):
        query = "&".join(f"{key}={value}" for key, value in {"backend": backend, **params}.items())
        return f"{reverse('pro_login_attempts')}?{query}"

    def capture(self, *, enabled, backend="oidc", client=None):
        return (client or self.client).post(reverse("pro_login_attempts_capture"),
                                            {"backend": backend, "enabled": "true" if enabled else "false"})

    def test_contract_shape(self):
        ledger.record_login_attempt(self.request(), "oidc", "failure", error="access_denied")
        ledger.record_login_attempt(self.request(), "oidc", "success", user=self.reader)
        ledger.record_login_attempt(self.request(), "google", "success", user=self.staff)
        self.client.force_login(self.admin)
        response = self.client.get(self.attempts_url(limit=25, offset=0))
        self.assertEqual(200, response.status_code)
        data = response.json()
        self.assertEqual({"results", "count", "debug_capture"}, set(data))
        self.assertEqual(2, data["count"])  # the other provider's attempt is not listed
        self.assertEqual({"enabled": False, "expires_at": None}, data["debug_capture"])
        newest, oldest = data["results"]
        self.assertEqual({"id", "timestamp", "kind", "backend", "outcome", "user", "username", "unknown_account",
                          "client", "ip", "forwarded_for_client_supplied", "error", "details"}, set(newest))
        self.assertEqual(("sso", False, None), (newest["kind"], newest["unknown_account"], newest["client"]))
        self.assertEqual(("oidc", "success", {"id": self.reader.id, "username": "sso-reader"}, "sso-reader",
                          CLIENT_ADDRESS, "", None),
                         (newest["backend"], newest["outcome"], newest["user"], newest["username"], newest["ip"],
                          newest["error"], newest["details"]))
        self.assertEqual(("failure", None, "", "access_denied"),
                         (oldest["outcome"], oldest["user"], oldest["username"], oldest["error"]))
        self.assertIsInstance(newest["id"], int)
        self.assertEqual(LoginAttempt.objects.get(id=newest["id"]).timestamp.isoformat(), newest["timestamp"])
        self.assertEqual("Browser/1.0", LoginAttempt.objects.get(id=newest["id"]).user_agent)
        # Paging: limit and offset, limit capped at 100
        self.assertEqual([oldest["id"]], [r["id"] for r in self.client.get(
            self.attempts_url(limit=1, offset=1)).json()["results"]])
        for _ in range(101):
            LoginAttempt.objects.create(backend="okta", outcome="failure")
        self.assertEqual(100, len(self.client.get(self.attempts_url("okta", limit=500)).json()["results"]))
        self.assertEqual(25, len(self.client.get(self.attempts_url("okta")).json()["results"]))
        # A deleted account leaves the row with no user and the username it asserted
        self.reader.delete()
        self.assertEqual((None, "sso-reader"), tuple(self.client.get(self.attempts_url()).json()["results"][0][k]
                                                     for k in ("user", "username")))

    def test_routes_superuser_only_and_backend_validated(self):
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            assert_denied(self, self.client.get(self.attempts_url()))
            assert_denied(self, self.capture(enabled=True))
        self.assertFalse(DebugCapture.objects.exists())
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(self.attempts_url()).status_code)
        self.assertEqual(200, self.capture(enabled=True).status_code)
        for url in (reverse("pro_login_attempts"), self.attempts_url("nope"), self.attempts_url("google-oauth2"),
                    self.attempts_url(limit="x"), self.attempts_url(limit=-1), self.attempts_url(offset="-3")):
            self.assertEqual(400, self.client.get(url).status_code, url)
        self.assertEqual(400, self.capture(enabled=True, backend="nope").status_code)
        self.assertEqual(400, self.client.post(reverse("pro_login_attempts_capture"),
                                               {"backend": "oidc", "enabled": "yes"}).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_login_attempts_capture")).status_code)
        self.assertEqual(405, self.client.post(self.attempts_url()).status_code)
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.admin)
        self.assertEqual(403, self.capture(enabled=False, client=csrf_client).status_code)
        self.assertTrue(ledger.capture_state("oidc")["enabled"])

    def test_details_only_while_capture_on(self):
        details = {"claims": {"email": "reader@example.com"}}
        ledger.record_login_attempt(self.request(), "oidc", "success", user=self.reader, details=details)
        self.client.force_login(self.admin)
        response = self.capture(enabled=True)
        self.assertEqual(200, response.status_code)
        self.assertTrue(response.json()["debug_capture"]["enabled"])
        ledger.record_login_attempt(self.request(), "oidc", "success", user=self.reader, details=details)
        ledger.record_login_attempt(self.request(), "google", "success", user=self.reader, details=details)
        self.assertEqual([None, details, None], [a.details for a in LoginAttempt.objects.order_by("id")])
        self.assertEqual(self.admin.id, DebugCapture.objects.get(backend="oidc").enabled_by_id)
        # Through a real SSO sign-in: the claims are kept only while capturing
        self.configure_oidc()
        self.capture(enabled=False)
        self.client.logout()
        self.sign_in()
        self.assertIsNone(LoginAttempt.objects.latest("id").details)
        DebugCapture.objects.filter(backend="oidc").update(expires_at=timezone.now() + timedelta(minutes=5))
        self.client.logout()
        self.sign_in()
        stored = LoginAttempt.objects.latest("id")
        self.assertEqual(("success", self.reader.id), (stored.outcome, stored.user_id))
        self.assertEqual(("idp-sub-1", "reader@example.com"), (stored.details["uid"], stored.details["claims"]["email"]))

    def test_capture_expires(self):
        self.client.force_login(self.admin)
        before = timezone.now()
        state = self.capture(enabled=True).json()["debug_capture"]
        capture = DebugCapture.objects.get(backend="oidc")
        self.assertTrue(before + timedelta(minutes=59) < capture.expires_at <= timezone.now() + timedelta(minutes=60))
        self.assertEqual(capture.expires_at.isoformat()[:19], state["expires_at"][:19])
        # The hour has passed: the capture is off and keeps nothing
        DebugCapture.objects.filter(backend="oidc").update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual({"enabled": False, "expires_at": None}, ledger.capture_state("oidc"))
        self.assertEqual({"enabled": False, "expires_at": None},
                         self.client.get(self.attempts_url()).json()["debug_capture"])
        attempt = ledger.record_login_attempt(self.request(), "oidc", "failure", error="x", details={"stage": "s"})
        self.assertIsNone(attempt.details)
        # Turned on again it runs for another hour; turned off it stops at once
        self.assertTrue(self.capture(enabled=True).json()["debug_capture"]["enabled"])
        self.assertFalse(self.capture(enabled=False).json()["debug_capture"]["enabled"])
        self.assertLessEqual(DebugCapture.objects.get(backend="oidc").expires_at, timezone.now())
        self.assertIsNone(ledger.record_login_attempt(self.request(), "oidc", "failure", details={"a": 1}).details)

    def test_failure_also_records_diagnostic_event(self):
        self.configure_oidc()
        self.login_settings(create_user=False)
        browser = Client(REMOTE_ADDR=CLIENT_ADDRESS, HTTP_X_FORWARDED_FOR=FORWARDED)
        # An account nobody has: refused (Create User off). The asserted username is not stored
        self.claims.update({"sub": "unknown-sub", "preferred_username": "nobody-here", "email": "nobody@example.com"})
        self.assert_refused(self.sign_in(browser), browser)
        attempt = LoginAttempt.objects.get()
        self.assertEqual(("oidc", "failure", None, "", CLIENT_ADDRESS, "authentication_disallowed"),
                         (attempt.backend, attempt.outcome, attempt.user_id, attempt.username, attempt.ip,
                          attempt.error))
        event = DiagnosticEvent.objects.get(source="sso")
        self.assertEqual(("failed", "login", "OpenID Connect", CLIENT_ADDRESS),
                         (event.status, event.operation, event.provider, event.remote_ip))
        self.assertEqual(("oidc", "authentication_disallowed"), (event.detail["backend"], event.detail["code"]))
        self.assertNotIn("nobody", json.dumps(event.detail) + event.summary)
        # The forwarded address is kept beside REMOTE_ADDR, both labelled, in the row and the event
        self.assertEqual(SPOOFED_ADDRESS, attempt.forwarded_for)
        self.assertEqual((CLIENT_ADDRESS, SPOOFED_ADDRESS),
                         (event.detail["remote_addr"], event.detail["forwarded_for_client_supplied"]))
        # A refusal by the provider, then a successful sign-in: one row each, the success with its account
        self.claims.update({"sub": "idp-sub-1", "preferred_username": "sso-reader", "email": "reader@example.com"})
        self.begin(browser)
        self.assert_refused(self.complete(browser, code=None, error="access_denied", error_description="locked"),
                            browser)
        self.sign_in(browser)
        self.assertEqual(str(self.reader.pk), self.signed_in_as(browser))
        rows = list(LoginAttempt.objects.order_by("id").values_list("outcome", "user_id", "username", "ip"))
        self.assertEqual([("failure", None, "", CLIENT_ADDRESS), ("failure", None, "", CLIENT_ADDRESS),
                          ("success", self.reader.id, "sso-reader", CLIENT_ADDRESS)], rows)
        self.assertEqual(2, DiagnosticEvent.objects.filter(source="sso", status="failed").count())
        self.assertFalse(LoginAttempt.objects.filter(ip=SPOOFED_ADDRESS).exists())
        self.assertFalse(DiagnosticEvent.objects.filter(remote_ip=SPOOFED_ADDRESS).exists())

    def test_secrets_redacted_in_details(self):
        self.configure_oidc()
        self.client.force_login(self.admin)
        self.capture(enabled=True)
        self.client.logout()
        # Success: the provider's claims without its tokens or the nonce
        self.sign_in()
        success = json.dumps(LoginAttempt.objects.get(outcome="success").details)
        self.assertIn("reader@example.com", success)
        for secret in ("idp-access-token", "idp-refresh-token", "eyJ", "nonce", self.last_authorize_params["nonce"][0]):
            self.assertNotIn(secret, success)
        # Failure: the callback's parameters without the authorization code or the state
        self.client.logout()
        self.begin()
        state = self.last_authorize_params["state"][0]
        self.complete(code="auth-code-secret", error="access_denied", id_token="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl")  # noqa: S106 -- a forged token sent back
        failure = LoginAttempt.objects.get(outcome="failure").details
        self.assertEqual("access_denied", failure["callback"]["error"])
        stored = json.dumps(failure)
        for secret in ("auth-code-secret", state, "eyJ", "id_token"):
            self.assertNotIn(secret, stored)
        # Directly: nested credentials, credential-looking strings and SAML messages
        attempt = ledger.record_login_attempt(self.request(), "oidc", "failure", details={
            "SAMLResponse": "PHNhbWw+", "nested": {"client_secret": "s3", "Code": "c0de", "note": "Bearer abc.def"},
            "list": [{"access_token": "t0k"}], "kept": "plain"})
        stored = json.dumps(attempt.details)
        for secret in ("PHNhbWw+", "s3", "c0de", "abc.def", "t0k"):
            self.assertNotIn(secret, stored)
        self.assertEqual("plain", attempt.details["kept"])

    def test_ledger_write_failure_never_breaks_sign_in(self):
        self.configure_oidc()

        def overlong_backend(sender, instance, **kwargs):  # a test-only receiver: the INSERT fails in PostgreSQL
            instance.backend = "x" * 40

        pre_save.connect(overlong_backend, sender=LoginAttempt, dispatch_uid="test-ledger-insert-fails")
        self.addCleanup(pre_save.disconnect, sender=LoginAttempt, dispatch_uid="test-ledger-insert-fails")
        with self.assertLogs("dojo.pro.identity.ledger", level="ERROR"):
            response = self.sign_in(next_url="/product")
        self.assertEqual(("/product", str(self.reader.pk)), (response["Location"], self.signed_in_as()))
        self.assertTrue(self.reader.social_auth.filter(uid="idp-sub-1").exists())
        self.assertFalse(LoginAttempt.objects.exists())
        self.assertFalse(DiagnosticEvent.objects.exists())

    def test_purge_task(self):
        now = timezone.now()
        old = LoginAttempt.objects.create(backend="oidc", outcome="failure", timestamp=now - timedelta(days=91))
        kept = LoginAttempt.objects.create(backend="oidc", outcome="failure", timestamp=now - timedelta(days=89),
                                           details={"stage": "expired capture"})
        capturing = LoginAttempt.objects.create(backend="google", outcome="success", details={"stage": "on"})
        DebugCapture.objects.create(backend="oidc", expires_at=now - timedelta(minutes=1))
        DebugCapture.objects.create(backend="google", expires_at=now + timedelta(minutes=30))
        self.assertEqual({"deleted": 1, "cleared": 1}, purge_login_attempts(async_user_id=None))
        self.assertFalse(LoginAttempt.objects.filter(id=old.id).exists())
        kept.refresh_from_db()
        capturing.refresh_from_db()
        self.assertIsNone(kept.details)
        self.assertEqual({"stage": "on"}, capturing.details)
        self.assertEqual({"deleted": 0, "cleared": 0}, purge_login_attempts())

    def test_get_writes_nothing(self):
        ledger.record_login_attempt(self.request(), "oidc", "success", user=self.reader)
        self.client.force_login(self.admin)
        for url in (self.attempts_url(), self.attempts_url("saml"), reverse("pro_sso_oidc_settings")):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code, url)
            self.assertEqual([], writes_in(ctx), url)
        self.assertFalse(DebugCapture.objects.exists())
        self.assertEqual(1, LoginAttempt.objects.count())

    def test_list_query_count_is_constant(self):
        users = [Dojo_User.objects.create(username=f"ledger-user-{n}") for n in range(30)]
        self.client.force_login(self.admin)

        def queries():
            with CaptureQueriesContext(connection) as ctx:
                data = self.client.get(self.attempts_url(limit=100)).json()
            return len(ctx.captured_queries), len(data["results"])

        for user in users[:3]:
            ledger.record_login_attempt(self.request(), "oidc", "success", user=user)
        few, rows = queries()
        self.assertEqual(3, rows)
        for user in users[3:]:
            ledger.record_login_attempt(self.request(), "oidc", "success", user=user)
        many, rows = queries()
        self.assertEqual(30, rows)
        self.assertEqual(few, many)

    def test_card_replaces_the_placeholder_on_provider_pages(self):
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_sso_oidc_settings"))
        self.assertContains(page, "OIDC Login Attempts")
        self.assertContains(page, 'data-backend="oidc"')
        self.assertNotContains(page, "are not recorded on this instance yet")
        page = self.client.get(reverse("pro_sso_oauth_settings") + "?provider=google")
        self.assertContains(page, "Google Login Attempts")
        self.assertContains(page, 'data-backend="google"')

    def test_client_ip_is_remote_addr_only(self):
        self.assertEqual(CLIENT_ADDRESS, ledger.client_ip(self.request(HTTP_X_FORWARDED_FOR=SPOOFED_ADDRESS)))
        self.assertEqual("2001:db8::1", ledger.client_ip(self.request("2001:db8::1")))
        self.assertIsNone(ledger.client_ip(self.request("not-an-address")))
        self.assertIsNone(ledger.record_login_attempt(self.request("not-an-address"), "oidc", "failure").ip)

    def test_forwarded_for_stored_as_client_supplied(self):
        attempt = ledger.record_login_attempt(self.request(HTTP_X_FORWARDED_FOR=FORWARDED), "oidc", "failure",
                                              error="access_denied")
        attempt.refresh_from_db()
        self.assertEqual((CLIENT_ADDRESS, SPOOFED_ADDRESS), (attempt.ip, attempt.forwarded_for))
        event = DiagnosticEvent.objects.get()
        self.assertEqual(CLIENT_ADDRESS, event.remote_ip)
        self.assertEqual((CLIENT_ADDRESS, SPOOFED_ADDRESS),
                         (event.detail["remote_addr"], event.detail["forwarded_for_client_supplied"]))
        # Anything but an IP address as the first entry is not stored
        for header in ("", "garbage", f"{SPOOFED_ADDRESS}:443", " , 198.51.100.8", "fe80::1%eth0", "1" * 46,
                       "<script>alert(1)</script>", "2001:db8::" + "1" * 5000, "x" * 10000 + ", 198.51.100.8"):
            self.assertIsNone(ledger.forwarded_for(self.request(HTTP_X_FORWARDED_FOR=header)), header[:60])
            self.assertIsNone(ledger.record_login_attempt(self.request(HTTP_X_FORWARDED_FOR=header), "oidc",
                                                          "success", user=self.reader).forwarded_for, header[:60])
        self.assertIsNone(ledger.forwarded_for(self.request()))
        self.assertEqual("2001:db8::5", ledger.forwarded_for(self.request(HTTP_X_FORWARDED_FOR=" 2001:DB8::5 , 1.1.1.1")))
        # The data contract labels it client-supplied
        self.client.force_login(self.admin)
        row = self.client.get(self.attempts_url()).json()["results"][-1]
        self.assertEqual((attempt.id, CLIENT_ADDRESS, SPOOFED_ADDRESS),
                         (row["id"], row["ip"], row["forwarded_for_client_supplied"]))
        self.assertNotIn("forwarded_for", row)

    def test_ip_filter_uses_the_main_address_only(self):
        proxied = ledger.record_login_attempt(self.request(HTTP_X_FORWARDED_FOR=FORWARDED), "oidc", "failure")
        direct = ledger.record_login_attempt(self.request(SPOOFED_ADDRESS), "oidc", "failure")
        self.client.force_login(self.admin)

        def ids(address):
            response = self.client.get(self.attempts_url(ip=address))
            self.assertEqual(200, response.status_code)
            return [row["id"] for row in response.json()["results"]]

        self.assertEqual([direct.id], ids(SPOOFED_ADDRESS))
        self.assertEqual([proxied.id], ids(CLIENT_ADDRESS))
        self.assertEqual([], ids("10.0.0.1"))
        self.assertEqual(400, self.client.get(self.attempts_url(ip="not-an-address")).status_code)

    def test_card_shows_forwarded_for_as_client_supplied(self):
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("pro_sso_oidc_settings")), FORWARDED_LABEL)
        script = IDENTITY_JS.read_text()
        card = script[script.index(" * Login Attempts card ("):]  # the card's block, the last in the file
        self.assertIn("cell(attempt.forwarded_for_client_supplied)", card)
        self.assertNotIn("innerHTML", card)
        self.assertNotIn("insertAdjacentHTML", card)
