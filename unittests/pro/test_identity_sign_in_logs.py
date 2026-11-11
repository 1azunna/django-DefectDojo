"""
What the Pro sign-in paths write to the application logs: never a typed username, password, code or token. A failed
attempt logs its outcome, reason code, whether the account exists, the user id of an existing account and REMOTE_ADDR.

An unknown username may be a password pasted into the wrong field, so it must not reach the logs any more than the
login attempt ledger. The assertions cover every record of the Pro loggers (``dojo.pro.*``, captured at DEBUG with
their tracebacks); framework and library debug output (Django's template debugging, oauthlib) is not Pro's. OSS's own ``user_login_failed`` receiver (dojo/utils.py ``log_user_login_failed``) still logs
the typed username of every failed ``authenticate``; that line is OSS and is pinned here as a known gap (owner
decision), never counted as a Pro record.
"""
import logging
import traceback
from contextlib import contextmanager
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.db.models.signals import pre_save
from django.test import RequestFactory, override_settings
from django.urls import reverse

from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.diagnostics.services import record_event
from dojo.pro.identity import ledger
from dojo.pro.identity.models import LoginAttempt
from unittests.pro.test_governance_login_settings_edit import PASSWORD, LoginSettingsWorld
from unittests.pro.test_identity_ledger_sign_ins import PASTED_SECRET, TOKEN_URL, WRONG_PASSWORD, NoNetwork
from unittests.pro.test_identity_mfa import MFAWorld, totp_code
from unittests.pro.test_mcp_oauth import McpOAuthWorld

OSS_LOGIN_FAILED_LOGGER = "dojo.utils"  # log_user_login_failed: OSS, logs the typed username (owner decision)
PRO_LOGGERS = "dojo.pro"


def record_text(record):
    text = record.getMessage()
    if record.exc_info:
        text += "".join(traceback.format_exception(*record.exc_info))
    return text


@contextmanager
def captured_logs():
    """Every log record handled by any logger; the dojo loggers (Pro's among them) at DEBUG and above."""
    records = []
    original = logging.Logger.handle

    def handle(logger, record):
        records.append(record)
        return original(logger, record)

    dojo_logger = logging.getLogger("dojo")
    level = dojo_logger.level
    dojo_logger.setLevel(logging.DEBUG)
    try:
        with patch.object(logging.Logger, "handle", handle):
            yield records
    finally:
        dojo_logger.setLevel(level)


class LogAssertions:
    def pro_text(self, records):
        """The text of every record of the Pro loggers."""
        return "\n".join(record_text(r) for r in records if r.name.startswith(PRO_LOGGERS))

    def assert_not_logged(self, records, *values):
        text = self.pro_text(records)
        for value in values:
            self.assertNotIn(value, text)

    def break_glass_record(self, records):
        found = [r for r in records if r.name == "dojo.pro.governance.middleware"]
        self.assertEqual(1, len(found), [r.getMessage() for r in records if r.name.startswith("dojo.pro")])
        return found[0].getMessage()


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class BreakGlassLogTest(NoNetwork, LogAssertions, LoginSettingsWorld):
    def setUp(self):
        super().setUp()
        self.save_row(classic_auth_enabled=False)

    def attempt(self, username, password):
        with captured_logs() as records:
            response = self.post_login(username, password)
        return response, records

    def test_unknown_username_is_never_logged(self):
        response, records = self.attempt(PASTED_SECRET, WRONG_PASSWORD)
        self.assertEqual(403, response.status_code)
        self.assert_not_logged(records, PASTED_SECRET, PASTED_SECRET[:12], WRONG_PASSWORD)
        message = self.break_glass_record(records)
        self.assertIn("refused (invalid_credentials)", message)
        self.assertIn("unknown account", message)
        self.assertIn("127.0.0.1", message)
        # Known gap, OSS: log_user_login_failed logs the typed text (dojo/utils.py, owner decision)
        self.assertIn(PASTED_SECRET, "\n".join(r.getMessage() for r in records if r.name == OSS_LOGIN_FAILED_LOGGER))

    def test_existing_accounts_log_only_their_id(self):
        cases = (
            ("ls-admin", WRONG_PASSWORD, self.admin, "invalid_credentials"),
            ("ls-staff", PASSWORD, self.staff, "not_superuser"),
            ("ls-staff", WRONG_PASSWORD, self.staff, "invalid_credentials"),
            ("ls-inactive-admin", PASSWORD, self.inactive_admin, "invalid_credentials"),
        )
        for username, password, user, reason in cases:
            with self.subTest(username=username, reason=reason):
                response, records = self.attempt(username, password)
                self.assertEqual(403, response.status_code)
                self.assert_not_logged(records, username, password, PASSWORD, WRONG_PASSWORD)
                message = self.break_glass_record(records)
                self.assertIn(f"refused ({reason})", message)
                self.assertIn(f"user {user.pk}", message)

    def test_allowed_sign_in_logs_only_the_id(self):
        response, records = self.attempt("ls-admin", PASSWORD)
        self.assertEqual(302, response.status_code)
        self.assertIn(f"allowed for superuser user {self.admin.pk}", self.break_glass_record(records))
        self.assert_not_logged(records, "ls-admin", PASSWORD)

    def test_rate_limited_never_logs_the_username(self):
        with override_settings(RATE_LIMITER_RATE="1/m"):
            self.attempt(PASTED_SECRET, WRONG_PASSWORD)
            response, records = self.attempt(PASTED_SECRET, WRONG_PASSWORD)
            self.assertEqual(403, response.status_code)
            self.assert_not_logged(records, PASTED_SECRET, WRONG_PASSWORD)
            self.assertIn("refused (rate_limited)", self.break_glass_record(records))
            with override_settings(RATE_LIMITER_BLOCK=True):
                response, records = self.attempt("ls-staff", WRONG_PASSWORD)
                self.assertNotEqual(302, response.status_code)  # Ratelimited raised: the rate-limit error page
                self.assertIsNone(self.signed_in_as())
                self.assert_not_logged(records, "ls-staff", WRONG_PASSWORD)
                message = self.break_glass_record(records)
                self.assertIn("rate-limited", message)
                self.assertIn(f"user {self.staff.pk}", message)

    def test_password_login_off_refusal_never_logs_the_username(self):
        with captured_logs() as records:
            self.assertEqual(403, self.post_login(PASTED_SECRET, WRONG_PASSWORD, force=False).status_code)
        self.assert_not_logged(records, PASTED_SECRET, WRONG_PASSWORD)


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class PasswordAndLedgerLogTest(NoNetwork, LogAssertions, LoginSettingsWorld):
    def test_password_sign_in_never_logs_typed_input(self):
        with captured_logs() as records:
            self.post_login(PASTED_SECRET, WRONG_PASSWORD, force=False)
            self.post_login("ls-reader", WRONG_PASSWORD, force=False)
        self.assert_not_logged(records, PASTED_SECRET, WRONG_PASSWORD)

    def test_ledger_write_failure_logs_no_row_values(self):
        # A NOT NULL violation: PostgreSQL's message carries the whole failing row ("Failing row contains (...)")
        def no_outcome(sender, instance, **kwargs):
            instance.outcome = None

        pre_save.connect(no_outcome, sender=LoginAttempt, weak=False, dispatch_uid="test-sign-in-logs-row")
        self.addCleanup(pre_save.disconnect, sender=LoginAttempt, dispatch_uid="test-sign-in-logs-row")
        with captured_logs() as records:
            response = self.post_login("ls-reader", PASSWORD, force=False)
        self.assertEqual((302, str(self.reader.pk)), (response.status_code, self.signed_in_as()))
        ledger_records = [r for r in records if r.name == "dojo.pro.identity.ledger"]
        self.assertEqual(["ERROR"], [r.levelname for r in ledger_records])
        self.assertIn("IntegrityError", record_text(ledger_records[0]))
        self.assert_not_logged(records, "ls-reader", "Failing row",
                               "Mozilla", "127.0.0.1")
        self.assertFalse(LoginAttempt.objects.exists())


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class MFAAndTokenLogTest(NoNetwork, LogAssertions, MFAWorld):
    def test_mfa_challenge_never_logs_codes(self):
        secret, codes = self.enrol(self.reader)
        self.client.post(reverse("login"), {"username": "mfa-reader", "password": PASSWORD})
        current = totp_code(secret)
        wrong = "000000" if current != "000000" else "111111"
        with captured_logs() as records:
            self.client.post(reverse("pro_mfa_challenge"), {"code": wrong})
            self.client.post(reverse("pro_mfa_challenge"), {"code": "ABCDE-ABCDE"})
            self.client.post(reverse("pro_mfa_challenge"), {"code": codes[0]})
        self.assert_not_logged(records, wrong, "ABCDE-ABCDE", codes[0], codes[0].replace("-", ""), "mfa-reader")

    def test_api_token_auth_never_logs_typed_input_codes_or_tokens(self):
        secret, codes = self.enrol(self.reader)
        current = totp_code(secret)
        with captured_logs() as records:
            self.client.post(TOKEN_URL, {"username": PASTED_SECRET, "password": WRONG_PASSWORD})
            self.client.post(TOKEN_URL, {"username": "mfa-reader", "password": PASSWORD, "mfa_code": "999999"})
            issued = self.client.post(TOKEN_URL, {"username": "mfa-reader", "password": PASSWORD,
                                                  "mfa_code": codes[0]}).json()["token"]
            self.client.post(TOKEN_URL, {"username": "mfa-reader", "password": PASSWORD, "mfa_code": current})
        self.assert_not_logged(records, PASTED_SECRET, WRONG_PASSWORD, PASSWORD, codes[0], current, issued)


class McpConsentLogTest(LogAssertions, McpOAuthWorld):
    def test_consent_never_logs_codes_or_typed_client_ids(self):
        client_id = self.client_id()
        self.sign_in(self.reader)
        with captured_logs() as records:
            granted = self.consent(self.authorize_url(client_id))
            self.consent(self.authorize_url(client_id), allow=False)
            page = self.client.get(self.authorize_url(client_id))
            forged = {k: v for k, v in page.context["form"].initial.items() if v is not None}
            self.client.post(self.authorize_url(client_id), {**forged, "client_id": PASTED_SECRET,
                                                             "allow": "Authorize"})
        code = parse_qs(urlsplit(granted["Location"]).query)["code"][0]
        self.assert_not_logged(records, code, self.verifier, PASTED_SECRET, PASSWORD)


MARKER = "marker-user-in-failing-row"


class DiagnosticsWriteFailureLogTest(NoNetwork, LogAssertions, LoginSettingsWorld):

    """
    record_event swallows its INSERT's failure (Diagnostics never breaks the flow it records), so its own log line is
    the only one: it must not carry PostgreSQL's "Failing row contains (...)", which holds the row's values.
    """

    def fail_diagnostic_inserts(self):
        def no_status(sender, instance, **kwargs):  # a NOT NULL violation: the message lists the whole row
            instance.status = None

        pre_save.connect(no_status, sender=DiagnosticEvent, weak=False, dispatch_uid="test-diagnostics-row")
        self.addCleanup(pre_save.disconnect, sender=DiagnosticEvent, dispatch_uid="test-diagnostics-row")

    def assert_logged_safely(self, records):
        found = [r for r in records if r.name == "dojo.pro.diagnostics.services"]
        self.assertEqual(["ERROR"], [r.levelname for r in found])
        self.assertIn("IntegrityError", record_text(found[0]))
        self.assert_not_logged(records, MARKER, "Failing row", "198.51.100.7")
        self.assertFalse(DiagnosticEvent.objects.exists())

    def test_record_event_failure_logs_no_row_values(self):
        self.fail_diagnostic_inserts()
        with captured_logs() as records:
            self.assertIsNone(record_event(source="sso", operation="login", status="failed",
                                           summary=f"Sign-in of {MARKER} failed", detail={"user": MARKER},
                                           remote_ip="198.51.100.7"))
        self.assert_logged_safely(records)

    def test_ledger_failure_event_logs_no_row_values(self):
        self.fail_diagnostic_inserts()
        request = RequestFactory().get("/", REMOTE_ADDR="198.51.100.7", HTTP_USER_AGENT=MARKER)
        with captured_logs() as records:
            attempt = ledger.record_login_attempt(request, "oidc", "failure", error="access_denied",
                                                  diagnostic={"note": MARKER})
        self.assertIsNotNone(attempt)  # the ledger row is written; only its Diagnostics event failed
        self.assert_logged_safely(records)
