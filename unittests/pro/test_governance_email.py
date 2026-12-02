"""Email Settings (P2 2.2): the saved SMTP server, the EMAIL_BACKEND that sends through it, and the Celery test email."""
import os
import re
import smtplib
from contextlib import contextmanager
from unittest.mock import patch

from django.core import mail as django_mail
from django.core.cache import cache
from django.core.mail import EmailMessage, get_connection, send_mail
from django.core.mail.backends.locmem import EmailBackend as LocmemBackend
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, UserContactInfo
from dojo.notifications.helper import EmailNotificationManger
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.governance import mail
from dojo.pro.governance.models import EmailSettings
from dojo.pro.governance.tasks import send_test_email
from dojo.pro.shell import services as shell_services
from dojo.user.ui.views import DojoPasswordResetForm
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied

PASSWORD = "correct-horse-battery-staple"
SMTP_PASSWORD = "smtp-pw-Zq7!never-shown"
PRO_BACKEND = "dojo.pro.governance.mail.email_backend"
LOCMEM = "django.core.mail.backends.locmem.EmailBackend"
SMTP = "django.core.mail.backends.smtp.EmailBackend"
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)


class FakeSMTP:

    """smtplib.SMTP / SMTP_SSL at the transport boundary: records what Django's SMTP backend asked of the server."""

    instances = []
    login_error = None

    def __init__(self, host="", port=0, **kwargs):
        self.host, self.port, self.kwargs, self.calls = host, port, kwargs, []
        FakeSMTP.instances.append(self)

    def starttls(self, **kwargs):
        self.calls.append(("starttls",))

    def login(self, user, password):
        if FakeSMTP.login_error is not None:
            raise FakeSMTP.login_error
        self.calls.append(("login", user, password))

    def sendmail(self, from_addr, to_addrs, msg, *args, **kwargs):
        self.calls.append(("sendmail", from_addr, list(to_addrs)))
        return {}

    def quit(self):
        self.calls.append(("quit",))

    def close(self):
        pass


class FakeSMTPSSL(FakeSMTP):
    pass


@contextmanager
def fake_smtp():
    FakeSMTP.instances, FakeSMTP.login_error = [], None
    with patch("smtplib.SMTP", FakeSMTP), patch("smtplib.SMTP_SSL", FakeSMTPSSL):
        yield FakeSMTP.instances


@contextmanager
def email_url(value=None):
    """The deployment's DD_EMAIL_URL: unset (None), or the given value. The dev container sets it, so tests pin it."""
    env = {k: v for k, v in os.environ.items() if k != "DD_EMAIL_URL"}
    if value is not None:
        env["DD_EMAIL_URL"] = value
    with patch.dict(os.environ, env, clear=True):
        yield


def pro_backend(deployment=LOCMEM, **extra):
    """EMAIL_BACKEND as settings.dist.py sets it, over the given deployment backend (DD_EMAIL_URL's scheme)."""
    return override_settings(EMAIL_BACKEND=PRO_BACKEND, EMAIL_CONFIG={"EMAIL_BACKEND": deployment}, **extra)


class EmailSettingsWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = cls.make_user("em-admin", email="em-admin@example.com", is_superuser=True, is_staff=True)
        cls.staff = cls.make_user("em-staff", email="em-staff@example.com", is_staff=True)
        cls.reader = cls.make_user("em-reader", email="em-reader@example.com")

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

    def tearDown(self):
        cache.clear()
        reset_l1_cache()
        super().tearDown()

    @staticmethod
    def save_row(password=SMTP_PASSWORD, **values):
        values = {"host": "smtp.saved.example", "port": 2525, "username": "mailer", "use_tls": True,
                  "use_ssl": False, **values}
        row = EmailSettings.objects.create(pk=1, password=dojo_crypto_encrypt(password) if password else "", **values)
        reset_l1_cache()
        return row

    def form_data(self, **values):
        return {"host": "smtp.saved.example", "username": "mailer", "port": "2525", "use_tls": "on", **values}


class EmailSettingsPageTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, EmailSettingsWorld):
    def test_superuser_only(self):
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            assert_denied(self, self.client.get(reverse("pro_settings_email")), user.username)
            assert_denied(self, self.client.post(reverse("pro_settings_email"), self.form_data()), user.username)
            assert_denied(self, self.client.post(reverse("pro_settings_email_test")), user.username)
            self.save_row()
            assert_denied(self, self.client.post(reverse("pro_settings_email_remove")), user.username)
            self.assertTrue(EmailSettings.objects.filter(pk=1).exists())
            EmailSettings.objects.all().delete()
        self.assertFalse(EmailSettings.objects.exists())
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(reverse("pro_settings_email")).status_code)

    def test_test_endpoint_refuses_get_and_missing_csrf(self):
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(reverse("pro_settings_email_test")).status_code)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        with patch("dojo.pro.governance.ui.views.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = strict.post(reverse("pro_settings_email_test"))
        self.assertEqual(403, response.status_code)
        dispatch.assert_not_called()
        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(403, strict.post(reverse("pro_settings_email"), self.form_data()).status_code)
        self.assertFalse(EmailSettings.objects.exists())

    def test_page_never_renders_the_password(self):
        row = self.save_row()
        self.client.force_login(self.admin)
        with email_url(None):
            content = self.client.get(reverse("pro_settings_email")).content.decode()
            # A failed save re-renders the bound form: the typed password is not echoed back either
            failed = self.client.post(reverse("pro_settings_email"),
                                      {**self.form_data(use_ssl="on"), "password": "typed-pw-not-echoed"}).content.decode()
        self.assertIn('data-password-state="set"', content)
        self.assertIn('value="smtp.saved.example"', content)
        for text in (SMTP_PASSWORD, row.password):
            self.assertNotIn(text, content)
            self.assertNotIn(text, failed)
        self.assertNotIn("typed-pw-not-echoed", failed)
        self.assertIn("Use TLS or SSL, not both.", failed)

    def test_not_sending_backend_shows_the_warning(self):
        self.client.force_login(self.admin)
        with email_url(None), pro_backend("django.core.mail.backends.console.EmailBackend"):
            content = self.client.get(reverse("pro_settings_email")).content.decode()
        self.assertIn("data-pro-email-not-sending", content)
        self.assertIn("Email is not configured to send", content)
        with email_url(None), pro_backend(SMTP, EMAIL_HOST="smtp.deploy.example", EMAIL_PORT=25):
            content = self.client.get(reverse("pro_settings_email")).content.decode()
        self.assertNotIn("data-pro-email-not-sending", content)
        self.assertIn("SMTP on smtp.deploy.example:25", content)

    def test_page_says_dd_email_url_overrides_the_saved_settings(self):
        self.save_row()
        self.client.force_login(self.admin)
        with email_url("smtp://mail.deploy.example:1025"), pro_backend(SMTP, EMAIL_HOST="mail.deploy.example",
                                                                       EMAIL_PORT=1025):
            content = self.client.get(reverse("pro_settings_email")).content.decode()
        self.assertIn("data-pro-email-override", content)
        self.assertIn("DD_EMAIL_URL is set on this deployment, so it overrides the settings below: email goes through "
                      "SMTP on mail.deploy.example:1025.", content)
        with email_url(None), pro_backend(SMTP):
            content = self.client.get(reverse("pro_settings_email")).content.decode()
        self.assertNotIn("data-pro-email-override", content)
        self.assertIn('data-pro-email-state="saved"', content)

    def test_get_has_no_writes(self):
        self.client.force_login(self.admin)
        for has_row in (False, True):
            if has_row:
                self.save_row()
            with email_url(None), CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse("pro_settings_email")).status_code)
            # Anywhere in the statement: pghistory prefixes writes to tracked tables with its own SELECT set_config
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, has_row)
            self.assertEqual(has_row, EmailSettings.objects.exists())

    def test_rail_and_hub_list_email_for_superusers_only(self):
        def keys(user):
            return [node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))]

        admin_keys = keys(self.admin)
        self.assertIn("system.email", admin_keys)
        self.assertEqual(admin_keys.index("system.login_banner") + 1, admin_keys.index("system.email"))
        for user in (self.staff, self.reader):
            self.assertNotIn("system.email", keys(user), user.username)
        system = next(g for g in shell_services.settings_hub(shell_services.build_nav(user=self.admin))["groups"]
                      if g["key"] == "system")
        tile = system["tiles"][-1]
        self.assertEqual(("system.email", "The SMTP server DefectDojo sends notifications and reports through."),
                         (tile["key"], str(tile["description"])))


class EmailSettingsSaveTest(EmailSettingsWorld):
    def post(self, typed=None, *, clear=False, **values):
        """Submit the form; ``typed`` is what the user types into Password, ``clear`` ticks Clear."""
        if typed is not None:
            values["password"] = typed
        if clear:
            values["clear_password"] = "on"
        self.client.force_login(self.admin)
        with self.captureOnCommitCallbacks(execute=True):
            return self.client.post(reverse("pro_settings_email"), self.form_data(**values))

    def test_password_is_encrypted_write_only_and_kept_replaced_or_cleared(self):
        response = self.post(SMTP_PASSWORD)
        self.assertRedirects(response, reverse("pro_settings_email"), fetch_redirect_response=False)
        row = EmailSettings.objects.get(pk=1)
        self.assertNotIn(SMTP_PASSWORD, row.password)
        self.assertEqual(SMTP_PASSWORD, prepare_for_view(row.password))
        self.assertEqual(("smtp.saved.example", "mailer", 2525, True, False, self.admin.id),
                         (row.host, row.username, row.port, row.use_tls, row.use_ssl, row.updated_by_id))
        first_change = row.password_updated_at
        self.assertIsNotNone(first_change)

        self.post(port="587")  # blank password: kept
        row.refresh_from_db()
        self.assertEqual((587, SMTP_PASSWORD, first_change), (row.port, prepare_for_view(row.password),
                                                              row.password_updated_at))

        self.post("a-new-password")  # replaced
        row.refresh_from_db()
        self.assertEqual("a-new-password", prepare_for_view(row.password))

        response = self.post("typed", clear=True)  # both: refused, nothing changes
        self.assertEqual(200, response.status_code)
        self.assertIn("Enter a new password or clear the saved one, not both.", response.content.decode())
        row.refresh_from_db()
        self.assertEqual("a-new-password", prepare_for_view(row.password))

        self.post(clear=True)  # cleared
        row.refresh_from_db()
        self.assertEqual("", row.password)

    def test_invalid_values_are_refused(self):
        for values, field_error in (({"use_ssl": "on"}, "Use TLS or SSL, not both."),
                                    ({"host": "smtp://smtp.example"}, "without a scheme, port, or path"),
                                    ({"host": "smtp.example:587"}, "without a scheme, port, or path"),
                                    ({"port": "70000"}, "Ensure this value is less than or equal to 65535."),
                                    ({"host": ""}, "This field is required.")):
            response = self.post(**values)
            self.assertEqual(200, response.status_code, values)
            self.assertIn(field_error, response.content.decode(), values)
            self.assertIn("Unable to update Email settings.", response.content.decode(), values)
        self.assertFalse(EmailSettings.objects.exists())

    def test_password_never_reaches_the_audit_history(self):
        from django.apps import apps  # noqa: PLC0415 -- the event model is registered by pghistory

        self.post(SMTP_PASSWORD)
        self.post("second-password-xyz")
        self.post(clear=True)
        event_model = apps.get_model("pro_governance", "EmailSettingsEvent")
        events = list(event_model.objects.order_by("pgh_id").values())
        self.assertEqual(3, len(events))
        stored = repr(events)
        for secret in (SMTP_PASSWORD, "second-password-xyz", "AES."):
            self.assertNotIn(secret, stored)
        # The audit trail still shows each password change, as password_updated_at
        self.assertEqual(3, len({e["password_updated_at"] for e in events}))

    def test_remove_returns_to_the_deployment_settings(self):
        self.save_row()
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(reverse("pro_settings_email_remove")).status_code)
        response = self.client.post(reverse("pro_settings_email_remove"))
        self.assertRedirects(response, reverse("pro_settings_email"), fetch_redirect_response=False)
        self.assertFalse(EmailSettings.objects.exists())
        with email_url(None), pro_backend(LOCMEM):
            self.assertIsNone(mail.saved_smtp_settings())
            self.assertIsInstance(get_connection(), LocmemBackend)


class EmailBackendTest(EmailSettingsWorld):

    """Every outbound path that uses get_connection() takes the configuration in force from mail.email_backend."""

    def assert_saved_server(self, instances, *, sent=True):
        self.assertTrue(instances)
        smtp = instances[-1]
        self.assertEqual(("smtp.saved.example", 2525, FakeSMTP), (smtp.host, smtp.port, type(smtp)))
        self.assertIn(("starttls",), smtp.calls)
        self.assertIn(("login", "mailer", SMTP_PASSWORD), smtp.calls)
        self.assertEqual(sent, any(call[0] == "sendmail" for call in smtp.calls))

    def test_saved_settings_reach_every_outbound_path(self):
        self.save_row()
        with email_url(None), pro_backend(SMTP, EMAIL_HOST="smtp.deploy.example", EMAIL_PORT=25), \
                fake_smtp() as instances:
            # django.core.mail.send_mail (the test email, OSS mail_admins-style senders)
            send_mail("s", "b", "from@example.com", ["to@example.com"], fail_silently=False)
            self.assert_saved_server(instances)
            # EmailMessage.send (Triage Engine emails, dojo/pro/rules/egress.py)
            EmailMessage("s", "b", "from@example.com", ["to@example.com"]).send(fail_silently=False)
            self.assert_saved_server(instances)
            # OSS notification mail: the fan-out's shared connection
            batch_connection = EmailNotificationManger(system_settings=None)._new_mail_connection()
            EmailMessage("s", "b", "from@example.com", ["to@example.com"], connection=batch_connection).send()
            self.assert_saved_server(instances)
            # OSS password reset: its clean() opens the connection when it is Django's SMTP backend
            count = len(instances)
            self.assertTrue(DojoPasswordResetForm(data={"email": "nobody@example.com"}).is_valid())
            self.assertEqual(count + 1, len(instances))
            self.assert_saved_server(instances, sent=False)
        self.assertNotIn("smtp.deploy.example", {smtp.host for smtp in instances})

    def test_saved_ssl_uses_smtp_ssl(self):
        self.save_row(use_tls=False, use_ssl=True, port=465)
        with email_url(None), pro_backend(SMTP), fake_smtp() as instances:
            send_mail("s", "b", "from@example.com", ["to@example.com"], fail_silently=False)
        self.assertEqual((FakeSMTPSSL, 465), (type(instances[-1]), instances[-1].port))
        self.assertNotIn(("starttls",), instances[-1].calls)

    def test_dd_email_url_overrides_the_saved_settings(self):
        self.save_row()
        with email_url("locmem://"), pro_backend(LOCMEM), fake_smtp() as instances:
            send_mail("s", "b", "from@example.com", ["to@example.com"], fail_silently=False)
            self.assertIsNone(mail.saved_smtp_settings())
        self.assertEqual([], instances)
        self.assertEqual(1, len(django_mail.outbox))

    def test_nothing_saved_keeps_the_deployment_backend(self):
        with email_url(None), pro_backend(LOCMEM), fake_smtp() as instances:
            send_mail("s", "b", "from@example.com", ["to@example.com"], fail_silently=False)
        self.assertEqual(([], 1), (instances, len(django_mail.outbox)))
        with email_url(None), pro_backend(SMTP, EMAIL_HOST="smtp.deploy.example", EMAIL_PORT=26,
                                          EMAIL_HOST_USER="", EMAIL_HOST_PASSWORD=""), fake_smtp() as instances:
            send_mail("s", "b", "from@example.com", ["to@example.com"], fail_silently=False)
        self.assertEqual(("smtp.deploy.example", 26), (instances[-1].host, instances[-1].port))
        self.assertFalse(any(call[0] == "login" for call in instances[-1].calls))


class EmailTestSendTest(EmailSettingsWorld):
    def test_test_email_is_dispatched_not_sent_inline(self):
        self.client.force_login(self.admin)
        with email_url(None), pro_backend(LOCMEM), fake_smtp() as instances, \
                patch("dojo.pro.governance.ui.views.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_settings_email_test"))
        self.assertRedirects(response, reverse("pro_settings_email"), fetch_redirect_response=False)
        dispatch.assert_called_once_with(send_test_email, self.admin.id, force_async=True)
        self.assertEqual(([], []), (instances, django_mail.outbox))
        self.assertFalse(DiagnosticEvent.objects.filter(operation="email.test").exists())

    def test_user_without_an_email_cannot_queue_a_test(self):
        self.admin.email = ""
        self.admin.save()
        self.client.force_login(self.admin)
        with email_url(None):
            page = self.client.get(reverse("pro_settings_email")).content.decode()
            with patch("dojo.pro.governance.ui.views.dojo_dispatch_task") as dispatch, \
                    self.captureOnCommitCallbacks(execute=True):
                response = self.client.post(reverse("pro_settings_email_test"), follow=True)
        dispatch.assert_not_called()
        self.assertIn("Add an email address to your profile to send a test.", page)
        self.assertIn("Add an email address to your profile to send a test.", response.content.decode())

    def test_test_email_task_sends_and_records_an_event(self):
        with email_url(None), pro_backend(LOCMEM):
            self.assertEqual("success", send_test_email(self.admin.id))
        self.assertEqual(1, len(django_mail.outbox))
        self.assertEqual(["em-admin@example.com"], django_mail.outbox[0].to)
        event = DiagnosticEvent.objects.get(operation="email.test")
        self.assertEqual(("notification", "success", self.admin.id), (event.source, event.status, event.actor_id))
        self.assertEqual("Email Connection Test Passed: sent to em-admin@example.com", event.summary)
        self.client.force_login(self.admin)
        with email_url(None):
            content = self.client.get(reverse("pro_settings_email")).content.decode()
        self.assertIn('data-pro-email-last-test="success"', content)

    def test_failed_test_email_never_reveals_the_password(self):
        self.save_row()
        reset_l1_cache()
        with email_url(None), pro_backend(SMTP), fake_smtp(), \
                self.assertLogs("dojo.pro.governance.mail", level="WARNING") as logs:
            # A server whose rejection quotes the credentials it was given
            FakeSMTP.login_error = smtplib.SMTPAuthenticationError(
                535, f"5.7.8 rejected mailer/{SMTP_PASSWORD}".encode())
            self.assertEqual("failed", send_test_email(self.admin.id))
        event = DiagnosticEvent.objects.get(operation="email.test")
        self.assertEqual("failed", event.status)
        self.assertIn("Connection Test Failed: SMTPAuthenticationError: (535", event.summary)
        self.assertIn("[redacted]", event.summary)
        for text in (event.summary, event.detail_message, repr(event.detail), "\n".join(logs.output)):
            self.assertNotIn(SMTP_PASSWORD, text)
        self.assertEqual([], django_mail.outbox)
