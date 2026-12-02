"""Multi-Factor Authentication (#32): enrolment, codes, settings, administrator reset and the remove_mfa command."""
import re
import time
from io import StringIO
from unittest.mock import patch

import pyotp
from django.apps import apps
from django.core.cache import cache
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, UserContactInfo
from dojo.pro.identity import mfa
from dojo.pro.identity.constants import CHALLENGE, SESSION_DEVICE, SESSION_PENDING_SECRET, SESSION_STAMP, SESSION_STATE
from dojo.pro.identity.models import MFADevice, MFARecoveryCode, MFASettings
from dojo.pro.shell import services as shell_services
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied

PASSWORD = "correct-horse-battery-staple"
NOTIFY = "dojo.pro.identity.mfa.create_notification"
KEY = re.compile(r'id="pro-mfa-key"[^>]*>([A-Z2-7]+)<')
CODES = re.compile(r"<li>([A-Z2-7]{5}-[A-Z2-7]{5})</li>")
WRITE = re.compile(r'\b(INSERT\s+INTO|UPDATE\s+"|DELETE\s+FROM)\b', re.IGNORECASE)
NOTHING_CHANGED = "has no multi-factor authentication set up. Nothing was changed."


def device_events(label):
    return apps.get_model("pro_identity", "MFADeviceEvent").objects.filter(pgh_label=label)


def totp_code(secret, offset=0):
    """The code of the current time step (plus ``offset``), never computed in the last second of a step."""
    totp = pyotp.TOTP(secret)
    if 30 - time.time() % 30 < 1.5:
        time.sleep(1.6)
    return totp.generate_otp(totp.timecode(mfa.timezone.now()) + offset)


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class MFAWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = cls.make_user("mfa-admin", is_superuser=True, is_staff=True, email="mfa-admin@example.com")
        cls.staff = cls.make_user("mfa-staff", is_staff=True)
        cls.reader = cls.make_user("mfa-reader", email="Mfa.Reader@Example.com")
        cls.other = cls.make_user("mfa-other")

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
    def enrol(user):
        """An enrolled device as mfa.enable stores it (encrypted secret, no step used yet) and ten recovery codes."""
        secret = mfa.new_secret()
        MFADevice.objects.create(user=user, secret=dojo_crypto_encrypt(secret), confirmed_at=mfa.timezone.now())
        return secret, mfa.issue_recovery_codes(user)

    def sign_in_verified(self, user):
        """A signed-in session that already passed the second factor."""
        self.client.force_login(user)
        session = self.client.session
        session[SESSION_STATE] = "ok"
        # As mfa.mark_verified leaves it: the stamp it was verified against and the device it was verified with
        session[SESSION_STAMP] = mfa.settings_stamp()
        session[SESSION_DEVICE] = mfa.current_device_id(user)
        session.save()


class MFASettingsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, MFAWorld):
    def test_enrol_verify_and_codes_shown_once(self):
        self.client.force_login(self.reader)
        page = self.client.post(reverse("pro_mfa_setup"), {"password": PASSWORD})
        self.assertEqual(200, page.status_code)
        self.assertContains(page, "<svg")
        secret = KEY.search(page.content.decode()).group(1)
        # A wrong code enables nothing
        wrong = self.client.post(reverse("pro_mfa_verify"), {"code": "000000" if totp_code(secret) != "000000" else "111111"})
        self.assertEqual(400, wrong.status_code)
        self.assertFalse(MFADevice.objects.filter(user=self.reader).exists())
        done = self.client.post(reverse("pro_mfa_verify"), {"code": totp_code(secret)})
        self.assertEqual(200, done.status_code)
        codes = CODES.findall(done.content.decode())
        self.assertEqual(10, len(set(codes)))
        self.assertTrue(MFADevice.objects.filter(user=self.reader).exists())
        self.assertEqual(10, MFARecoveryCode.objects.filter(user=self.reader, used_at__isnull=True).count())
        self.assertNotIn(SESSION_PENDING_SECRET, self.client.session)
        # Never shown again: the settings page has the count only, and a second verify has nothing to confirm
        settings_page = self.client.get(reverse("pro_mfa_settings")).content.decode()
        self.assertIn("10 recovery codes left.", settings_page)
        for code in codes:
            self.assertNotIn(code, settings_page)
        self.assertNotIn(secret, settings_page)
        again = self.client.post(reverse("pro_mfa_verify"), {"code": totp_code(secret, 1)})
        self.assertEqual(302, again.status_code)
        self.assertEqual([], CODES.findall(self.client.get(again.url).content.decode()))

    def test_enrolment_requires_current_password(self):
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_mfa_setup"), {"password": "wrong-password"})
        self.assertRedirects(response, reverse("pro_mfa_settings"), fetch_redirect_response=False)
        self.assertNotIn(SESSION_PENDING_SECRET, self.client.session)
        self.assertIn("Your current password is not correct.",
                      self.client.get(reverse("pro_mfa_settings")).content.decode())
        self.assertNotIn(SESSION_PENDING_SECRET, self.client.session)
        response = self.client.post(reverse("pro_mfa_setup"), {})
        self.assertEqual(302, response.status_code)
        self.assertNotIn(SESSION_PENDING_SECRET, self.client.session)
        response = self.client.post(reverse("pro_mfa_setup"), {"password": PASSWORD})
        self.assertEqual(200, response.status_code)
        self.assertIn(SESSION_PENDING_SECRET, self.client.session)

    def test_totp_replay_rejected(self):
        secret, _codes = self.enrol(self.reader)
        device = MFADevice.objects.get(user=self.reader)
        code = totp_code(secret)
        self.assertTrue(mfa.verify_totp(device, code))
        self.assertFalse(mfa.verify_totp(device, code))
        # An earlier step is refused once a later one was used
        self.assertTrue(mfa.verify_totp(device, totp_code(secret, 1)))
        self.assertFalse(mfa.verify_totp(device, totp_code(secret)))

    def test_recovery_code_single_use(self):
        _secret, codes = self.enrol(self.reader)
        self.assertTrue(mfa.verify_second_factor(self.reader, codes[0]))
        self.assertFalse(mfa.verify_second_factor(self.reader, codes[0]))
        # Case, spaces and the dash do not matter; the code is still consumed once
        loose = codes[1].replace("-", " ").lower()
        self.assertTrue(mfa.verify_second_factor(self.reader, loose))
        self.assertFalse(mfa.verify_second_factor(self.reader, codes[1]))
        # Another user's code is not this user's
        _other_secret, other_codes = self.enrol(self.other)
        self.assertFalse(mfa.verify_second_factor(self.reader, other_codes[0]))
        self.assertEqual(8, mfa.status_payload(self.reader)["recovery_codes_remaining"])

    def test_recovery_codes_stored_hashed(self):
        _secret, codes = self.enrol(self.reader)
        stored = list(MFARecoveryCode.objects.filter(user=self.reader).values_list("code_hash", flat=True))
        self.assertEqual(10, len(stored))
        plain = {c.replace("-", "") for c in codes}
        for value in stored:
            self.assertEqual(64, len(value))
            self.assertNotIn(value, plain)
            self.assertFalse(any(p in value for p in plain))

    def test_regenerate_requires_authenticator_code_and_replaces_all(self):
        secret, codes = self.enrol(self.reader)
        self.sign_in_verified(self.reader)
        before = set(MFARecoveryCode.objects.filter(user=self.reader).values_list("code_hash", flat=True))
        for code in (codes[0], "123456" if totp_code(secret) != "123456" else "654321", ""):
            self.assertEqual(302, self.client.post(reverse("pro_mfa_regenerate"), {"code": code}).status_code)
            self.assertEqual(before, set(MFARecoveryCode.objects.filter(user=self.reader).values_list("code_hash", flat=True)))
        self.assertIsNone(MFARecoveryCode.objects.get(user=self.reader, code_hash=mfa._recovery_hash(codes[0].replace("-", ""))).used_at)
        response = self.client.post(reverse("pro_mfa_regenerate"), {"code": totp_code(secret)})
        self.assertEqual(200, response.status_code)
        new_codes = CODES.findall(response.content.decode())
        self.assertEqual(10, len(new_codes))
        after = set(MFARecoveryCode.objects.filter(user=self.reader).values_list("code_hash", flat=True))
        self.assertEqual(10, len(after))
        self.assertEqual(set(), before & after)
        self.assertFalse(mfa.consume_recovery_code(self.reader, codes[1]))
        self.assertTrue(mfa.consume_recovery_code(self.reader, new_codes[0]))

    def test_disable_requires_a_code_and_notifies(self):
        _secret, codes = self.enrol(self.reader)
        self.sign_in_verified(self.reader)
        with patch(NOTIFY) as notify:
            response = self.client.post(reverse("pro_mfa_disable"), {"code": "ABCDE-ABCDE"})
            self.assertEqual(302, response.status_code)
            self.assertTrue(MFADevice.objects.filter(user=self.reader).exists())
            notify.assert_not_called()
            response = self.client.post(reverse("pro_mfa_disable"), {"code": codes[3]})
        self.assertEqual(302, response.status_code)
        self.assertFalse(MFADevice.objects.filter(user=self.reader).exists())
        self.assertFalse(MFARecoveryCode.objects.filter(user=self.reader).exists())
        notify.assert_called_once()
        self.assertEqual([self.reader], notify.call_args.kwargs["recipients"])
        self.assertIn("Disabled", self.client.get(reverse("pro_mfa_settings")).content.decode())

    def test_secret_encrypted_at_rest(self):
        self.client.force_login(self.reader)
        page = self.client.post(reverse("pro_mfa_setup"), {"password": PASSWORD})
        secret = KEY.search(page.content.decode()).group(1)
        pending = self.client.session[SESSION_PENDING_SECRET]
        self.assertNotIn(secret, pending)
        self.assertEqual(secret, prepare_for_view(pending))
        self.client.post(reverse("pro_mfa_verify"), {"code": totp_code(secret)})
        stored = MFADevice.objects.filter(user=self.reader).values_list("secret", flat=True).get()
        self.assertNotIn(secret, stored)
        self.assertTrue(stored.startswith("AES.2:"))
        self.assertEqual(secret, prepare_for_view(stored))
        # Write-only: neither the page nor the audit trail carries it
        self.assertNotIn(secret, self.client.get(reverse("pro_mfa_settings")).content.decode())
        event_fields = {f.name for f in apps.get_model("pro_identity", "MFADeviceEvent")._meta.fields}
        self.assertNotIn("secret", event_fields)

    def test_status_and_initial_contracts(self):
        self.client.force_login(self.reader)
        self.assertEqual({"mfa_enabled": False, "recovery_codes_remaining": 0},
                         self.client.get(reverse("pro_mfa_status")).json())
        self.assertEqual({"mfa_enabled": False, "initial": {"global_mfa_required": False}},
                         self.client.get(reverse("pro_mfa_settings_data")).json())
        _secret, codes = self.enrol(self.reader)
        mfa.consume_recovery_code(self.reader, codes[0])
        MFASettings.objects.create(pk=1, global_mfa_required=True)
        self.sign_in_verified(self.reader)
        self.assertEqual({"mfa_enabled": True, "recovery_codes_remaining": 9},
                         self.client.get(reverse("pro_mfa_status")).json())
        self.assertEqual({"mfa_enabled": True, "initial": {"global_mfa_required": True}},
                         self.client.get(reverse("pro_mfa_settings_data")).json())

    def test_get_writes_nothing_but_the_session(self):
        self.enrol(self.reader)
        self.sign_in_verified(self.reader)
        for url in (reverse("pro_mfa_settings"), reverse("pro_mfa_settings_data"), reverse("pro_mfa_status")):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code, url)
            # Searched anywhere in the statement: pghistory prefixes writes to tracked tables with its context SELECT
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)
        self.assertFalse(MFASettings.objects.exists())

    def test_settings_page_access_and_global_card(self):
        for user in (self.reader, self.staff, self.admin):
            self.client.force_login(user)
            page = self.client.get(reverse("pro_mfa_settings"))
            self.assertEqual(200, page.status_code, user)
            self.assertEqual(user.is_superuser, 'id="pro-mfa-global"' in page.content.decode(), user)
        for user in (self.reader, self.staff):
            self.client.force_login(user)
            assert_denied(self, self.client.post(reverse("pro_mfa_settings"), {"global_mfa_required": "on"}), user)
        self.assertFalse(MFASettings.objects.exists())
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_mfa_settings"), {"global_mfa_required": "on"})
        self.assertRedirects(response, reverse("pro_mfa_settings"), fetch_redirect_response=False)
        row = MFASettings.objects.get(pk=1)
        self.assertTrue(row.global_mfa_required)
        self.assertEqual(self.admin, row.updated_by)
        self.assertTrue(MFASettings.get().global_mfa_required)
        # The nav item shows for every signed-in user
        for user in (self.reader, self.admin):
            keys = {node["key"] for _s, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}
            self.assertIn("authorization.mfa", keys, user)

    def test_verification_is_rate_limited(self):
        secret, _codes = self.enrol(self.reader)
        wrong = "000000" if totp_code(secret) != "000000" else "111111"
        with override_settings(RATE_LIMITER_RATE="2/m", RATE_LIMITER_BLOCK=False):
            self.client.force_login(self.reader)
            self.assertEqual(CHALLENGE, self.client.session[SESSION_STATE])
            for _ in range(2):
                self.assertEqual(400, self.client.post(reverse("pro_mfa_challenge"), {"code": wrong}).status_code)
            response = self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret)})
            self.assertContains(response, "Too many attempts", status_code=400)
            self.assertEqual(CHALLENGE, self.client.session[SESSION_STATE])
        with override_settings(RATE_LIMITER_RATE="2/m", RATE_LIMITER_BLOCK=True):
            assert_denied(self, self.client.post(reverse("pro_mfa_challenge"), {"code": totp_code(secret)}))
            self.assertEqual(CHALLENGE, self.client.session[SESSION_STATE])
            # The token endpoint counts against the same per-account limit
            response = self.client.post("/api/v2/api-token-auth/", {"username": "mfa-reader", "password": PASSWORD,
                                                                    "mfa_code": totp_code(secret)})
            self.assertEqual(403, response.status_code)


class MFAResetTest(MFAWorld):
    def test_reset_by_superuser_returns_removed_flag(self):
        self.enrol(self.reader)
        self.client.force_login(self.admin)
        url = reverse("pro_mfa_reset_api", args=(self.reader.pk,))
        with patch(NOTIFY) as notify:
            first = self.client.post(url)
            second = self.client.post(url)
        self.assertEqual((200, {"removed": True}), (first.status_code, first.json()))
        self.assertEqual((200, {"removed": False}), (second.status_code, second.json()))
        self.assertFalse(MFADevice.objects.filter(user=self.reader).exists())
        self.assertFalse(MFARecoveryCode.objects.filter(user=self.reader).exists())
        notify.assert_called_once()
        self.assertEqual([self.reader], notify.call_args.kwargs["recipients"])
        # The UI action
        self.enrol(self.other)
        with patch(NOTIFY):
            response = self.client.post(reverse("pro_mfa_reset", args=(self.other.pk,)), follow=True)
        self.assertContains(response, "Multi-factor authentication was reset for mfa-other")
        self.assertFalse(MFADevice.objects.filter(user=self.other).exists())

    def test_reset_access_rules(self):
        self.enrol(self.reader)
        self.enrol(self.admin)
        cases = ((self.staff, self.reader), (self.admin, self.admin))
        for acting, target in cases:
            self.sign_in_verified(acting)
            assert_denied(self, self.client.post(reverse("pro_mfa_reset", args=(target.pk,))), (acting, target))
            self.assertEqual(403, self.client.post(reverse("pro_mfa_reset_api", args=(target.pk,))).status_code)
        MFASettings.objects.create(pk=1, admin_reset_enabled=False)
        self.sign_in_verified(self.admin)
        assert_denied(self, self.client.post(reverse("pro_mfa_reset", args=(self.reader.pk,))), "flag off")
        self.assertEqual(403, self.client.post(reverse("pro_mfa_reset_api", args=(self.reader.pk,))).status_code)
        self.assertEqual(2, MFADevice.objects.count())

    def test_reset_without_mfa_changes_nothing(self):
        self.client.force_login(self.admin)
        events = device_events("delete").count()
        with patch(NOTIFY) as notify:
            self.assertFalse(mfa.reset(self.reader, self.admin))
            response = self.client.post(reverse("pro_mfa_reset", args=(self.reader.pk,)), follow=True)
        notify.assert_not_called()
        self.assertContains(response, f"mfa-reader {NOTHING_CHANGED}")
        self.assertEqual(events, device_events("delete").count())

    def test_admin_reset_is_audited(self):
        self.enrol(self.reader)
        with patch(NOTIFY), self.assertLogs("dojo.pro.identity.mfa", "WARNING") as logs:
            self.assertTrue(mfa.reset(self.reader, self.admin))
        event = device_events("delete").get(user_id=self.reader.pk)
        self.assertIsNotNone(event.pgh_context)
        self.assertEqual("mfa-admin", event.pgh_context.metadata["mfa_reset_by"])
        self.assertEqual("mfa-reader", event.pgh_context.metadata["mfa_reset_user"])
        self.assertIn("reset by mfa-admin", "\n".join(logs.output))

    def test_remove_mfa_command(self):
        self.enrol(self.reader)
        out = StringIO()
        with patch(NOTIFY) as notify:
            with patch("builtins.input", return_value="n"):
                call_command("remove_mfa", "--username", "mfa-reader", stdout=out)
            self.assertTrue(MFADevice.objects.filter(user=self.reader).exists())
            self.assertIn("Cancelled", out.getvalue())
            with patch("builtins.input", return_value="y"):
                call_command("remove_mfa", "--email", "mfa.reader@example.COM", stdout=out)
            self.assertFalse(MFADevice.objects.filter(user=self.reader).exists())
            notify.assert_called_once()
            call_command("remove_mfa", "--user-id", str(self.reader.pk), "--no-input", stdout=out)
        self.assertIn(NOTHING_CHANGED, out.getvalue())
        event = device_events("delete").get(user_id=self.reader.pk)
        self.assertEqual("remove_mfa command", event.pgh_context.metadata["mfa_reset_by"])
        with self.assertRaises(CommandError):
            call_command("remove_mfa", "--username", "mfa-reader", "--email", "x@example.com", "--no-input")
        with self.assertRaises(CommandError):
            call_command("remove_mfa", "--username", "nobody", "--no-input")

    def test_reset_menu_item(self):
        self.client.force_login(self.admin)
        page = self.client.get(reverse("users")).content.decode()
        self.assertIn(f'id="resetMfa{self.reader.pk}"', page)
        self.assertNotIn(f'id="resetMfa{self.admin.pk}"', page)
        page = self.client.get(reverse("view_user", args=(self.reader.pk,))).content.decode()
        self.assertIn(f'id="resetMfa{self.reader.pk}"', page)
        self.assertNotIn('id="resetMfa', self.client.get(reverse("view_user", args=(self.admin.pk,))).content.decode())
        MFASettings.objects.create(pk=1, admin_reset_enabled=False)
        self.assertNotIn('id="resetMfa', self.client.get(reverse("users")).content.decode())
