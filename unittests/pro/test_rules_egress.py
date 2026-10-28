"""Triage Engine egress: the delivery ledger, SSRF-safe signed webhooks, retries, alerts, email, replay."""
import hashlib
import hmac
from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.core import mail
from django.utils import timezone

from dojo.models import Alerts, System_Settings
from dojo.pro.rules import services, tasks
from dojo.pro.rules.constants import Channel, DeliveryStatus, Mode
from dojo.pro.rules.models import RuleDelivery
from dojo.utils import dojo_crypto_encrypt
from dojo.utils_ssrf import SSRFError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin

SESSION = "dojo.pro.rules.egress.make_ssrf_safe_session"
VALIDATE = "dojo.pro.rules.egress.validate_url_for_ssrf"
TASKS_DISPATCH = "dojo.pro.rules.tasks.dojo_dispatch_task"


def fake_session(status=200, error=None):
    session = MagicMock()
    if error:
        session.post.side_effect = error
    else:
        session.post.return_value = MagicMock(status_code=status)
    return session


class EgressTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_webhooks_notifications = True
        settings.enable_mail_notifications = True
        settings.save()

    def webhook(self, **fields):
        values = {"channel": Channel.WEBHOOK, "mode": Mode.LIVE, "status": DeliveryStatus.PENDING,
                  "destination": {"url": "https://hooks.example.com/x"}, "payload": {"count": 1, "findings": []},
                  "rule_name": "R", "node_id": "n2"}
        values.update(fields)
        return RuleDelivery.objects.create(**values)

    def test_webhook_is_signed_and_sent_through_the_ssrf_safe_session(self):
        delivery = self.webhook(signing_secret=dojo_crypto_encrypt("topsecret"))
        session = fake_session()
        with patch(SESSION, return_value=session), patch(VALIDATE) as validate:
            self.assertEqual(DeliveryStatus.SENT, tasks.dispatch_delivery(delivery.id))
        validate.assert_called_once_with("https://hooks.example.com/x")
        kwargs = session.post.call_args.kwargs
        expected = hmac.new(b"topsecret", kwargs["data"], hashlib.sha256).hexdigest()
        self.assertEqual(f"sha256={expected}", kwargs["headers"]["X-DefectDojo-Signature"])
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(10, kwargs["timeout"])
        delivery.refresh_from_db()
        self.assertEqual((DeliveryStatus.SENT, 1), (delivery.status, delivery.attempts))
        self.assertIsNotNone(delivery.sent_at)
        self.assertIsNotNone(delivery.dispatched_at)

    def test_blocked_destination_is_dead_without_retry(self):
        delivery = self.webhook(destination={"url": "http://169.254.169.254/latest"})
        with patch(VALIDATE, side_effect=SSRFError("link-local address")), patch(SESSION) as session, \
                patch(TASKS_DISPATCH) as dispatch:
            tasks.dispatch_delivery(delivery.id)
        session.assert_not_called()
        dispatch.assert_not_called()
        delivery.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, delivery.status)
        self.assertIn("Blocked destination", delivery.last_error)

    def test_transient_failures_retry_with_backoff_then_die(self):
        delivery = self.webhook()
        with patch(SESSION, return_value=fake_session(status=503)), patch(VALIDATE), patch(TASKS_DISPATCH) as dispatch:
            tasks.dispatch_delivery(delivery.id)
        delivery.refresh_from_db()
        self.assertEqual((DeliveryStatus.FAILED, 1), (delivery.status, delivery.attempts))
        self.assertEqual(60, dispatch.call_args.kwargs["countdown"])
        RuleDelivery.objects.filter(id=delivery.id).update(attempts=5)
        with patch(SESSION, return_value=fake_session(error=ConnectionError("down"))), patch(VALIDATE), \
                patch(TASKS_DISPATCH) as dispatch:
            tasks.dispatch_delivery(delivery.id)
        dispatch.assert_not_called()
        delivery.refresh_from_db()
        self.assertEqual((DeliveryStatus.DEAD, 6), (delivery.status, delivery.attempts))

    def test_switched_off_channel_is_skipped_with_reason(self):
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_webhooks_notifications = False
        settings.save()
        delivery = self.webhook()
        with patch(SESSION) as session:
            tasks.dispatch_delivery(delivery.id)
        session.assert_not_called()
        delivery.refresh_from_db()
        self.assertEqual(DeliveryStatus.SKIPPED, delivery.status)
        self.assertIn("switched off", delivery.last_error)

    def test_simulated_rows_are_never_sent(self):
        delivery = self.webhook(mode=Mode.SIMULATE, status=DeliveryStatus.SIMULATED)
        with patch(SESSION) as session:
            self.assertIsNone(tasks.dispatch_delivery(delivery.id))
        session.assert_not_called()

    def test_alert_and_email_use_oss_notification_machinery(self):
        alert = RuleDelivery.objects.create(channel=Channel.ALERT, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
                                            destination={"recipients": [self.reader.username]},
                                            payload={"title": "Triage Engine: R", "description": "2 finding(s)",
                                                     "url": "/rules-engine-v2/runs"})
        tasks.dispatch_delivery(alert.id)
        self.assertEqual(["Triage Engine: R"], list(Alerts.objects.filter(user_id=self.reader).values_list("title", flat=True)))
        email = RuleDelivery.objects.create(channel=Channel.EMAIL, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
                                            destination={"recipients": ["sec@example.com"]},
                                            payload={"subject": "Weekly", "body": "3 finding(s)", "url": None})
        tasks.dispatch_delivery(email.id)
        email.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, email.status)
        self.assertEqual(["sec@example.com"], mail.outbox[0].to)
        self.assertIn("3 finding(s)", mail.outbox[0].body)

    def test_replay_requeues_failed_live_rows_only(self):
        dead = self.webhook(status=DeliveryStatus.DEAD, attempts=6, last_error="down")
        with patch("dojo.pro.rules.services._dispatch_deliveries") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            services.replay_delivery(dead, self.admin)
        dispatch.assert_called_once_with([dead.id])
        dead.refresh_from_db()
        self.assertEqual((DeliveryStatus.PENDING, 0, self.admin), (dead.status, dead.attempts, dead.replayed_by))
        simulated = self.webhook(mode=Mode.SIMULATE, status=DeliveryStatus.SIMULATED)
        with self.assertRaises(ValueError):
            services.replay_delivery(simulated, self.admin)


class DeliverySweepTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def webhook(self, **fields):
        values = {
            "channel": Channel.WEBHOOK,
            "mode": Mode.LIVE,
            "status": DeliveryStatus.DISPATCHED,
            "destination": {"url": "https://hooks.example.com/x"},
            "payload": {"count": 1, "findings": []},
            "rule_name": "R",
            "node_id": "n2",
            "attempts": 1,
        }
        values.update(fields)
        return RuleDelivery.objects.create(**values)

    def test_stalled_dispatched_becomes_dead(self):
        stalled = self.webhook(dispatched_at=timezone.now() - timedelta(hours=7))
        count = tasks.sweep_stalled_deliveries()
        self.assertEqual(1, count)
        stalled.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, stalled.status)
        self.assertIn("No confirmation within 6 hours", stalled.last_error)

    def test_recent_dispatched_untouched(self):
        recent = self.webhook(dispatched_at=timezone.now() - timedelta(hours=1))
        count = tasks.sweep_stalled_deliveries()
        self.assertEqual(0, count)
        recent.refresh_from_db()
        self.assertEqual(DeliveryStatus.DISPATCHED, recent.status)

    def test_sent_and_simulated_untouched(self):
        sent = self.webhook(
            status=DeliveryStatus.SENT,
            dispatched_at=timezone.now() - timedelta(hours=8),
            sent_at=timezone.now() - timedelta(hours=8),
        )
        simulated = self.webhook(
            mode=Mode.SIMULATE,
            status=DeliveryStatus.SIMULATED,
            dispatched_at=timezone.now() - timedelta(hours=8),
        )
        count = tasks.sweep_stalled_deliveries()
        self.assertEqual(0, count)
        sent.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, sent.status)
        simulated.refresh_from_db()
        self.assertEqual(DeliveryStatus.SIMULATED, simulated.status)

    def test_legacy_row_without_timestamp_swept(self):
        stalled = self.webhook(dispatched_at=None)
        RuleDelivery.objects.filter(id=stalled.id).update(created_at=timezone.now() - timedelta(hours=8))
        count = tasks.sweep_stalled_deliveries()
        self.assertEqual(1, count)
        stalled.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, stalled.status)
        self.assertIn("No confirmation within 6 hours", stalled.last_error)

    def test_swept_row_is_replayable(self):
        stalled = self.webhook(dispatched_at=timezone.now() - timedelta(hours=7))
        tasks.sweep_stalled_deliveries()
        stalled.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, stalled.status)

        with patch("dojo.pro.rules.services._dispatch_deliveries") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            services.replay_delivery(stalled, self.admin)
        dispatch.assert_called_once_with([stalled.id])
        stalled.refresh_from_db()
        self.assertEqual((DeliveryStatus.PENDING, 0, self.admin), (stalled.status, stalled.attempts, stalled.replayed_by))
