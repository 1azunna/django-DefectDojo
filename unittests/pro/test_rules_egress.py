"""Triage Engine egress: the delivery ledger, SSRF-safe signed webhooks, retries, alerts, email, replay."""
import hashlib
import hmac
import json
from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.core import mail
from django.utils import timezone

from dojo.models import Alerts, System_Settings
from dojo.pro.rules import services, tasks
from dojo.pro.rules.constants import Channel, DeliveryStatus, Fidelity, Mode
from dojo.pro.rules.models import RuleDelivery
from dojo.pro.rules.services import RuleValidationError
from dojo.utils import dojo_crypto_encrypt
from dojo.utils_ssrf import SSRFError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin, manual

SESSION = "dojo.pro.rules.egress.make_ssrf_safe_session"
VALIDATE = "dojo.pro.rules.egress.validate_url_for_ssrf"
TASKS_DISPATCH = "dojo.pro.rules.tasks.dojo_dispatch_task"


def fake_session(status=200, error=None, json_data=None):
    session = MagicMock()
    if error:
        session.post.side_effect = error
    else:
        resp = MagicMock(status_code=status)
        if json_data is not None:
            resp.json.return_value = json_data
        session.post.return_value = resp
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


class SlackTeamsEgressTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.f1 = cls.make_finding(cls.test_a, "Critical", title="Finding <One> & More")
        cls.f2 = cls.make_finding(cls.test_a, "High", title="Finding Two")

    def setUp(self):
        super().setUp()
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_slack_notifications = True
        settings.slack_token = "xoxb-test-token"
        settings.slack_channel = "#security"
        settings.enable_msteams_notifications = True
        settings.msteams_url = "https://example.webhook.office.com/webhookb2/teams"
        settings.webhooks_notifications_timeout = 10
        settings.save()

    def test_simulate_records_slack_digest_without_sending(self):
        rule = self.save(
            manual(),
            ("notify.slack", {"destination": "#security", "per_item": False, "digest_count": 10,
                              "message": "{{finding.severity}}: {{finding.title}} ({{product.name}})"}),
            name="Slack Digest Rule", mode=Mode.SIMULATE,
        )
        with patch(SESSION) as session:
            run = self.run_rule(rule)
        session.assert_not_called()
        deliveries = list(RuleDelivery.objects.filter(run_id=run.id))
        self.assertEqual(1, len(deliveries))
        d = deliveries[0]
        self.assertEqual(Channel.SLACK, d.channel)
        self.assertEqual(Mode.SIMULATE, d.mode)
        self.assertEqual(DeliveryStatus.SIMULATED, d.status)
        self.assertEqual("#security", d.target)
        self.assertEqual(Fidelity.EXACT, d.payload_fidelity)
        self.assertEqual("#security", d.payload.get("channel"))
        self.assertIn("blocks", d.payload)
        blocks = d.payload["blocks"]
        self.assertEqual("header", blocks[0]["type"])
        found_crit = any("&lt;One&gt; &amp; More" in b.get("text", {}).get("text", "") for b in blocks if b["type"] == "section")
        self.assertTrue(found_crit)

    def test_per_item_writes_one_row_per_finding(self):
        rule = self.save(
            manual(),
            ("notify.slack", {"destination": "#sec", "per_item": True,
                              "message": "{{finding.severity}}: {{finding.title}}"}),
            name="Slack Per Item Rule", mode=Mode.SIMULATE,
        )
        run = self.run_rule(rule)
        deliveries = list(RuleDelivery.objects.filter(run_id=run.id).order_by("id"))
        self.assertEqual(2, len(deliveries))
        for d in deliveries:
            self.assertEqual(Channel.SLACK, d.channel)
            self.assertEqual(Fidelity.EXACT, d.payload_fidelity)
            self.assertIsNotNone(d.finding)
            self.assertIn(d.finding.title[:30], d.title)

    def test_slack_send_posts_through_ssrf_session(self):
        delivery = RuleDelivery.objects.create(
            channel=Channel.SLACK, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"channel": "#sec"}, payload={"text": "hi", "blocks": []},
            rule_name="R", node_id="n1",
        )
        session = fake_session(status=200, json_data={"ok": True, "ts": "1234567890.123456"})
        with patch(SESSION, return_value=session), patch(VALIDATE) as validate:
            status = tasks.dispatch_delivery(delivery.id)
        self.assertEqual(DeliveryStatus.SENT, status)
        validate.assert_called_once_with("https://slack.com/api/chat.postMessage")
        session.post.assert_called_once()
        args, kwargs = session.post.call_args
        self.assertEqual("https://slack.com/api/chat.postMessage", args[0])
        self.assertEqual("Bearer xoxb-test-token", kwargs["headers"]["Authorization"])
        delivery.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, delivery.status)
        self.assertEqual("1234567890.123456", delivery.external_ref)
        self.assertEqual({"status_code": 200, "ts": "1234567890.123456"}, delivery.response)

    def test_slack_invalid_auth_is_dead(self):
        delivery = RuleDelivery.objects.create(
            channel=Channel.SLACK, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"channel": "#sec"}, payload={"text": "hi"},
            rule_name="R", node_id="n1",
        )
        session = fake_session(status=200, json_data={"ok": False, "error": "invalid_auth"})
        with patch(SESSION, return_value=session), patch(VALIDATE):
            tasks.dispatch_delivery(delivery.id)
        delivery.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, delivery.status)
        self.assertIn("invalid_auth", delivery.last_error)

    def test_slack_ratelimit_retries(self):
        delivery = RuleDelivery.objects.create(
            channel=Channel.SLACK, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"channel": "#sec"}, payload={"text": "hi"},
            rule_name="R", node_id="n1",
        )
        session = fake_session(status=429)
        with patch(SESSION, return_value=session), patch(VALIDATE), patch(TASKS_DISPATCH) as dispatch:
            tasks.dispatch_delivery(delivery.id)
        delivery.refresh_from_db()
        self.assertEqual((DeliveryStatus.FAILED, 1), (delivery.status, delivery.attempts))
        self.assertEqual(60, dispatch.call_args.kwargs["countdown"])

    def test_teams_blocked_url_is_dead(self):
        settings = System_Settings.objects.get(no_cache=True)
        settings.msteams_url = "http://169.254.169.254/teams"
        settings.save()
        delivery = RuleDelivery.objects.create(
            channel=Channel.MSTEAMS, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={}, payload={"type": "message", "attachments": []},
            rule_name="R", node_id="n1",
        )
        with patch(VALIDATE, side_effect=SSRFError("link-local address")), patch(SESSION) as session:
            tasks.dispatch_delivery(delivery.id)
        session.assert_not_called()
        delivery.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, delivery.status)
        self.assertIn("Blocked destination", delivery.last_error)

    def test_disabled_channel_skipped_with_reason(self):
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_slack_notifications = False
        settings.enable_msteams_notifications = False
        settings.save()

        slack_d = RuleDelivery.objects.create(
            channel=Channel.SLACK, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"channel": "#sec"}, payload={"text": "hi"},
            rule_name="R", node_id="n1",
        )
        with patch(SESSION) as session:
            tasks.dispatch_delivery(slack_d.id)
        session.assert_not_called()
        slack_d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SKIPPED, slack_d.status)
        self.assertIn("switched off", slack_d.last_error)

        teams_d = RuleDelivery.objects.create(
            channel=Channel.MSTEAMS, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={}, payload={"type": "message"},
            rule_name="R", node_id="n1",
        )
        with patch(SESSION) as session:
            tasks.dispatch_delivery(teams_d.id)
        session.assert_not_called()
        teams_d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SKIPPED, teams_d.status)
        self.assertIn("switched off", teams_d.last_error)

    def test_token_never_in_payload_or_response(self):
        secret_token = "top-secret-token-12345"
        settings = System_Settings.objects.get(no_cache=True)
        settings.slack_token = secret_token
        settings.save()

        rule = self.save(
            manual(),
            ("notify.slack", {"destination": "#secret-chan", "message": "msg"}),
            name="Slack Secret Rule", mode=Mode.SIMULATE,
        )
        run = self.run_rule(rule)
        d = RuleDelivery.objects.get(run_id=run.id)
        self.assertNotIn(secret_token, json.dumps(d.destination))
        self.assertNotIn(secret_token, json.dumps(d.payload))

        d.mode = Mode.LIVE
        d.status = DeliveryStatus.PENDING
        d.save()
        session = fake_session(status=200, json_data={"ok": True, "ts": "111.222"})
        with patch(SESSION, return_value=session), patch(VALIDATE):
            tasks.dispatch_delivery(d.id)
        d.refresh_from_db()
        self.assertNotIn(secret_token, json.dumps(d.response))

    def test_unavailable_node_refused_on_enabled_save(self):
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_slack_notifications = False
        settings.save()

        with self.assertRaises(RuleValidationError) as exc:
            self.save(
                manual(),
                ("notify.slack", {"destination": "#alerts"}),
                name="Slack When Disabled", enabled=True,
            )
        self.assertTrue(any("switched off" in str(e) for e in exc.exception.errors))

        # But saving disabled rule is permitted
        rule = self.save(
            manual(),
            ("notify.slack", {"destination": "#alerts"}),
            name="Slack When Disabled Draft", enabled=False,
        )
        self.assertIsNotNone(rule.id)
