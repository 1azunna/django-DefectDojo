"""Triage Engine egress: the delivery ledger, SSRF-safe signed webhooks, retries, alerts, email, replay."""
import hashlib
import hmac
import json
from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.core import mail
from django.utils import timezone

from dojo.models import Alerts, Finding, Finding_Group, JIRA_Instance, JIRA_Issue, JIRA_Project, System_Settings
from dojo.pro.rules import nodes, services, tasks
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

    def test_teams_connection_error_does_not_leak_url_query_secret(self):
        import requests  # noqa: PLC0415
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_msteams_notifications = True
        settings.msteams_url = "https://webhook.office.com/webhookb2/uuid/IncomingWebhook/token?sig=VERY_SECRET_SIGNING_KEY"
        settings.save()
        delivery = RuleDelivery.objects.create(
            channel=Channel.MSTEAMS, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={}, payload={"type": "message", "attachments": []},
            rule_name="R", node_id="n1",
        )
        fake_conn_error = requests.exceptions.ConnectionError(
            "HTTPSConnectionPool(host='webhook.office.com', port=443): Max retries exceeded with url: "
            "/webhookb2/uuid/IncomingWebhook/token?sig=VERY_SECRET_SIGNING_KEY (Caused by NewConnectionError)",
        )
        with patch(SESSION, return_value=fake_session(error=fake_conn_error)), patch(VALIDATE), \
                patch(TASKS_DISPATCH):
            tasks.dispatch_delivery(delivery.id)
        delivery.refresh_from_db()
        self.assertEqual(DeliveryStatus.FAILED, delivery.status)
        self.assertNotIn("VERY_SECRET_SIGNING_KEY", delivery.last_error)
        self.assertNotIn("sig=", delivery.last_error)
        self.assertIn("ConnectionError", delivery.last_error)
        self.assertIn("webhook.office.com", delivery.last_error)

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


class JiraEgressTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.jira_instance = JIRA_Instance.objects.create(
            configuration_name="Test Jira",
            url="https://jira.example.com",
            username="jira-user",
            password="jira-password",  # noqa: S106
            default_issue_type="Bug",
            epic_name_id=10011,
            open_status_key=11,
            close_status_key=31,
            info_mapping_severity="Lowest",
            low_mapping_severity="Low",
            medium_mapping_severity="Medium",
            high_mapping_severity="High",
            critical_mapping_severity="Highest",
        )
        cls.jira_project = JIRA_Project.objects.create(
            jira_instance=cls.jira_instance,
            product=cls.asset_a,
            project_key="SEC",
            enabled=True,
        )

    def setUp(self):
        super().setUp()
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_jira = True
        settings.save()

    def test_simulate_writes_rows_and_never_pushes(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding One")
        rule = self.save(
            manual(),
            ("ticket.jira", {"skip_existing": True, "update_existing": False}),
            name="Jira Simulate Rule", mode=Mode.SIMULATE,
        )
        with patch("dojo.jira.services.push") as mock_push:
            run = self.run_rule(rule)
        mock_push.assert_not_called()

        deliveries = list(RuleDelivery.objects.filter(run_id=run.id))
        self.assertEqual(1, len(deliveries))
        d = deliveries[0]
        self.assertEqual(Channel.JIRA, d.channel)
        self.assertEqual(DeliveryStatus.SIMULATED, d.status)
        self.assertEqual(Mode.SIMULATE, d.mode)
        self.assertEqual(Fidelity.DOJO_REQUEST, d.payload_fidelity)
        self.assertEqual("SEC", d.target)
        self.assertEqual("Finding One", d.title)
        self.assertEqual(f.id, d.payload.get("finding_id"))
        self.assertEqual("create", d.payload.get("operation"))
        self.assertEqual("SEC", d.payload.get("jira_project"))
        self.assertEqual("Finding One", d.payload.get("summary"))

    def test_live_push_sets_reference(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Live")
        rule = self.save(
            manual(),
            ("ticket.jira", {"skip_existing": True, "update_existing": False}),
            name="Jira Live Rule", mode=Mode.LIVE,
        )
        run = self.run_rule(rule)
        d = RuleDelivery.objects.get(run_id=run.id)
        self.assertEqual(DeliveryStatus.PENDING, d.status)

        mock_issue = MagicMock(jira_key="SEC-100")
        with patch("dojo.jira.services.push", return_value=(True, "Created SEC-100")) as mock_push, \
             patch("dojo.jira.services.push_succeeded", return_value=True), \
             patch("dojo.jira.services.get_issue", return_value=mock_issue), \
             patch("dojo.jira.services.get_url", return_value="https://jira.example.com/browse/SEC-100"):
            status = tasks.dispatch_delivery(d.id)

        self.assertEqual(DeliveryStatus.SENT, status)
        mock_push.assert_called_once_with(f, force_sync=True)
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, d.status)
        self.assertEqual("SEC-100", d.external_ref)
        self.assertEqual("https://jira.example.com/browse/SEC-100", d.external_url)
        self.assertEqual({"operation": "create", "jira_key": "SEC-100"}, d.response)

    def test_jira_delivery_locks_finding_and_skips_when_issue_exists(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Concurrent")
        d1 = RuleDelivery.objects.create(
            channel=Channel.JIRA, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"project_key": "SEC"}, payload={"operation": "create", "finding_id": f.id},
            rule_name="R1", node_id="n1", finding_id=f.id,
        )
        d2 = RuleDelivery.objects.create(
            channel=Channel.JIRA, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"project_key": "SEC"}, payload={"operation": "create", "finding_id": f.id},
            rule_name="R2", node_id="n2", finding_id=f.id,
        )
        mock_issue = MagicMock(jira_key="SEC-101")
        push_called = 0

        def fake_push(finding, **kwargs):
            nonlocal push_called
            push_called += 1
            JIRA_Issue.objects.create(finding=finding, jira_key="SEC-101", jira_id="5101", jira_project=self.jira_project)
            return (True, "Created SEC-101")

        with patch("dojo.jira.services.push", side_effect=fake_push), \
             patch("dojo.jira.services.push_succeeded", return_value=True), \
             patch("dojo.jira.services.get_issue", return_value=mock_issue), \
             patch("dojo.jira.services.get_url", return_value="https://jira.example.com/browse/SEC-101"), \
             patch.object(Finding.objects, "select_for_update", wraps=Finding.objects.select_for_update) as mock_sfu:
            status1 = tasks.dispatch_delivery(d1.id)
            status2 = tasks.dispatch_delivery(d2.id)

        mock_sfu.assert_called()
        self.assertEqual(1, push_called)
        self.assertEqual(DeliveryStatus.SENT, status1)
        self.assertEqual(DeliveryStatus.SKIPPED, status2)
        d2.refresh_from_db()
        self.assertIn("already has a Jira issue", d2.last_error)

    def test_no_project_is_skipped_row_with_reason(self):
        # asset_b has no Jira project
        self.make_finding(self.test_b, severity="High", title="Finding No Project")
        rule = self.save(
            manual(products=[self.asset_b.id]),
            ("ticket.jira", {"skip_existing": True, "update_existing": False}),
            name="Jira No Project Rule", mode=Mode.SIMULATE,
        )
        run = self.run_rule(rule)
        deliveries = list(RuleDelivery.objects.filter(run_id=run.id))
        self.assertEqual(1, len(deliveries))
        d = deliveries[0]
        self.assertEqual(DeliveryStatus.SKIPPED, d.status)
        self.assertIn("No Jira project is configured", d.last_error)

        node_trace = run.nodes.filter(node_type="ticket.jira").first()
        self.assertIsNotNone(node_trace)
        self.assertEqual(1, node_trace.summary.get("skipped_no_project"))
        self.assertEqual(1, node_trace.summary.get("recorded"))

    def test_existing_issue_counted_not_recorded(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding With Issue")
        JIRA_Issue.objects.create(finding=f, jira_key="SEC-50", jira_id="5000", jira_project=self.jira_project)

        rule = self.save(
            manual(),
            ("ticket.jira", {"skip_existing": True, "update_existing": False}),
            name="Jira Skip Existing Rule", mode=Mode.SIMULATE,
        )
        run = self.run_rule(rule)
        deliveries = list(RuleDelivery.objects.filter(run_id=run.id))
        self.assertEqual(0, len(deliveries))

        node_trace = run.nodes.filter(node_type="ticket.jira").first()
        self.assertEqual(1, node_trace.summary.get("skipped_already_ticketed"))
        self.assertEqual(0, node_trace.summary.get("recorded"))

    def test_update_existing_pushes_update(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding To Update")
        issue = JIRA_Issue.objects.create(finding=f, jira_key="SEC-51", jira_id="5001", jira_project=self.jira_project)

        rule = self.save(
            manual(),
            ("ticket.jira", {"skip_existing": False, "update_existing": True}),
            name="Jira Update Existing Rule", mode=Mode.LIVE,
        )
        run = self.run_rule(rule)
        deliveries = list(RuleDelivery.objects.filter(run_id=run.id))
        self.assertEqual(1, len(deliveries))
        d = deliveries[0]
        self.assertEqual("update", d.payload.get("operation"))

        with patch("dojo.jira.services.push", return_value=(True, "Updated SEC-51")) as mock_push, \
             patch("dojo.jira.services.push_succeeded", return_value=True), \
             patch("dojo.jira.services.get_issue", return_value=issue), \
             patch("dojo.jira.services.get_url", return_value="https://jira.example.com/browse/SEC-51"):
            tasks.dispatch_delivery(d.id)

        mock_push.assert_called_once_with(f, force_sync=True)
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, d.status)
        self.assertEqual("SEC-51", d.external_ref)
        self.assertEqual({"operation": "update", "jira_key": "SEC-51"}, d.response)

    def test_push_failure_retries_then_dead(self):
        self.make_finding(self.test_a, severity="High", title="Finding Fail")
        rule = self.save(
            manual(),
            ("ticket.jira", {"skip_existing": True, "update_existing": False}),
            name="Jira Fail Rule", mode=Mode.LIVE,
        )
        run = self.run_rule(rule)
        d = RuleDelivery.objects.get(run_id=run.id)

        # Attempt 1: fail and retry
        with patch("dojo.jira.services.push", return_value=(False, "Jira connection timeout")), \
             patch("dojo.jira.services.push_succeeded", return_value=False), \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        self.assertEqual(DeliveryStatus.FAILED, status)
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.FAILED, d.status)
        self.assertIn("Jira connection timeout", d.last_error)
        mock_dispatch.assert_called_once()

        # Final attempt: reaches max_attempts and dies
        d.attempts = d.max_attempts - 1
        d.status = DeliveryStatus.PENDING
        d.save()
        with patch("dojo.jira.services.push", return_value=(False, "Jira server down")), \
             patch("dojo.jira.services.push_succeeded", return_value=False):
            status = tasks.dispatch_delivery(d.id)

        self.assertEqual(DeliveryStatus.DEAD, status)
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.DEAD, d.status)
        self.assertIn("Jira server down", d.last_error)

    def test_partial_failure(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Partial")
        d = RuleDelivery.objects.create(
            channel=Channel.JIRA, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"project_key": "SEC"}, payload={"operation": "create", "finding_id": f.id},
            rule_name="R_Partial", node_id="n_partial", finding_id=f.id,
        )

        def partial_push(finding, **kwargs):
            JIRA_Issue.objects.create(finding=finding, jira_key="SEC-PARTIAL-1", jira_id="9001", jira_project=self.jira_project)
            return (False, "Issue created but label update failed")

        with patch("dojo.jira.services.push", side_effect=partial_push), \
             patch("dojo.jira.services.push_succeeded", return_value=False), \
             patch("dojo.jira.services.get_issue_url", return_value="https://jira.example.com/browse/SEC-PARTIAL-1"), \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        mock_dispatch.assert_not_called()
        self.assertEqual(DeliveryStatus.SENT, status)
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, d.status)
        self.assertEqual("SEC-PARTIAL-1", d.external_ref)
        self.assertEqual("https://jira.example.com/browse/SEC-PARTIAL-1", d.external_url)
        self.assertIn("SEC-PARTIAL-1", d.last_error)
        self.assertIn("follow-up step failed", d.last_error)

    def test_partial_failure_grouped(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Group Partial")
        fg = Finding_Group.objects.create(name="Partial Group", creator=self.admin, test=self.test_a)
        fg.findings.add(f)
        d = RuleDelivery.objects.create(
            channel=Channel.JIRA, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"project_key": "SEC"}, payload={"operation": "create", "finding_id": f.id},
            rule_name="R_Group_Partial", node_id="n_grp_partial", finding_id=f.id,
        )

        def partial_push_grp(finding, **kwargs):
            JIRA_Issue.objects.create(finding_group=fg, jira_key="SEC-GRP-1", jira_id="9002", jira_project=self.jira_project)
            return (False, "Group issue created but comment failed")

        with patch("dojo.jira.services.push", side_effect=partial_push_grp), \
             patch("dojo.jira.services.push_succeeded", return_value=False), \
             patch("dojo.jira.services.get_issue_url", return_value="https://jira.example.com/browse/SEC-GRP-1"), \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        mock_dispatch.assert_not_called()
        self.assertEqual(DeliveryStatus.SENT, status)
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, d.status)
        self.assertEqual("SEC-GRP-1", d.external_ref)
        self.assertEqual("https://jira.example.com/browse/SEC-GRP-1", d.external_url)
        self.assertIn("SEC-GRP-1", d.last_error)
        self.assertIn("follow-up step failed", d.last_error)

    def test_group_lock_order(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Lock Order")
        fg = Finding_Group.objects.create(name="Lock Order Group", creator=self.admin, test=self.test_a)
        fg.findings.add(f)
        d = RuleDelivery.objects.create(
            channel=Channel.JIRA, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"project_key": "SEC"}, payload={"operation": "create", "finding_id": f.id},
            rule_name="R_Lock", node_id="n_lock", finding_id=f.id,
        )

        locks_acquired = []
        orig_finding_sfu = Finding.objects.select_for_update
        orig_group_sfu = Finding_Group.objects.select_for_update

        def wrap_finding_sfu(*args, **kwargs):
            locks_acquired.append("finding")
            return orig_finding_sfu(*args, **kwargs)

        def wrap_group_sfu(*args, **kwargs):
            locks_acquired.append("group")
            return orig_group_sfu(*args, **kwargs)

        mock_issue = MagicMock(jira_key="SEC-LOCK-1")
        with patch.object(Finding.objects, "select_for_update", side_effect=wrap_finding_sfu), \
             patch.object(Finding_Group.objects, "select_for_update", side_effect=wrap_group_sfu), \
             patch("dojo.jira.services.push", return_value=(True, "Created SEC-LOCK-1")), \
             patch("dojo.jira.services.push_succeeded", return_value=True), \
             patch("dojo.jira.services.get_issue_url", return_value="https://jira.example.com/browse/SEC-LOCK-1"), \
             patch("dojo.jira.models.JIRA_Issue.objects.filter", return_value=MagicMock(exists=lambda: False, first=lambda: mock_issue)):
            tasks.dispatch_delivery(d.id)

        self.assertEqual(["finding", "group"], locks_acquired)

    def test_successful_create(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Success")
        d = RuleDelivery.objects.create(
            channel=Channel.JIRA, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"project_key": "SEC"}, payload={"operation": "create", "finding_id": f.id},
            rule_name="R_Success", node_id="n_succ", finding_id=f.id,
        )

        def succ_push(finding, **kwargs):
            JIRA_Issue.objects.create(finding=finding, jira_key="SEC-SUCC-1", jira_id="9003", jira_project=self.jira_project)
            return (True, "Created SEC-SUCC-1")

        with patch("dojo.jira.services.push", side_effect=succ_push), \
             patch("dojo.jira.services.push_succeeded", return_value=True), \
             patch("dojo.jira.services.get_issue_url", return_value="https://jira.example.com/browse/SEC-SUCC-1"), \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        mock_dispatch.assert_not_called()
        self.assertEqual(DeliveryStatus.SENT, status)
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, d.status)
        self.assertEqual("SEC-SUCC-1", d.external_ref)
        self.assertEqual("https://jira.example.com/browse/SEC-SUCC-1", d.external_url)
        self.assertEqual("", d.last_error)
        self.assertNotIn("warning", d.response)

    def test_update_failure_retries(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Update Fail")
        JIRA_Issue.objects.create(finding=f, jira_key="SEC-UPDATE-1", jira_id="9004", jira_project=self.jira_project)
        d = RuleDelivery.objects.create(
            channel=Channel.JIRA, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"project_key": "SEC"}, payload={"operation": "update", "finding_id": f.id},
            rule_name="R_Update_Fail", node_id="n_up_fail", finding_id=f.id,
        )

        with patch("dojo.jira.services.push", return_value=(False, "Jira timeout during update")), \
             patch("dojo.jira.services.push_succeeded", return_value=False), \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        self.assertEqual(DeliveryStatus.FAILED, status)
        mock_dispatch.assert_called_once()
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.FAILED, d.status)
        self.assertIn("Jira timeout during update", d.last_error)

    def test_finding_group_recorded_once(self):
        f1 = self.make_finding(self.test_a, severity="High", title="Group Finding 1")
        f2 = self.make_finding(self.test_a, severity="High", title="Group Finding 2")
        fg = Finding_Group.objects.create(name="Test Group", creator=self.admin, test=self.test_a)
        fg.findings.add(f1, f2)

        rule = self.save(
            manual(),
            ("ticket.jira", {"skip_existing": True, "update_existing": False}),
            name="Jira Group Rule", mode=Mode.SIMULATE,
        )
        run = self.run_rule(rule)
        deliveries = list(RuleDelivery.objects.filter(run_id=run.id))
        self.assertEqual(1, len(deliveries))

        node_trace = run.nodes.filter(node_type="ticket.jira").first()
        self.assertEqual(1, node_trace.summary.get("recorded"))
        self.assertEqual(1, node_trace.summary.get("skipped_already_ticketed"))

    def test_jira_disabled_makes_node_unavailable(self):
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_jira = False
        settings.save()

        reasons = nodes.unavailable_nodes(settings)
        self.assertIn("ticket.jira", reasons)
        self.assertIn("switched off", reasons["ticket.jira"])

        cat = nodes.catalogue(settings)
        self.assertIn("ticket.jira", cat["unavailable"])

        with self.assertRaises(RuleValidationError) as exc:
            self.save(
                manual(),
                ("ticket.jira", {"skip_existing": True}),
                name="Jira Disabled Rule", enabled=True,
            )
        self.assertTrue(any("switched off" in str(e) for e in exc.exception.errors))
