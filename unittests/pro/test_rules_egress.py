"""Triage Engine egress: the delivery ledger, SSRF-safe signed webhooks, retries, alerts, email, replay."""
import hashlib
import hmac
import html
import json
import re
from contextlib import contextmanager
from datetime import timedelta
from unittest.mock import MagicMock, patch

import bleach
import markdown
from django.conf import settings as django_settings
from django.core import mail
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.caching import reset_l1_cache
from dojo.models import Alerts, Finding, Finding_Group, JIRA_Instance, JIRA_Issue, JIRA_Project, System_Settings
from dojo.pro.reporting.constants import ReportStatus
from dojo.pro.reporting.models import GeneratedReport
from dojo.pro.rules import egress, nodes, services, tasks
from dojo.pro.rules.constants import Channel, DeliveryStatus, Fidelity, Mode
from dojo.pro.rules.models import RuleDelivery, RuleReport
from dojo.pro.rules.services import RuleValidationError
from dojo.request_cache import begin_task_cache, end_task_cache
from dojo.utils import dojo_crypto_encrypt
from dojo.utils_ssrf import SSRFError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_reporting_fixtures import ReportingWorldMixin, TempMediaMixin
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
        self.reader.email = "sec@example.com"  # Triage Engine emails go only to DefectDojo users (on by default)
        self.reader.save()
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

    def aged(self, delivery, minutes, field="created_at"):
        RuleDelivery.objects.filter(id=delivery.id).update(**{field: timezone.now() - timedelta(minutes=minutes)})
        return delivery

    def test_tick_redispatches_stuck_pending_live(self):
        stuck = self.aged(self.webhook(status=DeliveryStatus.PENDING, attempts=0), 11)
        with patch(TASKS_DISPATCH) as dispatch:
            tasks.schedule_tick()
        calls = [c for c in dispatch.call_args_list if c.args[0] is tasks.dispatch_delivery]
        self.assertEqual(1, len(calls))
        self.assertEqual((tasks.dispatch_delivery, stuck.id), calls[0].args)
        self.assertTrue(calls[0].kwargs.get("force_async"))

    def test_pending_redispatch_skips_young_simulated_dispatched_and_replayed(self):
        self.aged(self.webhook(status=DeliveryStatus.PENDING, attempts=0), 5)
        self.aged(self.webhook(mode=Mode.SIMULATE, status=DeliveryStatus.SIMULATED, attempts=0), 11)
        self.aged(self.webhook(status=DeliveryStatus.DISPATCHED), 11)
        replayed = self.aged(self.webhook(status=DeliveryStatus.PENDING, attempts=0), 120)
        self.aged(replayed, 1, field="replayed_at")
        with patch(TASKS_DISPATCH) as dispatch:
            tasks.schedule_tick()
        self.assertEqual([], [c for c in dispatch.call_args_list if c.args[0] is tasks.dispatch_delivery])

    def test_replay_dispatch_failure_is_redispatched(self):
        dead = self.webhook(status=DeliveryStatus.DEAD, attempts=6, last_error="down")

        def refuse_delivery(task, *args, **kwargs):
            if task is tasks.dispatch_delivery:
                msg = "broker down"
                raise RuntimeError(msg)

        with patch("dojo.celery_dispatch.dojo_dispatch_task", side_effect=refuse_delivery) as failing, \
                self.captureOnCommitCallbacks(execute=True):
            services.replay_delivery(dead, self.admin)
        self.assertEqual(1, failing.call_count)
        dead.refresh_from_db()
        self.assertEqual(DeliveryStatus.PENDING, dead.status)
        self.aged(dead, 11, field="replayed_at")
        with patch(TASKS_DISPATCH) as dispatch:
            tasks.schedule_tick()
        calls = [c for c in dispatch.call_args_list if c.args[0] is tasks.dispatch_delivery]
        self.assertEqual([(tasks.dispatch_delivery, dead.id)], [c.args for c in calls])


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

    def test_teams_payload_escapes_markdown_and_keeps_only_the_finding_link(self):
        findings = [
            self.make_finding(self.test_a, "Critical", title="x](https://evil.example) [y"),
            self.make_finding(self.test_a, "Critical", title="[click](https://evil.example) *b* _i_"),
            self.make_finding(self.test_a, "Critical", title="a\\](https://evil.example) \\[b"),
        ]
        ctx = {"rule_name": "R_[x](https://evil.example)"}
        live_link = r"(?<!\\)(?:\\\\)*\]\(([^)]*)\)"
        live_markup = r"(?<!\\)(?:\\\\)*[\[\]*_]"

        def finding_url(f):
            return django_settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(f.id,))

        for per_item in (False, True):
            with self.subTest(per_item=per_item):
                node = {"id": "t1", "type": "notify.msteams", "config": {"per_item": per_item, "facts": ["finding.title"]}}
                rows, _summary = egress.record(node, findings, ctx, rule=None, run=None, mode=Mode.SIMULATE)
                self.assertEqual(len(rows), 3 if per_item else 1)
                row_findings = [[f] for f in findings] if per_item else [findings]
                for row, line_findings in zip(rows, row_findings, strict=True):
                    body = row.payload["attachments"][0]["content"]["body"]
                    n = len(line_findings)
                    line_blocks = body[1:1 + n]
                    self.assertEqual(len(line_blocks), n)
                    for block, f in zip(line_blocks, line_findings, strict=True):
                        self.assertEqual(re.findall(live_link, block["text"]), [finding_url(f)], block["text"])
                    self.assertEqual(re.findall(live_link, body[0]["text"]), [], body[0]["text"])
                    title_facts = [fact["value"] for block in body if block["type"] == "FactSet"
                                   for fact in block["facts"] if fact["title"] == "Title"]
                    self.assertEqual(len(title_facts), 1)
                    for value in title_facts:
                        self.assertIsNone(re.search(live_markup, value), value)
                    if per_item:
                        f = line_findings[0]
                        self.assertEqual(row.title, f"Critical: {f.title} ({f.test.engagement.product.name})")
                    else:
                        self.assertEqual(row.title, f"3 finding(s) from {ctx['rule_name']}")

    def test_teams_payload_neutralises_autolinks_parentheses_and_block_markers(self):
        # Oracle: Python-Markdown (with CommonMark's escapable "<") followed by bleach.linkify stands in for
        # Teams' Markdown + autolinker. bleach knows only real TLDs, so .com hosts sit next to evil.example,
        # and the structural checks below cover every host: no "scheme://" and no dot followed by a letter.
        titles = [
            "click](https://evil.example)",
            "https://evil.example",
            "see www.evil.com or evil.com (mail a@evil.com)",
            "<https://evil.com>",
            "# Heading",
            "> quoted",
        ]
        findings = [self.make_finding(self.test_a, "Critical", title=title) for title in titles]
        ctx = {"rule_name": "R https://evil.com"}
        md = markdown.Markdown()
        md.ESCAPED_CHARS.append("<")

        def render(text):
            md.reset()
            return bleach.linkify(md.convert(text))

        def literal(rendered):
            return html.unescape(re.sub(r"<[^>]+>", "", rendered)).replace("\u200b", "").strip()

        def finding_url(f):
            return django_settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(f.id,))

        def assert_inert(text, rendered, links=()):
            self.assertEqual(re.findall(r'href="([^"]*)"', rendered), list(links), text)
            self.assertIsNone(re.search(r"<(h\d|blockquote|ul|ol|em|strong)\b", rendered), rendered)
            for link in links:
                text = text.replace(f"]({link})", "]")
            # A parser that ignores backslash escapes must not find a "](" either.
            self.assertNotIn("](", text)
            # CommonMark autolinks "<scheme:...>" even with "//" broken, so "<" must be escaped.
            self.assertIsNone(re.search(r"(?<!\\)<", text), text)
            self.assertIsNone(re.search(r"[A-Za-z][A-Za-z0-9+.-]*://", text), text)
            self.assertIsNone(re.search(r"\.(?=[^\W\d_])", text), text)

        for per_item in (False, True):
            with self.subTest(per_item=per_item):
                node = {"id": "t1", "type": "notify.msteams", "config": {"per_item": per_item, "facts": ["finding.title"]}}
                rows, _summary = egress.record(node, findings, ctx, rule=None, run=None, mode=Mode.SIMULATE)
                row_findings = [[f] for f in findings] if per_item else [findings]
                for row, line_findings in zip(rows, row_findings, strict=True):
                    body = row.payload["attachments"][0]["content"]["body"]
                    header = render(body[0]["text"])
                    assert_inert(body[0]["text"], header)
                    self.assertEqual(literal(header), f"Triage Engine: {ctx['rule_name']}")
                    for block, f in zip(body[1:1 + len(line_findings)], line_findings, strict=True):
                        rendered = render(block["text"])
                        assert_inert(block["text"], rendered, [finding_url(f)])
                        self.assertEqual(literal(rendered), f"Critical: {f.title} ({self.test_a.engagement.product.name})")
                    title_facts = [fact["value"] for block in body if block["type"] == "FactSet"
                                   for fact in block["facts"] if fact["title"] == "Title"]
                    self.assertEqual(len(title_facts), 1)
                    rendered = render(title_facts[0])
                    assert_inert(title_facts[0], rendered)
                    self.assertIn(literal(rendered), [f.title for f in findings])
                    if per_item:
                        self.assertEqual(literal(rendered), line_findings[0].title)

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

    def send_with_channel_changed(self, rule):
        run = self.run_rule(rule)
        rows = list(RuleDelivery.objects.filter(run_id=run.id).order_by("id"))
        self.assertTrue(rows)
        self.assertTrue(all(r.status == DeliveryStatus.PENDING for r in rows))
        settings = System_Settings.objects.get(no_cache=True)
        settings.slack_channel = "#other"
        settings.save()
        for row in rows:
            session = fake_session(json_data={"ok": True, "ts": "1"})
            with patch(SESSION, return_value=session), patch(VALIDATE):
                tasks.dispatch_delivery(row.id)
            row.refresh_from_db()
            self.assertEqual(DeliveryStatus.SENT, row.status)
            posted = json.loads(session.post.call_args.kwargs["data"])
            self.assertEqual(row.payload, posted)
            self.assertEqual("#security", posted["channel"])
        return rows

    def test_slack_digest_posts_its_stored_payload_with_the_channel_resolved_at_record(self):
        rule = self.save(manual(), ("notify.slack", {"destination": "", "per_item": False}), name="Slack Default Digest")
        rows = self.send_with_channel_changed(rule)
        self.assertEqual(1, len(rows))

    def test_slack_per_item_posts_each_stored_payload_with_the_channel_resolved_at_record(self):
        rule = self.save(manual(), ("notify.slack", {"destination": "", "per_item": True}), name="Slack Default Items")
        rows = self.send_with_channel_changed(rule)
        self.assertEqual({self.f1.id, self.f2.id}, {r.finding_id for r in rows})

    def test_slack_row_recorded_without_a_channel_goes_to_the_current_default(self):
        settings = System_Settings.objects.get(no_cache=True)
        settings.slack_channel = "#other"
        settings.save()
        old = RuleDelivery.objects.create(
            channel=Channel.SLACK, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"channel": ""}, payload={"text": "hi", "blocks": []}, rule_name="R", node_id="n1",
        )
        session = fake_session(json_data={"ok": True, "ts": "1"})
        with patch(SESSION, return_value=session), patch(VALIDATE):
            tasks.dispatch_delivery(old.id)
        self.assertEqual({"text": "hi", "blocks": [], "channel": "#other"},
                         json.loads(session.post.call_args.kwargs["data"]))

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


class JiraEgressTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RulesWorldMixin, DojoTestCase):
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

    @staticmethod
    def jira_delivery(finding, operation="create"):
        return RuleDelivery.objects.create(
            channel=Channel.JIRA, mode=Mode.LIVE, status=DeliveryStatus.PENDING,
            destination={"project_key": "SEC"}, payload={"operation": operation, "finding_id": finding.id},
            rule_name="Jira Rule", node_id="n1", finding_id=finding.id,
        )

    def browse_url(self, key):
        return f"{self.jira_instance.url}/browse/{key}"

    @staticmethod
    def partial_warning(key):
        return f"Jira issue {key} was created, but a follow-up step failed; see the Jira alert for details."

    @staticmethod
    def row_locks(queries, table, pk):
        """Positions of the captured SELECT ... FOR UPDATE queries on one row of table."""
        pattern = re.compile(rf'FROM "{table}" WHERE "{table}"\."id" = {pk}\b.*\bFOR UPDATE\b', re.DOTALL)
        return [index for index, query in enumerate(queries) if pattern.search(query["sql"])]

    def assert_listed_with_warning(self, warning):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_rule_deliveries"))
        self.assertContains(response, f"Warning:</strong> {warning}")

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
        # OSS saves the JIRA_Issue row, then can still report failure (the epic mapping failed): keep the ticket and
        # send with a warning, since a retry would create a second ticket.
        f = self.make_finding(self.test_a, severity="High", title="Finding Partial")
        d = self.jira_delivery(f)

        def partial_push(finding, **kwargs):
            JIRA_Issue.objects.create(finding_id=finding.id, jira_key="SEC-PARTIAL-1", jira_id="9001",
                                      jira_project=self.jira_project)
            return (False, "epic mapping failed")

        with patch("dojo.jira.services.push", side_effect=partial_push) as mock_push, \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        self.assertEqual(DeliveryStatus.SENT, status)
        mock_push.assert_called_once_with(f, force_sync=True)
        mock_dispatch.assert_not_called()
        self.assertTrue(JIRA_Issue.objects.filter(finding_id=f.id, jira_key="SEC-PARTIAL-1").exists())
        warning = self.partial_warning("SEC-PARTIAL-1")
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, d.status)
        self.assertEqual("SEC-PARTIAL-1", d.external_ref)
        self.assertEqual(self.browse_url("SEC-PARTIAL-1"), d.external_url)
        self.assertEqual(warning, d.last_error)
        self.assertEqual({"operation": "create", "jira_key": "SEC-PARTIAL-1", "warning": warning}, d.response)
        self.assert_listed_with_warning(warning)

    def test_partial_failure_grouped(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Group Partial")
        fg = Finding_Group.objects.create(name="Partial Group", creator=self.admin, test=self.test_a)
        fg.findings.add(f)
        d = self.jira_delivery(f)

        def partial_push(finding, **kwargs):
            JIRA_Issue.objects.create(finding_group_id=fg.id, jira_key="SEC-GRP-1", jira_id="9002",
                                      jira_project=self.jira_project)
            return (False, "epic mapping failed")

        with patch("dojo.jira.services.push", side_effect=partial_push) as mock_push, \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        self.assertEqual(DeliveryStatus.SENT, status)
        mock_push.assert_called_once_with(f, force_sync=True)
        mock_dispatch.assert_not_called()
        self.assertTrue(JIRA_Issue.objects.filter(finding_group_id=fg.id, jira_key="SEC-GRP-1").exists())
        warning = self.partial_warning("SEC-GRP-1")
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, d.status)
        self.assertEqual("SEC-GRP-1", d.external_ref)
        self.assertEqual(self.browse_url("SEC-GRP-1"), d.external_url)
        self.assertEqual(warning, d.last_error)
        self.assertEqual({"operation": "create", "jira_key": "SEC-GRP-1", "warning": warning}, d.response)
        self.assert_listed_with_warning(warning)

    def test_group_lock_serialises_members(self):
        # push() on a grouped finding creates the group's ticket, so the group must be locked (after the finding)
        # before push runs; another member's create then finds the group linked.
        f1 = self.make_finding(self.test_a, severity="High", title="Group Member One")
        f2 = self.make_finding(self.test_a, severity="High", title="Group Member Two")
        fg = Finding_Group.objects.create(name="Lock Group", creator=self.admin, test=self.test_a)
        fg.findings.add(f1, f2)
        d1 = self.jira_delivery(f1)
        d2 = self.jira_delivery(f2)
        locks_at_push = []

        def group_push(finding, **kwargs):
            queries = captured.captured_queries
            locks_at_push.append((self.row_locks(queries, "dojo_finding", finding.id),
                                  self.row_locks(queries, "dojo_finding_group", fg.id)))
            JIRA_Issue.objects.create(finding_group_id=fg.id, jira_key="SEC-GRP-2", jira_id="9005",
                                      jira_project=self.jira_project)
            return (True, "Created SEC-GRP-2")

        with CaptureQueriesContext(connection) as captured, \
             patch("dojo.jira.services.push", side_effect=group_push) as mock_push, \
             patch(TASKS_DISPATCH):
            status1 = tasks.dispatch_delivery(d1.id)
            status2 = tasks.dispatch_delivery(d2.id)

        self.assertEqual(1, len(locks_at_push))
        finding_locks, group_locks = locks_at_push[0]
        self.assertEqual(1, len(group_locks), "the group was not locked before push")
        self.assertEqual(1, len(finding_locks))
        self.assertLess(finding_locks[0], group_locks[0])
        mock_push.assert_called_once_with(f1, force_sync=True)
        self.assertEqual(DeliveryStatus.SENT, status1)
        self.assertEqual(DeliveryStatus.SKIPPED, status2)
        d1.refresh_from_db()
        d2.refresh_from_db()
        self.assertEqual("SEC-GRP-2", d1.external_ref)
        self.assertIn("already has a Jira issue", d2.last_error)

    def test_member_ticket_does_not_hide_new_group_ticket(self):
        # The finding has its own ticket but its group has none: OSS push creates the group's ticket. If a follow-up
        # step then fails, that new ticket must be kept, or each retry creates another group ticket.
        f = self.make_finding(self.test_a, severity="High", title="Finding Member Ticket")
        JIRA_Issue.objects.create(finding_id=f.id, jira_key="SEC-OWN-1", jira_id="9010", jira_project=self.jira_project)
        fg = Finding_Group.objects.create(name="Unticketed Group", creator=self.admin, test=self.test_a)
        fg.findings.add(f)
        rule = self.save(
            manual(),
            ("ticket.jira", {"skip_existing": False, "update_existing": True}),
            name="Jira Grouped Update Rule", mode=Mode.LIVE,
        )
        run = self.run_rule(rule)
        d = RuleDelivery.objects.get(run_id=run.id)
        self.assertEqual("update", d.payload.get("operation"))

        def group_push(finding, **kwargs):
            JIRA_Issue.objects.create(finding_group_id=fg.id, jira_key="SEC-GRP-3", jira_id="9011",
                                      jira_project=self.jira_project)
            return (False, "epic mapping failed")

        with patch("dojo.jira.services.push", side_effect=group_push) as mock_push, \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        group_ticket_kept = JIRA_Issue.objects.filter(finding_group_id=fg.id, jira_key="SEC-GRP-3").exists()
        self.assertEqual((DeliveryStatus.SENT, True), (status, group_ticket_kept))
        mock_push.assert_called_once_with(f, force_sync=True)
        mock_dispatch.assert_not_called()
        warning = self.partial_warning("SEC-GRP-3")
        d.refresh_from_db()
        self.assertEqual("SEC-GRP-3", d.external_ref)
        self.assertEqual(self.browse_url("SEC-GRP-3"), d.external_url)
        self.assertEqual(warning, d.last_error)
        self.assertEqual({"operation": "update", "jira_key": "SEC-GRP-3", "warning": warning}, d.response)

    def test_group_ticket_is_the_reference_when_member_has_its_own(self):
        # A successful push of a grouped finding is recorded against the group's ticket, the one OSS pushed,
        # not the member's own ticket.
        f = self.make_finding(self.test_a, severity="High", title="Finding Member Ticket Success")
        JIRA_Issue.objects.create(finding_id=f.id, jira_key="SEC-OWN-2", jira_id="9020", jira_project=self.jira_project)
        fg = Finding_Group.objects.create(name="Unticketed Group Success", creator=self.admin, test=self.test_a)
        fg.findings.add(f)
        d = self.jira_delivery(f, operation="update")

        def group_push(finding, **kwargs):
            JIRA_Issue.objects.create(finding_group_id=fg.id, jira_key="SEC-GRP-4", jira_id="9021",
                                      jira_project=self.jira_project)
            return (True, "JIRA issue created successfully.")

        with patch("dojo.jira.services.push", side_effect=group_push), patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        self.assertEqual(DeliveryStatus.SENT, status)
        mock_dispatch.assert_not_called()
        d.refresh_from_db()
        self.assertEqual(("SEC-GRP-4", self.browse_url("SEC-GRP-4"), ""), (d.external_ref, d.external_url, d.last_error))
        self.assertEqual({"operation": "update", "jira_key": "SEC-GRP-4"}, d.response)

    def test_successful_create(self):
        f = self.make_finding(self.test_a, severity="High", title="Finding Success")
        d = self.jira_delivery(f)

        def succ_push(finding, **kwargs):
            JIRA_Issue.objects.create(finding_id=finding.id, jira_key="SEC-SUCC-1", jira_id="9003",
                                      jira_project=self.jira_project)
            return (True, "Created SEC-SUCC-1")

        with patch("dojo.jira.services.push", side_effect=succ_push), \
             patch(TASKS_DISPATCH) as mock_dispatch:
            status = tasks.dispatch_delivery(d.id)

        mock_dispatch.assert_not_called()
        self.assertEqual(DeliveryStatus.SENT, status)
        d.refresh_from_db()
        self.assertEqual(DeliveryStatus.SENT, d.status)
        self.assertEqual("SEC-SUCC-1", d.external_ref)
        self.assertEqual(self.browse_url("SEC-SUCC-1"), d.external_url)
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

    def jira_world(self, count, *, distinct_engagements=False):
        """
        Make count findings on asset A: two of them in one group, and one with its own Jira issue.

        With distinct_engagements, each finding gets its own engagement and test (the per-engagement worst case).
        """
        findings = [self.make_finding(self.make_test(self.asset_a) if distinct_engagements else self.test_a,
                                      severity="High", title=f"N+1 {count} #{i}") for i in range(count)]
        group = Finding_Group.objects.create(name=f"N+1 group {count}", creator=self.admin, test=findings[0].test)
        group.findings.add(findings[0], findings[1])
        JIRA_Issue.objects.create(finding_id=findings[2].id, jira_id=f"9{count}", jira_key=f"SEC-{count}",
                                  jira_project=self.jira_project)
        return [f.id for f in findings]

    def test_jira_record_and_preview_queries_do_not_grow_with_findings(self):
        from dojo.pro.rules.engine import Executor, NodeTrace, load_findings  # noqa: PLC0415
        node = {"id": "n2", "type": "ticket.jira", "config": {"skip_existing": True, "update_existing": False}}
        graph = {"nodes": [node], "edges": []}
        recorded, previewed = {}, {}
        for count in (3, 30):
            ids = self.jira_world(count)
            findings = load_findings(ids)
            with CaptureQueriesContext(connection) as queries:
                _rows, summary = egress.record(node, findings, {"rule_name": "Jira N+1"}, rule=None, run=None,
                                              mode=Mode.SIMULATE)
            recorded[count] = len(queries)
            self.assertEqual((count - 2, 2), (summary["recorded"], summary["skipped_already_ticketed"]))

            executor = Executor(graph=graph, owner=self.admin, rule_name="Jira N+1", mode=Mode.SIMULATE,
                                preview=True)
            executor._findings(ids)
            trace = NodeTrace("n2", "ticket.jira", "Jira", 1)
            with CaptureQueriesContext(connection) as queries:
                executor.node_egress(node, ids, trace)
            previewed[count] = len(queries)
            self.assertEqual(count - 2, trace.summary["would_record"])
        self.assertEqual(recorded[3], recorded[30])
        self.assertEqual(previewed[3], previewed[30])

    def test_jira_record_and_preview_queries_do_not_grow_with_distinct_engagements(self):
        from dojo.pro.rules.engine import Executor, NodeTrace, load_findings  # noqa: PLC0415
        node = {"id": "n2", "type": "ticket.jira", "config": {"skip_existing": True, "update_existing": False}}
        graph = {"nodes": [node], "edges": []}

        def record(ids):
            rows, summary = egress.record(node, load_findings(ids), {"rule_name": "Jira N+1"}, rule=None,
                                          run=None, mode=Mode.SIMULATE)
            self.assertEqual((len(ids) - 2, 2, 0), (summary["recorded"], summary["skipped_already_ticketed"],
                                                    summary["skipped_no_project"]))
            self.assertEqual({"SEC"}, {row.target for row in rows})

        def preview(ids):
            executor = Executor(graph=graph, owner=self.admin, rule_name="Jira N+1", mode=Mode.SIMULATE,
                                preview=True)
            executor._findings(ids)
            trace = NodeTrace("n2", "ticket.jira", "Jira", 1)
            return executor, trace

        # Every finding has its own engagement and test, so a per-engagement lookup would grow with the count.
        small, large = self.jira_world(10, distinct_engagements=True), self.jira_world(30, distinct_engagements=True)
        with CaptureQueriesContext(connection) as queries:
            record(small)
        with self.assertNumQueries(len(queries)):
            record(large)

        executor, trace = preview(small)
        with CaptureQueriesContext(connection) as queries:
            executor.node_egress(node, small, trace)
        self.assertEqual((8, 0), (trace.summary["would_record"], trace.summary["skipped_no_project"]))
        executor, trace = preview(large)
        with self.assertNumQueries(len(queries)):
            executor.node_egress(node, large, trace)
        self.assertEqual((28, 0), (trace.summary["would_record"], trace.summary["skipped_no_project"]))

    def test_jira_queries_do_not_grow_with_distinct_engagements_in_a_task_without_settings_cache(self):
        from dojo.pro.rules.engine import Executor, NodeTrace, load_findings  # noqa: PLC0415
        node = {"id": "n2", "type": "ticket.jira", "config": {"skip_existing": True, "update_existing": False}}
        graph = {"nodes": [node], "edges": []}

        @contextmanager
        def task_boundary():
            # What DojoAsyncTask.__call__ does around every task (dojo/celery.py); there is no request here.
            reset_l1_cache()
            begin_task_cache()
            try:
                yield
            finally:
                end_task_cache()

        def record(ids):
            rows, summary = egress.record(node, load_findings(ids), {"rule_name": "Jira N+1"}, rule=None,
                                          run=None, mode=Mode.SIMULATE)
            self.assertEqual((len(ids) - 2, 2, 0), (summary["recorded"], summary["skipped_already_ticketed"],
                                                    summary["skipped_no_project"]))
            self.assertEqual({"SEC"}, {row.target for row in rows})

        def preview(ids):
            executor = Executor(graph=graph, owner=self.admin, rule_name="Jira N+1", mode=Mode.SIMULATE,
                                preview=True)
            executor._findings(ids)
            trace = NodeTrace("n2", "ticket.jira", "Jira", 1)
            executor.node_egress(node, ids, trace)
            self.assertEqual((len(ids) - 2, 0), (trace.summary["would_record"], trace.summary["skipped_no_project"]))

        small, large = self.jira_world(10, distinct_engagements=True), self.jira_world(30, distinct_engagements=True)
        # The default per-thread settings cache, and none at all (SETTINGS_CACHE_L1_TTL=-1, or a task outliving the
        # cache TTL): either way System_Settings is read a fixed number of times, not once per engagement.
        for l1_ttl in (30, -1):
            with self.subTest(SETTINGS_CACHE_L1_TTL=l1_ttl), override_settings(SETTINGS_CACHE_L1_TTL=l1_ttl):
                for run in (record, preview):
                    with task_boundary(), CaptureQueriesContext(connection) as queries:
                        run(small)
                    with task_boundary(), self.assertNumQueries(len(queries)):
                        run(large)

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


class ReportEgressTest(TempMediaMixin, RulesWorldMixin, ReportingWorldMixin, DojoTestCase):

    """Generate a Report: one report per asset (or the template's own scope), generated as the rule owner."""

    @classmethod
    def setUpTestData(cls):
        cls.build_reporting_world()
        cls.csv_table = cls.block("Rule table", "tabular", {"model": "finding", "fields": ["id", "title"],
                                                           "ordering": "id", "direction": "asc"})
        cls.global_template = cls.make_template("Rule Global", [cls.csv_table])
        cls.asset_template = cls.make_template("Rule Per Asset", [cls.block(
            "Asset table", "tabular", {"model": "finding", "fields": ["id", "title"], "ordering": "id",
                                       "direction": "asc"}, variables=["asset"])])
        cls.test_template = cls.make_template("Rule Per Test", [cls.block(
            "Test table", "tabular", {"model": "finding", "fields": ["id", "title"], "ordering": "id",
                                      "direction": "asc"}, variables=["test"])])
        cls.cover_only = cls.make_template("Contents Only", [cls.toc])
        for user, address in ((cls.admin, "rr-admin@example.com"), (cls.reader, "rr-reader@example.com")):
            user.email = address
            user.save()

    def setUp(self):
        super().setUp()
        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.enable_mail_notifications = True
        system_settings.save()

    def report_node(self, template, scope="each_asset", file_format="csv", **extra):
        return ("report.generate", {"template": template.id, "file_format": file_format, "scope": scope,
                                    "announce_to": [], "notify_message_template": "Report ready: {{ctx.report_url}}",
                                    "delete_after_days": 0, **extra})

    def run_report_rule(self, *steps, user=None, mode=Mode.LIVE, name="Reports"):
        rule = self.save(*steps, name=name, user=user, mode=mode)
        run = self.run_rule(rule)
        self.assertEqual("S", run.status, run.error)
        return rule, run, list(RuleDelivery.objects.filter(run=run, channel=Channel.REPORT).order_by("id"))

    def send(self, delivery):
        with patch(TASKS_DISPATCH), self.captureOnCommitCallbacks(execute=True):
            status = tasks.dispatch_delivery(delivery.id)
        delivery.refresh_from_db()
        return status

    def test_simulate_records_without_requesting(self):
        _rule, _run, rows = self.run_report_rule(manual(), self.report_node(self.asset_template), mode=Mode.SIMULATE)
        self.assertEqual([DeliveryStatus.SIMULATED] * 2, [r.status for r in rows])
        self.assertEqual({self.asset_a.id, self.asset_b.id}, {r.payload["scope_id"] for r in rows})
        self.assertFalse(GeneratedReport.objects.exists())
        self.assertEqual(DeliveryStatus.SIMULATED, tasks.dispatch_delivery(rows[0].id) or rows[0].status)
        self.assertFalse(GeneratedReport.objects.exists())

    def test_live_requests_one_report_per_asset(self):
        rule, _run, rows = self.run_report_rule(manual(), self.report_node(self.asset_template))
        self.assertEqual(2, len(rows))
        for row in rows:
            self.assertEqual(DeliveryStatus.SENT, self.send(row), row.last_error)
        reports = list(GeneratedReport.objects.order_by("id"))
        self.assertEqual({(ReportStatus.COMPLETED, "asset", self.admin.id)},
                         {(r.status, r.scope_type, r.requested_by_id) for r in reports})
        self.assertEqual({self.asset_a.id, self.asset_b.id}, {r.scope_id for r in reports})
        self.assertEqual({f"{rule.name} run #{rows[0].run_id}"}, {r.name for r in reports})
        self.assertEqual(f"report #{reports[0].id}", rows[0].external_ref)
        self.assertTrue(rows[0].external_url.endswith(reverse("pro_reporting_generated_download", args=(reports[0].id,))))
        # A retry of a sent delivery generates nothing more.
        RuleDelivery.objects.filter(id=rows[0].id).update(status=DeliveryStatus.FAILED)
        self.send(rows[0])
        self.assertEqual(2, GeneratedReport.objects.count())

    def test_owner_scope_only(self):
        _rule, _run, rows = self.run_report_rule(manual(), self.report_node(self.asset_template), user=self.reader)
        self.assertEqual([self.asset_a.id], [r.payload["scope_id"] for r in rows])
        # The owner losing the asset before the send generates nothing.
        self.asset_a.authorized_users.remove(self.reader)
        self.assertEqual(DeliveryStatus.DEAD, self.send(rows[0]))
        self.assertIn("The rule owner can no longer view Pro Asset A", rows[0].last_error)
        self.assertFalse(GeneratedReport.objects.exists())

    def test_runs_as_the_owner_not_the_person_who_pressed_run_now(self):
        rule = self.save(manual(), self.report_node(self.global_template, scope="template_default"), user=self.reader,
                         name="Reader report")
        claimed, run = services.claim_run(rule.id, trigger="manual", event={"type": "manual"},
                                          triggered_by_id=self.admin.id)
        services.execute_run(claimed, run)
        row = RuleDelivery.objects.get(run=run, channel=Channel.REPORT)
        self.send(row)
        self.assertEqual(self.reader.id, GeneratedReport.objects.get().requested_by_id)

    def test_unfillable_template_refused_on_save(self):
        with self.assertRaises(RuleValidationError) as caught:
            self.save(manual(), self.report_node(self.test_template), name="Needs a test")
        self.assertIn("Generate a Report: This template needs a test that this choice cannot supply.",
                      caught.exception.errors)
        with self.assertRaises(RuleValidationError) as caught:
            self.save(manual(), self.report_node(self.asset_template, scope="template_default"), name="Needs an asset")
        self.assertIn("Generate a Report: This template needs an asset that this choice cannot supply.",
                      caught.exception.errors)
        with self.assertRaises(RuleValidationError) as caught:
            self.save(manual(), self.report_node(self.test_template, scope="trigger_tests"), name="Manual tests")
        self.assertIn("Generate a Report: Findings of the Triggering Imports needs a When a Scan Has Landed or On "
                      "Finding Event trigger.", caught.exception.errors)
        self.save(("trigger.import", {"scan_types": [], "findings": "all", "products": [], "conditions": [],
                                      "mode": "all"}), self.report_node(self.test_template, scope="trigger_tests"),
                  name="Import tests")
        for disabled in ("batch_findings", "each_finding"):
            with self.subTest(scope=disabled), self.assertRaises(RuleValidationError):
                self.save(manual(), self.report_node(self.global_template, scope=disabled), name=disabled)

    def test_data_format_needs_table_block(self):
        with self.assertRaises(RuleValidationError) as caught:
            self.save(manual(), self.report_node(self.cover_only, scope="template_default"), name="Cover CSV")
        self.assertIn("Generate a Report: CSV, Excel and JSON reports need a Tabular or Detail block in the template.",
                      caught.exception.errors)
        self.save(manual(), self.report_node(self.cover_only, scope="template_default", file_format="html"),
                  name="Cover HTML")

    def test_ceiling_writes_one_skipped_row(self):
        with patch("dojo.pro.rules.egress.MAX_REPORTS_PER_NODE", 1):
            _rule, _run, rows = self.run_report_rule(manual(), self.report_node(self.asset_template))
        self.assertEqual([DeliveryStatus.PENDING, DeliveryStatus.SKIPPED], [r.status for r in rows])
        self.assertEqual("Report ceiling reached: 1 more not generated.", rows[1].last_error)

    def test_announcement_is_separate_delivery(self):
        node = self.report_node(self.asset_template, announce_to=["rr-reader@example.com"],
                                notify_message_template="{{ ctx.template_name }} for {{ ctx.asset_name }}: {{ ctx.report_url }}")
        _rule, run, rows = self.run_report_rule(manual(products=[self.asset_a.id]), node)
        # services._dispatch_deliveries imports dojo_dispatch_task inside the function.
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch:
            self.assertEqual(DeliveryStatus.SENT, self.send(rows[0]))
            dispatch.assert_called()
        announcement = RuleDelivery.objects.get(run=run, channel=Channel.EMAIL)
        report = GeneratedReport.objects.get()
        self.assertEqual((DeliveryStatus.PENDING, report.id), (announcement.status, announcement.payload["report_id"]))
        self.assertIn(f"Rule Per Asset for Pro Asset A: {rows[0].external_url}", announcement.payload["body"])
        self.assertEqual(DeliveryStatus.SENT, tasks.dispatch_delivery(announcement.id))
        self.assertEqual(1, len(mail.outbox))
        self.assertEqual(["rr-reader@example.com"], mail.outbox[0].bcc)
        self.assertEqual(1, len(mail.outbox[0].attachments))
        # A retry of the report delivery does not announce twice.
        RuleDelivery.objects.filter(id=rows[0].id).update(status=DeliveryStatus.FAILED)
        with patch("dojo.celery_dispatch.dojo_dispatch_task"):
            self.send(rows[0])
        self.assertEqual(1, RuleDelivery.objects.filter(run=run, channel=Channel.EMAIL).count())

    def test_announcement_refused_for_a_recipient_who_cannot_see_the_report(self):
        node = self.report_node(self.asset_template, announce_to=["rr-reader@example.com"])
        _rule, run, rows = self.run_report_rule(manual(products=[self.asset_b.id]), node)
        with patch("dojo.celery_dispatch.dojo_dispatch_task"):
            self.send(rows[0])
        announcement = RuleDelivery.objects.get(run=run, channel=Channel.EMAIL)
        self.assertEqual(DeliveryStatus.DEAD, tasks.dispatch_delivery(announcement.id))
        announcement.refresh_from_db()
        self.assertIn("who can see everything the report covers, and rr-reader@example.com is not one",
                      announcement.last_error)
        self.assertEqual([], mail.outbox)

    def test_unknown_recipient_refused_on_save(self):
        with self.assertRaises(RuleValidationError) as caught:
            self.save(manual(), self.report_node(self.asset_template, announce_to=["outside@example.org"]),
                      name="Outside")
        self.assertIn("Generate a Report: Announcements go only to DefectDojo users, and outside@example.org is not "
                      "the email address of an active user you can see.", caught.exception.errors)

    def test_asset_items_from_a_missing_scan_get_one_report_each(self):
        from dojo.models import Test  # noqa: PLC0415 -- test-local

        Test.objects.update(target_start=timezone.now() - timedelta(days=10))
        trigger = ("trigger.scan_absence", {"frequency": "daily", "minute": "0", "hour": "6", "weekday": "0",
                                            "interval_days": 3, "scan_types": [], "products": []})
        _rule, _run, rows = self.run_report_rule(trigger, self.report_node(self.asset_template))
        self.assertEqual({self.asset_a.id, self.asset_b.id}, {r.payload["scope_id"] for r in rows})
        with self.assertRaises(RuleValidationError):
            self.save(trigger, self.report_node(self.test_template, scope="trigger_tests"), name="Bad")

    def test_archived_scope_is_skipped(self):
        from dojo.models import Product  # noqa: PLC0415 -- test-local

        _rule, _run, rows = self.run_report_rule(manual(products=[self.asset_a.id]), self.report_node(self.asset_template))
        Product.objects.filter(id=self.asset_a.id).update(archived_at=timezone.now())
        self.assertEqual(DeliveryStatus.SKIPPED, self.send(rows[0]))
        self.assertFalse(GeneratedReport.objects.exists())

    def test_prune_deletes_expired_reports(self):
        _rule, _run, rows = self.run_report_rule(manual(products=[self.asset_a.id]),
                                                 self.report_node(self.asset_template, delete_after_days=2))
        self.send(rows[0])
        link = RuleReport.objects.get()
        self.assertEqual(timezone.localdate() + timedelta(days=2), link.delete_after)
        self.assertEqual(0, tasks.prune_rule_reports())
        RuleReport.objects.update(delete_after=timezone.localdate() - timedelta(days=1))
        self.assertEqual(1, tasks.prune_rule_reports())
        self.assertFalse(GeneratedReport.objects.exists())

    def test_non_finding_items_limit_the_report_scope(self):
        from dojo.pro.rules.graph import validate_graph  # noqa: PLC0415 -- test-local
        from unittests.pro.test_rules_fixtures import chain  # noqa: PLC0415 -- test-local

        webhook = ("trigger.webhook", {"receiver": 1, "items_from": "", "fields": [], "drop_missing": False})
        absence = ("trigger.scan_absence", {"frequency": "daily", "minute": "0", "hour": "6", "weekday": "0",
                                            "interval_days": 3, "scan_types": [], "products": []})
        _clean, errors = validate_graph(chain(webhook, self.report_node(self.asset_template)))
        self.assertIn("Generate a Report: with webhook items, a report covers the template's own scope.", errors)
        _clean, errors = validate_graph(chain(absence, self.report_node(self.test_template, scope="trigger_tests")))
        self.assertIn("Generate a Report: with assets, a report covers the template's own scope or one asset per "
                      "item.", errors)
        for trigger, scope in ((webhook, "template_default"), (absence, "each_asset")):
            _clean, errors = validate_graph(chain(trigger, self.report_node(self.global_template, scope=scope)))
            self.assertEqual([], errors)
