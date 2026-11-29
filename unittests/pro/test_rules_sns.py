"""
Triage Engine "Publish to an SNS Topic" (notify.sns, P9 9.4): the node in the palette and its save validation, the
exact rows it records, and live delivery from Celery through the same egress path as every notify node: sent with
the MessageId, throttling retried with backoff, credentials and malformed answers dead without a retry (each with a
diagnostic event), a deleted or disabled connector and Downstream Connectors switched off skipped, read-only mode
skipping the task, and the secret never stored or logged. HTTP is faked only at requests.Session.request.
"""
from __future__ import annotations

import logging
from unittest.mock import patch

from django.urls import reverse

from dojo.pro.connectors.models import DownstreamConnector, DownstreamSettings
from dojo.pro.diagnostics.constants import Source, Status
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.rules import nodes, services, tasks
from dojo.pro.rules.constants import MAX_DIGEST_ITEMS, Channel, DeliveryStatus, Fidelity, Mode
from dojo.pro.rules.models import RuleDelivery
from dojo.pro.rules.services import RuleValidationError
from dojo.utils import dojo_crypto_encrypt
from unittests.dojo_test_case import DojoTestCase
from unittests.pro import sns_fakes as fake
from unittests.pro.test_read_only_mcp import set_read_only_mode
from unittests.pro.test_rules_fixtures import RulesWorldMixin, chain, manual

TASKS_DISPATCH = "dojo.pro.rules.tasks.dojo_dispatch_task"


class SNSNodeWorld(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.connector = DownstreamConnector.objects.create(
            integration_type="AmazonSNS", label="Security alerts", location="us-east-1",
            secret=dojo_crypto_encrypt(fake.SECRET_ACCESS_KEY), vendor_details={"access_key_id": fake.ACCESS_KEY_ID})

    def step(self, **config):
        return ("notify.sns", {"connection": str(self.connector.id), "topic_arn": fake.TOPIC_ARN, "per_item": False,
                               "subject": "Triage Engine: {{ ctx.rule_name }}",
                               "message": "{{finding.severity}}: {{finding.title}} ({{product.name}})",
                               "digest_count": 10, **config})

    def live_delivery(self, title="Live"):
        finding = self.make_finding(self.test_a, "Critical", title=title)
        rule = self.save(manual(), self.step(per_item=True), name=f"SNS live {title}", mode=Mode.LIVE)
        run = self.run_rule(rule)
        return RuleDelivery.objects.get(run_id=run.id, finding=finding)


class SNSNodeTest(SNSNodeWorld):
    def test_node_is_in_the_palette_with_pros_fields(self):
        catalogue = nodes.catalogue()
        node = next(t for t in catalogue["node_types"] if t["type"] == "notify.sns")
        self.assertEqual(("Publish to an SNS Topic", "Egress"), (node["label"], node["category"]))
        self.assertEqual(["connection", "topic_arn", "per_item", "subject", "message", "digest_count"],
                         [f["key"] for f in node["config_schema"]])
        self.assertEqual("{{finding.severity}}: {{finding.title}} ({{product.name}})",
                         nodes.defaults("notify.sns")["message"])
        self.assertNotIn("notify.sns", catalogue["unavailable"])
        self.assertNotIn("notify.sns", [t for t, _l, _c in nodes.UNAVAILABLE_CATALOGUE])

    def test_node_is_unavailable_without_an_enabled_connector_or_with_downstream_off(self):
        DownstreamConnector.objects.filter(pk=self.connector.pk).update(enabled=False)
        self.assertIn("No Amazon SNS connector", nodes.unavailable_nodes().get("notify.sns", ""))
        DownstreamConnector.objects.filter(pk=self.connector.pk).update(enabled=True)
        self.assertNotIn("notify.sns", nodes.unavailable_nodes())
        DownstreamSettings.objects.create(enabled=False)
        self.assertIn("Downstream Connectors are turned off", nodes.unavailable_nodes().get("notify.sns", ""))

    def test_builder_lists_the_sns_connections(self):
        github = DownstreamConnector.objects.create(integration_type="GitHub", label="Acme GitHub",
                                                    location="https://github.com/acme", secret=dojo_crypto_encrypt("ghp_placeholder"))
        self.client.force_login(self.admin)
        builder = self.client.get(reverse("pro_rule_add")).context["builder"]
        self.assertEqual([{"value": str(self.connector.id), "label": "Amazon SNS - Security alerts"}],
                         builder["options"]["connections"].get("notify.sns"))
        self.assertNotIn(str(self.connector.id),
                         [c["value"] for c in builder["options"]["connections"]["ticket.downstream"]])
        self.assertIn(str(github.id), [c["value"] for c in builder["options"]["connections"]["ticket.downstream"]])

    def test_save_validates_connection_topic_digest_and_subject(self):
        github = DownstreamConnector.objects.create(integration_type="GitHub", label="Acme GitHub",
                                                    location="https://github.com/acme", secret=dojo_crypto_encrypt("ghp_placeholder"))
        disabled = DownstreamConnector.objects.create(integration_type="AmazonSNS", label="Off", location="us-east-1",
                                                      enabled=False, vendor_details={"access_key_id": "AKIAX"})
        bad = {
            "connection": {"connection": "999999"},
            "github connection": {"connection": str(github.id)},
            "disabled connection": {"connection": str(disabled.id)},
            "topic": {"topic_arn": "arn:aws:sns:us-east-1:123:short"},
            "fifo": {"topic_arn": fake.TOPIC_ARN + ".fifo"},
            "host injection": {"topic_arn": "arn:aws:sns:us-east-1.evil.example.com:123456789012:t"},
            "digest low": {"digest_count": 0},
            "digest high": {"digest_count": MAX_DIGEST_ITEMS + 1},
            "batch subject with a finding token": {"subject": "{{ finding.title }}"},
            "template": {"message": "{{ nope.nothing }}"},
        }
        for name, config in bad.items():
            with self.subTest(name), self.assertRaises(RuleValidationError):
                self.save(manual(), self.step(**config), name=f"Bad {name}")
        rule = self.save(manual(), self.step(per_item=True, subject="{{ finding.severity }} finding"), name="Good")
        node = next(n for n in rule.graph["nodes"] if n["type"] == "notify.sns")
        self.assertEqual((str(self.connector.id), fake.TOPIC_ARN), (node["config"]["connection"],
                                                                     node["config"]["topic_arn"]))

    def test_simulate_records_an_exact_digest_and_sends_nothing(self):
        first = self.make_finding(self.test_a, "Critical", title="SQL injection")
        second = self.make_finding(self.test_a, "High", title="XSS")
        rule = self.save(manual(), self.step(), name="SNS simulate", mode=Mode.SIMULATE)
        transport = fake.SnsTransport([])
        with transport.installed():
            run = self.run_rule(rule)
        self.assertEqual([], transport.requests)
        delivery = RuleDelivery.objects.get(run_id=run.id)
        self.assertEqual((Channel.SNS, DeliveryStatus.SIMULATED, Fidelity.EXACT),
                         (delivery.channel, delivery.status, delivery.payload_fidelity))
        self.assertEqual("Amazon SNS - Security alerts - security-alerts", delivery.target)
        self.assertEqual({"connector_id": self.connector.id, "topic_arn": fake.TOPIC_ARN}, delivery.destination)
        payload = delivery.payload
        self.assertEqual(["message", "subject", "topic_arn"], sorted(payload))
        self.assertEqual((fake.TOPIC_ARN, "Triage Engine: SNS simulate"), (payload["topic_arn"], payload["subject"]))
        for finding in (first, second):
            self.assertIn(f"{finding.severity}: {finding.title} (Pro Asset A)", payload["message"])
            self.assertIn(reverse("view_finding", args=(finding.id,)), payload["message"])
        self.assertTrue(payload["message"].startswith("2 finding(s) from SNS simulate"))

    def test_digest_lists_at_most_digest_count_and_says_how_many_more(self):
        for index in range(4):
            self.make_finding(self.test_a, "High", title=f"Finding {index}")
        rule = self.save(manual(), self.step(digest_count=2), name="SNS digest", mode=Mode.SIMULATE)
        run = self.run_rule(rule)
        message = RuleDelivery.objects.get(run_id=run.id).payload["message"]
        self.assertEqual(2, message.count("High: Finding"))
        self.assertIn("2 more", message)

    def test_per_item_records_one_row_per_finding(self):
        findings = [self.make_finding(self.test_a, "Critical", title=f"Item {i}") for i in range(3)]
        rule = self.save(manual(), self.step(per_item=True, subject="{{ finding.severity }}: {{ finding.title }}"),
                         name="SNS per item", mode=Mode.SIMULATE)
        run = self.run_rule(rule)
        rows = {d.finding_id: d for d in RuleDelivery.objects.filter(run_id=run.id)}
        self.assertEqual({f.id for f in findings}, set(rows))
        for finding in findings:
            payload = rows[finding.id].payload
            self.assertEqual(f"Critical: {finding.title}", payload["subject"])
            self.assertTrue(payload["message"].startswith(f"Critical: {finding.title} (Pro Asset A)\n"))
            self.assertIn(reverse("view_finding", args=(finding.id,)), payload["message"])

    def test_cross_partition_topic_is_refused_at_save(self):
        for arn in ("arn:aws-cn:sns:cn-north-1:123456789012:alerts",
                    "arn:aws-us-gov:sns:us-gov-west-1:123456789012:alerts"):
            with self.subTest(arn=arn):
                with self.assertRaises(RuleValidationError) as caught:
                    self.save(manual(), self.step(topic_arn=arn), name=f"Cross {arn}")
                self.assertIn("partition", str(caught.exception))
        self.save(manual(), self.step(topic_arn="arn:aws:sns:eu-west-1:123456789012:alerts"), name="Same partition")
        china = DownstreamConnector.objects.create(
            integration_type="AmazonSNS", label="China", location="cn-north-1",
            secret=dojo_crypto_encrypt(fake.SECRET_ACCESS_KEY), vendor_details={"access_key_id": fake.ACCESS_KEY_ID})
        self.save(manual(), self.step(connection=str(china.id), topic_arn="arn:aws-cn:sns:cn-north-1:123456789012:a"),
                  name="China topic")
        with self.assertRaises(RuleValidationError):
            self.save(manual(), self.step(connection=str(china.id)), name="China connector, aws topic")

    def test_owner_who_cannot_see_a_finding_never_publishes_it(self):
        visible = self.make_finding(self.test_a, "Critical", title="Visible on A")
        hidden = self.make_finding(self.test_b, "Critical", title="Hidden on B")
        rule = self.save(manual(), self.step(), name="Reader SNS", user=self.reader, mode=Mode.SIMULATE)
        run = self.run_rule(rule)
        message = RuleDelivery.objects.get(run_id=run.id).payload["message"]
        self.assertIn(visible.title, message)
        self.assertNotIn(hidden.title, message)
        self.assertNotIn(reverse("view_finding", args=(hidden.id,)), message)
        self.assertTrue(message.startswith("1 finding(s) from Reader SNS"))

    def test_preview_counts_one_delivery_per_finding_with_one_message_per_item(self):
        for index in range(3):
            self.make_finding(self.test_a, "High", title=f"Preview {index}")
        result = services.preview(graph=chain(manual(), self.step(per_item=True,
                                                                 subject="{{ finding.title }}")),
                                  user=self.admin, name="P", limit=25)
        self.assertEqual([], result["errors"])
        trace = next(n for n in result["nodes"] if n["node_type"] == "notify.sns")
        self.assertEqual({"would_record": 3}, trace["summary"])
        result = services.preview(graph=chain(manual(), self.step()), user=self.admin, name="P", limit=25)
        trace = next(n for n in result["nodes"] if n["node_type"] == "notify.sns")
        self.assertEqual({"would_record": 1}, trace["summary"])


class SNSDeliveryTest(SNSNodeWorld):
    def test_live_delivery_publishes_and_records_the_message_id(self):
        delivery = self.live_delivery()
        self.assertEqual(DeliveryStatus.PENDING, delivery.status)
        transport = fake.SnsTransport([fake.publish({"TopicArn": fake.TOPIC_ARN,
                                                     "Message": delivery.payload["message"],
                                                     "Subject": delivery.payload["subject"]})])
        with transport.installed():
            self.assertEqual(DeliveryStatus.SENT, tasks.dispatch_delivery(delivery.id))
        transport.assert_complete(self)
        delivery.refresh_from_db()
        self.assertEqual("94f20ce6-13c5-43a0-9a9e-ca52d816e90b", delivery.external_ref)
        self.assertEqual("94f20ce6-13c5-43a0-9a9e-ca52d816e90b", delivery.response["message_id"])

    def test_throttling_is_retried_with_backoff_then_sent(self):
        delivery = self.live_delivery()
        transport = fake.SnsTransport([fake.publish(status=400, body=fake.error_body("Throttling", "Rate exceeded"))])
        with transport.installed(), patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(DeliveryStatus.FAILED, tasks.dispatch_delivery(delivery.id))
        transport.assert_complete(self)
        dispatch.assert_called_once()
        self.assertEqual((tasks.dispatch_delivery, delivery.id), dispatch.call_args.args)
        self.assertEqual(60, dispatch.call_args.kwargs["countdown"])
        self.assertTrue(dispatch.call_args.kwargs["force_async"])
        event = DiagnosticEvent.objects.get(source=Source.INTEGRATOR, operation="sns_publish")
        self.assertEqual((Status.FAILED, True), (event.status, event.detail["retry"]))
        transport = fake.SnsTransport([fake.publish()])
        with transport.installed():
            self.assertEqual(DeliveryStatus.SENT, tasks.dispatch_delivery(delivery.id))
        transport.assert_complete(self)
        delivery.refresh_from_db()
        self.assertEqual((2, DeliveryStatus.SENT), (delivery.attempts, delivery.status))

    def test_auth_error_is_dead_without_a_retry_and_recorded(self):
        delivery = self.live_delivery()
        transport = fake.SnsTransport([fake.publish(status=403, body=fake.error_body(
            "InvalidClientTokenId", "The security token included in the request is invalid."))])
        with transport.installed(), patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(DeliveryStatus.DEAD, tasks.dispatch_delivery(delivery.id))
        transport.assert_complete(self)
        dispatch.assert_not_called()
        delivery.refresh_from_db()
        self.assertIn("InvalidClientTokenId", delivery.last_error)
        event = DiagnosticEvent.objects.get(source=Source.INTEGRATOR, operation="sns_publish")
        self.assertEqual((Status.FAILED, False, "auth"), (event.status, event.detail["retry"], event.detail["code"]))
        self.assertEqual(self.connector.id, event.config_id)

    def test_delivery_is_refused_when_the_connectors_partition_changed(self):
        delivery = self.live_delivery()
        DownstreamConnector.objects.filter(pk=self.connector.pk).update(location="cn-north-1")
        transport = fake.SnsTransport([])
        with transport.installed(), patch(TASKS_DISPATCH) as dispatch:
            status = tasks.dispatch_delivery(delivery.id)
        self.assertEqual([], transport.requests)
        self.assertEqual(DeliveryStatus.DEAD, status)
        dispatch.assert_not_called()
        delivery.refresh_from_db()
        self.assertIn("partition", delivery.last_error)

    def test_malformed_answer_is_dead_without_a_retry(self):
        delivery = self.live_delivery()
        transport = fake.SnsTransport([fake.publish(body=b"<PublishResponse/>")])
        with transport.installed(), patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(DeliveryStatus.DEAD, tasks.dispatch_delivery(delivery.id))
        transport.assert_complete(self)
        dispatch.assert_not_called()
        self.assertIn("MessageId", RuleDelivery.objects.get(pk=delivery.pk).last_error)

    def test_disabled_or_deleted_connector_and_downstream_off_are_skipped(self):
        cases = (("disabled", lambda: DownstreamConnector.objects.filter(pk=self.connector.pk).update(enabled=False)),
                 ("switched off", lambda: DownstreamSettings.objects.create(enabled=False)),
                 ("deleted", lambda: DownstreamConnector.objects.filter(pk=self.connector.pk).delete()))
        for name, change in cases:
            with self.subTest(name):
                DownstreamSettings.objects.all().delete()
                DownstreamConnector.objects.filter(pk=self.connector.pk).update(enabled=True)
                delivery = self.live_delivery(title=f"Skip {name}")
                change()
                transport = fake.SnsTransport([])
                with transport.installed():
                    status = tasks.dispatch_delivery(delivery.id)
                self.assertEqual([], transport.requests)
                self.assertEqual(DeliveryStatus.SKIPPED, status)

    def test_read_only_mode_skips_the_delivery(self):
        delivery = self.live_delivery()
        set_read_only_mode(enabled=True)
        self.addCleanup(set_read_only_mode, enabled=False)
        transport = fake.SnsTransport([])
        with transport.installed():
            self.assertIsNone(tasks.dispatch_delivery(delivery.id))
        self.assertEqual([], transport.requests)
        delivery.refresh_from_db()
        self.assertEqual((DeliveryStatus.PENDING, 0), (delivery.status, delivery.attempts))

    def test_secret_is_never_stored_or_logged(self):
        records = []

        class Collect(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        handler = Collect(level=logging.DEBUG)
        root = logging.getLogger()
        root.addHandler(handler)
        previous = root.level
        root.setLevel(logging.DEBUG)
        try:
            failed = self.live_delivery(title="Fails")
            sent = self.live_delivery(title="Sent")
            transport = fake.SnsTransport([
                fake.publish(status=403, body=fake.error_body("SignatureDoesNotMatch",
                                                              f"signed with {fake.SECRET_ACCESS_KEY}")),
                fake.publish()])
            with transport.installed(), patch(TASKS_DISPATCH):
                tasks.dispatch_delivery(failed.id)
                tasks.dispatch_delivery(sent.id)
        finally:
            root.removeHandler(handler)
            root.setLevel(previous)
        transport.assert_complete(self)
        texts = [*records]
        for delivery in RuleDelivery.objects.filter(pk__in=[failed.pk, sent.pk]):
            texts += [repr(delivery.payload), repr(delivery.destination), repr(delivery.response), delivery.last_error,
                      delivery.signing_secret, delivery.target, delivery.title]
        for event in DiagnosticEvent.objects.all():
            texts += [event.summary, repr(event.detail), event.detail_message]
        for text in texts:
            self.assertNotIn(fake.SECRET_ACCESS_KEY, text or "")
