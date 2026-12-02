"""Triage Engine webhook receivers: the public URL, receipts, pages, and rules woken by a webhook (P3 3.9, Q24)."""
import base64
import hashlib
import hmac
import io
import json
import re
import uuid
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.core.cache import cache
from django.db import connection
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.jira.models import JIRA_Issue
from dojo.models import Finding
from dojo.pro.rules import graph as rules_graph
from dojo.pro.rules import services, tasks, webhooks
from dojo.pro.rules.constants import MAX_WEBHOOK_BODY, MAX_WEBHOOK_DEPTH, Mode, ReceiptStatus
from dojo.pro.rules.models import (
    Rule,
    RuleDelivery,
    RuleRun,
    RuleRunNode,
    TriageEngineSettings,
    WebhookReceipt,
    WebhookReceiver,
)
from dojo.pro.rules.ui import webhook_views
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_rules_fixtures import RulesWorldMixin

WEBHOOK_DISPATCH = "dojo.pro.rules.webhooks.dojo_dispatch_task"
TASKS_DISPATCH = "dojo.pro.rules.tasks.dojo_dispatch_task"
SECRET = "s3cr3t-Shared-Value"
NOT_FOUND = {"detail": "Not found."}
# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


def receivers_on(*, enabled=True):
    TriageEngineSettings.objects.update_or_create(pk=1, defaults={"webhook_receivers_enabled": enabled})


def flow(*steps):
    """A linear graph whose steps continue on each node's first output (true, found, out)."""
    from dojo.pro.rules.nodes import NODE_TYPES  # noqa: PLC0415 -- test helper

    nodes, edges = [], []
    for index, (type_, config) in enumerate(steps, start=1):
        nodes.append({"id": f"n{index}", "type": type_, "name": "", "config": config, "position": {"x": 0, "y": 0}})
        if index > 1:
            edges.append({"id": f"e{index}", "source": f"n{index - 1}", "target": f"n{index}",
                          "sourceHandle": NODE_TYPES[nodes[index - 2]["type"]]["outputs"][0]})
    return {"nodes": nodes, "edges": edges}


def webhook_trigger(receiver, items_from="", fields=(), *, drop_missing=False):
    return ("trigger.webhook", {"receiver": receiver.id, "items_from": items_from, "fields": list(fields),
                                "drop_missing": drop_missing})


def mapping(name, path, type_="string", transform="", default="", *, required=False):
    return {"name": name, "path": path, "type": type_, "transform": transform, "default": default,
            "required": required}


def alert():
    return ("notify.alert", {"title": "Webhook {{ webhook.receiver }}", "description": "{{ ctx.count }} item(s)",
                             "recipients": []})


class WebhookWorldMixin(RulesWorldMixin):

    @classmethod
    def receiver(cls, owner=None, **data):
        data = {"name": f"Receiver {uuid.uuid4().hex[:8]}", "enabled": True, "auth_mode": "token", **data}
        return webhooks.create_receiver(owner or cls.admin, data)

    def url(self, receiver_or_id, token):
        public_id = receiver_or_id if isinstance(receiver_or_id, str) else str(receiver_or_id.public_id)
        return reverse("pro_webhook_receive", kwargs={"public_id": public_id, "token": token})

    def deliver(self, receiver, token, body=None, *, raw=None, content_type="application/json", **headers):
        data = raw if raw is not None else json.dumps(body if body is not None else {"hello": "world"}).encode()
        with patch(WEBHOOK_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.generic("POST", self.url(receiver, token), data=data, content_type=content_type,
                                           **headers)
        return response, dispatch

    @staticmethod
    def signature(body, secret=SECRET):
        return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class ReceiveTest(WebhookWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        cache.clear()
        receivers_on()

    def assert_not_found(self, response):
        self.assertEqual(404, response.status_code)
        self.assertEqual(NOT_FOUND, response.json())

    def test_unknown_id_and_bad_token_both_404(self):
        receiver, token = self.receiver()
        wrong = token[:-1] + ("A" if token[-1] != "A" else "B")
        bodies = []
        for public_id, candidate in ((str(uuid.uuid4()), token), (str(receiver.public_id), wrong),
                                     ("not-a-uuid", token), (str(receiver.public_id), "short"),
                                     ("-" * 36, token)):
            with self.subTest(public_id=public_id, token=candidate[:6]):
                response, dispatch = self.deliver(public_id, candidate)
                self.assert_not_found(response)
                dispatch.assert_not_called()
                bodies.append(response.content)
        self.assertEqual(1, len(set(bodies)))
        self.assertFalse(WebhookReceipt.objects.exists())

    def test_wrong_token_is_compared_in_constant_time_even_for_an_unknown_receiver(self):
        receiver, token = self.receiver()
        with patch("dojo.pro.rules.webhooks.hmac.compare_digest", wraps=hmac.compare_digest) as compare:
            self.deliver(str(uuid.uuid4()), token)
            self.deliver(receiver, token[:-1] + ("A" if token[-1] != "A" else "B"))
        self.assertEqual(2, compare.call_count)

    def test_receivers_turned_off_answer_404_and_record_nothing(self):
        receiver, token = self.receiver()
        receivers_on(enabled=False)
        response, dispatch = self.deliver(receiver, token)
        self.assert_not_found(response)
        dispatch.assert_not_called()
        self.assertFalse(WebhookReceipt.objects.exists())

    def test_hmac_valid_accepted_202(self):
        receiver, token = self.receiver(auth_mode="hmac_sha256", signature_header="X-Hub-Signature",
                                        signature_prefix="sha256=", secret=SECRET)
        body = json.dumps({"issue": {"key": "SEC-1"}}).encode()
        response, dispatch = self.deliver(receiver, token, raw=body, HTTP_X_HUB_SIGNATURE=self.signature(body),
                                          HTTP_USER_AGENT="Pro unit test")
        self.assertEqual(202, response.status_code)
        receipt = WebhookReceipt.objects.get()
        self.assertEqual({"receipt": receipt.id}, response.json())
        self.assertEqual(ReceiptStatus.RECEIVED, receipt.status)
        self.assertEqual({"issue": {"key": "SEC-1"}}, receipt.body)
        self.assertEqual({"content-type": "application/json", "user-agent": "Pro unit test"}, receipt.headers)
        self.assertEqual(hashlib.sha256(body).hexdigest(), receipt.body_digest)
        dispatch.assert_called_once_with(tasks.run_rules_for_receipt, receipt.id, force_async=True)
        receiver.refresh_from_db()
        self.assertEqual(1, receiver.receipt_count)
        self.assertIsNotNone(receiver.last_received)

    def test_hmac_invalid_rejected_404_body_not_stored(self):
        receiver, token = self.receiver(auth_mode="hmac_sha256", signature_header="X-Hub-Signature",
                                        signature_prefix="sha256=", secret=SECRET)
        body = json.dumps({"issue": {"key": "SEC-1"}}).encode()
        cases = {"unsigned": {}, "wrong secret": {"HTTP_X_HUB_SIGNATURE": self.signature(body, "other")},
                 "no prefix": {"HTTP_X_HUB_SIGNATURE": self.signature(body).removeprefix("sha256=")},
                 "tampered body": {"HTTP_X_HUB_SIGNATURE": self.signature(body + b" ")}}
        for name, headers in cases.items():
            with self.subTest(case=name):
                response, dispatch = self.deliver(receiver, token, raw=body, **headers)
                self.assert_not_found(response)
                dispatch.assert_not_called()
        receipts = list(WebhookReceipt.objects.all())
        self.assertEqual(4, len(receipts))
        for receipt in receipts:
            self.assertEqual(ReceiptStatus.REJECTED, receipt.status)
            self.assertIsNone(receipt.body)
            self.assertEqual({}, receipt.headers)
            self.assertEqual("Authentication failed.", receipt.reason)
            self.assertEqual(len(body), receipt.body_size)

    def test_header_and_basic_modes(self):
        header, header_token = self.receiver(auth_mode="header", secret_header="X-Webhook-Secret", secret=SECRET)  # noqa: S106 -- a header name
        self.assertEqual(202, self.deliver(header, header_token, HTTP_X_WEBHOOK_SECRET=SECRET)[0].status_code)
        self.assert_not_found(self.deliver(header, header_token, HTTP_X_WEBHOOK_SECRET=SECRET + "x")[0])
        self.assert_not_found(self.deliver(header, header_token)[0])
        basic, basic_token = self.receiver(auth_mode="basic", basic_username="sender", secret=SECRET)

        def auth(user, password):
            return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

        self.assertEqual(202, self.deliver(basic, basic_token, HTTP_AUTHORIZATION=auth("sender", SECRET))[0].status_code)
        for user, password in (("other", SECRET), ("sender", "wrong"), ("", "")):
            with self.subTest(user=user):
                self.assert_not_found(self.deliver(basic, basic_token, HTTP_AUTHORIZATION=auth(user, password))[0])
        self.assert_not_found(self.deliver(basic, basic_token, HTTP_AUTHORIZATION="Basic !!!")[0])
        accepted = WebhookReceipt.objects.exclude(status=ReceiptStatus.REJECTED)
        self.assertEqual(2, accepted.count())
        # The Authorization and secret headers are never stored.
        for receipt in WebhookReceipt.objects.all():
            self.assertNotIn("authorization", receipt.headers)
            self.assertNotIn("x-webhook-secret", receipt.headers)

    def test_oversized_413(self):
        receiver, token = self.receiver()
        body = b'{"a": "' + b"x" * MAX_WEBHOOK_BODY + b'"}'
        response, dispatch = self.deliver(receiver, token, raw=body)
        self.assertEqual(413, response.status_code)
        dispatch.assert_not_called()
        receipt = WebhookReceipt.objects.get()
        self.assertEqual((ReceiptStatus.REJECTED, None, len(body), ""),
                         (receipt.status, receipt.body, receipt.body_size, receipt.body_digest))
        # The same oversized body for a wrong token is a plain 404 and leaves nothing.
        self.assert_not_found(self.deliver(receiver, "A" * 43, raw=body)[0])
        self.assertEqual(1, WebhookReceipt.objects.count())

    def test_non_json_415(self):
        receiver, token = self.receiver()
        response, dispatch = self.deliver(receiver, token, raw=b"a=1", content_type="application/x-www-form-urlencoded")
        self.assertEqual(415, response.status_code)
        dispatch.assert_not_called()
        self.assertEqual(ReceiptStatus.REJECTED, WebhookReceipt.objects.get().status)
        self.assertEqual(202, self.deliver(receiver, token, content_type="application/vnd.api+json")[0].status_code)

    def test_invalid_deep_or_constant_json_400(self):
        receiver, token = self.receiver()
        deep = b"[" * (MAX_WEBHOOK_DEPTH + 1) + b"]" * (MAX_WEBHOOK_DEPTH + 1)
        very_deep = b"[" * 100_000 + b"]" * 100_000
        for name, raw in (("invalid", b"{not json"), ("deep", deep), ("very deep", very_deep),
                          ("nan", b'{"a": NaN}'), ("scalar", b'"text"'), ("not utf-8", b'{"a": "\xff"}')):
            with self.subTest(case=name):
                response, dispatch = self.deliver(receiver, token, raw=raw)
                self.assertEqual(400, response.status_code)
                dispatch.assert_not_called()
        self.assertEqual(6, WebhookReceipt.objects.filter(status=ReceiptStatus.REJECTED, body__isnull=True).count())
        nested = b"[" * MAX_WEBHOOK_DEPTH + b"]" * MAX_WEBHOOK_DEPTH
        self.assertEqual(202, self.deliver(receiver, token, raw=nested)[0].status_code)

    def test_disabled_receiver_rejected(self):
        receiver, token = self.receiver(enabled=False)
        response, dispatch = self.deliver(receiver, token)
        self.assert_not_found(response)
        dispatch.assert_not_called()
        receipt = WebhookReceipt.objects.get()
        self.assertEqual((ReceiptStatus.REJECTED, None, "The receiver is turned off."),
                         (receipt.status, receipt.body, receipt.reason))

    def test_duplicate_within_window_ignored(self):
        receiver, token = self.receiver()
        self.assertEqual(202, self.deliver(receiver, token, {"n": 1})[0].status_code)
        response, dispatch = self.deliver(receiver, token, {"n": 1})
        self.assertEqual((200, {"duplicate": True}), (response.status_code, response.json()))
        dispatch.assert_not_called()
        self.assertEqual(202, self.deliver(receiver, token, {"n": 2})[0].status_code)
        self.assertEqual(2, WebhookReceipt.objects.count())
        keyed, keyed_token = self.receiver(dedupe_header="X-Delivery-Id")
        self.assertEqual(202, self.deliver(keyed, keyed_token, {"n": 1}, HTTP_X_DELIVERY_ID="a")[0].status_code)
        self.assertEqual(200, self.deliver(keyed, keyed_token, {"n": 1}, HTTP_X_DELIVERY_ID="a")[0].status_code)
        self.assertEqual(202, self.deliver(keyed, keyed_token, {"n": 1}, HTTP_X_DELIVERY_ID="b")[0].status_code)
        # A delivery without the header is never a repeat.
        self.assertEqual(202, self.deliver(keyed, keyed_token, {"n": 1})[0].status_code)
        self.assertEqual(202, self.deliver(keyed, keyed_token, {"n": 1})[0].status_code)
        self.assertEqual(4, WebhookReceipt.objects.filter(receiver=keyed).count())
        self.assertEqual("a", WebhookReceipt.objects.filter(receiver=keyed).order_by("id").first().headers["x-delivery-id"])
        # Older than the window, the same body is new again.
        WebhookReceipt.objects.filter(receiver=receiver).update(received_at=timezone.now() - timezone.timedelta(days=2))
        self.assertEqual(202, self.deliver(receiver, token, {"n": 1})[0].status_code)

    @override_settings(RULES_V2_WEBHOOK_DEDUPE_WINDOW_SECONDS=0)
    def test_dedupe_window_zero_disables_dedupe(self):
        receiver, token = self.receiver()
        self.assertEqual(202, self.deliver(receiver, token, {"n": 1})[0].status_code)
        self.assertEqual(202, self.deliver(receiver, token, {"n": 1})[0].status_code)

    def test_dispatch_on_commit_only(self):
        receiver, token = self.receiver()
        with patch(WEBHOOK_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=False) as callbacks:
            response = self.client.post(self.url(receiver, token), data={"a": 1}, content_type="application/json")
            self.assertEqual(202, response.status_code)
            dispatch.assert_not_called()
        self.assertEqual(1, len(callbacks))
        with patch(WEBHOOK_DISPATCH) as dispatch:
            callbacks[0]()
        receipt = WebhookReceipt.objects.get()
        dispatch.assert_called_once_with(tasks.run_rules_for_receipt, receipt.id, force_async=True)

    def test_no_listeners_status(self):
        receiver, token = self.receiver()
        self.deliver(receiver, token)
        receipt = WebhookReceipt.objects.get()
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(ReceiptStatus.NO_LISTENERS, tasks.run_rules_for_receipt(receipt.id))
        dispatch.assert_not_called()
        receipt.refresh_from_db()
        self.assertEqual(([], 1), (receipt.rules_dispatched, receipt.dispatch_attempts))

    def test_dispatch_failed_then_retried(self):
        receiver, token = self.receiver()
        rule = services.save_rule(user=self.admin, name="Listener", mode=Mode.SIMULATE, enabled=True,
                                  graph=flow(webhook_trigger(receiver), alert()))
        with patch(WEBHOOK_DISPATCH, side_effect=RuntimeError("broker down")), \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(self.url(receiver, token), data={"a": 1}, content_type="application/json")
        self.assertEqual(202, response.status_code)
        receipt = WebhookReceipt.objects.get()
        self.assertEqual(ReceiptStatus.DISPATCH_FAILED, receipt.status)
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(1, tasks.retry_dispatch_failed())
        dispatch.assert_called_once_with(tasks.run_rules_for_receipt, receipt.id, force_async=True)
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(ReceiptStatus.DISPATCHED, tasks.run_rules_for_receipt(receipt.id))
        self.assertEqual(rule.id, dispatch.call_args.args[1])
        self.assertEqual(receipt.id, dispatch.call_args.kwargs["event"]["receipt_id"])
        self.assertTrue(dispatch.call_args.kwargs["force_async"])
        receipt.refresh_from_db()
        self.assertEqual([rule.id], receipt.rules_dispatched)
        # Done receipts are left alone by the retry and by a duplicate task.
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(0, tasks.retry_dispatch_failed())
            self.assertIsNone(tasks.run_rules_for_receipt(receipt.id))
        dispatch.assert_not_called()

    def test_retries_stop_at_the_limit(self):
        receiver, token = self.receiver()
        self.deliver(receiver, token)
        receipt = WebhookReceipt.objects.get()
        WebhookReceipt.objects.filter(id=receipt.id).update(status=ReceiptStatus.DISPATCH_FAILED, dispatch_attempts=15)
        with patch(TASKS_DISPATCH, side_effect=RuntimeError("broker down")):
            self.assertEqual(0, tasks.retry_dispatch_failed())
        receipt.refresh_from_db()
        self.assertEqual(16, receipt.dispatch_attempts)
        self.assertIn("Gave up after 16 attempts", receipt.reason)
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(0, tasks.retry_dispatch_failed())
        dispatch.assert_not_called()

    @override_settings(PRO_WEBHOOK_RATE_PER_ADDRESS="2/m")
    def test_address_limit_429_before_lookup(self):
        receiver, token = self.receiver()
        unknown = str(uuid.uuid4())
        statuses = [self.deliver(unknown, token)[0].status_code for _ in range(2)]
        response = self.deliver(receiver, token, {"n": 1})[0]
        self.assertEqual(([404, 404], 429, "60"), (statuses, response.status_code, response["Retry-After"]))
        self.assertFalse(WebhookReceipt.objects.exists())
        # Another address is not limited.
        self.assertEqual(202, self.deliver(receiver, token, {"n": 1}, REMOTE_ADDR="198.51.100.7")[0].status_code)

    @override_settings(PRO_WEBHOOK_RATE_PER_RECEIVER="2/m")
    def test_bad_tokens_never_use_up_the_senders_allowance(self):
        receiver, token = self.receiver()
        for _ in range(10):
            self.assert_not_found(self.deliver(receiver, "A" * 43, REMOTE_ADDR="203.0.113.9")[0])
        sender = {"REMOTE_ADDR": "198.51.100.7"}
        self.assertEqual(202, self.deliver(receiver, token, {"n": 1}, **sender)[0].status_code)
        self.assertEqual(202, self.deliver(receiver, token, {"n": 2}, **sender)[0].status_code)
        # The receiver's own limit still holds for requests that carry its token.
        self.assertEqual(429, self.deliver(receiver, token, {"n": 3}, **sender)[0].status_code)

    def chunked(self, receiver, token, data, *, declared=None):
        """A POST whose body the test controls byte for byte: no Content-Length (chunked) unless ``declared``."""
        request = RequestFactory().generic(
            "POST", self.url(receiver, token), CONTENT_TYPE="application/json",
            CONTENT_LENGTH="" if declared is None else str(declared), **{"wsgi.input": io.BytesIO(data)})
        with patch(WEBHOOK_DISPATCH), self.captureOnCommitCallbacks(execute=True):
            return webhook_views.webhook_receive(request, str(receiver.public_id), token)

    def test_chunked_body_over_the_limit_is_refused_unparsed(self):
        receiver, token = self.receiver()
        response = self.chunked(receiver, token, b'{"a": "' + b"x" * MAX_WEBHOOK_BODY + b'"}')
        self.assertEqual(413, response.status_code)
        receipt = WebhookReceipt.objects.get()
        self.assertEqual((ReceiptStatus.REJECTED, None, MAX_WEBHOOK_BODY + 1),
                         (receipt.status, receipt.body, receipt.body_size))
        self.assertEqual(202, self.chunked(receiver, token, b'{"small": true}').status_code)
        self.assertEqual({"small": True}, WebhookReceipt.objects.get(status=ReceiptStatus.RECEIVED).body)

    def test_body_shorter_than_its_content_length_is_refused(self):
        receiver, token = self.receiver()
        response = self.chunked(receiver, token, b'{"a": 1}', declared=100)
        self.assertEqual(400, response.status_code)
        receipt = WebhookReceipt.objects.get()
        self.assertEqual((ReceiptStatus.REJECTED, None, "The body ended before its Content-Length."),
                         (receipt.status, receipt.body, receipt.reason))

    def test_credential_like_keys_are_redacted(self):
        redacted = ("password", "secret_key", "auth_token", "access_key", "webhook_secret", "bearer_token",
                    "app_secret", "apiKey", "api_key", "Authorization", "clientSecret", "sessionId", "X-Signature",
                    "privateKey", "credentials", "passwd", "ssh_key", "encryptionKey")
        kept = ("author", "key", "issue_key", "issueKey", "title", "keywords", "tokenizer_name")
        body = dict.fromkeys((*redacted, *kept), "v")
        self.assertEqual({**dict.fromkeys(redacted, webhooks.REDACTED), **dict.fromkeys(kept, "v")}, webhooks.redact(body))

    def test_old_receipts_are_pruned_in_bounded_batches(self):
        receiver, _token = self.receiver()
        old = timezone.now() - timezone.timedelta(days=200)
        first, _second, third = (WebhookReceipt.objects.create(receiver=receiver, received_at=old, body={"n": n})
                                for n in range(3))
        replay = WebhookReceipt.objects.create(receiver=receiver, body={"n": 9}, replayed_from=first)
        with patch("dojo.pro.rules.tasks.RECEIPT_PRUNE_BATCH", 2), patch("dojo.pro.rules.tasks.RECEIPT_PRUNE_PASSES", 1):
            self.assertEqual(2, tasks.prune_receipts(timezone.now() - timezone.timedelta(days=180)))
        self.assertEqual({third.id, replay.id}, set(WebhookReceipt.objects.values_list("id", flat=True)))
        replay.refresh_from_db()
        self.assertIsNone(replay.replayed_from_id)
        self.assertEqual(1, tasks.prune_receipts(timezone.now() - timezone.timedelta(days=180)))
        self.assertEqual([replay.id], list(WebhookReceipt.objects.values_list("id", flat=True)))

    def test_only_the_receiver_route_shape_is_login_exempt(self):
        self.client.logout()
        receiver, token = self.receiver()
        self.assertEqual(405, self.client.get(self.url(receiver, token)).status_code)
        for path in (self.url(receiver, token) + "extra/", "/api/webhooks/in/", "/api/webhooks/in/only-one/"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(302, response.status_code)
                self.assertIn("login", response["Location"])

    def test_secrets_are_redacted_and_the_url_is_never_logged(self):
        receiver, token = self.receiver(auth_mode="header", secret_header="X-Webhook-Secret", secret=SECRET)  # noqa: S106 -- a header name
        body = {"user": "u", "password": "p4ss", "nested": [{"api_key": "k", "keep": 1}], "Access-Token": "t"}
        with self.assertNoLogs("django.request", level="WARNING"):
            self.deliver(receiver, token, body, HTTP_X_WEBHOOK_SECRET=SECRET)
            self.assert_not_found(self.deliver(receiver, token, body)[0])
            self.assert_not_found(self.deliver(str(uuid.uuid4()), token, body)[0])
        receipt = WebhookReceipt.objects.get(status=ReceiptStatus.RECEIVED)
        self.assertEqual({"user": "u", "password": "[REDACTED]", "nested": [{"api_key": "[REDACTED]", "keep": 1}],
                          "Access-Token": "[REDACTED]"}, receipt.body)
        stored = json.dumps([list(WebhookReceipt.objects.values()), list(WebhookReceiver.objects.values())],
                            default=str)
        for secret in (SECRET, token, "p4ss"):
            self.assertNotIn(secret, stored)

    def test_get_is_405_and_records_nothing(self):
        receiver, token = self.receiver()
        response = self.client.get(self.url(receiver, token))
        self.assertEqual(405, response.status_code)
        self.assertFalse(WebhookReceipt.objects.exists())

    def test_read_only_mode_refuses_deliveries(self):
        receiver, token = self.receiver()
        from dojo.models import System_Settings  # noqa: PLC0415 -- test-local

        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.read_only_mode = True
        system_settings.save()
        try:
            response = self.deliver(receiver, token)[0]
        finally:
            system_settings.read_only_mode = False
            system_settings.save()
        self.assertNotEqual(202, response.status_code)
        self.assertFalse(WebhookReceipt.objects.exists())


class ReceiverPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, WebhookWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        for codename in ("view_rule", "add_rule", "change_rule", "delete_rule"):
            cls.reader.user_permissions.add(Permission.objects.get(codename=codename, content_type__app_label="pro_rules"))

    def setUp(self):
        super().setUp()
        cache.clear()
        receivers_on()

    def pages(self, receiver):
        names = [reverse("pro_webhook_receivers"), reverse("pro_webhook_receiver_add")]
        return names + [reverse("pro_webhook_receiver", args=(receiver.id,)) + f"?tab={tab}"
                        for tab in ("setup", "sample", "receipts", "rules", "gateway")]

    def test_pages_render_for_a_rule_view_and_add_user(self):
        receiver, _token = self.receiver(owner=self.reader, name="Reader hook")
        self.client.force_login(self.reader)
        for url in self.pages(receiver):
            with self.subTest(url=url):
                self.assertEqual(200, self.client.get(url).status_code)
        content = self.client.get(reverse("pro_webhook_receivers")).content.decode()
        for needle in ("Webhook Receivers", "Webhook Gateway", "New Webhook Receiver", "Reader hook",
                       "Custom Webhook", "Receive JSON from any sender"):
            self.assertIn(needle, content)
        self.assertIn('data-nav-key="triage.webhook_receivers"', content)

    def test_empty_state_and_turned_off_chip(self):
        receivers_on(enabled=False)
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_webhook_receivers"))
        self.assertContains(response, "No webhook receivers yet.")
        self.assertContains(response, "Turned Off")

    def test_user_without_configuration_permission_is_denied(self):
        receiver, _token = self.receiver(owner=self.outsider)
        self.client.force_login(self.outsider)
        # PermissionDenied: this fork's handler answers 400 or 403 (as unittests.pro.test_rules_views asserts).
        for url in self.pages(receiver):
            with self.subTest(url=url):
                self.assertIn(self.client.get(url).status_code, (400, 403))
        response = self.client.post(reverse("pro_webhook_receiver_add"), {"name": "Sneaky", "auth_mode": "token"})
        self.assertIn(response.status_code, (400, 403))
        self.assertFalse(WebhookReceiver.objects.filter(name="Sneaky").exists())
        content = self.client.get(reverse("pro_rule_runs")).content.decode()
        self.assertNotIn('data-nav-key="triage.webhook_receivers"', content)

    def test_another_users_receiver_is_404(self):
        receiver, _token = self.receiver(owner=self.admin, name="Admin hook")
        self.client.force_login(self.reader)
        self.assertNotContains(self.client.get(reverse("pro_webhook_receivers")), "Admin hook")
        self.assertEqual(404, self.client.get(reverse("pro_webhook_receiver", args=(receiver.id,))).status_code)
        for name in ("pro_webhook_receiver_edit", "pro_webhook_receiver_rotate", "pro_webhook_receiver_delete",
                     "pro_webhook_receiver_sample", "pro_webhook_receiver_new_rule"):
            with self.subTest(action=name):
                self.assertEqual(404, self.client.post(reverse(name, args=(receiver.id,)), {"name": "x"}).status_code)
        self.assertTrue(WebhookReceiver.objects.filter(id=receiver.id, name="Admin hook").exists())

    def test_create_shows_the_url_once_and_secret_never_rendered(self):
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_webhook_receiver_add"), {
            "name": "Signed", "enabled": "on", "auth_mode": "hmac_sha256", "secret": SECRET,
            "signature_header": "X-Hub-Signature", "signature_prefix": "sha256="})
        self.assertEqual(200, response.status_code)
        receiver = WebhookReceiver.objects.get(name="Signed")
        self.assertEqual(self.reader.id, receiver.owner_id)
        url = response.context["new_url"]
        token = url.rstrip("/").rsplit("/", 1)[1]
        self.assertContains(response, url)
        self.assertEqual(webhooks.token_digest(token), receiver.token_digest)
        self.assertNotIn(SECRET, receiver.secret)
        self.assertTrue(receiver.secret.startswith("AES.2:"))
        for page in self.pages(receiver):
            with self.subTest(page=page):
                content = self.client.get(page).content.decode()
                self.assertNotIn(SECRET, content)
                self.assertNotIn(token, content)
        self.assertContains(self.client.get(reverse("pro_webhook_receiver", args=(receiver.id,))), "Secret is set")

    def test_edit_keeps_the_secret_when_left_blank_and_validates(self):
        receiver, _token = self.receiver(owner=self.reader, auth_mode="header", secret_header="X-S", secret=SECRET)  # noqa: S106 -- a header name
        stored = receiver.secret
        self.client.force_login(self.reader)
        url = reverse("pro_webhook_receiver_edit", args=(receiver.id,))
        response = self.client.post(url, {"name": "Renamed", "enabled": "on", "auth_mode": "header",
                                          "secret_header": "X-S", "secret": ""})
        self.assertEqual(302, response.status_code)
        receiver.refresh_from_db()
        self.assertEqual(("Renamed", stored), (receiver.name, receiver.secret))
        response = self.client.post(url, {"name": "Renamed", "auth_mode": "header", "secret_header": "Authorization"})
        self.assertEqual(400, response.status_code)
        self.assertContains(response, "Secret Header cannot be Authorization", status_code=400)

    def test_rotate_invalidates_old_url(self):
        receiver, old = self.receiver(owner=self.reader)
        old_id = str(receiver.public_id)
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_webhook_receiver_rotate", args=(receiver.id,)))
        new_id, new = response.context["new_url"].rstrip("/").rsplit("/", 2)[1:]
        self.assertNotEqual(old, new)
        receiver.refresh_from_db()
        # The whole URL changes: the old receiver id answers 404 even with the new token.
        self.assertEqual((new_id, True), (str(receiver.public_id), new_id != old_id))
        self.assertEqual(404, self.deliver(old_id, old)[0].status_code)
        self.assertEqual(404, self.deliver(old_id, new)[0].status_code)
        self.assertEqual(202, self.deliver(new_id, new)[0].status_code)
        self.assertIsNotNone(receiver.token_rotated_at)

    def test_delete_retires_the_url(self):
        receiver, token = self.receiver(owner=self.reader)
        self.client.force_login(self.reader)
        self.assertEqual(302, self.client.post(reverse("pro_webhook_receiver_delete", args=(receiver.id,))).status_code)
        self.assertEqual(404, self.deliver(receiver, token)[0].status_code)

    def test_get_has_no_writes(self):
        receiver, token = self.receiver(owner=self.admin)
        self.deliver(receiver, token)
        self.client.force_login(self.admin)
        for url in [*self.pages(receiver), reverse("pro_rule_settings")]:
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)

    def test_sample_payload_lists_paths(self):
        receiver, _token = self.receiver(owner=self.reader)
        self.client.force_login(self.reader)
        sample = {"data": {"alerts": [{"id": 7, "password": "x"}]}}
        response = self.client.post(reverse("pro_webhook_receiver_sample", args=(receiver.id,)),
                                    {"sample": json.dumps(sample)})
        self.assertEqual(302, response.status_code)
        receiver.refresh_from_db()
        self.assertEqual({"data": {"alerts": [{"id": 7, "password": "[REDACTED]"}]}}, receiver.sample_payload)
        page = self.client.get(reverse("pro_webhook_receiver", args=(receiver.id,)) + "?tab=sample")
        self.assertContains(page, "webhook.payload.data.alerts.0.id")
        bad = self.client.post(reverse("pro_webhook_receiver_sample", args=(receiver.id,)), {"sample": "{nope"})
        self.assertContains(bad, "The body is not valid JSON.", status_code=400)

    def test_replay_creates_new_receipt(self):
        receiver, token = self.receiver(owner=self.reader)
        self.deliver(receiver, token, {"n": 1})
        original = WebhookReceipt.objects.get()
        tasks.run_rules_for_receipt(original.id)
        self.client.force_login(self.reader)
        with patch(WEBHOOK_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_webhook_receipt_replay", args=(receiver.id, original.id)))
        self.assertEqual(302, response.status_code)
        replay = WebhookReceipt.objects.exclude(id=original.id).get()
        self.assertEqual((original.id, self.reader.id, {"n": 1}, ReceiptStatus.RECEIVED),
                         (replay.replayed_from_id, replay.replayed_by_id, replay.body, replay.status))
        dispatch.assert_called_once_with(tasks.run_rules_for_receipt, replay.id, force_async=True)

    def test_rejected_receipt_not_replayable(self):
        receiver, token = self.receiver(owner=self.reader, enabled=False)
        self.deliver(receiver, token)
        rejected = WebhookReceipt.objects.get()
        self.client.force_login(self.reader)
        WebhookReceiver.objects.filter(id=receiver.id).update(enabled=True)
        self.client.post(reverse("pro_webhook_receipt_replay", args=(receiver.id, rejected.id)))
        self.assertEqual(1, WebhookReceipt.objects.count())

    def test_replay_refused_while_the_receiver_is_off(self):
        receiver, token = self.receiver(owner=self.reader)
        self.deliver(receiver, token)
        accepted = WebhookReceipt.objects.get()
        WebhookReceiver.objects.filter(id=receiver.id).update(enabled=False)
        self.client.force_login(self.reader)
        self.client.post(reverse("pro_webhook_receipt_replay", args=(receiver.id, accepted.id)))
        self.assertEqual(1, WebhookReceipt.objects.count())

    def test_switch_is_superuser_only(self):
        receivers_on(enabled=False)
        self.client.force_login(self.staff)
        self.assertIn(self.client.post(reverse("pro_rule_settings"), {
            "restrict_email_to_users": "on", "webhook_receivers_enabled": "on"}).status_code, (400, 403))
        self.assertFalse(TriageEngineSettings.load().webhook_receivers_enabled)
        self.client.force_login(self.admin)
        self.assertEqual(302, self.client.post(reverse("pro_rule_settings"), {
            "restrict_email_to_users": "on", "webhook_receivers_enabled": "on"}).status_code)
        self.assertTrue(TriageEngineSettings.load().webhook_receivers_enabled)

    def test_new_rule_from_receiver_is_disabled_simulate(self):
        receiver, _token = self.receiver(owner=self.reader)
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_webhook_receiver_new_rule", args=(receiver.id,)))
        rule = Rule.objects.get(trigger_type="trigger.webhook")
        self.assertRedirects(response, reverse("pro_rule", args=(rule.id,)), fetch_redirect_response=False)
        self.assertEqual((False, Mode.SIMULATE, str(receiver.id), self.reader.id),
                         (rule.enabled, rule.mode, rule.trigger_event, rule.owner_id))


class WebhookRuleTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, WebhookWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        cache.clear()
        receivers_on()

    def receipt(self, receiver, body, headers=None):
        return WebhookReceipt.objects.create(receiver=receiver, status=ReceiptStatus.RECEIVED, body=body,
                                            headers=headers or {}, body_size=1)

    def run_for(self, rule, receipt):
        event = {"type": "webhook", "source": "webhook", "receipt_id": receipt.id}
        return self.run_rule(rule, event=event, trigger="webhook")

    def trace(self, run, node_id):
        return RuleRunNode.objects.get(run=run, node_id=node_id)

    def test_items_from_list_yields_items(self):
        receiver, _token = self.receiver()
        rule = services.save_rule(user=self.admin, name="List", mode=Mode.SIMULATE, enabled=True, graph=flow(
            webhook_trigger(receiver, "data.alerts", [mapping("id", "webhook.payload.id", "int"),
                                                      mapping("source", "webhook.root.source")]),
            ("filter.if", {"conditions": [{"path": "webhook.fields.id", "op": "neq", "value": "2"}], "mode": "all"}),
            alert()))
        receipt = self.receipt(receiver, {"source": "scanner", "data": {"alerts": [{"id": 1}, {"id": 2}, {"id": 3}]}})
        run = self.run_for(rule, receipt)
        self.assertEqual("S", run.status, run.error)
        self.assertEqual(("payload", 3), (run.stats["entity"], run.stats["scanned"]))
        self.assertEqual({"true": 2, "false": 1}, self.trace(run, "n2").output_counts)
        delivery = RuleDelivery.objects.get(run=run)
        self.assertEqual(f"Webhook {receiver.name}", delivery.title)
        self.assertEqual(("payload", 2, []), (delivery.payload["entity"], delivery.payload["count"],
                                               delivery.payload["findings"]))
        self.assertEqual([{"entity": "payload", "index": 0, "fields": {"id": 1, "source": "scanner"}},
                          {"entity": "payload", "index": 2, "fields": {"id": 3, "source": "scanner"}}],
                         delivery.payload["items"])

    def test_whole_payload_is_one_item_and_missing_path_is_none(self):
        items, stats = webhooks.build_items({"items_from": "", "fields": []}, {"a": 1})
        self.assertEqual((1, {}), (len(items), stats))
        items, stats = webhooks.build_items({"items_from": "nope", "fields": []}, {"a": 1})
        self.assertEqual(([], {"items_path_missing": 1}), (items, stats))

    def test_field_types_and_mismatch_counted(self):
        receiver, _token = self.receiver()
        fields = [mapping("count", "webhook.payload.count", "int"),
                  mapping("sev", "webhook.payload.level", "severity"),
                  mapping("code", "webhook.payload.level", "string", "numerical_severity"),
                  mapping("cwe", "webhook.payload.cwe", "int", "cwe_int"),
                  mapping("when", "webhook.payload.at", "datetime"),
                  mapping("tags", "webhook.payload.tags", "string_list"),
                  mapping("flag", "webhook.payload.flag", "bool", default="true"),
                  mapping("key", "webhook.payload.key", required=True),
                  mapping("agent", "webhook.headers.user-agent")]
        rule = services.save_rule(user=self.admin, name="Types", mode=Mode.SIMULATE, enabled=True, graph=flow(
            webhook_trigger(receiver, "items", fields, drop_missing=True), alert()))
        receipt = self.receipt(receiver, {"items": [
            {"count": "4", "level": "moderate", "cwe": "CWE-79", "at": "2026-11-19T10:00:00Z", "tags": "a",
             "key": "K-1"},
            {"count": "four", "level": "loud", "cwe": "x", "at": "yesterday", "tags": ["a", "b"], "flag": "maybe",
             "key": "K-2"},
            {"count": 1}]}, headers={"user-agent": "Sender/1"})
        run = self.run_for(rule, receipt)
        self.assertEqual({"type_mismatch": 6, "dropped_missing": 1}, self.trace(run, "n1").summary)
        items = RuleDelivery.objects.get(run=run).payload["items"]
        self.assertEqual({"count": 4, "sev": "Medium", "code": "S2", "cwe": 79, "when": "2026-11-19T10:00:00+00:00",
                          "tags": ["a"], "flag": True, "key": "K-1", "agent": "Sender/1"}, items[0]["fields"])
        self.assertEqual({"count": None, "sev": None, "code": None, "cwe": None, "when": None, "tags": ["a", "b"],
                          "flag": None, "key": "K-2", "agent": "Sender/1"}, items[1]["fields"])

    def test_items_are_capped(self):
        items, stats = webhooks.build_items({"items_from": "", "fields": []}, list(range(12)), limit=10)
        self.assertEqual((10, {"truncated": 2}), (len(items), stats))

    def test_lookup_finds_only_owner_findings(self):
        mine = self.make_finding(self.test_a, "High", title="Reader can edit")
        theirs = self.make_finding(self.test_b, "High", title="Reader cannot see")
        receiver, _token = self.receiver(owner=self.reader)
        rule = services.save_rule(user=self.reader, name="Lookup", mode=Mode.LIVE, enabled=True, graph=flow(
            webhook_trigger(receiver, "ids", [mapping("id", "webhook.payload")]),
            ("lookup.finding", {"match_by": "finding_id", "value": "{{ webhook.fields.id }}", "fallback_value": "",
                                "include_group_members": True, "limit": 10}),
            ("finding.add_tags", {"tags": ["from-webhook"]})))
        run = self.run_for(rule, self.receipt(receiver, {"ids": [mine.id, theirs.id, 999999]}))
        self.assertEqual("S", run.status, run.error)
        self.assertEqual({"found": 1, "not_found": 2}, self.trace(run, "n2").output_counts)
        self.assertTrue(mine.tags.filter(name="from-webhook").exists())
        self.assertFalse(theirs.tags.filter(name="from-webhook").exists())
        self.assertEqual([mine.id], run.stats["changed_ids"])

    def test_lookup_found_then_set_status_applies(self):
        finding = self.make_finding(self.test_a, "High", title="By hash", hash_code="abc123")
        receiver, _token = self.receiver()
        rule = services.save_rule(user=self.admin, name="Close", mode=Mode.LIVE, enabled=True, graph=flow(
            webhook_trigger(receiver, "", [mapping("hash", "webhook.payload.hash"),
                                           mapping("why", "webhook.payload.why")]),
            ("lookup.finding", {"match_by": "hash_code", "value": "{{ webhook.fields.missing }}",
                                "fallback_value": "{{ webhook.fields.hash }}", "include_group_members": True,
                                "limit": 10}),
            ("finding.set_status", {"status": "false_positive", "note": "Sender says: {{ webhook.fields.why }}"})))
        run = self.run_for(rule, self.receipt(receiver, {"hash": "abc123", "why": "not reachable"}))
        self.assertEqual("S", run.status, run.error)
        finding.refresh_from_db()
        self.assertTrue(finding.false_p)
        self.assertTrue(finding.notes.filter(entry__contains="Sender says: not reachable").exists())

    def test_lookup_by_jira_issue_includes_group_members_and_skips_archived(self):
        from dojo.models import Finding_Group  # noqa: PLC0415 -- test-local

        first = self.make_finding(self.test_a, "High", title="Grouped 1")
        second = self.make_finding(self.test_a, "High", title="Grouped 2")
        archived = self.make_finding(self.test_a, "High", title="Archived")
        single = self.make_finding(self.test_a, "High", title="Single")
        group = Finding_Group.objects.create(name="G", test=self.test_a, creator=self.admin)
        group.findings.add(first, second, archived)
        JIRA_Issue.objects.create(jira_id="10001", jira_key="SEC-1", finding_group_id=group.id)
        JIRA_Issue.objects.create(jira_id="10002", jira_key="SEC-2", finding_id=single.id)
        Finding.objects.filter(id=archived.id).update(archived_at=timezone.now())
        receiver, _token = self.receiver()
        rule = services.save_rule(user=self.admin, name="Jira", mode=Mode.LIVE, enabled=True, graph=flow(
            webhook_trigger(receiver, "issues", [mapping("key", "webhook.payload.key")]),
            ("lookup.finding", {"match_by": "jira_issue", "value": "{{ webhook.fields.key }}", "fallback_value": "",
                                "include_group_members": True, "limit": 10}),
            ("finding.add_tags", {"tags": ["jira"]})))
        run = self.run_for(rule, self.receipt(receiver, {"issues": [{"key": "SEC-1"}, {"key": "10002"}]}))
        self.assertEqual("S", run.status, run.error)
        # The lookup itself leaves the archived member out (the finding loader would also drop it later).
        self.assertEqual({"found": 3, "not_found": 0}, self.trace(run, "n2").output_counts)
        self.assertEqual({first.id, second.id, single.id}, set(run.stats["changed_ids"]))
        self.assertFalse(archived.tags.filter(name="jira").exists())

    def test_lookup_limit_sends_the_rest_to_not_found(self):
        findings = [self.make_finding(self.test_a, "Low", title=f"F{i}") for i in range(3)]
        receiver, _token = self.receiver()
        rule = services.save_rule(user=self.admin, name="Limit", mode=Mode.SIMULATE, enabled=True, graph=flow(
            webhook_trigger(receiver, "", [mapping("id", "webhook.payload")]),
            ("lookup.finding", {"match_by": "finding_id", "value": "{{ webhook.fields.id }}", "fallback_value": "",
                                "include_group_members": True, "limit": 2}),
            ("finding.add_tags", {"tags": ["l"]})))
        run = self.run_for(rule, self.receipt(receiver, [f.id for f in findings]))
        self.assertEqual({"found": 2, "not_found": 1}, self.trace(run, "n2").output_counts)
        self.assertEqual({"items_found": 2, "items_not_found": 1, "limited": 1}, self.trace(run, "n2").summary)

    def test_lookup_query_count_does_not_grow_with_items(self):
        receiver, _token = self.receiver()
        rule = services.save_rule(user=self.admin, name="Count", mode=Mode.SIMULATE, enabled=True, graph=flow(
            webhook_trigger(receiver, "", [mapping("id", "webhook.payload")]),
            ("lookup.finding", {"match_by": "unique_id_from_tool", "value": "{{ webhook.fields.id }}",
                                "fallback_value": "", "include_group_members": True, "limit": 1000}),
            ("finding.add_tags", {"tags": ["q"]})))
        counts = []
        for size in (1, 40):
            for i in range(size):
                self.make_finding(self.test_a, "Low", title=f"U{size}-{i}", unique_id_from_tool=f"u-{size}-{i}")
            WebhookReceiver.objects.filter(id=receiver.id).update(
                sample_payload=[f"u-{size}-{i}" for i in range(size)])
            with CaptureQueriesContext(connection) as ctx:
                result = services.preview(graph=rule.graph, user=self.admin, name="Count", limit=500)
            self.assertEqual({"found": size, "not_found": 0}, result["nodes"][1]["output_counts"])
            counts.append(len(ctx.captured_queries))
        self.assertEqual(counts[0], counts[1], counts)

    def test_rule_runs_once_per_receipt(self):
        receiver, _token = self.receiver()
        rule = services.save_rule(user=self.admin, name="Once", mode=Mode.SIMULATE, enabled=True,
                                  graph=flow(webhook_trigger(receiver), alert()))
        receipt = self.receipt(receiver, {"a": 1})
        event = {"type": "webhook", "receipt_id": receipt.id}
        tasks.run_rule_task(rule.id, trigger="webhook", event=event)
        self.assertIsNone(tasks.run_rule_task(rule.id, trigger="webhook", event=event))
        self.assertEqual(1, RuleRun.objects.filter(rule=rule).count())

    def test_receiver_the_owner_cannot_see_wakes_nothing(self):
        receiver, _token = self.receiver(owner=self.reader)
        rule = services.save_rule(user=self.reader, name="Reader rule", mode=Mode.SIMULATE, enabled=True,
                                  graph=flow(webhook_trigger(receiver), alert()))
        receipt = self.receipt(receiver, {"a": 1})
        WebhookReceiver.objects.filter(id=receiver.id).update(owner=self.admin)
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(ReceiptStatus.NO_LISTENERS, tasks.run_rules_for_receipt(receipt.id))
        dispatch.assert_not_called()
        run = self.run_for(rule, receipt)
        self.assertEqual((0, {"receiver_unavailable": 1}), (run.stats["scanned"], self.trace(run, "n1").summary))
        self.assertFalse(RuleDelivery.objects.filter(run=run).exists())

    def test_save_refuses_a_receiver_the_author_cannot_see(self):
        receiver, _token = self.receiver(owner=self.admin)
        with self.assertRaises(services.RuleValidationError) as caught:
            services.save_rule(user=self.reader, name="Peek", mode=Mode.SIMULATE, enabled=False,
                               graph=flow(webhook_trigger(receiver), alert()))
        missing = WebhookReceiver(id=987654)
        with self.assertRaises(services.RuleValidationError) as unknown:
            services.save_rule(user=self.reader, name="Peek", mode=Mode.SIMULATE, enabled=False,
                               graph=flow(webhook_trigger(missing), alert()))
        self.assertEqual(caught.exception.errors, unknown.exception.errors)

    def test_finding_node_after_webhook_trigger_refused(self):
        receiver, _token = self.receiver()
        _clean, errors = rules_graph.validate_graph(flow(webhook_trigger(receiver), ("finding.add_tags", {"tags": ["x"]})))
        self.assertIn("Add Tags works on findings; this rule's trigger emits webhook items.", errors)
        _clean, errors = rules_graph.validate_graph(flow(webhook_trigger(receiver), ("ticket.jira", {})))
        self.assertIn("Create a JIRA Issue works on findings; this rule's trigger emits webhook items.", errors)
        _clean, errors = rules_graph.validate_graph(flow(("trigger.manual", {"products": [], "conditions": [],
                                                                             "mode": "all"}),
                                                         ("lookup.finding", {"value": "x"})))
        self.assertIn("Find Findings by a Value reads webhook items; this rule's trigger emits findings.", errors)
        clean, errors = rules_graph.validate_graph(flow(
            webhook_trigger(receiver), ("lookup.finding", {"value": "{{ webhook.fields.id }}"}),
            ("finding.add_tags", {"tags": ["x"]})))
        self.assertEqual([], errors)
        self.assertTrue(rules_graph.is_linear(clean))

    def test_webhook_rule_has_no_run_now_and_cannot_be_enabled_while_receivers_are_off(self):
        receiver, _token = self.receiver()
        rule = services.save_rule(user=self.admin, name="No run now", mode=Mode.SIMULATE, enabled=True,
                                  graph=flow(webhook_trigger(receiver), alert()))
        self.client.force_login(self.admin)
        with patch("dojo.pro.rules.ui.views.dojo_dispatch_task") as dispatch:
            self.client.post(reverse("pro_rule_run_now", args=(rule.id,)))
        dispatch.assert_not_called()
        self.assertFalse(self.client.get(reverse("pro_rule", args=(rule.id,))).context["builder"]["can_run"])
        receivers_on(enabled=False)
        with self.assertRaises(services.RuleValidationError):
            services.set_enabled(rule, enabled=True)

    def test_preview_uses_the_sample_payload(self):
        receiver, _token = self.receiver()
        WebhookReceiver.objects.filter(id=receiver.id).update(sample_payload={"items": [{"a": 1}, {"a": 2}]})
        result = services.preview(graph=flow(webhook_trigger(receiver, "items"), alert()), user=self.admin,
                                  name="Preview")
        self.assertEqual(2, result["scanned"])
        self.assertEqual({"would_record": 1}, result["nodes"][1]["summary"])
        self.assertFalse(RuleRun.objects.exists())
