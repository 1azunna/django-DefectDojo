"""
Amazon SNS messaging connector (P9 9.4; owner answer Q14): Signature Version 4 against AWS's published test vectors,
the Publish request under a fixed clock, how SNS answers are classified, topic ARN and region validation, the
write-only encrypted secret, Test Connection (STS GetCallerIdentity from Celery) and the downstream permissions with
RBAC off and on. HTTP is faked only at requests.Session.request (unittests/pro/sns_fakes.py); no test contacts AWS.

The SigV4 vectors are AWS's signing test suite (get-vanilla, post-x-www-form-urlencoded:
https://github.com/awslabs/aws-c-auth/tree/main/tests/aws-signing-test-suite/v4, read 2026-11-29). The fixed-clock
Publish and GetCallerIdentity signatures were computed independently with botocore's SigV4Auth outside the product
code; the product does not use botocore.
"""
from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import patch

import requests
from django.contrib.auth.models import Permission
from django.db import connection
from django.test import SimpleTestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Dojo_User
from dojo.pro.connectors import downstream, egress
from dojo.pro.connectors.integrators import sns
from dojo.pro.connectors.integrators.base import RetryLater, VendorError
from dojo.pro.connectors.models import DownstreamConnector
from dojo.pro.connectors.templatetags.pro_connectors import pro_downstream_configured
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from dojo.utils_ssrf import SSRFError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro import sns_fakes as fake
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, mark_switched_over
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

VECTOR_KEY, VECTOR_SECRET = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
VECTOR_DATE = "20150830T123600Z"
FIXED = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
MESSAGE = "Critical: SQL injection (Asset A)\nhttps://dojo.example.com/finding/1"
SUBJECT = "Triage Engine: Critical alerts"
# botocore SigV4Auth, same request, same clock (see the module docstring)
PUBLISH_AUTH = ("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261129/us-east-1/sns/aws4_request, "
                "SignedHeaders=content-type;host;x-amz-date, "
                "Signature=a00e525a96950d3a6129443b5c2ed3a13ea93feea8a8c731bf54affc718602d8")
PUBLISH_BODY = (b"Action=Publish&Version=2010-03-31&TopicArn=arn%3Aaws%3Asns%3Aus-east-1%3A123456789012%3A"
                b"security-alerts&Subject=Triage%20Engine%3A%20Critical%20alerts&Message=Critical%3A%20SQL%20"
                b"injection%20%28Asset%20A%29%0Ahttps%3A%2F%2Fdojo.example.com%2Ffinding%2F1")
STS_AUTH = ("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261129/eu-west-1/sts/aws4_request, "
            "SignedHeaders=content-type;host;x-amz-date, "
            "Signature=cee03901723552f7eb8173329b441aeaabdcd4c8552bd232c18d5ffa792338e0")


def client(**kwargs):
    return sns.SNSClient(fake.ACCESS_KEY_ID, fake.SECRET_ACCESS_KEY, clock=lambda: FIXED, **kwargs)


class SigV4VectorTest(SimpleTestCase):
    def test_get_vanilla_vector(self):
        headers = {"Host": "example.amazonaws.com", "X-Amz-Date": VECTOR_DATE}
        canonical, signed = sns.canonical_request("GET", "/", "", headers, b"")
        self.assertEqual("GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n"
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", canonical)
        self.assertEqual("host;x-amz-date", signed)
        self.assertEqual("AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"
                         "bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63",
                         sns.string_to_sign(VECTOR_DATE, "20150830/us-east-1/service/aws4_request", canonical))
        self.assertEqual(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
            "SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            sns.authorization("GET", "/", "", headers, b"", access_key_id=VECTOR_KEY, secret_access_key=VECTOR_SECRET,
                              region="us-east-1", service="service", amz_date=VECTOR_DATE))

    def test_post_form_vector(self):
        body = b"Param1=value1"
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Host": "example.amazonaws.com",
                   "Content-Length": "13", "X-Amz-Date": VECTOR_DATE,
                   "x-amz-content-sha256": "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e"}
        canonical, signed = sns.canonical_request("POST", "/", "", headers, body)
        self.assertEqual("content-length;content-type;host;x-amz-content-sha256;x-amz-date", signed)
        self.assertEqual("AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"
                         "b1edd1d03544c25390e32085d55b57acc9a3961bb59415ff86c45c3d89d16cfb",
                         sns.string_to_sign(VECTOR_DATE, "20150830/us-east-1/service/aws4_request", canonical))
        self.assertTrue(sns.authorization(
            "POST", "/", "", headers, body, access_key_id=VECTOR_KEY, secret_access_key=VECTOR_SECRET,
            region="us-east-1", service="service", amz_date=VECTOR_DATE).endswith(
            "Signature=d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b"))


class SNSClientTest(SimpleTestCase):
    def test_publish_request_shape_under_a_fixed_clock(self):
        transport = fake.SnsTransport([fake.publish({"TopicArn": fake.TOPIC_ARN, "Subject": SUBJECT,
                                                     "Message": MESSAGE}, auth=PUBLISH_AUTH)])
        with transport.installed():
            message_id = client().publish(fake.TOPIC_ARN, MESSAGE, SUBJECT)
        transport.assert_complete(self)
        self.assertEqual("94f20ce6-13c5-43a0-9a9e-ca52d816e90b", message_id)
        self.assertEqual(PUBLISH_BODY, transport.requests[0]["body"])
        self.assertEqual("20261129T120000Z", transport.requests[0]["headers"]["X-Amz-Date"])

    def test_publish_goes_to_the_topics_region(self):
        arn = "arn:aws:sns:eu-central-1:123456789012:alerts"
        transport = fake.SnsTransport([fake.publish({"TopicArn": arn}, url="https://sns.eu-central-1.amazonaws.com/")])
        error = None
        with transport.installed():
            try:
                client().publish(arn, "x")
            except (RetryLater, VendorError) as exc:
                error = exc
        transport.assert_complete(self)
        self.assertIsNone(error)
        self.assertIn("/eu-central-1/sns/aws4_request", transport.requests[0]["headers"]["Authorization"])

    def test_throttling_and_server_errors_are_retry_later(self):
        for status, body in ((400, fake.error_body("Throttling", "Rate exceeded")),
                             (400, fake.error_body("ThrottlingException")), (429, b""),
                             (500, fake.error_body("InternalError", type_="Receiver")),
                             (503, fake.error_body("ServiceUnavailable"))):
            with self.subTest(status=status, body=body[:80]):
                transport = fake.SnsTransport([fake.publish(status=status, body=body)])
                with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
                    client().publish(fake.TOPIC_ARN, "x")
                transport.assert_complete(self)
                self.assertIsInstance(caught.exception, RetryLater)

    def test_network_error_is_retry_later(self):
        transport = fake.SnsTransport([fake.publish(error=requests.ConnectionError("reset"))])
        with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
            client().publish(fake.TOPIC_ARN, "x")
        transport.assert_complete(self)
        self.assertIsInstance(caught.exception, RetryLater)

    def test_auth_errors_are_permanent(self):
        for status, code in ((403, "InvalidClientTokenId"), (403, "SignatureDoesNotMatch"),
                             (403, "AuthorizationError"), (401, "NotAuthorized")):
            with self.subTest(code=code):
                transport = fake.SnsTransport([fake.publish(status=status, body=fake.error_body(
                    code, f"rejected {fake.SECRET_ACCESS_KEY}"))])
                with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
                    client().publish(fake.TOPIC_ARN, "x")
                transport.assert_complete(self)
                self.assertIsInstance(caught.exception, VendorError)
                self.assertEqual("auth", caught.exception.code)
                self.assertIn(code, caught.exception.message)
                self.assertNotIn(fake.SECRET_ACCESS_KEY, caught.exception.message)

    def test_other_client_errors_are_permanent(self):
        transport = fake.SnsTransport([fake.publish(status=404, body=fake.error_body("NotFound", "Topic does not "
                                                                                     "exist"))])
        with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
            client().publish(fake.TOPIC_ARN, "x")
        self.assertIsInstance(caught.exception, VendorError)
        self.assertEqual("NotFound", caught.exception.code)

    def test_malformed_success_is_permanent(self):
        for body in (b"<html>not xml", b"<PublishResponse><PublishResult/></PublishResponse>", b""):
            with self.subTest(body=body):
                transport = fake.SnsTransport([fake.publish(body=body)])
                with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
                    client().publish(fake.TOPIC_ARN, "x")
                transport.assert_complete(self)
                self.assertIsInstance(caught.exception, VendorError)
                self.assertEqual("malformed", caught.exception.code)

    def test_message_and_subject_limits(self):
        transport = fake.SnsTransport([fake.publish()])
        long_message = "é" * 200_000  # 400,000 UTF-8 bytes
        with transport.installed():
            client().publish(fake.TOPIC_ARN, long_message, "Line one\nline two\x07 " + "s" * 150)
        sent = transport.form()
        self.assertLessEqual(len(sent["Message"].encode()), sns.MESSAGE_MAX_BYTES)
        self.assertGreater(len(sent["Message"].encode()), sns.MESSAGE_MAX_BYTES - 8)
        self.assertTrue(sent["Message"].startswith("é" * 1000))
        self.assertLessEqual(len(sent["Subject"]), 99)
        self.assertTrue(sent["Subject"].startswith("Line one line two "))
        self.assertFalse(any(ord(c) < 32 or ord(c) == 127 for c in sent["Subject"]))

    def test_empty_subject_is_not_sent(self):
        transport = fake.SnsTransport([fake.publish()])
        with transport.installed():
            client().publish(fake.TOPIC_ARN, "x", " \n ")
        self.assertNotIn("Subject", transport.form())

    def test_caller_identity_signs_sts_in_the_location_region(self):
        transport = fake.SnsTransport([fake.get_caller_identity("eu-west-1", auth=STS_AUTH)])
        arn = None
        with transport.installed():
            try:
                arn = client().caller_identity("eu-west-1")
            except (RetryLater, VendorError) as exc:
                arn = exc
        transport.assert_complete(self)
        self.assertEqual("arn:aws:iam::123456789012:user/defectdojo-sns", arn)

    def test_requests_go_through_the_egress_session_without_environment_proxies(self):
        transport = fake.SnsTransport([fake.publish()])
        with transport.installed():
            sns.SNSClient(fake.ACCESS_KEY_ID, fake.SECRET_ACCESS_KEY).publish(fake.TOPIC_ARN, "x")
        transport.assert_complete(self)
        session = transport.requests[0]["session"]
        self.assertFalse(session.trust_env)
        self.assertIsInstance(session.get_adapter(fake.SNS_URL), egress._PinnedAdapter)

    def test_cross_partition_topic_is_refused_before_any_request(self):
        for location, arn in (("us-east-1", "arn:aws-cn:sns:cn-north-1:123456789012:t"),
                              ("us-east-1", "arn:aws-us-gov:sns:us-gov-west-1:123456789012:t"),
                              ("cn-north-1", fake.TOPIC_ARN)):
            transport = fake.SnsTransport([])
            with self.subTest(location=location, arn=arn):
                with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
                    client(location=location).publish(arn, "x")
                self.assertEqual([], transport.requests)
                self.assertEqual("partition_mismatch", getattr(caught.exception, "code", None))
        transport = fake.SnsTransport([fake.publish({"TopicArn": "arn:aws:sns:eu-central-1:123456789012:alerts"},
                                                    url="https://sns.eu-central-1.amazonaws.com/")])
        with transport.installed():
            client(location="us-east-1").publish("arn:aws:sns:eu-central-1:123456789012:alerts", "x")
        transport.assert_complete(self)

    def test_blocked_destination_is_permanent(self):
        transport = fake.SnsTransport([fake.publish(error=SSRFError("resolves to a private address"))])
        with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
            client().publish(fake.TOPIC_ARN, "x")
        transport.assert_complete(self)
        self.assertIsInstance(caught.exception, VendorError)
        self.assertEqual("blocked", caught.exception.code)

    def test_redirect_is_permanent_and_not_followed(self):
        transport = fake.SnsTransport([fake.publish(status=302, body=b"")])
        with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
            client().publish(fake.TOPIC_ARN, "x")
        transport.assert_complete(self)
        self.assertIsInstance(caught.exception, VendorError)
        self.assertEqual("redirect", caught.exception.code)

    def test_oversized_answer_is_refused_and_names_the_service(self):
        big = b"<x>" + b"a" * (sns.MAX_RESPONSE_BYTES + 1) + b"</x>"
        for name, call, entry in (("Amazon SNS", lambda c: c.publish(fake.TOPIC_ARN, "x"), fake.publish(body=big)),
                                  ("Amazon STS", lambda c: c.caller_identity("us-east-1"),
                                   fake.get_caller_identity("us-east-1", body=big))):
            transport = fake.SnsTransport([entry])
            with self.subTest(name), transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
                call(client())
            self.assertIsInstance(caught.exception, VendorError)
            self.assertEqual("too_large", caught.exception.code)
            self.assertIn(name, caught.exception.message)


class TopicValidationTest(SimpleTestCase):
    def test_topic_arn_and_region_validation(self):
        for arn, region in (("arn:aws:sns:us-east-1:123456789012:security-alerts", "us-east-1"),
                            ("arn:aws-us-gov:sns:us-gov-west-1:123456789012:t_1", "us-gov-west-1"),
                            ("arn:aws-cn:sns:cn-north-1:123456789012:t-1", "cn-north-1")):
            with self.subTest(arn=arn):
                self.assertEqual(region, sns.parse_topic_arn(arn).region)
        for bad in ("", "arn:aws:sqs:us-east-1:123456789012:q", "arn:aws:sns:us-east-1:12345678901:t",
                    "arn:aws:sns:us-east-1:123456789012:t.fifo", "arn:aws:sns:cn-north-1:123456789012:t",
                    "arn:aws-cn:sns:us-east-1:123456789012:t", "arn:aws:sns:us-gov-west-1:123456789012:t",
                    "arn:aws:sns:us-east-1:123456789012:a:b", "arn:aws:sns:US-EAST-1:123456789012:t"):
            with self.subTest(bad=bad), self.assertRaises(VendorError):
                sns.parse_topic_arn(bad)
        self.assertEqual("eu-west-1", sns.check_region(" eu-west-1 "))
        for bad in ("", "eu-west", "useast1", "eu-west-1a", "us-gov-west-1.example.com"):
            with self.subTest(region=bad), self.assertRaises(VendorError):
                sns.check_region(bad)

    def test_endpoint_is_built_from_the_region_only_no_host_injection(self):
        self.assertEqual("https://sns.us-east-1.amazonaws.com/", sns.endpoint("sns", "us-east-1"))
        self.assertEqual("https://sns.cn-north-1.amazonaws.com.cn/", sns.endpoint("sns", "cn-north-1"))
        self.assertEqual("https://sts.us-gov-west-1.amazonaws.com/", sns.endpoint("sts", "us-gov-west-1"))
        for bad in ("arn:aws:sns:evil.example.com:123456789012:t",
                    "arn:aws:sns:us-east-1.evil.example.com:123456789012:t",
                    "arn:aws:sns:us-east-1@evil.example.com:123456789012:t",
                    "arn:aws:sns:us-east-1/..:123456789012:t", "arn:aws:sns:us-east-1:123456789012:t\nHost: x"):
            transport = fake.SnsTransport([])
            with self.subTest(bad=bad):
                with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
                    client().publish(bad, "x")
                self.assertEqual([], transport.requests)
                self.assertIsInstance(caught.exception, VendorError)
        for bad in ("evil.example.com", "us-east-1.evil.example.com", "us-east-1:443"):
            transport = fake.SnsTransport([])
            with self.subTest(region=bad):
                with transport.installed(), self.assertRaises((RetryLater, VendorError)) as caught:
                    client().caller_identity(bad)
                self.assertEqual([], transport.requests)
                self.assertIsInstance(caught.exception, VendorError)

    def test_unicode_digits_and_overlong_segments_are_refused(self):
        for bad in ("us-east-\u0661", "us-east-\uff11", "us-" + "a" * 17 + "-1", "us-east-123", "\u0661\u0662-east-1"):
            with self.subTest(region=bad), self.assertRaises(VendorError):
                sns.check_region(bad)
        self.assertEqual("ap-southeast-2", sns.check_region("ap-southeast-2"))
        unicode_account = "\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669\u0660\u0661\u0662"
        for bad in (f"arn:aws:sns:us-east-1:{unicode_account}:t", "arn:aws:sns:us-east-\u0661:123456789012:t",
                    "arn:aws:sns:us-east-\uff11:123456789012:t",
                    "arn:aws:sns:us-" + "a" * 17 + "-1:123456789012:t"):
            transport = fake.SnsTransport([])
            with self.subTest(arn=bad):
                with transport.installed(), self.assertRaises((RetryLater, VendorError, UnicodeError)) as caught:
                    client().publish(bad, "x")
                self.assertEqual([], transport.requests)
                self.assertIsInstance(caught.exception, VendorError)
        for service in ("s3", "sns.evil.example.com", "sts/"):
            with self.subTest(service=service), self.assertRaises(VendorError):
                sns.endpoint(service, "us-east-1")


class SNSWorld(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.connector = DownstreamConnector.objects.create(
            integration_type="AmazonSNS", label="Security alerts", location="us-east-1",
            secret=dojo_crypto_encrypt(fake.SECRET_ACCESS_KEY), vendor_details={"access_key_id": fake.ACCESS_KEY_ID})

    def pages(self, connector):
        return [reverse("pro_connectors_downstream"),
                reverse("pro_connectors_downstream_instances", args=["amazon-sns"]),
                reverse("pro_connectors_downstream_mappings", args=["amazon-sns", connector.id]),
                reverse("pro_connectors_downstream_edit", args=["amazon-sns", connector.id])]


class SNSConnectorPagesTest(SNSWorld):
    def test_catalog_lists_amazon_sns_available_and_opsgenie_pagerduty_not(self):
        for user in (self.admin, self.staff):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.get(reverse("pro_connectors_downstream"))
                rows = {row["entry"].key: row for _c, rows in response.context["groups"] for row in rows}
                self.assertTrue(rows["amazon-sns"]["can_configure"])
                self.assertEqual(reverse("pro_connectors_downstream_new", args=["amazon-sns"]),
                                 rows["amazon-sns"]["url"])
                self.assertEqual(downstream.MESSAGING, rows["amazon-sns"]["entry"].category)
                for key in ("opsgenie", "pagerduty"):
                    self.assertFalse(rows[key]["entry"].available)
                    self.assertFalse(rows[key]["can_configure"])
                self.assertContains(response, "PagerDuty is not available in this edition.")
                self.assertContains(response, "Opsgenie is not available in this edition.")
                self.assertNotContains(response, "Amazon SNS is not available in this edition.")

    def test_new_form_has_pros_fields_and_note(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_connectors_downstream_new", args=["amazon-sns"]))
        self.assertEqual(200, response.status_code)
        for text in ("New Amazon SNS Connector", "Instance Label", "Location", "Access Key ID", "Secret Access Key",
                     "AKIAIOSFODNN7EXAMPLE", "sns:Publish",
                     ("The region is taken from the topic ARN, so one connection can publish to topics in more "
                      "than one region.")):
            self.assertContains(response, text)
        for text in ("Personal Access Token", "GitHub App", "Private Key"):
            self.assertNotContains(response, text)
        self.assertContains(response, '<span class="font-semibold">sns:Publish</span>', html=False)
        self.assertNotContains(response, "&lt;span")
        self.assertContains(response, "Grant sns:Publish only on the specific topic ARNs")

    def test_secret_is_encrypted_write_only_and_never_rendered(self):
        self.client.force_login(self.admin)
        secret = "kE9xSecretAccessKeyNeverRendered0000000001"
        response = self.client.post(reverse("pro_connectors_downstream_new", args=["amazon-sns"]), {
            "label": "Second", "location": "eu-west-1", "access_key_id": "AKIAI44QH8DHBEXAMPLE",
            "secret_access_key": secret})
        self.assertEqual(302, response.status_code)
        connector = DownstreamConnector.objects.get(integration_type="AmazonSNS", label="Second")
        self.assertNotIn(secret, connector.secret)
        self.assertEqual(secret, prepare_for_view(connector.secret))
        self.assertEqual(("eu-west-1", "AKIAI44QH8DHBEXAMPLE"),
                         (connector.location, connector.vendor_details["access_key_id"]))
        self.assertNotIn(secret, repr(connector.vendor_details))
        for url in self.pages(connector):
            with self.subTest(url=url):
                content = self.client.get(url).content.decode()
                self.assertNotIn(secret, content)
                self.assertNotIn(connector.secret, content)
        edit = reverse("pro_connectors_downstream_edit", args=["amazon-sns", connector.id])
        form = self.client.get(edit).context["form"]
        self.assertIn(form["secret_access_key"].value(), (None, ""))
        self.assertEqual("AKIAI44QH8DHBEXAMPLE", form["access_key_id"].value())
        # A blank secret keeps the stored one
        response = self.client.post(edit, {"label": "Second", "location": "us-west-2",
                                           "access_key_id": "AKIAI44QH8DHBEXAMPLE", "secret_access_key": ""})
        self.assertEqual(302, response.status_code)
        connector.refresh_from_db()
        self.assertEqual((secret, "us-west-2"), (prepare_for_view(connector.secret), connector.location))
        # ...but not for another access key ID: a secret belongs to its key
        response = self.client.post(edit, {"label": "Second", "location": "us-west-2",
                                           "access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": ""})
        self.assertEqual(200, response.status_code)
        self.assertIn("secret_access_key", response.context["form"].errors)
        connector.refresh_from_db()
        self.assertEqual("AKIAI44QH8DHBEXAMPLE", connector.vendor_details["access_key_id"])

    def test_form_validates_region_and_access_key_id(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_connectors_downstream_new", args=["amazon-sns"]), {
            "label": "Bad", "location": "us-east-1.evil.example.com", "access_key_id": "akia-not-a-key",
            "secret_access_key": "x" * 40})
        self.assertEqual(200, response.status_code)
        errors = response.context["form"].errors
        self.assertIn("location", errors)
        self.assertIn("access_key_id", errors)
        self.assertFalse(DownstreamConnector.objects.filter(label="Bad").exists())
        response = self.client.post(reverse("pro_connectors_downstream_new", args=["amazon-sns"]), {
            "label": "NoSecret", "location": "us-east-1", "access_key_id": fake.ACCESS_KEY_ID,
            "secret_access_key": ""})
        self.assertIn("secret_access_key", response.context["form"].errors)
        self.assertFalse(DownstreamConnector.objects.filter(label="NoSecret").exists())

    def test_test_connection_is_queued_and_the_task_checks_the_key_with_sts(self):
        from dojo.pro.connectors import tasks  # noqa: PLC0415 -- celery app import order

        self.client.force_login(self.admin)
        url = reverse("pro_connectors_downstream_test", args=["amazon-sns", self.connector.id])
        with patch("dojo.pro.connectors.ui.downstream_views.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url)
        self.assertEqual(302, response.status_code)
        dispatch.assert_called_once_with(tasks.test_downstream_connection, self.connector.id, force_async=True)
        transport = fake.SnsTransport([fake.get_caller_identity("us-east-1")])
        with transport.installed():
            result = tasks.test_downstream_connection(self.connector.id)
        transport.assert_complete(self)
        self.assertEqual((True, "arn:aws:iam::123456789012:user/defectdojo-sns"), (result["ok"], result["login"]))
        self.connector.refresh_from_db()
        last = self.connector.vendor_details["last_test"]
        self.assertTrue(last["ok"])
        self.assertNotIn(fake.SECRET_ACCESS_KEY, repr(self.connector.vendor_details))
        page = self.client.get(reverse("pro_connectors_downstream_mappings", args=["amazon-sns", self.connector.id]))
        self.assertContains(page, "arn:aws:iam::123456789012:user/defectdojo-sns")

    def test_test_connection_failure_is_stored(self):
        from dojo.pro.connectors import tasks  # noqa: PLC0415 -- celery app import order

        transport = fake.SnsTransport([fake.get_caller_identity("us-east-1", status=403, body=fake.error_body(
            "InvalidClientTokenId", "The security token included in the request is invalid."))])
        with transport.installed():
            result = tasks.test_downstream_connection(self.connector.id)
        transport.assert_complete(self)
        self.assertEqual((False, "auth"), (result["ok"], result["code"]))
        self.connector.refresh_from_db()
        self.assertFalse(self.connector.vendor_details["last_test"]["ok"])

    def test_connector_page_shows_messaging_details_not_mappings(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_connectors_downstream_mappings", args=["amazon-sns",
                                                                                      self.connector.id]))
        self.assertEqual(200, response.status_code)
        for text in ("Security alerts", "us-east-1", fake.ACCESS_KEY_ID, "Test Connection"):
            self.assertContains(response, text)
        for text in ("Issue Tracker Mapping", "Assignments"):
            self.assertNotContains(response, text)
        self.assertEqual(404, self.client.get(reverse("pro_connectors_downstream_mapping_new",
                                                      args=["amazon-sns", self.connector.id])).status_code)

    def test_downstream_tile_for_an_sns_connector(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_connectors_downstream"))
        tiles = [c for c in response.context["configured"] if c.entry.key == "amazon-sns"]
        self.assertEqual(["Amazon SNS Connector - Security alerts"], [str(t.title) for t in tiles])
        texts = " ".join(str(line.text) for line in tiles[0].lines)
        self.assertIn(fake.ACCESS_KEY_ID, texts)
        self.assertNotIn("Mapping", texts)
        self.assertNotIn(fake.SECRET_ACCESS_KEY, response.content.decode())

    def edit(self, **data):
        return self.client.post(reverse("pro_connectors_downstream_edit", args=["amazon-sns", self.connector.id]),
                                {"label": "Security alerts", "location": "us-east-1",
                                 "access_key_id": fake.ACCESS_KEY_ID, "secret_access_key": "", **data})

    def test_partition_change_requires_the_secret_again(self):
        self.client.force_login(self.admin)
        for region in ("cn-north-1", "us-gov-west-1"):
            with self.subTest(region=region):
                response = self.edit(location=region)
                self.assertEqual(200, response.status_code)
                self.assertIn("secret_access_key", response.context["form"].errors)
                self.connector.refresh_from_db()
                self.assertEqual("us-east-1", self.connector.location)
        self.assertEqual(302, self.edit(location="eu-west-1").status_code)
        self.connector.refresh_from_db()
        self.assertEqual(("eu-west-1", fake.SECRET_ACCESS_KEY),
                         (self.connector.location, prepare_for_view(self.connector.secret)))
        self.assertEqual(302, self.edit(location="cn-north-1", secret_access_key="n" * 40).status_code)
        self.connector.refresh_from_db()
        self.assertEqual("cn-north-1", self.connector.location)

    def test_location_change_clears_the_last_test(self):
        DownstreamConnector.objects.filter(pk=self.connector.pk).update(vendor_details={
            "access_key_id": fake.ACCESS_KEY_ID, "last_test": {"ok": True, "login": "arn:aws:iam::1:user/x"}})
        self.client.force_login(self.admin)
        self.assertEqual(302, self.edit(location="us-east-1").status_code)
        self.connector.refresh_from_db()
        self.assertIn("last_test", self.connector.vendor_details)
        self.assertEqual(302, self.edit(location="eu-west-1").status_code)
        self.connector.refresh_from_db()
        self.assertNotIn("last_test", self.connector.vendor_details)
        self.assertEqual(fake.ACCESS_KEY_ID, self.connector.vendor_details["access_key_id"])

    def test_push_to_connector_is_offered_only_for_ticketing_connectors(self):
        self.assertFalse(pro_downstream_configured())
        DownstreamConnector.objects.create(integration_type="GitHub", label="Acme GitHub",
                                           location="https://github.com/acme",
                                           secret=dojo_crypto_encrypt("ghp_placeholder"))
        self.assertTrue(pro_downstream_configured())


class SNSPermissionTest(RbacShadowMixin, SNSWorld):
    def grant(self, user, *codenames):
        user.user_permissions.add(*Permission.objects.filter(content_type__app_label="pro_connectors",
                                                             codename__in=codenames))
        return Dojo_User.objects.get(pk=user.pk)

    def test_pages_need_the_downstream_permissions_with_rbac_off_and_on(self):
        mark_switched_over()
        new = reverse("pro_connectors_downstream_new", args=["amazon-sns"])
        posts = [new, reverse("pro_connectors_downstream_test", args=["amazon-sns", self.connector.id]),
                 reverse("pro_connectors_downstream_edit", args=["amazon-sns", self.connector.id]),
                 reverse("pro_connectors_downstream_delete", args=["amazon-sns", self.connector.id])]
        data = {"label": "Reader made", "location": "us-east-1", "access_key_id": fake.ACCESS_KEY_ID,
                "secret_access_key": "y" * 40}
        for rbac in (False, True):
            with override_settings(PRO_RBAC_ENABLED=rbac), self.subTest(rbac=rbac):
                Dojo_User.objects.get(pk=self.reader.pk).user_permissions.clear()
                self.client.force_login(self.reader)
                for url in self.pages(self.connector):
                    self.assertIn(self.client.get(url).status_code, (400, 403), url)
                for url in posts:
                    self.assertIn(self.client.post(url, data).status_code, (400, 403), url)
                self.client.force_login(self.grant(self.reader, "view_downstreamconnector"))
                self.assertEqual(200, self.client.get(
                    reverse("pro_connectors_downstream_instances", args=["amazon-sns"])).status_code)
                self.assertIn(self.client.post(new, data).status_code, (400, 403))
                self.client.force_login(self.grant(self.reader, "add_downstreamconnector"))
                self.assertEqual(302, self.client.post(new, data).status_code)
                DownstreamConnector.objects.filter(label="Reader made").delete()
        self.assertTrue(DownstreamConnector.objects.filter(pk=self.connector.pk).exists())

    def test_change_and_delete_permissions_allow_edit_toggle_and_delete(self):
        mark_switched_over()
        data = {"label": "Renamed", "location": "us-west-2", "access_key_id": fake.ACCESS_KEY_ID,
                "secret_access_key": ""}
        for rbac in (False, True):
            with override_settings(PRO_RBAC_ENABLED=rbac), self.subTest(rbac=rbac):
                connector = DownstreamConnector.objects.create(
                    integration_type="AmazonSNS", label=f"Perm {rbac}", location="us-east-1",
                    secret=dojo_crypto_encrypt(fake.SECRET_ACCESS_KEY),
                    vendor_details={"access_key_id": fake.ACCESS_KEY_ID})
                edit = reverse("pro_connectors_downstream_edit", args=["amazon-sns", connector.id])
                toggle = reverse("pro_connectors_downstream_toggle", args=["amazon-sns", connector.id])
                delete = reverse("pro_connectors_downstream_delete", args=["amazon-sns", connector.id])
                reader = Dojo_User.objects.get(pk=self.reader.pk)
                reader.user_permissions.clear()
                reader = self.grant(reader, "view_downstreamconnector")
                tiles = [t for t in downstream.configured_connectors(reader) if t.label == connector.label]
                self.assertNotIn("Edit Configuration", [str(m.label) for m in tiles[0].menu])
                reader = self.grant(reader, "change_downstreamconnector")
                tiles = [t for t in downstream.configured_connectors(reader) if t.label == connector.label]
                self.assertIn("Edit Configuration", [str(m.label) for m in tiles[0].menu])
                self.client.force_login(reader)
                self.assertEqual(302, self.client.post(edit, {**data, "label": f"Renamed {rbac}"}).status_code)
                self.assertEqual(302, self.client.post(toggle, {"enabled": "false"}).status_code)
                connector.refresh_from_db()
                self.assertEqual((f"Renamed {rbac}", "us-west-2", False),
                                 (connector.label, connector.location, connector.enabled))
                self.assertIn(self.client.post(delete).status_code, (400, 403))
                self.client.force_login(self.grant(reader, "delete_downstreamconnector"))
                self.assertEqual(302, self.client.post(delete).status_code)
                self.assertFalse(DownstreamConnector.objects.filter(pk=connector.pk).exists())


class SNSQueryCountTest(PinnedMfaClockMixin, PinnedRulesListenerMixin, SNSWorld):
    def count(self, url):
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(200, self.client.get(url).status_code)
        return len(queries)

    def test_pages_query_count_does_not_grow_with_connectors(self):
        self.client.force_login(self.admin)
        urls = [reverse("pro_connectors_downstream"),
                reverse("pro_connectors_downstream_instances", args=["amazon-sns"])]
        for url in urls:
            self.client.get(url)  # warm caches
        before = [self.count(url) for url in urls]
        for index in range(3):
            DownstreamConnector.objects.create(
                integration_type="AmazonSNS", label=f"More {index}", location="us-east-1",
                secret=dojo_crypto_encrypt("z" * 40), vendor_details={"access_key_id": fake.ACCESS_KEY_ID})
        self.assertEqual(before, [self.count(url) for url in urls])
