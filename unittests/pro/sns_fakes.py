"""
Fakes for the Amazon SNS connector tests (no tests here).

``SnsTransport`` is a table of expected requests installed at ``requests.Session.request``, the transport method every
requests call goes through. Each entry: {"url", "form" (the exact form fields, decoded), "auth" (the exact
Authorization header, or None to check its shape only), "status", "body" (bytes), "raise"}. A request outside the
table is recorded in ``unexpected`` and answered 599 instead of raising, because the code under test turns exceptions
into delivery or connector errors that a raised AssertionError would hide.

Credentials and topics are AWS's documentation placeholders; no test contacts AWS.
"""
from __future__ import annotations

import re
from contextlib import contextmanager
from unittest.mock import patch
from urllib.parse import parse_qs

import requests

ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
TOPIC_ARN = "arn:aws:sns:us-east-1:123456789012:security-alerts"
SNS_URL = "https://sns.us-east-1.amazonaws.com/"
CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8"
SHAPE = re.compile(r"^AWS4-HMAC-SHA256 Credential=(?P<key>[A-Z0-9]+)/(?P<date>\d{8})/(?P<region>[a-z0-9-]+)/"
                   r"(?P<service>[a-z]+)/aws4_request, SignedHeaders=content-type;host;x-amz-date, "
                   r"Signature=[0-9a-f]{64}$")


def publish_ok(message_id="94f20ce6-13c5-43a0-9a9e-ca52d816e90b"):
    return (b'<PublishResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/"><PublishResult>'
            b"<MessageId>" + message_id.encode() + b"</MessageId></PublishResult><ResponseMetadata>"
            b"<RequestId>f187a3c1-376f-11df-8963-01868b7c937a</RequestId></ResponseMetadata></PublishResponse>")


def error_body(code, message="", type_="Sender"):
    return (f'<ErrorResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/"><Error><Type>{type_}</Type>'
            f"<Code>{code}</Code><Message>{message}</Message></Error>"
            f"<RequestId>9dd01905-5012-5f99-8663-4b3ecd0dfaef</RequestId></ErrorResponse>").encode()


def caller_ok(arn="arn:aws:iam::123456789012:user/defectdojo-sns"):
    return (b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>'
            b"<Arn>" + arn.encode() + b"</Arn><UserId>AIDACKCEVSQ6C2EXAMPLE</UserId><Account>123456789012</Account>"
            b"</GetCallerIdentityResult><ResponseMetadata><RequestId>01234567-89ab-cdef-0123-456789abcdef"
            b"</RequestId></ResponseMetadata></GetCallerIdentityResponse>")


def publish(form=None, *, status=200, body=None, url=SNS_URL, auth=None, error=None):
    """One expected Publish request; ``form`` holds the fields to compare (Action and Version are always checked)."""
    return {"url": url, "form": {"Action": "Publish", "Version": "2010-03-31", **(form or {})},
            "status": status, "body": publish_ok() if body is None else body, "auth": auth, "raise": error,
            "service": "sns"}


def get_caller_identity(region="us-east-1", *, status=200, body=None, auth=None):
    return {"url": f"https://sts.{region}.amazonaws.com/", "form": {"Action": "GetCallerIdentity",
                                                                    "Version": "2011-06-15"},
            "status": status, "body": caller_ok() if body is None else body, "auth": auth, "raise": None,
            "service": "sts", "exact_form": True}


class SnsTransport:
    def __init__(self, expected):
        self.expected = list(expected)
        self.requests = []
        self.unexpected = []
        self.mismatches = []

    def handle(self, session, method, url, data=None, headers=None, **kwargs):
        headers = dict(headers or {})
        body = data if isinstance(data, bytes) else (data or "").encode()
        self.requests.append({"method": method, "url": url, "body": body, "headers": headers, "kwargs": kwargs,
                              "session": session})
        if self.expected and self.expected[0]["url"] == url and method == "POST":
            entry = self.expected.pop(0)
            self._check(entry, body, headers, kwargs)
            if entry.get("raise") is not None:
                raise entry["raise"]
            return self._respond(entry, method, url)
        self.unexpected.append(f"{method} {url}")
        return self._respond({"status": 599, "body": b""}, method, url)

    def _check(self, entry, body, headers, kwargs):
        where = f"POST {entry['url']}"
        if headers.get("Content-Type") != CONTENT_TYPE:
            self.mismatches.append(f"{where}: Content-Type {headers.get('Content-Type')!r}")
        if not re.fullmatch(r"\d{8}T\d{6}Z", headers.get("X-Amz-Date", "")):
            self.mismatches.append(f"{where}: X-Amz-Date {headers.get('X-Amz-Date')!r}")
        auth = headers.get("Authorization", "")
        shape = SHAPE.match(auth)
        if entry.get("auth") is not None:
            if auth != entry["auth"]:
                self.mismatches.append(f"{where}: Authorization {auth!r} != {entry['auth']!r}")
        elif shape is None:
            self.mismatches.append(f"{where}: Authorization shape {auth!r}")
        elif (shape["key"], shape["service"], shape["date"]) != (
                ACCESS_KEY_ID, entry["service"], headers.get("X-Amz-Date", "")[:8]):
            self.mismatches.append(f"{where}: credential scope {auth!r}")
        if kwargs.get("allow_redirects") is not False:
            self.mismatches.append(f"{where}: redirects not disabled")
        if kwargs.get("timeout") != (10, 30):
            self.mismatches.append(f"{where}: timeout {kwargs.get('timeout')!r}")
        form = {k: v[0] for k, v in parse_qs(body.decode(), keep_blank_values=True).items()}
        expected = entry.get("form") or {}
        if entry.get("exact_form"):
            if form != expected:
                self.mismatches.append(f"{where}: form {form!r} != {expected!r}")
        else:
            for key, value in expected.items():
                if form.get(key) != value:
                    self.mismatches.append(f"{where}: {key}={form.get(key)!r} != {value!r}")
        for text in (body.decode("utf-8", "replace"), repr(headers)):
            if SECRET_ACCESS_KEY in text:
                self.mismatches.append(f"{where}: the secret access key was sent")

    @staticmethod
    def _respond(entry, method, url):
        response = requests.Response()
        response.status_code = entry.get("status", 200)
        response._content = entry.get("body") or b""
        response.headers.update({"Content-Type": "text/xml"})
        response._content_consumed = True  # iter_content serves the canned body
        response.url = url
        response.request = requests.Request(method, url).prepare()
        return response

    @contextmanager
    def installed(self):
        with patch("requests.Session.request", autospec=True, side_effect=self.handle):
            yield self

    def form(self, index=0):
        return {k: v[0] for k, v in parse_qs(self.requests[index]["body"].decode(), keep_blank_values=True).items()}

    def assert_complete(self, test):
        test.assertEqual([], self.unexpected, "requests outside the expected table")
        test.assertEqual([], self.mismatches, "expected requests that did not match")
        test.assertEqual([], self.expected, "expected requests that were never made")
