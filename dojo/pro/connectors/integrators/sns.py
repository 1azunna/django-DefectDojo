"""
Amazon SNS client of the downstream messaging integrator (P9 9.4). Celery tasks only.

Requests are AWS Query API calls (``Action=...&Version=...`` as a form body) signed with Signature Version 4, written
here rather than taken from boto3, which this edition has only as a transitive dependency of ``celery[sqs]``
(https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html). The endpoint is built only from a
region that passed ``check_region`` (``https://sns.<region>.amazonaws.com/``, ``.amazonaws.com.cn`` in China), so no
part of a host comes from user input; a topic is published in its own region, taken from its ARN ("You can publish
messages only to topics and endpoints in the same AWS Region", API_Publish). Every request goes through
the connectors' egress session (``egress.session(EgressPolicy.from_settings())``, ``trust_env`` off, so environment
proxies cannot bypass the address pinning; ``dojo.utils_ssrf.SSRFError`` on a refused address) with a ``(10, 30)`` timeout and redirects never followed; answers over
``MAX_RESPONSE_BYTES`` are refused.

Answers: a 2xx with a MessageId is sent. HTTP 429, 5xx, a network error and the throttling codes raise ``RetryLater``.
401/403 and the credential codes raise ``VendorError(code="auth")``; any other 4xx raises ``VendorError`` with SNS's
code. A 2xx without a MessageId raises ``VendorError(code="malformed")``: the message may have been published, so it
is never retried. The secret access key is used only to derive the signing key; it is never sent, logged or put in
an error.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import quote, urlencode, urlsplit

import requests
from defusedxml import ElementTree
from django.utils.translation import gettext as _

from dojo.pro.connectors import egress
from dojo.pro.connectors.integrators.base import RetryLater, VendorError, redacted
from dojo.utils_ssrf import SSRFError

TIMEOUT = (10, 30)
MAX_RESPONSE_BYTES = 1024 * 1024
READ_CHUNK_BYTES = 64 * 1024
CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8"
SNS_VERSION = "2010-03-31"
STS_VERSION = "2011-06-15"
# API_Publish: a message is at most 262,144 bytes by default; a subject has no line breaks or control characters and
# is "less than 100 characters long"
MESSAGE_MAX_BYTES = 262144
SUBJECT_MAX = 99
ACCESS_KEY_ID_RE = re.compile(r"^[A-Z0-9]{16,128}$")
# ASCII only and bounded: \d and [a-z] would otherwise admit Unicode digits and a region of any length
REGION_RE = re.compile(r"^(?:[a-z]{2}|us-gov)-[a-z]{1,16}-[0-9]{1,2}$", re.ASCII)
SERVICES = frozenset({"sns", "sts"})
# Pro's pattern (^arn:aws[\w-]*:sns:[a-z0-9-]+:\d{12}:[^:]+$) narrowed to SNS topic names (letters, digits, - and _,
# at most 256) and the three public partitions
TOPIC_ARN_RE = re.compile(r"^arn:(?P<partition>aws|aws-us-gov|aws-cn):sns:(?P<region>[a-z0-9-]{1,32}):"
                          r"(?P<account>[0-9]{12}):(?P<name>[A-Za-z0-9_-]{1,256}(?:\.fifo)?)$", re.ASCII)
RETRY_CODES = frozenset({"Throttling", "ThrottlingException", "ThrottledException", "RequestLimitExceeded",
                         "TooManyRequestsException", "ServiceUnavailable", "InternalError", "InternalFailure",
                         "KMSThrottling", "RequestTimeout"})
AUTH_CODES = frozenset({"AuthorizationError", "InvalidClientTokenId", "SignatureDoesNotMatch", "InvalidSecurity",
                        "UnrecognizedClientException", "NotAuthorized", "AccessDenied", "AccessDeniedException",
                        "MissingAuthenticationToken", "IncompleteSignature", "ExpiredToken", "ExpiredTokenException",
                        "OptInRequired"})
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


@dataclass(frozen=True)
class TopicArn:
    partition: str
    region: str
    account: str
    name: str


def partition_of(region: str) -> str:
    """The AWS partition of a region: aws-cn, aws-us-gov or aws."""
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


def check_region(region) -> str:
    value = str(region or "").strip()
    if not REGION_RE.fullmatch(value):
        raise VendorError(code="invalid_region", message=_("Enter an AWS region such as us-east-1."))
    return value


def parse_topic_arn(arn) -> TopicArn:
    value = str(arn or "").strip()
    match = TOPIC_ARN_RE.fullmatch(value)
    if match is None or not REGION_RE.fullmatch(match["region"]) or partition_of(match["region"]) != match["partition"]:
        raise VendorError(code="invalid_topic", message=_("That does not look like a topic ARN."))
    if match["name"].endswith(".fifo"):
        raise VendorError(code="invalid_topic", message=_("FIFO topics are not supported."))
    return TopicArn(match["partition"], match["region"], match["account"], match["name"])


def check_same_partition(topic: TopicArn, location) -> None:
    """A connector publishes only to topics in its own partition (the partition of its Location's region)."""
    if partition_of(check_region(location)) != topic.partition:
        raise VendorError(code="partition_mismatch", message=_(
            "The topic is in the %(topic)s partition but the connector's Location %(location)s is in %(connector)s. "
            "A connection publishes only to topics in its own AWS partition.")
            % {"topic": topic.partition, "location": str(location).strip(),
               "connector": partition_of(check_region(location))})


def endpoint(service: str, region: str) -> str:
    if service not in SERVICES:
        raise VendorError(code="invalid_service", message=_("Only Amazon SNS and STS are called."))
    region = check_region(region)
    suffix = "amazonaws.com.cn" if partition_of(region) == "aws-cn" else "amazonaws.com"
    return f"https://{service}.{region}.{suffix}/"


def clip_message(text) -> str:
    data = str(text or "").encode()
    if len(data) <= MESSAGE_MAX_BYTES:
        return data.decode()
    return data[:MESSAGE_MAX_BYTES].decode(errors="ignore")


def clean_subject(text) -> str:
    return " ".join(_CONTROL.sub(" ", str(text or "")).split())[:SUBJECT_MAX].strip()


# --------------------------------------------------------------------------------------------------
# Signature Version 4
# --------------------------------------------------------------------------------------------------

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def canonical_request(method: str, path: str, query: str, headers: dict, body: bytes) -> tuple[str, str]:
    """(the canonical request, its signed header list); every header given is signed."""
    canonical = {}
    for name, value in headers.items():
        canonical[name.strip().lower()] = " ".join(str(value).split())
    names = sorted(canonical)
    header_lines = "".join(f"{name}:{canonical[name]}\n" for name in names)
    signed = ";".join(names)
    return "\n".join([method, path, query, header_lines, signed, _sha256(body)]), signed


def string_to_sign(amz_date: str, scope: str, canonical: str) -> str:
    return "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, _sha256(canonical.encode())])


def authorization(method: str, path: str, query: str, headers: dict, body: bytes, *, access_key_id: str,
                  secret_access_key: str, region: str, service: str, amz_date: str) -> str:
    canonical, signed = canonical_request(method, path, query, headers, body)
    date = amz_date[:8]
    scope = f"{date}/{region}/{service}/aws4_request"
    key = _hmac(_hmac(_hmac(_hmac(f"AWS4{secret_access_key}".encode(), date), region), service), "aws4_request")
    signature = hmac.new(key, string_to_sign(amz_date, scope, canonical).encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed}, Signature={signature}"


# --------------------------------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------------------------------

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find(root, name):
    for element in root.iter():
        if _local(element.tag) == name:
            return (element.text or "").strip()
    return ""


class SNSClient:
    def __init__(self, access_key_id: str, secret_access_key: str, *, session=None, clock=None, location: str = ""):
        self.access_key_id = access_key_id or ""
        self._secret = secret_access_key or ""
        self.session = session
        self.clock = clock or (lambda: datetime.now(UTC))
        self.location = location

    def _session(self):
        """The connectors' egress session (pinned to checked addresses), never environment proxies."""
        try:
            session = egress.session(egress.EgressPolicy.from_settings())
        except egress.EgressConfigError as exc:
            raise VendorError(code="egress_refused", message=str(exc), error_type="dojo") from exc
        session.trust_env = False
        return session

    def _call(self, service: str, region: str, params: dict) -> bytes:
        url = endpoint(service, region)
        body = urlencode(params, quote_via=quote).encode()
        amz_date = self.clock().astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
        headers = {"Content-Type": CONTENT_TYPE, "X-Amz-Date": amz_date}
        signing = {**headers, "Host": urlsplit(url).hostname}
        headers["Authorization"] = authorization("POST", "/", "", signing, body, access_key_id=self.access_key_id,
                                                 secret_access_key=self._secret, region=region, service=service,
                                                 amz_date=amz_date)
        session = self.session or self._session()
        try:
            response = session.post(url, data=body, headers=headers, timeout=TIMEOUT, allow_redirects=False,
                                    stream=True)
            content = self._read(response, service)
        except SSRFError as exc:
            raise VendorError(code="blocked", message=_("Blocked destination: %(reason)s") % {"reason": exc}) from None
        except requests.RequestException as exc:
            msg = _("Could not reach Amazon %(service)s (%(error)s).") % {"service": service.upper(),
                                                                          "error": exc.__class__.__name__}
            raise RetryLater(code="network", message=msg) from None
        finally:
            if self.session is None:
                session.close()
        return self._classify(service, response.status_code, content)

    def _scrub(self, text: str) -> str:
        return text.replace(self._secret, "[REDACTED]") if self._secret else text

    @staticmethod
    def _read(response, service: str) -> bytes:
        chunks, size = [], 0
        for chunk in response.iter_content(READ_CHUNK_BYTES):
            size += len(chunk)
            if size > MAX_RESPONSE_BYTES:
                response.close()
                raise VendorError(code="too_large", message=_("Amazon %(service)s sent an answer that is too large.")
                                  % {"service": service.upper()})
            chunks.append(chunk)
        return b"".join(chunks)

    def _classify(self, service: str, status: int, content: bytes) -> bytes:
        if 200 <= status < 300:
            return content
        code = message = ""
        try:
            root = ElementTree.fromstring(content)
            code, message = _find(root, "Code"), _find(root, "Message")
        except Exception:
            code = message = ""
        name = f"Amazon {service.upper()}"
        detail = redacted(self._scrub(f"{code}: {message}" if message else code or f"HTTP {status}"))
        if status == 429 or status >= 500 or code in RETRY_CODES:
            raise RetryLater(code=code or f"http_{status}", message=_("%(name)s is busy (%(detail)s).")
                             % {"name": name, "detail": detail})
        if code in AUTH_CODES or status in {401, 403}:
            raise VendorError(code="auth", message=_("%(name)s refused the credentials (%(detail)s).")
                              % {"name": name, "detail": detail}, original=detail)
        if 300 <= status < 400:
            raise VendorError(code="redirect", message=_("%(name)s answered with a redirect, which is not followed.")
                              % {"name": name})
        raise VendorError(code=(code or f"http_{status}")[:32], message=_("%(name)s refused the request (%(detail)s).")
                          % {"name": name, "detail": detail}, original=detail)

    @staticmethod
    def _parse(content: bytes, element: str) -> str:
        try:
            return _find(ElementTree.fromstring(content), element) if content else ""
        except Exception:
            return ""

    def publish(self, topic_arn, message, subject="") -> str:
        """Publish ``message`` to the topic; returns SNS's MessageId."""
        topic = parse_topic_arn(topic_arn)
        if self.location:
            check_same_partition(topic, self.location)
        params = {"Action": "Publish", "Version": SNS_VERSION, "TopicArn": str(topic_arn).strip()}
        if subject := clean_subject(subject):
            params["Subject"] = subject
        params["Message"] = clip_message(message)
        message_id = self._parse(self._call("sns", topic.region, params), "MessageId")
        if not message_id:
            raise VendorError(code="malformed", message=_(
                "Amazon SNS answered without a MessageId, so the message may or may not have been published. It is "
                "not sent again."))
        return message_id

    def caller_identity(self, region) -> str:
        """Test Connection: STS GetCallerIdentity (needs no permission) in ``region``; returns the caller's ARN."""
        region = check_region(region)
        content = self._call("sts", region, {"Action": "GetCallerIdentity", "Version": STS_VERSION})
        arn = self._parse(content, "Arn")
        if not arn:
            raise VendorError(code="malformed", message=_("Amazon STS answered without the caller's ARN."))
        return arn
