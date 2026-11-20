"""
Webhook receivers: the public inbound URL of the Triage Engine (owner answer Q24) and the items it hands to rules.

``api/webhooks/in/<public_id>/<token>/`` accepts JSON from the internet. The endpoint does no work beyond these
checks before it answers; the rules run later in Celery (``tasks.run_rules_for_receipt``):

1. A rate limit per client address, counted before anything is looked up; a per-receiver limit, counted only for
   requests that carry the receiver's token.
2. Receivers must be turned on by a superuser (Triage Engine Settings); off, every URL answers 404.
3. A body over MAX_WEBHOOK_BODY is refused (413): unread when its Content-Length says so, and after reading at most
   one byte more otherwise (chunked); a body shorter than its Content-Length is refused, never parsed.
4. The receiver is looked up by ``public_id`` and the SHA-256 of the token compared in constant time, against a
   dummy digest when there is no such receiver, so an unknown id and a wrong token cost the same.
5. An unknown receiver, a wrong token, a receiver that is turned off and a failed authentication all get the
   same 404 body. The last two leave a Rejected receipt (size, digest and reason only) when the token matched.
6. Content type (415) and JSON (400: nesting, size and value count bounded) are checked after authentication.
7. A repeat within the dedupe window is answered 200 ``{"duplicate": true}`` and recorded nowhere; anything else
   becomes a Received receipt and ``run_rules_for_receipt`` is queued after commit (202).

Only the token's digest is stored: the URL is shown once, when the token is issued or rotated. The shared secret
(header value, HMAC key or Basic password) is encrypted with ``dojo_crypto_encrypt`` and never shown again.
Stored bodies have the values of credential-like keys redacted, and stored headers are an allowlist that never
includes Authorization, cookies, the secret header or the signature header. Nothing here logs a token, a secret or
a header value.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import uuid
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import F
from django.http.request import RawPostDataException
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django_ratelimit import ALL
from django_ratelimit.core import is_ratelimited

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.diagnostics.constants import Source, Status
from dojo.pro.diagnostics.services import record_event
from dojo.pro.rbac import ownership
from dojo.pro.rules import conditions
from dojo.pro.rules.constants import (
    DEDUPE_WINDOW_DEFAULT_SECONDS,
    ENTITY_PAYLOAD,
    MAX_WEBHOOK_BODY,
    MAX_WEBHOOK_DEPTH,
    MAX_WEBHOOK_FIELDS,
    MAX_WEBHOOK_ITEMS,
    MAX_WEBHOOK_VALUES,
    SAMPLE_PATH_DEPTH,
    SAMPLE_PATH_LIMIT,
    WEBHOOK_RATE_PER_ADDRESS,
    WEBHOOK_RATE_PER_RECEIVER,
    AuthMode,
    ReceiptStatus,
)
from dojo.pro.rules.models import TriageEngineSettings, WebhookReceipt, WebhookReceiver
from dojo.utils import dojo_crypto_encrypt, prepare_for_view

logger = logging.getLogger(__name__)

TOKEN_BYTES = 32  # 256 random bits, 43 URL-safe characters
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_PUBLIC_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# Compared against when there is no receiver, so the lookup costs the same either way.
_DUMMY_DIGEST = hashlib.sha256(b"no such receiver").hexdigest()
HEADER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,99}$")
# Headers a receiver may never name for its secret, dedupe key or signature: they carry other credentials or are
# set by the HTTP layer.
FORBIDDEN_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie", "host",
                               "content-length", "content-type", "transfer-encoding", "x-forwarded-for"})
STORED_HEADERS = ("content-type", "user-agent")
# A key is redacted when one of its words (split at _, -, ., spaces and camelCase) is one of these, or when it ends in
# "key" after one of _KEY_QUALIFIERS (secret_key, accessKey, api_key). "author", "key" and "issue_key" are kept: they
# name people and tickets that rules read.
_REDACT_WORDS = frozenset({"password", "passwd", "pwd", "secret", "secrets", "token", "tokens", "apikey", "auth",
                           "authorization", "bearer", "credential", "credentials", "signature", "cookie", "cookies",
                           "session", "sessionid", "privatekey", "accesskey", "secretkey", "passphrase"})
_KEY_QUALIFIERS = frozenset({"access", "secret", "api", "private", "signing", "encryption", "client", "master", "ssh",
                             "session", "auth", "app"})
_KEY_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
REDACTED = "[REDACTED]"
_ITEM_PATH = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){0,19}$")
FIELD_ROOTS = ("webhook.payload", "webhook.root", "webhook.headers")
_FIELD_NAME = re.compile(r"^[a-z][a-z0-9_]{0,49}$")
NOT_FOUND_BODY = {"detail": "Not found."}


class ReceiverError(ValueError):

    def __init__(self, errors):
        super().__init__("; ".join(f"{k}: {v}" for k, v in errors.items()))
        self.errors = errors


# --------------------------------------------------------------------------------------------------
# Tokens, settings, visibility
# --------------------------------------------------------------------------------------------------

def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def receivers_enabled() -> bool:
    return TriageEngineSettings.load().webhook_receivers_enabled


def dedupe_window_seconds() -> int:
    value = getattr(settings, "RULES_V2_WEBHOOK_DEDUPE_WINDOW_SECONDS", None)
    if value is None:
        value = os.environ.get("DD_RULES_V2_WEBHOOK_DEDUPE_WINDOW_SECONDS", DEDUPE_WINDOW_DEFAULT_SECONDS)
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return DEDUPE_WINDOW_DEFAULT_SECONDS


def visible_receivers(user):
    """
    Receivers ``user`` may see: their own, or every receiver for a superuser. With RBAC mode on, a receiver transferred
    to a group is its Owners' and Maintainers' instead of its former owner's, and one given to the instance is
    superusers' (``ownership.visible_q``).
    """
    queryset = WebhookReceiver.objects.all()
    if user is None or not user.is_active:
        return queryset.none()
    return queryset if user.is_superuser else queryset.filter(ownership.visible_q("receiver", user))


def can_listen(owner, receiver) -> bool:
    """A rule may listen to a receiver only while its owner is active and may see that receiver."""
    if owner is None or not owner.is_active or receiver is None:
        return False
    if owner.is_superuser:
        return True
    if not ownership.available():
        return receiver.owner_id == owner.id
    return visible_receivers(owner).filter(pk=receiver.pk).exists()


def receiver_url(receiver, token):
    path = reverse("pro_webhook_receive", kwargs={"public_id": str(receiver.public_id), "token": token})
    return settings.SITE_URL.rstrip("/") + path


# --------------------------------------------------------------------------------------------------
# Create, edit, rotate
# --------------------------------------------------------------------------------------------------

def _clean_header(value, label, errors, key):
    value = (value or "").strip()
    if not value:
        return ""
    if not HEADER_NAME.match(value):
        errors[key] = _("%(label)s must be a header name such as X-Signature.") % {"label": label}
    elif value.lower() in FORBIDDEN_HEADERS:
        errors[key] = _("%(label)s cannot be %(name)s.") % {"label": label, "name": value}
    return value


def _clean(receiver, data):
    """Validated receiver fields from ``data``; raises ReceiverError with a message per field."""
    errors = {}
    name = (data.get("name") or "").strip()
    if not name:
        errors["name"] = _("Give the receiver a name.")
    elif len(name) > 255:
        errors["name"] = _("Names are limited to 255 characters.")
    elif WebhookReceiver.objects.filter(name__iexact=name).exclude(id=getattr(receiver, "id", None)).exists():
        errors["name"] = _("Another receiver already has this name.")
    auth_mode = data.get("auth_mode") or AuthMode.TOKEN
    if auth_mode not in AuthMode.values:
        errors["auth_mode"] = _("Pick an authentication.")
    secret = data.get("secret") or ""
    if len(secret) > 500:
        errors["secret"] = _("Secrets are limited to 500 characters.")
    clean = {
        "name": name, "enabled": bool(data.get("enabled")), "auth_mode": auth_mode,
        "secret_header": _clean_header(data.get("secret_header"), _("Secret Header"), errors, "secret_header"),
        "signature_header": _clean_header(data.get("signature_header"), _("Signature Header"), errors,
                                          "signature_header"),
        "signature_prefix": (data.get("signature_prefix") or "").strip()[:50],
        "basic_username": (data.get("basic_username") or "").strip()[:150],
        "dedupe_header": _clean_header(data.get("dedupe_header"), _("Dedupe Header"), errors, "dedupe_header"),
    }
    has_secret = bool(secret) or bool(receiver is not None and receiver.secret)
    if auth_mode == AuthMode.HEADER and not clean["secret_header"] and "secret_header" not in errors:
        errors["secret_header"] = _("Name the header that carries the secret.")
    if auth_mode == AuthMode.HMAC_SHA256 and not clean["signature_header"] and "signature_header" not in errors:
        errors["signature_header"] = _("Name the header that carries the signature.")
    if auth_mode == AuthMode.BASIC and not clean["basic_username"]:
        errors["basic_username"] = _("Give the username the sender signs in with.")
    if auth_mode != AuthMode.TOKEN and not has_secret and "secret" not in errors:
        errors["secret"] = _("This authentication needs a secret.")
    credential_headers = {clean["secret_header"].lower(), clean["signature_header"].lower()} - {""}
    if clean["dedupe_header"] and clean["dedupe_header"].lower() in credential_headers:
        errors["dedupe_header"] = _("The dedupe header cannot be the secret or signature header.")
    if errors:
        raise ReceiverError(errors)
    return clean, secret


def create_receiver(user, data):
    """Create a receiver owned by ``user``. Returns (receiver, token); the token is never stored or shown again."""
    clean, secret = _clean(None, data)
    token = secrets.token_urlsafe(TOKEN_BYTES)
    receiver = WebhookReceiver.objects.create(owner=user, token_digest=token_digest(token),
                                              secret=dojo_crypto_encrypt(secret) if secret else "", **clean)
    return receiver, token


def update_receiver(receiver, data):
    """Save edits; a blank secret keeps the stored one."""
    clean, secret = _clean(receiver, data)
    for key, value in clean.items():
        setattr(receiver, key, value)
    if secret:
        receiver.secret = dojo_crypto_encrypt(secret)
    if receiver.auth_mode == AuthMode.TOKEN:
        receiver.secret = ""
    receiver.save()
    return receiver


def rotate_token(receiver):
    """
    Issue a whole new URL: a new public id and a new token. The old URL stops working when this commits, and its
    public id no longer names the receiver, so a former holder cannot even reach its rate limit. Returns the token.
    """
    token = secrets.token_urlsafe(TOKEN_BYTES)
    with transaction.atomic():
        WebhookReceiver.objects.select_for_update().filter(id=receiver.id).update(
            public_id=uuid.uuid4(), token_digest=token_digest(token), token_rotated_at=timezone.now())
    receiver.refresh_from_db()
    return token


# --------------------------------------------------------------------------------------------------
# Receiving
# --------------------------------------------------------------------------------------------------

def _header(meta, name):
    if not name:
        return None
    return meta.get("HTTP_" + name.upper().replace("-", "_"))


def _equal(given, expected):
    return hmac.compare_digest(str(given).encode("utf-8", "surrogatepass"), str(expected).encode("utf-8"))


def verify(receiver, meta, body):
    """None when the request passes the receiver's authentication, else the reason (never naming a value)."""
    if receiver.auth_mode == AuthMode.TOKEN:
        return None
    secret = prepare_for_view(receiver.secret) if receiver.secret else ""
    if not secret:
        return _("Authentication failed: the receiver has no secret.")
    if receiver.auth_mode == AuthMode.HEADER:
        given = _header(meta, receiver.secret_header)
        return None if given is not None and _equal(given, secret) else _("Authentication failed.")
    if receiver.auth_mode == AuthMode.HMAC_SHA256:
        given = _header(meta, receiver.signature_header) or ""
        prefix = receiver.signature_prefix or ""
        expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        if given[:len(prefix)].lower() != prefix.lower():
            return _("Authentication failed.")
        return None if _equal(given[len(prefix):].strip().lower(), expected) else _("Authentication failed.")
    if receiver.auth_mode == AuthMode.BASIC:
        scheme, _sep, encoded = (meta.get("HTTP_AUTHORIZATION") or "").partition(" ")
        try:
            decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            decoded = ""
        username, _sep, password = decoded.partition(":")
        # Both parts are compared, always, so a wrong username takes as long as a wrong password.
        user_ok = _equal(username, receiver.basic_username)
        password_ok = _equal(password, secret)
        return None if scheme.lower() == "basic" and user_ok and password_ok else _("Authentication failed.")
    return _("Authentication failed.")


class BodyError(ValueError):
    pass


def parse_body(body: bytes):
    """Parse a JSON body with bounded nesting and value count; raises BodyError with the reason."""
    def refuse_constant(name):
        raise BodyError(_("The body is not valid JSON."))

    try:
        data = json.loads(body.decode("utf-8"), parse_constant=refuse_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, BodyError):
            raise
        raise BodyError(_("The body is not valid JSON.")) from exc
    if not isinstance(data, (dict, list)):
        raise BodyError(_("The body must be a JSON object or list."))
    stack, count = [(data, 1)], 0
    while stack:
        value, depth = stack.pop()
        count += 1
        if depth > MAX_WEBHOOK_DEPTH:
            raise BodyError(_("The body is nested more than %(n)s levels deep.") % {"n": MAX_WEBHOOK_DEPTH})
        if count > MAX_WEBHOOK_VALUES:
            raise BodyError(_("The body has more than %(n)s values.") % {"n": MAX_WEBHOOK_VALUES})
        children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
        stack.extend((child, depth + 1) for child in children)
    return data


def _redact_key(key):
    words = [w.lower() for w in _KEY_WORDS.findall(str(key))]
    if any(w in _REDACT_WORDS for w in words) or "".join(words) in _REDACT_WORDS:
        return True
    return len(words) > 1 and words[-1] == "key" and words[-2] in _KEY_QUALIFIERS


def redact(value):
    """A copy of a parsed body with the values of credential-like keys replaced by REDACTED (iterative)."""
    if not isinstance(value, (dict, list)):
        return value
    root = {} if isinstance(value, dict) else []
    stack = [(value, root)]
    while stack:
        source, target = stack.pop()
        pairs = source.items() if isinstance(source, dict) else enumerate(source)
        for key, child in pairs:
            if isinstance(source, dict) and _redact_key(key):
                copied = REDACTED
            elif isinstance(child, (dict, list)):
                copied = {} if isinstance(child, dict) else []
                stack.append((child, copied))
            else:
                copied = child
            if isinstance(target, dict):
                target[key] = copied
            else:
                target.append(copied)
    return root


def _stored_headers(receiver, meta):
    names = list(STORED_HEADERS)
    if receiver.dedupe_header:
        names.append(receiver.dedupe_header.lower())
    stored = {}
    for name in names:
        value = meta.get("CONTENT_TYPE") if name == "content-type" else _header(meta, name)
        if value:
            stored[name] = str(value)[:500]
    return stored


def _dedupe_key(receiver, meta, digest):
    """Pro's rule: the dedupe header plus the body; without a configured header, the body alone; header missing: none."""
    if receiver.dedupe_header:
        value = _header(meta, receiver.dedupe_header)
        if not value:
            return ""
        return "h:" + hashlib.sha256(f"{value}\n{digest}".encode("utf-8", "surrogatepass")).hexdigest()
    return "b:" + digest


def _reject(receiver, *, size, digest, reason):
    WebhookReceipt.objects.create(receiver=receiver, status=ReceiptStatus.REJECTED, body=None, body_size=size,
                                  body_digest=digest, reason=str(reason)[:500])
    record_event(source=Source.RULES, operation="webhook_receipt", status=Status.FAILED,
                 summary=_('Webhook receiver "%(name)s" rejected a delivery: %(reason)s')
                 % {"name": receiver.name, "reason": reason},
                 provider=receiver.name, detail={"receiver_id": receiver.id, "size": size})


def _address_limited(request):
    """The per-address limit, counted for every request before anything is looked up."""
    return is_ratelimited(request=request, group="pro_webhook_address", key="ip",
                          rate=getattr(settings, "PRO_WEBHOOK_RATE_PER_ADDRESS", WEBHOOK_RATE_PER_ADDRESS),
                          method=ALL, increment=True)


def _receiver_limited(request, receiver):
    """
    The per-receiver limit, counted only for requests that passed the token check: someone who knows a receiver's
    public id but not its token (a former holder after a rotation) cannot use up the real sender's allowance.
    """
    return is_ratelimited(request=request, group="pro_webhook_receiver", key=lambda _group, _request: str(receiver.id),
                          rate=getattr(settings, "PRO_WEBHOOK_RATE_PER_RECEIVER", WEBHOOK_RATE_PER_RECEIVER),
                          method=ALL, increment=True)


class BodyTooLarge(Exception):  # noqa: N818 -- a refusal, raised by _read_body
    pass


def _read_body(request):
    """
    The raw body, never more than MAX_WEBHOOK_BODY bytes read and never a truncated one.

    A declared Content-Length over the limit is refused unread; otherwise at most limit + 1 bytes are read, so a body
    over the limit is refused whatever was declared, and a body shorter than its Content-Length (the sender stopped
    early) is refused rather than parsed. Without a Content-Length (chunked), the WSGI input is read the same bounded way.
    """
    declared = request.META.get("CONTENT_LENGTH")
    try:
        length = int(declared) if declared not in {None, ""} else None
    except ValueError:
        length = None
    if length is not None and length > MAX_WEBHOOK_BODY:
        raise BodyTooLarge(length)
    try:
        body = request.read(MAX_WEBHOOK_BODY + 1) if length is not None else \
            request.META["wsgi.input"].read(MAX_WEBHOOK_BODY + 1)
    except RawPostDataException:
        body = request.body
    if len(body) > MAX_WEBHOOK_BODY:
        raise BodyTooLarge(len(body))
    if length is not None and len(body) != length:
        raise BodyError(_("The body ended before its Content-Length."))
    return body


def _is_json(content_type):
    media = (content_type or "").split(";", 1)[0].strip().lower()
    return media == "application/json" or (media.startswith("application/") and media.endswith("+json"))


def receive(request, public_id, token):
    """Handle one POST to a receiver URL. Returns (HTTP status, JSON body). Never raises for bad input."""
    if _address_limited(request):
        return 429, {"detail": "Too many requests."}
    if not receivers_enabled():
        return 404, NOT_FOUND_BODY
    receiver = None
    if _PUBLIC_ID_RE.match(public_id or ""):
        try:
            receiver = WebhookReceiver.objects.filter(public_id=public_id).first()
        except (ValueError, ValidationError):
            receiver = None
    expected = receiver.token_digest if receiver is not None else _DUMMY_DIGEST
    token_ok = hmac.compare_digest(token_digest(token or ""), expected) and bool(_TOKEN_RE.match(token or ""))
    if receiver is None or not token_ok:
        return 404, NOT_FOUND_BODY
    if _receiver_limited(request, receiver):
        return 429, {"detail": "Too many requests."}
    try:
        body = _read_body(request)
    except BodyTooLarge as exc:
        _reject(receiver, size=int(exc.args[0]), digest="",
                reason=_("The body is larger than %(n)s bytes.") % {"n": MAX_WEBHOOK_BODY})
        return 413, {"detail": "The body is too large."}
    except BodyError as exc:
        _reject(receiver, size=0, digest="", reason=str(exc))
        return 400, {"detail": str(exc)}
    digest = hashlib.sha256(body).hexdigest()
    if not receiver.enabled:
        _reject(receiver, size=len(body), digest=digest, reason=_("The receiver is turned off."))
        return 404, NOT_FOUND_BODY
    reason = verify(receiver, request.META, body)
    if reason:
        _reject(receiver, size=len(body), digest=digest, reason=reason)
        return 404, NOT_FOUND_BODY
    if not _is_json(request.META.get("CONTENT_TYPE")):
        _reject(receiver, size=len(body), digest=digest, reason=_("Unsupported content type: send application/json."))
        return 415, {"detail": "Send application/json."}
    try:
        data = parse_body(body)
    except BodyError as exc:
        _reject(receiver, size=len(body), digest=digest, reason=str(exc))
        return 400, {"detail": str(exc)}
    return _accept(receiver, request.META, data, size=len(body), digest=digest)


def _accept(receiver, meta, data, *, size, digest, replayed_from=None, replayed_by=None):
    now = timezone.now()
    window = dedupe_window_seconds()
    key = "" if replayed_from is not None else _dedupe_key(receiver, meta, digest)
    with transaction.atomic():
        # One delivery at a time per receiver, so two copies arriving together cannot both pass the dedupe check.
        WebhookReceiver.objects.select_for_update().filter(id=receiver.id).values_list("id", flat=True).first()
        if key and window and WebhookReceipt.objects.filter(
                receiver=receiver, dedupe_key=key, received_at__gte=now - timedelta(seconds=window)).exclude(
                status=ReceiptStatus.REJECTED).exists():
            return 200, {"duplicate": True}
        receipt = WebhookReceipt.objects.create(
            receiver=receiver, status=ReceiptStatus.RECEIVED, received_at=now,
            headers=_stored_headers(receiver, meta) if replayed_from is None else dict(replayed_from.headers),
            body=redact(data), body_size=size, body_digest=digest, dedupe_key=key, replayed_from=replayed_from,
            replayed_by=replayed_by)
        WebhookReceiver.objects.filter(id=receiver.id).update(last_received=now, receipt_count=F("receipt_count") + 1)
        receipt_id = receipt.id
        transaction.on_commit(lambda: dispatch(receipt_id), robust=True)
    return 202, {"receipt": receipt_id}


def dispatch(receipt_id):
    """Queue the receipt's rules (after commit). A refused queue leaves it Dispatch Failed for the 15-minute retry."""
    from dojo.pro.rules.tasks import run_rules_for_receipt  # noqa: PLC0415 -- tasks import this module

    try:
        dojo_dispatch_task(run_rules_for_receipt, receipt_id, force_async=True)
    except Exception:
        logger.exception("Could not queue webhook receipt %s", receipt_id)
        WebhookReceipt.objects.filter(id=receipt_id, status=ReceiptStatus.RECEIVED).update(
            status=ReceiptStatus.DISPATCH_FAILED,
            reason=_("The task queue refused the delivery. It is retried every 15 minutes."))


def replay(receipt, user):
    """Send an accepted receipt's payload into the rules again as a new receipt. Raises ReceiverError when refused."""
    receiver = receipt.receiver
    if not receipt.can_replay:
        raise ReceiverError({"receipt": _("Rejected receipts cannot be replayed.")})
    if not receiver.enabled or not receivers_enabled():
        raise ReceiverError({"receipt": _("The receiver is turned off, so nothing can be replayed.")})
    _status, body = _accept(receiver, {}, receipt.body, size=receipt.body_size, digest=receipt.body_digest,
                            replayed_from=receipt, replayed_by=user)
    return WebhookReceipt.objects.get(id=body["receipt"])


# --------------------------------------------------------------------------------------------------
# Sample payload paths
# --------------------------------------------------------------------------------------------------

def sample_paths(payload):
    """[(path, example)] for every ``webhook.payload.*`` path of ``payload`` (depth and count bounded)."""
    paths = []
    stack = [("webhook.payload", payload, 0)]
    while stack and len(paths) < SAMPLE_PATH_LIMIT:
        path, value, depth = stack.pop(0)
        if isinstance(value, dict) and depth < SAMPLE_PATH_DEPTH:
            stack.extend((f"{path}.{key}", child, depth + 1) for key, child in value.items())
        elif isinstance(value, list) and value and depth < SAMPLE_PATH_DEPTH:
            stack.append((f"{path}.0", value[0], depth + 1))
        elif path != "webhook.payload":
            example = json.dumps(value) if isinstance(value, (dict, list)) else conditions._text(value)
            paths.append((path, example[:120]))
    return paths


# --------------------------------------------------------------------------------------------------
# Items for "On an Inbound Webhook"
# --------------------------------------------------------------------------------------------------

def clean_item_path(value):
    value = (value or "").strip()
    if value and not _ITEM_PATH.match(value):
        raise conditions.ConditionError(_("Items From must be a dot path such as data.alerts."))
    return value


def clean_mappings(rows):
    """Validated Fields rows ``{name, path, transform, type, default, required}``; raises ConditionError."""
    if not isinstance(rows, list):
        rows = []
    if len(rows) > MAX_WEBHOOK_FIELDS:
        raise conditions.ConditionError(_("At most %(n)s fields.") % {"n": MAX_WEBHOOK_FIELDS})
    clean, names = [], set()
    for raw in rows:
        row = raw if isinstance(raw, dict) else {}
        name = str(row.get("name") or "").strip()
        path = str(row.get("path") or "").strip()
        if not _FIELD_NAME.match(name):
            raise conditions.ConditionError(_("Field names are lowercase letters, digits and _, starting with a letter."))
        if name in names:
            raise conditions.ConditionError(_("The field %(name)s is listed twice.") % {"name": name})
        names.add(name)
        if not (path in FIELD_ROOTS[:2] or any(path.startswith(root + ".") and _ITEM_PATH.match(path[len(root) + 1:])
                                                 for root in FIELD_ROOTS)):
            raise conditions.ConditionError(_("The path of %(name)s must start with webhook.payload, webhook.root or "
                                              "webhook.headers.") % {"name": name})
        transform = str(row.get("transform") or "")
        if transform and transform not in conditions.TRANSFORMS:
            raise conditions.ConditionError(_("Unknown transform for %(name)s.") % {"name": name})
        kind = str(row.get("type") or "string")
        if kind not in conditions.FIELD_TYPES:
            raise conditions.ConditionError(_("Unknown type for %(name)s.") % {"name": name})
        default = row.get("default")
        default = "" if default is None else str(default)[:200]
        clean.append({"name": name, "path": path, "transform": transform, "type": kind, "default": default,
                      "required": conditions._as_bool(row.get("required") or False)})
    return clean


def _walk(value, path):
    for part in path.split(".") if path else ():
        if isinstance(value, dict):
            value = value.get(part)
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def _read(path, item, root, headers):
    for prefix, source in (("webhook.payload", item), ("webhook.root", root), ("webhook.headers", headers)):
        if path == prefix:
            return source
        if path.startswith(prefix + "."):
            rest = path[len(prefix) + 1:]
            return (source or {}).get(rest.lower()) if prefix == "webhook.headers" else _walk(source, rest)
    return None


def _empty(value):
    return value is None or value in ("", [])


def build_items(config, body, *, headers=None, receiver_name="", receipt_id=None, limit=MAX_WEBHOOK_ITEMS):
    """
    The payload items one receipt hands to a rule, and the trigger's trace counts.

    ``Items From`` picks the object or list of objects (empty: the whole body is one item); each Fields row reads a
    value, applies its transform and type, and a value that does not fit becomes empty and is counted, never failing
    the run. With ``Drop Items Missing a Required Field`` such items are left out and counted.
    """
    headers = headers or {}
    stats = {"type_mismatch": 0, "dropped_missing": 0}
    source = _walk(body, config.get("items_from") or "")
    if source is None:
        return [], {"items_path_missing": 1}
    elements = source if isinstance(source, list) else [source]
    if len(elements) > limit:
        stats["truncated"] = len(elements) - limit
    items = []
    for index, element in enumerate(elements[:limit]):
        fields, missing = {}, False
        for row in config.get("fields") or []:
            raw = _read(row["path"], element, body, headers)
            if _empty(raw) and row.get("default"):
                raw = row["default"]
            try:
                value = conditions.coerce(row["type"], conditions.apply_transform(row.get("transform"), raw))
            except conditions.Mismatch:
                stats["type_mismatch"] += 1
                value = None
            if row.get("required") and _empty(value):
                missing = True
            fields[row["name"]] = value
        if missing and config.get("drop_missing"):
            stats["dropped_missing"] += 1
            continue
        items.append({"key": f"w{index}", "entity": ENTITY_PAYLOAD, "product_id": None, "fields": fields,
                      "values": {}, "payload": element,
                      "ctx": {"receipt_id": receipt_id, "item_index": index, "webhook_receiver": receiver_name}})
    return items, {k: v for k, v in stats.items() if v}
