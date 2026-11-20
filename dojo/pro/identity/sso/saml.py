"""
SAML 2.0 sign-in (P4 4.6): the configuration, the SP key pair, the pysaml2 configuration, the checks made after
pysaml2's, the account-linking rules and the session-only authentication backend.

The configuration is the ``IdentityProviderConfig`` row with key ``saml`` (superusers, settings page; audited by
pghistory, the private key excluded): ``settings`` holds the non-secret values and the facts of the stored IdP
metadata (``idp``), ``claim_mapping`` the attribute mapping (``[{"claim": <SAML attribute>, "field": ...}]``),
``secret`` the SP private key (PEM, encrypted with dojo_crypto_encrypt, write-only), bound to the certificate in
``settings["sp_certificate"]`` by ``secret_binding``. The IdP metadata itself is ``SamlIdpMetadata``.

Validation is pysaml2's (with xmlsec1), never this module's own XML parsing: the signature of the assertion is
required (``want_assertions_signed`` is always on) and checked only against the certificates of the stored metadata
(``only_use_keys_in_metadata``), with the reference URI bound to the signed element, after schema validation (the
XML signature wrapping defences of pysaml2 7.5); audience, NotBefore / NotOnOrAfter (``ACCEPTED_TIME_DIFF`` seconds
of skew), Destination and InResponseTo (a request of this browser, ``allow_unsolicited`` off) are pysaml2's too.
``check_response`` then adds what pysaml2 leaves lax: exactly one assertion, issued by the configured IdP, every
subject confirmation a bearer one whose Recipient is this ACS URL, a NameID that is not transient, and the replay
cache (``SamlAssertionUse``). The payload is refused before pysaml2 sees it when it is too large, not base64, or
declares a DTD or an entity.

Linking (owner's decision, the SSO core's rule, sso/pipeline.py): a returning user is found by the IdP's entity ID
and NameID (``SamlIdentity``) only. On a first sign-in, an existing account is linked only by the email attribute
of the signed assertion (the identity provider vouches for it by signing it), only when exactly one account has that
email under ``normalize_email``, and only when that account is local: active, not superuser or staff, not a service
user, and never linked to any SSO identity. A username attribute never links an existing account. With no account
matching, one is created only when the page's Create Unknown User is on, with no role, group or permission and a
username that collides with no existing one: the NameID, or the mapped Username attribute when Use Mapped Username is
on (Pro's two options). Every refusal raises ``SamlRefused``.

Nothing here imports pysaml2 or djangosaml2 at module level: with either missing (or xmlsec1), the provider is
shown as not installed and every SAML route refuses, while the rest of the application, this backend included,
keeps working.
"""
import base64
import binascii
import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend
from django.db import IntegrityError, transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.pro.identity import providers

logger = logging.getLogger(__name__)

SAML = "saml"
BACKEND_PATH = "dojo.pro.identity.sso.saml.ProSamlBackend"
ACCEPTED_TIME_DIFF = 60  # seconds of clock skew allowed on NotBefore / NotOnOrAfter
MAX_RESPONSE_BYTES = 512 * 1024  # the decoded SAMLResponse
REPLAY_MIN_SECONDS = 600  # an assertion stays in the replay cache at least this long
DEFAULT_BUTTON_TEXT = "Login with SAML"
KEY_SIZE = 3072
CERT_DAYS = 3650
MIN_UPLOADED_KEY_BITS = 2048
NAMEID_TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
NAME_ID_FORMATS = (
    (NAMEID_TRANSIENT, _("Transient")),
    ("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", _("Persistent")),
    ("urn:oasis:names:tc:SAML:2.0:nameid-format:entity", _("Entity")),
    ("urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted", _("Encrypted")),
)
BOOLEAN_DEFAULTS = {"create_unknown_user": False, "use_mapped_username": False, "allow_unknown_attributes": False,
                    "responses_signed": False, "force_authentication": True}
# The libraries' loggers print response fragments, attribute values and NameIDs: nothing of theirs is emitted
LIBRARY_LOGGERS = ("saml2", "djangosaml2", "xmlschema")
_DOCTYPE = re.compile(rb"<!\s*(?:doctype|entity)", re.IGNORECASE)
_LIBRARY_MODULES = (("saml2", "pysaml2"), ("djangosaml2", "djangosaml2"), ("xmlschema", "xmlschema"))
# pysaml2 7.5.5 requires xmlschema < 3, whose 2.5.1 calls PurePath.as_uri(), deprecated in Python 3.14, at import and
# for every schema it loads. Under PYTHONWARNINGS=error (dev and test stacks) that would fail every SAML sign-in; only
# this warning, from xmlschema only, is ignored.
warnings.filterwarnings("ignore", message=r".*as_uri\(\) is deprecated", category=DeprecationWarning,
                        module=r"xmlschema(\.|$)")


class SamlRefused(Exception):  # noqa: N818 -- the refusal of a sign-in, as social-core's AuthException is named

    """A refused SAML sign-in. ``code`` is short and safe to store; the message is for the log only."""

    def __init__(self, code, reason="", stage="acs"):
        self.code = code
        self.stage = stage
        super().__init__(reason or code)


# ---------------------------------------------------------------------------
# State and configuration
# ---------------------------------------------------------------------------

def missing_requirements():
    """The packages and the binary SAML needs that this instance lacks (pip names, and ``xmlsec1``)."""
    missing = [package for module, package in _LIBRARY_MODULES if not providers.installed(module)]
    if not shutil.which("xmlsec1"):
        missing.append("xmlsec1")
    return missing


def available():
    return not missing_requirements()


def saved_row():
    return providers.saved_rows().get(SAML)


def values(row=None):
    """The saved non-secret values (with their defaults); {} with no row."""
    row = saved_row() if row is None else row
    if not row:
        return {}
    return {**BOOLEAN_DEFAULTS, "button_text": DEFAULT_BUTTON_TEXT, **providers.row_values(row)}


def configured(row):
    """Entity ID, at least one attribute mapping and stored, parsed IdP metadata."""
    saved = values(row)
    return bool(saved.get("entity_id")) and bool(row.get("claim_mapping")) and bool(
        (saved.get("idp") or {}).get("entity_id"))


def has_key_pair(row=None):
    row = saved_row() if row is None else row
    return bool(row and row.get("secret") and row.get("secret_binding")
                and row.get("secret_binding") == certificate_binding(values(row).get("sp_certificate", "")))


def sp_urls(request):
    """The SP's endpoints as the identity provider must call them (Pro's ``sp_urls``; Single Logout is not built)."""
    return {"acs_url": request.build_absolute_uri(reverse("pro_saml_acs")),
            "metadata_url": request.build_absolute_uri(reverse("pro_saml_metadata")),
            "slo_redirect_url": "", "slo_post_url": ""}


def stored_metadata():
    from dojo.pro.identity.models import SamlIdpMetadata  # noqa: PLC0415 -- lazy import, app registry

    return SamlIdpMetadata.objects.filter(pk=1).values_list("xml", flat=True).first() or ""


def attribute_mapping(row=None):
    """``{SAML attribute name: DefectDojo field}`` of the saved mapping."""
    row = saved_row() if row is None else row
    return {m["claim"]: m["field"] for m in (row or {}).get("claim_mapping") or ()}


def required_attributes(saved):
    return [name for name in (saved.get("required_attributes") or "").split(",") if name.strip()]


# ---------------------------------------------------------------------------
# The SP key pair (owner's decision: generated here or uploaded by a superuser; encrypted; never rendered)
# ---------------------------------------------------------------------------

class KeyPairError(ValueError):

    """An uploaded key pair cannot be used. The message is safe to show."""


def certificate_binding(certificate_pem):
    return hashlib.sha256((certificate_pem or "").encode()).hexdigest() if certificate_pem else ""


def generate_key_pair(common_name):
    """``(private key PEM, self-signed certificate PEM)``: RSA 3072, SHA-256, valid for ten years."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, (common_name or "DefectDojo SAML SP")[:64])])
    now = datetime.now(UTC)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                   .not_valid_after(now + timedelta(days=CERT_DAYS)).sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    return key_pem, certificate.public_bytes(serialization.Encoding.PEM).decode()


def check_key_pair(key_pem, certificate_pem):
    """The normalised PEMs of an uploaded pair; raises KeyPairError (unreadable, encrypted, too short, mismatched)."""
    try:
        key = serialization.load_pem_private_key((key_pem or "").strip().encode(), password=None)
    except TypeError as error:
        raise KeyPairError(_("The private key is encrypted. Upload it without a passphrase.")) from error
    except ValueError as error:
        raise KeyPairError(_("The private key is not a PEM private key.")) from error
    try:
        certificate = x509.load_pem_x509_certificate((certificate_pem or "").strip().encode())
    except ValueError as error:
        raise KeyPairError(_("The certificate is not a PEM X.509 certificate.")) from error
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < MIN_UPLOADED_KEY_BITS:
        raise KeyPairError(_("The private key must be an RSA key of at least %(bits)s bits.")
                           % {"bits": MIN_UPLOADED_KEY_BITS})
    if certificate.public_key().public_numbers() != key.public_key().public_numbers():
        raise KeyPairError(_("The certificate does not belong to the private key."))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode(),
            certificate.public_bytes(serialization.Encoding.PEM).decode())


def certificate_facts(certificate_pem):
    """``{sha256, subject, not_after}`` of a PEM certificate, or {}."""
    try:
        certificate = x509.load_pem_x509_certificate((certificate_pem or "").encode())
    except ValueError:
        return {}
    return {"sha256": certificate.fingerprint(hashes.SHA256()).hex(":").upper(),
            "subject": certificate.subject.rfc4514_string(),
            "not_after": certificate.not_valid_after_utc.isoformat()}


def private_key_pem(row=None):
    """The decrypted SP private key, only while it is bound to the saved certificate; else ""."""
    from dojo.utils import prepare_for_view  # noqa: PLC0415 -- lazy import, avoids circular dependency

    row = saved_row() if row is None else row
    if not has_key_pair(row):
        return ""
    return prepare_for_view(row["secret"]) or ""


def _write_private(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(text)


@contextlib.contextmanager
def key_files(*, with_private_key=True):
    """
    ``(key path, certificate path)`` of temporary 0600 files holding the SP key pair, for pysaml2 and xmlsec1 (which
    read files), removed on exit; ``(None, None)`` without a key pair. ``with_private_key=False`` writes the
    certificate only (the SP metadata).
    """
    row = saved_row()
    certificate = values(row).get("sp_certificate", "") if has_key_pair(row) else ""
    key = private_key_pem(row) if certificate and with_private_key else ""
    if not certificate:
        yield None, None
        return
    with tempfile.TemporaryDirectory(prefix="pro-saml-") as folder:
        cert_path = str(Path(folder) / "sp.crt")
        _write_private(cert_path, certificate)
        key_path = None
        if key:
            key_path = str(Path(folder) / "sp.key")
            _write_private(key_path, key)
        yield key_path, cert_path


# ---------------------------------------------------------------------------
# pysaml2
# ---------------------------------------------------------------------------

SILENT = logging.CRITICAL + 10


def quiet_library_loggers():
    """
    No record of pysaml2, djangosaml2 or xmlschema is emitted: they log requests, responses, attributes and NameIDs.
    The level is set on each library's top logger, so its child loggers (saml2.entity, saml2.response...) inherit it.
    """
    for name in LIBRARY_LOGGERS:
        logging.getLogger(name).setLevel(SILENT)


def build_config(request, *, metadata_xml=None, key_path=None, cert_path=None):
    """The pysaml2 SPConfig of the saved row. Never fetches metadata: it is the stored document, inline."""
    from saml2 import BINDING_HTTP_POST  # noqa: PLC0415 -- optional dependency, loaded on use
    from saml2.config import SPConfig  # noqa: PLC0415 -- optional dependency, loaded on use

    quiet_library_loggers()
    saved = values()
    sp = {
        "endpoints": {"assertion_consumer_service": [(sp_urls(request)["acs_url"], BINDING_HTTP_POST)]},
        "allow_unsolicited": False,
        "want_assertions_signed": True,
        "want_response_signed": bool(saved.get("responses_signed")),
        "want_assertions_or_response_signed": True,
        "authn_requests_signed": False,
        "logout_requests_signed": False,
        "force_authn": bool(saved.get("force_authentication")),
        "required_attributes": required_attributes(saved),
        "only_use_keys_in_metadata": True,
    }
    if saved.get("name_id_format"):
        sp["name_id_format"] = [saved["name_id_format"]]
        sp["name_id_policy_format"] = saved["name_id_format"]
    conf = {
        "entityid": saved.get("entity_id", ""),
        "xmlsec_binary": shutil.which("xmlsec1"),
        "accepted_time_diff": ACCEPTED_TIME_DIFF,
        "allow_unknown_attributes": bool(saved.get("allow_unknown_attributes")),
        "metadata": {"inline": [metadata_xml if metadata_xml is not None else stored_metadata()]},
        "service": {"sp": sp},
    }
    if cert_path:
        conf["cert_file"] = cert_path
        conf["encryption_keypairs"] = [{"cert_file": cert_path, **({"key_file": key_path} if key_path else {})}]
    if key_path:
        conf["key_file"] = key_path
    config = SPConfig()
    config.load(conf)
    return config


def check_payload(encoded):
    """The SAMLResponse (base64 text) as pysaml2 will read it; raises SamlRefused before any XML is parsed."""
    if not isinstance(encoded, str) or not encoded.strip():
        raise SamlRefused(code="missing_response", reason="no SAMLResponse")
    compact = "".join(encoded.split())
    if len(compact) > (MAX_RESPONSE_BYTES * 4) // 3 + 4:
        raise SamlRefused(code="response_too_large", reason="SAMLResponse over the size limit")
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as error:
        raise SamlRefused(code="malformed_response", reason="SAMLResponse is not base64") from error
    if len(decoded) > MAX_RESPONSE_BYTES:
        raise SamlRefused(code="response_too_large", reason="SAMLResponse over the size limit")
    if _DOCTYPE.search(decoded):
        raise SamlRefused(code="dtd_forbidden", reason="SAMLResponse declares a DTD or an entity")
    if not decoded.lstrip().startswith(b"<"):
        raise SamlRefused(code="malformed_response", reason="SAMLResponse is not XML (the HTTP-POST binding sends it uncompressed)")
    return compact


def _error_code(error):
    """A short code for a pysaml2 refusal (its message is never stored)."""
    names = [cls.__name__ for cls in type(error).__mro__]
    text = str(error)
    for name, code in (("SignatureError", "signature"), ("IncorrectlySigned", "signature"),
                       ("MissingKey", "signature"), ("UnsolicitedResponse", "unsolicited"),
                       ("ResponseLifetimeExceed", "expired"), ("ToEarly", "not_yet_valid"),
                       ("ToOld", "metadata_expired"), ("StatusError", "idp_status"),
                       ("RequestVersionTooLow", "version"), ("RequestVersionTooHigh", "version"),
                       ("InvalidAssertion", "assertion_count"), ("SourceNotFound", "metadata")):
        if name in names:
            return code
    if text.startswith("AudienceRestrictions"):
        return "audience"
    if text in {"Came from", "Combination of session id and requestURI I don't recall"}:
        return "unsolicited"
    if text.startswith("No valid recipient") or text == "No valid subject confirmation":
        return "subject_confirmation"
    if "VerificationError" in names or text == "Condition not OK":
        return "conditions"
    return "invalid_response"


def parse_response(request, encoded, outstanding):
    """pysaml2's verdict on the response: the AuthnResponse, or SamlRefused. ``outstanding`` is {request id: next}."""
    from djangosaml2.overrides import Saml2Client  # noqa: PLC0415 -- optional dependency, loaded on use
    from saml2 import BINDING_HTTP_POST  # noqa: PLC0415 -- optional dependency, loaded on use

    with key_files() as (key_path, cert_path):
        try:
            client = Saml2Client(build_config(request, key_path=key_path, cert_path=cert_path))
            response = client.parse_authn_request_response(encoded, BINDING_HTTP_POST, outstanding)
        except SamlRefused:
            raise
        except Exception as error:
            raise SamlRefused(code=_error_code(error), reason=type(error).__name__) from error
    if response is None:
        raise SamlRefused(code="invalid_response", reason="pysaml2 returned no response")
    return response


def _text(element):
    return (getattr(element, "text", None) or "").strip()


def _when(value):
    try:
        return datetime.fromisoformat(str(value)).astimezone(UTC)
    except (TypeError, ValueError):
        return None


def assertion_key(issuer, assertion_id):
    return hashlib.sha256(json.dumps([issuer, assertion_id]).encode()).hexdigest()


def consume_assertion(issuer, assertion_id, not_on_or_after):
    """Record the assertion in the replay cache, committed at once; SamlRefused when it was consumed before."""
    from dojo.pro.identity.models import SamlAssertionUse  # noqa: PLC0415 -- lazy import, app registry

    now = timezone.now()
    expires = max(filter(None, [not_on_or_after, now])) + timedelta(seconds=max(REPLAY_MIN_SECONDS,
                                                                                ACCEPTED_TIME_DIFF))
    try:
        with transaction.atomic():
            SamlAssertionUse.objects.create(assertion_key=assertion_key(issuer, assertion_id), expires_at=expires)
    except IntegrityError as error:
        raise SamlRefused(code="replayed", reason="the assertion was consumed before") from error


def check_response(request, response):
    """
    The checks pysaml2 leaves lax, and the replay cache. Returns the facts the sign-in uses:
    ``{issuer, name_id, name_id_format, attributes, assertion_id, request_id, came_from}``.
    """
    from saml2.saml import SCM_BEARER  # noqa: PLC0415 -- optional dependency, loaded on use

    idp_entity_id = (values().get("idp") or {}).get("entity_id", "")
    if len(response.assertions or []) != 1 or response.assertion is None:
        raise SamlRefused(code="assertion_count", reason="exactly one assertion is accepted")
    assertion = response.assertion
    response_issuer = _text(response.response.issuer)
    if not idp_entity_id or _text(assertion.issuer) != idp_entity_id or (
            response_issuer and response_issuer != idp_entity_id):
        raise SamlRefused(code="issuer", reason="not issued by the configured identity provider")
    request_id = response.in_response_to or ""
    if not request_id or request_id not in (response.outstanding_queries or {}):
        raise SamlRefused(code="unsolicited", reason="no request of this browser is answered")
    acs_url = sp_urls(request)["acs_url"]
    confirmations = list(assertion.subject.subject_confirmation or []) if assertion.subject else []
    if not confirmations or any(
            c.method != SCM_BEARER or c.subject_confirmation_data is None
            or c.subject_confirmation_data.recipient != acs_url
            or c.subject_confirmation_data.in_response_to not in {None, request_id}
            for c in confirmations):
        raise SamlRefused(code="subject_confirmation", reason="every subject confirmation must be bearer, to this ACS URL")
    name_id = response.name_id
    value, name_format = _text(name_id), (getattr(name_id, "format", None) or "").strip()
    if not value:
        raise SamlRefused(code="no_name_id", reason="the subject has no NameID")
    if name_format == NAMEID_TRANSIENT:
        raise SamlRefused(code="transient_name_id", reason="a transient NameID cannot identify a returning user")
    not_on_or_after = _when(confirmations[0].subject_confirmation_data.not_on_or_after) or (
        _when(assertion.conditions.not_on_or_after) if assertion.conditions else None)
    consume_assertion(idp_entity_id, assertion.id, not_on_or_after)
    return {"issuer": idp_entity_id, "name_id": value, "name_id_format": name_format,
            "attributes": dict(response.ava or {}), "assertion_id": assertion.id, "request_id": request_id,
            "came_from": (response.outstanding_queries or {}).get(request_id) or ""}


def mapped_fields(attributes, mapping, required=()):
    """
    ``{field: value}`` from the assertion's attributes through the saved mapping. A required attribute that is
    missing, or an email attribute with more than one distinct value, is refused.
    """
    missing = [name for name in required if not attributes.get(name)]
    if missing:
        raise SamlRefused(code="required_attribute", reason="a required attribute is missing")
    fields = {}
    for attribute, field in mapping.items():
        found = [str(item).strip() for item in (attributes.get(attribute) or []) if str(item).strip()]
        if not found:
            continue
        if field == "email" and len({item.casefold() for item in found}) > 1:
            raise SamlRefused(code="ambiguous_email", reason="the email attribute has more than one value")
        fields[field] = found[0]
    return fields


# ---------------------------------------------------------------------------
# Linking (the SSO core's rule; see the module docstring)
# ---------------------------------------------------------------------------

def identity_key(issuer, name_id):
    return hashlib.sha256(json.dumps([issuer, name_id]).encode()).hexdigest()


def _ever_sso_linked(user):
    from dojo.pro.identity.models import (  # noqa: PLC0415 -- lazy import, app registry
        SamlIdentity,
        SSOIdentityTombstone,
        SSOLinkedAccount,
    )

    return (user.social_auth.exists() or SSOLinkedAccount.objects.filter(user_id=user.pk).exists()
            or SSOIdentityTombstone.objects.filter(user_id=user.pk).exists()
            or SamlIdentity.objects.filter(user_id=user.pk).exists())


def _link(user, issuer, name_id, key):
    from dojo.pro.identity.models import SamlIdentity  # noqa: PLC0415 -- lazy import, app registry

    SamlIdentity.objects.create(user=user, identity_key=key, issuer=issuer[:1024], name_id=name_id[:1024],
                                last_login_at=timezone.now())


def resolve_user(*, issuer, name_id, fields, create_unknown_user, use_mapped_username=False):
    """``(user, is_new)`` for a validated assertion, under the linking rules; SamlRefused otherwise."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.identity import service_users  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.identity.models import SamlIdentity, SSOIdentityTombstone  # noqa: PLC0415 -- lazy import
    from dojo.pro.identity.sso import pipeline  # noqa: PLC0415 -- lazy import, shares the SSO core's rules

    key = identity_key(issuer, name_id)
    if SSOIdentityTombstone.objects.filter(provider=SAML, uid=key).exists():
        raise SamlRefused(code="identity_deleted", reason="the identity belonged to a deleted link")
    identity = SamlIdentity.objects.select_related("user").filter(identity_key=key).first()
    if identity is not None:
        user = identity.user
        if not user.is_active:
            raise SamlRefused(code="inactive", reason="the linked account is inactive")
        if service_users.is_service_user(user):
            raise SamlRefused(code="service_user", reason="a service user never signs in")
        SamlIdentity.objects.filter(pk=identity.pk).update(last_login_at=timezone.now())
        return user, False
    matches = pipeline.accounts_with_email(fields.get("email", ""))
    if matches:
        if len(matches) > 1:
            raise SamlRefused(code="identity_in_use", reason="more than one account has the email")
        existing = Dojo_User.objects.get(pk=matches[0])
        if existing.is_superuser or existing.is_staff:
            raise SamlRefused(code="identity_in_use", reason="superuser and staff accounts are never linked automatically")
        if not existing.is_active:
            raise SamlRefused(code="identity_in_use", reason="the matching account is inactive")
        if service_users.is_service_user(existing):
            raise SamlRefused(code="service_user", reason="a service user is never linked")
        if _ever_sso_linked(existing):
            raise SamlRefused(code="identity_in_use", reason="the matching account has or had an SSO identity")
        _link(existing, issuer, name_id, key)
        return existing, False
    if not create_unknown_user:
        raise SamlRefused(code="no_account", reason="no matching account and Create Unknown User is off")
    claimed = fields.get("username", "") if use_mapped_username else name_id
    username = pipeline.sanitize_username(claimed)
    if not username or pipeline.accounts_matching(username) or pipeline.accounts_matching(claimed):
        raise SamlRefused(code="identity_in_use", reason="no usable username for a new account")
    user = Dojo_User(username=username, email=(fields.get("email") or "")[:254],
                     first_name=(fields.get("first_name") or "")[:150], last_name=(fields.get("last_name") or "")[:150],
                     is_active=True, is_staff=False, is_superuser=False)
    user.set_unusable_password()
    user.save()
    _link(user, issuer, name_id, key)
    logger.info("SAML sign-in created user %s", user.pk)
    return user, True


def sync_groups(user, attributes):
    """The group mapping (RBAC mode only): the user's groups are the values of the attribute named on the page."""
    from dojo.pro.rbac import identity_sync, mode  # noqa: PLC0415 -- lazy import, app registry

    if not mode.enabled():
        return
    row = saved_row() or {}
    if not row.get("group_mapping_enabled"):
        return
    identity_sync.sync_groups(SAML, user, identity_sync.reported_groups(
        (attributes or {}).get(row.get("group_claim") or "")))


# ---------------------------------------------------------------------------
# The authentication backend (listed in AUTHENTICATION_BACKENDS by the Pro: SSO block)
# ---------------------------------------------------------------------------

class ProSamlBackend(BaseBackend):

    """
    The backend a SAML session is signed in with (``login(..., backend=BACKEND_PATH)``). It authenticates nothing
    itself: the ACS view validates the assertion and applies the linking rules, so no credentials passed to
    ``authenticate()`` ever sign anyone in through it. It loads the session's user as ModelBackend does (an inactive
    user is refused) and grants no permission. Importing it needs neither pysaml2 nor djangosaml2.
    """

    def authenticate(self, request, **credentials):
        return None

    def get_user(self, user_id):
        user_model = get_user_model()
        try:
            user = user_model._default_manager.get(pk=user_id)
        except user_model.DoesNotExist:
            return None
        return user if getattr(user, "is_active", True) else None
