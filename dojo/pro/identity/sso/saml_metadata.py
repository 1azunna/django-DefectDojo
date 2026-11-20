"""
SAML identity provider metadata: parsed and checked before it is stored, and fetched only by Celery.

``parse(xml)`` reads the document with defusedxml (no DTD, no entity, no external reference) and returns the facts
the settings page, the registry and Validate Config need: the IdP's entity ID, its Single Sign-On endpoints and its
signing certificates. A document that is not exactly one IdP's metadata, or has no endpoint or signing certificate,
raises ``MetadataError`` with a message safe to show (never the document itself). pysaml2 parses the stored document
again at sign-in; this check only keeps an unusable one from being saved.

``fetch(url)`` is the remote fetch: dojo.utils_ssrf's pinned session (every address of the host checked, the
connection made to the checked one), https only, no redirects followed, ``FETCH_TIMEOUT`` seconds, at most
``MAX_METADATA_BYTES``. Only ``tasks.refresh_saml_metadata`` calls it; no web request ever does.
"""
import base64
import hashlib
from datetime import UTC, datetime
from urllib.parse import urlsplit

import requests
from cryptography import x509
from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring
from django.utils.translation import gettext as _

from dojo.utils_ssrf import SSRFError, make_ssrf_safe_session, validate_url_for_ssrf

MAX_METADATA_BYTES = 1024 * 1024
FETCH_TIMEOUT = 10  # seconds
MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol"
BINDING_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
BINDING_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
SSO_BINDINGS = (BINDING_REDIRECT, BINDING_POST)


class MetadataError(ValueError):

    """The document cannot be used as this instance's IdP metadata. The message is safe to show and to store."""


def _tag(namespace, name):
    return f"{{{namespace}}}{name}"


def _text(element):
    return "".join((element.text or "").split()) if element is not None else ""


def _certificates(idp):
    found = []
    for descriptor in idp.findall(_tag(MD, "KeyDescriptor")):
        if descriptor.get("use") not in {None, "", "signing"}:
            continue
        for node in descriptor.iter(_tag(DS, "X509Certificate")):
            try:
                der = base64.b64decode(_text(node), validate=True)
                certificate = x509.load_der_x509_certificate(der)
            except (ValueError, TypeError) as error:
                raise MetadataError(_("A signing certificate in the metadata cannot be read.")) from error
            found.append({
                "sha256": hashlib.sha256(der).hexdigest(),
                "not_after": certificate.not_valid_after_utc.isoformat(),
                "subject": certificate.subject.rfc4514_string()[:255],
            })
    return found


def parse(xml):
    """The IdP facts of ``xml`` (str): ``{entity_id, sso, certificates, valid_until, sha256}``; raises MetadataError."""
    if not isinstance(xml, str) or not xml.strip():
        raise MetadataError(_("The metadata is empty."))
    raw = xml.encode("utf-8")
    if len(raw) > MAX_METADATA_BYTES:
        raise MetadataError(_("The metadata is larger than %(size)s KiB.") % {"size": MAX_METADATA_BYTES // 1024})
    try:
        root = fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (ParseError, DefusedXmlException, ValueError) as error:
        raise MetadataError(_("The metadata is not well-formed XML without a DTD.")) from error
    if root.tag == _tag(MD, "EntityDescriptor"):
        entities = [root]
    elif root.tag == _tag(MD, "EntitiesDescriptor"):
        entities = list(root.iter(_tag(MD, "EntityDescriptor")))
    else:
        raise MetadataError(_("The document is not SAML 2.0 metadata (no EntityDescriptor)."))
    idps = [(entity, idp) for entity in entities for idp in entity.findall(_tag(MD, "IDPSSODescriptor"))
            if PROTOCOL in (idp.get("protocolSupportEnumeration") or "").split()]
    if len(idps) != 1:
        raise MetadataError(_("The metadata must describe exactly one SAML 2.0 identity provider; it describes "
                              "%(count)s.") % {"count": len(idps)})
    entity, idp = idps[0]
    entity_id = (entity.get("entityID") or "").strip()
    if not entity_id:
        raise MetadataError(_("The identity provider has no entityID."))
    sso = [{"binding": node.get("Binding"), "location": (node.get("Location") or "").strip()}
           for node in idp.findall(_tag(MD, "SingleSignOnService")) if node.get("Binding") in SSO_BINDINGS]
    sso = [endpoint for endpoint in sso if urlsplit(endpoint["location"]).scheme in {"https", "http"}
           and urlsplit(endpoint["location"]).hostname]
    if not sso:
        raise MetadataError(_("The identity provider has no Single Sign-On endpoint with the HTTP-Redirect or "
                              "HTTP-POST binding."))
    certificates = _certificates(idp)
    if not certificates:
        raise MetadataError(_("The identity provider publishes no signing certificate: its assertions could not be "
                              "verified."))
    return {"entity_id": entity_id[:1024], "sso": sso[:10], "certificates": certificates[:10],
            "valid_until": entity.get("validUntil") or root.get("validUntil") or "",
            "sha256": hashlib.sha256(raw).hexdigest()}


def expired(facts, now=None):
    """True when the metadata's validUntil has passed (pysaml2 would then refuse every sign-in)."""
    value = (facts or {}).get("valid_until") or ""
    if not value:
        return False
    try:
        until = datetime.fromisoformat(value)
    except ValueError:
        return False
    if until.tzinfo is None:
        until = until.replace(tzinfo=UTC)
    return until <= (now or datetime.now(UTC))


class FetchError(Exception):

    """The remote metadata could not be fetched. The message is safe to store: never the response body."""


def check_url(url):
    """An https URL with a host and no credentials; raises FetchError."""
    parts = urlsplit(url or "")
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        raise FetchError(_("The Remote SAML Metadata URL must be an https:// URL without credentials."))
    return url


def fetch(url):
    """The document at ``url`` (str). Raises FetchError (SSRF refusal, HTTP error, redirect, size, encoding)."""
    check_url(url)
    host = urlsplit(url).hostname
    try:
        validate_url_for_ssrf(url)
    except SSRFError as error:
        raise FetchError(str(error)) from error
    session = make_ssrf_safe_session()
    try:
        response = session.get(url, timeout=FETCH_TIMEOUT, allow_redirects=False, stream=True,
                               headers={"Accept": "application/samlmetadata+xml, application/xml, text/xml"})
        try:
            if response.is_redirect:
                raise FetchError(_("%(host)s answered with a redirect; it is not followed.") % {"host": host})
            if response.status_code != 200:
                raise FetchError(_("%(host)s answered HTTP %(status)s.") % {"host": host,
                                                                          "status": response.status_code})
            body = bytearray()
            for chunk in response.iter_content(65536):
                body.extend(chunk)
                if len(body) > MAX_METADATA_BYTES:
                    raise FetchError(_("%(host)s sent more than %(size)s KiB; the rest was not read.")
                                     % {"host": host, "size": MAX_METADATA_BYTES // 1024})
        finally:
            response.close()
    except SSRFError as error:
        raise FetchError(str(error)) from error
    except requests.Timeout as error:
        raise FetchError(_("%(host)s did not answer within %(seconds)s seconds.")
                         % {"host": host, "seconds": FETCH_TIMEOUT}) from error
    except requests.RequestException as error:
        raise FetchError(_("Could not reach %(host)s (%(error)s).") % {"host": host,
                                                                      "error": type(error).__name__}) from error
    finally:
        session.close()
    try:
        return bytes(body).decode("utf-8")
    except UnicodeDecodeError as error:
        raise FetchError(_("The metadata is not UTF-8 text.")) from error
