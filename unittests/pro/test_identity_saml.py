"""
SAML 2.0 sign-in (P4 4.6): the settings page and its contract, the SP key pair, the IdP metadata (parsed before it is
stored, fetched only by Celery through dojo.utils_ssrf), the linking rules, and sign-in through a real pysaml2
identity provider.

The identity provider is pysaml2's own ``Server`` with a key pair generated here; its responses are signed by xmlsec1
and posted to the ACS as a browser would. No network: every socket connect is refused and recorded, and each test
asserts there was none. Tests that need pysaml2, djangosaml2, xmlschema and xmlsec1 are marked ``needs_saml``: an
image built before the requirement was added skips them with that reason.
"""
import base64
import io
import logging
import re
import shutil
import socket
import tempfile
import warnings
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import skipUnless
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import requests
from cryptography.utils import CryptographyDeprecationWarning
from django.core.cache import cache
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from social_django.models import UserSocialAuth

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, UserContactInfo
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.identity import mfa, providers, service_users
from dojo.pro.identity.models import (
    IdentityProviderConfig,
    LoginAttempt,
    MFADevice,
    SamlAssertionUse,
    SamlIdentity,
    SamlIdpMetadata,
    SSOIdentityTombstone,
    SSOLinkedAccount,
)
from dojo.pro.identity.signals import ServiceUserRefused
from dojo.pro.identity.sso import saml, saml_metadata, saml_views, services
from dojo.pro.identity.tasks import purge_login_attempts, refresh_saml_metadata
from dojo.utils import dojo_crypto_encrypt
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.sensei_fakes import ConnectRecorder
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_identity_mfa import totp_code

PASSWORD = "correct-horse-battery-staple"
IDP_ENTITY = "https://idp.example.com/saml"
IDP_SSO = "https://idp.example.com/sso"
METADATA_URL = "https://idp.example.com/metadata.xml"
SP_ENTITY = "https://dd.example.com/saml2/metadata/"
ACS = "http://testserver/saml2/acs/"
PUBLIC_IP = "93.184.216.34"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
GENERIC = "Sign-in with SAML failed. Ask an administrator to check Connect › Diagnostics."  # noqa: RUF001
MAPPING = [{"claim": "mail", "field": "email"}, {"claim": "uid", "field": "username"},
           {"claim": "givenName", "field": "first_name"}]
READER_ATTRIBUTES = {"mail": ["reader@example.com"], "uid": ["saml-reader"], "givenName": ["Rita"]}

needs_saml = skipUnless(saml.available(), "pysaml2, djangosaml2, xmlschema or xmlsec1 is not installed in this image "
                                          "(rebuild it with the pinned requirements)")


def idp_metadata(cert_pem, *, entity_id=IDP_ENTITY, sso=IDP_SSO, binding=REDIRECT, valid_until=""):
    body = "".join(cert_pem.strip().splitlines()[1:-1])
    until = f' validUntil="{valid_until}"' if valid_until else ""
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
            f'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{entity_id}"{until}>'
            f'<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{body}'
            f"</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
            f"<md:NameIDFormat>{PERSISTENT}</md:NameIDFormat>"
            f'<md:SingleSignOnService Binding="{binding}" Location="{sso}"/>'
            f"</md:IDPSSODescriptor></md:EntityDescriptor>")


class FakeIdP:

    """pysaml2's own identity provider, signing with the key pair it is given (written to a temporary folder)."""

    def __init__(self, key_pem, cert_pem, sp_metadata):
        from saml2 import BINDING_HTTP_REDIRECT  # noqa: PLC0415 -- optional dependency
        from saml2.config import IdPConfig  # noqa: PLC0415 -- optional dependency

        with warnings.catch_warnings():
            # The IdP side of pysaml2 (never imported by the SP) reaches cryptography's moved CFB mode
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            from saml2.server import Server  # noqa: PLC0415 -- optional dependency

        saml.quiet_library_loggers()
        self.folder = tempfile.mkdtemp(prefix="test-idp-")
        (Path(self.folder) / "idp.key").write_text(key_pem, encoding="utf-8")
        (Path(self.folder) / "idp.crt").write_text(cert_pem, encoding="utf-8")
        config = IdPConfig()
        config.load({
            "entityid": IDP_ENTITY, "xmlsec_binary": shutil.which("xmlsec1"),
            "key_file": str(Path(self.folder) / "idp.key"), "cert_file": str(Path(self.folder) / "idp.crt"),
            "metadata": {"inline": [sp_metadata]},
            "service": {"idp": {"endpoints": {"single_sign_on_service": [(IDP_SSO, BINDING_HTTP_REDIRECT)]},
                                "policy": {"default": {"lifetime": {"minutes": 15}}}}},
        })
        self.server = Server(config=config)

    def close(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def xml(self, request_id, *, name_id="nid-reader", attributes=None, sign_assertion=True, sign_response=False,
            audience=SP_ENTITY, destination=ACS, name_id_format=PERSISTENT):
        from saml2.saml import NameID  # noqa: PLC0415 -- optional dependency

        response = self.server.create_authn_response(
            dict(READER_ATTRIBUTES if attributes is None else attributes), request_id, destination, audience,
            name_id=NameID(format=name_id_format, text=name_id),
            authn={"class_ref": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                   "authn_auth": IDP_ENTITY},
            sign_assertion=sign_assertion, sign_response=sign_response)
        return str(response)

    def response(self, request_id, **kwargs):
        return encode(self.xml(request_id, **kwargs))


def encode(xml):
    return base64.b64encode(xml.encode() if isinstance(xml, str) else xml).decode()


def request_id_of(location):
    """The ID of the AuthnRequest in an HTTP-Redirect URL."""
    encoded = parse_qs(urlsplit(location).query)["SAMLRequest"][0]
    xml = zlib.decompress(base64.b64decode(encoded), -15).decode()
    return re.search(r'\sID="([^"]+)"', xml).group(1)


class SamlWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = cls.make_user("saml-admin", is_superuser=True, is_staff=True, email="admin@example.com")
        cls.staff = cls.make_user("saml-staff", is_staff=True, email="staff@example.com")
        cls.reader = cls.make_user("saml-reader", email="reader@example.com")
        cls.other = cls.make_user("saml-other", email="other@example.com")

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.idp_key, cls.idp_cert = saml.generate_key_pair("Test IdP")  # built when the tests run, never at import
        cls.rogue_key, cls.rogue_cert = saml.generate_key_pair("Test IdP")

    @staticmethod
    def make_user(username, **fields):
        user = Dojo_User.objects.create(username=username, **fields)
        user.set_password(PASSWORD)
        user.save()
        UserContactInfo.objects.get_or_create(user=user)
        return user

    def setUp(self):
        super().setUp()
        cache.clear()
        reset_l1_cache()
        self.recorder = ConnectRecorder()
        self.enterContext(self.recorder.installed())
        self.addCleanup(lambda: self.assertEqual([], self.recorder.addresses))
        self.enterContext(patch("dojo.announcement.os_message.fetch_os_message", return_value=None))
        self.addresses = {}
        self.enterContext(patch("socket.getaddrinfo", side_effect=self.getaddrinfo))

    def getaddrinfo(self, host, port, *args, **kwargs):
        address = self.addresses.get(host, PUBLIC_IP)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    def configure(self, *, enabled=True, mapping=None, metadata_xml=None, **values):
        values = {"entity_id": SP_ENTITY, "button_text": "Login with SAML", "name_id_format": "",
                  "required_attributes": "", "use_local_metadata": True, "metadata_url": "",
                  "create_unknown_user": False, "use_mapped_username": False, "allow_unknown_attributes": False,
                  "responses_signed": False, "force_authentication": True, **values}
        xml = metadata_xml if metadata_xml is not None else idp_metadata(self.idp_cert)
        row = services.save_saml(values, attribute_mapping=MAPPING if mapping is None else mapping, enabled=enabled,
                                 metadata=(xml, saml_metadata.parse(xml)), user=self.admin)
        reset_l1_cache()
        return row

    def page_data(self, **overrides):
        data = {"entity_id": SP_ENTITY, "button_text": "Login with SAML", "name_id_format": "",
                "required_attributes": "", "use_local_metadata": "on", "metadata_url": "",
                "metadata_xml": idp_metadata(self.idp_cert), "force_authentication": "on", "enabled": "on",
                "claims-TOTAL_FORMS": "2", "claims-INITIAL_FORMS": "0", "claims-MIN_NUM_FORMS": "0",
                "claims-MAX_NUM_FORMS": "20", "claims-0-claim": "mail", "claims-0-field": "email",
                "claims-1-claim": "uid", "claims-1-field": "username"}
        data.update(overrides)
        return {key: value for key, value in data.items() if value is not None}

    def signed_in_as(self, client=None):
        return (client or self.client).session.get("_auth_user_id")


class SamlSettingsTest(SamlWorld):
    def test_settings_routes_superuser_only(self):
        routes = [("get", reverse("pro_sso_saml_settings")), ("get", reverse("pro_sso_saml_settings_data")),
                  ("post", reverse("pro_sso_saml_key_pair")), ("post", reverse("pro_sso_saml_refresh_metadata")),
                  ("post", reverse("pro_sso_validate", args=["saml"]))]
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            for method, url in routes:
                assert_denied(self, getattr(self.client, method)(url, {"action": "generate"}), url)
        self.assertFalse(IdentityProviderConfig.objects.filter(key="saml").exists())
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(reverse("pro_sso_saml_settings")).status_code)
        self.assertEqual(200, self.client.get(reverse("pro_sso_saml_settings_data")).status_code)

    def test_acs_get_is_405_and_login_exempt(self):
        anonymous = Client()
        self.assertEqual(405, anonymous.get(reverse("pro_saml_acs")).status_code)
        self.configure()
        self.assertEqual(405, anonymous.get(reverse("pro_saml_acs")).status_code)
        # Not configured: the SP metadata is 404, not a redirect to the login page
        IdentityProviderConfig.objects.filter(key="saml").delete()
        reset_l1_cache()
        self.assertEqual(404, anonymous.get(reverse("pro_saml_metadata")).status_code)

    def test_initial_contract(self):
        self.client.force_login(self.admin)
        data = self.client.get(reverse("pro_sso_saml_settings_data")).json()
        # Pro's saml_settings/initial, captured on the Pro demo (2026-11-20), key for key
        self.assertEqual({"default", "initial", "sp_urls", "local_metadata_exists"}, set(data))
        self.assertEqual(["urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
                          "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
                          "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
                          "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted"],
                         [c["value"] for c in data["default"]["name_format_choices"]])
        self.assertEqual(["username", "first_name", "last_name", "email"],
                         [c["value"] for c in data["default"]["user_attribute_choices"]])
        self.assertEqual({"entity_id", "saml_button_text", "saml_logout_url", "required_attributes", "name_id_format",
                          "attribute_mapping", "create_unknown_user", "use_mapped_username",
                          "allow_unknown_attributes", "assertions_signed", "responses_signed",
                          "logout_requests_signed", "force_authentication", "saml_enabled", "saml_debug_enabled",
                          "saml_metadata", "saml_group_mapping_enabled", "saml_group_filter",
                          "saml_group_attribute_name"}, set(data["initial"]))
        self.assertTrue(data["initial"]["assertions_signed"])
        self.assertTrue(data["initial"]["force_authentication"])
        self.assertFalse(data["initial"]["saml_enabled"])
        self.assertEqual({"acs_url": ACS, "metadata_url": "http://testserver/saml2/metadata/", "slo_redirect_url": "",
                          "slo_post_url": ""}, data["sp_urls"])
        self.assertFalse(data["local_metadata_exists"])
        self.configure(create_unknown_user=True)
        data = self.client.get(reverse("pro_sso_saml_settings_data")).json()
        self.assertEqual(SP_ENTITY, data["initial"]["entity_id"])
        self.assertEqual([{"saml_attribute": m["claim"], "user_attribute": m["field"]} for m in MAPPING],
                         data["initial"]["attribute_mapping"])
        self.assertTrue(data["initial"]["create_unknown_user"])
        self.assertTrue(data["initial"]["saml_enabled"])
        self.assertTrue(data["local_metadata_exists"])
        self.assertNotIn("PRIVATE KEY", str(data))

    def test_save_parses_metadata_and_is_audited(self):
        self.client.force_login(self.admin)
        doctype = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>' + idp_metadata(
            self.idp_cert).split("?>", 1)[1]
        for bad in (doctype, "<not-metadata/>", idp_metadata(self.idp_cert).replace("X509Certificate", "Nothing")):
            response = self.client.post(reverse("pro_sso_saml_settings"), self.page_data(metadata_xml=bad))
            self.assertEqual(200, response.status_code)
            self.assertFalse(IdentityProviderConfig.objects.filter(key="saml").exists(), bad[:60])
            self.assertFalse(SamlIdpMetadata.objects.exists())
        response = self.client.post(reverse("pro_sso_saml_settings"), self.page_data(**{"claims-TOTAL_FORMS": "0"}))
        self.assertContains(response, "At least one mapping is required.")
        response = self.client.post(reverse("pro_sso_saml_settings"), self.page_data())
        self.assertRedirects(response, reverse("pro_sso_saml_settings"), fetch_redirect_response=False)
        row = IdentityProviderConfig.objects.get(key="saml")
        self.assertEqual(IDP_ENTITY, row.settings["idp"]["entity_id"])
        self.assertEqual([{"binding": REDIRECT, "location": IDP_SSO}], row.settings["idp"]["sso"])
        self.assertEqual("local", SamlIdpMetadata.objects.get().source)
        self.assertTrue(providers.get_provider("saml").configured)
        self.assertTrue(IdentityProviderConfig.pgh_event_model.objects.filter(pgh_obj=row).exists())
        self.assertTrue(SamlIdpMetadata.pgh_event_model.objects.exists())

    def test_remote_metadata_is_fetched_by_celery_only(self):
        self.client.force_login(self.admin)
        with patch("dojo.pro.identity.sso.services.dojo_dispatch_task") as dispatch, \
                patch("requests.Session.request") as transport, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_sso_saml_settings"), self.page_data(
                use_local_metadata=None, metadata_xml=None, metadata_url=METADATA_URL))
        self.assertEqual(302, response.status_code)
        transport.assert_not_called()
        dispatch.assert_called_once_with(refresh_saml_metadata, force_async=True)
        self.assertFalse(providers.get_provider("saml").configured)  # no metadata until the task stored it

    def test_refresh_task_fetches_through_utils_ssrf(self):
        self.configure(use_local_metadata=False, metadata_url=METADATA_URL, metadata_xml=idp_metadata(
            self.rogue_cert, entity_id="https://old.example.com/saml"))
        fresh = idp_metadata(self.idp_cert)
        calls = []

        def transport(session, method, url, **kwargs):
            calls.append((method, url, kwargs.get("allow_redirects"), type(session.get_adapter(url)).__name__))
            response = requests.Response()
            response.status_code, response.url, response.raw = 200, url, io.BytesIO(fresh.encode())
            return response

        with patch("requests.Session.request", autospec=True, side_effect=transport):
            result = refresh_saml_metadata()
        self.assertTrue(result["fetched"])
        self.assertEqual([("GET", METADATA_URL, False, "_SSRFSafeAdapter")], calls)
        reset_l1_cache()
        self.assertEqual(IDP_ENTITY, saml.values()["idp"]["entity_id"])
        self.assertEqual("remote", SamlIdpMetadata.objects.get().source)
        # A private address is refused before any request, and the stored metadata is kept
        self.addresses["idp.example.com"] = "10.0.0.5"
        with patch("requests.Session.request") as never:
            result = refresh_saml_metadata()
        never.assert_not_called()
        self.assertFalse(result["fetched"])
        stored = SamlIdpMetadata.objects.get()
        self.assertTrue(stored.error)
        self.assertEqual(saml_metadata.parse(fresh)["sha256"], stored.sha256)

    def test_refresh_task_refuses_redirects_and_oversized_documents(self):
        self.configure(use_local_metadata=False, metadata_url=METADATA_URL)

        def answer(status, body=b"", headers=None):
            def transport(session, method, url, **kwargs):
                response = requests.Response()
                response.status_code, response.url = status, url
                response.raw = io.BytesIO(body)
                response.headers.update(headers or {})
                return response
            return transport

        for status, body, headers, error in (
                (302, b"", {"Location": "http://169.254.169.254/"}, "answered with a redirect; it is not followed"),
                (200, b"<" + b"x" * (saml_metadata.MAX_METADATA_BYTES + 10), {}, "the rest was not read")):
            with patch("requests.Session.request", autospec=True, side_effect=answer(status, body, headers)) as sent:
                self.assertFalse(refresh_saml_metadata()["fetched"])
            self.assertEqual(1, sent.call_count)  # a redirect is never followed
            self.assertIn(error, SamlIdpMetadata.objects.get().error)

    def test_key_pair_write_only_and_encrypted(self):
        self.configure()
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_sso_saml_key_pair"), {"action": "generate"})
        row = IdentityProviderConfig.objects.get(key="saml")
        self.assertTrue(row.secret.startswith("AES.2:"))
        self.assertNotIn("PRIVATE KEY", row.secret)
        self.assertIn("BEGIN CERTIFICATE", row.settings["sp_certificate"])
        reset_l1_cache()
        self.assertIn("BEGIN PRIVATE KEY", saml.private_key_pem())
        page = self.client.get(reverse("pro_sso_saml_settings"))
        self.assertContains(page, "SHA-256 fingerprint")
        self.assertNotContains(page, "PRIVATE KEY-----")
        self.assertNotContains(page, row.secret[:40])
        self.assertNotIn("PRIVATE KEY", self.client.get(reverse("pro_sso_saml_settings_data")).content.decode())
        for event in IdentityProviderConfig.pgh_event_model.objects.filter(pgh_obj=row):
            self.assertFalse(hasattr(event, "secret"))
        # An uploaded pair must match, be unencrypted RSA of at least 2048 bits
        other_key, _other_cert = saml.generate_key_pair("x")
        self.client.post(reverse("pro_sso_saml_key_pair"), {"action": "upload", "private_key": other_key,
                                                            "certificate": self.idp_cert})
        self.assertEqual(row.secret, IdentityProviderConfig.objects.get(key="saml").secret)
        self.client.post(reverse("pro_sso_saml_key_pair"), {"action": "upload", "private_key": self.idp_key,
                                                            "certificate": self.idp_cert})
        row.refresh_from_db()
        self.assertEqual("uploaded", row.settings["sp_key_source"])
        self.assertEqual(saml.certificate_binding(row.settings["sp_certificate"]), row.secret_binding)
        self.client.post(reverse("pro_sso_saml_key_pair"), {"action": "remove"})
        row.refresh_from_db()
        self.assertEqual("", row.secret)
        reset_l1_cache()
        self.assertFalse(saml.has_key_pair())

    def test_validate_reports_without_saving(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_sso_validate", args=["saml"]), self.page_data(**{
            "claims-TOTAL_FORMS": "1", "claims-0-claim": "uid", "claims-0-field": "username",
            "name_id_format": saml.NAMEID_TRANSIENT}))
        checks = {(c["check"], c["status"]) for c in response.json()["checks"]}
        self.assertIn(("Attribute Mapping", "warning"), checks)
        self.assertIn(("Name ID Format", "error"), checks)
        self.assertIn(("Metadata", "ok"), checks)
        self.assertFalse(IdentityProviderConfig.objects.filter(key="saml").exists())

    def test_missing_library_makes_saml_unavailable(self):
        self.configure()
        real = providers.installed
        with patch("dojo.pro.identity.providers.installed", side_effect=lambda m: m != "saml2" and real(m)):
            reset_l1_cache()
            state = providers.get_provider("saml")
            self.assertFalse(state.installed)
            self.assertFalse(state.enabled)
            self.assertNotIn("saml", [p.key for p in providers.enabled_sso_providers()])
            self.assertEqual(404, self.client.post(reverse("pro_saml_begin")).status_code)
            response = self.client.post(reverse("pro_saml_acs"), {"SAMLResponse": encode("<x/>")})
            self.assertEqual(302, response.status_code)
            self.assertIsNone(self.signed_in_as())
            self.client.force_login(self.admin)
            self.assertContains(self.client.get(reverse("pro_sso_saml_settings")), "pysaml2")


class SamlLinkingTest(SamlWorld):

    """The linking rules (resolve_user), with values as a validated assertion gives them."""

    def resolve(self, name_id="nid-1", email="", username="", *, create=False, mapped=False):
        fields = {k: v for k, v in {"email": email, "username": username}.items() if v}
        return saml.resolve_user(issuer=IDP_ENTITY, name_id=name_id, fields=fields, create_unknown_user=create,
                                 use_mapped_username=mapped)

    def assert_refused(self, code, *args, **kwargs):
        with self.assertRaises(saml.SamlRefused) as caught:
            self.resolve(*args, **kwargs)
        self.assertEqual(code, caught.exception.code)

    def test_email_links_the_one_local_account_and_then_only_the_name_id(self):
        user, is_new = self.resolve(email=" Reader@Example.COM ")
        self.assertEqual((self.reader, False), (user, is_new))
        self.assertEqual("saml", SSOLinkedAccount.objects.get(user=self.reader).provider)
        # Returning: found by the NameID, whatever the email now says
        self.assertEqual(self.reader, self.resolve(email="someone-else@example.com")[0])
        # Another NameID with the same email: the account is SSO-linked now, never linked by email again
        self.assert_refused("identity_in_use", "nid-2", email="reader@example.com")

    def test_username_never_links_an_existing_account(self):
        self.assert_refused("no_account", "saml-reader", username="saml-reader")
        self.assert_refused("identity_in_use", "saml-reader", create=True)
        self.assert_refused("identity_in_use", "nid-9", username="SAML-Reader", create=True, mapped=True)
        self.assertFalse(SamlIdentity.objects.exists())

    def test_privileged_inactive_or_sso_linked_accounts_never_linked_by_email(self):
        self.assert_refused("identity_in_use", email="admin@example.com")
        self.assert_refused("identity_in_use", email="staff@example.com")
        Dojo_User.objects.filter(pk=self.other.pk).update(is_active=False)
        self.assert_refused("identity_in_use", email="other@example.com")
        Dojo_User.objects.filter(pk=self.other.pk).update(is_active=True)
        UserSocialAuth.objects.create(user=self.other, provider="oidc", uid="sub-1")
        self.assert_refused("identity_in_use", email="other@example.com")
        UserSocialAuth.objects.filter(user=self.other).delete()  # the marker outlives the association
        self.assert_refused("identity_in_use", email="other@example.com")
        self.assertFalse(SamlIdentity.objects.exists())

    def test_email_of_two_accounts_refused(self):
        self.make_user("saml-twin", email="READER@example.com")
        self.assert_refused("identity_in_use", email="reader@example.com")

    def test_unknown_user_created_only_when_on_without_privileges(self):
        self.assert_refused("no_account", "new-nid", email="new@example.com", username="newbie")
        self.assertFalse(Dojo_User.objects.filter(email="new@example.com").exists())
        user, is_new = self.resolve("new-nid", email="new@example.com", username="newbie", create=True)
        self.assertTrue(is_new)
        self.assertEqual("new-nid", user.username)  # the NameID unless Use Mapped Username is on
        self.assertFalse(user.is_staff or user.is_superuser or user.has_usable_password())
        user, _ = self.resolve("nid-mapped", email="mapped@example.com", username="mapped.user", create=True,
                               mapped=True)
        self.assertEqual("mapped.user", user.username)

    def test_deleted_link_and_deleted_account_are_tombstoned(self):
        self.resolve(email="reader@example.com")
        SamlIdentity.objects.filter(user=self.reader).delete()
        self.assertTrue(SSOIdentityTombstone.objects.filter(provider="saml",
                                                            uid=saml.identity_key(IDP_ENTITY, "nid-1")).exists())
        self.assert_refused("identity_deleted", email="reader@example.com")
        user, _ = self.resolve("nid-gone", email="gone@example.com", username="gone", create=True)
        user.delete()
        self.assert_refused("identity_deleted", "nid-gone", email="gone@example.com", create=True)

    def test_service_user_never_linked_or_signed_in(self):
        service_user = service_users.create(label="Pipeline", username="svc-pipeline", acting_user=self.admin)
        service_user = service_user[0] if isinstance(service_user, tuple) else service_user
        with self.assertRaises(ServiceUserRefused):
            SamlIdentity.objects.create(user=service_user.user, identity_key="k" * 64, issuer=IDP_ENTITY,
                                        name_id="svc")
        self.assert_refused("identity_in_use", "svc-pipeline", create=True)

    def test_mapped_fields_rules(self):
        mapping = saml.attribute_mapping({"claim_mapping": MAPPING})
        self.assertEqual({"email": "a@example.com", "username": "a"},
                         saml.mapped_fields({"mail": ["a@example.com"], "uid": ["a", "b"]}, mapping))
        with self.assertRaises(saml.SamlRefused):
            saml.mapped_fields({"mail": ["a@example.com", "b@example.com"]}, mapping)
        with self.assertRaises(saml.SamlRefused):
            saml.mapped_fields({"mail": ["a@example.com"]}, mapping, required=["memberOf"])


@needs_saml
class SamlSignInTest(SamlWorld):
    def setUp(self):
        super().setUp()
        self.idp = None

    def idp_for(self, key=None, cert=None):
        if self.idp is None or key is not None:
            sp_metadata = Client().get(reverse("pro_saml_metadata")).content.decode()
            idp = FakeIdP(key or self.idp_key, cert or self.idp_cert, sp_metadata)
            self.addCleanup(idp.close)
            if key is not None:
                return idp
            self.idp = idp
        return self.idp

    def begin(self, client=None, next_url="/product"):
        client = client or self.client
        response = client.post(reverse("pro_saml_begin"), {"next": next_url} if next_url is not None else {})
        self.assertEqual(302, response.status_code, response.content[:300])
        self.assertTrue(response["Location"].startswith(IDP_SSO + "?"), response["Location"])
        return request_id_of(response["Location"])

    def acs(self, encoded, client=None, **extra):
        return (client or self.client).post(reverse("pro_saml_acs"), {"SAMLResponse": encoded, **extra})

    def assert_refused(self, response, code=None, client=None):
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(reverse("login")), response["Location"])
        self.assertIsNone(self.signed_in_as(client))
        self.assertContains((client or self.client).get(response["Location"]), GENERIC)
        if code is not None:
            self.assertEqual(code, LoginAttempt.objects.filter(backend="saml").latest("id").error)

    def sign_in(self, client=None, **kwargs):
        request_id = self.begin(client)
        return self.acs(self.idp_for().response(request_id, **kwargs), client)

    def test_signed_assertion_logs_in(self):
        self.configure()
        response = self.sign_in()
        self.assertEqual("/product", response["Location"])
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual(saml.BACKEND_PATH, self.client.session["_auth_user_backend"])
        self.assertEqual(200, self.client.get(reverse("pro_mfa_settings")).status_code)  # the session is usable
        identity = SamlIdentity.objects.get(user=self.reader)
        self.assertEqual((IDP_ENTITY, "nid-reader"), (identity.issuer, identity.name_id))
        attempt = LoginAttempt.objects.get(backend="saml")
        self.assertEqual(("success", self.reader.pk, None), (attempt.outcome, attempt.user_id, attempt.details))
        self.assertEqual(1, SamlAssertionUse.objects.count())

    def test_unsigned_assertion_rejected(self):
        self.configure()
        # Neither signed, and a signed Response around an unsigned assertion: the assertion must be signed
        for sign_response in (False, True):
            client = Client()
            self.assert_refused(self.sign_in(client, sign_assertion=False, sign_response=sign_response),
                                "signature", client)
        self.assertFalse(SamlIdentity.objects.exists())

    def test_assertion_signed_by_another_key_rejected(self):
        self.configure()
        self.idp_for()
        rogue = self.idp_for(self.rogue_key, self.rogue_cert)
        request_id = self.begin()
        self.assert_refused(self.acs(rogue.response(request_id)), "signature")

    def test_tampered_or_wrapped_assertion_rejected(self):
        self.configure()
        request_id = self.begin()
        xml = self.idp_for().xml(request_id)
        self.assert_refused(self.acs(encode(xml.replace("nid-reader", "nid-admin"))), "signature")
        # Signature wrapping: an unsigned copy, under another ID and naming another subject, before the signed one
        request_id = self.begin()
        xml = self.idp_for().xml(request_id)
        assertion = re.search(r"<(\w+:)?Assertion\b.*?</(\w+:)?Assertion>", xml, re.DOTALL).group(0)
        evil = re.sub(r'\sID="[^"]+"', ' ID="id-evil"', assertion, count=1).replace("nid-reader", "nid-admin")
        evil = re.sub(r"<(\w+:)?Signature\b.*?</(\w+:)?Signature>", "", evil, flags=re.DOTALL)
        self.assert_refused(self.acs(encode(xml.replace(assertion, evil + assertion))))
        self.assertIsNone(self.signed_in_as())

    def test_expired_assertion_rejected(self):
        self.configure()
        request_id = self.begin()
        past = datetime.now(UTC) - timedelta(hours=2)
        stamp = past.strftime("%Y-%m-%dT%H:%M:%SZ")
        # The identity provider's clock: the assertion was valid from three hours ago until two hours ago
        with patch("saml2.assertion.instant", return_value=(past - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")), \
                patch("saml2.assertion.in_a_while", return_value=stamp):
            encoded = self.idp_for().response(request_id)
        self.assert_refused(self.acs(encoded))
        self.assertIn(LoginAttempt.objects.get(backend="saml").error, {"expired", "conditions"})

    def test_wrong_audience_rejected(self):
        self.configure()
        request_id = self.begin()
        self.assert_refused(self.acs(self.idp_for().response(request_id, audience="https://other.example.com/sp")),
                            "audience")

    def test_wrong_recipient_rejected(self):
        self.configure()
        request_id = self.begin()
        xml = self.idp_for().xml(request_id, destination="https://evil.example.com/saml2/acs/")
        # The Response is not signed: without its Destination only the subject confirmation names the recipient
        xml = re.sub(r'\sDestination="[^"]+"', "", xml, count=1)
        self.assert_refused(self.acs(encode(xml)), "subject_confirmation")

    def test_unsolicited_response_rejected(self):
        self.configure()
        self.idp_for()
        # No request of this browser, and a request ID this browser never sent
        self.assert_refused(self.acs(self.idp_for().response(None)), "unsolicited")
        self.begin()
        self.assert_refused(self.acs(self.idp_for().response("id-never-sent")), "unsolicited")

    def test_replayed_response_rejected(self):
        self.configure()
        request_id = self.begin()
        cookie = self.client.cookies[saml_views.SAML_COOKIE].value
        encoded = self.idp_for().response(request_id)
        self.assertEqual("/product", self.acs(encoded)["Location"])
        self.client.logout()
        # The same response again, with the cookie of the request it answered
        self.client.cookies[saml_views.SAML_COOKIE] = cookie
        self.assert_refused(self.acs(encoded))
        self.assertEqual(1, LoginAttempt.objects.filter(backend="saml", outcome="success").count())

    def test_consumed_assertion_id_rejected(self):
        self.configure()
        request_id = self.begin()
        xml = self.idp_for().xml(request_id)
        assertion_id = re.search(r'<(?:\w+:)?Assertion\b[^>]*\sID="([^"]+)"', xml).group(1)
        SamlAssertionUse.objects.create(assertion_key=saml.assertion_key(IDP_ENTITY, assertion_id),
                                        expires_at=timezone.now() + timedelta(minutes=10))
        self.assert_refused(self.acs(encode(xml)), "replayed")

    def test_dtd_refused_before_parsing(self):
        self.configure()
        request_id = self.begin()
        xml = self.idp_for().xml(request_id)
        doctype = '<!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        xml = xml.replace("?>", "?>" + doctype, 1) if xml.startswith("<?xml") else doctype + xml
        self.assert_refused(self.acs(encode(xml)), "dtd_forbidden")

    def test_transient_name_id_refused(self):
        self.configure()
        self.assert_refused(self.sign_in(name_id_format=saml.NAMEID_TRANSIENT), "transient_name_id")

    def test_unknown_user_not_created_by_default(self):
        self.configure()
        attributes = {"mail": ["newcomer@example.com"], "uid": ["newcomer"]}
        self.assert_refused(self.sign_in(name_id="nid-new", attributes=attributes), "no_account")
        self.assertFalse(Dojo_User.objects.filter(email="newcomer@example.com").exists())
        self.configure(create_unknown_user=True, use_mapped_username=True)
        client = Client()
        response = self.sign_in(client, name_id="nid-new", attributes=attributes)
        self.assertEqual("/product", response["Location"])
        created = Dojo_User.objects.get(email="newcomer@example.com")
        self.assertEqual(("newcomer", False, False), (created.username, created.is_staff, created.is_superuser))

    def test_relay_state_never_leaves_the_site(self):
        self.configure()
        request_id = self.begin()
        response = self.acs(self.idp_for().response(request_id), RelayState="https://evil.example.com/")
        self.assertEqual("/product", response["Location"])
        client = Client()
        request_id = self.begin(client, next_url="https://evil.example.com/")
        response = self.acs(self.idp_for().response(request_id, name_id="nid-reader"), client)
        self.assertFalse(response["Location"].startswith("https://evil"), response["Location"])

    def test_mfa_challenge_after_saml_sign_in(self):
        self.configure()
        secret = mfa.new_secret()
        MFADevice.objects.create(user=self.reader, secret=dojo_crypto_encrypt(secret), confirmed_at=timezone.now())
        self.assertEqual("/product", self.sign_in()["Location"])
        response = self.client.get("/product")
        self.assertTrue(response["Location"].startswith(reverse("pro_mfa_challenge")), response["Location"])
        response = self.client.post(reverse("pro_mfa_challenge") + "?next=/product", {"code": totp_code(secret)})
        self.assertEqual("/product", response["Location"])

    def test_failure_recorded_in_ledger(self):
        self.configure()
        self.assert_refused(self.sign_in(name_id="nid-new", attributes={"mail": ["nobody@example.com"]}))
        attempt = LoginAttempt.objects.get(backend="saml")
        self.assertEqual(("failure", "no_account", None), (attempt.outcome, attempt.error, attempt.details))
        event = DiagnosticEvent.objects.get(source="saml", operation="login")
        self.assertEqual("failed", event.status)
        self.assertNotIn("nobody@example.com", str(event.detail))

    def test_metadata_never_fetched_during_login(self):
        self.configure(use_local_metadata=False, metadata_url=METADATA_URL)
        services.store_fetched_saml_metadata(METADATA_URL, idp_metadata(self.idp_cert),
                                             saml_metadata.parse(idp_metadata(self.idp_cert)))
        reset_l1_cache()
        with patch("requests.Session.request") as transport, \
                patch("dojo.pro.identity.sso.services.dojo_dispatch_task") as dispatch:
            response = self.sign_in()
        self.assertEqual("/product", response["Location"])
        transport.assert_not_called()
        dispatch.assert_not_called()

    def test_sp_metadata_publishes_entity_acs_and_certificate_only(self):
        self.configure()
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_sso_saml_key_pair"), {"action": "generate"})
        reset_l1_cache()
        body = Client().get(reverse("pro_saml_metadata")).content.decode()
        self.assertIn(f'entityID="{SP_ENTITY}"', body)
        self.assertIn(ACS, body)
        certificate = "".join(saml.values()["sp_certificate"].strip().splitlines()[1:-1])
        self.assertIn(certificate, body)
        self.assertNotIn("PRIVATE", body)

    def test_login_button_posts_to_saml_begin_with_csrf(self):
        self.configure(button_text="Corporate SSO")
        page = self.client.get(reverse("login"))
        self.assertContains(page, f'action="{reverse("pro_saml_begin")}"')
        self.assertContains(page, "Corporate SSO")
        strict = Client(enforce_csrf_checks=True)
        self.assertEqual(403, strict.post(reverse("pro_saml_begin")).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_saml_begin")).status_code)

    def test_library_logs_never_carry_assertion_values(self):
        self.configure()
        with self.assertLogs(level=logging.DEBUG) as captured:
            logging.getLogger("saml-test").debug("start")  # dojo's loggers do not propagate to the root
            self.sign_in()
            self.client.logout()
            other = Client()
            self.assert_refused(self.sign_in(other, name_id="nid-tampered", sign_assertion=False), client=other)
        text = "\n".join(captured.output)
        for value in ("nid-reader", "reader@example.com", "nid-tampered", "Rita"):
            self.assertNotIn(value, text)
        self.assertFalse([r for r in captured.records if r.name.split(".")[0] in saml.LIBRARY_LOGGERS])

    def test_purge_drops_expired_replay_entries(self):
        SamlAssertionUse.objects.create(assertion_key="a" * 64, expires_at=timezone.now() - timedelta(minutes=1))
        SamlAssertionUse.objects.create(assertion_key="b" * 64, expires_at=timezone.now() + timedelta(minutes=5))
        purge_login_attempts()
        self.assertEqual(["b" * 64], list(SamlAssertionUse.objects.values_list("assertion_key", flat=True)))
