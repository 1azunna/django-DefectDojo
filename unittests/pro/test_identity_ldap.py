"""
LDAP sign-in (P4 4.6, BETA): the settings page, the transport rule, the directory client, the linking rules and
sign-in through the login page's username and password form.

The directory is ``FakeLibrary``, installed where ldap_auth loads python-ldap (``ldap_auth._library``): a stand-in
for the ``ldap`` module with its option constants, exception classes and ``filter.escape_filter_chars`` (python-ldap's
own when it is installed), whose connections answer binds and searches from an in-memory directory as an LDAP server
does, an empty-password simple bind included (RFC 4513 5.1.2: an unauthenticated bind that succeeds). The production
code runs for real above it. No network: every socket connect is refused and recorded, and each test asserts there
was none. Tests marked ``needs_ldap`` use the real python-ldap: an image built before the requirement was added skips
them with that reason.
"""
import base64
import re
import socket
from types import SimpleNamespace
from unittest import skipUnless
from unittest.mock import patch

from django.core.cache import cache
from django.db.models.signals import post_save
from django.test import Client, RequestFactory, override_settings
from django.urls import resolve, reverse
from django.utils import timezone

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, UserContactInfo
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.governance import services as governance
from dojo.pro.governance.models import LoginSettings
from dojo.pro.identity import mfa, providers, service_users
from dojo.pro.identity.models import (
    IdentityProviderConfig,
    LdapIdentity,
    LoginAttempt,
    MFADevice,
    SSOIdentityTombstone,
    SSOLinkedAccount,
)
from dojo.pro.identity.signals import ServiceUserRefused
from dojo.pro.identity.sso import ldap_auth, services
from dojo.pro.identity.tasks import check_ldap_connection
from dojo.utils import dojo_crypto_encrypt
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.sensei_fakes import ConnectRecorder
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_identity_mfa import totp_code

PASSWORD = "correct-horse-battery-staple"
BIND_DN = "cn=defectdojo,ou=services,dc=example,dc=com"
BIND_PASSWORD = "service-bind-secret-42"
BASE = "ou=people,dc=example,dc=com"
SERVER = "ldaps://ldap.example.com:636"
PUBLIC_IP = "93.184.216.34"
PRIVATE_IP = "10.20.30.40"
READER_DN = f"uid=rita,{BASE}"
READER_UUID = "5f0c2a5e-1b9d-4a51-9a39-0c1f2e3d4b5a"
MAPPING = [{"claim": "uid", "field": "username"}, {"claim": "mail", "field": "email"},
           {"claim": "givenName", "field": "first_name"}, {"claim": "sn", "field": "last_name"}]
INVALID_LOGIN = "Please enter a correct"

try:
    import ldap.filter as _real_ldap_filter
except ImportError:
    _real_ldap_filter = None

needs_ldap = skipUnless(_real_ldap_filter is not None, "python-ldap is not installed in this image (rebuild it with the "
                                                       "pinned requirements)")


def rfc4515_escape(value):
    """python-ldap's escape_filter_chars (escape_mode 0), used when python-ldap is not installed."""
    if _real_ldap_filter is not None:
        return _real_ldap_filter.escape_filter_chars(value)
    return "".join({"\\": r"\5c", "*": r"\2a", "(": r"\28", ")": r"\29", "\x00": r"\00"}.get(ch, ch) for ch in value)


def _unescape(value):
    return re.sub(r"\\([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), value)


class FakeLibrary:

    """The parts of python-ldap ldap_auth uses, over an in-memory directory (see the module docstring)."""

    class LDAPError(Exception):
        pass

    class INVALID_CREDENTIALS(LDAPError):  # noqa: N818 -- python-ldap's name
        pass

    class SERVER_DOWN(LDAPError):  # noqa: N818 -- python-ldap's name
        pass

    class SIZELIMIT_EXCEEDED(LDAPError):  # noqa: N818 -- python-ldap's name
        pass

    class NO_SUCH_OBJECT(LDAPError):  # noqa: N818 -- python-ldap's name
        pass

    class INSUFFICIENT_ACCESS(LDAPError):  # noqa: N818 -- python-ldap's name
        pass

    SCOPE_BASE, SCOPE_SUBTREE = 0, 2
    OPT_PROTOCOL_VERSION, OPT_REFERRALS, OPT_NETWORK_TIMEOUT, OPT_TIMEOUT = "version", "referrals", "net", "timeout"
    OPT_X_TLS_REQUIRE_CERT, OPT_X_TLS_DEMAND, OPT_X_TLS_CACERTFILE, OPT_X_TLS_NEWCTX = "require", "demand", "ca", "ctx"
    filter = SimpleNamespace(escape_filter_chars=rfc4515_escape)

    def __init__(self):
        self.entries = {}       # dn -> {"password": ..., "attributes": {name: [bytes]}}
        self.down = False
        self.referral = False
        self.connections = []

    def add(self, dn, password, **attributes):
        self.entries[dn] = {"password": password, "attributes": {
            name: [v if isinstance(v, bytes) else str(v).encode() for v in (value if isinstance(value, list) else
                                                                              [value])]
            for name, value in attributes.items()}}

    def initialize(self, uri):
        connection = FakeConnection(self, uri)
        self.connections.append(connection)
        return connection

    @property
    def searches(self):
        return [search for connection in self.connections for search in connection.searches]

    @property
    def binds(self):
        return [bind for connection in self.connections for bind in connection.binds]


class FakeConnection:
    def __init__(self, library, uri):
        self.library, self.uri = library, uri
        self.options, self.binds, self.searches, self.calls = {}, [], [], []
        self.bound = None

    def set_option(self, option, value):
        self.options[option] = value
        self.calls.append(("set_option", option))

    def start_tls_s(self):
        self.calls.append(("start_tls_s", None))

    def unbind_s(self):
        self.calls.append(("unbind_s", None))

    def simple_bind_s(self, who, cred):
        lib = self.library
        self.calls.append(("simple_bind_s", who))
        self.binds.append(who)
        if lib.down:
            raise lib.SERVER_DOWN({"desc": "Can't contact LDAP server"})
        if who == BIND_DN and cred == BIND_PASSWORD:
            self.bound = who
            return
        if who and not cred:  # RFC 4513 5.1.2: an unauthenticated bind, which servers accept
            self.bound = None
            return
        entry = lib.entries.get(who)
        if entry is None or entry["password"] != cred:
            raise lib.INVALID_CREDENTIALS({"desc": "Invalid credentials"})
        self.bound = who

    def _matches(self, entry_dn, attributes, filterstr):
        terms = re.findall(r"\(([A-Za-z0-9-]+)=([^()]*)\)", filterstr)
        for name, raw in terms:
            values = [v.decode() for v in attributes.get(name, [])] + ([entry_dn] if name == "dn" else [])
            pattern = "^" + ".*".join(re.escape(_unescape(part)) for part in raw.split("*")) + "$"
            if not any(re.match(pattern, value, re.IGNORECASE) for value in values):
                return False
        return bool(terms)

    def search_ext_s(self, base, scope, filterstr, attrlist=None, timeout=-1, sizelimit=0):
        lib = self.library
        self.searches.append({"base": base, "scope": scope, "filter": filterstr, "attrlist": attrlist,
                              "timeout": timeout, "sizelimit": sizelimit})
        if self.bound != BIND_DN:
            raise lib.INSUFFICIENT_ACCESS({"desc": "Insufficient access"})
        if not base.lower().endswith("dc=example,dc=com"):
            raise lib.NO_SUCH_OBJECT({"desc": "No such object"})
        if scope == lib.SCOPE_BASE:
            return [(base, {})]
        found = [(dn, {k: v for k, v in entry["attributes"].items() if not attrlist or k in attrlist})
                 for dn, entry in lib.entries.items()
                 if dn.lower().endswith(base.lower()) and self._matches(dn, entry["attributes"], filterstr)]
        if sizelimit and len(found) > sizelimit:
            raise lib.SIZELIMIT_EXCEEDED({"desc": "Size limit exceeded"})
        if lib.referral:
            found.append((None, ["ldap://elsewhere.example.net/dc=example,dc=com"]))
        return found


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class LdapWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = cls.make_user("ldap-admin", is_superuser=True, is_staff=True, email="admin@example.com")
        cls.staff = cls.make_user("ldap-staff", is_staff=True, email="staff@example.com")
        cls.reader = cls.make_user("ldap-reader", email="rita@example.com")
        cls.other = cls.make_user("ldap-other", email="other@example.com")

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
        self.directory = FakeLibrary()
        self.directory.add(READER_DN, "rita-directory-pw", uid="rita", mail="rita@example.com", givenName="Rita",
                           sn="Reader", entryUUID=READER_UUID)
        self.enterContext(patch("dojo.pro.identity.sso.ldap_auth._library", side_effect=lambda: self.directory))

    def getaddrinfo(self, host, port, *args, **kwargs):
        address = self.addresses.get(host, PUBLIC_IP)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    def configure(self, *, enabled=True, mapping=None, bind_password=BIND_PASSWORD, **values):
        values = {"server_uri": SERVER, "bind_dn": BIND_DN, "user_search_base": BASE,
                  "user_search_filter": "(uid=%(user)s)", "id_attribute": "entryUUID", "start_tls": False,
                  "allow_plain_ldap": False, "always_update_user": True, "create_unknown_user": False, **values}
        row = services.save_ldap(values, bind_password=bind_password, attribute_mapping=MAPPING if mapping is None
                                 else mapping, enabled=enabled, user=self.admin)
        reset_l1_cache()
        return row

    def page_data(self, **overrides):
        data = {"server_uri": SERVER, "bind_dn": BIND_DN, "bind_password": BIND_PASSWORD, "user_search_base": BASE,
                "user_search_filter": "(uid=%(user)s)", "id_attribute": "entryUUID", "always_update_user": "on",
                "enabled": "on", "claims-TOTAL_FORMS": "2", "claims-INITIAL_FORMS": "0", "claims-MIN_NUM_FORMS": "0",
                "claims-MAX_NUM_FORMS": "20", "claims-0-claim": "mail", "claims-0-field": "email",
                "claims-1-claim": "uid", "claims-1-field": "username"}
        data.update(overrides)
        return {key: value for key, value in data.items() if value is not None}

    def login(self, username="rita", password="rita-directory-pw", client=None, query=""):  # noqa: S107 -- test value
        return (client or self.client).post(reverse("login") + query, {"username": username, "password": password})

    def signed_in_as(self, client=None):
        return (client or self.client).session.get("_auth_user_id")

    def ldap_attempt(self):
        return LoginAttempt.objects.filter(backend="ldap").latest("id")


class LdapSettingsTest(LdapWorld):
    def test_settings_routes_superuser_only(self):
        routes = [("get", reverse("pro_sso_ldap_settings")), ("post", reverse("pro_sso_ldap_settings")),
                  ("post", reverse("pro_sso_ldap_test_connection")), ("post", reverse("pro_sso_validate", args=["ldap"]))]
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            for method, url in routes:
                assert_denied(self, getattr(self.client, method)(url, self.page_data()), url)
        self.assertFalse(IdentityProviderConfig.objects.filter(key="ldap").exists())
        self.client.force_login(self.admin)
        self.assertEqual(200, self.client.get(reverse("pro_sso_ldap_settings")).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_sso_validate", args=["ldap"])).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_sso_ldap_test_connection")).status_code)

    def test_bind_password_never_rendered(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_sso_ldap_settings"), self.page_data())
        self.assertRedirects(response, reverse("pro_sso_ldap_settings"), fetch_redirect_response=False)
        row = IdentityProviderConfig.objects.get(key="ldap")
        self.assertTrue(row.secret.startswith("AES.2:"))
        self.assertNotIn(BIND_PASSWORD, row.secret + str(row.settings))
        reset_l1_cache()
        self.assertEqual(BIND_PASSWORD, ldap_auth.bind_password())
        page = self.client.get(reverse("pro_sso_ldap_settings")).content.decode()
        validated = self.client.post(reverse("pro_sso_validate", args=["ldap"]), self.page_data()).content.decode()
        for body in (page, validated):
            self.assertNotIn(BIND_PASSWORD, body)
            self.assertNotIn(row.secret[:40], body)
        self.assertIn('data-secret-state="set"', page)
        for event in IdentityProviderConfig.pgh_event_model.objects.filter(pgh_obj=row):
            self.assertFalse(hasattr(event, "secret"))
        # Blank keeps it; a new server or bind DN needs it again, so it is never sent to a server it was not entered for
        self.client.post(reverse("pro_sso_ldap_settings"), self.page_data(bind_password=""))
        self.assertEqual(row.secret, IdentityProviderConfig.objects.get(key="ldap").secret)
        response = self.client.post(reverse("pro_sso_ldap_settings"), self.page_data(
            bind_password="", server_uri="ldaps://evil.example.net"))
        self.assertContains(response, "Enter the bind password again")
        self.assertEqual(SERVER, IdentityProviderConfig.objects.get(key="ldap").settings["server_uri"])
        IdentityProviderConfig.objects.filter(key="ldap").update(settings={**row.settings,
                                                                           "server_uri": "ldaps://evil.example.net:636"})
        reset_l1_cache()
        self.assertEqual("", ldap_auth.bind_password())

    def test_plain_ldap_with_bind_password_refused(self):
        self.client.force_login(self.admin)
        plain = "ldap://ldap.example.com"
        response = self.client.post(reverse("pro_sso_ldap_settings"), self.page_data(server_uri=plain))
        self.assertContains(response, "Use ldaps:// or tick Use StartTLS")
        response = self.client.post(reverse("pro_sso_ldap_settings"), self.page_data(server_uri=plain,
                                                                                    allow_plain_ldap="on"))
        self.assertContains(response, "only to a server on a private network")
        self.assertFalse(IdentityProviderConfig.objects.filter(key="ldap").exists())
        self.addresses["ldap.example.com"] = PRIVATE_IP
        response = self.client.post(reverse("pro_sso_ldap_settings"), self.page_data(server_uri=plain,
                                                                                    allow_plain_ldap="on"))
        self.assertEqual(302, response.status_code)
        reset_l1_cache()
        # At every connection again, to the address just checked
        self.client.logout()
        self.login()
        self.assertEqual([f"ldap://{PRIVATE_IP}:389"], [c.uri for c in self.directory.connections])
        self.client.logout()
        self.addresses["ldap.example.com"] = PUBLIC_IP
        self.login()
        self.assertEqual(1, len(self.directory.connections))
        self.assertIsNone(self.signed_in_as())
        self.assertEqual("transport", self.ldap_attempt().error)

    def test_tls_verified_timeouts_and_no_referrals(self):
        self.configure()
        self.directory.referral = True
        self.login()
        connection = self.directory.connections[0]
        lib = self.directory
        self.assertEqual(SERVER, connection.uri)
        self.assertEqual({lib.OPT_PROTOCOL_VERSION: 3, lib.OPT_REFERRALS: 0,
                          lib.OPT_NETWORK_TIMEOUT: ldap_auth.CONNECT_TIMEOUT, lib.OPT_TIMEOUT: ldap_auth.OPERATION_TIMEOUT,
                          lib.OPT_X_TLS_REQUIRE_CERT: lib.OPT_X_TLS_DEMAND, lib.OPT_X_TLS_NEWCTX: 0},
                         {k: v for k, v in connection.options.items() if k != lib.OPT_X_TLS_CACERTFILE})
        self.assertEqual(("set_option", lib.OPT_X_TLS_NEWCTX), [c for c in connection.calls if c[0] == "set_option"][-1])
        self.assertEqual(ldap_auth.OPERATION_TIMEOUT, self.directory.searches[0]["timeout"])
        self.assertIsNotNone(self.signed_in_as())  # the referral result was dropped, not followed
        self.client.logout()
        self.configure(server_uri="ldap://ldap.example.com:389", start_tls=True)
        self.login()
        calls = [name for name, _ in self.directory.connections[1].calls if name != "set_option"]
        self.assertEqual(["start_tls_s", "simple_bind_s"], calls[:2])

    def test_validate_reports_without_saving_or_connecting(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_sso_validate", args=["ldap"]), self.page_data(**{
            "user_search_filter": "(uid=nobody)", "claims-TOTAL_FORMS": "1", "claims-0-claim": "uid",
            "claims-0-field": "username"}))
        checks = {(c["check"], c["status"]) for c in response.json()["checks"]}
        self.assertIn(("User Search Filter", "error"), checks)
        self.assertIn(("User Attribute Mapping", "warning"), checks)
        self.assertIn(("Server URI", "ok"), checks)
        self.assertFalse(IdentityProviderConfig.objects.filter(key="ldap").exists())
        self.assertEqual([], self.directory.connections)

    def test_connection_test_runs_in_celery_only(self):
        self.configure()
        self.client.force_login(self.admin)
        with patch("dojo.pro.identity.ui.ldap_views.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_sso_ldap_test_connection"))
        self.assertEqual(302, response.status_code)
        dispatch.assert_called_once_with(check_ldap_connection, force_async=True)
        self.assertEqual([], self.directory.connections)
        result = check_ldap_connection()
        self.assertEqual([("Transport", "ok"), ("Bind", "ok"), ("User Search Base", "ok")],
                         [(c["check"], c["status"]) for c in result["checks"]])
        self.assertNotIn(BIND_PASSWORD, str(result))
        reset_l1_cache()
        self.assertContains(self.client.get(reverse("pro_sso_ldap_settings")), "Last Connection Test")
        IdentityProviderConfig.objects.filter(key="ldap").update(secret=dojo_crypto_encrypt("wrong"))
        reset_l1_cache()
        self.assertIn(("Bind", "error"), [(c["check"], c["status"]) for c in check_ldap_connection()["checks"]])

    def test_missing_library_makes_ldap_unavailable(self):
        self.configure()
        with patch("dojo.pro.identity.sso.ldap_auth._library", side_effect=ImportError("no ldap")):
            reset_l1_cache()
            state = providers.get_provider("ldap")
            self.assertFalse(state.installed)
            self.assertFalse(state.enabled)
            self.login()
            self.assertIsNone(self.signed_in_as())
            self.assertFalse(LoginAttempt.objects.filter(backend="ldap").exists())
            self.client.force_login(self.admin)
            self.assertContains(self.client.get(reverse("pro_sso_ldap_settings")), "python-ldap")

    def test_no_login_button_and_never_a_way_in_without_password_login(self):
        self.configure()
        self.assertTrue(providers.get_provider("ldap").enabled)
        self.assertNotIn("ldap", [p.key for p in providers.enabled_sso_providers()])
        self.assertNotIn("ldap", [p.key for p in governance.enabled_sign_in_providers()])
        errors = governance.login_settings_errors({"classic_auth_enabled": False, "show_login_fields": True,
                                                   "sso_login_auto_redirect": False})
        self.assertIn("classic_auth_enabled", errors)
        self.assertNotContains(self.client.get(reverse("login")), "data-pro-sso-buttons")


class LdapSignInTest(LdapWorld):
    def test_bind_and_search_signs_user_in(self):
        self.configure()
        response = self.login()
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual([BIND_DN, READER_DN], self.directory.binds)
        search = self.directory.searches[0]
        self.assertEqual((BASE, self.directory.SCOPE_SUBTREE, "(uid=rita)", 2),
                         (search["base"], search["scope"], search["filter"], search["sizelimit"]))
        identity = LdapIdentity.objects.get(user=self.reader)
        self.assertEqual(("ldap.example.com", READER_UUID, READER_DN), (identity.server, identity.entry_id, identity.dn))
        attempt = self.ldap_attempt()
        self.assertEqual(("success", self.reader.pk, "sso"), (attempt.outcome, attempt.user_id, attempt.kind))
        self.assertFalse(LoginAttempt.objects.filter(kind="password", outcome="success").exists())
        self.assertTrue(all(name == "unbind_s" for name, _ in self.directory.connections[0].calls[-1:]))

    def test_attribute_mapping_sets_user_fields(self):
        self.configure(create_unknown_user=True)
        self.directory.add(f"uid=nina,{BASE}", "nina-pw", uid="nina.new", mail="nina@example.com", givenName="Nina",
                           sn="Newcomer", entryUUID="0000aaaa-0000-0000-0000-000000000001")
        self.login("nina.new", "nina-pw")
        user = Dojo_User.objects.get(email="nina@example.com")
        self.assertEqual(str(user.pk), self.signed_in_as())
        self.assertEqual(("nina.new", "Nina", "Newcomer"), (user.username, user.first_name, user.last_name))
        self.assertFalse(user.is_staff or user.is_superuser or user.has_usable_password())

    def test_always_update_user_refreshes_fields(self):
        self.configure()
        self.login()
        self.client.logout()
        self.directory.add(READER_DN, "rita-directory-pw", uid="rita", mail="rita.r@example.com", givenName="Rhoda",
                           sn="Renamed", entryUUID=READER_UUID)
        self.login()
        self.reader.refresh_from_db()
        self.assertEqual(("Rhoda", "Renamed", "rita.r@example.com", "ldap-reader"),
                         (self.reader.first_name, self.reader.last_name, self.reader.email, self.reader.username))
        self.client.logout()
        self.configure(always_update_user=False)
        self.directory.add(READER_DN, "rita-directory-pw", uid="rita", mail="rita@example.com", givenName="Kept",
                           sn="Kept", entryUUID=READER_UUID)
        self.login()
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.reader.refresh_from_db()
        self.assertEqual("Rhoda", self.reader.first_name)

    def test_long_names_are_not_saved_again_on_every_sign_in(self):
        self.configure()
        long_name = "G" * 200
        self.directory.add(READER_DN, "rita-directory-pw", uid="rita", mail="rita@example.com", givenName=long_name,
                           sn="Reader", entryUUID=READER_UUID)
        saves = []

        def count(sender, instance, update_fields=None, **kwargs):
            if instance.pk == self.reader.pk and set(update_fields or ()) & set(ldap_auth.UPDATED_FIELDS):
                saves.append(set(update_fields))

        post_save.connect(count, sender=Dojo_User, dispatch_uid="ldap-test-count-saves")
        self.addCleanup(post_save.disconnect, sender=Dojo_User, dispatch_uid="ldap-test-count-saves")
        self.login()
        self.reader.refresh_from_db()
        self.assertEqual("G" * 150, self.reader.first_name)
        self.assertEqual([{"first_name", "last_name"}], saves)
        self.client.logout()
        self.login()
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual([{"first_name", "last_name"}], saves)  # unchanged since: no second save

    def test_disabled_provider_refused(self):
        self.configure(enabled=False)
        response = self.login()
        self.assertContains(response, INVALID_LOGIN)
        self.assertIsNone(self.signed_in_as())
        self.assertEqual([], self.directory.connections)

    def test_password_login_off_refuses_ldap(self):
        self.configure()
        LoginSettings.objects.create(pk=1, session_age=1209600, classic_auth_enabled=False)
        reset_l1_cache()
        self.assertEqual(403, self.login().status_code)
        # Break-glass (superusers' local password) never reaches the directory
        self.assertEqual(403, self.login(query="?force_login_form").status_code)
        self.assertIsNone(self.signed_in_as())
        self.assertEqual([], self.directory.connections)
        self.assertEqual("password_login_off", self.ldap_attempt().error)

    def test_failure_recorded_in_ledger_and_diagnostics(self):
        self.configure()
        self.assertContains(self.login(password="wrong-password"), INVALID_LOGIN)  # noqa: S106 -- test value
        self.assertContains(self.login(username="nobody-here", password="wrong-password"), INVALID_LOGIN)  # noqa: S106
        attempts = list(LoginAttempt.objects.filter(backend="ldap").order_by("id"))
        self.assertEqual([("failure", "invalid_credentials", None, "")] * 2,
                         [(a.outcome, a.error, a.user_id, a.username) for a in attempts])
        events = DiagnosticEvent.objects.filter(source="ldap", operation="login")
        self.assertEqual(2, events.count())
        self.assertNotIn("nobody-here", str([e.detail for e in events]) + str([e.summary for e in events]))
        self.assertIsNone(self.signed_in_as())

    def test_username_escaped_in_filter(self):
        self.configure()
        self.directory.add(f"uid=zed,{BASE}", "rita-directory-pw", uid="zed", mail="zed@example.com",
                           entryUUID="0000aaaa-0000-0000-0000-000000000002")
        self.login("*)(uid=rita", "rita-directory-pw")
        self.login("ri*", "rita-directory-pw")
        self.assertEqual([r"(uid=\2a\29\28uid=rita)", r"(uid=ri\2a)"], [s["filter"] for s in self.directory.searches])
        self.assertIsNone(self.signed_in_as())
        self.assertEqual([BIND_DN, BIND_DN], self.directory.binds)  # no entry matched, so no user bind

    def test_empty_password_never_binds(self):
        self.configure()
        request = RequestFactory().post(reverse("login"), {"username": "rita", "password": ""})
        request.resolver_match = resolve(reverse("login"))
        request.META["REMOTE_ADDR"] = "127.0.0.1"
        for password in ("", "   ", "\t\n"):
            self.assertIsNone(ldap_auth.ProLDAPBackend().authenticate(request, username="rita", password=password))
            self.assertEqual([], self.directory.connections)
            self.assertEqual("empty_credentials", self.ldap_attempt().error)

    def test_exactly_one_entry_required(self):
        self.configure(user_search_filter="(mail=%(user)s)")
        self.directory.add(f"uid=twin,{BASE}", "rita-directory-pw", uid="twin", mail="rita@example.com",
                           entryUUID="0000aaaa-0000-0000-0000-000000000003")
        self.login("rita@example.com", "rita-directory-pw")
        self.assertIsNone(self.signed_in_as())
        self.assertEqual("invalid_credentials", self.ldap_attempt().error)
        self.assertEqual([BIND_DN], self.directory.binds)

    def test_returning_user_found_by_entry_identifier_only(self):
        self.configure()
        self.login()
        self.client.logout()
        self.directory.add(READER_DN, "rita-directory-pw", uid="rita", mail="someone-else@example.com",
                           entryUUID=READER_UUID)
        self.login()
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.client.logout()
        # Another entry with the reader's email: the account is SSO-linked now, never linked by email again
        self.directory.add(f"uid=imp,{BASE}", "imp-pw", uid="imp", mail="someone-else@example.com",
                           entryUUID="0000aaaa-0000-0000-0000-000000000004")
        self.login("imp", "imp-pw")
        self.assertIsNone(self.signed_in_as())
        self.assertEqual("identity_in_use", self.ldap_attempt().error)

    def test_username_never_links_an_existing_account(self):
        self.configure()
        self.directory.add(f"uid=ldap-other,{BASE}", "dir-pw", uid="ldap-other",
                           entryUUID="0000aaaa-0000-0000-0000-000000000005")
        self.login("ldap-other", "dir-pw")
        self.assertEqual("no_account", self.ldap_attempt().error)
        self.configure(create_unknown_user=True)
        self.login("ldap-other", "dir-pw")
        self.assertEqual("identity_in_use", self.ldap_attempt().error)
        self.assertIsNone(self.signed_in_as())
        self.assertFalse(LdapIdentity.objects.exists())

    def test_privileged_inactive_or_service_accounts_never_linked(self):
        self.configure()
        for uid, mail in (("adm", "admin@example.com"), ("stf", "staff@example.com")):
            self.directory.add(f"uid={uid},{BASE}", "dir-pw", uid=uid, mail=mail, entryUUID=f"uuid-{uid}")
            self.login(uid, "dir-pw")
            self.assertEqual("identity_in_use", self.ldap_attempt().error)
        Dojo_User.objects.filter(pk=self.other.pk).update(is_active=False)
        self.directory.add(f"uid=oth,{BASE}", "dir-pw", uid="oth", mail="other@example.com", entryUUID="uuid-oth")
        self.login("oth", "dir-pw")
        self.assertEqual("identity_in_use", self.ldap_attempt().error)
        service_user = service_users.create(label="Pipeline", username="svc-pipeline", acting_user=self.admin)
        service_user = service_user[0] if isinstance(service_user, tuple) else service_user
        with self.assertRaises(ServiceUserRefused):
            LdapIdentity.objects.create(user=service_user.user, identity_key="k" * 64, server="x", entry_id="svc")
        self.assertIsNone(self.signed_in_as())
        self.assertFalse(LdapIdentity.objects.exists())

    def test_unknown_user_not_created_by_default(self):
        self.configure()
        self.directory.add(f"uid=nina,{BASE}", "nina-pw", uid="nina", mail="nina@example.com", entryUUID="uuid-nina")
        self.login("nina", "nina-pw")
        self.assertEqual("no_account", self.ldap_attempt().error)
        self.assertFalse(Dojo_User.objects.filter(email="nina@example.com").exists())

    def test_deleted_link_is_tombstoned(self):
        self.configure()
        self.login()
        self.client.logout()
        LdapIdentity.objects.filter(user=self.reader).delete()
        self.assertTrue(SSOIdentityTombstone.objects.filter(
            provider="ldap", uid=ldap_auth.identity_key("ldap.example.com", READER_UUID)).exists())
        self.assertEqual("ldap", SSOLinkedAccount.objects.get(user=self.reader).provider)
        self.login()
        self.assertEqual("identity_deleted", self.ldap_attempt().error)
        self.assertIsNone(self.signed_in_as())

    def test_mfa_challenge_after_ldap_sign_in(self):
        self.configure()
        secret = mfa.new_secret()
        MFADevice.objects.create(user=self.reader, secret=dojo_crypto_encrypt(secret), confirmed_at=timezone.now())
        self.login()
        response = self.client.get("/product")
        self.assertTrue(response["Location"].startswith(reverse("pro_mfa_challenge")), response["Location"])
        response = self.client.post(reverse("pro_mfa_challenge") + "?next=/product", {"code": totp_code(secret)})
        self.assertEqual("/product", response["Location"])

    @override_settings(ROOT_URLCONF="unittests.pro.admin_login_urls")
    def test_admin_login_never_contacts_the_directory(self):
        self.configure()
        # A staff account already linked to the directory entry: its directory password still never opens Django admin
        LdapIdentity.objects.create(user=self.staff, identity_key=ldap_auth.identity_key("ldap.example.com", READER_UUID),
                                    server="ldap.example.com", entry_id=READER_UUID, dn=READER_DN)
        # LoginRequiredMiddleware redirects an anonymous POST to admin:login, so the reachable case is a signed-in
        # session posting another account's credentials to switch to it
        self.client.force_login(self.reader)
        response = self.client.post(reverse("admin:login"), {"username": "rita", "password": "rita-directory-pw",
                                                             "next": "/admin/"})
        self.assertEqual(200, response.status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual([], self.directory.connections)
        self.assertFalse(LoginAttempt.objects.filter(backend="ldap").exists())

    def test_api_token_and_basic_auth_never_contact_the_directory(self):
        self.configure()
        anonymous = Client()
        response = anonymous.post(reverse("api-token-auth"), {"username": "rita", "password": "rita-directory-pw"})
        self.assertEqual(400, response.status_code)
        basic = base64.b64encode(b"rita:rita-directory-pw").decode()
        response = anonymous.get("/api/v2/users/", HTTP_AUTHORIZATION=f"Basic {basic}")
        self.assertIn(response.status_code, {401, 403})
        self.assertEqual([], self.directory.connections)

    def test_rate_limited_attempt_never_contacts_the_directory(self):
        self.configure()
        with override_settings(RATE_LIMITER_RATE="2/m", RATE_LIMITER_BLOCK=False):
            for _ in range(3):
                self.login(password="wrong-password")  # noqa: S106 -- test value
        self.assertEqual(2, len(self.directory.connections))
        self.assertEqual("rate_limited", self.ldap_attempt().error)
        with override_settings(RATE_LIMITER_RATE="2/m", RATE_LIMITER_BLOCK=True):
            # Blocked before the form runs: the password login's answer (handler403 renders 403.html with 400)
            self.assertEqual(400, self.login().status_code)
        self.assertEqual(2, len(self.directory.connections))
        self.assertIsNone(self.signed_in_as())

    def test_unreachable_server_refused_without_error_page(self):
        self.configure()
        self.directory.down = True
        response = self.login()
        self.assertContains(response, INVALID_LOGIN)
        self.assertEqual("server_unavailable", self.ldap_attempt().error)


@needs_ldap
class LdapRealLibraryTest(LdapWorld):

    """The real python-ldap: the options a connection gets, and its filter escaping."""

    def test_real_library_connection_options_and_escaping(self):
        import ldap  # noqa: PLC0415 -- optional dependency

        with patch("dojo.pro.identity.sso.ldap_auth._library", side_effect=lambda: ldap):
            lib = ldap_auth._library()
            plan = ldap_auth.connection_plan({"server_uri": SERVER})
            connection = ldap_auth.connect(plan, lib)  # python-ldap opens no socket before the first operation
            self.assertEqual(0, connection.get_option(ldap.OPT_REFERRALS))
            self.assertEqual(ldap.OPT_X_TLS_DEMAND, connection.get_option(ldap.OPT_X_TLS_REQUIRE_CERT))
            self.assertEqual(ldap_auth.CONNECT_TIMEOUT, connection.get_option(ldap.OPT_NETWORK_TIMEOUT))
            self.assertEqual(ldap_auth.OPERATION_TIMEOUT, connection.get_option(ldap.OPT_TIMEOUT))
            self.assertEqual(3, connection.get_option(ldap.OPT_PROTOCOL_VERSION))
            self.assertEqual(r"(uid=\2a\29\28uid=\5c\00)", ldap_auth.user_filter("(uid=%(user)s)", "*)(uid=\\\x00",
                                                                                    lib))
