"""
LDAP sign-in (P4 4.6, BETA): the configuration, the transport rule, the directory client, the account-linking rules
and the authentication backend behind the normal username and password form.

The configuration is the ``IdentityProviderConfig`` row with key ``ldap`` (superusers, settings page; audited by
pghistory, the bind password excluded): ``settings`` holds the non-secret values, ``claim_mapping`` the attribute
mapping (``[{"claim": <LDAP attribute>, "field": ...}]``) and ``secret`` the bind password (encrypted with
dojo_crypto_encrypt, write-only), bound to the server URI and bind DN by ``secret_binding``: a changed server or DN
needs the password again, so it is never sent to a server it was not entered for.

Transport (owner's decision): ``ldaps://`` or StartTLS, both with certificate verification (TLS_REQUIRE_CERT demand)
against the system trust store. Plain ``ldap://`` only when a superuser ticks Allow Plain LDAP and every address of
the host is private, checked when the page is saved and again at every connection, which is then made to the
address just checked (so a changed DNS answer cannot move it). Only the configured host and port are contacted:
referrals are never chased (OPT_REFERRALS 0, and referral results are dropped). Connect and operation timeouts apply.

Sign-in (only from the login page's form, never Django admin's login, only while Login Settings' password login is on, and never while the
request is over the login rate limit): an empty or blank password is refused before anything is sent (a simple bind with an
empty password is an unauthenticated bind). The service account binds, the user is searched with the configured
filter, the username escaped with ``ldap.filter.escape_filter_chars``, exactly one entry is required, and that entry's
DN binds with the password given. Every refusal of the credentials (no entry, several entries, wrong password) is
the same ``invalid_credentials``, so neither the form nor the ledger tells whether a directory entry exists.

Linking (the SSO core's rule, sso/pipeline.py): a returning user is found by the server's host and the entry's
identifier (``entryUUID``, ``objectGUID`` or the DN, as configured: ``LdapIdentity``) only. On a first sign-in, an
existing account is linked only by the directory's email attribute, only when exactly one account has that email
under ``normalize_email``, and only when that account is local: active, not superuser or staff, not a service user,
and never linked to any SSO identity. A username never links an existing account. With no account matching, one is
created only when Create Unknown User is on (off by default), with no role, group or permission and a username that
collides with no existing one. Every refusal raises ``LdapRefused``.

Nothing here imports python-ldap at module level: without it the provider is shown as not installed and refuses,
while the rest of the application, this backend included, keeps working.
"""
import contextlib
import hashlib
import ipaddress
import json
import logging
import re
import socket
import ssl
import uuid
from urllib.parse import urlsplit

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.pro.identity import providers

logger = logging.getLogger(__name__)

LDAP = "ldap"
BACKEND_PATH = "dojo.pro.identity.sso.ldap_auth.ProLDAPBackend"
CONNECT_TIMEOUT = 5  # seconds to open the connection (OPT_NETWORK_TIMEOUT)
OPERATION_TIMEOUT = 10  # seconds for each bind or search (OPT_TIMEOUT, and the search's own time limit)
USER_PLACEHOLDER = "%(user)s"
DEFAULT_FILTER = "(uid=%(user)s)"
DEFAULT_PORTS = {"ldap": 389, "ldaps": 636}
ID_ATTRIBUTES = (
    ("entryUUID", _("entryUUID (OpenLDAP, 389 Directory Server)")),
    ("objectGUID", _("objectGUID (Active Directory)")),
    ("dn", _("Distinguished Name")),
)
BOOLEAN_DEFAULTS = {"start_tls": False, "allow_plain_ldap": False, "always_update_user": True,
                    "create_unknown_user": False}
UPDATED_FIELDS = ("first_name", "last_name", "email")  # what Always Update User refreshes; never username or flags
FIELD_LENGTHS = {"first_name": 150, "last_name": 150, "email": 254}  # the columns' max_length
INVALID_CREDENTIALS = "invalid_credentials"
_ATTRIBUTE_NAME = re.compile(r"^(?:[A-Za-z][A-Za-z0-9-]{0,63}|\d+(?:\.\d+)+)$")


class LdapRefused(Exception):  # noqa: N818 -- the refusal of a sign-in, as SamlRefused is named

    """A refused LDAP sign-in. ``code`` is short and safe to store; the message is for the log only."""

    def __init__(self, code, reason=""):
        self.code = code
        super().__init__(reason or code)


class ConfigError(ValueError):

    """The saved or entered configuration cannot be used. The message is safe to show."""


# ---------------------------------------------------------------------------
# State and configuration
# ---------------------------------------------------------------------------

def _library():
    """python-ldap (the module ``ldap``, with ``ldap.filter``), imported on use; ImportError when not installed."""
    import ldap.filter  # noqa: PLC0415 -- optional dependency, loaded on use; binds ``ldap`` with its filter module

    return ldap


def missing_requirements():
    try:
        _library()
    except ImportError:
        return ["python-ldap"]
    return []


def available():
    return not missing_requirements()


def saved_row():
    return providers.saved_rows().get(LDAP)


def values(row=None):
    """The saved non-secret values (with their defaults); {} with no row."""
    row = saved_row() if row is None else row
    if not row:
        return {}
    return {**BOOLEAN_DEFAULTS, "id_attribute": "entryUUID", **providers.row_values(row)}


def secret_binding(saved):
    """SHA-256 of the server URI and the bind DN: a different value needs the bind password again."""
    bound = [LDAP, saved.get("server_uri") or "", saved.get("bind_dn") or ""]
    return hashlib.sha256(json.dumps(bound).encode()).hexdigest()


def has_bind_password(row=None):
    row = saved_row() if row is None else row
    return bool(row and row.get("secret") and row.get("secret_binding") == secret_binding(values(row)))


def bind_password(row=None):
    """The decrypted bind password, only while it is bound to the saved server URI and bind DN; else ""."""
    from dojo.utils import prepare_for_view  # noqa: PLC0415 -- lazy import, avoids circular dependency

    row = saved_row() if row is None else row
    if not has_bind_password(row):
        return ""
    return prepare_for_view(row["secret"]) or ""


def attribute_mapping(row=None):
    """``{LDAP attribute: DefectDojo field}`` of the saved mapping."""
    row = saved_row() if row is None else row
    return {m["claim"]: m["field"] for m in (row or {}).get("claim_mapping") or ()}


def configured(row):
    """Server URI, bind DN and its password, search base and filter, and at least one attribute mapping."""
    saved = values(row)
    return all(saved.get(name) for name in ("server_uri", "bind_dn", "user_search_base", "user_search_filter")) \
        and bool(row.get("claim_mapping")) and has_bind_password(row)


def clean_attribute_name(value):
    value = (value or "").strip()
    if not _ATTRIBUTE_NAME.match(value):
        raise ConfigError(_("Enter an LDAP attribute name (letters, digits and hyphens) or an OID."))
    return value


def clean_filter(value):
    """A search filter in parentheses, with balanced parentheses and the placeholder exactly once."""
    value = (value or "").strip()
    if value.count(USER_PLACEHOLDER) != 1:
        raise ConfigError(_("The filter must contain %(placeholder)s exactly once, e.g. (uid=%(placeholder)s).")
                          % {"placeholder": USER_PLACEHOLDER})
    depth = 0
    for character in value:
        depth += {"(": 1, ")": -1}.get(character, 0)
        if depth < 0:
            break
    if not value.startswith("(") or not value.endswith(")") or depth != 0:
        raise ConfigError(_("Enter the filter in parentheses, with balanced parentheses, e.g. (uid=%(placeholder)s).")
                          % {"placeholder": USER_PLACEHOLDER})
    return value


# ---------------------------------------------------------------------------
# Transport (owner's decision: LDAPS or StartTLS, plain LDAP only to a private host a superuser allowed)
# ---------------------------------------------------------------------------

def parse_uri(value):
    """``(scheme, host, port)`` of one ``ldap://`` or ``ldaps://`` server URI; ConfigError otherwise."""
    text = (value or "").strip()
    if not text or any(ch.isspace() for ch in text) or "," in text:
        raise ConfigError(_("Enter one server URI, such as ldaps://ldap.example.com:636."))
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as error:
        raise ConfigError(_("Enter a valid server URI, such as ldaps://ldap.example.com:636.")) from error
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS or not parts.hostname:
        raise ConfigError(_("Enter an ldaps:// or ldap:// URI with a host name."))
    if "@" in parts.netloc or parts.path not in {"", "/"} or parts.query or parts.fragment:
        raise ConfigError(_("Enter the server URI without credentials, a base DN, a query or a fragment."))
    return scheme, parts.hostname.lower().rstrip("."), port or DEFAULT_PORTS[scheme]


def normalized_uri(value):
    scheme, host, port = parse_uri(value)
    return f"{scheme}://{_netloc(host, port)}"


def _netloc(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _private(address):
    ip = ipaddress.ip_address(address)
    return ip.is_private and not (ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def resolve(host, port):
    """Every address the host resolves to (an IP literal is itself); ConfigError when it does not resolve."""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as error:
        raise ConfigError(_("The server's host name does not resolve.")) from error
    addresses = list(dict.fromkeys(info[4][0].split("%", 1)[0] for info in found))
    if not addresses:
        raise ConfigError(_("The server's host name does not resolve."))
    return addresses


def connection_plan(saved):
    """
    ``{"uri", "host", "start_tls", "tls"}``: where and how to connect, under the transport rule. Plain LDAP is
    planned to the private address just checked, never to the host name. Raises ConfigError.
    """
    scheme, host, port = parse_uri(saved.get("server_uri"))
    if scheme == "ldaps":
        return {"uri": f"ldaps://{_netloc(host, port)}", "host": host, "start_tls": False, "tls": True}
    if saved.get("start_tls"):
        return {"uri": f"ldap://{_netloc(host, port)}", "host": host, "start_tls": True, "tls": True}
    if not saved.get("allow_plain_ldap"):
        raise ConfigError(_("Use ldaps:// or tick Use StartTLS: the bind password and users' passwords would be sent "
                            "unencrypted."))
    addresses = resolve(host, port)
    if not all(_private(address) for address in addresses):
        raise ConfigError(_("Plain LDAP is allowed only to a server on a private network; this host resolves to a "
                            "public address."))
    return {"uri": f"ldap://{_netloc(addresses[0], port)}", "host": host, "start_tls": False, "tls": False}


def _ca_file():
    paths = ssl.get_default_verify_paths()
    return paths.cafile or paths.openssl_cafile


def connect(plan, lib):
    """
    A python-ldap connection to the plan's URI: LDAPv3, no referrals, the timeouts, certificate verification
    demanded, and StartTLS done when planned (python-ldap opens the socket on the first operation).
    """
    connection = lib.initialize(plan["uri"])
    connection.set_option(lib.OPT_PROTOCOL_VERSION, 3)
    connection.set_option(lib.OPT_REFERRALS, 0)
    connection.set_option(lib.OPT_NETWORK_TIMEOUT, CONNECT_TIMEOUT)
    connection.set_option(lib.OPT_TIMEOUT, OPERATION_TIMEOUT)
    connection.set_option(lib.OPT_X_TLS_REQUIRE_CERT, lib.OPT_X_TLS_DEMAND)
    if ca_file := _ca_file():
        connection.set_option(lib.OPT_X_TLS_CACERTFILE, ca_file)
    connection.set_option(lib.OPT_X_TLS_NEWCTX, 0)  # applies the TLS options above; must come last
    if plan["start_tls"]:
        connection.start_tls_s()
    return connection


def _close(connection):
    with contextlib.suppress(Exception):  # the connection is being dropped either way
        connection.unbind_s()


# ---------------------------------------------------------------------------
# The directory
# ---------------------------------------------------------------------------

def user_filter(template, username, lib):
    """The search filter with the username escaped (RFC 4515) before it is put in."""
    return template.replace(USER_PLACEHOLDER, lib.filter.escape_filter_chars(username))


def _text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip()
    return str(value or "").strip()


def entry_identifier(dn, attributes, id_attribute):
    """The entry's stable identifier: entryUUID / objectGUID (as a UUID) or the DN, lower-cased; "" when absent."""
    if id_attribute == "dn":
        return (dn or "").strip().lower()
    raw = next(iter(attributes.get(id_attribute) or []), b"")
    if id_attribute == "objectGUID" and isinstance(raw, bytes) and len(raw) == 16:
        return str(uuid.UUID(bytes_le=raw))
    return _text(raw).lower()


def mapped_fields(attributes, mapping):
    """``{field: value}`` from the entry's attributes; an email attribute with several distinct values is refused."""
    fields = {}
    for attribute, field in mapping.items():
        found = [_text(item) for item in (attributes.get(attribute) or []) if _text(item)]
        if not found:
            continue
        if field == "email" and len({item.casefold() for item in found}) > 1:
            raise LdapRefused(code="ambiguous_email", reason="the email attribute has more than one value")
        fields[field] = found[0]
    return fields


# Group Type: how a group entry names its members (RFC 4519 groupOfNames/groupOfUniqueNames: the user's DN; RFC 2307
# posixGroup: the username). The values are escaped (RFC 4515) before they are put in.
GROUP_FILTERS = {"groupOfNames": "(&(objectClass=groupOfNames)(member={dn}))",
                 "groupOfUniqueNames": "(&(objectClass=groupOfUniqueNames)(uniqueMember={dn}))",
                 "posixGroup": "(&(objectClass=posixGroup)(memberUid={user}))"}
GROUP_SEARCH_LIMIT = 500


def group_mapping_on(row):
    """Group mapping applies only with RBAC mode on, Enable Group Mapping ticked and a Group Search Base set."""
    from dojo.pro.rbac import mode  # noqa: PLC0415 -- lazy import, app registry

    return mode.enabled() and bool(row and row.get("group_mapping_enabled") and row.get("group_claim"))


def user_groups(connection, lib, row, dn, username):
    """
    The DNs and cn values of the groups under the Group Search Base that list the user (bound as the service
    account); None when the search fails, so a sync leaves every membership as it is.
    """
    template = GROUP_FILTERS.get(row.get("group_type") or "groupOfNames", GROUP_FILTERS["groupOfNames"])
    escape = lib.filter.escape_filter_chars
    try:
        connection.simple_bind_s(values(row)["bind_dn"], bind_password(row))
        results = connection.search_ext_s(row["group_claim"], lib.SCOPE_SUBTREE,
                                          template.format(dn=escape(dn), user=escape(username)), attrlist=["cn"],
                                          timeout=OPERATION_TIMEOUT, sizelimit=GROUP_SEARCH_LIMIT)
    except lib.LDAPError as error:
        logger.warning("LDAP group search failed (%s): memberships left as they are", type(error).__name__)
        return None
    names = set()
    for group_dn, attributes in results or []:
        if not group_dn:
            continue  # a referral
        names.add(group_dn.strip())
        names.update(_text(cn) for cn in (attributes or {}).get("cn") or [] if _text(cn))
    return names


def authenticate_entry(username, password, *, row=None):
    """
    ``{"dn", "identifier", "fields", "host"}`` of the directory entry the credentials prove; LdapRefused otherwise.
    Contacts the configured server only.
    """
    if not str(username or "").strip() or not str(password or "").strip():
        raise LdapRefused(code="empty_credentials", reason="an empty or blank username or password is never sent")
    row = saved_row() if row is None else row
    saved = values(row)
    try:
        plan = connection_plan(saved)
    except ConfigError as error:
        raise LdapRefused(code="transport", reason=str(error)) from error
    lib = _library()
    mapping = attribute_mapping(row)
    id_attribute = saved.get("id_attribute") or "entryUUID"
    wanted = sorted({*mapping, *([id_attribute] if id_attribute != "dn" else [])})
    connection = None
    try:
        connection = connect(plan, lib)
        try:
            connection.simple_bind_s(saved["bind_dn"], bind_password(row))
        except lib.INVALID_CREDENTIALS as error:
            raise LdapRefused(code="service_bind", reason="the bind DN or bind password was refused") from error
        try:
            results = connection.search_ext_s(saved["user_search_base"], lib.SCOPE_SUBTREE,
                                              user_filter(saved["user_search_filter"], username, lib),
                                              attrlist=wanted, timeout=OPERATION_TIMEOUT, sizelimit=2)
        except lib.SIZELIMIT_EXCEEDED as error:
            raise LdapRefused(code=INVALID_CREDENTIALS, reason="more than one entry matched") from error
        except lib.NO_SUCH_OBJECT as error:
            raise LdapRefused(code="search_base", reason="the user search base does not exist") from error
        entries = [(dn, attributes) for dn, attributes in results or [] if dn]  # referrals carry no DN
        if len(entries) != 1:
            raise LdapRefused(code=INVALID_CREDENTIALS, reason=f"{len(entries)} entries matched")
        dn, attributes = entries[0]
        try:
            connection.simple_bind_s(dn, password)
        except lib.INVALID_CREDENTIALS as error:
            raise LdapRefused(code=INVALID_CREDENTIALS, reason="the user's password was refused") from error
        groups = user_groups(connection, lib, row, dn, str(username)) if group_mapping_on(row) else None
    except lib.LDAPError as error:
        raise LdapRefused(code="server_unavailable", reason=type(error).__name__) from error
    finally:
        if connection is not None:
            _close(connection)
    identifier = entry_identifier(dn, attributes, id_attribute)
    if not identifier:
        raise LdapRefused(code="no_identifier", reason="the entry has no identifier attribute")
    return {"dn": dn, "identifier": identifier, "fields": mapped_fields(attributes, mapping), "host": plan["host"],
            "groups": groups}


def check_connection(row=None):
    """
    Test Connection (run by Celery only): the transport rule, connect and service bind, and the search base.
    ``[{check, status, message}]``; never the bind password.
    """
    from dojo.pro.identity.sso import validate  # noqa: PLC0415 -- lazy import

    run = validate.Run()
    row = saved_row() if row is None else row
    saved = values(row)
    try:
        plan = connection_plan(saved)
        lib = _library()
    except ConfigError as error:
        run.add(str(_("Transport")), validate.ERROR, str(error))
        return run.checks
    except ImportError:
        run.add(str(_("Libraries")), validate.ERROR, str(_("python-ldap is not installed in this image.")))
        return run.checks
    run.add(str(_("Transport")), validate.OK, str(_("StartTLS") if plan["start_tls"] else
                                                   _("LDAPS") if plan["tls"] else _("Plain LDAP to a private host")))
    connection = None
    try:
        connection = connect(plan, lib)
        connection.simple_bind_s(saved.get("bind_dn", ""), bind_password(row))
        run.add(str(_("Bind")), validate.OK, str(_("The bind DN signed in.")))
        connection.search_ext_s(saved.get("user_search_base", ""), lib.SCOPE_BASE, "(objectClass=*)",
                                attrlist=["1.1"], timeout=OPERATION_TIMEOUT, sizelimit=1)
        run.add(str(_("User Search Base")), validate.OK, str(_("The search base exists.")))
    except lib.INVALID_CREDENTIALS:
        run.add(str(_("Bind")), validate.ERROR, str(_("The bind DN or bind password was refused.")))
    except lib.NO_SUCH_OBJECT:
        run.add(str(_("User Search Base")), validate.ERROR, str(_("The search base does not exist.")))
    except lib.LDAPError as error:
        run.add(str(_("Connection")), validate.ERROR, str(_("The server could not be reached or refused the "
                                                            "connection (%(error)s).") % {"error": type(error).__name__}))
    finally:
        if connection is not None:
            _close(connection)
    return run.checks


# ---------------------------------------------------------------------------
# Linking (the SSO core's rule; see the module docstring)
# ---------------------------------------------------------------------------

def identity_key(host, identifier):
    return hashlib.sha256(json.dumps([LDAP, host, identifier]).encode()).hexdigest()


def _ever_sso_linked(user):
    from dojo.pro.identity.models import (  # noqa: PLC0415 -- lazy import, app registry
        LdapIdentity,
        SamlIdentity,
        SSOIdentityTombstone,
        SSOLinkedAccount,
    )

    return (user.social_auth.exists() or SSOLinkedAccount.objects.filter(user_id=user.pk).exists()
            or SSOIdentityTombstone.objects.filter(user_id=user.pk).exists()
            or SamlIdentity.objects.filter(user_id=user.pk).exists()
            or LdapIdentity.objects.filter(user_id=user.pk).exists())


def _link(user, entry, key):
    from dojo.pro.identity.models import LdapIdentity  # noqa: PLC0415 -- lazy import, app registry

    LdapIdentity.objects.create(user=user, identity_key=key, server=entry["host"][:255],
                                entry_id=entry["identifier"][:1024], dn=(entry["dn"] or "")[:1024],
                                last_login_at=timezone.now())


def _refresh(user, fields):
    """Always Update User: the mapped names and email, nothing else."""
    stored = {name: fields[name][:FIELD_LENGTHS[name]] for name in UPDATED_FIELDS if name in fields}
    changed = [name for name, value in stored.items() if getattr(user, name) != value]
    for name in changed:
        setattr(user, name, stored[name])
    if changed:
        user.save(update_fields=changed)


def resolve_user(entry, *, username, create_unknown_user, always_update_user):
    """``(user, is_new)`` for a proven directory entry, under the linking rules; LdapRefused otherwise."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.identity import service_users  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.identity.models import LdapIdentity, SSOIdentityTombstone  # noqa: PLC0415 -- lazy import
    from dojo.pro.identity.sso import pipeline  # noqa: PLC0415 -- lazy import, shares the SSO core's rules

    fields = entry["fields"]
    key = identity_key(entry["host"], entry["identifier"])
    if SSOIdentityTombstone.objects.filter(provider=LDAP, uid=key).exists():
        raise LdapRefused(code="identity_deleted", reason="the identity belonged to a deleted link")
    identity = LdapIdentity.objects.select_related("user").filter(identity_key=key).first()
    if identity is not None:
        user = identity.user
        if not user.is_active:
            raise LdapRefused(code="inactive", reason="the linked account is inactive")
        if service_users.is_service_user(user):
            raise LdapRefused(code="service_user", reason="a service user never signs in")
        LdapIdentity.objects.filter(pk=identity.pk).update(last_login_at=timezone.now(), dn=(entry["dn"] or "")[:1024])
        if always_update_user:
            _refresh(user, fields)
        return user, False
    matches = pipeline.accounts_with_email(fields.get("email", ""))
    if matches:
        if len(matches) > 1:
            raise LdapRefused(code="identity_in_use", reason="more than one account has the email")
        existing = Dojo_User.objects.get(pk=matches[0])
        if existing.is_superuser or existing.is_staff:
            raise LdapRefused(code="identity_in_use", reason="superuser and staff accounts are never linked automatically")
        if not existing.is_active:
            raise LdapRefused(code="identity_in_use", reason="the matching account is inactive")
        if service_users.is_service_user(existing):
            raise LdapRefused(code="service_user", reason="a service user is never linked")
        if _ever_sso_linked(existing):
            raise LdapRefused(code="identity_in_use", reason="the matching account has or had an SSO identity")
        _link(existing, entry, key)
        if always_update_user:
            _refresh(existing, fields)
        return existing, False
    if not create_unknown_user:
        raise LdapRefused(code="no_account", reason="no matching account and Create Unknown User is off")
    claimed = fields.get("username") or username
    new_username = pipeline.sanitize_username(claimed)
    if not new_username or pipeline.accounts_matching(new_username) or pipeline.accounts_matching(claimed):
        raise LdapRefused(code="identity_in_use", reason="no usable username for a new account")
    user = Dojo_User(username=new_username, email=(fields.get("email") or "")[:254],
                     first_name=(fields.get("first_name") or "")[:150], last_name=(fields.get("last_name") or "")[:150],
                     is_active=True, is_staff=False, is_superuser=False)
    user.set_unusable_password()
    user.save()
    _link(user, entry, key)
    logger.info("LDAP sign-in created user %s", user.pk)
    return user, True


# ---------------------------------------------------------------------------
# The authentication backend (listed in AUTHENTICATION_BACKENDS by the Pro: SSO block)
# ---------------------------------------------------------------------------

def password_login_on():
    from dojo.pro.governance import services as governance  # noqa: PLC0415 -- lazy import, import cycle

    return governance.effective_login_settings().classic_auth_enabled


class ProLDAPBackend(BaseBackend):

    """
    Signs a user in with their directory username and password, from the login page's form only (Django tries it
    after ModelBackend). It answers None, without contacting the directory, when LDAP is not enabled, when password
    login is off, for any request other than the login page's form (Django admin's login, api-token-auth and HTTP
    Basic call ``authenticate`` too), and while the request is over the login rate limit. Every attempt it makes is recorded in
    the ledger with backend ``ldap``. Importing it does not need python-ldap.
    """

    def authenticate(self, request, username=None, password=None, **kwargs):
        from dojo.pro.identity import ledger, sign_ins  # noqa: PLC0415 -- lazy import, import cycle

        if request is None or username is None or password is None:
            return None
        state = providers.get_provider(LDAP)
        if state is None or not state.enabled or sign_ins.password_route(request) != "login":
            return None  # the login page's form only: never Django admin, api-token-auth or HTTP Basic
        if not password_login_on():
            ledger.record_login_attempt(request, LDAP, "failure", error="password_login_off")
            return None
        if getattr(request, "limited", False):  # over the login rate limit while RATE_LIMITER_BLOCK is off
            ledger.record_login_attempt(request, LDAP, "failure", error="rate_limited")
            return None
        saved = values()
        entry = None
        try:
            entry = authenticate_entry(str(username), str(password))
            with transaction.atomic():
                user, is_new = resolve_user(entry, username=str(username),
                                            create_unknown_user=bool(saved.get("create_unknown_user")),
                                            always_update_user=bool(saved.get("always_update_user")))
                if group_mapping_on(saved_row()):
                    from dojo.pro.rbac import identity_sync  # noqa: PLC0415 -- lazy import, app registry

                    identity_sync.sync_groups(LDAP, user, entry.get("groups"))
        except LdapRefused as error:
            logger.info("LDAP sign-in refused (%s)", error.code)
            ledger.record_login_attempt(request, LDAP, "failure", error=error.code,
                                        details={"dn": entry["dn"]} if entry else None,
                                        diagnostic={"code": error.code})
            return None
        except Exception as error:  # an unusable configuration ends like a refused sign-in, never as a 500
            logger.warning("LDAP sign-in failed: %s", type(error).__name__)
            ledger.record_login_attempt(request, LDAP, "failure", error="unexpected",
                                        diagnostic={"exception": type(error).__name__})
            return None
        ledger.record_login_attempt(request, LDAP, "success", user=user, details={
            "dn": entry["dn"], "is_new": is_new, "attributes": entry["fields"]})
        return user

    def get_user(self, user_id):
        user_model = get_user_model()
        try:
            user = user_model._default_manager.get(pk=user_id)
        except user_model.DoesNotExist:
            return None
        return user if getattr(user, "is_active", True) else None
