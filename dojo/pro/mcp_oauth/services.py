"""
Business logic of the MCP OAuth authorization server: client registration, consent, revocation.

The OAuth protocol itself (codes, PKCE, token issuance, rotation, hashing at rest) is django-oauth-toolkit's; see
validators.py for what Pro adds to it.
"""
import logging
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

import pghistory
from django.db import connection, transaction
from django.db.models import Count, Exists, OuterRef, Q
from django.utils import timezone
from oauth2_provider.models import AccessToken, Application, Grant, RefreshToken

from dojo.pro.mcp_oauth.constants import (
    DCR_LOCK_KEY,
    DCR_MAX_PENDING,
    DCR_MAX_REDIRECT_URIS,
    DCR_MAX_URI_LENGTH,
    LOOPBACK_HOSTS,
    MCP_SCOPE,
    PURGE_BATCH,
    UNUSED_CLIENT_TTL,
)
from dojo.pro.mcp_oauth.models import McpAuthorization, McpClient

logger = logging.getLogger(__name__)


class RegistrationError(ValueError):

    """A client registration that cannot be accepted; ``code`` is the RFC 7591 error code."""

    def __init__(self, code, description):
        super().__init__(description)
        self.code = code
        self.description = description


class RegistrationLimitError(RegistrationError):

    """Too many self-registered clients nobody has authorized yet: try again later (HTTP 429)."""

    def __init__(self):
        super().__init__("temporarily_unavailable", "Too many unused client registrations; try again later.")


# --------------------------------------------------------------------------------------------------
# Redirect URIs
# --------------------------------------------------------------------------------------------------

def redirect_uri_problem(uri: str) -> str | None:
    """
    Why ``uri`` cannot be a redirect URI, or None. Only https, or http on a loopback address (RFC 8252 section 7.3:
    any port is accepted there at authorization time), with no fragment and no userinfo.
    """
    if not isinstance(uri, str) or not uri or len(uri) > DCR_MAX_URI_LENGTH:
        return f"redirect URIs must be non-empty strings of at most {DCR_MAX_URI_LENGTH} characters"
    if any(ch.isspace() for ch in uri) or "#" in uri:
        return "redirect URIs must not contain whitespace or a fragment"
    try:
        parts = urlsplit(uri)
        hostname = parts.hostname
        parts.port  # noqa: B018 -- raises ValueError on a malformed port
    except ValueError:
        return "redirect URIs must be absolute URLs"
    if not hostname:
        return "redirect URIs must be absolute URLs"
    if parts.username is not None or parts.password is not None:
        return "redirect URIs must not contain credentials"
    if parts.scheme == "https":
        return None
    if parts.scheme == "http" and hostname in LOOPBACK_HOSTS:
        return None
    return "redirect URIs must use https, or http on a loopback address (127.0.0.1, [::1] or localhost)"


def is_loopback(uri: str) -> bool:
    try:
        parts = urlsplit(uri)
    except ValueError:
        return False
    return parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS


def redirect_host(uri: str) -> str:
    try:
        parts = urlsplit(uri)
    except ValueError:
        return ""
    return parts.netloc


def clean_redirect_uris(uris) -> list[str]:
    if not isinstance(uris, list) or not uris:
        msg = "redirect_uris must be a non-empty array"
        raise RegistrationError("invalid_redirect_uri", msg)  # noqa: EM101 -- an RFC 7591 error code
    if len(uris) > DCR_MAX_REDIRECT_URIS:
        msg = f"at most {DCR_MAX_REDIRECT_URIS} redirect URIs"
        raise RegistrationError("invalid_redirect_uri", msg)  # noqa: EM101 -- an RFC 7591 error code
    for uri in uris:
        if problem := redirect_uri_problem(uri):
            raise RegistrationError("invalid_redirect_uri", problem)  # noqa: EM101 -- an RFC 7591 error code
    return list(dict.fromkeys(uris))


# --------------------------------------------------------------------------------------------------
# Clients
# --------------------------------------------------------------------------------------------------

@contextmanager
def clients_locked():
    """
    One transaction holding the DCR_LOCK_KEY advisory lock, taken before any other statement. Registration, the
    unused-client purge and consent run under it, so a client cannot be purged between its consent and its code,
    and concurrent registrations cannot pass the pending-client cap together. The lock is released at commit.
    """
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [DCR_LOCK_KEY])
        yield


@dataclass
class RegisteredClient:
    client: McpClient
    client_secret: str | None  # shown once, never stored in clear


def register_client(*, name: str, redirect_uris: list[str], confidential: bool, self_registered: bool,
                    registered_by=None) -> RegisteredClient:
    """
    Create the django-oauth-toolkit Application (secret hashed at rest) and its McpClient row.

    A self-registered client is only created while fewer than DCR_MAX_PENDING are pending: the purge, the count and
    the insert run under clients_locked(). Raises RegistrationLimitError at the cap.
    """
    redirect_uris = clean_redirect_uris(redirect_uris)
    secret = Application._meta.get_field("client_secret").default() if confidential else ""
    with clients_locked() if self_registered else transaction.atomic():
        if self_registered:
            purge_unused_clients()
            if pending_client_count() >= DCR_MAX_PENDING:
                raise RegistrationLimitError
        application = Application.objects.create(
            name=name,
            redirect_uris=" ".join(redirect_uris),
            client_type=Application.CLIENT_CONFIDENTIAL if confidential else Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            client_secret=secret,
            hash_client_secret=True,
            skip_authorization=False,
            registration_source=(Application.RegistrationSource.DCR if self_registered
                                 else Application.RegistrationSource.MANUAL),
        )
        client = McpClient.objects.create(
            application=application, client_id=application.client_id, name=name,
            redirect_uris=application.redirect_uris, self_registered=self_registered, confidential=confidential,
            registered_by=registered_by,
        )
    logger.info("MCP OAuth client %s registered (%s)", application.client_id,
                "self-registered" if self_registered else "pre-registered")
    return RegisteredClient(client=client, client_secret=secret or None)


def unused_clients(now=None):
    """
    Self-registered clients nobody authorized within UNUSED_CLIENT_TTL and that never held anything: a client with
    any consent, authorization code, access token or refresh token row, live or not, is never "unused".
    """
    now = now or timezone.now()
    application = OuterRef("application_id")
    return (McpClient.objects
            .filter(self_registered=True, first_authorized_at__isnull=True, created_at__lte=now - UNUSED_CLIENT_TTL)
            .exclude(Exists(McpAuthorization.objects.filter(client=OuterRef("pk"))))
            .exclude(Exists(Grant.objects.filter(application_id=application)))
            .exclude(Exists(AccessToken.objects.filter(application_id=application)))
            .exclude(Exists(RefreshToken.objects.filter(application_id=application))))


def client_is_usable(application) -> bool:
    """An Application registered for MCP (it has an McpClient row) that has not expired unused."""
    client = getattr(application, "pro_mcp_client", None) if application is not None else None
    if client is None:
        return False
    return not (client.self_registered and client.first_authorized_at is None
                and client.created_at <= timezone.now() - UNUSED_CLIENT_TTL)


def purge_unused_clients() -> int:
    """
    Delete up to PURGE_BATCH unused clients (their Applications cascade). Used at registration and by the daily task;
    the select and the delete run under clients_locked(), so no consent can authorize a client being deleted.
    """
    with clients_locked():
        ids = list(unused_clients().values_list("application_id", flat=True)[:PURGE_BATCH])
        if not ids:
            return 0
        with pghistory.context(mcp_client_expired=True):
            Application.objects.filter(pk__in=ids).delete()
    logger.info("Removed %d unused self-registered MCP OAuth clients", len(ids))
    return len(ids)


def pending_client_count() -> int:
    return McpClient.objects.filter(self_registered=True, first_authorized_at__isnull=True).count()


def delete_client(client: McpClient, actor) -> None:
    """Remove a client: its tokens, codes and consents go with its Application."""
    with transaction.atomic(), pghistory.context(mcp_client_deleted_by=actor.username):
        McpAuthorization.objects.filter(client=client, revoked_at__isnull=True).update(
            revoked_at=timezone.now(), revoked_reason="admin", revoked_by=actor)
        client.application.delete()
    logger.info("MCP OAuth client %s deleted by %s", client.client_id, actor.pk)


# --------------------------------------------------------------------------------------------------
# Consent
# --------------------------------------------------------------------------------------------------

def record_consent(user, application, scope: str = MCP_SCOPE) -> McpAuthorization:
    """The user approved the client on the consent page: one live authorization per (user, client)."""
    client = McpClient.objects.select_for_update().get(application=application)
    now = timezone.now()
    if client.first_authorized_at is None:
        client.first_authorized_at = now
        client.save(update_fields=["first_authorized_at"])
    authorization = McpAuthorization.objects.filter(user=user, client=client, revoked_at__isnull=True).first()
    if authorization is None:
        authorization = McpAuthorization.objects.create(user=user, client=client, scope=scope, granted_at=now)
    else:
        authorization.scope = scope
        authorization.granted_at = now
        authorization.save(update_fields=["scope", "granted_at"])
    return authorization


# --------------------------------------------------------------------------------------------------
# Revocation
# --------------------------------------------------------------------------------------------------

def _revoke_tokens(token_filter: Q) -> None:
    """Revoke refresh tokens, delete access tokens and pending codes matching ``token_filter``."""
    now = timezone.now()
    RefreshToken.objects.filter(token_filter, revoked__isnull=True).update(revoked=now, access_token=None)
    AccessToken.objects.filter(token_filter).delete()
    Grant.objects.filter(token_filter).delete()


def revoke_authorization(authorization: McpAuthorization, *, reason: str, actor=None) -> None:
    """End one consent and every token the client holds for that user."""
    application_id = authorization.client.application_id
    with transaction.atomic(), pghistory.context(mcp_revoked_reason=reason,
                                                 mcp_revoked_by=actor.username if actor else None):
        _revoke_tokens(Q(user_id=authorization.user_id, application_id=application_id))
        McpAuthorization.objects.filter(pk=authorization.pk, revoked_at__isnull=True).update(
            revoked_at=timezone.now(), revoked_reason=reason, revoked_by=actor)
    logger.info("MCP OAuth authorization %s revoked (%s)", authorization.pk, reason)


def revoke_user_tokens(user_id: int, *, reason: str) -> None:
    """Every MCP OAuth token and consent of the user ends (password change, MFA reset, deactivation)."""
    # Most password changes concern users without MCP OAuth state: no context is entered and nothing is written
    if not (McpAuthorization.objects.filter(user_id=user_id, revoked_at__isnull=True).exists()
            or AccessToken.objects.filter(user_id=user_id).exists()
            or RefreshToken.objects.filter(user_id=user_id, revoked__isnull=True).exists()
            or Grant.objects.filter(user_id=user_id).exists()):
        return
    with transaction.atomic(), pghistory.context(mcp_revoked_reason=reason):
        _revoke_tokens(Q(user_id=user_id))
        McpAuthorization.objects.filter(user_id=user_id, revoked_at__isnull=True).update(
            revoked_at=timezone.now(), revoked_reason=reason)
    logger.info("MCP OAuth tokens of user %s revoked (%s)", user_id, reason)


# --------------------------------------------------------------------------------------------------
# Listings
# --------------------------------------------------------------------------------------------------

def live_authorizations(user=None):
    """Live consents, newest first, each with whether a live access or refresh token remains."""
    now = timezone.now()
    live_access = AccessToken.objects.filter(user_id=OuterRef("user_id"), application_id=OuterRef("client__application_id"),
                                             expires__gt=now)
    live_refresh = RefreshToken.objects.filter(user_id=OuterRef("user_id"),
                                               application_id=OuterRef("client__application_id"),
                                               revoked__isnull=True)
    rows = (McpAuthorization.objects.filter(revoked_at__isnull=True)
            .select_related("user", "client")
            .annotate(has_live_token=Exists(live_access) | Exists(live_refresh))
            .order_by("-granted_at", "-id"))
    if user is not None:
        rows = rows.filter(user=user)
    return rows


def clients_with_counts():
    return (McpClient.objects.select_related("registered_by")
            .annotate(live_authorizations=Count("authorizations", filter=Q(authorizations__revoked_at__isnull=True)))
            .order_by("-created_at", "-id"))
