"""
GitHub App authentication shared by the Pro features that act as a GitHub App: the downstream GitHub ticketing
integrator (``connectors.integrators.github``) and Sensei (``sensei.github_app``). No HTTP here: each caller sends the
requests through its own egress-checked transport and maps these errors to its own.

- ``load_private_key(pem)``: the App's RSA private key, or AppKeyError.
- ``app_jwt(issuer, pem)``: the App's JWT (RS256, issued 60 s in the past for clock drift, valid 9 minutes; GitHub
  allows 10). GitHub recommends the client ID as ``iss``; the App ID is accepted too.
- ``access_token_request(installation_id, repositories=..., permissions=...)``: the path and body of
  ``POST /app/installations/{installation_id}/access_tokens``. Every token names its permissions explicitly, and every
  token that can do more than read metadata names its repositories (UnscopedTokenError otherwise), so no token can
  write to every repository of an installation.
- ``missing_permissions(granted, required)``, ``permission_refusal(detail)``: what an installation lacks, and which
  kind of 422 GitHub answered a token request with.
- ``endpoints(host, port)``: the web origin and REST base of github.com, a GHE.com tenant or a GitHub Enterprise
  Server host.
"""
from __future__ import annotations

import re
import time

APP_JWT_SECONDS = 9 * 60
# The only token that may cover every repository of an installation: it lists them (GET /installation/repositories)
LISTING_PERMISSIONS = {"metadata": "read"}
PERMISSION_LEVELS = {"read": 1, "write": 2, "admin": 3}
_GHE_COM = re.compile(r"^[a-z0-9-]+\.ghe\.com$")


class AppKeyError(ValueError):

    """The text is not an RSA private key in PEM format."""


class UnscopedTokenError(ValueError):

    """A token request without explicit permissions, or able to write without naming its repositories."""


def load_private_key(pem: str):
    from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415 -- only GitHub App callers need it
    from cryptography.hazmat.primitives.serialization import load_pem_private_key  # noqa: PLC0415

    try:
        key = load_pem_private_key(str(pem or "").strip().encode(), password=None)
    except (ValueError, TypeError):
        raise AppKeyError from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise AppKeyError
    return key


def app_jwt(issuer: str, pem: str, *, now: float | None = None) -> str:
    import jwt  # noqa: PLC0415 -- only GitHub App callers need it

    now = int(time.time() if now is None else now)
    payload = {"iat": now - 60, "exp": now + APP_JWT_SECONDS, "iss": str(issuer)}
    return jwt.encode(payload, load_private_key(pem), algorithm="RS256")


def access_token_request(installation_id, *, repositories=(), permissions) -> tuple[str, dict]:
    """The path and body of an installation token request. ValueError when the installation ID is not a number."""
    repositories = [str(name) for name in repositories or () if str(name)]
    permissions = dict(permissions or {})
    if not permissions:
        msg = "An installation token is always requested with explicit permissions."
        raise UnscopedTokenError(msg)
    if not repositories and permissions != LISTING_PERMISSIONS:
        msg = "An installation token that can do more than read metadata is always limited to named repositories."
        raise UnscopedTokenError(msg)
    body = {"repositories": repositories, "permissions": permissions} if repositories else {"permissions": permissions}
    return f"/app/installations/{int(installation_id)}/access_tokens", body


def missing_permissions(granted, required: dict) -> dict:
    """The ``required`` permissions that an installation's ``granted`` permissions lack, at the level needed."""
    granted = granted if isinstance(granted, dict) else {}
    return {name: level for name, level in required.items()
            if PERMISSION_LEVELS.get(str(granted.get(name) or ""), 0) < PERMISSION_LEVELS[level]}


def permission_refusal(detail) -> str | None:
    """
    For GitHub's 422 answer to a token request: "permission" when the installation lacks a permission asked for,
    "repository" when a named repository is not one it can access, None otherwise.
    """
    detail = str(detail or "").lower()
    if "permission" in detail:
        return "permission"
    if "repositor" in detail:
        return "repository"
    return None


def endpoints(host: str, port: int | None = None) -> tuple[str, str]:
    """(web origin, REST API base) of a GitHub host name; GitHub Enterprise Server serves its API under /api/v3."""
    host = (host or "").lower()
    netloc = host if port in {None, 443} else f"{host}:{port}"
    if host in {"github.com", "www.github.com"}:
        return "https://github.com", "https://api.github.com"
    if _GHE_COM.match(host):
        return f"https://{host}", f"https://api.{host}"
    return f"https://{netloc}", f"https://{netloc}/api/v3"
