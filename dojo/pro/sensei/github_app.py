"""
Sensei's GitHub App: the manifest flow, installation lookups and per-job installation tokens.

The JWT and the token request come from ``dojo.pro.github_app`` (shared with the downstream GitHub integrator). Every
request goes through ``egress.session(EgressPolicy.from_settings())`` (a GitHub Enterprise Server on a private host is
reached only when the egress allowlist #7 lists it) with ``trust_env`` off, a ``(10, 30)`` timeout, redirects never
followed and the response refused once it passes ``scm.MAX_RESPONSE_BYTES``; URLs are built from the App's API base
only. Failures raise ``GitHubAppError`` with a fixed code and message, never GitHub's text.

Celery tasks make these calls, except the two callback views GitHub sends the browser back to (the manifest
conversion and the installation lookup), which call GitHub while the user waits (owner decision D2.5).

Tokens (owner decisions D2.2 and D2.3, kept on 2026-11-15): each job mints its own installation token, limited to the
one repository it works on and to SENSEI_PERMISSIONS, and never caches it. An installation's repositories are never
listed (owner decision 2026-11-15): a repository is typed as owner/repo, and its access is checked by minting a token
for that one repository that can only read metadata (``verify_repository``), which is then dropped unused.
"""
from __future__ import annotations

import json
import logging
import re
from collections import UserList
from dataclasses import dataclass
from urllib.parse import quote, urlencode, urlsplit

import requests
from django.conf import settings
from django.urls import reverse
from django.utils.translation import gettext as _

from dojo.pro import github_app as app_auth
from dojo.pro.connectors import egress
from dojo.pro.sensei.scm import MAX_RESPONSE_BYTES
from dojo.utils_ssrf import SSRFError

logger = logging.getLogger(__name__)

TIMEOUT = (10, 30)
API_VERSION = "2022-11-28"
READ_CHUNK_BYTES = 64 * 1024
# Least privilege for the fix agent (D2.2): read and write code on a sensei/ branch and open the pull request
SENSEI_PERMISSIONS = {"contents": "write", "metadata": "read", "pull_requests": "write"}
# The access check of one repository (onboarding, the poll): GitHub mints it only when the installation can reach it
VERIFY_PERMISSIONS = {"metadata": "read"}
ACCOUNT_UNKNOWN = ("The GitHub App installation's account is not known, so no token is requested for its repositories. "
                   "Refresh the App's installations.")
PERMISSION_LABELS = {"contents": _("Contents"), "metadata": _("Metadata"), "pull_requests": _("Pull requests")}
NAME_MAX = 34  # GitHub's limit on an App's name
INSTALLATION_PAGES = 5
PAGE_SIZE = 100
DEFAULT_HOST = "https://github.com"
# Always used with fullmatch: "$" with match() also accepts a trailing newline
_ORG = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")
_CODE = re.compile(r"[A-Za-z0-9_-]{1,128}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,99}")


class GitHubAppError(Exception):
    def __init__(self, *, code: str, message):
        super().__init__(code)
        self.code = code
        self.message = str(message)


@dataclass(frozen=True)
class Host:

    """A GitHub: its web origin (where Apps are created and installed) and its REST API base."""

    web_origin: str
    api_base: str


def parse_host(raw: str) -> Host:
    """
    ``https://github.com`` (when blank) or a GitHub Enterprise Server origin: https, a host name and an optional port,
    nothing else (no credentials, path, query or fragment). Raises GitHubAppError("host_invalid").
    """
    invalid = GitHubAppError(code="host_invalid", message=_("The GitHub host must be an https origin such as "
                                               "https://github.example.com, with no path, query or credentials."))
    text = (raw or "").strip() or DEFAULT_HOST
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise invalid from None
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None
            or parts.path not in {"", "/"} or parts.query or parts.fragment or "@" in parts.netloc):
        raise invalid
    web_origin, api_base = app_auth.endpoints(parts.hostname, port)
    return Host(web_origin, api_base)


def check_host(host: Host, policy: egress.EgressPolicy | None = None) -> None:
    """The egress check of a host's API (no request is sent): a private host only when the allowlist lists it."""
    try:
        egress.check_url(host.api_base, policy or egress.EgressPolicy.from_settings())
    except (SSRFError, egress.EgressConfigError):
        raise GitHubAppError(code="host_refused", message=_("The GitHub host is not allowed: it must resolve to a public address, "
                                               "or be listed in the connector egress allowlist.")) from None


def valid_org(org: str) -> bool:
    return bool(_ORG.fullmatch(org or ""))


def split_full_name(full_name: str) -> tuple[str, str] | None:
    """
    (owner, repo) of a GitHub ``owner/repo``, or None: an account login, one slash, and a repository name of GitHub's
    characters (letters, digits, ``.``, ``-``, ``_``) with no ``..``. A URL, a path or surrounding space never pass.
    """
    owner, sep, name = (full_name or "").partition("/")
    if not sep or not _ORG.fullmatch(owner) or not _REPO.fullmatch(name) or ".." in name or name == ".":
        return None
    return owner, name


def site_url(path: str = "") -> str:
    return (getattr(settings, "SITE_URL", "") or "").rstrip("/") + path


def site_origin() -> str:
    parts = urlsplit(site_url())
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def callback_urls() -> dict:
    """The redirect (after creation) and setup (after installation) URLs, built from SITE_URL only."""
    return {"redirect_url": site_url(reverse("pro_sensei_github_app_created")),
            "setup_url": site_url(reverse("pro_sensei_github_app_installed"))}


def app_name() -> str:
    host = urlsplit(site_url()).hostname or "DefectDojo"
    return f"DefectDojo Sensei ({host})"[:NAME_MAX]


def build_manifest() -> dict:
    """The App's manifest: private, no webhook (D2.1, installations are looked up instead), least privilege (D2.2)."""
    urls = callback_urls()
    return {
        "name": app_name(),
        "url": site_url("/") or "https://github.com",
        "hook_attributes": {"url": site_url("/"), "active": False},
        "redirect_url": urls["redirect_url"],
        "callback_urls": [urls["setup_url"]],
        "setup_url": urls["setup_url"],
        "setup_on_update": True,
        "public": False,
        "request_oauth_on_install": False,
        "default_permissions": dict(SENSEI_PERMISSIONS),
        "default_events": [],
    }


def manifest_post_url(host: Host, org: str, state: str) -> str:
    path = f"/organizations/{quote(org, safe='')}/settings/apps/new" if org else "/settings/apps/new"
    return f"{host.web_origin}{path}?{urlencode({'state': state})}"


def install_url(registration) -> str:
    """The App's install page on its own GitHub, or "" when the App's page is not on that GitHub."""
    html_url = (registration.html_url or "").rstrip("/")
    if html_url.startswith(registration.web_base_url.rstrip("/") + "/"):
        return f"{html_url}/installations/new"
    if registration.slug and _SLUG.fullmatch(registration.slug):
        return f"{registration.web_base_url.rstrip('/')}/apps/{registration.slug}/installations/new"
    return ""


def settings_url(registration) -> str:
    """The App's settings page on GitHub (Pro: "Open App settings on GitHub")."""
    if not registration.slug or not _SLUG.fullmatch(registration.slug):
        return ""
    base = registration.web_base_url.rstrip("/")
    if registration.owner_type == "Organization" and valid_org(registration.owner_login):
        return f"{base}/organizations/{registration.owner_login}/settings/apps/{registration.slug}"
    return f"{base}/settings/apps/{registration.slug}"


def installation_url(installation) -> str:
    """Where the account's owner manages the installation's repositories and approves new permissions."""
    base = installation.registration.web_base_url.rstrip("/")
    if installation.account_type == "Organization" and valid_org(installation.account_login):
        return f"{base}/organizations/{installation.account_login}/settings/installations/{int(installation.installation_id)}"
    return f"{base}/settings/installations/{int(installation.installation_id)}"


def permission_text(permissions) -> str:
    return ", ".join(f"{PERMISSION_LABELS.get(name, name)} ({level})" for name, level in permissions.items())


# ----------------------------------------------------------------------------------------------- transport

def _error(status: int) -> GitHubAppError:
    if status == 401:
        return GitHubAppError(code="unauthorized", message=_("GitHub rejected the App's credentials."))
    if status == 403:
        return GitHubAppError(code="forbidden", message=_("GitHub refused the request, or the rate limit was reached."))
    if status in {404, 410}:
        return GitHubAppError(code="not_found", message=_("GitHub did not find it, or the App cannot see it."))
    if status == 422:
        return GitHubAppError(code="validation_failed", message=_("GitHub refused the request."))
    if status == 429:
        return GitHubAppError(code="rate_limited", message=_("GitHub is rate limiting requests. Try again later."))
    if 300 <= status < 400:
        return GitHubAppError(code="redirect", message=_("GitHub redirected the request. Check the GitHub host."))
    return GitHubAppError(code="http_error", message=_("GitHub returned an error (HTTP %(status)s).") % {"status": status})


class AppClient:

    """Requests to one GitHub's REST API. ``bearer`` is the App's JWT or an installation token, per request."""

    def __init__(self, api_base: str, *, session: requests.Session | None = None):
        self.api_base = api_base.rstrip("/")
        if session is None:
            try:
                session = egress.session(egress.EgressPolicy.from_settings())
            except egress.EgressConfigError:
                raise GitHubAppError(code="host_refused", message=_("The connector egress allowlist is not valid.")) from None
        self.session = session
        self.session.trust_env = False

    def __repr__(self):
        return f"<AppClient {self.api_base}>"

    def request(self, method: str, path: str, *, bearer: str | None = None, params=None, json_body=None):
        """(data, response) for ``path`` on the API base; ``bearer`` None sends no Authorization header."""
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION,
                   "User-Agent": "DefectDojo-Sensei"}
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        try:
            response = self.session.request(method, self.api_base + path, params=params, json=json_body,
                                            headers=headers, timeout=TIMEOUT, allow_redirects=False, stream=True)
        except SSRFError:
            raise GitHubAppError(code="host_refused", message=_("The GitHub host is not allowed: it must resolve to a public "
                                                   "address, or be listed in the connector egress allowlist.")) from None
        except requests.RequestException as exc:
            raise GitHubAppError(code="network", message=_("Could not reach GitHub: %(error)s") % {"error": type(exc).__name__}) \
                from None
        content = self._read_capped(response)
        if response.status_code >= 300:
            error = _error(response.status_code)
            # Kept for the caller to classify (a 422's reason), never shown or logged
            error.detail = content[:2000].decode("utf-8", "replace")
            raise error
        if not content:
            return None, response
        try:
            return json.loads(content), response
        except ValueError:
            raise GitHubAppError(code="invalid_response", message=_("GitHub returned an invalid response.")) from None

    @staticmethod
    def _read_capped(response) -> bytes:
        too_large = GitHubAppError(code="response_too_large", message=_("GitHub's response was too large."))
        try:
            try:
                declared = int(response.headers.get("Content-Length") or 0)
            except ValueError:
                declared = 0
            if declared > MAX_RESPONSE_BYTES:
                raise too_large
            chunks, size = [], 0
            for chunk in response.iter_content(chunk_size=READ_CHUNK_BYTES):
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    raise too_large
                chunks.append(chunk)
            return b"".join(chunks)
        except requests.RequestException as exc:
            raise GitHubAppError(code="network", message=_("Could not read GitHub's answer: %(error)s")
                                 % {"error": type(exc).__name__}) from None
        finally:
            response.close()


def _dict(data) -> dict:
    if not isinstance(data, dict):
        raise GitHubAppError(code="invalid_response", message=_("GitHub returned an invalid response."))
    return data


# ----------------------------------------------------------------------------------------------- calls

def convert_manifest(host: Host, code: str, *, session=None) -> dict:
    """
    ``POST /app-manifests/{code}/conversions`` (no authentication; the code is single-use and lasts an hour): the new
    App's id, slug, client id and secret, webhook secret, private key (``pem``), html_url and owner.
    """
    if not _CODE.fullmatch(code or ""):
        raise GitHubAppError(code="code_invalid", message=_("GitHub's code is not valid."))
    data, _r = AppClient(host.api_base, session=session).request("POST", f"/app-manifests/{code}/conversions")
    data = _dict(data)
    try:
        app_id = int(data.get("id"))
        app_auth.load_private_key(data.get("pem"))
    except (TypeError, ValueError):
        raise GitHubAppError(code="invalid_response", message=_("GitHub returned an invalid response.")) from None
    if app_id <= 0:
        raise GitHubAppError(code="invalid_response", message=_("GitHub returned an invalid response."))
    return data


def app_bearer(registration) -> str:
    """The App's JWT; ``iss`` is the client ID (GitHub's recommendation), or the App ID when there is none."""
    from dojo.utils import prepare_for_view  # noqa: PLC0415 -- lazy import, avoids circular dependency

    try:
        return app_auth.app_jwt(registration.client_id or str(registration.app_id),
                                prepare_for_view(registration.private_key))
    except app_auth.AppKeyError:
        raise GitHubAppError(code="key_invalid", message=_("The App's private key is not a valid RSA key.")) from None


def _client(registration, session=None) -> AppClient:
    return AppClient(registration.api_base_url, session=session)


def get_app(registration, *, session=None) -> dict:
    data, _r = _client(registration, session).request("GET", "/app", bearer=app_bearer(registration))
    return _dict(data)


def get_installation(registration, installation_id: int, *, session=None) -> dict | None:
    """The installation when it belongs to this App (checked with the App's JWT), None when GitHub does not know it."""
    try:
        data, _r = _client(registration, session).request("GET", f"/app/installations/{int(installation_id)}",
                                                          bearer=app_bearer(registration))
    except GitHubAppError as exc:
        if exc.code == "not_found":
            return None
        raise
    data = _dict(data)
    if str(data.get("id")) != str(int(installation_id)):
        raise GitHubAppError(code="invalid_response", message=_("GitHub returned an invalid response."))
    return data


class Listing(UserList):

    """Listed rows; ``complete`` is False when the listing stopped at its page cap with more pages possible."""

    complete = True


def list_installations(registration, *, session=None) -> Listing:
    """The App's installations; incomplete (``complete`` False) when the last page read was full at the cap."""
    client, bearer, rows, complete = _client(registration, session), app_bearer(registration), [], False
    for page in range(1, INSTALLATION_PAGES + 1):
        data, _r = client.request("GET", "/app/installations", bearer=bearer,
                                  params={"per_page": PAGE_SIZE, "page": page})
        if not isinstance(data, list):
            raise GitHubAppError(code="invalid_response", message=_("GitHub returned an invalid response."))
        rows.extend(item for item in data if isinstance(item, dict) and item.get("id"))
        if len(data) < PAGE_SIZE:
            complete = True
            break
    listed = Listing(rows)
    listed.complete = complete
    return listed


def delete_installation(installation, *, session=None) -> None:
    registration = installation.registration
    try:
        _client(registration, session).request("DELETE", f"/app/installations/{int(installation.installation_id)}",
                                               bearer=app_bearer(registration))
    except GitHubAppError as exc:
        if exc.code != "not_found":
            raise


def _mint(installation, *, repositories, permissions, session=None) -> str:
    registration = installation.registration
    try:
        path, body = app_auth.access_token_request(installation.installation_id, repositories=repositories,
                                                   permissions=permissions)
    except app_auth.UnscopedTokenError:
        raise GitHubAppError(code="unscoped", message=_("A GitHub App token is only requested for one repository.")) from None
    try:
        data, _r = _client(registration, session).request("POST", path, bearer=app_bearer(registration),
                                                          json_body=body)
    except GitHubAppError as exc:
        refusal = app_auth.permission_refusal(getattr(exc, "detail", "")) if exc.code == "validation_failed" else None
        if refusal == "permission":
            raise GitHubAppError(code="permission_missing", message=_(
                "The GitHub App installation does not grant every permission Sensei needs: %(permissions)s. "
                "Approve the App's requested permissions on GitHub.") % {
                "permissions": permission_text(permissions)}) from None
        if exc.code == "not_found" or refusal == "repository":
            raise GitHubAppError(code="installation_not_found", message=_(
                "GitHub did not find the App installation, or the repository is not one it can access.")) from None
        raise
    token = _dict(data).get("token")
    if not token or not isinstance(token, str):
        raise GitHubAppError(code="invalid_response", message=_("GitHub returned an invalid response."))
    return token


def _repository_name(installation, full_name: str) -> str:
    """
    The repository part of ``full_name``, once it is a valid owner/repo of the installation's own account. Fails
    closed: without the installation's account login nothing is requested (``account_unknown``); a malformed name is
    ``unscoped``. Both are local data, not GitHub's answer.
    """
    parts = split_full_name(full_name)
    if parts is None:
        raise GitHubAppError(code="unscoped", message=_("A GitHub App token is only requested for one repository."))
    if not installation.account_login:
        raise GitHubAppError(code="account_unknown", message=_(ACCOUNT_UNKNOWN))
    if parts[0].casefold() != installation.account_login.casefold():
        raise GitHubAppError(code="installation_not_found", message=_(
            "GitHub did not find the App installation, or the repository is not one it can access."))
    return parts[1]


def repository_token(installation, full_name: str, *, session=None) -> str:
    """One job's installation token: limited to ``full_name``'s repository and SENSEI_PERMISSIONS, never cached."""
    return _mint(installation, repositories=[_repository_name(installation, full_name)],
                 permissions=SENSEI_PERMISSIONS, session=session)


def verify_repository(installation, full_name: str, *, session=None) -> None:
    """
    Whether the installation can reach ``full_name``: GitHub mints a token for that one repository, able only to
    read metadata, or refuses (``installation_not_found`` for a 404 or a 422 naming the repository). The token is
    not used or kept.
    """
    _mint(installation, repositories=[_repository_name(installation, full_name)], permissions=VERIFY_PERMISSIONS,
          session=session)
