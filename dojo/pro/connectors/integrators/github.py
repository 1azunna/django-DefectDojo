"""
GitHub Issues + Projects (ProjectsV2) client of the downstream GitHub integrator. Celery tasks only.

The connector's Location is the user or organization URL (``https://github.com/<login>``; GitHub Enterprise Server
``https://<host>/<login>``, a private host only when the egress allowlist #7 lists it). Its REST base is
``https://api.github.com`` (GHES: ``https://<host>/api/v3``) and its GraphQL endpoint comes from the same mapping
the upstream GitHub connectors use (``fetchers.github.github_graphql_url``).

Every request goes through ``egress.session(EgressPolicy.from_settings())`` with ``trust_env`` off, a
``(10, 30)`` timeout and redirects never followed; the token is sent only to the REST base's origin (an absolute URL,
such as a ``Link: next`` page, on any other origin is refused before it is requested); responses over
``scm.MAX_RESPONSE_BYTES`` are refused.
"""
from __future__ import annotations

import json as json_module
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

import requests
from django.utils.translation import gettext as _

from dojo.pro.connectors import egress
from dojo.pro.connectors.fetchers.base import FetchError, require_same_origin
from dojo.pro.connectors.fetchers.github import github_graphql_url
from dojo.pro.connectors.integrators.base import (
    MappingInvalidError,
    MutationSpacer,
    RetryLater,
    StaleVendorIdsError,
    VendorError,
    redacted,
)
from dojo.pro.sensei.scm import MAX_RESPONSE_BYTES
from dojo.utils_ssrf import SSRFError

logger = logging.getLogger(__name__)

TIMEOUT = (10, 30)
APP_JWT_SECONDS = 9 * 60
INSTALLATION_TOKEN_REUSE_SECONDS = 50 * 60
READ_CHUNK_BYTES = 64 * 1024
API_VERSION = "2022-11-28"
LIST_PAGES = 3
# GitHub's limits: an issue title of 256 characters, a body of 65,536
TITLE_MAX = 256
BODY_MAX = 65536
# The only permissions a GitHub App installation token asks for (POST /app/installations/{id}/access_tokens): ticketing
# writes issues and their comments, reads repository metadata and adds items to an organization's Projects. GitHub has no
# installation permission for projects owned by a user account, so an App cannot ticket into one.
TICKETING_PERMISSIONS = {"issues": "write", "metadata": "read", "organization_projects": "write"}
PERMISSION_LABELS = {"issues": _("Issues"), "metadata": _("Metadata"), "organization_projects": _("Organization projects")}
_PERMISSION_LEVELS = {"read": 1, "write": 2, "admin": 3}
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_GHE_COM = re.compile(r"^[a-z0-9-]+\.ghe\.com$")

RESOLVE_QUERY = """
query($login: String!, $number: Int!, $repo: String!) {
  repositoryOwner(login: $login) {
    ... on ProjectV2Owner {
      projectV2(number: $number) {
        id
        fields(first: 50) {
          nodes {
            ... on ProjectV2SingleSelectField { id name options { id name } }
          }
        }
      }
    }
  }
  repository(owner: $login, name: $repo) { id hasIssuesEnabled }
}
"""
ADD_ITEM_MUTATION = """
mutation($project: ID!, $content: ID!) {
  addProjectV2ItemById(input: {projectId: $project, contentId: $content}) { item { id } }
}
"""
SET_OPTION_MUTATION = """
mutation($project: ID!, $item: ID!, $field: ID!, $option: String!) {
  updateProjectV2ItemFieldValue(input: {projectId: $project, itemId: $item, fieldId: $field,
                                        value: {singleSelectOptionId: $option}}) { projectV2Item { id } }
}
"""


@dataclass(frozen=True)
class Location:

    """The parsed connector Location: the owner login and the API endpoints of its GitHub."""

    login: str
    api_base: str
    graphql_url: str
    web_origin: str


def parse_location(location: str) -> Location:
    """Raise VendorError("location_invalid") unless ``location`` is https://<host>/<login>, nothing more."""
    invalid = VendorError(code="location_invalid", message=_(
        "The Location must be your GitHub user or organization URL, such as https://github.com/your-organization."))
    try:
        parts = urlsplit((location or "").strip())
        port = parts.port
    except ValueError:
        raise invalid from None
    host = (parts.hostname or "").lower()
    segments = [s for s in parts.path.split("/") if s]
    if (parts.scheme != "https" or not host or parts.username is not None or parts.password is not None
            or parts.query or parts.fragment or len(segments) != 1 or not _LOGIN.match(segments[0])):
        raise invalid
    netloc = host if port in {None, 443} else f"{host}:{port}"
    if host in {"github.com", "www.github.com"}:
        api_base, web_origin = "https://api.github.com", "https://github.com"
    elif _GHE_COM.match(host):
        api_base, web_origin = f"https://api.{host}", f"https://{host}"
    else:
        api_base, web_origin = f"https://{netloc}/api/v3", f"https://{netloc}"
    try:
        graphql_url = github_graphql_url(api_base)
    except FetchError:
        raise invalid from None
    return Location(segments[0], api_base, graphql_url, web_origin)


def check_location(location: str, policy: egress.EgressPolicy | None = None) -> Location:
    """The save-time check (no request is sent): the URL shape, and the egress policy for the API host."""
    parsed = parse_location(location)
    try:
        egress.check_url(parsed.api_base, policy or egress.EgressPolicy.from_settings())
    except (SSRFError, egress.EgressConfigError) as exc:
        raise VendorError(code="egress_refused", message=_("The Location is not allowed: %(reason)s") % {"reason": exc}) from exc
    return parsed


def _created_at(issue: dict):
    try:
        return datetime.strptime(str(issue.get("created_at") or ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _is_marked(issue, marker: str, creator: str, not_before) -> bool:
    if not isinstance(issue, dict) or issue.get("pull_request") or marker not in str(issue.get("body") or ""):
        return False
    author = str((issue.get("user") or {}).get("login") or "")
    created = _created_at(issue)
    return author.casefold() == creator.casefold() and created is not None and created >= not_before


@dataclass(frozen=True)
class AppCredential:

    """A GitHub App installation: the App ID, the installation ID and the App's private key (PEM)."""

    app_id: str
    installation_id: str
    private_key: str = field(repr=False)


def load_app_private_key(pem: str):
    """The App's RSA private key, or VendorError("app_key_invalid"). Used by the form too (no request is sent)."""
    from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415 -- only GitHub App connectors need it
    from cryptography.hazmat.primitives.serialization import load_pem_private_key  # noqa: PLC0415

    invalid = VendorError(code="app_key_invalid", message=_(
        "The private key must be the GitHub App's RSA private key in PEM format, as GitHub downloads it."),
        error_type="dojo")
    try:
        key = load_pem_private_key(str(pem or "").strip().encode(), password=None)
    except (ValueError, TypeError):
        raise invalid from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise invalid
    return key


def permission_text(permissions) -> str:
    """The labels and levels, e.g. Issues (write), of ``permissions`` in TICKETING_PERMISSIONS order."""
    return ", ".join(f"{PERMISSION_LABELS[name]} ({permissions[name]})" for name in TICKETING_PERMISSIONS
                     if name in permissions)


def missing_permissions(granted) -> dict:
    """The TICKETING_PERMISSIONS that an installation's ``permissions`` do not grant at the level ticketing needs."""
    granted = granted if isinstance(granted, dict) else {}
    return {name: level for name, level in TICKETING_PERMISSIONS.items()
            if _PERMISSION_LEVELS.get(str(granted.get(name) or ""), 0) < _PERMISSION_LEVELS[level]}


def app_jwt(credential: AppCredential, *, now: float | None = None) -> str:
    """The App's JWT: RS256, issued 60 s in the past (clock drift), valid 9 minutes (GitHub allows 10)."""
    import jwt  # noqa: PLC0415 -- only GitHub App connectors need it

    now = int(time.time() if now is None else now)
    payload = {"iat": now - 60, "exp": now + APP_JWT_SECONDS, "iss": str(credential.app_id)}
    return jwt.encode(payload, load_app_private_key(credential.private_key), algorithm="RS256")


class GitHubIssuesClient:

    """
    One client per push. With a token (``token``) every request carries it. With a GitHub App (``app``) the
    client mints the App's JWT, exchanges it for an installation token limited to ``repository`` and to
    TICKETING_PERMISSIONS and sends that (no repository, no token); the JWT itself is sent only to ``/app``
    endpoints of the connector's API origin.
    """

    def __init__(self, *, location: str, token: str | None = None, app: AppCredential | None = None,
                 repository: str = "", session: requests.Session | None = None):
        if (token is None) == (app is None):
            msg = "Pass a token or an App credential."
            raise ValueError(msg)
        self.location = parse_location(location)
        self._token = token
        self._app = app
        self._repository = repository
        self._token_expires = None
        if session is None:
            try:
                session = egress.session(egress.EgressPolicy.from_settings())
            except egress.EgressConfigError as exc:
                raise VendorError(code="egress_refused", message=str(exc), error_type="dojo") from exc
        self.session = session
        self.session.trust_env = False
        self.spacer = MutationSpacer()

    def __repr__(self):
        return f"<GitHubIssuesClient {self.location.login}>"

    # ------------------------------------------------------------------------------------------- transport

    def _headers(self, *, as_app=False) -> dict:
        bearer = app_jwt(self._app) if as_app else self._access_token()
        return {"Authorization": f"Bearer {bearer}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION, "User-Agent": "DefectDojo"}

    def _access_token(self) -> str:
        if self._app is None:
            return self._token
        if self._token is None or time.time() >= self._token_expires:
            self._mint_installation_token()
        return self._token

    def _mint_installation_token(self) -> None:
        if not self._repository:
            # An installation-wide token would reach every repository the App is installed on
            raise VendorError(code="app_unscoped", message=_(
                "A GitHub App token is only requested for a mapping's repository."), error_type="dojo")
        body = {"repositories": [self._repository], "permissions": TICKETING_PERMISSIONS}
        not_found = _("GitHub did not find the App installation, or the repository is not one it can access.")
        try:
            data, _r = self.request("POST", f"/app/installations/{int(self._app.installation_id)}/access_tokens",
                                    json=body, as_app=True)
        except StaleVendorIdsError as exc:
            raise VendorError(code="installation_not_found", message=not_found, original=exc.original) from None
        except VendorError as exc:
            # GitHub answers 422 for a permission the installation lacks, and for a repository it cannot access
            detail = str(exc.original).lower()
            if exc.code == "validation_failed" and "permission" in detail:
                raise VendorError(code="app_permission_missing", message=_(
                    "The GitHub App installation does not grant every permission ticketing needs: %(permissions)s. "
                    "Test Connection lists the missing ones.") % {"permissions": permission_text(TICKETING_PERMISSIONS)},
                    original=exc.original) from None
            if exc.code == "validation_failed" and "repositor" in detail:
                raise VendorError(code="installation_not_found", message=not_found, original=exc.original) from None
            raise
        except ValueError:
            raise VendorError(code="installation_not_found", message=_("The Installation ID must be a number."),
                              error_type="dojo") from None
        token = (data or {}).get("token") if isinstance(data, dict) else None
        if not token:
            raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response."))
        self._token = str(token)
        # GitHub's tokens last an hour; a push that outlives most of it mints a fresh one
        self._token_expires = time.time() + INSTALLATION_TOKEN_REUSE_SECONDS

    def request(self, method: str, path_or_url: str, *, params=None, json=None, mutation=False, as_app=False):
        if path_or_url.startswith(("http://", "https://")):
            try:
                require_same_origin(path_or_url, self.location.api_base)
            except FetchError as exc:
                raise VendorError(code="cross_origin", message=str(exc)) from exc
            url = path_or_url
        else:
            url = f"{self.location.api_base}/{path_or_url.lstrip('/')}"
        if mutation:
            self.spacer.wait()
        try:
            response = self.session.request(method, url, params=params, json=json, headers=self._headers(as_app=as_app),
                                            timeout=TIMEOUT, allow_redirects=False, stream=True)
        except SSRFError as exc:
            raise VendorError(code="egress_refused", message=_("The Location is not allowed: %(reason)s") % {"reason": exc}) \
                from exc
        except requests.RequestException as exc:
            raise RetryLater(code="network", message=_("Could not reach GitHub: %(error)s") % {"error": type(exc).__name__}) \
                from exc
        content = self._read_capped(response)
        self._raise_for_status(response, content)
        if not content:
            return None, response
        try:
            return json_module.loads(content), response
        except ValueError as exc:
            raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response.")) from exc

    @staticmethod
    def _read_capped(response) -> bytes:
        """The body, read in chunks and refused (the response closed) as soon as it passes MAX_RESPONSE_BYTES."""
        too_large = VendorError(code="response_too_large", message=_("GitHub's response was too large."))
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
            raise RetryLater(code="network", message=_("Could not read GitHub's answer: %(error)s")
                             % {"error": type(exc).__name__}) from exc
        finally:
            response.close()

    @staticmethod
    def _raise_for_status(response, content: bytes) -> None:
        status = response.status_code
        if status < 300:
            return
        original = redacted(content[:2000].decode("utf-8", "replace"))
        headers = response.headers
        if 300 <= status < 400:
            raise VendorError(code="redirect", message=_("GitHub redirected the request. Check the Location."), original=original)
        if status == 401:
            raise VendorError(code="unauthorized", message=_("GitHub rejected the token or the App's credentials."), original=original)
        if status in {403, 429}:
            retry_after = headers.get("Retry-After")
            remaining = headers.get("X-RateLimit-Remaining")
            if retry_after and retry_after.strip().isdigit():
                raise RetryLater(code="rate_limited", message=_("GitHub's rate limit was reached."), countdown=int(retry_after))
            if remaining is not None and remaining.strip() == "0":
                reset = headers.get("X-RateLimit-Reset", "")
                countdown = int(reset) - int(time.time()) + 1 if reset.strip().isdigit() else 60
                raise RetryLater(code="rate_limited", message=_("GitHub's rate limit was reached."), countdown=max(1, countdown))
            if status == 429 or b"rate limit" in content.lower():
                raise RetryLater(code="rate_limited", message=_("GitHub's secondary rate limit was reached."))
            if headers.get("X-GitHub-SSO"):
                raise VendorError(code="sso_required", message=_("The token must be authorized for the organization's SAML "
                                                    "single sign-on."), original=original)
            raise VendorError(code="forbidden", message=_("The token is not allowed to do this. It needs the repo and project "
                                             "scopes."), original=original)
        if status in {404, 410}:
            raise StaleVendorIdsError(_("GitHub did not find the repository or issue, or the token cannot see it."),
                                 original=original)
        if status == 422:
            raise VendorError(code="validation_failed", message=_("GitHub refused the change."), original=original)
        if status >= 500:
            raise RetryLater(code="vendor_unavailable", message=_("GitHub is unavailable (HTTP %(status)s).") % {"status": status})
        raise VendorError(code="http_error", message=_("GitHub answered HTTP %(status)s.") % {"status": status}, original=original)

    def graphql(self, query: str, variables: dict, *, mutation=False) -> dict:
        data, _response = self.request("POST", self.location.graphql_url, json={"query": query, "variables": variables},
                                       mutation=mutation)
        if not isinstance(data, dict):
            raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response."))
        errors = data.get("errors") or []
        if errors:
            types = {str(e.get("type", "")).upper() for e in errors if isinstance(e, dict)}
            original = redacted(errors)
            if "RATE_LIMITED" in types:
                raise RetryLater(code="rate_limited", message=_("GitHub's GraphQL rate limit was reached."))
            if "NOT_FOUND" in types or any("could not resolve" in str(e.get("message", "")).lower()
                                           for e in errors if isinstance(e, dict)):
                raise StaleVendorIdsError(_("GitHub did not find a project, field or option this mapping uses."),
                                     original=original)
            if "FORBIDDEN" in types or "INSUFFICIENT_SCOPES" in types:
                raise VendorError(code="forbidden", message=_("The token is not allowed to do this. It needs the repo and project "
                                                 "scopes."), original=original)
            raise VendorError(code="graphql_error", message=_("GitHub refused the request."), original=original)
        return data.get("data") or {}

    # ------------------------------------------------------------------------------------------- calls

    def resolve(self, identifiers: dict, severity_mapping: dict, status_mapping: dict, severity_keys, status_keys) \
            -> dict:
        """The project, repository, field and option ids of a mapping; MappingInvalidError lists every problem."""
        repo = str(identifiers.get("repository_name") or "").strip()
        try:
            number = int(str(identifiers.get("project_number") or "").strip())
        except ValueError:
            raise MappingInvalidError([_("The Project Number must be a number.")]) from None
        data = self.graphql(RESOLVE_QUERY, {"login": self.location.login, "number": number, "repo": repo})
        problems = []
        project = ((data.get("repositoryOwner") or {}).get("projectV2")) or None
        repository = data.get("repository") or None
        if project is None:
            problems.append(_('No project number %(number)s was found for "%(login)s".')
                            % {"number": number, "login": self.location.login})
        if repository is None:
            problems.append(_('No repository "%(repo)s" was found for "%(login)s".')
                            % {"repo": repo, "login": self.location.login})
        elif not repository.get("hasIssuesEnabled"):
            problems.append(_('Issues are turned off for the repository "%(repo)s".') % {"repo": repo})
        fields = {}
        if project is not None:
            nodes = [n for n in ((project.get("fields") or {}).get("nodes") or []) if isinstance(n, dict) and n.get("id")]
            for kind, mapping, keys in (("severity", severity_mapping, severity_keys),
                                        ("status", status_mapping, status_keys)):
                name = str(mapping.get("field_name") or "").strip()
                field = next((n for n in nodes if str(n.get("name", "")).casefold() == name.casefold()), None)
                if field is None:
                    problems.append(_('The project has no single-select field "%(field)s".') % {"field": name})
                    continue
                options = {str(o.get("name")): str(o.get("id")) for o in field.get("options") or []
                           if isinstance(o, dict)}
                for key in keys:
                    wanted = str(mapping.get(key) or "").strip()
                    if wanted not in options:
                        problems.append(_('Field "%(field)s" has no option "%(option)s".')
                                        % {"field": field.get("name"), "option": wanted})
                fields[kind] = {"id": field["id"], "name": field.get("name"), "options": options}
        if problems:
            raise MappingInvalidError([str(p) for p in problems])
        return {"project_id": project["id"], "repo_node_id": repository["id"], "owner_login": self.location.login,
                "repository": repo, "fields": fields}

    def _repo_path(self, repo: str) -> str:
        return f"/repos/{self.location.login}/{repo}"

    def create_issue(self, repo: str, *, title: str, body: str, labels: list[str]) -> dict:
        data, _r = self.request("POST", f"{self._repo_path(repo)}/issues", mutation=True,
                                json={"title": title[:TITLE_MAX], "body": body[:BODY_MAX], "labels": labels})
        return self._issue(data)

    def update_issue(self, repo: str, number: str, **fields) -> dict:
        if "title" in fields:
            fields["title"] = fields["title"][:TITLE_MAX]
        if "body" in fields:
            fields["body"] = fields["body"][:BODY_MAX]
        data, _r = self.request("PATCH", f"{self._repo_path(repo)}/issues/{int(number)}", json=fields, mutation=True)
        return self._issue(data)

    def add_comment(self, repo: str, number: str, body: str) -> None:
        self.request("POST", f"{self._repo_path(repo)}/issues/{int(number)}/comments", json={"body": body[:BODY_MAX]},
                     mutation=True)

    def check_app(self) -> dict:
        """
        Test Connection for a GitHub App, with the App's JWT only (GET /app, GET /app/installations/{id}): its bot
        login, the installation's account type and the TICKETING_PERMISSIONS it lacks. Only when the client has a
        repository and nothing is missing is an installation token minted, scoped as for a push.
        """
        data, _r = self.request("GET", "/app", as_app=True)
        slug = (data or {}).get("slug") if isinstance(data, dict) else None
        if not slug:
            raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response."))
        try:
            installation, _r = self.request("GET", f"/app/installations/{int(self._app.installation_id)}", as_app=True)
        except StaleVendorIdsError as exc:
            raise VendorError(code="installation_not_found", message=_("GitHub did not find the App installation."),
                              original=exc.original) from None
        except ValueError:
            raise VendorError(code="installation_not_found", message=_("The Installation ID must be a number."),
                              error_type="dojo") from None
        if not isinstance(installation, dict):
            raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response."))
        missing = missing_permissions(installation.get("permissions"))
        if not missing and self._repository:
            self._access_token()
        return {"login": f"{slug}[bot]", "missing": missing,
                "account_type": str((installation.get("account") or {}).get("type") or "")}

    def token_login(self) -> str:
        """The login that the token's issues are written by: the user, or the App's bot (<slug>[bot])."""
        if self._app is not None:
            data, _r = self.request("GET", "/app", as_app=True)
            slug = (data or {}).get("slug") if isinstance(data, dict) else None
            if not slug:
                raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response."))
            self._access_token()  # the installation token works too, or the connection test says why not
            return f"{slug}[bot]"
        data, _r = self.request("GET", "/user")
        login = (data or {}).get("login") if isinstance(data, dict) else None
        if not login:
            raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response."))
        return str(login)

    def find_marked_issues(self, repo: str, marker: str, *, since, creator: str, created_after) -> list[dict]:
        """
        The issues (3 pages at most) whose body carries ``marker``, written by ``creator`` (the token's user) and
        created at or after ``created_after``. GitHub's own ``creator`` filter is checked again on every issue.
        """
        url = f"{self._repo_path(repo)}/issues"
        params = {"state": "all", "creator": creator, "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "sort": "created", "direction": "asc", "per_page": 100}
        # The nonce decides, not the time. It is generated and stored when the ticket is claimed, before the create
        # call, and is never shown, logged, queued or sent anywhere but in the issue body itself, so no issue created
        # before the claim can carry it. The creation time is defence in depth only, compared at GitHub's one-second
        # precision: flooring the claim time keeps a legitimate create in the claim's own second, and an earlier
        # issue in that second still needs the nonce.
        not_before = created_after.replace(microsecond=0)
        matches = []
        for _page in range(LIST_PAGES):
            data, response = self.request("GET", url, params=params)
            matches.extend(self._issue(issue) for issue in (data if isinstance(data, list) else [])
                           if _is_marked(issue, marker, creator, not_before))
            next_url = (response.links or {}).get("next", {}).get("url")
            if not next_url:
                break
            url, params = next_url, None
        return matches

    def add_item(self, project_id: str, content_id: str) -> str:
        data = self.graphql(ADD_ITEM_MUTATION, {"project": project_id, "content": content_id}, mutation=True)
        item = ((data.get("addProjectV2ItemById") or {}).get("item") or {}).get("id")
        if not item:
            raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response."))
        return str(item)

    def set_option(self, project_id: str, item_id: str, field_id: str, option_id: str) -> None:
        self.graphql(SET_OPTION_MUTATION, {"project": project_id, "item": item_id, "field": field_id,
                                           "option": option_id}, mutation=True)

    def _issue(self, data) -> dict:
        if not isinstance(data, dict) or not data.get("number") or not data.get("node_id"):
            raise VendorError(code="invalid_response", message=_("GitHub returned an invalid response."))
        url = str(data.get("html_url") or "")
        # Only a link on the connector's own GitHub is stored and rendered
        if urlsplit(url).scheme != "https" or not url.startswith(self.location.web_origin + "/"):
            url = ""
        return {"number": str(data["number"]), "node_id": str(data["node_id"]), "url": url,
                "state": str(data.get("state") or "")}
