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
from dataclasses import dataclass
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
READ_CHUNK_BYTES = 64 * 1024
API_VERSION = "2022-11-28"
LIST_PAGES = 3
# GitHub's limits: an issue title of 256 characters, a body of 65,536
TITLE_MAX = 256
BODY_MAX = 65536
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


class GitHubIssuesClient:
    def __init__(self, *, location: str, token: str, session: requests.Session | None = None):
        self.location = parse_location(location)
        self._token = token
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

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION, "User-Agent": "DefectDojo"}

    def request(self, method: str, path_or_url: str, *, params=None, json=None, mutation=False):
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
            response = self.session.request(method, url, params=params, json=json, headers=self._headers(),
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
            raise VendorError(code="unauthorized", message=_("GitHub rejected the token."), original=original)
        if status in {403, 429}:
            retry_after = headers.get("Retry-After")
            remaining = headers.get("X-RateLimit-Remaining")
            if retry_after and retry_after.strip().isdigit():
                raise RetryLater(code="rate_limited", message=_("GitHub's rate limit was reached."), countdown=int(retry_after))
            if remaining is not None and remaining.strip() == "0":
                import time  # noqa: PLC0415 -- only here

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

    def token_login(self) -> str:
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
