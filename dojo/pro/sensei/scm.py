"""
SCM clients for Sensei: GitHub and GitLab, over one SSRF-safe requests session.

Every call goes through ``dojo.utils_ssrf.make_ssrf_safe_session()`` (each connection resolves once, checks every
address and connects to the checked one), with ``timeout=(10, 30)``, the token in the Authorization header, proxy
environment variables ignored, and redirects not followed (a redirect is an error; requests would otherwise follow
it). URLs are always built from the API base URL and quoted path segments: a URL returned by the provider is never
requested. Only Celery tasks create a client.

Writes are limited to branches named ``sensei/...``: the client never writes to any other branch, so it never pushes
to a default branch, and it never merges. A pull request's base must be a plain branch name (``check_base_branch``),
never a ``sensei/`` branch or the head; services passes only the default branch recorded on the connection. Failures
raise ``ScmError`` with a fixed message.
"""
import base64
import logging
import re
from urllib.parse import quote, urlsplit

import requests
from django.utils.translation import gettext as _

from dojo.pro.sensei.constants import ScmProvider
from dojo.utils_ssrf import SSRFError, make_ssrf_safe_session

logger = logging.getLogger(__name__)

TIMEOUT = (10, 30)
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
BRANCH_PREFIX = "sensei/"
DEFAULT_API_BASE_URLS = {
    ScmProvider.GITHUB: "https://api.github.com",
    ScmProvider.GITLAB: "https://gitlab.com/api/v4",
}
TOKEN_REJECTED = "The access token was rejected."  # noqa: S105 -- a message, not a secret
TOKEN_FOR_OTHER_BASE_URL = "Re-enter the access token: the saved token belongs to a different API Base URL."  # noqa: S105 -- a message
TOKEN_FOR_OTHER_PROVIDER = "Enter a new access token: the saved token belongs to a different provider."  # noqa: S105 -- a message
SAME_TOKEN_FOR_NEW_BINDING = ("Enter a different access token: the saved token cannot be moved to another provider or "  # noqa: S105 -- a message
                              "API Base URL.")
NOT_FOUND = "The repository or branch was not found, or the token cannot see it."


# A strict subset of git's ref-name rules: letters, digits and . _ / + - only (so no "@{", spaces, control characters
# or backslash); no "..", "//", component starting with "." or "-", or ending in "/", "." or ".lock"
BRANCH_NAME = re.compile(r"^(?!.*\.\.)(?!.*//)(?!.*\.lock(?:/|$))(?!(?:.*/)?[.-])[A-Za-z0-9._/+-]{1,255}(?<![./])$")
BAD_BASE_BRANCH = "The pull request base must be the repository's default branch."


class ScmError(Exception):
    def __init__(self, message):
        super().__init__(message)
        self.message = message


def _status_error(status: int) -> ScmError:
    if status == 401:
        return ScmError(_(TOKEN_REJECTED))
    if status == 404:
        return ScmError(_(NOT_FOUND))
    if status == 403:
        return ScmError(_("The access token is not allowed to do this, or the rate limit was reached."))
    if status in {409, 422}:
        return ScmError(_("The provider refused the change (HTTP %(status)s).") % {"status": status})
    if status == 429:
        return ScmError(_("The provider is rate limiting requests. Try again later."))
    if 300 <= status < 400:
        return ScmError(_("The provider redirected the request. Check the repository name and API Base URL."))
    return ScmError(_("The provider returned an error (HTTP %(status)s).") % {"status": status})


def check_api_base_url(url: str) -> None:
    """Save-time check: https and publicly routable. Raises SSRFError."""
    from dojo.utils_ssrf import validate_url_for_ssrf  # noqa: PLC0415 -- keeps the module import list short

    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        msg = "The API Base URL must be an https URL without credentials."
        raise SSRFError(msg)
    validate_url_for_ssrf(url)


def check_branch_name(name: str) -> str:
    if not name.startswith(BRANCH_PREFIX) or ".." in name or name.endswith(("/", ".lock")) or any(
            c in name for c in " ~^:?*[\\\x7f") or any(ord(c) < 32 for c in name):
        raise ScmError(_("Sensei writes only to branches named sensei/..."))
    return name


def valid_branch_name(name) -> bool:
    return isinstance(name, str) and name != "HEAD" and bool(BRANCH_NAME.match(name))


def check_base_branch(base, *, head=None) -> str:
    """A pull request base: a plain branch name, never a sensei/ branch and never the head branch."""
    if not valid_branch_name(base) or base.startswith(BRANCH_PREFIX) or base == head:
        raise ScmError(_(BAD_BASE_BRANCH))
    return base


class _BaseClient:
    provider = ""

    def __init__(self, *, api_base_url: str, full_name: str, token: str, session=None):
        self.api_base_url = (api_base_url or DEFAULT_API_BASE_URLS[self.provider]).rstrip("/")
        self.full_name = full_name
        self._token = token
        self.session = session or make_ssrf_safe_session()
        self.session.trust_env = False

    def __repr__(self):
        return f"<{type(self).__name__} {self.full_name}>"

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._token}", "User-Agent": "DefectDojo-Sensei"}

    def _request(self, method, path, *, params=None, json=None, accept=None, raw=False):
        url = self.api_base_url + path
        headers = self._headers()
        if accept:
            headers["Accept"] = accept
        try:
            response = self.session.request(method, url, params=params, json=json, headers=headers,
                                            timeout=TIMEOUT, allow_redirects=False)
        except SSRFError as exc:
            raise ScmError(_("The API Base URL is not allowed: it must resolve to a public address.")) from exc
        except requests.RequestException as exc:
            raise ScmError(_("Could not reach the provider.")) from exc
        if response.status_code >= 300:
            raise _status_error(response.status_code)
        content = response.content or b""
        if len(content) > MAX_RESPONSE_BYTES:
            raise ScmError(_("The provider's response was too large."))
        if raw:
            return content
        if not content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise ScmError(_("The provider returned an invalid response.")) from exc

    @staticmethod
    def _field(data, *keys):
        for key in keys:
            if not isinstance(data, dict) or key not in data:
                raise ScmError(_("The provider returned an invalid response."))
            data = data[key]
        return data


class GitHubClient(_BaseClient):
    provider = ScmProvider.GITHUB
    has_code_search = True

    def _headers(self):
        return {**super()._headers(), "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}

    @property
    def _repo(self):
        owner, _sep, name = self.full_name.partition("/")
        return f"/repos/{quote(owner, safe='')}/{quote(name, safe='')}"

    def get_repo(self) -> dict:
        data = self._request("GET", self._repo)
        return {"default_branch": self._field(data, "default_branch"), "web_url": data.get("html_url") or ""}

    def get_branch(self, name: str) -> str:
        return self._field(self._request("GET", f"{self._repo}/branches/{quote(name, safe='')}"), "commit", "sha")

    def list_tree(self, sha: str, prefix: str = "", limit: int = 2000) -> list[str]:
        data = self._request("GET", f"{self._repo}/git/trees/{quote(sha, safe='')}", params={"recursive": "1"})
        paths = [entry["path"] for entry in self._field(data, "tree")
                 if isinstance(entry, dict) and entry.get("type") == "blob" and isinstance(entry.get("path"), str)
                 and entry["path"].startswith(prefix)]
        return paths[:limit]

    def read_file(self, path: str, sha: str) -> bytes:
        return self._request("GET", f"{self._repo}/contents/{quote(path)}", params={"ref": sha},
                             accept="application/vnd.github.raw+json", raw=True)

    def search_code(self, query: str) -> list[str]:
        data = self._request("GET", "/search/code", params={"q": f"{query} repo:{self.full_name}", "per_page": 30})
        return [item["path"] for item in self._field(data, "items")
                if isinstance(item, dict) and isinstance(item.get("path"), str)][:30]

    def create_branch(self, name: str, sha: str) -> None:
        self._request("POST", f"{self._repo}/git/refs", json={"ref": f"refs/heads/{check_branch_name(name)}",
                                                                "sha": sha})

    def commit_files(self, branch: str, base_sha: str, files: list[dict], message: str) -> str:
        check_branch_name(branch)
        tree = []
        for item in files:
            blob = self._request("POST", f"{self._repo}/git/blobs", json={
                "content": base64.b64encode(item["content"].encode()).decode(), "encoding": "base64"})
            tree.append({"path": item["path"], "mode": item.get("mode") or "100644", "type": "blob",
                         "sha": self._field(blob, "sha")})
        base_tree = self._field(self._request("GET", f"{self._repo}/git/commits/{quote(base_sha, safe='')}"),
                                "tree", "sha")
        new_tree = self._field(self._request("POST", f"{self._repo}/git/trees",
                                             json={"base_tree": base_tree, "tree": tree}), "sha")
        commit = self._field(self._request("POST", f"{self._repo}/git/commits",
                                           json={"message": message, "tree": new_tree, "parents": [base_sha]}), "sha")
        self._request("PATCH", f"{self._repo}/git/refs/heads/{quote(branch, safe='/')}",
                      json={"sha": commit, "force": False})
        return commit

    def open_pull_request(self, title: str, body: str, head: str, base: str) -> tuple[int, str]:
        data = self._request("POST", f"{self._repo}/pulls", json={
            "title": title, "body": body, "head": check_branch_name(head), "base": check_base_branch(base, head=head),
            "maintainer_can_modify": False})
        return int(self._field(data, "number")), str(self._field(data, "html_url"))

    def get_pull_request(self, number: int) -> str:
        data = self._request("GET", f"{self._repo}/pulls/{int(number)}")
        if data.get("merged") or data.get("merged_at"):
            return "merged"
        return "open" if self._field(data, "state") == "open" else "closed"


class GitLabClient(_BaseClient):
    provider = ScmProvider.GITLAB
    has_code_search = True
    TREE_PAGE = 100

    @property
    def _project(self):
        return f"/projects/{quote(self.full_name, safe='')}"

    def get_repo(self) -> dict:
        data = self._request("GET", self._project)
        return {"default_branch": self._field(data, "default_branch"), "web_url": data.get("web_url") or ""}

    def get_branch(self, name: str) -> str:
        return self._field(self._request("GET", f"{self._project}/repository/branches/{quote(name, safe='')}"),
                           "commit", "id")

    def list_tree(self, sha: str, prefix: str = "", limit: int = 2000) -> list[str]:
        paths, page = [], 1
        while len(paths) < limit:
            rows = self._request("GET", f"{self._project}/repository/tree", params={
                "ref": sha, "recursive": "true", "per_page": self.TREE_PAGE, "page": page})
            if not isinstance(rows, list):
                raise ScmError(_("The provider returned an invalid response."))
            paths.extend(row["path"] for row in rows if isinstance(row, dict) and row.get("type") == "blob"
                         and isinstance(row.get("path"), str) and row["path"].startswith(prefix))
            if len(rows) < self.TREE_PAGE:
                break
            page += 1
        return paths[:limit]

    def read_file(self, path: str, sha: str) -> bytes:
        return self._request("GET", f"{self._project}/repository/files/{quote(path, safe='')}/raw",
                             params={"ref": sha}, raw=True)

    def search_code(self, query: str) -> list[str]:
        rows = self._request("GET", f"{self._project}/search", params={"scope": "blobs", "search": query,
                                                                        "per_page": 30})
        if not isinstance(rows, list):
            raise ScmError(_("The provider returned an invalid response."))
        return [row["path"] for row in rows if isinstance(row, dict) and isinstance(row.get("path"), str)][:30]

    def create_branch(self, name: str, sha: str) -> None:
        self._request("POST", f"{self._project}/repository/branches",
                      params={"branch": check_branch_name(name), "ref": sha})

    def commit_files(self, branch: str, base_sha: str, files: list[dict], message: str) -> str:
        data = self._request("POST", f"{self._project}/repository/commits", json={
            "branch": check_branch_name(branch), "commit_message": message,
            "actions": [{"action": "update", "file_path": item["path"], "content": item["content"]} for item in files]})
        return str(self._field(data, "id"))

    def open_pull_request(self, title: str, body: str, head: str, base: str) -> tuple[int, str]:
        data = self._request("POST", f"{self._project}/merge_requests", json={
            "title": title, "description": body, "source_branch": check_branch_name(head),
            "target_branch": check_base_branch(base, head=head)})
        return int(self._field(data, "iid")), str(self._field(data, "web_url"))

    def get_pull_request(self, number: int) -> str:
        state = self._field(self._request("GET", f"{self._project}/merge_requests/{int(number)}"), "state")
        return {"opened": "open", "merged": "merged"}.get(state, "closed")


CLIENTS = {ScmProvider.GITHUB: GitHubClient, ScmProvider.GITLAB: GitLabClient}


def client_for(repository, *, session=None):
    """
    The client for a SenseiRepository, with its token decrypted here. Raises ScmError.

    A repository onboarded through a GitHub App gets an installation token minted for this one client (one job),
    limited to this repository and to the fix agent's permissions, over the egress-checked session.
    """
    from dojo.utils import prepare_for_view  # noqa: PLC0415 -- keeps the module import list short

    cls = CLIENTS.get(repository.provider)
    if cls is None:
        raise ScmError(_("This provider is not available in this build."))
    if repository.uses_app:
        return _app_client_for(repository, session=session)
    if not repository.access_token:
        raise ScmError(_("No access token is saved for this repository."))
    if (repository.api_base_url or "") != (repository.token_base_url or ""):
        raise ScmError(_(TOKEN_FOR_OTHER_BASE_URL))
    if repository.provider != repository.token_provider:
        raise ScmError(_(TOKEN_FOR_OTHER_PROVIDER))
    return cls(api_base_url=repository.api_base_url, full_name=repository.full_name,
               token=prepare_for_view(repository.access_token), session=session)


def _app_client_for(repository, *, session=None):
    from dojo.pro.sensei import github_app  # noqa: PLC0415 -- github_app imports this module

    installation = repository.installation
    if installation is None or repository.provider != ScmProvider.GITHUB:
        raise ScmError(_("The GitHub App connection was disconnected."))
    registration = installation.registration
    try:
        client = github_app.AppClient(registration.api_base_url, session=session)
        token = github_app.repository_token(installation, repository.full_name, session=client.session)
    except github_app.GitHubAppError as exc:
        raise ScmError(exc.message) from None
    return GitHubClient(api_base_url=registration.api_base_url, full_name=repository.full_name, token=token,
                        session=client.session)
