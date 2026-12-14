"""
SonarQube connector fetcher (native, after upstream 3.6.0 removed the OSS API importer; owner decision 2026-12-08).

Records are the projects the token can browse (``api/components/search?qualifiers=TRK``). A sync writes one JSON
report per record: the project's unresolved issues of the selected types (``api/issues/search``, ``resolved=false``)
and its hotspots still to review (``api/hotspots/search``, ``status=TO_REVIEW``), each item tagged with its kind and
the server root for permalinks; ``dojo.pro.connectors.parsers.sonarqube`` turns it into findings.

Every request goes through ``base.get_json``, so the token never follows a redirect to another host. SonarQube Server
before 10.2 works too (owner decision 2026-12-09): a run first reads ``api/server/version`` once (plain text, no
credentials sent, redirects not followed, streamed and read to at most VERSION_MAX_BYTES; a 429 is retried or defers
the run like every other call; SonarQube Cloud is not probed). Before 10.0 the token goes as the HTTP Basic user name
with an empty password, SonarQube's legacy token scheme (the 9.9 docs document no bearer scheme); from 10.0, or when
the version is unknown, the run tries the bearer scheme and falls back to Basic. A scheme is accepted only when
``api/users/current`` answers ``isLoggedIn: true``: ``api/authentication/validate`` answers ``valid: true`` to an
anonymous caller when the server does not force authentication, and 9.9 ignores a bearer header, so trusting it ran the
sync anonymously, read empty lists and closed every finding (review fix 2026-12-09). Neither scheme logged in is
TOKEN_REFUSED and nothing is pulled.
Before 10.2 the searches name the project with ``componentKeys`` (issues) and ``projectKey`` (hotspots), from 10.2
with ``components`` and ``project``; a first page that answers 400 to the current name is asked again with the legacy
one. SonarQube Cloud takes ``componentKeys`` with ``organization`` (issues) and ``projectKey`` without it (hotspots),
as its web service list documents (https://sonarcloud.io/api/webservices/list, read 2026-12-10). An item whose ``project`` is not the record's (another key, missing or null) fails the record (a server that ignored
the project parameter). A page that fails, is not JSON or lacks its list raises,
so the record's import never runs and nothing is closed. SonarQube answers at most 10,000 results per search; a
larger total fails the record with a message to narrow the Security Issue Types (owner answer VC8, 2026-11-03). A 429
with a Retry-After of at most RETRY_AFTER_MAX seconds is retried up to MAX_RETRIES times within the run's budget;
otherwise it raises RateLimited and the framework defers the rest of the run.

API reference: https://docs.sonarsource.com/sonarqube-server/latest/extension-guide/web-api/ (bearer tokens),
https://docs.sonarsource.com/sonarqube-server/10.0/extension-guide/web-api/ and
https://docs.sonarsource.com/sonarqube/9.9/extension-guide/web-api/ (the token as Basic user, empty password),
https://docs.sonarsource.com/sonarqube-server/10.2/extension-guide/web-api/ (accessed 2026-12-09; ``componentKeys``
"deprecated since 10.2", the 10.2 rename to ``components``),
https://docs.sonarsource.com/sonarqube-cloud/advanced-setup/web-api/ (SonarQube Cloud, 429 rate limit), and the
web service definitions in https://github.com/SonarSource/sonarqube (server/sonar-webserver-webapi: issue/ws and
hotspot/ws SearchAction), accessed 2026-12-08.
"""
from __future__ import annotations

import base64
import re
import time
import urllib.parse
from typing import TYPE_CHECKING

from django.conf import settings
from django.utils.translation import gettext as _

from dojo.pro.connectors.fetchers.base import (
    AuthError,
    CheckResult,
    Fetcher,
    FetchError,
    RateLimited,
    Report,
    ReportBuffer,
    get_json,
    https_root,
    retry_after_seconds,
)
from dojo.pro.connectors.parsers.sonarqube import finding_key
from dojo.pro.connectors.registry import DiscoveredRecord

if TYPE_CHECKING:
    from dojo.pro.connectors.fetchers.base import RecordView
    from dojo.pro.connectors.registry import SubtypeSpec

API_SUFFIX = "/api"
PAGE_SIZE = 500  # the largest page api/issues/search, api/hotspots/search and api/components/search serve
SEARCH_LIMIT = 10_000  # SonarQube returns no result past the 10,000th of a search
MAX_PROJECT_PAGES = 100
MAX_PROJECTS = 10_000  # a Discover that lists more fails rather than leaving the rest out
MAX_RETRIES = 2
RETRY_AFTER_MAX = 60  # seconds
ISSUE_TYPES = ("VULNERABILITY", "BUG", "CODE_SMELL")  # the order they are requested in
HOTSPOT = "HOTSPOT"
KNOWN_TYPES = (*ISSUE_TYPES, HOTSPOT)
SONARCLOUD_HOSTS = ("sonarcloud.io",)
BEARER_SINCE = (10, 0)  # before it, the token goes as the Basic user name
CURRENT_PARAMS_SINCE = (10, 2)  # before it, componentKeys / projectKey
ISSUE_PROJECT_PARAM = {False: "components", True: "componentKeys"}  # keyed by "legacy"
HOTSPOT_PROJECT_PARAM = {False: "project", True: "projectKey"}
# Leading numbers, then an optional suffix such as -SNAPSHOT, -LTS or +build.7; ASCII digits only
VERSION_RE = re.compile(r"(\d{1,5})(?:\.(\d{1,12}))?(?:\.\d{1,12}){0,3}(?:[-+][\x21-\x7e]{0,40})?", re.ASCII)
VERSION_MAX_BYTES = 64

TOKEN_REFUSED = _("SonarQube did not accept the token. Generate a new user token and save it on the connector.")
NO_ISSUE_TYPES = _("Choose the Security Issue Types on the connector's edit page before it can sync.")
NEEDS_ORGANIZATION = _("SonarCloud needs the organization key.")


def sonarqube_server(location: str) -> str:
    """
    The server root (no ``/api``) of a Location URL, scheme lower-cased; a Location saved before upstream 3.6.0 ends
    in ``/api``. FetchError unless base.https_root accepts it.
    """
    return https_root(location, API_SUFFIX)


def _text(value) -> str:
    return value.replace("\x00", "") if isinstance(value, str) else ""


def is_sonarcloud(location: str) -> bool:
    try:
        host = (urllib.parse.urlsplit((location or "").strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return any(host == h or host.endswith(f".{h}") for h in SONARCLOUD_HOSTS)


def selected_issue_types(options: dict) -> list[str] | None:
    """
    The stored Security Issue Types that this connector knows, or None when there are none (a connector saved before
    upstream 3.6.0, or a stored value that is not a list of known types): the sync then refuses to run.
    """
    value = (options or {}).get("issue_types")
    if not isinstance(value, (list, tuple)):
        return None
    return [t for t in KNOWN_TYPES if t in value] or None


def _retry_after(exc: RateLimited) -> float | None:
    return retry_after_seconds(exc, RETRY_AFTER_MAX)


def parse_version(text) -> tuple[int, int] | None:
    """
    (major, minor) of an api/server/version answer such as ``9.9.4.87374`` or ``9.9.4-SNAPSHOT``, read from its leading
    numbers, or None when it is not a version.
    """
    match = VERSION_RE.fullmatch(text.strip()) if isinstance(text, str) else None
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2) or 0)


def auth_header(secret: str, scheme: str) -> str:
    """The Authorization value; ``basic`` is the token as user name with an empty password."""
    if scheme == "basic":
        return "Basic " + base64.b64encode(f"{secret}:".encode()).decode("ascii")
    return f"Bearer {secret}"


class SonarQubeFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        self.server = sonarqube_server(ctx.location)
        self.api = f"{self.server}{API_SUFFIX}"
        self.headers = self._headers("bearer")
        self.organization = str((ctx.options or {}).get("organization") or "").strip()
        self._first_project_page = None
        self.version = None  # (major, minor) once read, None when unknown
        self.legacy = {"issues": False, "hotspots": False}  # True: the pre-10.2 parameter names
        self._negotiated = False

    def _headers(self, scheme: str) -> dict:
        return {"Authorization": auth_header(self.ctx.secret, scheme), "Accept": "application/json"}

    def _retrying(self, call):
        """``call()``, retrying a 429 whose Retry-After is usable within the run's budget; else RateLimited."""
        attempt = 0
        while True:
            try:
                return call()
            except RateLimited as exc:
                wait = _retry_after(exc)
                if attempt >= MAX_RETRIES or wait is None or time.monotonic() + wait > self.ctx.deadline:
                    raise
                attempt += 1
                time.sleep(wait)

    def _version_once(self) -> tuple[int, int] | None:
        timeout = getattr(settings, "REQUESTS_TIMEOUT", 30)
        resp = self.ctx.session.request("GET", f"{self.api}/server/version", headers={"Accept": "text/plain"},
                                        timeout=timeout, allow_redirects=False, stream=True)
        try:
            if resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                msg = (_("Rate limit exceeded. Retry after %(retry)s.") % {"retry": retry_after} if retry_after
                       else _("Rate limit exceeded."))
                raise RateLimited(msg, status=429, retry_after=retry_after)
            if resp.status_code != 200:
                return None
            body = b""
            for chunk in resp.iter_content(chunk_size=VERSION_MAX_BYTES + 1):
                body += chunk
                if len(body) > VERSION_MAX_BYTES:
                    return None  # too long to be a version
        finally:
            resp.close()
        return parse_version(body.decode("ascii", "replace"))

    def _read_version(self) -> tuple[int, int] | None:
        """api/server/version, plain text and public: no credentials sent, no redirect followed, a bounded read."""
        if is_sonarcloud(self.server):
            return None
        return self._retrying(self._version_once)

    def _logged_in(self, scheme: str) -> bool:
        """True only when SonarQube says this scheme's caller is logged in, never for an anonymous one."""
        self.headers = self._headers(scheme)
        try:
            user = self._get("/users/current")
        except AuthError:
            return False
        return user.get("isLoggedIn") is True

    def _negotiate(self) -> None:
        """Once per run: the server version, the parameter names it takes and the token scheme it accepts."""
        if self._negotiated:
            return
        self.version = self._read_version()
        # SonarQube Cloud's api/issues/search takes componentKeys (no "components") and api/hotspots/search projectKey
        # (no "project"): https://sonarcloud.io/api/webservices/list, read 2026-12-10 (owner decision 2026-12-10)
        legacy = is_sonarcloud(self.server) or (self.version is not None and self.version < CURRENT_PARAMS_SINCE)
        self.legacy = {"issues": legacy, "hotspots": legacy}
        old = self.version is not None and self.version < BEARER_SINCE
        schemes = ("basic",) if old else ("bearer", "basic")
        if not any(self._logged_in(scheme) for scheme in schemes):
            raise AuthError(TOKEN_REFUSED)
        self._negotiated = True

    def _get(self, path: str, params=None) -> dict:
        data = self._retrying(lambda: get_json(self.ctx, f"{self.api}{path}", params=params, headers=self.headers))
        if not isinstance(data, dict):
            raise self._unexpected(path)
        return data

    @staticmethod
    def _unexpected(path: str) -> FetchError:
        msg = _("SonarQube returned an unexpected response from %(path)s.") % {"path": f"{API_SUFFIX}{path}"}
        return FetchError(msg)

    def _pages(self, path: str, params: dict, items_key: str, *, record_label: str = "", noun: str = "",
               first: dict | None = None):
        """Page through a search (p/ps, paging.total); FetchError past SEARCH_LIMIT or on a malformed page."""
        page = 1
        seen = 0
        max_pages = max(1, -(-SEARCH_LIMIT // PAGE_SIZE)) if noun else MAX_PROJECT_PAGES
        while True:
            if time.monotonic() > self.ctx.deadline:
                msg = _("The run used its time budget before this record finished.")
                raise FetchError(msg)
            data = first if page == 1 and first is not None else self._get(path, {**params, "p": page,
                                                                                   "ps": PAGE_SIZE})
            items = data.get(items_key)
            total = self._total(data)
            # A short or malformed page must never pass as the whole listing: the reimport would close the rest
            if not isinstance(items, list) or total is None or not all(isinstance(item, dict) for item in items):
                raise self._unexpected(path)
            if noun and total > SEARCH_LIMIT:
                msg = _("SonarQube reports %(total)s %(noun)s for %(record)s; its API returns at most 10,000. Select "
                        "fewer Security Issue Types, or split the project.") % {
                    "total": total, "noun": noun, "record": record_label}
                raise FetchError(msg)
            yield from items
            seen += len(items)
            if seen >= total:
                break
            if not items:
                raise self._unexpected(path)
            if page >= max_pages:
                msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
                raise FetchError(msg)
            page += 1

    @staticmethod
    def _total(data: dict) -> int | None:
        """paging.total when it is a non-negative integer (not a bool), else None."""
        paging = data.get("paging")
        total = paging.get("total") if isinstance(paging, dict) else None
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            return None
        return total

    @staticmethod
    def _check_key(item: dict, kind: str) -> None:
        """Every finding needs a usable key: one without fails the record here, before anything is imported."""
        try:
            finding_key(item, kind)
        except ValueError as exc:
            raise FetchError(str(exc)) from None

    def _search(self, kind: str, project_param: dict, record: RecordView, params: dict, label: str):
        """
        One project's issues or hotspots. The parameter naming the project follows the server version; a first page
        that answers 400 to the current name is asked again with the legacy one (and the run keeps it).
        """
        noun = "issues" if kind == "issues" else "hotspots"
        while True:
            legacy = self.legacy[kind]
            pages = self._pages(f"/{kind}/search", {project_param[legacy]: record.vendor_id, **params}, kind,
                                record_label=label, noun=noun)
            yielded = 0
            try:
                for item in pages:
                    project = item.get("project")
                    if project != record.vendor_id:  # another project's, missing or null
                        msg = _("SonarQube returned %(kind)s of another project (%(project)s) for %(record)s.") % {
                            "kind": _("an issue") if kind == "issues" else _("a hotspot"),
                            "project": _text(project)[:200] or "?", "record": label}
                        raise FetchError(msg)
                    yielded += 1
                    yield item
            except FetchError as exc:
                if exc.status != 400 or yielded or legacy:
                    raise
                self.legacy[kind] = True
            else:
                return

    def _org_params(self, organization: str = "") -> dict:
        org = organization or self.organization
        if not org and is_sonarcloud(self.server):
            raise FetchError(NEEDS_ORGANIZATION)
        return {"organization": org} if org else {}

    def _project_params(self) -> dict:
        """
        api/components/search's parameters for the project listing. Self-hosted SonarQube is asked for projects with
        qualifiers=TRK; SonarQube Cloud's api/components/search is the project search itself and documents only
        organization (required), p, ps and q (https://sonarcloud.io/api/webservices/list, read 2026-12-14), so it is
        sent the organization and no qualifiers.
        """
        return {**({} if is_sonarcloud(self.server) else {"qualifiers": "TRK"}), **self._org_params()}

    # the fetcher contract

    def check(self) -> CheckResult:
        self._negotiate()
        params = self._project_params()
        first = self._get("/components/search", {**params, "p": 1, "ps": PAGE_SIZE})
        total = self._total(first)
        if not isinstance(first.get("components"), list) or total is None:
            path = "/components/search"
            raise self._unexpected(path)
        self._first_project_page = first
        return CheckResult(visible=total)

    def discover(self) -> list[DiscoveredRecord]:
        params = self._project_params()
        records = []
        # Discover runs right after check: reuse the first page check read
        first, self._first_project_page = self._first_project_page, None
        for component in self._pages("/components/search", params, "components", first=first):
            key = _text(component.get("key")).strip()
            if not key:
                continue
            if len(records) >= MAX_PROJECTS:
                msg = _("SonarQube lists more than %(max)s projects for this token; Discover stops rather than leave "
                        "some out. Use a token that can browse fewer projects.") % {"max": MAX_PROJECTS}
                raise FetchError(msg)
            name = _text(component.get("name")).strip() or key
            organization = _text(component.get("organization")).strip() or self.organization
            records.append(DiscoveredRecord(
                vendor_id=key, vendor_name=name,
                attributes={"COMPONENT_KEY": key, "ORGANIZATION_KEY": organization, "COMPONENT_NAME": name},
            ))
        return records

    def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report:
        types = selected_issue_types(self.ctx.options)
        if types is None:
            raise FetchError(NO_ISSUE_TYPES)
        org = self._org_params(record.vendor_key_2.strip())
        self._negotiate()
        label = record.vendor_name or record.vendor_id
        buffer = ReportBuffer(label)
        try:
            if issue_types := [t for t in ISSUE_TYPES if t in types]:
                params = {"types": ",".join(issue_types), "resolved": "false", **org}
                for issue in self._search("issues", ISSUE_PROJECT_PARAM, record, params, label):
                    self._check_key(issue, "issue")
                    buffer.add_json_item({**issue, "dd_kind": "issue", "dd_server": self.server})
            if HOTSPOT in types:
                # SonarQube Cloud's api/hotspots/search has no organization parameter (the project key is enough)
                params = {"status": "TO_REVIEW", **({} if is_sonarcloud(self.server) else org)}
                for hotspot in self._search("hotspots", HOTSPOT_PROJECT_PARAM, record, params, label):
                    self._check_key(hotspot, "hotspot")
                    buffer.add_json_item({**hotspot, "dd_kind": "hotspot", "dd_server": self.server})
        except BaseException:
            buffer.close()
            raise
        if buffer.count == 0:
            buffer.close()
            return Report(content=subtype.empty_report, file_name=subtype.file_name, count=0)
        return buffer.to_report(subtype.file_name)
