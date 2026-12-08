"""
SonarQube connector fetcher (native, after upstream 3.6.0 removed the OSS API importer; owner decision 2026-12-08).

Records are the projects the token can browse (``api/components/search?qualifiers=TRK``). A sync writes one JSON
report per record: the project's unresolved issues of the selected types (``api/issues/search``, ``resolved=false``)
and its hotspots still to review (``api/hotspots/search``, ``status=TO_REVIEW``), each item tagged with its kind and
the server root for permalinks; ``dojo.pro.connectors.parsers.sonarqube`` turns it into findings.

Every request goes through ``base.get_json`` with a bearer token (SonarQube Server and SonarQube Cloud both accept
it), so the token never follows a redirect to another host. A page that fails, is not JSON or lacks its list raises,
so the record's import never runs and nothing is closed. SonarQube answers at most 10,000 results per search; a
larger total fails the record with a message to narrow the Security Issue Types (owner answer VC8, 2026-11-03). A 429
with a Retry-After of at most RETRY_AFTER_MAX seconds is retried up to MAX_RETRIES times within the run's budget;
otherwise it raises RateLimited and the framework defers the rest of the run.

API reference: https://docs.sonarsource.com/sonarqube-server/latest/extension-guide/web-api/ (bearer tokens),
https://docs.sonarsource.com/sonarqube-cloud/advanced-setup/web-api/ (SonarQube Cloud, 429 rate limit), and the
web service definitions in https://github.com/SonarSource/sonarqube (server/sonar-webserver-webapi: issue/ws and
hotspot/ws SearchAction), accessed 2026-12-08.
"""
from __future__ import annotations

import math
import time
import urllib.parse
from typing import TYPE_CHECKING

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

TOKEN_REFUSED = _("SonarQube did not accept the token. Generate a new user token and save it on the connector.")
NO_ISSUE_TYPES = _("Choose the Security Issue Types on the connector's edit page before it can sync.")
NEEDS_ORGANIZATION = _("SonarCloud needs the organization key.")


def sonarqube_server(location: str) -> str:
    """
    The server root (no ``/api``) of a Location URL, scheme lower-cased; a Location saved before upstream 3.6.0 ends
    in ``/api``.

    FetchError unless it is an https URL with a host and a valid port, and nothing that could move the token elsewhere
    or change the request: no user info, query string, fragment, backslash, whitespace or control character.
    """
    cleaned = (location or "").strip().rstrip("/").removesuffix(API_SUFFIX).rstrip("/")
    if "\\" in cleaned:
        msg = _("The Location URL must not contain a backslash.")
        raise FetchError(msg)
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        msg = _("The Location URL must not contain spaces or control characters.")
        raise FetchError(msg)
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        hostname = parsed.hostname
    except ValueError:
        hostname = None
    if not hostname or parsed.scheme != "https":
        msg = _("The Location URL must use https: the token would otherwise be sent in cleartext.")
        raise FetchError(msg)
    if "@" in parsed.netloc:
        msg = _("The Location URL must not contain a user name or password; put the token in the Secret field.")
        raise FetchError(msg)
    if "?" in cleaned or "#" in cleaned:
        msg = _("The Location URL must not contain a query string or fragment.")
        raise FetchError(msg)
    try:
        port = parsed.port
    except ValueError:
        port = 0
    if port == 0 or (port is None and parsed.netloc.endswith(":")):
        msg = _("The Location URL has an invalid port.")
        raise FetchError(msg)
    return urllib.parse.urlunsplit(("https", parsed.netloc, parsed.path, "", ""))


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
    """
    Retry-After in seconds when it is a finite number from 0 to RETRY_AFTER_MAX; None otherwise (absent, an HTTP date,
    NaN, infinite, negative or too long), and the RateLimited is raised again so the run defers.
    """
    try:
        wait = float(exc.retry_after) if exc.retry_after is not None else None
    except ValueError:
        return None
    if wait is None or not math.isfinite(wait) or not 0 <= wait <= RETRY_AFTER_MAX:
        return None
    return wait


class SonarQubeFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        self.server = sonarqube_server(ctx.location)
        self.api = f"{self.server}{API_SUFFIX}"
        self.headers = {"Authorization": f"Bearer {ctx.secret}", "Accept": "application/json"}
        self.organization = str((ctx.options or {}).get("organization") or "").strip()
        self._first_project_page = None

    def _get(self, path: str, params=None) -> dict:
        attempt = 0
        while True:
            try:
                data = get_json(self.ctx, f"{self.api}{path}", params=params, headers=self.headers)
            except RateLimited as exc:
                wait = _retry_after(exc)
                if attempt >= MAX_RETRIES or wait is None or time.monotonic() + wait > self.ctx.deadline:
                    raise
                attempt += 1
                time.sleep(wait)
                continue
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

    def _org_params(self, organization: str = "") -> dict:
        org = organization or self.organization
        if not org and is_sonarcloud(self.server):
            raise FetchError(NEEDS_ORGANIZATION)
        return {"organization": org} if org else {}

    # the fetcher contract

    def check(self) -> CheckResult:
        verdict = self._get("/authentication/validate")
        if verdict.get("valid") is not True:
            raise AuthError(TOKEN_REFUSED)
        params = {"qualifiers": "TRK", **self._org_params()}
        first = self._get("/components/search", {**params, "p": 1, "ps": PAGE_SIZE})
        total = self._total(first)
        if not isinstance(first.get("components"), list) or total is None:
            path = "/components/search"
            raise self._unexpected(path)
        self._first_project_page = first
        return CheckResult(visible=total)

    def discover(self) -> list[DiscoveredRecord]:
        params = {"qualifiers": "TRK", **self._org_params()}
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
        label = record.vendor_name or record.vendor_id
        buffer = ReportBuffer(label)
        try:
            if issue_types := [t for t in ISSUE_TYPES if t in types]:
                params = {"components": record.vendor_id, "types": ",".join(issue_types), "resolved": "false", **org}
                for issue in self._pages("/issues/search", params, "issues", record_label=label, noun="issues"):
                    self._check_key(issue, "issue")
                    buffer.add_json_item({**issue, "dd_kind": "issue", "dd_server": self.server})
            if HOTSPOT in types:
                params = {"project": record.vendor_id, "status": "TO_REVIEW", **org}
                for hotspot in self._pages("/hotspots/search", params, "hotspots", record_label=label,
                                           noun="hotspots"):
                    self._check_key(hotspot, "hotspot")
                    buffer.add_json_item({**hotspot, "dd_kind": "hotspot", "dd_server": self.server})
        except BaseException:
            buffer.close()
            raise
        if buffer.count == 0:
            buffer.close()
            return Report(content=subtype.empty_report, file_name=subtype.file_name, count=0)
        return buffer.to_report(subtype.file_name)
