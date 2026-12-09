"""
Black Duck connector fetcher (native, after upstream 3.6.0 removed the OSS BlackDuck API importer; owner decision
2026-12-08).

Records are the projects the token can see (``GET api/projects``), as on Pro ("Each Black Duck project becomes a
Record"). A sync finds the record's project by name, picks its version (the record's Version Name when it has one, as
records saved before upstream 3.6.0 do; otherwise the first version in phase RELEASED, falling back to the first version
listed, as Pro does) and writes one JSON report of that version's vulnerable BOM components
(``vulnerable-bom-components``); ``dojo.pro.connectors.parsers.blackduck`` turns it into findings.

Authentication follows Black Duck's API token flow: the token is sent once, to ``POST api/tokens/authenticate`` as
``Authorization: token <API token>``, and every other request carries the short-lived ``bearerToken`` it returns. Every
request goes through ``base.get_json`` (no redirect to another host) and only to the configured server: a ``_meta.href``
in a response only supplies a project or version ID. Listings page by ``limit``/``offset`` up to ``totalCount``; a page
that fails, is not JSON, lacks its list, holds a non-object item or ends early raises, as does a total above the cap,
so the record's import never runs and nothing is closed. A 429 with a Retry-After of at most 60 s is retried up to
MAX_RETRIES times within the run's budget; otherwise RateLimited defers the rest of the run.

Sources (accessed 2026-12-09): Pro's connector page https://docs.defectdojo.com/connectors/toolreference/black_duck/;
Black Duck's open-source REST client https://github.com/blackducksoftware/hub-rest-api-python (blackduck/Client.py,
blackduck/Authentication.py: token exchange, bearerToken, limit/offset paging); the response shape of the removed OSS
importer's fixture (unittests/scans/api_blackduck/many_vulns.json at 6156006d0^). Black Duck's own REST API pages at
documentation.blackduck.com redirected to the site root and could not be read.
"""
from __future__ import annotations

import re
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
    RecordGone,
    Report,
    ReportBuffer,
    dig,
    get_json,
    https_root,
    retry_after_seconds,
)
from dojo.pro.connectors.parsers.blackduck import BLACKDUCK_ID, finding_key
from dojo.pro.connectors.registry import DiscoveredRecord

if TYPE_CHECKING:
    from dojo.pro.connectors.fetchers.base import RecordView
    from dojo.pro.connectors.registry import SubtypeSpec

API_SUFFIX = "/api"
PAGE_SIZE = 100
MAX_PROJECTS = 10_000  # a Discover (or a project lookup) that lists more fails rather than leaving the rest out
MAX_VERSIONS = 1_000
MAX_COMPONENTS = 10_000
MAX_RETRIES = 2
BEARER_MAX = 8192  # characters; a bearer token is visible ASCII (0x21-0x7E) of at most this length
RECORD_KEY_MAX = 200  # UpstreamRecord.vendor_id / vendor_key_2: a longer name is never cut into another project's
JSON_TYPE = "application/json"
BOM_TYPE = "application/vnd.blackducksoftware.bill-of-materials-6+json"
RELEASED = "RELEASED"
PROJECT_PATH = re.compile(rf"(?:/[^/]+)*/api/projects/({BLACKDUCK_ID})")
VERSION_PATH = re.compile(rf"(?:/[^/]+)*/api/projects/({BLACKDUCK_ID})/versions/({BLACKDUCK_ID})")

TOKEN_REFUSED = _("Black Duck did not accept the API token. Create a new API token and save it on the connector.")


def blackduck_server(location: str) -> str:
    """The server root (no ``/api``) of a Location URL; FetchError unless base.https_root accepts it."""
    return https_root(location, API_SUFFIX)


def _text(value) -> str:
    return value.replace("\x00", "") if isinstance(value, str) else ""


def _href_path(item: dict) -> str:
    try:
        return urllib.parse.urlsplit(_text(dig(item, "_meta.href")).strip()).path
    except ValueError:
        return ""


def project_id(item: dict) -> str | None:
    match = PROJECT_PATH.fullmatch(_href_path(item))
    return match.group(1) if match else None


def version_id(item: dict, project: str) -> str | None:
    match = VERSION_PATH.fullmatch(_href_path(item))
    return match.group(2) if match and match.group(1) == project else None


class BlackDuckFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        self.server = blackduck_server(ctx.location)
        self.api = f"{self.server}{API_SUFFIX}"
        self._bearer = None
        self._first_project_page = None

    def _call(self, url: str, **kwargs):
        """get_json, retrying a 429 whose Retry-After is usable within the run's budget."""
        attempt = 0
        while True:
            try:
                return get_json(self.ctx, url, **kwargs)
            except RateLimited as exc:
                wait = retry_after_seconds(exc)
                if attempt >= MAX_RETRIES or wait is None or time.monotonic() + wait > self.ctx.deadline:
                    raise
                attempt += 1
                time.sleep(wait)

    def _authenticate(self) -> None:
        try:
            data = self._call(f"{self.api}/tokens/authenticate", method="POST",
                              headers={"Authorization": f"token {self.ctx.secret}", "Accept": JSON_TYPE})
        except AuthError:
            raise AuthError(TOKEN_REFUSED) from None
        bearer = data.get("bearerToken") if isinstance(data, dict) else None
        if (not isinstance(bearer, str) or not bearer or len(bearer) > BEARER_MAX
                or any(not 0x21 <= ord(ch) <= 0x7E for ch in bearer)):
            raise AuthError(TOKEN_REFUSED)
        self._bearer = bearer

    def _get(self, url: str, params: dict, *, accept: str = JSON_TYPE) -> dict:
        if self._bearer is None:
            self._authenticate()
        data = self._call(url, params=params, headers={"Authorization": f"Bearer {self._bearer}", "Accept": accept})
        if not isinstance(data, dict):
            raise self._unexpected(url)
        return data

    def _unexpected(self, url: str) -> FetchError:
        path = url.removeprefix(self.server)
        msg = _("Black Duck returned an unexpected response from %(path)s.") % {"path": path}
        return FetchError(msg)

    @staticmethod
    def _total(data: dict) -> int | None:
        """The totalCount when it is a non-negative integer (not a bool), else None."""
        total = data.get("totalCount")
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            return None
        return total

    def _pages(self, url: str, params: dict, *, cap: int, too_many, accept: str = JSON_TYPE,
               first: dict | None = None):
        """
        Page through a listing (limit/offset up to totalCount). FetchError on a malformed or short page, and
        ``too_many(total)`` when totalCount, or the items actually returned (a totalCount can lie), go above ``cap``.
        """
        offset = 0
        pages = 0
        max_pages = cap // PAGE_SIZE + 2
        while True:
            if time.monotonic() > self.ctx.deadline:
                msg = _("The run used its time budget before this record finished.")
                raise FetchError(msg)
            data = first if pages == 0 and first is not None else self._get(
                url, {**params, "limit": PAGE_SIZE, "offset": offset}, accept=accept)
            items = data.get("items")
            total = self._total(data)
            # A short or malformed page must never pass as the whole listing: the reimport would close the rest
            if not isinstance(items, list) or total is None or not all(isinstance(item, dict) for item in items):
                raise self._unexpected(url)
            if total > cap or offset + len(items) > cap:
                raise too_many(max(total, offset + len(items)))
            yield from items
            offset += len(items)
            pages += 1
            if offset >= total:
                break
            if not items:
                raise self._unexpected(url)
            if pages >= max_pages:
                msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
                raise FetchError(msg)

    @staticmethod
    def _too_many_projects(_total: int) -> FetchError:
        msg = _("Black Duck lists more than %(max)s projects for this token; the connector stops rather than leave "
                "some out. Use a token that can see fewer projects.") % {"max": MAX_PROJECTS}
        return FetchError(msg)

    # the fetcher contract

    def check(self) -> CheckResult:
        url = f"{self.api}/projects"
        first = self._get(url, {"limit": PAGE_SIZE, "offset": 0})
        total = self._total(first)
        if not isinstance(first.get("items"), list) or total is None:
            raise self._unexpected(url)
        self._first_project_page = first
        return CheckResult(visible=total)

    def discover(self) -> list[DiscoveredRecord]:
        records = []
        # Discover runs right after check: reuse the first page check read
        first, self._first_project_page = self._first_project_page, None
        for project in self._pages(f"{self.api}/projects", {}, cap=MAX_PROJECTS, too_many=self._too_many_projects,
                                   first=first):
            name = _text(project.get("name")).strip()
            pid = project_id(project)
            if not name or len(name) > RECORD_KEY_MAX or not pid:
                continue  # it could not be synced by name and ID
            records.append(DiscoveredRecord(vendor_id=name, vendor_name=name,
                                            attributes={"PROJECT_ID": pid, "PROJECT_NAME": name}))
        return records

    def _project(self, name: str) -> str:
        """The ID of the project named exactly ``name``; RecordGone when there is none."""
        url = f"{self.api}/projects"
        for project in self._pages(url, {"q": f"name:{name}"}, cap=MAX_PROJECTS, too_many=self._too_many_projects):
            if _text(project.get("name")).strip() == name:
                pid = project_id(project)
                if pid is None:
                    raise self._unexpected(url)
                return pid
        msg = _("Black Duck has no project named %(name)s.") % {"name": name}
        raise RecordGone(msg)

    def _version(self, pid: str, project: str, wanted: str) -> tuple[str, str]:
        """
        (version ID, version name): the version named ``wanted``, or by default the first RELEASED version, else the
        first version listed. RecordGone when there is none.
        """
        url = f"{self.api}/projects/{pid}/versions"

        def too_many(_total):
            msg = _("The Black Duck project %(project)s lists more than %(max)s versions.") % {
                "project": project, "max": MAX_VERSIONS}
            return FetchError(msg)

        chosen = fallback = None
        for version in self._pages(url, {}, cap=MAX_VERSIONS, too_many=too_many):
            name = _text(version.get("versionName")).strip()
            if wanted:
                if name == wanted:
                    chosen = version
                    break
                continue
            if fallback is None:
                fallback = version
            if _text(version.get("phase")).strip().upper() == RELEASED:
                chosen = version
                break
        chosen = chosen or fallback
        if chosen is None:
            msg = (_("The Black Duck project %(project)s has no version named %(version)s.") if wanted else
                   _("The Black Duck project %(project)s has no version.")) % {"project": project, "version": wanted}
            raise RecordGone(msg)
        vid = version_id(chosen, pid)
        if vid is None:
            raise self._unexpected(url)
        return vid, _text(chosen.get("versionName")).strip()

    def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report:
        name = record.vendor_id.strip()
        label = record.vendor_name or name
        pid = self._project(name)
        vid, version = self._version(pid, name, record.vendor_key_2.strip())

        def too_many(total):
            msg = _("Black Duck reports %(total)s vulnerable components for %(project)s version %(version)s; the "
                    "connector imports at most %(max)s. Split the project version.") % {
                "total": total, "project": label, "version": version, "max": f"{MAX_COMPONENTS:,}"}
            return FetchError(msg)

        buffer = ReportBuffer(label)
        try:
            for item in self._pages(f"{self.api}/projects/{pid}/versions/{vid}/vulnerable-bom-components", {},
                                    cap=MAX_COMPONENTS, too_many=too_many, accept=BOM_TYPE):
                try:
                    finding_key(item)  # a component without a usable key fails the record before anything is imported
                except ValueError as exc:
                    raise FetchError(str(exc)) from None
                buffer.add_json_item(item)
        except BaseException:
            buffer.close()
            raise
        if buffer.count == 0:
            buffer.close()
            return Report(content=subtype.empty_report, file_name=subtype.file_name, count=0)
        return buffer.to_report(subtype.file_name)
