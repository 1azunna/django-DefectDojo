"""
Cobalt.io connector fetcher (native, after upstream 3.6.0 removed the OSS Cobalt.io API importer; owner decision
2026-12-08).

Records are the assets of the organizations the API token belongs to (``GET /assets``), as on Pro ("a separate Record
for each asset"), keyed by the asset ID as records saved before upstream 3.6.0 are. A sync finds the record's asset in
its organization and writes one JSON report of the asset's findings (``GET /findings?asset=<id>``);
``dojo.pro.connectors.parsers.cobalt`` turns it into findings.

Authentication is Cobalt.io's personal API token (``Authorization: Bearer <token>``) with ``Accept:
application/vnd.cobalt.v2+json`` on every request; requests for an organization's data add that organization's token
(``X-Org-Token``). The organization tokens are never stored: each run reads them from ``GET /orgs`` (which needs the
API token only) and keeps them in memory. That same request proves the token before anything is listed: it must name
at least one organization with a usable ID and token, which Cobalt.io gives only to its members; a 401, a 403 or an
answer with none (as a server answering a caller it does not know with empty lists would give) is TOKEN_REFUSED, so
nothing is pulled, nothing closed, and Discover marks nothing missing. A token that is not visible ASCII of at most
SECRET_MAX characters is refused before it is sent. As on Pro (owner decision 2026-12-10), the connector's optional
Organization Token (its second secret, encrypted and write-only) pins it to one organization: the organization whose
token ``GET /orgs`` lists equal to it (compared in constant time), or the run fails before anything is listed. Left
blank, every organization the API token can access is read. A connector saved before upstream 3.6.0 (its Organization
Token was in the dropped Tool_Configuration), or pinned by the Organization ID this fork asked for until 2026-12-10,
runs only once that choice is saved.

Every request goes through ``base.get_json`` (no redirect to another host) and only to the configured server. Listings
are cursor-paged: the cursor is the only thing read from ``pagination.next_page`` (which must name the same listing);
the connector sends it with its own request, so a link in a response is never followed. A page that fails, is not
JSON, lacks its ``data`` list or ``pagination`` object, holds a non-object item, repeats a cursor, comes back empty
with a next page, or lists more items than the cap raises, so the record's import never runs and nothing is closed.
Cobalt.io reports no total, so the caps count the items actually returned. Each finding must name the record's asset
(``asset_id``; missing or null fails closed). A 429 with a Retry-After of at most 60 s is retried up to MAX_RETRIES
times within the run's budget; otherwise RateLimited defers the rest. Every error leaves with a fixed message.

Sources (accessed 2026-12-09): https://github.com/cobalthq/cobalt-product-public-docs, content/en/Cobalt-API/
(_index.md: the personal API token and the X-Org-Token header; get-organization-token.md: ``GET /orgs`` returning
``data[].resource`` {id, name, token}; get-findings.md: ``GET /findings``, ``Accept: application/vnd.cobalt.v2+json``,
the finding resource fields, ``pagination.next_page`` as ``/findings?cursor=...``);
https://docs.defectdojo.com/connectors/toolreference/cobalt_io/ (Pro: API v2, Location https://api.cobalt.io or a
regional host such as https://api.us.cobalt.io, a Record per asset, the optional organization pin); the removed OSS
importer (dojo/tools/api_cobalt at 6156006d0^: ``GET /assets``, ``GET /findings?asset=<id>``, ``limit``, the asset
``resource.id``/``resource.title``). docs.cobalt.io/api answered 429 and its generated v2 reference is not in the
docs repository, so ``GET /assets``, the ``asset`` and ``limit`` parameters on v2, the 401/403/429 bodies and
Retry-After are taken from the removed importer and the other connectors, not confirmed against a live server.
"""
from __future__ import annotations

import hmac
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
    get_json,
    https_root,
    require_same_origin,
    retry_after_seconds,
)
from dojo.pro.connectors.parsers.cobalt import FIELDS, STATES, finding_key, is_cobalt_id
from dojo.pro.connectors.registry import DiscoveredRecord

if TYPE_CHECKING:
    from dojo.pro.connectors.fetchers.base import RecordView
    from dojo.pro.connectors.registry import SubtypeSpec

PAGE_SIZE = 100
MAX_ORGS = 1_000
MAX_ASSETS = 10_000  # a Discover (or an asset lookup) that lists more fails rather than leaving the rest out
MAX_FINDINGS = 10_000
MAX_RETRIES = 2
SECRET_MAX = 900  # characters, as the Secret field allows
ORG_TOKEN_MAX = 512
CURSOR_MAX = 512
NAME_MAX = 200
LINK_MAX = 2_000
ACCEPT = "application/vnd.cobalt.v2+json"
ORGS_PATH = "/orgs"
ASSETS_PATH = "/assets"
FINDINGS_PATH = "/findings"
ALL_ORGANIZATIONS_OPTION = "all_organizations"  # True: the blank Organization Token was chosen explicitly
LEGACY_ORGANIZATION_OPTION = "organization_id"  # this fork's form until 2026-12-10: "" chose every organization

TOKEN_REFUSED = _("Cobalt.io did not accept the API token. Create a new personal API token (Settings > API Tokens in "
                  "Cobalt.io) and save it on the connector.")
RATE_LIMITED = _("Rate limit exceeded at Cobalt.io.")
NO_ORG_CHOICE = _("Set the Organization Token on the connector's edit page (or tick All organizations for every "
                  "organization the API token can access) and save it before the connector can run.")
UNSEEN_PIN = _("The API token cannot access the Cobalt.io organization of the Organization Token.")


def cobalt_server(location: str) -> str:
    """The API root of a Location URL, scheme lower-cased; FetchError unless base.https_root accepts it."""
    return https_root(location)


def visible_ascii(value, maximum: int) -> bool:
    """A non-empty string of visible ASCII (0x21-0x7E) of at most ``maximum`` characters: safe in a header."""
    return (isinstance(value, str) and 1 <= len(value) <= maximum
            and all(0x21 <= ord(ch) <= 0x7E for ch in value))


def token_ok(secret) -> bool:
    return visible_ascii(secret, SECRET_MAX)


def all_organizations_chosen(options: dict) -> bool:
    """
    The connector chose every organization explicitly: saved with a blank Organization Token (or, before 2026-12-10,
    with a blank Organization ID). A connector saved before upstream 3.6.0 has neither.
    """
    options = options or {}
    legacy = options.get(LEGACY_ORGANIZATION_OPTION)
    return options.get(ALL_ORGANIZATIONS_OPTION) is True or (isinstance(legacy, str) and not legacy.strip())


def organization_choice(org_token: str, options: dict) -> str | None:
    """
    The Organization Token that pins the connector, "" for every organization the API token can access, or None when
    the connector has made no choice (one saved before upstream 3.6.0, or pinned by an Organization ID): it then
    refuses to run.
    """
    if org_token:
        return org_token
    return "" if all_organizations_chosen(options) else None


class MalformedResponse(FetchError):  # noqa: N818

    """A page that is JSON but not the listing Cobalt.io documents: on /orgs, no proof of authentication."""


def _text(value, limit: int) -> str:
    return value.replace("\x00", "").strip()[:limit] if isinstance(value, str) else ""


class CobaltFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        self.api = cobalt_server(ctx.location)
        self._orgs: dict[str, tuple[str, str]] | None = None  # id -> (name, token), in memory only
        self._other_org = ""  # the message for a record of another organization than the pinned one
        self._assets: list[DiscoveredRecord] | None = None

    def _call(self, path: str, params: dict, org_token: str | None = None):
        """
        get_json with the tokens, retrying a 429 whose Retry-After is usable within the run's budget.

        Every error leaves with a fixed message (status and path only): a vendor's error body, its Content-Type or a
        redirect Location never reaches op.errors, logs or diagnostics, since a server (a hostile or mistyped Location
        included) may echo either token, or a part of it cut at any length, which no redaction pattern can recognise.
        """
        headers = {"Authorization": f"Bearer {self.ctx.secret}", "Accept": ACCEPT}
        if org_token is not None:
            headers["X-Org-Token"] = org_token
        attempt = 0
        while True:
            try:
                return get_json(self.ctx, f"{self.api}{path}", params=params, headers=headers)
            except RateLimited as exc:
                wait = retry_after_seconds(exc)
                if attempt >= MAX_RETRIES or wait is None or time.monotonic() + wait > self.ctx.deadline:
                    raise RateLimited(RATE_LIMITED, status=exc.status,
                                      retry_after=None if wait is None else f"{wait:g}") from None
                attempt += 1
                time.sleep(wait)
            except AuthError as exc:
                msg = _("Authentication failed (%(status)s).") % {"status": exc.status or 401}
                raise AuthError(msg, status=exc.status) from None
            except FetchError as exc:
                if exc.status and exc.status >= 400:
                    msg = _("Cobalt.io answered %(path)s with HTTP %(status)s.") % {"path": path, "status": exc.status}
                else:
                    msg = _("Cobalt.io returned an unusable response from %(path)s.") % {"path": path}
                raise FetchError(msg, status=exc.status) from None

    @staticmethod
    def _unexpected(path: str) -> FetchError:
        msg = _("Cobalt.io returned an unexpected response from %(path)s.") % {"path": path}
        return MalformedResponse(msg)

    def _next_cursor(self, data: dict, path: str, seen: set[str]) -> str | None:
        """
        The cursor of the next page, read from pagination.next_page (``<path>?cursor=<cursor>``, relative or not: its
        host is never contacted), or None on the last page. FetchError for anything else, or a cursor already used.
        """
        pagination = data.get("pagination")
        if not isinstance(pagination, dict):
            raise self._unexpected(path)
        next_page = pagination.get("next_page")
        if next_page is None:
            return None
        if not isinstance(next_page, str) or len(next_page) > LINK_MAX:
            raise self._unexpected(path)
        try:
            parts = urllib.parse.urlsplit(next_page)
            query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        except ValueError:
            raise self._unexpected(path) from None
        cursors = query.get("cursor") or []
        if (parts.path.rstrip("/").rsplit("/", 1)[-1] != path.strip("/") or len(cursors) != 1
                or not visible_ascii(cursors[0], CURSOR_MAX) or cursors[0] in seen):
            raise self._unexpected(path)
        seen.add(cursors[0])
        return cursors[0]

    def _pages(self, path: str, params: dict, *, cap: int, too_many, org_token: str | None = None):
        """
        Page through a cursor listing, yielding its items. FetchError on a malformed page, and ``too_many(count)``
        when the items returned go above ``cap`` (Cobalt.io reports no total).
        """
        seen: set[str] = set()
        cursor = None
        count = 0
        max_pages = cap // PAGE_SIZE + 2
        for _page in range(max_pages):
            if time.monotonic() > self.ctx.deadline:
                msg = _("The run used its time budget before this record finished.")
                raise FetchError(msg)
            query = {**params, "limit": PAGE_SIZE}
            if cursor is not None:
                query["cursor"] = cursor
            data = self._call(path, query, org_token)
            items = data.get("data") if isinstance(data, dict) else None
            # A short or malformed page must never pass as the whole listing: the reimport would close the rest
            if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
                raise self._unexpected(path)
            cursor = self._next_cursor(data, path, seen)
            count += len(items)
            if count > cap:
                raise too_many(count)
            if cursor is not None and not items:
                raise self._unexpected(path)
            yield from items
            if cursor is None:
                return
        msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
        raise FetchError(msg)

    def _prove(self) -> dict[str, tuple[str, str]]:
        """
        Once per run: the organizations the API token belongs to, by ID, with their names and tokens (in memory only).
        TOKEN_REFUSED when the token is malformed, refused, or names no usable organization.
        """
        if self._orgs is not None:
            return self._orgs
        if not token_ok(self.ctx.secret):
            raise AuthError(TOKEN_REFUSED)

        def too_many(_count):
            msg = _("Cobalt.io lists more than %(max)s organizations for this API token.") % {"max": MAX_ORGS}
            return FetchError(msg)

        found = {}
        try:
            for item in self._pages(ORGS_PATH, {}, cap=MAX_ORGS, too_many=too_many):
                resource = item.get("resource")
                if not isinstance(resource, dict):
                    continue
                org_id, token = resource.get("id"), resource.get("token")
                if is_cobalt_id(org_id) and visible_ascii(token, ORG_TOKEN_MAX) and org_id not in found:
                    found[org_id] = (_text(resource.get("name"), NAME_MAX) or org_id, token)
        except RateLimited:
            raise  # a rate-limited 403 defers the run; it says nothing about the token
        except (AuthError, MalformedResponse):
            raise AuthError(TOKEN_REFUSED) from None  # a malformed answer proves nothing either
        except FetchError as exc:
            if exc.status == 403:
                raise AuthError(TOKEN_REFUSED, status=403) from None
            raise
        if not found:
            raise AuthError(TOKEN_REFUSED)
        self._orgs = found
        return found

    def _choice(self) -> str | None:
        return organization_choice(self.ctx.secret_2, self.ctx.options)

    def _pinned_org(self, orgs: dict[str, tuple[str, str]]) -> str | None:
        """The ID of the organization the Organization Token pins (FetchError if none matches), or None for all."""
        pin = self._choice()
        if not pin:
            return None
        if not visible_ascii(pin, ORG_TOKEN_MAX):
            raise FetchError(UNSEEN_PIN)
        matches = [org_id for org_id, (_name, token) in orgs.items()
                   if hmac.compare_digest(token.encode(), pin.encode())]
        if len(matches) != 1:
            raise FetchError(UNSEEN_PIN)
        return matches[0]

    def _organizations(self, wanted: str | None = None) -> list[tuple[str, str, str]]:
        """(id, name, token) of the organizations to read: the pinned one, ``wanted``, or all; FetchError if unseen."""
        if self._choice() is None:
            raise FetchError(NO_ORG_CHOICE)
        orgs = self._prove()
        pinned = self._pinned_org(orgs)
        if pinned and wanted and wanted != pinned:
            raise FetchError(self._other_org)
        ids = [i for i in (pinned, wanted) if i]
        for org_id in ids:
            if org_id not in orgs:
                msg = _("The API token cannot access the Cobalt.io organization %(org)s.") % {"org": org_id}
                raise FetchError(msg)
        if ids:
            return [(ids[0], *orgs[ids[0]])]
        return [(org_id, name, token) for org_id, (name, token) in orgs.items()]

    @staticmethod
    def _too_many_assets(_count: int) -> FetchError:
        msg = _("Cobalt.io lists more than %(max)s assets for this API token; the connector stops rather than leave "
                "some out. Pin the connector to one organization.") % {"max": MAX_ASSETS}
        return FetchError(msg)

    def _assets_of(self, org_id: str, org_name: str, org_token: str):
        """(asset ID, title, attributes) of each usable asset of one organization; items with an odd ID skipped."""
        for item in self._pages(ASSETS_PATH, {}, cap=MAX_ASSETS, too_many=self._too_many_assets, org_token=org_token):
            resource = item.get("resource")
            if not isinstance(resource, dict) or not is_cobalt_id(resource.get("id")):
                continue
            asset_id = resource["id"]
            title = _text(resource.get("title"), NAME_MAX) or asset_id
            yield asset_id, title, {"ASSET_ID": asset_id, "ASSET_TITLE": title, "ORG_ID": org_id, "ORG_NAME": org_name}

    # the fetcher contract

    def check(self) -> CheckResult:
        records, seen = [], set()
        for org_id, name, token in self._organizations():
            for asset_id, title, attributes in self._assets_of(org_id, name, token):
                if asset_id in seen:
                    continue
                seen.add(asset_id)
                if len(seen) > MAX_ASSETS:
                    raise self._too_many_assets(len(seen))
                records.append(DiscoveredRecord(vendor_id=asset_id, vendor_name=title, attributes=attributes))
        self._assets = records
        return CheckResult(visible=len(records))

    def discover(self) -> list[DiscoveredRecord]:
        # Discover runs right after check: reuse what check listed
        if self._assets is None:
            self.check()
        records, self._assets = self._assets, None
        return records

    def _locate(self, record: RecordView, label: str) -> tuple[str, str, str]:
        """(org id, name, token) of the organization holding the record's asset; RecordGone when none lists it."""
        asset_id = record.vendor_id.strip()
        known = (record.attributes or {}).get("ORG_ID")
        known = known if is_cobalt_id(known) else None
        self._other_org = _("%(record)s belongs to another Cobalt.io organization than the connector's Organization "
                            "Token.") % {"record": label}
        candidates = self._organizations(known)
        for org_id, name, token in candidates:
            for found, _title, _attributes in self._assets_of(org_id, name, token):
                if found == asset_id:
                    return org_id, name, token
        where = candidates[0][1] if len(candidates) == 1 else _("the API token's organizations")
        msg = _("Cobalt.io has no asset %(asset)s in %(org)s.") % {"asset": asset_id, "org": where}
        raise RecordGone(msg)

    def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report:
        if self._choice() is None:
            raise FetchError(NO_ORG_CHOICE)
        asset_id = record.vendor_id.strip()
        if not is_cobalt_id(asset_id):
            msg = _("The record has no usable Cobalt.io asset ID.")
            raise RecordGone(msg)
        label = record.vendor_name or asset_id
        _org_id, _name, org_token = self._locate(record, label)

        def too_many(count):
            msg = _("Cobalt.io lists more than %(max)s findings for %(record)s; the connector imports at most "
                    "%(max)s.") % {"count": count, "record": label, "max": f"{MAX_FINDINGS:,}"}
            return FetchError(msg)

        buffer = ReportBuffer(label)
        seen = set()
        try:
            for item in self._pages(FINDINGS_PATH, {"asset": asset_id}, cap=MAX_FINDINGS, too_many=too_many,
                                    org_token=org_token):
                entry = self._entry(item, asset_id, label)
                if entry["resource"]["id"] in seen:
                    continue
                seen.add(entry["resource"]["id"])
                buffer.add_json_item(entry)
        except BaseException:
            buffer.close()
            raise
        if buffer.count == 0:
            buffer.close()
            return Report(content=subtype.empty_report, file_name=subtype.file_name, count=0)
        return buffer.to_report(subtype.file_name)

    def _link(self, item: dict) -> str:
        """The finding's Cobalt.io link when it is an https URL on the configured server; "" otherwise."""
        links = item.get("links")
        url = links.get("ui", {}).get("url") if isinstance(links, dict) and isinstance(links.get("ui"), dict) else None
        if not visible_ascii(url, LINK_MAX) or not url.lower().startswith("https://"):
            return ""
        try:
            require_same_origin(url, self.api)
        except FetchError:
            return ""
        return url

    def _entry(self, item: dict, asset_id: str, label: str) -> dict:
        """
        The report item of one finding. FetchError, before anything is imported, for a finding without a usable ID,
        of another asset, or in a state the connector does not know.
        """
        try:
            uid = finding_key(item)
        except ValueError as exc:
            raise FetchError(str(exc)) from None
        resource = item["resource"]
        if resource.get("asset_id") != asset_id:
            msg = _("Cobalt.io returned a finding of another asset for %(record)s.") % {"record": label}
            raise FetchError(msg)
        if resource.get("state") not in STATES:
            msg = _("Cobalt.io returned a finding in a state the connector does not know (%(record)s).") % {
                "record": label}
            raise FetchError(msg)
        return {"resource": {"id": uid, **{k: resource.get(k) for k in FIELDS}}, "dd_link": self._link(item)}
