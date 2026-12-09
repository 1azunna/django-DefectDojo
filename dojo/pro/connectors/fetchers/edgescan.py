"""
Edgescan connector fetcher (native, after upstream 3.6.0 removed the OSS Edgescan API importer; owner decision
2026-12-08).

Records are the assets the API token can see (``GET /api/v1/assets.json``), as on Pro ("DefectDojo enumerates every
Edgescan asset and creates a Record for each one"), keyed by the asset ID as records saved before upstream 3.6.0 are
(such a record may name several asset IDs separated by commas, as the removed importer allowed). A sync finds the
record's assets by exact ID and writes one JSON report of their open vulnerabilities
(``GET /api/v1/vulnerabilities.json?c[asset_id]=<id>&c[status]=open``, ``c[asset_id_in]`` for several assets, plus
``c[date_opened_after]`` when the connector's Opened After is set); ``dojo.pro.connectors.parsers.edgescan`` turns it
into findings. A vulnerability that closes leaves the listing, so the reimport closes its finding.

Authentication is Edgescan's API token in the ``X-API-TOKEN`` header, with ``Accept: application/json``, on every
request. Edgescan documents no endpoint that names the caller, and an anonymous caller could be answered with an empty
list, so the token is proven by the asset listing itself: before anything else is read or written, the first page of
every asset listing must be a well-formed listing that holds at least one asset with an Edgescan ID. A 401, a 403
(Edgescan's "Unauthorized"), a malformed first page or one with no usable asset is TOKEN_REFUSED, so nothing is pulled,
nothing closed, and Discover marks nothing missing; a rate-limited 403 defers the run instead. A 403 (not rate-limited)
on any later request, an asset page or a record's vulnerabilities, is TOKEN_REFUSED too: a token revoked part-way
through a sync fails the run as refused, never a record as gone. A token that is not visible ASCII of at most
SECRET_MAX characters is refused before it is sent.

A sync lists the assets once: the listing is read only as far as the records need (record by record, in the order the
sync takes them) and what it has named is kept for the rest of the run, so each record is still checked against the
assets the token can see without paging the listing again. A listing that fails is dropped; the next record that needs
an asset not yet named lists again from the first page, which must prove the token again.

Every request goes through ``base.get_json`` (no redirect to another host) and only to the configured server: the
connector pages by its own ``l`` (limit), ``o`` (offset) and ``s[id]=asc`` (a stable order) up to the listing's
``total`` and never follows a link from a response. A page that fails, is not JSON or not an object, lacks its list or
a non-negative integer ``total``, holds a non-object item, comes back empty before the first page's total, or reports a
total below what was already read; a total (or the items actually returned) above the cap: each raises, so the
record's import never runs and nothing is closed. Each vulnerability must name one of the record's assets
(``asset_id``; missing or null fails closed) and be open. A 429 with a Retry-After of at most 60 s is retried up to
MAX_RETRIES times within the run's budget; otherwise RateLimited defers the rest. Every error leaves with a fixed
message (path and status), never a vendor body, header or redirect target.

Sources (accessed 2026-12-09): Edgescan API Guide v1.3 (https://live-cdn.edgescan.com/docs/api-guide-latest.pdf, PDF
dated 2019-09-17: root https://live.edgescan.com/api/, the X-API-TOKEN header, 403 "Unauthorized" on every action,
``GET /api/v1/assets.json`` and ``/api/v1/vulnerabilities.json`` with ``{"total", "count", <list>}``, integer IDs,
``c[asset_id]``, ``c[asset_id_in]``, ``c[status]``, ``c[date_opened_after]``, ``limit``); Advanced API Guide v1.8
(https://s3-eu-west-1.amazonaws.com/live-cdn-content/docs/advanced-api-guide-latest.pdf: ``l``/``o`` and ``s[field]``
on index endpoints, ``total`` regardless of limit and offset); https://docs.defectdojo.com/connectors/toolreference/edgescan/
(Pro: a Record per asset, open vulnerabilities, Location https://live.edgescan.com or the tenant's host); the removed
OSS importer (dojo/tools/api_edgescan at 6156006d0^). Neither guide documents a maximum page size, ``s[id]``,
rate limits, 429 or Retry-After, or whether the index carries ``description``, ``remediation``, ``cwes`` and ``cves``
(the removed importer read them from ``vulnerabilities/export.json``): not confirmed against a live server.
"""
from __future__ import annotations

import time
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
    retry_after_seconds,
)
from dojo.pro.connectors.parsers.edgescan import FIELDS, ID_MAX, OPEN, finding_key, is_edgescan_id
from dojo.pro.connectors.registry import DiscoveredRecord

if TYPE_CHECKING:
    from dojo.pro.connectors.fetchers.base import RecordView
    from dojo.pro.connectors.registry import SubtypeSpec

PAGE_SIZE = 100
MAX_ASSETS = 10_000  # a Discover (or an asset lookup) that lists more fails rather than leaving the rest out
MAX_VULNERABILITIES = 10_000
MAX_RETRIES = 2
MAX_RECORD_ASSETS = 50  # asset IDs one record (saved before upstream 3.6.0) may name
SECRET_MAX = 900  # characters, as the Secret field allows
ID_DIGITS = len(str(ID_MAX))  # 12: a record's asset ID parses only where is_edgescan_id (Discover) accepts it
NAME_MAX = 200
ACCEPT = "application/json"
ASSETS_PATH = "/api/v1/assets.json"
VULNERABILITIES_PATH = "/api/v1/vulnerabilities.json"
OPENED_AFTER_OPTION = "opened_after"

TOKEN_REFUSED = _("Edgescan did not accept the API token. Create a new API token (Account settings > API tokens in "
                  "Edgescan) and save it on the connector.")
RATE_LIMITED = _("Rate limit exceeded at Edgescan.")
NO_DATE_CHOICE = _("Set Opened After on the connector's edit page (or tick Any date to import every open "
                   "vulnerability) and save it before the connector can sync.")


def edgescan_server(location: str) -> str:
    """The server root of a Location URL (``/api`` dropped), scheme lower-cased; FetchError unless https_root accepts."""
    return https_root(location, "/api")


def token_ok(secret) -> bool:
    """A non-empty string of visible ASCII (0x21-0x7E) of at most SECRET_MAX characters: safe in a header."""
    return (isinstance(secret, str) and 1 <= len(secret) <= SECRET_MAX
            and all(0x21 <= ord(ch) <= 0x7E for ch in secret))


def opened_after_choice(options: dict) -> str | None:
    """
    The stored Opened After date ("" for every open vulnerability), or None when the connector has made no choice
    (one saved before upstream 3.6.0, whose date was in the dropped Tool_Configuration): it then refuses to sync.
    """
    value = (options or {}).get(OPENED_AFTER_OPTION)
    return value.strip() if isinstance(value, str) else None


def record_asset_ids(vendor_id: str) -> list[int] | None:
    """
    The asset IDs a record names: one, or (a record saved before upstream 3.6.0) several separated by commas, each
    digits only. None when any part is blank or not an Edgescan ID, or there are more than MAX_RECORD_ASSETS.
    """
    parts = [part.strip() for part in (vendor_id or "").split(",")]
    if not 1 <= len(parts) <= MAX_RECORD_ASSETS:
        return None
    ids = []
    for part in parts:
        if not (part.isascii() and part.isdigit() and len(part) <= ID_DIGITS) or not is_edgescan_id(int(part)):
            return None
        if int(part) not in ids:
            ids.append(int(part))
    return ids


class MalformedResponse(FetchError):  # noqa: N818

    """A page that is JSON but not the listing Edgescan documents: on the first asset page, no proof of a login."""


def _text(value, limit: int) -> str:
    return value.replace("\x00", "").strip()[:limit] if isinstance(value, str) else ""


class EdgescanFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        self.api = edgescan_server(ctx.location)
        self._assets: list[DiscoveredRecord] | None = None
        # The run's asset listing, read only as far as the records need: its generator, and the asset IDs it named
        self._listing = None
        self._listing_done = False
        self._listed: set[int] = set()

    def _call(self, path: str, params: dict):
        """
        get_json with the token, retrying a 429 whose Retry-After is usable within the run's budget.

        Every error leaves with a fixed message (status and path only): a vendor's error body, its Content-Type or a
        redirect Location never reaches op.errors, logs or diagnostics, since a server (a hostile or mistyped Location
        included) may echo the token, or a part of it cut at any length, which no redaction pattern can recognise.
        """
        headers = {"X-API-TOKEN": self.ctx.secret, "Accept": ACCEPT}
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
                if exc.status == 403:  # Edgescan's "Unauthorized" (a rate-limited 403 was RateLimited above)
                    raise AuthError(TOKEN_REFUSED, status=403) from None
                if exc.status and exc.status >= 400:
                    msg = _("Edgescan answered %(path)s with HTTP %(status)s.") % {"path": path, "status": exc.status}
                else:
                    msg = _("Edgescan returned an unusable response from %(path)s.") % {"path": path}
                raise FetchError(msg, status=exc.status) from None

    @staticmethod
    def _unexpected(path: str) -> FetchError:
        msg = _("Edgescan returned an unexpected response from %(path)s.") % {"path": path}
        return MalformedResponse(msg)

    @staticmethod
    def _total(data: dict) -> int | None:
        """``total`` when it is a non-negative integer (not a bool), else None."""
        total = data.get("total")
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            return None
        return total

    def _pages(self, path: str, params: dict, key: str, *, cap: int, too_many, on_first_page=None):
        """
        Page through a listing (``l``/``o`` up to ``total``, ``s[id]=asc``), yielding its items. MalformedResponse on a
        malformed page, an empty page before the first page's total or a total below what was read, and
        ``too_many(count)`` when the total, or the items actually returned (a total can lie), go above ``cap``.
        ``on_first_page(items)`` sees the first page's items before any is yielded.
        """
        offset = 0
        pages = 0
        first_total = None
        max_pages = cap // PAGE_SIZE + 2
        while True:
            if time.monotonic() > self.ctx.deadline:
                msg = _("The run used its time budget before this record finished.")
                raise FetchError(msg)
            data = self._call(path, {**params, "l": PAGE_SIZE, "o": offset, "s[id]": "asc"})
            items = data.get(key) if isinstance(data, dict) else None
            total = self._total(data) if isinstance(data, dict) else None
            # A short or malformed page must never pass as the whole listing: the reimport would close the rest
            if not isinstance(items, list) or total is None or not all(isinstance(item, dict) for item in items):
                raise self._unexpected(path)
            if total > cap or offset + len(items) > cap:
                raise too_many(max(total, offset + len(items)))
            if first_total is None:
                first_total = total
            # A later page whose total drops below what was already read is a listing that changed or lies
            elif total < offset:
                raise self._unexpected(path)
            # An empty page before the first page's total: never a reason to close the rest
            if not items and offset < first_total:
                raise self._unexpected(path)
            if pages == 0 and on_first_page is not None:
                on_first_page(items)
            yield from items
            offset += len(items)
            pages += 1
            if offset >= total:
                return
            if pages >= max_pages:
                msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
                raise FetchError(msg)

    @staticmethod
    def _too_many_assets(_count: int) -> FetchError:
        msg = _("Edgescan lists more than %(max)s assets for this API token; the connector stops rather than leave "
                "some out. Use a token of a user who can see fewer assets.") % {"max": MAX_ASSETS}
        return FetchError(msg)

    def _asset_listing(self):
        """
        The usable assets as (id, name), the token proven on this listing's first page. TOKEN_REFUSED for a malformed
        token (nothing sent), a 401 or 403, or a first page that is malformed or names no usable asset.
        """
        if not token_ok(self.ctx.secret):
            raise AuthError(TOKEN_REFUSED)
        proven = []

        def prove(items):
            # Every listing's first page, not only the run's first: a token revoked since must not pass as no asset
            if not any(is_edgescan_id(item.get("id")) for item in items):
                raise AuthError(TOKEN_REFUSED)
            proven.append(True)

        listing = self._pages(ASSETS_PATH, {}, "assets", cap=MAX_ASSETS, too_many=self._too_many_assets,
                              on_first_page=prove)
        while True:
            try:
                item = next(listing)
            except StopIteration:
                if not proven:
                    raise AuthError(TOKEN_REFUSED) from None  # an empty listing proves nothing
                return
            except RateLimited:
                raise  # a rate-limited 403 defers the run; it says nothing about the token
            except (AuthError, MalformedResponse) as exc:
                if not proven:
                    raise AuthError(TOKEN_REFUSED, status=exc.status) from None
                raise
            if is_edgescan_id(item.get("id")):
                yield item["id"], _text(item.get("name"), NAME_MAX) or str(item["id"])

    # the fetcher contract

    def check(self) -> CheckResult:
        records, seen = [], set()
        for asset_id, name in self._asset_listing():
            if asset_id in seen:
                continue
            seen.add(asset_id)
            records.append(DiscoveredRecord(vendor_id=str(asset_id), vendor_name=name,
                                            attributes={"ASSET_ID": str(asset_id), "ASSET_NAME": name}))
        self._assets = records
        return CheckResult(visible=len(records))

    def discover(self) -> list[DiscoveredRecord]:
        # Discover runs right after check: reuse what check listed
        if self._assets is None:
            self.check()
        records, self._assets = self._assets, None
        return records

    def _locate(self, asset_ids: list[int]) -> None:
        """
        Find every asset the record names in the run's listing, reading it further only while one is not yet named
        (never past what this record needs); RecordGone for one the whole listing does not name.
        """
        wanted = set(asset_ids) - self._listed
        while wanted and not self._listing_done:
            if self._listing is None:
                self._listing = self._asset_listing()
            try:
                asset_id, _name = next(self._listing)
            except StopIteration:
                self._listing_done = True
                break
            except BaseException:
                self._listing = None  # a broken listing is read again from its first page, which proves again
                raise
            self._listed.add(asset_id)
            wanted.discard(asset_id)
        if not wanted:
            return
        msg = _("Edgescan has no asset %(asset)s.") % {"asset": ", ".join(str(i) for i in sorted(wanted))}
        raise RecordGone(msg)

    def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report:
        opened_after = opened_after_choice(self.ctx.options)
        if opened_after is None:
            raise FetchError(NO_DATE_CHOICE)
        asset_ids = record_asset_ids(record.vendor_id)
        if asset_ids is None:
            msg = _("The record has no usable Edgescan asset ID.")
            raise RecordGone(msg)
        label = record.vendor_name or record.vendor_id.strip()
        self._locate(asset_ids)
        params = {"c[status]": OPEN}
        if len(asset_ids) == 1:
            params["c[asset_id]"] = str(asset_ids[0])
        else:
            params["c[asset_id_in]"] = ",".join(str(i) for i in asset_ids)
        if opened_after:
            params["c[date_opened_after]"] = opened_after

        def too_many(count):
            msg = _("Edgescan reports %(count)s open vulnerabilities for %(record)s; the connector imports at most "
                    "%(max)s.") % {"count": f"{count:,}", "record": label, "max": f"{MAX_VULNERABILITIES:,}"}
            return FetchError(msg)

        buffer = ReportBuffer(label)
        seen = set()
        allowed = set(asset_ids)
        try:
            for item in self._pages(VULNERABILITIES_PATH, params, "vulnerabilities", cap=MAX_VULNERABILITIES,
                                    too_many=too_many):
                entry = self._entry(item, allowed, label)
                if entry["id"] in seen:
                    continue
                seen.add(entry["id"])
                buffer.add_json_item(entry)
        except BaseException:
            buffer.close()
            raise
        if buffer.count == 0:
            buffer.close()
            return Report(content=subtype.empty_report, file_name=subtype.file_name, count=0)
        return buffer.to_report(subtype.file_name)

    @staticmethod
    def _entry(item: dict, allowed: set[int], label: str) -> dict:
        """
        The report item of one vulnerability. FetchError, before anything is imported, for a vulnerability without a
        usable ID, of an asset the record does not name, or not open.
        """
        try:
            finding_key(item)
        except ValueError as exc:
            raise FetchError(str(exc)) from None
        asset_id = item.get("asset_id")
        if not is_edgescan_id(asset_id) or asset_id not in allowed:
            msg = _("Edgescan returned a vulnerability of another asset for %(record)s.") % {"record": label}
            raise FetchError(msg)
        if item.get("status") != OPEN:
            msg = _("Edgescan returned a vulnerability that is not open for %(record)s.") % {"record": label}
            raise FetchError(msg)
        return {"id": item["id"], "asset_id": asset_id, **{k: item.get(k) for k in FIELDS}}
