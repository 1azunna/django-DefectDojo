"""The fetcher contract and common helpers for FETCH and ASSETS connector engines."""
from __future__ import annotations

import json
import math
import tempfile
import time
import urllib.parse
from collections import UserList
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from django.conf import settings
from django.utils.translation import gettext as _

from dojo.pro.connectors.constants import (
    LOCATION_METADATA_MAX,
    LOCATION_VALUE_MAX,
    MAX_FINDINGS_PER_REPORT,
    MAX_LOCATIONS_PER_RECORD,
    MAX_REPORT_BYTES,
)
from dojo.pro.diagnostics.services import redact_text

if TYPE_CHECKING:
    from collections.abc import Iterable

    import requests

    from dojo.pro.connectors.registry import DiscoveredRecord, SubtypeSpec


@dataclass(frozen=True)
class FetchContext:
    connector_id: int
    label: str
    location: str  # normalised Location URL
    secret: str = field(repr=False)  # decrypted, in memory only; kept out of repr() and logs
    options: dict  # UpstreamConnector.options
    minimum_severity: str
    session: requests.Session  # egress-checked
    deadline: float  # time.monotonic() value at which the operation budget ends
    secret_2: str = field(default="", repr=False)  # the optional second secret, decrypted; in memory only


@dataclass(frozen=True)
class RecordView:  # what a fetcher sees of a record; never an ORM object
    vendor_id: str
    vendor_key_2: str
    vendor_name: str
    kind: str
    attributes: dict


@dataclass(frozen=True)
class CheckResult:
    visible: int  # containers the credentials can see
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class Report:
    content: bytes  # the parser's input
    file_name: str
    count: int | None = None


@dataclass(frozen=True)
class DiscoveredLocation:  # one cloud resource a connector reported for a record (Connector Location Inventory)
    value: str  # the provider resource ID (AWS ARN, Azure resource ID, ...)
    name: str = ""
    resource_type: str = ""
    provider: str = ""
    region: str = ""
    account: str = ""


def location_value(value) -> str | None:
    """
    A vendor string as a location value: "" when there is none (not a string, or blank), None when it cannot be one
    (it holds a NUL byte, which PostgreSQL refuses, or is longer than LOCATION_VALUE_MAX), else the stripped string.
    """
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if "\x00" in value or len(value) > LOCATION_VALUE_MAX:
        return None
    return value


def location_text(value, limit: int) -> str:
    """A vendor string as location metadata: strings only (anything else is ""), NUL bytes removed, cut to limit."""
    if not isinstance(value, str):
        return ""
    return value.replace("\x00", "").strip()[:limit]


class LocationList(UserList):

    """The locations a fetcher hands over for a record, with how many it refused (``skipped``)."""

    skipped = 0


class LocationInventory:

    """
    The distinct locations a fetcher saw for each record while it fetched, keyed by the record's vendor ID.

    Vendor strings are untrusted: a value that cannot be a location (``location_value`` returns None) is dropped and
    counted as skipped, a blank one is ignored, and metadata keeps strings only, without NUL bytes, cut to the model's
    lengths. At most MAX_LOCATIONS_PER_RECORD + 1 are kept per record (read when each is added, so a test can patch
    it): one more than the ceiling is enough for the sync to refuse the record, and memory stays bounded whatever the
    vendor returns.
    """

    def __init__(self):
        self._by_record: dict[str, dict[str, DiscoveredLocation]] = {}
        self._skipped: dict[str, int] = {}

    def add(self, record_key: str, value, **fields) -> None:
        value = location_value(value)
        if value is None:
            self._skipped[record_key] = self._skipped.get(record_key, 0) + 1
            return
        if not value:
            return
        seen = self._by_record.setdefault(record_key, {})
        if value in seen or len(seen) > MAX_LOCATIONS_PER_RECORD:
            return
        seen[value] = DiscoveredLocation(value=value, **{
            key: location_text(fields.get(key), limit) for key, limit in LOCATION_METADATA_MAX.items()})

    def take(self, record_key: str) -> LocationList:
        """The record's locations, removed from the inventory."""
        items = LocationList(self._by_record.pop(record_key, {}).values())
        items.skipped = self._skipped.pop(record_key, 0)
        return items


class FetchError(Exception):

    """Message safe to show to admins, never containing the secret."""

    def __init__(self, message: str, *, status: int | None = None, payload: dict | None = None):
        super().__init__(message)
        self.status = status
        self.payload = payload


class AuthError(FetchError):

    """Credentials refused: the operation fails."""


class RateLimited(FetchError):  # noqa: N818

    """Quota exhausted: this record fails, the run stops, the rest is deferred. ``retry_after``: the raw header."""

    def __init__(self, message: str, *, retry_after: str | None = None, **kwargs):
        super().__init__(message, **kwargs)
        self.retry_after = retry_after


class FeatureDisabled(FetchError):  # noqa: N818

    """The vendor reports this data class off: subtype skipped, nothing closed."""


class RecordGone(FetchError):  # noqa: N818

    """The record's container no longer exists: record MISSING, nothing closed."""


class CrossOriginLink(FetchError):  # noqa: N818

    """A link (Link: next) that points off the connector's origin; ``url`` is the refused link."""

    def __init__(self, message: str, *, url: str):
        super().__init__(message)
        self.url = url


class Fetcher:

    def __init__(self, ctx: FetchContext):
        self.ctx = ctx

    def check(self) -> CheckResult:
        """Authenticate and count what is visible."""
        return CheckResult(visible=0)

    def discover(self) -> Iterable[DiscoveredRecord]:
        """List the vendor's containers as records."""
        return ()

    def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report:
        """FETCH engines only: return one report for a record and subtype."""
        raise NotImplementedError

    def locations(self, record: RecordView) -> list[DiscoveredLocation] | None:
        """
        The cloud resources the vendor reported for the record during this run, or None when the connector reports
        no location inventory (the default). Called once per record after its fetches.
        """
        return None


def get_json(ctx: FetchContext, url: str, *, params=None, headers=None, method: str = "GET", json_body=None,
             return_response: bool = False):
    """Fetch JSON from vendor API respecting redirects, rates, and timeouts."""
    timeout = getattr(settings, "REQUESTS_TIMEOUT", 30)
    current_url = url
    current_params = params
    parsed_origin = urllib.parse.urlsplit(url)
    origin = (parsed_origin.scheme.lower(), parsed_origin.netloc.lower())

    resp = None
    for redirect_idx in range(6):
        resp = ctx.session.request(
            method,
            current_url,
            params=current_params if redirect_idx == 0 else None,
            headers=headers,
            json=json_body if redirect_idx == 0 else None,
            timeout=timeout,
            allow_redirects=False,
        )
        if resp.status_code in {301, 302, 303, 307, 308}:
            loc = resp.headers.get("Location")
            if not loc:
                msg = _("Redirect response missing Location header.")
                raise FetchError(msg)
            new_url = urllib.parse.urljoin(current_url, loc)
            new_origin = urllib.parse.urlsplit(new_url)
            if (new_origin.scheme.lower(), new_origin.netloc.lower()) != origin:
                msg = _("Cross-host redirect to %(url)s is refused.") % {"url": new_url}
                raise FetchError(msg)
            current_url = new_url
            if resp.status_code == 303:
                method = "GET"
                json_body = None
            continue
        break
    else:
        msg = _("Too many redirects.")
        raise FetchError(msg)

    if resp is None:
        msg = _("No response received.")
        raise FetchError(msg)

    payload = None
    if resp.text.strip():
        try:
            payload = resp.json()
        except Exception as exc:
            if resp.status_code < 400:
                msg = _("Expected JSON response from %(url)s but received non-JSON (content-type: %(ct)s).") % {
                    "url": current_url,
                    "ct": resp.headers.get("Content-Type", ""),
                }
                raise FetchError(msg, status=resp.status_code) from exc
            payload = None
    elif resp.status_code < 400 and resp.status_code != 204:
        msg = _("Expected JSON response from %(url)s but received empty body.") % {"url": current_url}
        raise FetchError(msg, status=resp.status_code)

    if resp.status_code == 401:
        msg = _("Authentication failed (401).")
        raise AuthError(msg, status=401, payload=payload)

    remaining = resp.headers.get("X-RateLimit-Remaining") or resp.headers.get("RateLimit-Remaining")
    is_exhausted = remaining is not None and str(remaining).strip() == "0"
    if resp.status_code == 429 or (resp.status_code == 403 and is_exhausted):
        retry_after = resp.headers.get("Retry-After")
        if retry_after:
            msg = _("Rate limit exceeded. Retry after %(retry)s.") % {"retry": retry_after}
        else:
            msg = _("Rate limit exceeded.")
        raise RateLimited(msg, status=resp.status_code, payload=payload, retry_after=retry_after)

    if resp.status_code >= 400:
        redacted_body, _was_redacted = redact_text(resp.text[:200])
        msg = _("API request failed with status %(status)s: %(body)s") % {
            "status": resp.status_code,
            "body": redacted_body,
        }
        raise FetchError(msg, status=resp.status_code, payload=payload)

    data = payload if payload is not None else {}
    if return_response:
        return data, resp
    return data


RETRY_AFTER_MAX = 60  # seconds: a longer Retry-After defers the rest of the run instead of waiting


def retry_after_seconds(exc: RateLimited, maximum: float = RETRY_AFTER_MAX) -> float | None:
    """
    Retry-After in seconds when it is a finite number from 0 to ``maximum``; None otherwise (absent, an HTTP date,
    NaN, infinite, negative or too long), and the caller raises the RateLimited again so the run defers.
    """
    try:
        wait = float(exc.retry_after) if exc.retry_after is not None else None
    except ValueError:
        return None
    if wait is None or not math.isfinite(wait) or not 0 <= wait <= maximum:
        return None
    return wait


def https_root(location: str, api_suffix: str = "") -> str:
    """
    The server root of a Location URL (``api_suffix``, e.g. ``/api``, and trailing slashes removed), scheme
    lower-cased.

    FetchError unless it is an https URL with a host and a valid port, and nothing that could move the secret
    elsewhere or change the request: no user info, query string, fragment, backslash, whitespace or control character.
    """
    cleaned = (location or "").strip().rstrip("/")
    if api_suffix:
        cleaned = cleaned.removesuffix(api_suffix).rstrip("/")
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
    if not hostname or parsed.scheme.lower() != "https":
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


DEFAULT_PORTS = {"http": 80, "https": 443}


def url_origin(url: str) -> tuple[str, str, int | None]:
    """
    (scheme, hostname, port) of an absolute URL, default ports filled in; FetchError for user:pass@, a bad port or a
    URL urlsplit cannot read (a malformed IPv6 host such as https://[invalid/x raises ValueError there).
    """
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        msg = _("A link that cannot be read is refused.")
        raise FetchError(msg) from None
    try:
        port = parts.port
    except ValueError:
        port = -1
    if port == -1 or parts.username is not None or parts.password is not None:
        msg = _("A link that carries credentials or an invalid port is refused.")
        raise FetchError(msg)
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").lower(), port or DEFAULT_PORTS.get(scheme)


def require_same_origin(url: str, base_url: str) -> None:
    """Raise CrossOriginLink unless url has base_url's scheme, host and port, so credentials never go to another host."""
    if url_origin(url) != url_origin(base_url):
        msg = _("The link to %(host)s is refused: it is not on the connector's host.") % {
            "host": urllib.parse.urlsplit(url).hostname or url,
        }
        raise CrossOriginLink(msg, url=url)


def report_too_large_error(record_label: str) -> FetchError:
    msg = _("The report for %(record)s is larger than 50 MB. Narrow it with Minimum Severity or the connector's import options.") % {
        "record": record_label,
    }
    return FetchError(msg)


def too_many_findings_error(record_label: str, max_items: int) -> FetchError:
    msg = _("The report for %(record)s has more than %(max)s findings. Narrow it with Minimum Severity or the connector's import options.") % {
        "record": record_label,
        "max": max_items,
    }
    return FetchError(msg)


def paginate_link(ctx: FetchContext, url: str, params=None, *, max_pages: int = 100, headers=None):
    """RFC 8288 Link: <...>; rel="next" pagination; a next link to another origin raises FetchError."""
    current_url = url
    current_params = params
    page_count = 0

    while True:
        if time.monotonic() > ctx.deadline:
            msg = _("The run used its time budget before this record finished.")
            raise FetchError(msg)

        data, resp = get_json(ctx, current_url, params=current_params, headers=headers, return_response=True)
        if isinstance(data, list):
            yield from data
        elif isinstance(data, dict):
            yield data

        next_url = resp.links.get("next", {}).get("url") if hasattr(resp, "links") else None
        if not next_url:
            break

        page_count += 1
        if page_count >= max_pages:
            msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
            raise FetchError(msg)

        next_url = urllib.parse.urljoin(current_url, next_url)
        require_same_origin(next_url, url)
        current_url = next_url
        current_params = None


def paginate_token(ctx: FetchContext, url: str, params=None, *, items_field: str = "items",
                   page_token_param: str = "pageToken",  # noqa: S107
                   next_token_field: str = "nextPageToken",  # noqa: S107
                   max_pages: int = 100, headers=None):
    """Google pageToken/nextPageToken pagination."""
    current_params = dict(params or {})
    page_count = 0

    while True:
        if time.monotonic() > ctx.deadline:
            msg = _("The run used its time budget before this record finished.")
            raise FetchError(msg)

        data = get_json(ctx, url, params=current_params, headers=headers)
        if isinstance(data, dict):
            yield from data.get(items_field) or []
            next_token = data.get(next_token_field)
            if not next_token:
                break
            page_count += 1
            if page_count >= max_pages:
                msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
                raise FetchError(msg)
            current_params[page_token_param] = next_token
        else:
            break


def dig(data, path: str):
    """The value at a dotted path such as ``result.issues``; None when any step is missing or not an object."""
    for part in path.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(part)
    return data


def paginate_page(ctx: FetchContext, url: str, params=None, *, items_path: str = "result",
                  total_path: str | None = None, page_param: str = "page", per_page_param: str = "per_page",
                  max_pages: int = 100, headers=None, on_page=None):
    """
    Cloudflare page/per_page pagination.

    Items are read at the dotted ``items_path``. Stops at ``result_info.total_pages`` when the response has it,
    otherwise once the items seen reach the total (read at the dotted ``total_path``, else
    ``result_info.total_count``), or when a page comes back short. ``on_page(data)`` sees every page's body first.
    """
    current_params = dict(params or {})
    current_page = int(current_params.get(page_param, 1))
    items_seen = 0
    page_count = 0

    while True:
        if time.monotonic() > ctx.deadline:
            msg = _("The run used its time budget before this record finished.")
            raise FetchError(msg)

        data = get_json(ctx, url, params=current_params, headers=headers)
        if on_page is not None:
            on_page(data)
        if isinstance(data, dict):
            items = dig(data, items_path) or []
            result_info = data.get("result_info") or {}
        elif isinstance(data, list):
            items = data
            result_info = {}
        else:
            items = []
            result_info = {}
        if not isinstance(items, list):
            msg = _("Expected a list at %(path)s in the response from %(url)s.") % {"path": items_path, "url": url}
            raise FetchError(msg)
        if not isinstance(result_info, dict):
            result_info = {}

        yield from items
        items_seen += len(items)

        total_pages = result_info.get("total_pages")
        # result_info.count is the size of this page, not a total
        total_count = dig(data, total_path) if total_path else result_info.get("total_count")
        per_page = int(current_params.get(per_page_param, 50))

        if total_pages is not None and current_page >= total_pages:
            break
        if total_count is not None and items_seen >= total_count:
            break
        if len(items) < per_page:
            break

        page_count += 1
        if page_count >= max_pages:
            msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
            raise FetchError(msg)

        current_page += 1
        current_params[page_param] = current_page


def graphql_pages(ctx: FetchContext, url: str, query: str, variables=None, *,
                  connection_path: str | list[str], headers=None, max_pages: int = 100):
    """Relay pageInfo { hasNextPage endCursor } GraphQL pagination."""
    current_vars = dict(variables or {})
    page_count = 0
    parts = connection_path.split(".") if isinstance(connection_path, str) else list(connection_path)

    while True:
        if time.monotonic() > ctx.deadline:
            msg = _("The run used its time budget before this record finished.")
            raise FetchError(msg)

        data = get_json(ctx, url, method="POST", json_body={"query": query, "variables": current_vars}, headers=headers)
        if isinstance(data, dict) and data.get("errors"):
            msg = _("GraphQL errors: %(errors)s") % {
                "errors": redact_text(str(data["errors"])[:200])[0],
            }
            raise FetchError(msg, payload={"errors": data["errors"]})

        curr = data
        if isinstance(curr, dict) and "data" in curr and (not parts or parts[0] != "data"):
            curr = curr.get("data")
        if not isinstance(curr, dict):
            msg = _("GraphQL response missing data field.")
            raise FetchError(msg, payload=data)

        for p in parts:
            if not isinstance(curr, dict) or p not in curr or curr[p] is None:
                msg = _("GraphQL connection path %(path)s not found in response.") % {"path": connection_path}
                raise FetchError(msg, payload=data)
            curr = curr[p]

        if not isinstance(curr, dict):
            msg = _("GraphQL connection path %(path)s is not an object.") % {"path": connection_path}
            raise FetchError(msg, payload=data)

        page_info = curr.get("pageInfo")
        if not isinstance(page_info, dict):
            msg = _("GraphQL connection path %(path)s missing pageInfo.") % {"path": connection_path}
            raise FetchError(msg, payload=data)

        has_next = page_info.get("hasNextPage")
        cursor = page_info.get("endCursor")

        items = curr.get("edges") if "edges" in curr else curr.get("nodes")
        if items is None or not isinstance(items, list):
            msg = _("GraphQL connection path %(path)s missing edges or nodes list.") % {"path": connection_path}
            raise FetchError(msg, payload=data)

        yield from items

        if not has_next or not cursor:
            break

        page_count += 1
        if page_count >= max_pages:
            msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
            raise FetchError(msg)

        current_vars["after"] = cursor


class ReportBuffer:

    """
    Collects JSON items or raw bytes in a SpooledTemporaryFile(max_size=5 * 1024 * 1024).

    Raises FetchError past MAX_REPORT_BYTES or MAX_FINDINGS_PER_REPORT.
    """

    def __init__(self, record_label: str = "record", *, max_bytes: int | None = None,
                 max_items: int | None = None):
        self.record_label = record_label
        # Resolved per instance, so the module constants stay patchable in tests.
        self.max_bytes = MAX_REPORT_BYTES if max_bytes is None else max_bytes
        self.max_items = MAX_FINDINGS_PER_REPORT if max_items is None else max_items
        self.file = tempfile.SpooledTemporaryFile(max_size=5 * 1024 * 1024, mode="w+b")  # noqa: SIM115
        self.bytes_written = 0
        self.count = 0
        self._is_json_array = False
        self._first_item = True

    def _count_item(self) -> None:
        self.count += 1
        if self.count > self.max_items:
            raise too_many_findings_error(self.record_label, self.max_items)

    def add_json_item(self, item: dict | list) -> None:
        self._count_item()
        if not self._is_json_array:
            self._write(b"[\n")
            self._is_json_array = True
        if not self._first_item:
            self._write(b",\n")
        self._first_item = False
        chunk = json.dumps(item).encode("utf-8")
        self._write(chunk)

    def add_row(self, chunk: bytes) -> None:
        """Write one data row (for example a CSV line), counted against max_items."""
        self._count_item()
        self._write(chunk)

    def write_chunk(self, chunk: bytes) -> None:
        self._write(chunk)

    def write(self, chunk: bytes) -> None:
        self._write(chunk)

    def _write(self, chunk: bytes) -> None:
        self.bytes_written += len(chunk)
        if self.bytes_written > self.max_bytes:
            raise report_too_large_error(self.record_label)
        self.file.write(chunk)

    def to_report(self, file_name: str = "report.json") -> Report:
        if self._is_json_array:
            self._write(b"\n]")
            self._is_json_array = False
        self.file.seek(0)
        content = self.file.read()
        self.close()
        return Report(content=content, file_name=file_name, count=self.count)

    def close(self) -> None:
        self.file.close()
