"""
Bugcrowd connector fetcher (native, after upstream 3.6.0 removed the OSS Bugcrowd API importer; owner decision
2026-12-08).

Records are the programs the token can see (``GET /programs``), as on Pro ("Each Bugcrowd program becomes a Record"),
keyed by the program code as records saved before upstream 3.6.0 are; such a record may also name a target. A sync
finds the record's program by its exact code and writes one JSON report of its non-duplicate submissions
(``GET /submissions?filter[program]=<code>&filter[duplicate]=false``, plus ``filter[target]`` for a record pinned to
a target and ``filter[blocked_by]=none`` when Skip Blocked Submissions is on, as the removed importer and Pro filter);
``dojo.pro.connectors.parsers.bugcrowd`` turns it into findings. Submissions in a state the connector's Submission
States leave out, Triaging ones and ones marked duplicate are left out of the report; a state the connector does not
know fails the record.

Authentication is Bugcrowd's ``Authorization: Token <username>:<password>`` with ``Accept: application/vnd.bugcrowd+json``
on every request. Before anything is listed, the token is proven: ``GET /organizations`` must name at least one
organization (an object of type ``organization`` with a Bugcrowd ID); a 401, a 403 or an answer with none is
TOKEN_REFUSED, so a caller the server does not know, answered with empty lists, never syncs (and never closes) and
Discover marks nothing missing. A token that is not ``<username>:<password>`` in visible ASCII of at most SECRET_MAX
characters is refused before it is sent.

Every request goes through ``base.get_json`` (no redirect to another host) and only to the configured server: the
connector pages by its own ``page[limit]``/``page[offset]`` and never follows ``links`` from a response. Listings page
up to ``meta.total_hits``; a page that fails, is not JSON, lacks its ``data`` list, holds a non-object item or a
malformed ``included``, ends early, or a total (or the items actually returned) above the cap raises, so the record's
import never runs and nothing is closed. Each submission must name the record's program (``relationships.program``,
the ID the program lookup found) and, for a record pinned to a target, that target (``relationships.target``,
resolved by type and ID through ``included``); a missing or null relationship fails closed. A 429 with a Retry-After of
at most 60 s is retried up to MAX_RETRIES times within the run's budget; otherwise RateLimited defers the rest.

Sources (accessed 2026-12-09): https://docs.bugcrowd.com/api/getting-started/ (Token <username>:<password>, 60 requests
a minute per IP address, IP allowlists), https://docs.bugcrowd.com/api/headers/ (the required Accept header),
https://docs.bugcrowd.com/api/usage/ (page[limit] 0-100, page[offset] at most 9900 before API version 2025-04-23,
links.next, include, filter[duplicate], filter[blocked_by]), https://docs.defectdojo.com/connectors/toolreference/bugcrowd/
(Pro: programs as records, Location https://api.bugcrowd.com, Submission States, Skip Blocked Submissions, the state
mapping); the removed OSS importer (dojo/tools/api_bugcrowd at 6156006d0^: filter[program] with the program code,
filter[target] with the target name, the submission fields). Bugcrowd's API reference, errors, pagination and
rate-limit pages answered 404, so the organizations endpoint, ``meta.total_hits`` on a root listing and
``sort=submitted-asc`` follow the JSON:API conventions those pages describe and are not confirmed by a live server.
"""
from __future__ import annotations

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
from dojo.pro.connectors.parsers.bugcrowd import STATES, TRIAGING, finding_key, is_bugcrowd_id
from dojo.pro.connectors.registry import DiscoveredRecord

if TYPE_CHECKING:
    from dojo.pro.connectors.fetchers.base import RecordView
    from dojo.pro.connectors.registry import SubtypeSpec

PAGE_SIZE = 100  # the largest page[limit] Bugcrowd serves
MAX_PROGRAMS = 10_000  # a Discover (or a program lookup) that lists more fails rather than leaving the rest out
MAX_SUBMISSIONS = 10_000  # page[offset] stops at 9,900 before API version 2025-04-23
MAX_RETRIES = 2
SECRET_MAX = 900  # characters, as the Secret field allows
RECORD_KEY_MAX = 200  # UpstreamRecord.vendor_id / vendor_name: a longer code is never cut into another program's
NAME_MAX = 200
ACCEPT = "application/vnd.bugcrowd+json"
PROGRAMS_PATH = "/programs"
SUBMISSIONS_PATH = "/submissions"
# What the report keeps of a submission's attributes (the parser reads these)
ATTRIBUTES = ("title", "description", "remediation_advice", "severity", "state", "submitted_at", "bug_url", "vrt_id")

TOKEN_REFUSED = _("Bugcrowd did not accept the API token, or this server's address is not on the token's allowlist. "
                  "Create a new API token, in the form username:password, and save it on the connector.")
RATE_LIMITED = _("Rate limit exceeded at Bugcrowd.")
NO_STATES = _("Choose the Submission States on the connector's edit page before it can sync.")


def bugcrowd_server(location: str) -> str:
    """The API root of a Location URL, scheme lower-cased; FetchError unless base.https_root accepts it."""
    return https_root(location)


def token_ok(secret) -> bool:
    """A Bugcrowd API token: ``<username>:<password>``, both non-empty, visible ASCII, at most SECRET_MAX long."""
    if not isinstance(secret, str) or not 3 <= len(secret) <= SECRET_MAX:
        return False
    if any(not 0x21 <= ord(ch) <= 0x7E for ch in secret):
        return False
    username, sep, password = secret.partition(":")
    return bool(sep and username and password)


def selected_states(options: dict) -> list[str] | None:
    """
    The stored Submission States the connector knows, or None when there are none (a connector saved before upstream
    3.6.0, or a stored value that is not a list of known states): the sync then refuses to run.
    """
    value = (options or {}).get("submission_states")
    if not isinstance(value, (list, tuple)):
        return None
    return [s for s in STATES if s in value] or None


def _text(value) -> str:
    return value if isinstance(value, str) else ""


def _relation(item: dict, name: str) -> tuple[str, str] | None:
    """(type, id) of a submission's to-one relationship, or None when it is missing, null or malformed."""
    data = dig(item, f"relationships.{name}.data")
    if not isinstance(data, dict) or not isinstance(data.get("type"), str) or not is_bugcrowd_id(data.get("id")):
        return None
    return data["type"], data["id"]


class BugcrowdFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        self.api = bugcrowd_server(ctx.location)
        self._proven = False
        self._first_program_page = None

    def _call(self, url: str, params: dict):
        """
        get_json with the token, retrying a 429 whose Retry-After is usable within the run's budget.

        Every error leaves with a fixed message (status and path only): a vendor's error body, its Content-Type or a
        redirect Location never reaches op.errors, logs or diagnostics, since a server (a hostile or mistyped Location
        included) may echo the token, or a part of it cut at any length, which no redaction pattern can recognise.
        """
        headers = {"Authorization": f"Token {self.ctx.secret}", "Accept": ACCEPT}
        path = urllib.parse.urlsplit(url).path.removeprefix(urllib.parse.urlsplit(self.api).path) or "/"
        attempt = 0
        while True:
            try:
                return get_json(self.ctx, url, params=params, headers=headers)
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
                    msg = _("Bugcrowd answered %(path)s with HTTP %(status)s.") % {"path": path, "status": exc.status}
                else:
                    msg = _("Bugcrowd returned an unusable response from %(path)s.") % {"path": path}
                raise FetchError(msg, status=exc.status) from None

    def _prove(self) -> None:
        """Once per run: the token must belong to at least one Bugcrowd organization, else TOKEN_REFUSED."""
        if self._proven:
            return
        if not token_ok(self.ctx.secret):
            raise AuthError(TOKEN_REFUSED)
        try:
            data = self._call(f"{self.api}/organizations", {"page[limit]": PAGE_SIZE, "page[offset]": 0})
        except RateLimited:
            raise  # a rate-limited 403 defers the run; it says nothing about the token
        except AuthError:
            raise AuthError(TOKEN_REFUSED) from None
        except FetchError as exc:
            if exc.status == 403:
                raise AuthError(TOKEN_REFUSED, status=403) from None
            raise
        organizations = data.get("data") if isinstance(data, dict) else None
        if not isinstance(organizations, list) or not any(
                isinstance(org, dict) and org.get("type") == "organization" and is_bugcrowd_id(org.get("id"))
                for org in organizations):
            raise AuthError(TOKEN_REFUSED)
        self._proven = True

    def _get(self, path: str, params: dict) -> dict:
        self._prove()
        data = self._call(f"{self.api}{path}", params)
        if not isinstance(data, dict):
            raise self._unexpected(path)
        return data

    @staticmethod
    def _unexpected(path: str) -> FetchError:
        msg = _("Bugcrowd returned an unexpected response from %(path)s.") % {"path": path}
        return FetchError(msg)

    @staticmethod
    def _total(data: dict) -> int | None:
        """meta.total_hits when it is a non-negative integer (not a bool), else None."""
        total = dig(data, "meta.total_hits")
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            return None
        return total

    def _pages(self, path: str, params: dict, *, cap: int, too_many, first: dict | None = None):
        """
        Page through a listing (page[limit]/page[offset] up to meta.total_hits), yielding (item, included index).
        FetchError on a malformed or short page, and ``too_many(total)`` when the total, or the items actually
        returned (a total can lie), go above ``cap``. ``links`` in the response are never followed.
        """
        offset = 0
        pages = 0
        first_total = None
        max_pages = cap // PAGE_SIZE + 2
        while True:
            if time.monotonic() > self.ctx.deadline:
                msg = _("The run used its time budget before this record finished.")
                raise FetchError(msg)
            data = first if pages == 0 and first is not None else self._get(
                path, {**params, "page[limit]": PAGE_SIZE, "page[offset]": offset})
            items = data.get("data")
            included = data.get("included", [])
            total = self._total(data)
            # A short or malformed page must never pass as the whole listing: the reimport would close the rest
            if (not isinstance(items, list) or total is None or not all(isinstance(item, dict) for item in items)
                    or not isinstance(included, list) or not all(isinstance(inc, dict) for inc in included)):
                raise self._unexpected(path)
            if total > cap or offset + len(items) > cap:
                raise too_many(max(total, offset + len(items)))
            if first_total is None:
                first_total = total
            # A later page whose total drops below what was already read, or an empty page before the first
            # page's total, is a listing that changed or lies: never a reason to close the rest
            elif total < offset or (not items and offset < first_total):
                raise self._unexpected(path)
            index = {(inc.get("type"), inc.get("id")): inc for inc in included
                     if isinstance(inc.get("type"), str) and isinstance(inc.get("id"), str)}
            for item in items:
                yield item, index
            offset += len(items)
            pages += 1
            if offset >= total:
                break
            if not items:
                raise self._unexpected(path)
            if pages >= max_pages:
                msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": max_pages}
                raise FetchError(msg)

    @staticmethod
    def _too_many_programs(_total: int) -> FetchError:
        msg = _("Bugcrowd lists more than %(max)s programs for this token; the connector stops rather than leave some "
                "out. Use a token that can see fewer programs.") % {"max": MAX_PROGRAMS}
        return FetchError(msg)

    @staticmethod
    def _program_fields(program: dict) -> tuple[str, str] | None:
        """(code, name) of a usable program item, else None."""
        attrs = program.get("attributes")
        if program.get("type") != "program" or not is_bugcrowd_id(program.get("id")) or not isinstance(attrs, dict):
            return None
        code = _text(attrs.get("code")).strip()
        if not code or len(code) > RECORD_KEY_MAX or "\x00" in code:
            return None
        name = _text(attrs.get("name")).replace("\x00", "").strip()[:NAME_MAX] or code
        return code, name

    # the fetcher contract

    def check(self) -> CheckResult:
        first = self._get(PROGRAMS_PATH, {"page[limit]": PAGE_SIZE, "page[offset]": 0})
        total = self._total(first)
        if not isinstance(first.get("data"), list) or total is None:
            raise self._unexpected(PROGRAMS_PATH)
        self._first_program_page = first
        return CheckResult(visible=total)

    def discover(self) -> list[DiscoveredRecord]:
        records = []
        # Discover runs right after check: reuse the first page check read
        first, self._first_program_page = self._first_program_page, None
        for program, _included in self._pages(PROGRAMS_PATH, {}, cap=MAX_PROGRAMS, too_many=self._too_many_programs,
                                               first=first):
            fields = self._program_fields(program)
            if fields is None:
                continue  # it could not be synced by its code
            code, name = fields
            records.append(DiscoveredRecord(vendor_id=code, vendor_name=name, attributes={
                "PROGRAM_ID": program["id"], "PROGRAM_CODE": code, "PROGRAM_NAME": name}))
        return records

    def _program(self, code: str) -> str:
        """The ID of the program whose code is exactly ``code``; RecordGone when there is none."""
        if not code.strip():
            msg = _("The record has no Bugcrowd program code.")
            raise RecordGone(msg)
        for program, _included in self._pages(PROGRAMS_PATH, {}, cap=MAX_PROGRAMS, too_many=self._too_many_programs):
            attrs = program.get("attributes")
            if isinstance(attrs, dict) and _text(attrs.get("code")).strip() == code:
                if program.get("type") != "program" or not is_bugcrowd_id(program.get("id")):
                    raise self._unexpected(PROGRAMS_PATH)
                return program["id"]
        msg = _("Bugcrowd has no program with the code %(code)s.") % {"code": code}
        raise RecordGone(msg)

    def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report:
        states = selected_states(self.ctx.options)
        if states is None:
            raise FetchError(NO_STATES)
        code = record.vendor_id.strip()
        target = record.vendor_key_2.strip()
        label = record.vendor_name or code
        program_id = self._program(code)
        params = {"filter[program]": code, "filter[duplicate]": "false", "include": "target", "sort": "submitted-asc"}
        if target:
            params["filter[target]"] = target
        if (self.ctx.options or {}).get("skip_blocked") is True:
            params["filter[blocked_by]"] = "none"

        def too_many(total):
            msg = _("Bugcrowd reports %(total)s submissions for %(record)s; the connector imports at most %(max)s. "
                    "Pin the record to a target or narrow the Submission States.") % {
                "total": total, "record": label, "max": f"{MAX_SUBMISSIONS:,}"}
            return FetchError(msg)

        buffer = ReportBuffer(label)
        seen = set()
        try:
            for item, included in self._pages(SUBMISSIONS_PATH, params, cap=MAX_SUBMISSIONS, too_many=too_many):
                entry = self._entry(item, included, program_id, target, label)
                if entry is None or entry["id"] in seen or entry["attributes"]["state"] not in states:
                    continue
                seen.add(entry["id"])
                buffer.add_json_item({**entry, "dd_program": code})
        except BaseException:
            buffer.close()
            raise
        if buffer.count == 0:
            buffer.close()
            return Report(content=subtype.empty_report, file_name=subtype.file_name, count=0)
        return buffer.to_report(subtype.file_name)

    @staticmethod
    def _entry(item: dict, included: dict, program_id: str, target: str, label: str) -> dict | None:
        """
        The report item of one submission, or None when it is left out (Triaging, or marked duplicate). FetchError,
        before anything is imported, for a submission without a usable ID, of another program or target, or in a
        state the connector does not know.
        """
        try:
            uid = finding_key(item)
        except ValueError as exc:
            raise FetchError(str(exc)) from None
        if _relation(item, "program") != ("program", program_id):
            msg = _("Bugcrowd returned a submission of another program for %(record)s.") % {"record": label}
            raise FetchError(msg)
        target_name = ""
        relation = _relation(item, "target")
        if relation is not None and relation[0] == "target":
            target_name = _text(dig(included.get(relation), "attributes.name")).strip()
        if target and target_name != target:
            msg = _("Bugcrowd returned a submission of another target for %(record)s.") % {"record": label}
            raise FetchError(msg)
        attrs = item["attributes"]
        state = attrs.get("state")
        if state == TRIAGING or attrs.get("duplicate") is True:
            return None
        if state not in STATES:
            msg = _("Bugcrowd returned a submission in a state the connector does not know (%(record)s).") % {
                "record": label}
            raise FetchError(msg)
        return {"id": uid, "type": "submission", "attributes": {k: attrs.get(k) for k in ATTRIBUTES},
                "dd_target": target_name}
