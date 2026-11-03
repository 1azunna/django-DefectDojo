"""
Cloudflare Security Center insights fetcher.

Accounts and zones are discovered from the API token. One insights listing per account per operation is cached on the
fetcher and split into one record per zone (matched through ``payload.zone_tag``) plus one account-level record for
insights not tied to a zone. Only open insights are kept (``dismissed=false``, ``status != "resolved"``); each record's
report is its slice of the listing, with every insight exactly as the API returned it, for the OSS Cloudflare Insights
parser. Every request goes through ``base.get_json`` / ``base.paginate_page`` on the egress-checked ``ctx.session``
with a Bearer token, so the token never follows a redirect to another host.
"""
from __future__ import annotations

import json
import urllib.parse

from django.utils.translation import gettext as _

from dojo.pro.connectors.constants import RecordKind
from dojo.pro.connectors.fetchers.base import (
    AuthError,
    CheckResult,
    Fetcher,
    FetchError,
    RateLimited,
    ReportBuffer,
    get_json,
    paginate_page,
)
from dojo.pro.connectors.registry import DiscoveredRecord
from dojo.pro.diagnostics.services import redact_text

CLOUDFLARE_API = "https://api.cloudflare.com/client/v4"
ACCOUNTS_PER_PAGE = 50  # the API's maximum for /accounts and /zones
INSIGHTS_PER_PAGE = 1000  # the API's maximum for the insights listing
MAX_PAGES = 100  # complete-or-raise: 100,000 insights or 5,000 accounts or zones per account
ZONE_PREFIX = "zone:"
ACCOUNT_PREFIX = "account:"
# Statuses treated as a refused token (400 covers a malformed Authorization header; not checked against the live API)
REFUSED_STATUSES = {400, 401, 403}

TOKEN_REFUSED = _("Cloudflare refused the API token. Use an API token (My Profile > API Tokens), not the Global API "
                  "Key.")


def cloudflare_api_base(location: str) -> str:
    """The fixed API base; FetchError for any other Location, so the token is only ever sent to Cloudflare."""
    cleaned = (location or "").strip().rstrip("/")
    if cleaned != CLOUDFLARE_API:
        msg = _("The Cloudflare connector only connects to %(url)s.") % {"url": CLOUDFLARE_API}
        raise FetchError(msg)
    return cleaned


def error_message(payload) -> str:
    """The first ``errors[].message`` of a Cloudflare response envelope, redacted; empty when there is none."""
    errors = payload.get("errors") if isinstance(payload, dict) else None
    first = errors[0] if isinstance(errors, list) and errors and isinstance(errors[0], dict) else {}
    text, _was_redacted = redact_text(str(first.get("message") or "").strip()[:200])
    return text


def check_envelope(data) -> None:
    """A response with ``success: false`` raises FetchError with Cloudflare's first error message."""
    if not isinstance(data, dict):
        msg = _("Cloudflare returned an unexpected response.")
        raise FetchError(msg)
    if data.get("success") is False:
        message = error_message(data)
        msg = (_("Cloudflare returned an error: %(message)s") % {"message": message} if message
               else _("Cloudflare reported the request as unsuccessful."))
        raise FetchError(msg, payload=data)


def reworded(exc: FetchError) -> FetchError:
    """The same error class, with Cloudflare's own first error message when the body carries one."""
    message = error_message(exc.payload)
    if not message:
        return exc
    msg = _("Cloudflare returned an error: %(message)s") % {"message": message}
    return type(exc)(msg, status=exc.status, payload=exc.payload)


def is_open(insight) -> bool:
    return (isinstance(insight, dict) and insight.get("dismissed") is not True
            and str(insight.get("status") or "").lower() != "resolved")


def zone_tag(insight: dict) -> str:
    payload = insight.get("payload") if isinstance(insight.get("payload"), dict) else {}
    return str(payload.get("zone_tag") or "")


class CloudflareFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        self.base = cloudflare_api_base(ctx.location)
        self.headers = {"Authorization": f"Bearer {ctx.secret}", "Accept": "application/json"}
        self._accounts: list[dict] | None = None
        self._insights: dict[str, list[dict] | FetchError] = {}
        self._zones: dict[str, dict[str, str]] = {}

    def __repr__(self):
        return f"<CloudflareFetcher connector={self.ctx.connector_id}>"

    # requests

    def _get(self, path: str, params=None):
        try:
            data = get_json(self.ctx, f"{self.base}{path}", params=params, headers=self.headers)
        except FetchError as exc:
            raise reworded(exc) from exc
        check_envelope(data)
        return data

    def _pages(self, path: str, params: dict, **kwargs):
        try:
            yield from paginate_page(self.ctx, f"{self.base}{path}", params, max_pages=MAX_PAGES,
                                     headers=self.headers, on_page=check_envelope, **kwargs)
        except FetchError as exc:
            raise reworded(exc) from exc

    # accounts, zones and insights, each listed once per operation

    def accounts(self) -> list[dict]:
        if self._accounts is None:
            self._accounts = [a for a in self._pages("/accounts", {"per_page": ACCOUNTS_PER_PAGE})
                              if isinstance(a, dict) and a.get("id")]
        return self._accounts

    def insights(self, account_id: str) -> list[dict]:
        """The account's open insights; a failed listing is cached too, so it is requested once per operation."""
        if account_id not in self._insights:
            path = f"/accounts/{urllib.parse.quote(account_id, safe='')}/security-center/insights"
            params = {"dismissed": "false", "per_page": INSIGHTS_PER_PAGE}
            try:
                self._insights[account_id] = [i for i in self._pages(path, params, items_path="result.issues",
                                                                     total_path="result.count") if is_open(i)]
            except FetchError as exc:
                self._insights[account_id] = exc
        cached = self._insights[account_id]
        if isinstance(cached, FetchError):
            raise cached
        return cached

    def zone_names(self, account_id: str) -> dict[str, str]:
        if account_id not in self._zones:
            self._zones[account_id] = {
                str(z["id"]): str(z.get("name") or z["id"])
                for z in self._pages("/zones", {"account.id": account_id, "per_page": ACCOUNTS_PER_PAGE})
                if isinstance(z, dict) and z.get("id")}
        return self._zones[account_id]

    # the fetcher contract

    def check(self) -> CheckResult:
        try:
            verified = self._get("/user/tokens/verify")
        except RateLimited:
            raise
        except FetchError as exc:
            if exc.status not in REFUSED_STATUSES:
                raise
            verified = None
        warnings = ()
        if verified is None:
            # An account-owned token verifies at /accounts/<id>/tokens/verify instead: accept the token only if it
            # can still list accounts
            try:
                self.accounts()
            except RateLimited:
                raise
            except FetchError as exc:
                if exc.status in REFUSED_STATUSES:
                    raise AuthError(TOKEN_REFUSED, status=exc.status) from exc
                raise
            warnings = (_("The token did not verify as a user token; it was accepted because it can list accounts."),)
        else:
            status = str((verified.get("result") or {}).get("status") or "")
            if status != "active":
                msg = _("The Cloudflare API token is %(status)s.") % {"status": status or _("not active")}
                raise AuthError(msg)
        return CheckResult(visible=len(self.accounts()), warnings=warnings)

    def discover(self) -> list[DiscoveredRecord]:
        records = []
        for account in self.accounts():
            account_id = str(account["id"])
            account_name = str(account.get("name") or account_id)
            insights = self.insights(account_id)
            tags = sorted({zone_tag(i) for i in insights} - {""})
            names = self.zone_names(account_id) if tags else {}
            for tag in tags:
                zone_name = names.get(tag, tag)
                records.append(DiscoveredRecord(
                    vendor_id=f"{ZONE_PREFIX}{tag}", vendor_name=zone_name, kind=RecordKind.PROJECT,
                    attributes={"ACCOUNT_ID": account_id, "ACCOUNT_NAME": account_name, "ZONE_ID": tag,
                                "ZONE_NAME": zone_name, "SCOPE": "zone"}))
            if any(not zone_tag(i) for i in insights):
                records.append(DiscoveredRecord(
                    vendor_id=f"{ACCOUNT_PREFIX}{account_id}", vendor_name=f"{account_name} (account)",
                    kind=RecordKind.TENANT,
                    attributes={"ACCOUNT_ID": account_id, "ACCOUNT_NAME": account_name, "ZONE_ID": "",
                                "ZONE_NAME": "", "SCOPE": "account"}))
        return records

    def _slice(self, record) -> list[dict]:
        if record.vendor_id.startswith(ACCOUNT_PREFIX):
            account_id = record.vendor_id.removeprefix(ACCOUNT_PREFIX)
            return [i for i in self.insights(account_id) if not zone_tag(i)]
        if record.vendor_id.startswith(ZONE_PREFIX):
            tag = record.vendor_id.removeprefix(ZONE_PREFIX)
            account_id = str((record.attributes or {}).get("ACCOUNT_ID") or "")
            # A record added by hand has no account attribute: look through every account the token sees
            account_ids = [account_id] if account_id else [str(a["id"]) for a in self.accounts()]
            return [i for aid in account_ids for i in self.insights(aid) if zone_tag(i) == tag]
        msg = _("%(record)s is not a Cloudflare zone or account record.") % {"record": record.vendor_name}
        raise FetchError(msg)

    def fetch(self, record, subtype):
        buffer = ReportBuffer(record.vendor_name)
        buffer.write_chunk(b"[")
        for idx, insight in enumerate(self._slice(record)):
            buffer.add_row((b", " if idx else b"") + json.dumps(insight).encode("utf-8"))
        buffer.write_chunk(b"]")
        return buffer.to_report(subtype.file_name)
