"""GitHub connector fetchers: GitHub Advanced Security (findings) and GitHub (assets)."""
from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from django.conf import settings
from django.utils.translation import gettext as _

from dojo.pro.connectors.fetchers import base
from dojo.pro.connectors.fetchers.base import (
    AuthError,
    CheckResult,
    FeatureDisabled,
    Fetcher,
    FetchError,
    RateLimited,
    Report,
    ReportBuffer,
    require_same_origin,
)
from dojo.pro.connectors.registry import DiscoveredRecord
from dojo.pro.diagnostics.services import redact_text

if TYPE_CHECKING:
    import requests

    from dojo.pro.connectors.fetchers.base import FetchContext, RecordView
    from dojo.pro.connectors.registry import SubtypeSpec

DEPENDABOT_QUERY = """
query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    url
    vulnerabilityAlerts(first: 100, after: $after, states: [OPEN]) {
      pageInfo {
        hasNextPage
        endCursor
      }
      nodes {
        id
        number
        state
        createdAt
        vulnerableManifestPath
        vulnerableRequirements
        dependabotUpdate {
          pullRequest {
            permalink
          }
        }
        securityVulnerability {
          severity
          package {
            name
            ecosystem
          }
          vulnerableVersionRange
          firstPatchedVersion {
            identifier
          }
          advisory {
            ghsaId
            summary
            description
            identifiers {
              type
              value
            }
            references {
              url
            }
            cvssSeverities {
              cvssV3 {
                score
                vectorString
              }
            }
            cwes(first: 10) {
              nodes {
                cweId
              }
            }
            epss {
              percentage
              percentile
            }
          }
        }
      }
    }
  }
}
"""


GHE_COM_API_HOST = re.compile(r"^api\.[a-z0-9-]+\.ghe\.com$")


def github_graphql_url(location: str) -> str:
    """
    Map a connector Location URL to its GraphQL endpoint; raise FetchError for anything else.

    Every accepted form, and so the REST base derived from the same location, must be https: the token
    travels as a Bearer header on both.
    """
    rest_base = location.rstrip("/")
    parsed = urlparse(rest_base)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https":
        msg = _("The Location URL must use https: the token would otherwise be sent in cleartext.")
        raise FetchError(msg)
    if not parsed.path and host == "api.github.com":
        return "https://api.github.com/graphql"
    if not parsed.path and GHE_COM_API_HOST.match(host):
        return f"https://{host}/graphql"
    if parsed.path.endswith("/api/v3"):
        return f"{rest_base[:-len('/api/v3')]}/api/graphql"
    msg = _(
        "The Location URL must be https://api.github.com, https://api.<subdomain>.ghe.com for GHE.com, "
        "or https://<host>/api/v3 for GitHub Enterprise Server.",
    )
    raise FetchError(msg)


class GitHubApi:

    def __init__(self, ctx: FetchContext):
        self.ctx = ctx
        self.rest_base = ctx.location.rstrip("/")
        self.graphql_url = github_graphql_url(ctx.location)

        self.default_headers = {
            "Authorization": f"Bearer {ctx.secret}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def check_rate_limit(self, resp: requests.Response) -> None:
        remaining = resp.headers.get("X-RateLimit-Remaining") or resp.headers.get("RateLimit-Remaining")
        is_exhausted = remaining is not None and str(remaining).strip() == "0"
        has_retry_after = bool(resp.headers.get("Retry-After"))
        if resp.status_code == 429 or (resp.status_code == 403 and (is_exhausted or has_retry_after)):
            msg = _("GitHub rate limit reached; the run resumes at the next schedule.")
            raise RateLimited(msg, status=resp.status_code)

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        params: dict | None = None,
        json_body: dict | None = None,
        headers: dict | None = None,
        allow_statuses: tuple[int, ...] = (),
    ) -> tuple[dict | list | None, requests.Response]:
        if time.monotonic() > self.ctx.deadline:
            msg = _("The run used its time budget before this record finished.")
            raise FetchError(msg)

        if path_or_url.startswith(("http://", "https://")):
            # Link: next and GraphQL URLs are absolute: the Bearer token goes only to the connector's own origin.
            require_same_origin(path_or_url, self.rest_base)
            url = path_or_url
        else:
            url = f"{self.rest_base}/{path_or_url.lstrip('/')}"

        req_headers = dict(self.default_headers)
        if headers:
            req_headers.update(headers)

        timeout = getattr(settings, "REQUESTS_TIMEOUT", 30)
        resp = self.ctx.session.request(
            method,
            url,
            params=params,
            json=json_body,
            headers=req_headers,
            timeout=timeout,
            allow_redirects=True,
        )

        self.check_rate_limit(resp)

        if resp.status_code == 401:
            msg = _("Authentication failed (401).")
            raise AuthError(msg, status=401)

        if resp.status_code in allow_statuses:
            return None, resp

        if resp.status_code >= 400:
            redacted_body, _was_redacted = redact_text(resp.text[:200])
            msg = _("API request failed with status %(status)s: %(body)s") % {
                "status": resp.status_code,
                "body": redacted_body,
            }
            raise FetchError(msg, status=resp.status_code)

        data = resp.json() if resp.text.strip() else {}
        return data, resp

    def paginate_link(
        self,
        path_or_url: str,
        *,
        params: dict | None = None,
        max_pages: int = 100,
        allow_statuses: tuple[int, ...] = (),
    ):
        current_url = path_or_url
        current_params = params
        page_count = 0

        while True:
            if time.monotonic() > self.ctx.deadline:
                msg = _("The run used its time budget before this record finished.")
                raise FetchError(msg)

            data, resp = self.request("GET", current_url, params=current_params, allow_statuses=allow_statuses)
            if resp.status_code in allow_statuses:
                return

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

            current_url = next_url
            current_params = None


def _normalize_code_scanning_alert(alert):
    """Fill rule.security_severity_level from rule.severity when GitHub leaves it empty (the OSS parser reads it)."""
    if isinstance(alert, dict):
        rule = alert.get("rule")
        if isinstance(rule, dict) and not rule.get("security_severity_level"):
            rule_sev = (rule.get("severity") or "").lower()
            mapped = {
                "error": "high",
                "warning": "medium",
                "note": "low",
                "none": "info",
            }.get(rule_sev, rule_sev or "info")
            rule["security_severity_level"] = mapped
        elif rule is None:
            alert["rule"] = {"security_severity_level": "info"}
    return alert


def _buffered_report(buffer: ReportBuffer, subtype: SubtypeSpec) -> Report:
    # ReportBuffer gives b"" when nothing was added, which the OSS GitHub parsers cannot read.
    if buffer.count == 0:
        buffer.close()
        return Report(content=subtype.empty_report, file_name=subtype.file_name, count=0)
    return buffer.to_report(subtype.file_name)


class GitHubSecurityFetcher(Fetcher):

    def __init__(self, ctx: FetchContext):
        super().__init__(ctx)
        self.api = GitHubApi(ctx)
        self.org = (ctx.options.get("organization") or "").strip()

    def check(self) -> CheckResult:
        if not self.org:
            msg = _("The organization was not found or the token cannot see it.")
            raise FetchError(msg)

        _org_data, resp = self.api.request("GET", f"/orgs/{self.org}", allow_statuses=(404,))
        if resp.status_code == 404:
            msg = _("The organization was not found or the token cannot see it.")
            raise FetchError(msg)

        first_page, _resp = self.api.request("GET", f"/orgs/{self.org}/repos", params={"type": "all", "per_page": 100})
        visible = len([r for r in (first_page or []) if isinstance(r, dict) and not r.get("archived")])
        return CheckResult(visible=visible)

    def discover(self) -> list[DiscoveredRecord]:
        if not self.org:
            return []

        records = []
        for repo in self.api.paginate_link(f"/orgs/{self.org}/repos", params={"type": "all", "per_page": 100}):
            if not isinstance(repo, dict):
                continue
            if repo.get("archived"):
                continue

            repo_id = str(repo.get("id"))
            name = repo.get("name") or repo_id
            full_name = repo.get("full_name") or f"{self.org}/{name}"
            html_url = repo.get("html_url") or ""
            default_branch = repo.get("default_branch") or ""
            visibility = repo.get("visibility") or ("private" if repo.get("private") else "public")

            owner_login = (repo.get("owner") or {}).get("login") or full_name.split("/", 1)[0]

            # Pro's names (REPO_NAME, REPO_FULL_NAME, REPO_URL), OWNER as in the GitHub connector, then this build's
            attributes = {
                "REPO_NAME": name,
                "REPO_FULL_NAME": full_name,
                "REPO_URL": html_url,
                "OWNER": owner_login,
                "REPO_ID": repo_id,
                "DEFAULT_BRANCH": default_branch,
                "VISIBILITY": visibility,
                "ORGANIZATION": self.org,
                "HAS_ISSUES": bool(repo.get("has_issues", True)),
            }
            records.append(
                DiscoveredRecord(
                    vendor_id=repo_id,
                    vendor_name=name,
                    attributes=attributes,
                ),
            )
        return records

    def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report:
        full_name = record.attributes.get("REPO_FULL_NAME") or record.vendor_name

        if subtype.key == "code_scanning":
            buffer = ReportBuffer(full_name)
            page_data, resp = self.api.request(
                "GET",
                f"/repos/{full_name}/code-scanning/alerts",
                params={"state": "open", "per_page": 100},
                allow_statuses=(403, 404),
            )
            if resp.status_code in {403, 404}:
                msg = _("Code scanning is not enabled for %(repo)s.") % {"repo": full_name}
                raise FeatureDisabled(msg)
            while True:
                for alert in page_data if isinstance(page_data, list) else []:
                    buffer.add_json_item(_normalize_code_scanning_alert(alert))
                if not (resp and resp.links.get("next")):
                    break
                page_data, resp = self.api.request("GET", resp.links["next"]["url"])
            return _buffered_report(buffer, subtype)

        if subtype.key == "dependabot":
            owner, repo_name = full_name.split("/", 1) if "/" in full_name else (self.org, full_name)
            # Read at fetch time through the module, so the caps stay patchable.
            max_items = base.MAX_FINDINGS_PER_REPORT
            max_bytes = base.MAX_REPORT_BYTES
            nodes_bytes = 0
            all_nodes = []
            repo_url = f"https://github.com/{full_name}"
            after = None
            while True:
                variables = {"owner": owner, "name": repo_name, "after": after}
                data, resp = self.api.request(
                    "POST",
                    self.api.graphql_url,
                    json_body={"query": DEPENDABOT_QUERY, "variables": variables},
                    allow_statuses=(403, 404),
                )
                if resp.status_code in {403, 404}:
                    msg = _("Dependabot is not enabled for %(repo)s.") % {"repo": full_name}
                    raise FeatureDisabled(msg)
                remaining = resp.headers.get("X-RateLimit-Remaining") or resp.headers.get("RateLimit-Remaining")
                is_exhausted = remaining is not None and str(remaining).strip() == "0"
                if resp.status_code == 429 or is_exhausted:
                    retry_after = resp.headers.get("Retry-After")
                    if retry_after:
                        msg = _("Rate limit exceeded. Retry after %(retry)s.") % {"retry": retry_after}
                    else:
                        msg = _("Rate limit exceeded.")
                    raise RateLimited(msg, status=resp.status_code, payload=data)
                if not isinstance(data, dict):
                    msg = _("Expected JSON object from GraphQL endpoint for %(repo)s.") % {"repo": full_name}
                    raise FetchError(msg, status=resp.status_code)
                errors = data.get("errors") or []
                if errors:
                    for err in errors:
                        err_type = str(err.get("type", "")).upper()
                        err_msg = str(err.get("message", "")).lower()
                        if err_type == "RATE_LIMITED" or "rate limit" in err_msg:
                            msg = _("Rate limit exceeded.")
                            raise RateLimited(msg, status=resp.status_code, payload=data)
                        if err_type == "FORBIDDEN" or "forbidden" in err_msg or "not accessible" in err_msg:
                            msg = _("Dependabot is not enabled for %(repo)s.") % {"repo": full_name}
                            raise FeatureDisabled(msg)
                    err_summary = redact_text(str(errors)[:200])[0]
                    msg = _("GraphQL errors for %(repo)s: %(errors)s") % {
                        "repo": full_name,
                        "errors": err_summary,
                    }
                    raise FetchError(msg, status=resp.status_code, payload=data)
                repo_data = (data.get("data") or {}).get("repository")
                if repo_data is None or not isinstance(repo_data, dict):
                    msg = _("Repository data missing from GraphQL response for %(repo)s.") % {"repo": full_name}
                    raise FetchError(msg, status=resp.status_code, payload=data)
                if repo_data.get("url"):
                    repo_url = repo_data["url"]
                vuln_alerts = repo_data.get("vulnerabilityAlerts")
                if vuln_alerts is None or not isinstance(vuln_alerts, dict):
                    msg = _("Vulnerability alerts missing from GraphQL response for %(repo)s.") % {"repo": full_name}
                    raise FetchError(msg, status=resp.status_code, payload=data)
                nodes = vuln_alerts.get("nodes")
                if nodes is None or not isinstance(nodes, list):
                    msg = _("Nodes missing from vulnerability alerts for %(repo)s.") % {"repo": full_name}
                    raise FetchError(msg, status=resp.status_code, payload=data)
                all_nodes.extend(nodes)
                if len(all_nodes) > max_items:
                    raise base.too_many_findings_error(full_name, max_items)
                nodes_bytes += len(json.dumps(nodes).encode("utf-8"))
                if nodes_bytes > max_bytes:
                    raise base.report_too_large_error(full_name)
                page_info = vuln_alerts.get("pageInfo") or {}
                if page_info.get("hasNextPage") and page_info.get("endCursor"):
                    after = page_info["endCursor"]
                else:
                    break
            payload = {"data": {"repository": {"url": repo_url, "vulnerabilityAlerts": {"nodes": all_nodes}}}}
            content = json.dumps(payload).encode("utf-8")
            if len(content) > max_bytes:
                raise base.report_too_large_error(full_name)
            return Report(content=content, file_name="dependabot.json", count=len(all_nodes))

        if subtype.key == "secret_scanning":
            buffer = ReportBuffer(full_name)
            page_data, resp = self.api.request(
                "GET",
                f"/repos/{full_name}/secret-scanning/alerts",
                params={"state": "open", "hide_secret": "true", "per_page": 100},
                allow_statuses=(403, 404),
            )
            if resp.status_code in {403, 404}:
                msg = _("Secret scanning is not enabled for %(repo)s.") % {"repo": full_name}
                raise FeatureDisabled(msg)
            while True:
                for item in page_data if isinstance(page_data, list) else []:
                    if isinstance(item, dict):
                        item["repository"] = {"full_name": full_name}
                        buffer.add_json_item(item)
                if not (resp and resp.links.get("next")):
                    break
                page_data, resp = self.api.request("GET", resp.links["next"]["url"])
            return _buffered_report(buffer, subtype)

        if subtype.key == "issues":
            if record.attributes.get("HAS_ISSUES") is False:
                msg = _("Issues are not enabled for %(repo)s.") % {"repo": full_name}
                raise FeatureDisabled(msg)
            issue_labels = (self.ctx.options.get("issue_labels") or "").strip()
            if not issue_labels:
                return Report(content=b"[]", file_name="issues.json", count=0)

            buffer = ReportBuffer(full_name)
            page_data, resp = self.api.request(
                "GET",
                f"/repos/{full_name}/issues",
                params={"state": "open", "labels": issue_labels, "per_page": 100},
                allow_statuses=(403, 404, 410),
            )
            if resp.status_code in {403, 404, 410}:
                msg = _("Issues are not enabled for %(repo)s.") % {"repo": full_name}
                raise FeatureDisabled(msg)
            while True:
                for item in page_data if isinstance(page_data, list) else []:
                    if isinstance(item, dict) and not item.get("pull_request"):
                        item["repository"] = {"full_name": full_name}
                        buffer.add_json_item(item)
                if not (resp and resp.links.get("next")):
                    break
                page_data, resp = self.api.request("GET", resp.links["next"]["url"])
            return _buffered_report(buffer, subtype)

        msg = _("Unknown subtype %(subtype)s.") % {"subtype": subtype.key}
        raise FetchError(msg)


class GitHubRepositoriesFetcher(Fetcher):

    def __init__(self, ctx: FetchContext):
        super().__init__(ctx)
        self.api = GitHubApi(ctx)
        self._org_names: dict[str, str] = {}

    def check(self) -> CheckResult:
        self.api.request("GET", "/user")
        data, _resp = self.api.request(
            "GET",
            "/user/repos",
            params={"per_page": 100, "affiliation": "owner,collaborator,organization_member"},
        )
        visible = len(data) if isinstance(data, list) else 0
        return CheckResult(visible=visible)

    def _get_org_display_name(self, org_login: str) -> str:
        if org_login not in self._org_names:
            data, _resp = self.api.request("GET", f"/orgs/{org_login}", allow_statuses=(404,))
            self._org_names[org_login] = (data.get("name") or "") if isinstance(data, dict) else ""
        return self._org_names[org_login]

    def discover(self) -> list[DiscoveredRecord]:
        records = []
        for repo in self.api.paginate_link(
            "/user/repos",
            params={"per_page": 100, "affiliation": "owner,collaborator,organization_member"},
            max_pages=50,
        ):
            if not isinstance(repo, dict):
                continue

            repo_id = str(repo.get("id"))
            name = repo.get("name") or repo_id
            full_name = repo.get("full_name") or name
            description = repo.get("description") or ""
            html_url = repo.get("html_url") or ""
            owner = repo.get("owner") or {}
            owner_login = owner.get("login") or ""
            owner_id = owner.get("id")
            owner_type = owner.get("type") or ""
            archived = bool(repo.get("archived"))
            visibility = repo.get("visibility") or ("private" if repo.get("private") else "public")

            tags = [f"github:{owner_login}"] if owner_login else ["github"]
            if archived:
                tags.append("github:archived")

            org_name = ""
            if owner_type.lower() == "organization" and owner_login:
                org_name = self._get_org_display_name(owner_login)

            # Pro's names; OWNER is kept as an alias of USER_NAME, then the keys only this build has
            attributes = {
                "ORGANIZATION_NAME": owner_login if owner_type.lower() == "organization" else "",
                "OWNER_ID": str(owner_id) if owner_id is not None else "",
                "REPOSITORY_ID": repo_id,
                "USER_NAME": owner_login,
                "REPO_URL": html_url,
                "REPO_FULL_NAME": full_name,
                "OWNER": owner_login,
                "DESCRIPTION": description,
                "OWNER_TYPE": owner_type,
                "VISIBILITY": visibility,
                "ARCHIVED": archived,
            }
            records.append(
                DiscoveredRecord(
                    vendor_id=repo_id,
                    vendor_name=name,
                    asset_name=name,
                    fallback_asset_name=full_name,
                    description=description,
                    organization_name=org_name,
                    tags=tuple(tags),
                    attributes=attributes,
                ),
            )
        return records
