"""Wiz connector fetcher."""
from __future__ import annotations

import csv
import io
import json
import logging
import re
import time
from typing import TYPE_CHECKING

from django.conf import settings
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.pro.connectors.constants import RecordKind
from dojo.pro.connectors.fetchers.base import (
    AuthError,
    CheckResult,
    Fetcher,
    FetchError,
    LocationInventory,
    Report,
    ReportBuffer,
    get_json,
    graphql_pages,
)
from dojo.pro.connectors.registry import DiscoveredRecord
from dojo.pro.diagnostics.services import redact_text

if TYPE_CHECKING:
    from collections.abc import Iterable

    from dojo.pro.connectors.fetchers.base import RecordView
    from dojo.pro.connectors.registry import SubtypeSpec

logger = logging.getLogger(__name__)

WIZ_TOKEN_URL = "https://auth.app.wiz.io/oauth/token"  # noqa: S105
WIZ_AUDIENCE = "wiz-api"
WIZ_PAGE_SIZE = 500
WIZ_MAX_PAGES = 2000

WIZ_SEVERITIES = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")
WIZ_SEV_BY_MIN = {
    "Critical": ["CRITICAL"],
    "High": ["CRITICAL", "HIGH"],
    "Medium": ["CRITICAL", "HIGH", "MEDIUM"],
    "Low": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
    "Info": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"],
}

WIZ_VENDOR_SEVERITIES = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
WIZ_VENDOR_SEV_BY_MIN = {
    "Critical": ["CRITICAL"],
    "High": ["CRITICAL", "HIGH"],
    "Medium": ["CRITICAL", "HIGH", "MEDIUM"],
    "Low": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
    "Info": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
}

WIZ_ISSUES_HEADERS = [
    "Title",
    "Issue ID",
    "Severity",
    "Status",
    "Created At",
    "Updated At",
    "Due At",
    "Resolved Time",
    "Description",
    "Remediation Recommendation",
    "Control ID",
    "Resource Name",
    "Resource Type",
    "Resource external ID",
    "Resource Region",
    "Resource Platform",
    "Resource Status",
    "Resource Tags",
    "Subscription ID",
    "Subscription Name",
    "Project IDs",
    "Project Names",
    "Wiz URL",
    "Framework Tags",
]

WIZ_VULNERABILITY_HEADERS = [
    "ID",
    "Name",
    "DetailedName",
    "Version",
    "FixedVersion",
    "VendorSeverity",
    "FindingStatus",
    "FirstDetected",
    "LastDetected",
    "Remediation",
    "LocationPath",
    "DetectionMethod",
    "Link",
    "WizURL",
    "HasExploit",
    "HasCisaKevExploit",
    "Projects",
    "AssetID",
    "AssetName",
    "AssetRegion",
    "ProviderUniqueId",
    "CloudProviderURL",
    "CloudPlatform",
    "SubscriptionExternalId",
    "SubscriptionId",
    "SubscriptionName",
    "Tags",
]


def build_framework_tags_and_descriptions(security_subcategories: list[dict]) -> tuple[list[str], list[str]]:
    """
    Build tags for NIST SP 800-53, PCI DSS, and CIS frameworks, and collect other frameworks.

    Tags format: <framework name lower-cased, spaces to "_">:<externalId lower-cased>,
    truncated to 100 characters.
    """
    tags: list[str] = []
    other_frameworks: list[str] = []

    for sub in security_subcategories or []:
        if not isinstance(sub, dict):
            continue
        category = sub.get("category") or {}
        framework = category.get("framework") or {}
        fw_name = (framework.get("name") or "").strip()
        ext_id = (sub.get("externalId") or "").strip()
        if not fw_name or not ext_id:
            continue

        fw_lower = fw_name.lower()
        is_nist = ("nist" in fw_lower and ("800-53" in fw_lower or "800_53" in fw_lower)) or "nist sp 800-53" in fw_lower
        is_pci = "pci" in fw_lower and "dss" in fw_lower
        is_cis = fw_lower.startswith("cis") or " cis" in fw_lower

        if is_nist or is_pci or is_cis:
            clean_fw = re.sub(r"\s+", "_", fw_name.strip().lower())
            clean_ext = ext_id.lower()
            tag = f"{clean_fw}:{clean_ext}"[:100]
            if tag not in tags:
                tags.append(tag)
        else:
            other_frameworks.append(f"{fw_name}: {ext_id}")

    return tags, other_frameworks


class WizFetcher(Fetcher):

    """
    Wiz GraphQL API fetcher for projects, issues, and vulnerability findings.

    Connector Location Inventory: each Issue's entitySnapshot and each Vulnerability Finding's vulnerableAsset is
    recorded by its provider resource ID as the report is written, so the cloud resources of a record's open findings
    come from the requests the sync already makes (no other query, no other scope).
    """

    def __init__(self, ctx):
        super().__init__(ctx)
        self._access_token: str | None = None
        self._token_expires_at: float = 0
        self._inventory = LocationInventory()

    def locations(self, record: RecordView):
        return self._inventory.take(record.vendor_id)

    def get_token(self) -> str:
        """Fetch and cache Wiz OAuth2 token in memory."""
        if self._access_token and time.monotonic() < self._token_expires_at:
            return self._access_token

        client_id = (self.ctx.options or {}).get("client_id") or ""
        timeout = getattr(settings, "REQUESTS_TIMEOUT", 30)

        try:
            resp = self.ctx.session.post(
                WIZ_TOKEN_URL,
                data={
                    "grant_type": "client_credentials",
                    "audience": WIZ_AUDIENCE,
                    "client_id": client_id,
                    "client_secret": self.ctx.secret,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=timeout,
                allow_redirects=False,
            )
        except Exception:
            msg = _("Failed to connect to Wiz authentication service.")
            raise FetchError(msg) from None

        # A 307/308 would re-send client_secret to the Location host: never follow one.
        if 300 <= resp.status_code < 400:
            msg = _("Wiz authentication answered with a redirect (status %(status)s), which is refused.") % {
                "status": resp.status_code,
            }
            raise FetchError(msg, status=resp.status_code)

        if resp.status_code in {400, 401}:
            msg = _("Wiz refused the client ID and secret.")
            raise AuthError(msg, status=resp.status_code)

        if resp.status_code >= 400:
            redacted_body, _was_redacted = redact_text(resp.text[:200])
            msg = _("Wiz authentication failed with status %(status)s: %(body)s") % {
                "status": resp.status_code,
                "body": redacted_body,
            }
            raise FetchError(msg, status=resp.status_code)

        try:
            payload = resp.json()
        except Exception:
            msg = _("Invalid response from Wiz authentication service.")
            raise FetchError(msg) from None

        token = payload.get("access_token")
        if not token:
            msg = _("Wiz refused the client ID and secret.")
            raise AuthError(msg)

        expires_in = payload.get("expires_in", 86400)
        self._access_token = token
        self._token_expires_at = time.monotonic() + max(expires_in - 60, 60)
        return token

    def _get_allowed_severities(self) -> list[str]:
        min_sev = (self.ctx.minimum_severity or "Info").capitalize()
        return WIZ_SEV_BY_MIN.get(min_sev, WIZ_SEV_BY_MIN["Info"])

    def _get_allowed_vendor_severities(self) -> list[str]:
        min_sev = (self.ctx.minimum_severity or "Info").capitalize()
        return WIZ_VENDOR_SEV_BY_MIN.get(min_sev, WIZ_VENDOR_SEV_BY_MIN["Info"])

    def check(self) -> CheckResult:
        token = self.get_token()
        headers = {"Authorization": f"Bearer {token}"}
        query = """
        query CheckProjects {
          projects(first: 1) {
            totalCount
          }
        }
        """
        data = get_json(self.ctx, self.ctx.location, method="POST", json_body={"query": query}, headers=headers)
        if isinstance(data, dict) and data.get("errors"):
            msg = _("GraphQL errors: %(errors)s") % {
                "errors": redact_text(str(data["errors"])[:200])[0],
            }
            raise FetchError(msg, payload={"errors": data["errors"]})

        curr = data.get("data", data) if isinstance(data, dict) else {}
        projects_info = curr.get("projects") or {}
        total_count = projects_info.get("totalCount", 0)

        visible = total_count + 1
        warnings: tuple[str, ...] = ()
        if total_count == 0:
            warnings = (_("The service account sees no Wiz projects; only the tenant record is available."),)

        return CheckResult(visible=visible, warnings=warnings)

    def discover(self) -> Iterable[DiscoveredRecord]:
        token = self.get_token()
        headers = {"Authorization": f"Bearer {token}"}
        client_id = (self.ctx.options or {}).get("client_id") or ""
        tenant_name = f"Wiz Tenant {client_id[:5]}"

        # Tenant record covers entire tenant
        yield DiscoveredRecord(
            vendor_id="tenant",
            vendor_name=tenant_name,
            kind=RecordKind.TENANT,
            attributes={
                "SCOPE": "tenant",
            },
        )

        query = """
        query DiscoverProjects($first: Int, $after: String, $filterBy: ProjectFilters) {
          projects(first: $first, after: $after, filterBy: $filterBy) {
            nodes {
              id
              name
              slug
            }
            pageInfo {
              hasNextPage
              endCursor
            }
          }
        }
        """
        variables = {
            "first": WIZ_PAGE_SIZE,
            "filterBy": {"includeArchived": False},
        }

        for node in graphql_pages(
            self.ctx,
            self.ctx.location,
            query,
            variables=variables,
            connection_path="projects",
            headers=headers,
            max_pages=WIZ_MAX_PAGES,
        ):
            if not isinstance(node, dict) or not node.get("id"):
                continue
            yield DiscoveredRecord(
                vendor_id=node["id"],
                vendor_name=node.get("name") or node["id"],
                kind=RecordKind.PROJECT,
                attributes={
                    "PROJECT_ID": node["id"],
                    "PROJECT_NAME": node.get("name") or "",
                    "PROJECT_SLUG": node.get("slug") or "",
                    "SCOPE": "project",
                },
            )

    def fetch(self, record: RecordView, subtype: SubtypeSpec) -> Report:
        token = self.get_token()
        headers = {"Authorization": f"Bearer {token}"}

        if subtype.key == "issues":
            return self._fetch_issues(record, subtype, headers)
        if subtype.key == "vulnerabilities":
            return self._fetch_vulnerabilities(record, subtype, headers)

        msg = _("Unknown subtype %(subtype)s") % {"subtype": subtype.key}
        raise FetchError(msg)

    def _fetch_issues(self, record: RecordView, subtype: SubtypeSpec, headers: dict) -> Report:
        query = """
        query Issues($first: Int, $after: String, $filterBy: IssueFilters) {
          issuesV2(first: $first, after: $after, filterBy: $filterBy) {
            nodes {
              id
              status
              severity
              createdAt
              updatedAt
              resolvedAt
              dueAt
              sourceRule {
                id
                name
                ... on Control {
                  description
                  resolutionRecommendation
                  securitySubCategories {
                    externalId
                    category {
                      framework {
                        name
                      }
                    }
                  }
                }
              }
              entitySnapshot {
                id
                type
                name
                externalId
                region
                cloudPlatform
                status
                subscriptionExternalId
                subscriptionName
                tags
              }
              projects {
                id
                name
              }
            }
            pageInfo {
              hasNextPage
              endCursor
            }
          }
        }
        """
        is_tenant = record.kind == RecordKind.TENANT or record.vendor_id == "tenant"
        filter_by: dict = {
            "status": ["OPEN", "IN_PROGRESS"],
        }
        if not is_tenant:
            filter_by["project"] = [record.vendor_id]

        allowed_severities = self._get_allowed_severities()
        if allowed_severities:
            filter_by["severity"] = allowed_severities

        buffer = ReportBuffer(record.vendor_name)
        csv_header = io.StringIO()
        writer = csv.writer(csv_header)
        writer.writerow(WIZ_ISSUES_HEADERS)
        buffer.write_chunk(csv_header.getvalue().encode("utf-8"))

        for issue in graphql_pages(
            self.ctx,
            self.ctx.location,
            query,
            variables={"first": WIZ_PAGE_SIZE, "filterBy": filter_by},
            connection_path="issuesV2",
            headers=headers,
            max_pages=WIZ_MAX_PAGES,
        ):
            if not isinstance(issue, dict):
                continue

            source_rule = issue.get("sourceRule") or {}
            security_subcategories = source_rule.get("securitySubCategories") or []
            tags, other_frameworks = build_framework_tags_and_descriptions(security_subcategories)

            desc = source_rule.get("description") or ""
            if other_frameworks:
                desc = desc.rstrip() + "\n\n**Frameworks**:\n" + "\n".join(f"- {f}" for f in other_frameworks)

            entity = issue.get("entitySnapshot") if isinstance(issue.get("entitySnapshot"), dict) else {}
            projects = issue.get("projects") or []
            project_ids = ", ".join(p["id"] for p in projects if isinstance(p, dict) and p.get("id"))
            project_names = ", ".join(p["name"] for p in projects if isinstance(p, dict) and p.get("name"))

            issue_id = issue.get("id") or ""
            wiz_url = f"https://app.wiz.io/issues#~(issue~'{issue_id}')" if issue_id else ""
            resource_tags = json.dumps(entity.get("tags") or {})

            row = [
                source_rule.get("name") or "",
                issue_id,
                issue.get("severity") or "",
                issue.get("status") or "",
                issue.get("createdAt") or "",
                issue.get("updatedAt") or "",
                issue.get("dueAt") or "",
                issue.get("resolvedAt") or "",
                desc,
                source_rule.get("resolutionRecommendation") or "",
                source_rule.get("id") or "",
                entity.get("name") or "",
                entity.get("type") or "",
                entity.get("externalId") or "",
                entity.get("region") or "",
                entity.get("cloudPlatform") or "",
                entity.get("status") or "",
                resource_tags,
                entity.get("subscriptionExternalId") or "",
                entity.get("subscriptionName") or "",
                project_ids,
                project_names,
                wiz_url,
                json.dumps(tags),
            ]

            csv_row = io.StringIO()
            row_writer = csv.writer(csv_row)
            row_writer.writerow(row)
            buffer.add_row(csv_row.getvalue().encode("utf-8"))
            self._inventory.add(record.vendor_id, entity.get("externalId"), name=entity.get("name"),
                                resource_type=entity.get("type"), provider=entity.get("cloudPlatform"),
                                region=entity.get("region"), account=entity.get("subscriptionExternalId"))

        return buffer.to_report(subtype.file_name)

    def _fetch_vulnerabilities(self, record: RecordView, subtype: SubtypeSpec, headers: dict) -> Report:
        query = """
        query VulnerabilityFindings($first: Int, $after: String, $filterBy: VulnerabilityFindingFilters) {
          vulnerabilityFindings(first: $first, after: $after, filterBy: $filterBy) {
            nodes {
              id
              portalUrl
              name
              CVEDescription
              severity
              vendorSeverity
              status
              firstDetectedAt
              lastDetectedAt
              remediation
              detailedName
              version
              fixedVersion
              detectionMethod
              link
              locationPath
              hasExploit
              hasCisaKevExploit
              projects {
                name
              }
              vulnerableAsset {
                ... on VulnerableAssetBase {
                  id
                  type
                  name
                  region
                  providerUniqueId
                  cloudProviderURL
                  cloudPlatform
                  subscriptionExternalId
                  subscriptionId
                  subscriptionName
                  tags
                }
              }
            }
            pageInfo {
              hasNextPage
              endCursor
            }
          }
        }
        """
        is_tenant = record.kind == RecordKind.TENANT or record.vendor_id == "tenant"
        filter_by: dict = {
            "status": ["OPEN"],
        }
        if not is_tenant:
            filter_by["projectId"] = [record.vendor_id]

        allowed_severities = self._get_allowed_vendor_severities()
        if allowed_severities:
            filter_by["vendorSeverity"] = allowed_severities

        buffer = ReportBuffer(record.vendor_name)
        csv_header = io.StringIO()
        writer = csv.writer(csv_header)
        writer.writerow(WIZ_VULNERABILITY_HEADERS)
        buffer.write_chunk(csv_header.getvalue().encode("utf-8"))

        for node in graphql_pages(
            self.ctx,
            self.ctx.location,
            query,
            variables={"first": WIZ_PAGE_SIZE, "filterBy": filter_by},
            connection_path="vulnerabilityFindings",
            headers=headers,
            max_pages=WIZ_MAX_PAGES,
        ):
            if not isinstance(node, dict):
                continue

            asset = node.get("vulnerableAsset") if isinstance(node.get("vulnerableAsset"), dict) else {}
            projects = node.get("projects") or []
            project_names = ", ".join(p["name"] for p in projects if isinstance(p, dict) and p.get("name"))

            first_detected = node.get("firstDetectedAt") or node.get("lastDetectedAt") or timezone.now().isoformat()
            vendor_severity = node.get("vendorSeverity") or node.get("severity") or ""
            tags_obj = asset.get("tags") if isinstance(asset.get("tags"), dict) else {}

            row = [
                node.get("id") or "",
                node.get("name") or "",
                node.get("detailedName") or "",
                node.get("version") or "",
                node.get("fixedVersion") or "",
                vendor_severity,
                node.get("status") or "",
                first_detected,
                node.get("lastDetectedAt") or "",
                node.get("remediation") or "",
                node.get("locationPath") or "",
                node.get("detectionMethod") or "",
                node.get("link") or "",
                node.get("portalUrl") or "",
                str(node.get("hasExploit", False)).lower(),
                str(node.get("hasCisaKevExploit", False)).lower(),
                project_names,
                asset.get("id") or "",
                asset.get("name") or "",
                asset.get("region") or "",
                asset.get("providerUniqueId") or "",
                asset.get("cloudProviderURL") or "",
                asset.get("cloudPlatform") or "",
                asset.get("subscriptionExternalId") or "",
                asset.get("subscriptionId") or "",
                asset.get("subscriptionName") or "",
                json.dumps(tags_obj),
            ]

            csv_row = io.StringIO()
            row_writer = csv.writer(csv_row)
            row_writer.writerow(row)
            buffer.add_row(csv_row.getvalue().encode("utf-8"))
            self._inventory.add(record.vendor_id, asset.get("providerUniqueId"), name=asset.get("name"),
                                resource_type=asset.get("type"), provider=asset.get("cloudPlatform"),
                                region=asset.get("region"), account=asset.get("subscriptionExternalId"))

        return buffer.to_report(subtype.file_name)
