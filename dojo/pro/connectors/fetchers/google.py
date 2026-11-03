"""
Google Cloud fetchers: Security Command Center findings, Artifact Analysis vulnerability occurrences and the
Resource Manager project inventory.

All three authenticate with a service account's JSON key: a signed RS256 assertion is exchanged at Google's token
endpoint for an access token that stays in memory. Neither the key nor the token is logged or put in an error. Every
request goes through the egress-checked ``ctx.session`` (``base.get_json`` / ``base.paginate_token``). There is no
Google client library: PyJWT signs the assertion.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass, field

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils.translation import gettext as _

from dojo.pro.connectors.constants import ATTRIBUTE_VALUE_MAX, RecordKind
from dojo.pro.connectors.fetchers.base import (
    AuthError,
    CheckResult,
    FeatureDisabled,
    Fetcher,
    FetchError,
    ReportBuffer,
    get_json,
    paginate_token,
    too_many_findings_error,
)
from dojo.pro.connectors.registry import DiscoveredRecord

GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"  # noqa: S105
GOOGLE_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
CRM_URL = "https://cloudresourcemanager.googleapis.com"
KEY_MAX_BYTES = 16384
TOKEN_RENEW_AFTER = 55 * 60  # seconds; Google's access tokens last an hour
MAX_CONTAINERS = 5000  # folders and organizations walked in one run

SCC_PARENT_RE = r"^(organizations|folders|projects)/[A-Za-z0-9_-]+$"
FOLDER_PARENT_RE = r"^(organizations|folders)/[A-Za-z0-9_-]+$"
OUTSIDE_PROJECTS = "outside-projects"

SCC_SEVERITIES_BY_MIN = {
    "Critical": ("CRITICAL",),
    "High": ("CRITICAL", "HIGH"),
    "Medium": ("CRITICAL", "HIGH", "MEDIUM"),
    "Low": ("CRITICAL", "HIGH", "MEDIUM", "LOW"),
}

SCC_ROLE = "Security Center Findings Viewer (roles/securitycenter.findingsViewer)"
ARTIFACT_ROLE = "Container Analysis Occurrences Viewer (roles/containeranalysis.occurrences.viewer)"
BROWSER_ROLE = "Browser (roles/browser)"
DISABLED_REASONS = {"SERVICE_DISABLED", "accessNotConfigured"}


# --------------------------------------------------------------------------------------------------
# Form validators
# --------------------------------------------------------------------------------------------------

def parse_service_account_key(value) -> dict:
    """The key as a dict; ValidationError naming what is wrong, never echoing the key."""
    text = value if isinstance(value, str) else ""
    if not text.strip():
        raise ValidationError(_("Paste the contents of the service account's JSON key file."))
    if len(text.encode("utf-8")) > KEY_MAX_BYTES:
        raise ValidationError(_("The key is larger than 16 KB; paste a single service account key file."))
    try:
        key = json.loads(text)
    except ValueError as exc:
        raise ValidationError(_("The key is not valid JSON.")) from exc
    if not isinstance(key, dict):
        raise ValidationError(_("The key must be a JSON object."))
    if key.get("type") != "service_account":
        raise ValidationError(_('The key is not a service account key (its "type" is not "service_account").'))
    for name in ("client_email", "private_key", "private_key_id"):
        if not isinstance(key.get(name), str) or not key[name].strip():
            raise ValidationError(_('The key has no "%(field)s".') % {"field": name})
    if key.get("token_uri") != GOOGLE_TOKEN_URI:
        raise ValidationError(_('The key\'s "token_uri" must be %(uri)s; the signed assertion is sent there.')
                              % {"uri": GOOGLE_TOKEN_URI})
    try:
        private_key = serialization.load_pem_private_key(key["private_key"].encode("utf-8"), password=None)
    except (ValueError, TypeError) as exc:
        raise ValidationError(_('The key\'s "private_key" is not an unencrypted PEM private key.')) from exc
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValidationError(_('The key\'s "private_key" is not an RSA key.'))
    return key


def validate_service_account_key(value) -> None:
    parse_service_account_key(value)


def validate_parent(value) -> None:
    if value and not re.match(SCC_PARENT_RE, str(value).strip()):
        raise ValidationError(_("Enter organizations/<id>, folders/<id> or projects/<id>."))


def validate_folder_parent(value) -> None:
    text = str(value or "").strip()
    if text.startswith("projects/"):
        raise ValidationError(_("For a single project, use the Google Cloud SCC connector."))
    if text and not re.match(FOLDER_PARENT_RE, text):
        raise ValidationError(_("Enter organizations/<id> or folders/<id>, or leave it blank."))


# --------------------------------------------------------------------------------------------------
# Authentication and errors
# --------------------------------------------------------------------------------------------------

class GoogleAuth:

    """A service-account access token, kept in memory and renewed after 55 minutes."""

    def __init__(self, ctx):
        self.ctx = ctx
        try:
            key = parse_service_account_key(ctx.secret)
        except ValidationError as exc:
            msg = _("The stored service account key is not valid: %(reason)s") % {"reason": " ".join(exc.messages)}
            raise AuthError(msg) from None
        self._client_email = key["client_email"]
        self._private_key = key["private_key"]
        self._key_id = key["private_key_id"]
        self._token: str | None = None
        self._renew_at = 0.0

    def __repr__(self):
        return f"GoogleAuth({self._client_email!r})"

    def assertion(self) -> str:
        now = int(time.time())
        return jwt.encode({"iss": self._client_email, "scope": GOOGLE_SCOPE, "aud": GOOGLE_TOKEN_URI,
                           "iat": now - 30, "exp": now + 3570},
                          self._private_key, algorithm="RS256", headers={"kid": self._key_id})

    def token(self) -> str:
        if self._token and time.monotonic() < self._renew_at:
            return self._token
        try:
            resp = self.ctx.session.request(
                "POST", GOOGLE_TOKEN_URI,
                data={"grant_type": JWT_BEARER, "assertion": self.assertion()},
                headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                timeout=getattr(settings, "REQUESTS_TIMEOUT", 30), allow_redirects=False,
            )
        except Exception:
            msg = _("Could not reach Google's token endpoint.")
            raise FetchError(msg) from None
        if 300 <= resp.status_code < 400:
            # The assertion would follow the redirect: never
            msg = _("Google's token endpoint answered with a redirect (status %(status)s), which is refused.") % {
                "status": resp.status_code}
            raise FetchError(msg, status=resp.status_code)
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        if resp.status_code in {400, 401, 403}:
            if data.get("error") == "invalid_grant":
                msg = _("Google refused the service account key.")
            else:
                msg = _("Google refused the token request (status %(status)s, %(error)s).") % {
                    "status": resp.status_code, "error": str(data.get("error") or "no error code")[:100]}
            raise AuthError(msg, status=resp.status_code)
        token = data.get("access_token") if resp.status_code < 300 else None
        if not isinstance(token, str) or not token:
            msg = _("Google's token endpoint returned no access token (status %(status)s).") % {
                "status": resp.status_code}
            raise FetchError(msg, status=resp.status_code)
        self._token = token
        self._renew_at = time.monotonic() + TOKEN_RENEW_AFTER
        return token

    def headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token()}", "Accept": "application/json"}


def error_reasons(payload) -> set[str]:
    """The reasons of a Google API error body: error.details[].reason (ErrorInfo) and error.errors[].reason."""
    error = payload.get("error") if isinstance(payload, dict) else None
    if not isinstance(error, dict):
        return set()
    reasons = set()
    for key in ("details", "errors"):
        for item in error.get(key) or []:
            if isinstance(item, dict) and item.get("reason"):
                reasons.add(str(item["reason"]))
    return reasons


def classify(exc: FetchError, role: str, api: str) -> FetchError:
    """A 403 becomes FeatureDisabled when the API is not enabled, else a FetchError naming the missing role."""
    if exc.status != 403 or isinstance(exc, (AuthError, FeatureDisabled)):
        return exc
    if error_reasons(exc.payload) & DISABLED_REASONS:
        msg = _("The %(api)s API is not enabled for the service account's project. Enable it in the Google Cloud "
                "console, then run the connector again.") % {"api": api}
        return FeatureDisabled(msg, status=403, payload=exc.payload)
    msg = _("Google denied access (403): the service account needs %(role)s at this scope.") % {"role": role}
    return FetchError(msg, status=403, payload=exc.payload)


# --------------------------------------------------------------------------------------------------
# Resource Manager walk
# --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ProjectNode:
    name: str  # projects/<number>
    project_id: str
    number: str
    display_name: str
    parent: str
    folder_name: str  # nearest folder's display name, "" for a project not in a folder
    state: str
    labels: dict = field(default_factory=dict)


def project_node(project: dict, folder_name: str) -> ProjectNode | None:
    name = str(project.get("name") or "")
    project_id = str(project.get("projectId") or "")
    if not name.startswith("projects/") or not project_id:
        return None
    labels = project.get("labels")
    return ProjectNode(name=name, project_id=project_id, number=name.removeprefix("projects/"),
                       display_name=str(project.get("displayName") or project_id),
                       parent=str(project.get("parent") or ""), folder_name=folder_name,
                       state=str(project.get("state") or ""), labels=labels if isinstance(labels, dict) else {})


class GoogleFetcher(Fetcher):

    role = BROWSER_ROLE
    api = "Cloud Resource Manager"

    def __init__(self, ctx):
        super().__init__(ctx)
        self.auth = GoogleAuth(ctx)
        self.parent = str((ctx.options or {}).get("parent") or "").strip()
        self.location = ctx.location.rstrip("/")

    def _get(self, url: str, params=None, *, role: str | None = None, api: str | None = None):
        try:
            return get_json(self.ctx, url, params=params, headers=self.auth.headers())
        except FetchError as exc:
            raise classify(exc, role or self.role, api or self.api) from None

    def _pages(self, url: str, params: dict, items_field: str, *, role: str | None = None, api: str | None = None):
        try:
            yield from paginate_token(self.ctx, url, params, items_field=items_field, headers=self.auth.headers())
        except FetchError as exc:
            raise classify(exc, role or self.role, api or self.api) from None

    def walk_projects(self, parent: str, base: str = CRM_URL, *, top_folder_name: str = "") -> list[ProjectNode]:
        """Every ACTIVE project under parent; an unreadable folder raises, so the result is complete or nothing."""
        kwargs = {"role": BROWSER_ROLE, "api": "Cloud Resource Manager"}
        if not parent:
            return [node for project in self._pages(f"{base}/v3/projects:search",
                                                    {"query": "state:ACTIVE", "pageSize": 500}, "projects", **kwargs)
                    if project.get("state") == "ACTIVE" and (node := project_node(project, ""))]
        if parent.startswith("projects/"):
            project = self._get(f"{base}/v3/{parent}", **kwargs)
            node = project_node(project, "") if isinstance(project, dict) else None
            return [node] if node and node.state == "ACTIVE" else []

        nodes: list[ProjectNode] = []
        queue = [(parent, top_folder_name)]
        walked = 0
        while queue:
            container, folder_name = queue.pop(0)
            walked += 1
            if walked > MAX_CONTAINERS:
                msg = _("The parent holds more than %(max)s folders.") % {"max": MAX_CONTAINERS}
                raise FetchError(msg)
            queue.extend((folder["name"], str(folder.get("displayName") or folder["name"]))
                         for folder in self._pages(f"{base}/v3/folders", {"parent": container, "pageSize": 1000},
                                                   "folders", **kwargs)
                         if folder.get("state") == "ACTIVE" and str(folder.get("name") or "").startswith("folders/"))
            nodes.extend(node for project in self._pages(f"{base}/v3/projects", {"parent": container, "pageSize": 1000},
                                                         "projects", **kwargs)
                         if project.get("state") == "ACTIVE" and (node := project_node(project, folder_name)))
        return nodes

    def _display_name(self, base: str, resource: str) -> str:
        """An organization's or folder's display name; without the get permission it is named by its id."""
        try:
            data = self._get(f"{base}/v3/{resource}", role=BROWSER_ROLE, api="Cloud Resource Manager")
        except FetchError as exc:
            if exc.status == 403 and not isinstance(exc, FeatureDisabled):
                return resource
            raise
        return str((data or {}).get("displayName") or resource) if isinstance(data, dict) else resource


def _labels_text(labels: dict) -> str:
    return ",".join(f"{k}={v}" for k, v in sorted(labels.items()))[:ATTRIBUTE_VALUE_MAX]


# --------------------------------------------------------------------------------------------------
# Google Cloud SCC (findings)
# --------------------------------------------------------------------------------------------------

def _scc_project(result: dict) -> str:
    resource = result.get("resource") or {}
    metadata = resource.get("gcpMetadata") or {}
    return str(metadata.get("project") or resource.get("projectName") or "")


def _scc_metadata(result: dict) -> tuple[dict, dict]:
    resource = result.get("resource") or {}
    return resource, resource.get("gcpMetadata") or {}


class SccFetcher(GoogleFetcher):

    """One ListFindings listing per operation, partitioned by project; findings outside a project go to a tenant."""

    role = SCC_ROLE
    api = "Security Command Center"

    def __init__(self, ctx):
        super().__init__(ctx)
        self._partition: dict[str, list[dict]] | None = None

    def scc_filter(self) -> str:
        clauses = ['state="ACTIVE"', 'mute!="MUTED"']
        if severities := SCC_SEVERITIES_BY_MIN.get(self.ctx.minimum_severity):
            clauses.append("(" + " OR ".join(f'severity="{s}"' for s in severities) + ")")
        return " AND ".join(clauses)

    def partition(self) -> dict[str, list[dict]]:
        if self._partition is None:
            if not re.match(SCC_PARENT_RE, self.parent):
                msg = _("Set the Parent Resource to organizations/<id>, folders/<id> or projects/<id>.")
                raise FetchError(msg)
            parts: dict[str, list[dict]] = defaultdict(list)
            url = f"{self.location}/v2/{self.parent}/sources/-/locations/global/findings"
            for result in self._pages(url, {"filter": self.scc_filter(), "pageSize": 1000}, "listFindingsResults"):
                if isinstance(result, dict) and isinstance(result.get("finding"), dict):
                    parts[_scc_project(result) or OUTSIDE_PROJECTS].append(result)
            self._partition = dict(parts)
        return self._partition

    def check(self) -> CheckResult:
        return CheckResult(visible=len(self.partition()))

    def discover(self) -> list[DiscoveredRecord]:
        placement = str((self.ctx.options or {}).get("organization_placement") or "default")
        records = []
        for key, results in self.partition().items():
            if key == OUTSIDE_PROJECTS:
                records.append(DiscoveredRecord(
                    vendor_id=OUTSIDE_PROJECTS, vendor_name=f"{self.ctx.label} (outside projects)",
                    kind=RecordKind.TENANT, attributes={"SCOPE": OUTSIDE_PROJECTS, "ORGANIZATION": self._organization(results)}))
                continue
            resource, metadata = _scc_metadata(results[0])
            project_id = str(metadata.get("projectDisplayName") or resource.get("projectDisplayName")
                             or key.rsplit("/", 1)[-1])
            folders = [f for f in metadata.get("folders") or resource.get("folders") or [] if isinstance(f, dict)]
            folder_names = [str(f.get("resourceFolderDisplayName") or f.get("resourceFolder") or "") for f in folders]
            if placement == "per_project":
                organization_name = project_id
            elif placement == "per_folder":
                organization_name = next((n for n in folder_names[:1] if n), project_id)
            else:
                organization_name = ""
            records.append(DiscoveredRecord(
                vendor_id=key, vendor_name=project_id, kind=RecordKind.PROJECT,
                organization_name=organization_name,
                attributes={"PROJECT_RESOURCE": key, "PROJECT_ID": project_id,
                            "FOLDER_NAMES": ",".join(n for n in folder_names if n)[:ATTRIBUTE_VALUE_MAX],
                            "ORGANIZATION": self._organization(results), "SCOPE": "project"}))
        return records

    @staticmethod
    def _organization(results: list[dict]) -> str:
        for result in results:
            _resource, metadata = _scc_metadata(result)
            if metadata.get("organization"):
                return str(metadata["organization"])
        return ""

    def fetch(self, record, subtype):
        key = OUTSIDE_PROJECTS if record.kind == RecordKind.TENANT else record.vendor_id
        buffer = ReportBuffer(record.vendor_name)
        buffer.write_chunk(b'{"listFindingsResults": [')
        for idx, result in enumerate(self.partition().get(key, [])):
            buffer.add_row((b", " if idx else b"") + json.dumps(result).encode("utf-8"))
        buffer.write_chunk(b"]}")
        return buffer.to_report(subtype.file_name)


# --------------------------------------------------------------------------------------------------
# Google Artifact Analysis (findings)
# --------------------------------------------------------------------------------------------------

def parser_can_read(occurrence: dict) -> bool:
    """GCloudArtifactScanParser indexes packageIssue[0] and these keys without a guard."""
    vulnerability = occurrence.get("vulnerability")
    if not isinstance(vulnerability, dict):
        return False
    issues = vulnerability.get("packageIssue")
    if not isinstance(issues, list) or not issues or not isinstance(issues[0], dict):
        return False
    issue = issues[0]
    return (all(k in occurrence for k in ("name", "noteName", "resourceUri")) and "shortDescription" in vulnerability
            and "affectedCpeUri" in issue and "affectedPackage" in issue
            and "fullName" in (issue.get("affectedVersion") or {}))


class ArtifactAnalysisFetcher(GoogleFetcher):

    role = ARTIFACT_ROLE
    api = "Container Analysis"

    def __init__(self, ctx):
        super().__init__(ctx)
        self._projects: list[ProjectNode] | None = None

    def projects(self) -> list[ProjectNode]:
        if self._projects is None:
            if self.parent and not re.match(SCC_PARENT_RE, self.parent):
                msg = _("Set the Parent to organizations/<id>, folders/<id> or projects/<id>, or leave it blank.")
                raise FetchError(msg)
            self._projects = self.walk_projects(self.parent)
        return self._projects

    def check(self) -> CheckResult:
        return CheckResult(visible=len(self.projects()))

    def discover(self) -> list[DiscoveredRecord]:
        return [DiscoveredRecord(vendor_id=node.project_id, vendor_name=node.project_id, kind=RecordKind.PROJECT,
                                 attributes={"PROJECT_ID": node.project_id, "PROJECT_NUMBER": node.number,
                                             "PROJECT_NAME": node.display_name})
                for node in self.projects()]

    def fetch(self, record, subtype):
        url = f"{self.location}/v1/projects/{urllib.parse.quote(record.vendor_id, safe='')}/occurrences"
        buffer = ReportBuffer(record.vendor_name)
        grouped: dict[str, list[dict]] = defaultdict(list)
        kept = 0
        for occurrence in self._pages(url, {"filter": 'kind="VULNERABILITY"', "pageSize": 1000}, "occurrences"):
            if not isinstance(occurrence, dict) or not parser_can_read(occurrence):
                continue
            kept += 1
            if kept > buffer.max_items:
                buffer.close()
                raise too_many_findings_error(record.vendor_name, buffer.max_items)
            vulnerability = occurrence["vulnerability"]
            severity = str(vulnerability.get("effectiveSeverity") or vulnerability.get("severity")
                           or "SEVERITY_UNSPECIFIED")
            grouped[severity].append(occurrence)

        buffer.write_chunk(b'{"package_vulnerability_summary": {"vulnerabilities": {')
        for group_idx, (severity, occurrences) in enumerate(grouped.items()):
            buffer.write_chunk((b", " if group_idx else b"") + json.dumps(severity).encode("utf-8") + b": [")
            for idx, occurrence in enumerate(occurrences):
                buffer.add_row((b", " if idx else b"") + json.dumps(occurrence).encode("utf-8"))
            buffer.write_chunk(b"]")
        buffer.write_chunk(b"}}}")
        return buffer.to_report(subtype.file_name)


# --------------------------------------------------------------------------------------------------
# Google Cloud (assets)
# --------------------------------------------------------------------------------------------------

class GoogleCloudFetcher(GoogleFetcher):

    """Every ACTIVE project under the parent becomes an ASSET record; its nearest folder names its organization."""

    def __init__(self, ctx):
        super().__init__(ctx)
        self._found: list[DiscoveredRecord] | None = None

    def _records(self) -> list[DiscoveredRecord]:
        if self._found is not None:
            return self._found
        if self.parent.startswith("projects/"):
            msg = _("For a single project, use the Google Cloud SCC connector.")
            raise FetchError(msg)
        if self.parent and not re.match(FOLDER_PARENT_RE, self.parent):
            msg = _("Set the Parent Resource to organizations/<id> or folders/<id>, or leave it blank.")
            raise FetchError(msg)
        organization = top_folder = ""
        if self.parent.startswith("organizations/"):
            organization = self._display_name(self.location, self.parent)
        elif self.parent.startswith("folders/"):
            top_folder = self._display_name(self.location, self.parent)
        self._found = [
            DiscoveredRecord(
                vendor_id=node.name, vendor_name=node.project_id, asset_name=node.project_id, kind=RecordKind.ASSET,
                organization_name=node.folder_name or organization,
                attributes={"PROJECT_ID": node.project_id, "PROJECT_NUMBER": node.number,
                            "DISPLAY_NAME": node.display_name, "PARENT": node.parent,
                            "FOLDER_NAME": node.folder_name, "STATE": node.state,
                            "LABELS": _labels_text(node.labels)})
            for node in self.walk_projects(self.parent, self.location, top_folder_name=top_folder)]
        return self._found

    def check(self) -> CheckResult:
        return CheckResult(visible=len(self._records()))

    def discover(self) -> list[DiscoveredRecord]:
        return self._records()
