"""
The upstream connector catalog.

Upstream connectors pull findings or asset inventory from external vendor tools into DefectDojo.
The framework supports two pulling engines (upstream DefectDojo 3.6.0 removed the OSS API importers, the
``Tool_Configuration`` and the ``Product_API_Scan_Configuration`` the former third engine pulled through):

* ``Engine.FETCH``: a connector fetcher subclassing ``dojo.pro.connectors.fetchers.base.Fetcher``
  communicates directly with the vendor API, returning complete reports per record and subtype.
  Reports are imported via scan parsers using ``ConnectorImporter`` and ``ConnectorReImporter``.
* ``Engine.ASSETS``: a connector fetcher pulls asset and inventory data directly into assets.

Subtypes and Scan Types:
A finding connector can define multiple subtypes (data classes or sub-scan-types), each mapped
to its own test and imported with either an OSS parser or a fork parser in
``dojo/pro/connectors/parsers/``.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import TYPE_CHECKING

from django.utils.translation import gettext_lazy as _

from dojo.pro.connectors.constants import ConnectorType, Engine, RecordKind

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass(frozen=True)
class FieldSpec:
    name: str
    label: object
    help_text: object = ""
    kind: str = "text"  # text | date | multichoice | textarea | int | bool | choice | json
    required: bool = False
    choices: tuple[tuple[str, object], ...] = ()
    placeholder: object = ""
    min_value: int | None = None
    max_value: int | None = None
    default: object = None
    immutable: bool = False
    disabled_reason: object = ""
    disabled_choices: dict[str, str] = field(default_factory=dict)
    validate: str | None = None
    # An optional field a connector saved before it existed must still choose (the edit form asks, as for a required one)
    ask_if_missing: bool = False
    # With ask_if_missing: the label of the box that chooses the blank value ("every ...") for such a connector. The
    # edit form then refuses a blank value without the box, so saving the form never makes that choice silently.
    blank_choice_label: object = ""


@dataclass(frozen=True)
class SecretSpec:
    label: object = _("Secret")
    help_text: object = ""
    widget: str = "password"  # password | textarea
    max_length: int = 900
    validate: str | None = None
    # The edit form's help while a value is stored (the second secret's; the first has its own)
    stored_help: object = ""


@dataclass(frozen=True)
class SubtypeSpec:
    key: str
    label: object
    scan_type: str
    parser: str | None = None
    option: str | None = None
    option_value: object = None
    attribute: str | None = None
    attribute_value: object = None
    empty_report: bytes = b"[]"
    file_name: str = "report.json"


def subtype_on(subtype: SubtypeSpec, options: dict) -> bool:
    if not subtype.option:
        return True
    val = options.get(subtype.option)
    if subtype.option_value is None:
        return bool(val)
    if isinstance(val, (list, tuple, set)) and not isinstance(val, (str, bytes)):
        return subtype.option_value in val
    return val == subtype.option_value


@dataclass(frozen=True)
class KeySpec:
    label: object
    help_text: object = ""
    required: bool = True
    placeholder: object = ""


@dataclass(frozen=True)
class DiscoveredRecord:
    vendor_id: str
    vendor_name: str
    vendor_key_2: str = ""
    kind: str = RecordKind.PROJECT
    attributes: dict = field(default_factory=dict)
    asset_name: str = ""
    fallback_asset_name: str = ""
    description: str = ""
    organization_name: str = ""
    tags: tuple[str, ...] = ()
    lifecycle: str = ""
    member_emails: tuple[str, ...] = ()

    def __post_init__(self):
        if not self.asset_name and self.vendor_name:
            object.__setattr__(self, "asset_name", self.vendor_name)
        if isinstance(self.tags, (list, set)):
            object.__setattr__(self, "tags", tuple(self.tags))
        if isinstance(self.member_emails, (list, set)):
            object.__setattr__(self, "member_emails", tuple(self.member_emails))


@dataclass(frozen=True)
class ConnectorSpec:
    key: str
    display_name: str
    connector_type: str = ConnectorType.FINDINGS
    icon: str = "fa-solid fa-gears"
    engine: str = Engine.FETCH
    fetcher: str | None = None
    subtypes: tuple[SubtypeSpec, ...] = ()
    custom_attribute_keys: tuple[str, ...] = ()
    secret: SecretSpec | None = None
    location_hosts: tuple[str, ...] = ()
    normalize_location: Callable[[str], str] | None = None
    missing_grace: timedelta = timedelta(0)
    immutable_fields: tuple[str, ...] = ()
    secret_help: object = ""
    location_default: str = ""
    location_fixed: bool = False
    location_help: object = ""
    import_fields: tuple[FieldSpec, ...] = ()
    validate_form: str | None = None
    validate_discovery: str | None = None
    dynamic_attribute_keys: str | None = None
    tenant_covers_projects: bool = False
    record_key: KeySpec | None = None
    record_key_2: KeySpec | None = None
    notes: tuple[object, ...] = field(default_factory=tuple)
    default_organization: str = ""
    refresh_assets: bool = True
    prune_vanished_new: bool = False
    prune_tags: bool = False
    asset_sync_help: object = _("Update the mapped assets from %(tool)s.")
    # A record with a second key (a version) stays present while Discover lists a record with its first key alone
    key_2_pins_within_key_1: bool = False
    # A record with a second key is skipped by a sync while a record with its first key alone maps to the same asset
    # (Black Duck: Pro has project records only; a pre-3.6.0 version record would import the project twice)
    key_2_yields_to_key_1: bool = False
    # A record whose vendor ID joins several of the tool's IDs with this separator (Edgescan records saved before
    # upstream 3.6.0: "60,61") is present while Discover lists every part: never marked missing, and brought back
    # from missing. Discover itself only lists single IDs, so such a record is never created anew.
    vendor_id_parts_separator: str = ""
    # The parser sets each finding's active/verified from the vendor's status: the first import does not force both on
    parser_sets_status: bool = False
    # An optional second secret (Cobalt.io's Organization Token), encrypted on UpstreamConnector.secret_2, write-only:
    # blank keeps a stored one. Its blank value is chosen with a box labelled secret_2_blank_choice_label, recorded as
    # options[secret_2_blank_option] = True; secret_2_blank_chosen(options) says whether a connector chose it (None:
    # that option alone). A connector that has neither a stored secret nor the choice is asked on its edit form.
    secret_2: SecretSpec | None = None
    secret_2_blank_choice_label: object = ""
    secret_2_blank_option: str = ""
    secret_2_blank_chosen: Callable[[dict], bool] | None = None

    @property
    def available(self) -> bool:
        return self.fetcher is not None

    @property
    def supports_discovery(self) -> bool:
        return self.available

    @property
    def effective_subtypes(self) -> tuple[SubtypeSpec, ...]:
        if self.connector_type == ConnectorType.ASSETS or self.engine == Engine.ASSETS:
            return ()
        return self.subtypes

    @property
    def sync_help(self) -> object:
        if self.connector_type == ConnectorType.ASSETS or self.engine == Engine.ASSETS:
            return self.asset_sync_help or _("Update the mapped assets from %(tool)s.")
        return _("Retrieve and import findings from %(tool)s for all mapped assets.")

    @property
    def secret_spec(self) -> SecretSpec:
        if self.secret is not None:
            return self.secret
        if self.secret_help:
            return SecretSpec(help_text=self.secret_help)
        return SecretSpec()

    @property
    def type_label(self):
        return ConnectorType(self.connector_type).label

    def options_for(self, cleaned: dict) -> dict:
        return {f.name: cleaned[f.name] for f in self.import_fields if f.name in cleaned}

    def initial_from_options(self, options: dict) -> dict:
        return {f.name: options[f.name] for f in self.import_fields if f.name in options}


SEVERITY_CHOICES = (
    ("Critical", _("Critical")),
    ("High", _("High")),
    ("Medium", _("Medium")),
    ("Low", _("Low")),
    ("Info", _("Info")),
)
SEVERITY_RANKS = {
    "critical": ("Critical", 5),
    "high": ("High", 4),
    "medium": ("Medium", 3),
    "low": ("Low", 2),
    "info": ("Info", 1),
}


def parse_issue_severity_labels(value: str | None) -> dict[str, tuple[str, int]]:
    """
    Parses 'Severity=label1,label2; ...' into a dict mapping lowercase label to (Severity_Title, rank).
    If value is blank, defaults to matching critical, high, medium, low, info as-is.
    """
    if not value or not value.strip():
        return dict(SEVERITY_RANKS)

    mapping = {}
    for raw_part in value.split(";"):
        part = raw_part.strip()
        if not part or "=" not in part:
            continue
        sev_raw, labels_raw = part.split("=", 1)
        sev_key = sev_raw.strip().lower()
        if sev_key not in SEVERITY_RANKS:
            continue
        sev_info = SEVERITY_RANKS[sev_key]
        for label in labels_raw.split(","):
            lbl = label.strip().lower()
            if lbl:
                mapping[lbl] = sev_info
    return mapping


def validate_issue_severity_labels(value: str | None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415
    from django.utils.translation import gettext as _  # noqa: PLC0415

    if not value or not value.strip():
        return

    valid_severities = {"critical", "high", "medium", "low", "info"}
    seen_labels: dict[str, str] = {}

    for raw_part in value.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        if "=" not in part:
            msg = _("Invalid clause '%(clause)s'. Expected format 'Severity=label1,label2'.") % {"clause": part}
            raise ValidationError(msg)
        sev_raw, labels_raw = part.split("=", 1)
        sev_name = sev_raw.strip()
        sev_lower = sev_name.lower()
        if sev_lower not in valid_severities:
            msg = _("Unknown severity '%(sev)s'. Valid severities are Critical, High, Medium, Low, Info.") % {"sev": sev_name}
            raise ValidationError(msg)

        for label in labels_raw.split(","):
            lbl = label.strip()
            if not lbl:
                continue
            lbl_lower = lbl.lower()
            if lbl_lower in seen_labels and seen_labels[lbl_lower] != sev_lower:
                msg = _("Label '%(label)s' cannot be mapped to multiple severities (found in %(sev1)s and %(sev2)s).") % {
                    "label": lbl,
                    "sev1": seen_labels[lbl_lower].capitalize(),
                    "sev2": sev_name.capitalize(),
                }
                raise ValidationError(msg)
            seen_labels[lbl_lower] = sev_lower


def normalize_wiz_location(url: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if cleaned.endswith("/graphql"):
        return cleaned
    return f"{cleaned}/graphql"


WIZ_ISSUES_PARSER = "dojo.pro.connectors.parsers.wiz.WizIssuesParser"
EMPTY_WIZ_ISSUES_CSV = (
    b"Title,Issue ID,Severity,Status,Created At,Updated At,Due At,Resolved Time,Description,"
    b"Remediation Recommendation,Control ID,Resource Name,Resource Type,Resource external ID,"
    b"Resource Region,Resource Platform,Resource Status,Resource Tags,Subscription ID,"
    b"Subscription Name,Project IDs,Project Names,Wiz URL,Framework Tags\r\n"
)
EMPTY_WIZ_VULNERABILITIES_CSV = (
    b"ID,Name,DetailedName,Version,FixedVersion,VendorSeverity,FindingStatus,FirstDetected,"
    b"LastDetected,Remediation,LocationPath,DetectionMethod,Link,WizURL,HasExploit,"
    b"HasCisaKevExploit,Projects,AssetID,AssetName,AssetRegion,ProviderUniqueId,"
    b"CloudProviderURL,CloudPlatform,SubscriptionExternalId,SubscriptionId,"
    b"SubscriptionName,Tags\r\n"
)


def validate_github_security_form(cleaned: dict, user=None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.base import FetchError  # noqa: PLC0415 -- keeps registry import-light
    from dojo.pro.connectors.fetchers.github import github_graphql_url  # noqa: PLC0415

    try:
        github_graphql_url(cleaned.get("location") or "")
    except FetchError as exc:
        raise ValidationError({"location": str(exc)}) from exc


def normalize_sonarqube_location(url: str) -> str:
    """The server root, as Pro stores it, scheme lower-cased; a Location saved before upstream 3.6.0 ended in /api."""
    cleaned = (url or "").strip().rstrip("/").removesuffix("/api").rstrip("/")
    scheme, sep, rest = cleaned.partition("://")
    return f"{scheme.lower()}{sep}{rest}" if sep else cleaned


normalize_blackduck_location = normalize_sonarqube_location  # the same rule: the server root, no /api


def validate_blackduck_form(cleaned: dict, user=None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.base import FetchError, https_root  # noqa: PLC0415 -- keeps registry import-light

    try:
        https_root(cleaned.get("location") or "", "/api")
    except FetchError as exc:
        raise ValidationError({"location": str(exc)}) from exc


def normalize_bugcrowd_location(url: str) -> str:
    """The API root, scheme lower-cased, no trailing slash."""
    cleaned = (url or "").strip().rstrip("/")
    scheme, sep, rest = cleaned.partition("://")
    return f"{scheme.lower()}{sep}{rest}" if sep else cleaned


def validate_bugcrowd_form(cleaned: dict, user=None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.base import FetchError, https_root  # noqa: PLC0415 -- keeps registry import-light

    try:
        https_root(cleaned.get("location") or "")
    except FetchError as exc:
        raise ValidationError({"location": str(exc)}) from exc


def validate_bugcrowd_token(secret: str) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.bugcrowd import token_ok  # noqa: PLC0415 -- keeps registry import-light

    if not token_ok(secret):
        raise ValidationError(_("A Bugcrowd API token is <username>:<password>, without spaces or other characters "
                                "outside visible ASCII."))


BUGCROWD_STATES = (
    ("new", _("New")),
    ("triaged", _("Triaged")),
    ("unresolved", _("Unresolved")),
    ("resolved", _("Resolved")),
    ("informational", _("Informational")),
    ("not_applicable", _("Not Applicable")),
    ("not_reproducible", _("Not Reproducible")),
    ("out_of_scope", _("Out of Scope")),
)


def normalize_cobalt_location(url: str) -> str:
    """The API root, scheme lower-cased, no trailing slash."""
    cleaned = (url or "").strip().rstrip("/")
    scheme, sep, rest = cleaned.partition("://")
    return f"{scheme.lower()}{sep}{rest}" if sep else cleaned


def validate_cobalt_form(cleaned: dict, user=None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.base import FetchError, https_root  # noqa: PLC0415 -- keeps registry import-light

    try:
        https_root(cleaned.get("location") or "")
    except FetchError as exc:
        raise ValidationError({"location": str(exc)}) from exc


def validate_cobalt_org_token(secret: str) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.cobalt import ORG_TOKEN_MAX, visible_ascii  # noqa: PLC0415

    if not visible_ascii(secret, ORG_TOKEN_MAX):
        raise ValidationError(_("A Cobalt.io organization token has no spaces or other characters outside visible "
                                "ASCII, and at most 512 characters."))


def cobalt_all_organizations(options: dict) -> bool:
    from dojo.pro.connectors.fetchers.cobalt import all_organizations_chosen  # noqa: PLC0415 -- import-light

    return all_organizations_chosen(options)


def validate_cobalt_token(secret: str) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.cobalt import token_ok  # noqa: PLC0415 -- keeps registry import-light

    if not token_ok(secret):
        raise ValidationError(_("A Cobalt.io API token has no spaces or other characters outside visible ASCII."))


def normalize_edgescan_location(url: str) -> str:
    """The server root, scheme lower-cased, no trailing slash."""
    cleaned = (url or "").strip().rstrip("/")
    scheme, sep, rest = cleaned.partition("://")
    return f"{scheme.lower()}{sep}{rest}" if sep else cleaned


def validate_edgescan_form(cleaned: dict, user=None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.base import FetchError, https_root  # noqa: PLC0415 -- keeps registry import-light

    try:
        https_root(cleaned.get("location") or "")
    except FetchError as exc:
        raise ValidationError({"location": str(exc)}) from exc


def validate_edgescan_token(secret: str) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.edgescan import token_ok  # noqa: PLC0415 -- keeps registry import-light

    if not token_ok(secret):
        raise ValidationError(_("An Edgescan API token has no spaces or other characters outside visible ASCII."))


def validate_sonarqube_form(cleaned: dict, user=None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.base import FetchError  # noqa: PLC0415 -- keeps registry import-light
    from dojo.pro.connectors.fetchers.sonarqube import (  # noqa: PLC0415
        NEEDS_ORGANIZATION,
        is_sonarcloud,
        sonarqube_server,
    )

    location = cleaned.get("location") or ""
    try:
        sonarqube_server(location)
    except FetchError as exc:
        raise ValidationError({"location": str(exc)}) from exc
    if is_sonarcloud(location) and not (cleaned.get("organization") or "").strip():
        raise ValidationError({"organization": NEEDS_ORGANIZATION})


SONARQUBE_ISSUE_TYPES = (
    ("VULNERABILITY", _("Security Vulnerabilities")),
    ("HOTSPOT", _("Security Hotspots")),
    ("BUG", _("Bugs")),
    ("CODE_SMELL", _("Code Smells")),
)


BACKSTAGE_ORGANIZATIONS_REFUSED = _("Creating organizations from Backstage systems needs the Add Organization "
                                    "permission, which %(user)s does not have.")
BACKSTAGE_ATTRIBUTE_NAME = r"^[A-Z][A-Z0-9_]{0,63}$"


def _may_create_organizations(user) -> bool:
    from dojo.authorization.authorization import user_has_global_permission  # noqa: PLC0415 -- keeps registry import-light
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415

    return user is not None and user_has_global_permission(user, Permissions.Product_Type_Add)


def validate_backstage_form(cleaned: dict, user=None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    if cleaned.get("create_organizations") and not _may_create_organizations(user):
        raise ValidationError({"create_organizations": BACKSTAGE_ORGANIZATIONS_REFUSED
                               % {"user": getattr(user, "username", "") or "this user"}})


def validate_backstage_discovery(connector, user) -> None:
    """Only an auto-mapping Discover creates organizations: refuse it before anything is fetched or written."""
    from django.utils.translation import gettext as _  # noqa: PLC0415

    from dojo.pro.connectors.services import ConnectorError  # noqa: PLC0415 -- services imports the registry

    if user is None or not connector.auto_map or not (connector.options or {}).get("create_organizations"):
        return
    if not _may_create_organizations(user):
        raise ConnectorError(_("Creating organizations from Backstage systems needs the Add Organization permission, "
                               "which %(user)s no longer has.") % {"user": user.username})


def validate_annotation_mappings(value) -> None:
    import re  # noqa: PLC0415

    from django.core.exceptions import ValidationError  # noqa: PLC0415
    from django.utils.translation import gettext as _  # noqa: PLC0415

    try:
        data = json.loads(value) if isinstance(value, str) else value
    except ValueError as exc:
        raise ValidationError(_("Enter a JSON object.")) from exc
    if not isinstance(data, dict):
        raise ValidationError(_("Enter a JSON object of annotation keys to attribute names."))
    for key, target in data.items():
        if not isinstance(key, str) or not key.strip() or not isinstance(target, str):
            raise ValidationError(_("Annotation keys and attribute names must be strings."))
        if target != "tag" and not re.match(BACKSTAGE_ATTRIBUTE_NAME, target):
            raise ValidationError(_('"%(name)s" is not a valid attribute name: use upper-case letters, digits and '
                                    'underscores (at most 64), or "tag".') % {"name": target})


def validate_gitlab_form(cleaned: dict, user=None) -> None:
    from django.core.exceptions import ValidationError  # noqa: PLC0415

    from dojo.pro.connectors.fetchers.base import FetchError  # noqa: PLC0415 -- keeps registry import-light
    from dojo.pro.connectors.fetchers.gitlab import gitlab_api_base  # noqa: PLC0415

    try:
        gitlab_api_base(cleaned.get("location") or "")
    except FetchError as exc:
        raise ValidationError({"location": str(exc)}) from exc


def normalize_gitlab_location(url: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    return cleaned.removesuffix("/api/v4").rstrip("/")


def normalize_backstage_location(url: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    return cleaned.removesuffix("/api/catalog")


GOOGLE_KEY_VALIDATOR = "dojo.pro.connectors.fetchers.google.validate_service_account_key"
GOOGLE_PARENT_VALIDATOR = "dojo.pro.connectors.fetchers.google.validate_parent"
GOOGLE_LOCATION_HELP = _("Leave the default unless you use a non-standard endpoint.")
SCC_GROUPING_REASON = _("This edition has no parent assets; findings are grouped by project.")


def google_secret(role_help) -> SecretSpec:
    return SecretSpec(label=_("Service Account Key"), widget="textarea", max_length=16384,
                      validate=GOOGLE_KEY_VALIDATOR, help_text=role_help)


def normalize_google_location(url: str) -> str:
    return (url or "").strip().rstrip("/")


# --------------------------------------------------------------------------------------------------
# Supported tools
# --------------------------------------------------------------------------------------------------

SUPPORTED: dict[str, ConnectorSpec] = {spec.key: spec for spec in (
    ConnectorSpec(
        key="github-security",
        display_name="GitHub Advanced Security",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.github.GitHubSecurityFetcher",
        location_default="https://api.github.com",
        location_help=_(
            "https://api.github.com, https://api.<subdomain>.ghe.com for GHE.com, or https://<host>/api/v3 for "
            "GitHub Enterprise Server.",
        ),
        validate_form="dojo.pro.connectors.registry.validate_github_security_form",
        secret_help=_(
            "A personal access token (fine-grained: read-only Code scanning alerts, Dependabot alerts and Secret "
            "scanning alerts on the organization's repositories, plus read-only Issues for issue import; classic: repo "
            "and security_events).",
        ),
        # Pro's keys first; OWNER as in the GitHub connector, then the keys only this build has
        custom_attribute_keys=(
            "REPO_NAME",
            "REPO_FULL_NAME",
            "REPO_URL",
            "OWNER",
            "REPO_ID",
            "DEFAULT_BRANCH",
            "VISIBILITY",
            "ORGANIZATION",
            "HAS_ISSUES",
        ),
        import_fields=(
            FieldSpec(
                "organization",
                _("Organization"),
                _("The organization login."),
                required=True,
            ),
            FieldSpec(
                "issue_labels",
                _("Issue Labels"),
                _(
                    "Comma-separated labels. An issue must carry every listed label; no issue is imported while this is "
                    "blank.",
                ),
            ),
            FieldSpec(
                "issue_severity_labels",
                _("Issue Severity Labels"),
                _(
                    "Map labels to severities in the format 'Severity=label1,label2; ...'. Blank matches the severities "
                    "critical, high, medium, low, info as-is.",
                ),
                validate="dojo.pro.connectors.registry.validate_issue_severity_labels",
            ),
            FieldSpec(
                "default_issue_severity",
                _("Default Issue Severity"),
                _("The severity assigned to qualifying issues with no recognised label."),
                kind="choice",
                choices=SEVERITY_CHOICES,
                default="Medium",
            ),
        ),
        subtypes=(
            SubtypeSpec(
                "code_scanning",
                _("Code Scanning"),
                "Github SAST Scan",
                empty_report=b"[]",
                file_name="code_scanning.json",
            ),
            SubtypeSpec(
                "dependabot",
                _("Dependabot"),
                "Github Vulnerability Scan",
                empty_report=b'{"data": {"repository": {"url": "", "vulnerabilityAlerts": {"nodes": []}}}}',
                file_name="dependabot.json",
            ),
            SubtypeSpec(
                "secret_scanning",
                _("Secret Scanning"),
                "Github Secrets Detection Report Scan",
                empty_report=b"[]",
                file_name="secret_scanning.json",
            ),
            SubtypeSpec(
                "issues",
                _("Issues"),
                "GitHub:Issues - Connectors Import",
                parser="dojo.pro.connectors.parsers.github_issues.GitHubIssuesParser",
                option="issue_labels",
                empty_report=b"[]",
                file_name="issues.json",
            ),
        ),
        record_key=KeySpec(_("Repository"), _("The GitHub repository.")),
    ),
    ConnectorSpec(
        key="github",
        display_name="GitHub",
        connector_type=ConnectorType.ASSETS,
        engine=Engine.ASSETS,
        fetcher="dojo.pro.connectors.fetchers.github.GitHubRepositoriesFetcher",
        location_default="https://api.github.com",
        location_fixed=True,
        location_hosts=("api.github.com",),
        location_help=_("The GitHub connector always connects to https://api.github.com."),
        secret_help=_(
            "A personal access token (fine-grained 'Metadata: Read-only' on the repositories or the organization; "
            "classic repo, or public_repo for public only, plus read:org; SSO organizations need the token authorized).",
        ),
        default_organization="GitHub Connector",
        refresh_assets=True,
        record_key=KeySpec(_("Repository"), _("The GitHub repository.")),
        # Pro's keys first; OWNER is kept as an alias of USER_NAME, then the keys only this build has
        custom_attribute_keys=(
            "ORGANIZATION_NAME",
            "OWNER_ID",
            "REPOSITORY_ID",
            "USER_NAME",
            "REPO_URL",
            "REPO_FULL_NAME",
            "OWNER",
            "DESCRIPTION",
            "OWNER_TYPE",
            "VISIBILITY",
            "ARCHIVED",
        ),
    ),
    ConnectorSpec(
        key="gitlab",
        display_name="GitLab",
        connector_type=ConnectorType.ASSETS,
        engine=Engine.ASSETS,
        fetcher="dojo.pro.connectors.fetchers.gitlab.GitLabProjectsFetcher",
        location_default="https://gitlab.com",
        location_help=_("https://gitlab.com or the base URL of a self-managed instance, such as "
                        "https://gitlab.example.com. /api/v4 is appended."),
        normalize_location=normalize_gitlab_location,
        validate_form="dojo.pro.connectors.registry.validate_gitlab_form",
        secret_help=_("A personal access token with the read_api scope. The connector lists the projects this "
                      "account is a member of."),
        refresh_assets=True,
        prune_vanished_new=True,
        record_key=KeySpec(_("Project"), _("The GitLab project.")),
        custom_attribute_keys=(
            "PROJECT_ID", "PATH_WITH_NAMESPACE", "NAMESPACE", "NAMESPACE_KIND", "WEB_URL", "DESCRIPTION",
            "DEFAULT_BRANCH", "ARCHIVED", "TOPICS",
        ),
        import_fields=(
            FieldSpec("exclude_archived", _("Exclude Archived Projects"),
                      _("Leave archived projects out of Discover and Sync: a mapped archived project becomes "
                        "missing (its mapping and data are kept), and an unmapped one is removed from the records."),
                      kind="bool", default=False),
        ),
        asset_sync_help=_("Update the mapped assets' names, descriptions and topic tags from %(tool)s."),
    ),
    ConnectorSpec(
        key="backstage",
        display_name="Backstage",
        connector_type=ConnectorType.ASSETS,
        engine=Engine.ASSETS,
        fetcher="dojo.pro.connectors.fetchers.backstage.BackstageFetcher",
        secret_help=_("The static external access token defined under backend.auth.externalAccess."),
        location_help=_("The Backstage backend root URL, for example https://backstage.example.com. /api/catalog is "
                        "appended."),
        normalize_location=normalize_backstage_location,
        validate_form="dojo.pro.connectors.registry.validate_backstage_form",
        validate_discovery="dojo.pro.connectors.registry.validate_backstage_discovery",
        dynamic_attribute_keys="dojo.pro.connectors.fetchers.backstage.annotation_attribute_keys",
        refresh_assets=True,
        prune_tags=True,
        record_key=KeySpec(_("Component"), _("The Backstage component.")),
        custom_attribute_keys=(
            "ENTITY_UID", "ENTITY_REF", "NAMESPACE", "NAME", "TITLE", "DESCRIPTION", "TYPE", "LIFECYCLE", "OWNER",
            "SYSTEM", "DOMAIN", "TAGS", "LINKS", "OWNER_EMAIL", "ANNOTATIONS",
        ),
        import_fields=(
            FieldSpec("namespaces", _("Namespaces"),
                      _("Comma-separated catalog namespaces to import; blank imports every namespace."),
                      placeholder=_("e.g. default,payments (leave blank for all namespaces)")),
            FieldSpec("component_types", _("Component Types"),
                      _("Comma-separated spec.type values, such as service,website; blank imports every type."),
                      placeholder=_("e.g. service,website")),
            FieldSpec("page_size", _("Page Size"), _("Components requested per catalog page (1-500)."),
                      kind="int", min_value=1, max_value=500, placeholder=_("e.g. 250")),
            FieldSpec("tls_verify", _("TLS Verification"),
                      _("Turn off only for a certificate DefectDojo cannot verify, such as an internal CA."),
                      kind="bool", default=True),
            FieldSpec("create_organizations", _("Create organizations from Backstage systems"),
                      _("When on, each system becomes an organization, created by auto-mapping if it does not exist; "
                        "saving needs the Add Organization permission, and so does every auto-mapping Discover. "
                        "When off, new assets go to the Organization for New Assets and the system becomes a "
                        "backstage:system tag."),
                      kind="bool", default=False),
            FieldSpec("uncategorized_organization", _("Uncategorized Organization"),
                      _("Only used when Create organizations from Backstage systems is on: the organization for "
                        "components without a system. Blank uses Backstage / Uncategorized."),
                      placeholder="Backstage / Uncategorized"),
            FieldSpec("owner_group_role", _("Owner Group Role"),
                      _("The role granted to the owning team on mapped assets."),
                      placeholder=_("e.g. Maintainer"),
                      disabled_reason=_("This edition's authorization has no roles; owners are added as authorized "
                                        "users of the asset.")),
            FieldSpec("annotation_mappings", _("Annotation Mappings"),
                      _('A JSON object mapping an annotation key to a record attribute name, or to "tag" for an '
                        "asset tag."),
                      kind="json", placeholder='{"github.com/project-slug": "GITHUB_PROJECT"}',
                      validate="dojo.pro.connectors.registry.validate_annotation_mappings"),
        ),
        asset_sync_help=_("Update the mapped assets, their tags, lifecycle and owners from %(tool)s."),
    ),
    ConnectorSpec(
        key="google-scc",
        display_name="Google Cloud SCC",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.google.SccFetcher",
        location_default="https://securitycenter.googleapis.com",
        location_hosts=("securitycenter.googleapis.com", ".rep.googleapis.com"),
        location_help=GOOGLE_LOCATION_HELP,
        normalize_location=normalize_google_location,
        secret=google_secret(_("Paste the entire contents of the service account's JSON key file. The account needs "
                               "Security Center Findings Viewer at the parent's scope.")),
        custom_attribute_keys=("PROJECT_RESOURCE", "PROJECT_ID", "FOLDER_NAMES", "ORGANIZATION", "SCOPE"),
        missing_grace=timedelta(days=14),
        import_fields=(
            FieldSpec("parent", _("Parent Resource"),
                      _("The organization, folder or project whose findings are imported: organizations/<id>, "
                        "folders/<id> or projects/<id>."),
                      required=True, placeholder="organizations/123456789012", validate=GOOGLE_PARENT_VALIDATOR),
            FieldSpec("asset_grouping", _("Asset Grouping"), _("How findings are grouped into records."),
                      kind="choice", default="project",
                      choices=(("project", _("Project")), ("resource_type", _("Resource Type")),
                               ("resource", _("Resource"))),
                      disabled_choices={"resource_type": SCC_GROUPING_REASON, "resource": SCC_GROUPING_REASON}),
            FieldSpec("organization_placement", _("Organization Placement"),
                      _("The organization of assets created by auto-mapping; applies to assets created afterwards."),
                      kind="choice", default="default",
                      choices=(("default", _("Connector Default Organization")), ("per_project", _("One per Project")),
                               ("per_folder", _("One per Folder")))),
        ),
        subtypes=(
            SubtypeSpec("default", _("Google Cloud SCC"), "Google Cloud SCC - Connectors Import",
                        empty_report=b'{"listFindingsResults": []}', file_name="scc-findings.json"),
        ),
        record_key=KeySpec(_("Project"), _("A Google Cloud project, or the record for findings outside projects.")),
    ),
    ConnectorSpec(
        key="gcp-artifact-analysis",
        display_name="Google Artifact Analysis",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.google.ArtifactAnalysisFetcher",
        location_default="https://containeranalysis.googleapis.com",
        location_hosts=("containeranalysis.googleapis.com",),
        location_help=GOOGLE_LOCATION_HELP,
        normalize_location=normalize_google_location,
        secret=google_secret(_("Paste the entire contents of the service account's JSON key file. The account needs "
                               "Container Analysis Occurrences Viewer, and Browser to list the projects.")),
        custom_attribute_keys=("PROJECT_ID", "PROJECT_NUMBER", "PROJECT_NAME"),
        import_fields=(
            FieldSpec("parent", _("Parent"),
                      _("Optional: narrows the projects to organizations/<id>, folders/<id> or projects/<id>. Blank "
                        "covers every project the account can list."),
                      placeholder="organizations/123456789012", validate=GOOGLE_PARENT_VALIDATOR),
        ),
        subtypes=(
            SubtypeSpec("default", _("Google Artifact Analysis"), "Google Cloud Artifact Vulnerability Scan",
                        empty_report=b'{"package_vulnerability_summary": {"vulnerabilities": {}}}',
                        file_name="artifact-analysis.json"),
        ),
        record_key=KeySpec(_("Project"), _("The Google Cloud project ID.")),
    ),
    ConnectorSpec(
        key="google-cloud",
        display_name="Google Cloud",
        connector_type=ConnectorType.ASSETS,
        engine=Engine.ASSETS,
        fetcher="dojo.pro.connectors.fetchers.google.GoogleCloudFetcher",
        location_default="https://cloudresourcemanager.googleapis.com",
        location_hosts=("cloudresourcemanager.googleapis.com",),
        location_help=GOOGLE_LOCATION_HELP,
        normalize_location=normalize_google_location,
        secret=google_secret(_("Paste the entire contents of the service account's JSON key file. The account needs "
                               "Browser (roles/browser) at the top of the scope.")),
        default_organization="Google Cloud",
        refresh_assets=False,
        custom_attribute_keys=("PROJECT_ID", "PROJECT_NUMBER", "DISPLAY_NAME", "PARENT", "FOLDER_NAME", "STATE",
                               "LABELS"),
        import_fields=(
            FieldSpec("parent", _("Parent Resource"),
                      _("organizations/<id> or folders/<id>. Blank, when there is no organization, imports every "
                        "readable project."),
                      placeholder="organizations/123456789012",
                      validate="dojo.pro.connectors.fetchers.google.validate_folder_parent"),
        ),
        record_key=KeySpec(_("Project"), _("The Google Cloud project.")),
        asset_sync_help=_("Mark mapped projects that no longer exist in %(tool)s as missing. Asset names and "
                          "organizations are not refreshed."),
    ),
    ConnectorSpec(
        key="cloudflare",
        display_name="Cloudflare",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.cloudflare.CloudflareFetcher",
        location_default="https://api.cloudflare.com/client/v4",
        location_fixed=True,
        location_hosts=("api.cloudflare.com",),
        location_help=_("The Cloudflare connector always connects to https://api.cloudflare.com/client/v4."),
        secret_help=_("A Cloudflare API token (not the Global API Key) with Zone > Zone > Read on all zones and read "
                      "access to Security Center, or the Read all resources template."),
        custom_attribute_keys=("ACCOUNT_ID", "ACCOUNT_NAME", "ZONE_ID", "ZONE_NAME", "SCOPE"),
        # A zone whose insights are all resolved keeps its record, as for SCC
        missing_grace=timedelta(days=14),
        subtypes=(
            SubtypeSpec("default", _("Cloudflare Insights"), "Cloudflare Insights", empty_report=b"[]",
                        file_name="cloudflare-insights.json"),
        ),
        record_key=KeySpec(_("Zone"), _("A Cloudflare zone, or the account record for insights not tied to a zone.")),
    ),
    ConnectorSpec(
        key="blackduck",
        display_name="Black Duck",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.blackduck.BlackDuckFetcher",
        location_help=_("The Black Duck server URL, for example https://blackduck.example.com/ (no /api)."),
        normalize_location=normalize_blackduck_location,
        validate_form="dojo.pro.connectors.registry.validate_blackduck_form",
        secret_help=_("A Black Duck API token (My Access Tokens > Create New Token) with read access. It is exchanged "
                      "for a short-lived bearer token on every run."),
        custom_attribute_keys=("PROJECT_ID", "PROJECT_NAME"),
        # "default": the key every Black Duck record row got before upstream 3.6.0, so those tests are reimported
        subtypes=(
            SubtypeSpec("default", _("Black Duck"), "Black Duck - Connectors Import",
                        parser="dojo.pro.connectors.parsers.blackduck.BlackDuckConnectorParser",
                        empty_report=b"[]", file_name="blackduck.json"),
        ),
        record_key=KeySpec(_("Project Name"), _("The Black Duck project.")),
        record_key_2=KeySpec(_("Version Name"), _("Optional: the project version to import. By default the released "
                                                  "version, else the first version listed."), required=False),
        # Records saved before upstream 3.6.0 name a version; Discover lists projects only and must not drop them
        key_2_pins_within_key_1=True,
        key_2_yields_to_key_1=True,  # owner decision 2026-12-10: no double import beside the project record
    ),
    ConnectorSpec(
        key="bugcrowd",
        display_name="Bugcrowd",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.bugcrowd.BugcrowdFetcher",
        location_default="https://api.bugcrowd.com",
        location_help=_("The Bugcrowd API URL: https://api.bugcrowd.com."),
        normalize_location=normalize_bugcrowd_location,
        validate_form="dojo.pro.connectors.registry.validate_bugcrowd_form",
        secret=SecretSpec(help_text=_("A Bugcrowd API token (API Credentials in Bugcrowd), in the form "
                                      "username:password. It is sent as an Authorization: Token header."),
                          validate="dojo.pro.connectors.registry.validate_bugcrowd_token"),
        custom_attribute_keys=("PROGRAM_ID", "PROGRAM_CODE", "PROGRAM_NAME"),
        import_fields=(
            FieldSpec("submission_states", _("Submission States"),
                      _("Import submissions in these states. Triaging submissions and duplicates are never imported."),
                      kind="multichoice", choices=BUGCROWD_STATES, required=True,
                      default=[key for key, _label in BUGCROWD_STATES]),
            FieldSpec("skip_blocked", _("Skip Blocked Submissions"),
                      _("Leave out submissions Bugcrowd marks as blocked."), kind="bool", default=False),
        ),
        # "default": the key every Bugcrowd record row got before upstream 3.6.0, so those tests are reimported
        subtypes=(
            SubtypeSpec("default", _("Bugcrowd"), "Bugcrowd - Connectors Import",
                        parser="dojo.pro.connectors.parsers.bugcrowd.BugcrowdConnectorParser",
                        empty_report=b"[]", file_name="bugcrowd.json"),
        ),
        record_key=KeySpec(_("Program Code"), _("The Bugcrowd program to import submissions from.")),
        record_key_2=KeySpec(_("Target"), _("Optional: only import submissions for this target of the program."),
                             required=False),
        # Records saved before upstream 3.6.0 may name a target; Discover lists programs only and must not drop them
        key_2_pins_within_key_1=True,
        parser_sets_status=True,  # Pro's state mapping: New not verified, Resolved and the rejected states inactive
    ),
    ConnectorSpec(
        key="cobalt",
        display_name="Cobalt.io",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.cobalt.CobaltFetcher",
        location_default="https://api.cobalt.io",
        location_help=_("The Cobalt.io API URL: https://api.cobalt.io, or your regional host (for example "
                        "https://api.us.cobalt.io)."),
        normalize_location=normalize_cobalt_location,
        validate_form="dojo.pro.connectors.registry.validate_cobalt_form",
        secret=SecretSpec(help_text=_("A Cobalt.io personal API token (Settings > API Tokens in Cobalt.io). It is sent "
                                      "as an Authorization: Bearer header."),
                          validate="dojo.pro.connectors.registry.validate_cobalt_token"),
        # Pro's form (owner decision 2026-12-10): an optional Organization Token pins the sync to one organization
        secret_2=SecretSpec(label=_("Organization Token"),
                            help_text=_("Optional: the token of one Cobalt.io organization, to pin the sync to it. "
                                        "Leave blank for every organization the API token can access. Stored "
                                        "encrypted and never shown again."),
                            max_length=512,
                            validate="dojo.pro.connectors.registry.validate_cobalt_org_token",
                            stored_help=_("An Organization Token is stored. Leave this empty to keep it, or tick All "
                                          "organizations to remove it.")),
        secret_2_blank_choice_label=_("All organizations"),
        secret_2_blank_option="all_organizations",  # noqa: S106 -- an options key, not a password
        secret_2_blank_chosen=cobalt_all_organizations,
        custom_attribute_keys=("ASSET_ID", "ASSET_TITLE", "ORG_ID", "ORG_NAME"),
        # "default": the key every Cobalt.io record row got before upstream 3.6.0, so those tests are reimported
        subtypes=(
            SubtypeSpec("default", _("Cobalt.io"), "Cobalt.io - Connectors Import",
                        parser="dojo.pro.connectors.parsers.cobalt.CobaltConnectorParser",
                        empty_report=b"[]", file_name="cobalt.json"),
        ),
        record_key=KeySpec(_("Asset ID"), _("The Cobalt.io asset to import findings from.")),
        parser_sets_status=True,  # the removed importer's state mapping: New and Triaging not verified, Valid Fix closed
    ),
    ConnectorSpec(
        key="edgescan",
        display_name="Edgescan",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.edgescan.EdgescanFetcher",
        location_default="https://live.edgescan.com",
        location_help=_("The Edgescan URL: https://live.edgescan.com for the hosted platform, or your tenant's host."),
        normalize_location=normalize_edgescan_location,
        validate_form="dojo.pro.connectors.registry.validate_edgescan_form",
        secret=SecretSpec(help_text=_("An Edgescan API token (Account settings > API tokens in Edgescan; it is shown "
                                      "only once). It is sent as the X-API-TOKEN header."),
                          validate="dojo.pro.connectors.registry.validate_edgescan_token"),
        custom_attribute_keys=("ASSET_ID", "ASSET_NAME"),
        # No import fields: Pro's only option is Minimum Severity (owner decision 2026-12-10, "match Pro"); an Opened
        # After date a connector stored earlier is ignored and dropped by its next save
        # "default": the key every Edgescan record row got before upstream 3.6.0, so those tests are reimported
        subtypes=(
            SubtypeSpec("default", _("Edgescan"), "Edgescan - Connectors Import",
                        parser="dojo.pro.connectors.parsers.edgescan.EdgescanConnectorParser",
                        empty_report=b"[]", file_name="edgescan.json"),
        ),
        record_key=KeySpec(_("Asset ID"), _("The Edgescan asset to import open vulnerabilities from.")),
        vendor_id_parts_separator=",",  # "60,61": a record saved before 3.6.0 naming several assets
    ),
    ConnectorSpec(
        key="sonarqube",
        display_name="SonarQube",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.sonarqube.SonarQubeFetcher",
        location_help=_("The SonarQube server URL, for example https://sonarcloud.io/ or https://sonarqube.example.com/ "
                        "(no /api)."),
        normalize_location=normalize_sonarqube_location,
        validate_form="dojo.pro.connectors.registry.validate_sonarqube_form",
        secret_help=_("A SonarQube user token (My Account > Security > Generate Token) that can browse the projects, "
                      "their issues and their security hotspots."),
        custom_attribute_keys=("COMPONENT_KEY", "ORGANIZATION_KEY", "COMPONENT_NAME"),
        import_fields=(
            FieldSpec("issue_types", _("Security Issue Types"),
                      _("What to import from each project: unresolved issues of the chosen types and security "
                        "hotspots still to review."),
                      kind="multichoice", choices=SONARQUBE_ISSUE_TYPES, required=True,
                      default=["VULNERABILITY", "HOTSPOT"]),
            FieldSpec("organization", _("Organization"),
                      _("SonarCloud only (required there): the organization key the projects belong to."),
                      placeholder="my-org"),
        ),
        # "default": the key every SonarQube record row got before upstream 3.6.0, so those tests are reimported
        subtypes=(
            SubtypeSpec("default", _("SonarQube"), "SonarQube - Connectors Import",
                        parser="dojo.pro.connectors.parsers.sonarqube.SonarQubeConnectorParser",
                        empty_report=b"[]", file_name="sonarqube.json"),
        ),
        record_key=KeySpec(_("Project Key"), _("The key of the SonarQube project.")),
        record_key_2=KeySpec(_("Organization"), _("SonarCloud only: overrides the connector's organization."),
                             required=False),
    ),
    ConnectorSpec(
        key="wiz",
        display_name="Wiz",
        connector_type=ConnectorType.FINDINGS,
        engine=Engine.FETCH,
        fetcher="dojo.pro.connectors.fetchers.wiz.WizFetcher",
        location_hosts=(".app.wiz.io",),
        location_help=_(
            "Your tenant's API endpoint (Wiz: User Settings > Tenant), for example https://api.us17.app.wiz.io/graphql. "
            "Note: Wiz for Government (auth.gov.wiz.io) and older tenants authenticating with audience beyond-api are "
            "refused until tested.",
        ),
        normalize_location=normalize_wiz_location,
        secret_help=_(
            "The client secret of a Wiz service account of type Custom Integration (GraphQL API) with the "
            "scopes read:projects, read:issues and read:vulnerabilities, scoped to the projects to import.",
        ),
        custom_attribute_keys=("PROJECT_ID", "PROJECT_NAME", "PROJECT_SLUG", "SCOPE"),
        tenant_covers_projects=True,
        immutable_fields=("minimum_severity",),
        import_fields=(
            FieldSpec(
                "client_id",
                _("Client ID"),
                _("The client ID of the Wiz service account."),
                required=True,
            ),
            FieldSpec(
                "import_types",
                _("Import Finding Types"),
                _(
                    "Vulnerability Findings can number in the millions; deselect them to import Issues only.",
                ),
                kind="multichoice",
                required=True,
                choices=(
                    ("issues", _("Issues")),
                    ("vulnerabilities", _("Vulnerability Findings")),
                ),
                default=["issues", "vulnerabilities"],
            ),
        ),
        subtypes=(
            SubtypeSpec(
                "issues",
                _("Issues"),
                "Wiz Scan",
                parser=WIZ_ISSUES_PARSER,
                option="import_types",
                option_value="issues",
                empty_report=EMPTY_WIZ_ISSUES_CSV,
                file_name="wiz-issues.csv",
            ),
            SubtypeSpec(
                "vulnerabilities",
                _("Vulnerability Findings"),
                "Wiz Scan",
                option="import_types",
                option_value="vulnerabilities",
                empty_report=EMPTY_WIZ_VULNERABILITIES_CSV,
                file_name="wiz-vulnerability-findings.csv",
            ),
        ),
        record_key=KeySpec(_("Project"), _("A Wiz project or the tenant record.")),
    ),
)}


# Pro's catalog (name, display name, connector type), as served by /api/vue/connector_registry/.
PRO_CATALOG: tuple[tuple[str, str, str], ...] = (
    ("42crunch", "42Crunch", "findings"), ("accuknox", "AccuKnox", "findings"), ("action1", "Action1", "findings"),
    ("acunetix-360", "Acunetix 360", "findings"), ("aikido", "Aikido Security", "findings"),
    ("akamai", "Akamai", "findings"), ("akto", "Akto", "findings"), ("alert-logic", "Alert Logic", "findings"),
    ("anchore-enterprise", "Anchore Enterprise", "findings"), ("appcheck", "AppCheck", "findings"),
    ("aqua", "Aqua Security", "findings"), ("aqua-supply-chain", "Aqua Supply Chain", "findings"),
    ("automox", "Automox", "findings"), ("azure", "Microsoft Azure", "assets"),
    ("azuredevops", "Azure DevOps", "assets"), ("backstage", "Backstage", "assets"),
    ("bd-continuous-dynamic", "Black Duck Continuous Dynamic", "findings"),
    ("beagle-security", "Beagle Security", "findings"), ("bigid", "BigID", "findings"),
    ("bitbucket", "Bitbucket", "assets"), ("blackduck", "Black Duck", "findings"),
    ("bright", "Bright Security", "findings"), ("bugcrowd", "Bugcrowd", "findings"),
    ("burp", "Burp Suite Enterprise", "findings"), ("calico-cloud", "Calico Cloud", "findings"),
    ("censys", "Censys", "findings"), ("checkmarx-one", "Checkmarx One", "findings"),
    ("chef-automate", "Chef Automate", "findings"), ("ci-fuzz", "CI Fuzz", "findings"),
    ("cloudflare", "Cloudflare", "findings"), ("cobalt", "Cobalt.io", "findings"), ("codacy", "Codacy", "findings"),
    ("contrast", "Contrast", "findings"), ("cortex-cloud", "Palo Alto Cortex Cloud", "findings"),
    ("cortex-xdr", "Palo Alto Cortex XDR", "findings"), ("cortex-xsiam", "Palo Alto Cortex XSIAM", "findings"),
    ("cortex-xsoar", "Palo Alto Cortex XSOAR", "findings"), ("coverity", "Coverity", "findings"),
    ("crowdstrike", "CrowdStrike Falcon", "findings"), ("cyberwatch", "Cyberwatch", "findings"),
    ("cycode", "Cycode", "findings"), ("cycognito", "CyCognito", "findings"),
    ("data-theorem", "Data Theorem", "findings"), ("datadog", "Datadog", "findings"),
    ("deepfence-threatmapper", "Deepfence ThreatMapper", "findings"), ("deepsource", "DeepSource", "findings"),
    ("defender", "Microsoft Defender", "findings"), ("defender-cloud", "Microsoft Defender for Cloud", "findings"),
    ("dependency-track", "Dependency-Track", "findings"), ("detectify", "Detectify", "findings"),
    ("dockerscout", "Docker Scout", "findings"), ("dragos", "Dragos", "findings"),
    ("edgescan", "Edgescan", "findings"), ("elastic-security", "Elastic Security", "findings"),
    ("endorlabs", "Endor Labs", "findings"), ("escape", "Escape", "findings"),
    ("fairwinds", "Fairwinds Insights", "findings"), ("finite-state", "Finite State", "findings"),
    ("fleet", "Fleet", "findings"), ("fortify", "Fortify", "findings"), ("fossa", "FOSSA", "findings"),
    ("gcp-artifact-analysis", "Google Artifact Analysis", "findings"), ("gitguardian", "GitGuardian", "findings"),
    ("github", "GitHub", "assets"), ("github-security", "GitHub Advanced Security", "findings"),
    ("gitlab", "GitLab", "assets"), ("google-cloud", "Google Cloud", "assets"),
    ("google-scc", "Google Cloud SCC", "findings"), ("group-ib-asm", "Group-IB ASM", "findings"),
    ("hackerone", "HackerOne", "findings"), ("halo-security", "Halo Security", "findings"),
    ("harbor", "Harbor", "findings"), ("hclappscan", "HCL AppScan", "findings"),
    ("hibp", "Have I Been Pwned", "findings"), ("hiddenlayer", "HiddenLayer", "findings"),
    ("holm-security", "Holm Security", "findings"), ("immuniweb", "ImmuniWeb", "findings"),
    ("insight-appsec", "Rapid7 InsightAppSec", "findings"), ("insightcloudsec", "InsightCloudSec", "findings"),
    ("intigriti", "Intigriti", "findings"), ("intruder", "Intruder", "findings"),
    ("iriusrisk", "IriusRisk", "findings"), ("jfrog", "JFrog XRay", "findings"), ("jit", "Jit", "findings"),
    ("jsmassets", "JSM Assets", "assets"),
    ("kenna", "Kenna Security (Cisco Vulnerability Management)", "findings"),
    ("klocwork", "Klocwork", "findings"), ("kubescape", "Kubescape", "findings"),
    ("lacework", "Lacework / FortiCNAPP", "findings"), ("mayhem", "Mayhem", "findings"),
    ("mend", "Mend", "findings"), ("mobsf", "MobSF", "findings"), ("netrise", "NetRise", "findings"),
    ("neuvector", "NeuVector", "findings"), ("nightfall", "Nightfall AI", "findings"),
    ("nowsecure", "NowSecure", "findings"), ("nozomi", "Nozomi Networks", "findings"),
    ("nuclei", "Nuclei (ProjectDiscovery Cloud)", "findings"), ("openvas", "OpenVAS / Greenbone", "findings"),
    ("orca", "Orca Security", "findings"), ("ostorlab", "Ostorlab", "findings"),
    ("parasoft", "Parasoft DTP", "findings"), ("picus", "Picus Security", "findings"),
    ("pingcastle", "PingCastle", "findings"), ("probely", "Probely", "findings"),
    ("promptfoo", "Promptfoo", "findings"), ("prowler", "Prowler", "findings"), ("qualys", "Qualys", "findings"),
    ("qualys-was", "Qualys TotalAppSec", "findings"), ("quay", "Quay", "findings"), ("qwiet", "Qwiet AI", "findings"),
    ("rapid7", "Rapid7 InsightVM", "findings"), ("rapid7-cloud", "Rapid7 InsightVM - Cloud Instance", "findings"),
    ("redhat-satellite", "Red Hat Satellite", "findings"), ("runzero", "runZero", "assets"),
    ("scantist", "Scantist", "findings"), ("security-hub", "Security Hub", "findings"),
    ("semgrep", "Semgrep", "findings"), ("servicenowcmdb", "ServiceNow CMDB", "assets"),
    ("shodan", "Shodan", "findings"), ("snyk", "Snyk", "findings"), ("socket", "Socket", "findings"),
    ("sonarqube", "SonarQube", "findings"), ("sonatype-iq", "Sonatype IQ", "findings"), ("soos", "SOOS", "findings"),
    ("spectra-assure", "ReversingLabs Spectra Assure", "findings"), ("stackhawk", "StackHawk", "findings"),
    ("sysdig", "Sysdig Secure", "findings"), ("tenable", "Tenable Vulnerability Management", "findings"),
    ("tenable-was", "Tenable Web App Scanning", "findings"), ("trivy-operator", "Trivy Operator", "findings"),
    ("trufflehog", "TruffleHog", "findings"), ("trustwave", "Trustwave Fusion", "findings"),
    ("uptycs", "Uptycs", "findings"), ("vanta", "Vanta", "findings"),
    ("venafi", "CyberArk Certificate Manager", "findings"), ("veracode", "Veracode", "findings"),
    ("vulnerability-manager-plus", "Vulnerability Manager Plus", "findings"), ("wallarm", "Wallarm", "findings"),
    ("wazuh", "Wazuh", "findings"), ("webinspect", "WebInspect Enterprise", "findings"), ("wiz", "Wiz", "findings"),
    ("yeswehack", "YesWeHack", "findings"), ("zimperium", "Zimperium", "findings"), ("zora", "Zora", "findings"),
)

# Font Awesome brand marks where one exists; everything else uses Pro's fallback icon (fa-gears).
BRAND_ICONS = {
    "azure": "fa-brands fa-microsoft", "azuredevops": "fa-brands fa-microsoft", "defender": "fa-brands fa-microsoft",
    "defender-cloud": "fa-brands fa-microsoft", "bitbucket": "fa-brands fa-bitbucket", "github": "fa-brands fa-github",
    "github-security": "fa-brands fa-github", "gitlab": "fa-brands fa-gitlab", "google-cloud": "fa-brands fa-google",
    "google-scc": "fa-brands fa-google", "gcp-artifact-analysis": "fa-brands fa-google",
    "security-hub": "fa-brands fa-aws", "cloudflare": "fa-brands fa-cloudflare", "dockerscout": "fa-brands fa-docker",
}


def get_spec(key: str) -> ConnectorSpec | None:
    """The supported spec for ``key``, or None when this edition cannot pull from the tool."""
    return SUPPORTED.get(key)


def catalog() -> list[ConnectorSpec]:
    """Every entry of Pro's catalog, alphabetical by display name."""
    entries = {key: SUPPORTED.get(key) or ConnectorSpec(key=key, display_name=name, connector_type=ctype)
               for key, name, ctype in PRO_CATALOG}
    specs = [replace(spec, icon=BRAND_ICONS[spec.key]) if spec.key in BRAND_ICONS else spec
             for spec in entries.values()]
    return sorted(specs, key=lambda s: s.display_name.lower())
