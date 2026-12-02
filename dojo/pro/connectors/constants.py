"""Vocabulary of the Connect area (Pro's ``connectionsVocabulary``)."""
from datetime import timedelta

from django.db import models
from django.utils.translation import gettext_lazy as _


class Engine(models.TextChoices):
    OSS_API = "oss_api", _("OSS API")
    FETCH = "fetch", _("Fetch")
    ASSETS = "assets", _("Assets")


class ConnectorType(models.TextChoices):
    FINDINGS = "findings", _("Finding Connector")
    ASSETS = "assets", _("Asset Connector")


class RecordKind(models.TextChoices):
    PROJECT = "project", _("Project")
    TENANT = "tenant", _("Tenant")
    ASSET = "asset", _("Asset")


class RecordState(models.TextChoices):
    NEW = "NEW", _("New")
    GOOD = "GOOD", _("Good")
    IGNORED = "IGNORED", _("Ignored")
    STALE = "STALE", _("Stale")
    MISSING = "MISSING", _("Missing")
    ERROR = "ERROR", _("Error")


class RemapMode(models.TextChoices):
    MOVE = "move", _("Move")
    START_FRESH = "start_fresh", _("Start Fresh")


REMAP_MODE_HELP = {
    RemapMode.MOVE: _("Move this record's findings, with their history, to the new asset."),
    RemapMode.START_FRESH: _("Close the findings on the current asset and import a new set into the new one."),
}


RECORD_STATE_DESCRIPTIONS = {
    RecordState.NEW: _("This record was discovered in the vendor tool, but it has not been mapped to a DefectDojo "
                       "asset yet."),
    RecordState.GOOD: _("This record is mapped to a DefectDojo asset. Its findings will be synced."),
    RecordState.IGNORED: _("This record is ignored. No syncing will occur."),
    RecordState.STALE: _("The DefectDojo resources associated with this record were deleted. Update the mapping."),
    RecordState.MISSING: _("This record could not be found in the vendor tool after a mapping was applied."),
    RecordState.ERROR: _("This record is invalid and should be deleted."),
}

# dd-tag modifier per state (Pro: NEW blue, GOOD green, IGNORED gray, STALE yellow, MISSING orange, ERROR red)
RECORD_STATE_TAGS = {
    RecordState.NEW: "low",
    RecordState.GOOD: "ok",
    RecordState.IGNORED: "neutral",
    RecordState.STALE: "medium",
    RecordState.MISSING: "high",
    RecordState.ERROR: "danger",
}


class OperationType(models.TextChoices):
    DISCOVER = "DISCOVER", _("Discover")
    SYNC = "SYNC", _("Sync")


class LocationStatus(models.TextChoices):

    """A connector location's reference to the record's asset: Active while the vendor reports it, else Mitigated."""

    ACTIVE = "active", _("Active")
    MITIGATED = "mitigated", _("Mitigated")


class OperationStatus(models.TextChoices):
    QUEUED = "queued", _("Pending")
    RUNNING = "running", _("Running")
    SUCCESS = "success", _("Success")
    FAILED = "failed", _("Error")
    TIMEOUT = "timeout", _("Timeout")


UNFINISHED_STATUSES = (OperationStatus.QUEUED, OperationStatus.RUNNING)
OPERATION_STATUS_TAGS = {
    OperationStatus.QUEUED: "low",
    OperationStatus.RUNNING: "low",
    OperationStatus.SUCCESS: "ok",
    OperationStatus.FAILED: "danger",
    OperationStatus.TIMEOUT: "danger",
}


class OperationTrigger(models.TextChoices):
    SCHEDULED = "scheduled", _("Scheduled")
    MANUAL = "manual", _("Manual")


class Health(models.TextChoices):
    OK = "ok", _("OK")
    IN_PROGRESS = "in_progress", _("In progress")
    STALLED = "stalled", _("Stalled")
    ERROR = "error", _("Error")
    NEVER_RUN = "never_run", _("Never run")


INTERVAL_CHOICES = (
    (6, _("Every 6 Hours")),
    (12, _("Every 12 Hours")),
    (24, _("Every 24 Hours (Daily)")),
)

MINIMUM_SEVERITY_CHOICES = (
    ("Info", _("Info")),
    ("Low", _("Low")),
    ("Medium", _("Medium")),
    ("High", _("High")),
    ("Critical", _("Critical")),
)

# Resource limits and operation budget
MAX_REPORT_BYTES = 50 * 1024 * 1024
MAX_FINDINGS_PER_REPORT = 250_000
OPERATION_BUDGET = timedelta(minutes=100)
ATTRIBUTE_VALUE_MAX = 1000
# Connector Location Inventory (P8 8.5): the most cloud resources one record may report in a sync (Pro's
# DD_CONNECTORS_MAX_LOCATIONS_PER_RECORD default), and the longest provider resource ID recorded.
MAX_LOCATIONS_PER_RECORD = 10_000
LOCATION_VALUE_MAX = 2048
# The longest each piece of a location's metadata may be (ConnectorLocation's max_length).
LOCATION_METADATA_MAX = {"name": 500, "resource_type": 200, "provider": 100, "region": 200, "account": 500}
ATTRIBUTES_MAX_BYTES = 16384

# An operation still queued or running after this long never reported back ("Sync Stalled").
STALLED_AFTER = timedelta(hours=2)
# The beat task that enqueues scheduled syncs and discoveries runs this often.
DISPATCH_EVERY_MINUTES = 5

# Model permissions behind every configuration view (staff and superusers hold them in OSS legacy mode).
VIEW_PERMISSION = "pro_connectors.view_upstreamconnector"
ADD_PERMISSION = "pro_connectors.add_upstreamconnector"
CHANGE_PERMISSION = "pro_connectors.change_upstreamconnector"
DELETE_PERMISSION = "pro_connectors.delete_upstreamconnector"

# Shown in the Tool Configuration that backs every connector, so the OSS pages explain where it came from.
MANAGED_DESCRIPTION = "Managed by Upstream Connectors. The secret is stored encrypted by the connector."


# --------------------------------------------------------------------------------------------------
# Downstream ticketing (Pro's issue tracker mappings and assignments)
# --------------------------------------------------------------------------------------------------

class AssignmentConfig(models.TextChoices):
    NO_AUTO_FEATURE = "NO_AUTO_FEATURE", _("Only Explicitly Publish Changes to Target")
    AUTO_ADD_LINK = "AUTO_ADD_LINK", _("Automatically Link New Finding to Target")
    AUTO_EDIT_LINK = "AUTO_EDIT_LINK", _("Automatically Update Existing Link on Finding Edit")
    AUTO_ADD_AND_EDIT_LINK = "AUTO_ADD_AND_EDIT_LINK", _("Automatically Link New and Update Existing Link on Finding "
                                                         "Edit")


AUTO_CREATE_CONFIGS = (AssignmentConfig.AUTO_ADD_LINK, AssignmentConfig.AUTO_ADD_AND_EDIT_LINK)
AUTO_UPDATE_CONFIGS = (AssignmentConfig.AUTO_EDIT_LINK, AssignmentConfig.AUTO_ADD_AND_EDIT_LINK)


class DownstreamAuthType(models.TextChoices):
    TOKEN = "token", _("Personal Access Token")
    APP = "app", _("GitHub App")


class DownstreamErrorType(models.TextChoices):
    BROKER = "broker", _("Broker")
    DOJO = "dojo", _("DefectDojo")
    INTERNAL = "internal", _("Internal")
    VENDOR = "vendor", _("Vendor")
    EMPTY = "", _("Empty")


class JiraPushOperation(models.TextChoices):

    """What the failed OSS Jira push was doing (Jira push errors)."""

    CREATE = "create", _("Create Issue")
    UPDATE = "update", _("Update Issue")
    EPIC = "epic", _("Epic")
    PUSH = "push", _("Push")


# Bounds of a recorded Jira push error: the one-line message shown in the table, and the full sanitized text
JIRA_ERROR_USER_MESSAGE_MAX = 500
JIRA_ERROR_ORIGINAL_MESSAGE_MAX = 4000
JIRA_ERRORS_PER_PAGE = 25
# Owner decision 2026-12-02: a Jira push error not seen for this many days (its timestamp, refreshed on every repeat)
# is purged nightly by tasks.purge_jira_push_errors, this many rows per DELETE
JIRA_ERROR_RETENTION_DAYS = 30
JIRA_ERROR_PURGE_BATCH = 500
# JIRA_Project.project_key's max_length
JIRA_PROJECT_KEY_MAX = 200


class TicketState(models.TextChoices):
    OPEN = "open", _("Open")
    CLOSED = "closed", _("Closed")


# The finding's ticket status, in the order OSS Jira decides it (false positive, risk accepted, mitigated, active)
class TicketStatus(models.TextChoices):
    ACTIVE = "active", _("Active")
    CLOSED = "closed", _("Closed")
    FALSE_POSITIVE = "false_positive", _("False Positive")
    RISK_ACCEPTED = "risk_accepted", _("Risk Accepted")


SEVERITY_KEYS = ("info", "low", "medium", "high", "critical")
STATUS_KEYS = tuple(choice.value for choice in TicketStatus)
DOWNSTREAM_ERROR_MESSAGE_MAX = 4096
# A resolved vendor mapping (project, field and option ids) is reused for this long.
VENDOR_CACHE_TTL = timedelta(hours=24)
DOWNSTREAM_VIEW_PERMISSION = "pro_connectors.view_downstreamconnector"
DOWNSTREAM_ADD_PERMISSION = "pro_connectors.add_downstreamconnector"
DOWNSTREAM_CHANGE_PERMISSION = "pro_connectors.change_downstreamconnector"
DOWNSTREAM_DELETE_PERMISSION = "pro_connectors.delete_downstreamconnector"
