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
