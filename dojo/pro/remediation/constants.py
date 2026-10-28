"""Shared vocabulary of the Remediation Center (Pro's value/label pairs, so a JSON contract maps 1:1)."""
from django.db import models
from django.utils.translation import gettext_lazy as _


class ActionStatus(models.TextChoices):
    NEW = "new", _("New")
    PLANNED = "planned", _("Planned")
    IN_PROGRESS = "in_progress", _("In Progress")
    BLOCKED = "blocked", _("Blocked")
    CHANGE_SCHEDULED = "change_scheduled", _("Change Scheduled")
    AWAITING_VALIDATION = "awaiting_validation", _("Awaiting Validation")
    COMPLETE = "complete", _("Complete")
    EXCEPTION_REQUESTED = "exception_requested", _("Exception Requested")


# The engine owns "complete": an action completes when every finding it resolves is closed.
MANUAL_STATUSES = tuple(s for s in ActionStatus if s != ActionStatus.COMPLETE)


class ActionType(models.TextChoices):
    UPGRADE = "upgrade", _("Upgrade")
    PATCH = "patch", _("Patch")
    CONFIGURATION = "configuration", _("Configuration change")
    CODE_CHANGE = "code_change", _("Code change")
    REBUILD = "rebuild", _("Rebuild")
    REMOVAL = "removal", _("Removal")
    CERTIFICATE = "certificate", _("Certificate replacement")
    PERMISSION = "permission", _("Permission change")
    DECOMMISSION = "decommission", _("Decommission")
    OTHER = "other", _("Other")


class SourceCategory(models.TextChoices):
    INFRASTRUCTURE = "infrastructure", _("Infrastructure")
    SAST = "sast", _("SAST")
    SCA = "sca", _("SCA")
    DAST = "dast", _("DAST")
    CONTAINER = "container", _("Container")
    CLOUD = "cloud", _("Cloud")
    OTHER = "other", _("Other")


class ScopeType(models.TextChoices):
    HOST = "host", _("Host")
    CODE = "code", _("Code location")
    MANIFEST = "manifest", _("Manifest")
    IMAGE = "image", _("Container Image")
    SITE = "site", _("Web site")
    RESOURCE = "resource", _("Resource")
    ASSET = "asset", _("Asset")


class SlaState(models.TextChoices):
    OVERDUE = "overdue", _("Overdue")
    AT_RISK = "at_risk", _("At risk")
    DUE_SOON = "due_soon", _("Due soon")
    ON_TRACK = "on_track", _("On track")
    NO_DUE_DATE = "no_due_date", _("No due date")


class Confidence(models.TextChoices):
    EXACT = "exact", _("Exact Match")
    HEURISTIC = "heuristic", _("Heuristic Match")


class Rule(models.TextChoices):
    COMPONENT = "component", _("Shared component")
    TITLE_PATCH = "title_patch", _("Vendor update")
    TITLE_UPGRADE = "title_upgrade", _("Product upgrade named by the scanner")
    CODE_CWE = "code_cwe", _("Same weakness at the same code location")
    CODE_TITLE = "code_title", _("Same issue at the same code location")
    SITE_CWE = "site_cwe", _("Same weakness on the same site")
    SITE_TITLE = "site_title", _("Same issue on the same site or host")
    TITLE = "title", _("Same title on the same asset")


class Membership(models.TextChoices):
    AUTO = "auto", _("Automatic")
    MANUAL = "manual", _("Manual")


class ActivityKind(models.TextChoices):
    CREATED = "created", _("Created")
    COMMENT = "comment", _("Comment")
    STATUS = "status", _("Status")
    ASSIGN = "assign", _("Assignment")
    VALIDATED = "validated", _("Validated")
    REOPENED = "reopened", _("Reopened")
    SUPPRESSED = "suppressed", _("Suppressed")
    UNSUPPRESSED = "unsuppressed", _("Unsuppressed")
    TICKET = "ticket", _("Ticket")
    ALERT = "alert", _("Due-date alert")
    MERGED = "merged", _("Merged")
    MOVED = "moved", _("Moved")
    REGROUPED = "regrouped", _("Regrouped")


class View(models.TextChoices):
    OPEN = "open", _("Open")
    COMPLETE = "complete", _("Complete")
    SUPPRESSED = "suppressed", _("Suppressed")
    ALL = "all", _("All")


class Scope(models.TextChoices):
    ALL = "all", _("All Work")
    MY_TEAMS = "my_teams", _("My Teams")
    ASSIGNED_TO_ME = "assigned_to_me", _("Assigned to Me")


SANKEY_TARGETS = ("sla_state", "risk", "status", "team", "asset", "organization")
SANKEY_TOP_N = 8
EXPORT_FORMATS = ("csv", "xlsx", "json")

DEFAULT_AT_RISK_DAYS = 3
DEFAULT_DUE_SOON_DAYS = 14
DEFAULT_ALERT_DAYS = (30, 14, 7, 3, 1)

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITY_ORDER)}
NO_SEVERITY_RANK = len(SEVERITY_ORDER)

# Pro's validation step per action type (shown under "How to Fix").
VALIDATION_STEPS = {
    ActionType.UPGRADE: _("Deploy the upgrade, then rescan. Findings close automatically when the next import no longer reports them."),
    ActionType.PATCH: _("Apply the patch, reboot if required, then rescan. Findings close when the scanner confirms the fix."),
    ActionType.CODE_CHANGE: _("Merge the fix, then rerun the scan on the same branch. The findings close when they are no longer reported."),
    ActionType.CONFIGURATION: _("Change the configuration, then rescan. The findings close when the scanner confirms it."),
}
DEFAULT_VALIDATION_STEP = _("Make the change, then rescan. The action completes when every finding it resolves is closed.")

# Chip palette (CSS variables from the design system; no hard-coded colours).
SLA_TAG = {
    SlaState.OVERDUE: "dd-tag--danger",
    SlaState.AT_RISK: "dd-tag--high",
    SlaState.DUE_SOON: "dd-tag--warn",
    SlaState.ON_TRACK: "dd-tag--ok",
    SlaState.NO_DUE_DATE: "dd-tag--neutral",
}
SLA_COLOR = {
    SlaState.OVERDUE: "#E5484D",
    SlaState.AT_RISK: "#F97316",
    SlaState.DUE_SOON: "#EAB308",
    SlaState.ON_TRACK: "#62A744",
    SlaState.NO_DUE_DATE: "#6B7280",
}
SOURCE_TINT = {
    SourceCategory.INFRASTRUCTURE: "blue",
    SourceCategory.SCA: "red",
    SourceCategory.SAST: "teal",
    SourceCategory.DAST: "yellow",
    SourceCategory.CONTAINER: "primary",
    SourceCategory.CLOUD: "green",
    SourceCategory.OTHER: "neutral",
}
SEVERITY_TAG = {
    "Critical": "dd-tag--critical",
    "High": "dd-tag--high",
    "Medium": "dd-tag--medium",
    "Low": "dd-tag--low",
    "Info": "dd-tag--info",
}
