"""Vocabulary of the Triage Engine (Rules Engine v2): modes, run / node / delivery states, limits."""
from django.db import models
from django.utils.translation import gettext_lazy as _


class Mode(models.TextChoices):
    SIMULATE = "simulate", _("Simulate")
    LIVE = "live", _("Live")


class RunStatus(models.TextChoices):
    RUNNING = "R", _("Running")
    SUCCESS = "S", _("Success")
    ERROR = "E", _("Error")


class NodeStatus(models.TextChoices):
    SUCCESS = "S", _("Success")
    ERROR = "E", _("Error")
    NOT_REACHED = "N", _("Not reached")


class DeliveryStatus(models.TextChoices):
    SIMULATED = "simulated", _("Simulated")
    SKIPPED = "skipped", _("Skipped")
    PENDING = "pending", _("Pending")
    DISPATCHED = "dispatched", _("Dispatched")
    SENT = "sent", _("Sent")
    FAILED = "failed", _("Failed")
    DEAD = "dead", _("Dead")


class Channel(models.TextChoices):
    ALERT = "alert", _("In-App Alert")
    EMAIL = "email", _("Email")
    WEBHOOK = "webhook", _("Webhook")
    SLACK = "slack", _("Slack")
    MSTEAMS = "msteams", _("Microsoft Teams")
    JIRA = "jira", _("Jira")
    DOWNSTREAM = "downstream", _("Downstream Connector")
    REPORT = "report", _("Report")
    SNS = "sns", _("Amazon SNS")


class Fidelity(models.TextChoices):
    EXACT = "exact", _("exact")
    RENDERED = "rendered", _("rendered")
    SUMMARY = "summary", _("summary")
    DOJO_REQUEST = "dojo_request", _("dojo request")


class Frequency(models.TextChoices):
    HOURLY = "hourly", _("Every Hour")
    DAILY = "daily", _("Every Day")
    WEEKLY = "weekly", _("Every Week")


ENTITY_FINDING = "finding"
ENTITY_PAYLOAD = "payload"
ENTITY_ASSET = "asset"
ENTITY_SCAN = "scan"

# Trigger node types whose runs are started by an import (see signals.on_import).
FINDING_TRIGGER = "trigger.finding"
IMPORT_TRIGGER = "trigger.import"
EVENT_TRIGGERS = (FINDING_TRIGGER, IMPORT_TRIGGER)
SCHEDULE_TRIGGER = "trigger.schedule"
MANUAL_TRIGGER = "trigger.manual"
WEBHOOK_TRIGGER = "trigger.webhook"
SCAN_ABSENCE_TRIGGER = "trigger.scan_absence"
# Triggers started by schedule_tick at their booked slot.
SCHEDULED_TRIGGERS = (SCHEDULE_TRIGGER, SCAN_ABSENCE_TRIGGER)
# On a Missing Scan: asset and scan type pairs one run may report (never-imported pairs first, then most overdue).
MAX_SCAN_ABSENCE_ITEMS = 5000
IMPORT_GROUP_TRIGGER = "trigger.import_group"
# When a Group of Scans Has Landed: cycles one close_import_groups tick looks at, and the bounds of its fields.
MAX_GROUP_CYCLES_PER_TICK = 500
MAX_GROUP_WAIT_MINUTES = 43_200
MAX_GROUP_SETTLE_MINUTES = 1440
MAX_GROUP_MEMBERS = 50
LOOKUP_NODE = "lookup.finding"
FINDING_EVENTS = ("created", "updated", "closed", "reopened", "any")
MAX_CASCADE_DEPTH = 3
TRACKED_FIELDS = (
    "active", "verified", "false_p", "is_mitigated", "out_of_scope", "risk_accepted",
    "under_review", "severity", "title", "component_name", "component_version",
    "mitigation", "impact",
)
LISTENER_CACHE_SECONDS = 60
# Cached "does any enabled On Finding Event rule exist" flag, read by signals.sync_finding_listener.
FINDING_LISTENER_CACHE_KEY = "pro_rules_finding_listener"
FINDING_CHANGE_DEBOUNCE_SECONDS = 2


RETENTION_DAYS = 180
MAX_ATTEMPTS = 6
STALL_MINUTES = 30
OVERDUE_MINUTES = 15
DISPATCH_STALL_HOURS = 6
# A live delivery still PENDING this long after it was created or replayed had its dispatch refused.
PENDING_REDISPATCH_MINUTES = 10
SCHEDULE_MINUTES = (0, 15, 30, 45)

PREVIEW_DEFAULT_LIMIT = 25
PREVIEW_MAX_LIMIT = 500
PREVIEW_SAMPLE_CHANGES = 10
CHUNK_SIZE = 500
# A run records at most this many changed finding ids, enough to link them on the Runs page.
MAX_RECORDED_IDS = 1000
# A queued run waits this long before checking again whether the rule's previous run finished.
QUEUE_RETRY_SECONDS = 60
QUEUE_MAX_WAITS = 30
# A per-item egress node writes at most this many deliveries in one run; the rest are counted.
MAX_ITEM_DELIVERIES = 500
# Findings listed in a batch egress payload (the count always covers every item).
MAX_PAYLOAD_ITEMS = 500
MAX_DIGEST_ITEMS = 50

MAX_GRAPH_NODES = 50
MAX_NODE_ID_LENGTH = 100
MAX_CONDITIONS = 25
MAX_TEMPLATE_LENGTH = 4000
MAX_LIMIT_COUNT = 100_000

# Guards for user supplied regular expressions (validated on save, bounded at run time).
REGEX_MAX_LENGTH = 200
REGEX_MAX_SUBJECT = 5000
# Python's re cannot be interrupted, so a pattern's backtracking is bounded by its shape: at most one open-ended
# repeat (two when anchored with ^), and few combinations of bounded repeats and alternatives besides.
REGEX_MAX_COMBINATIONS = 1000
REGEX_MAX_COMBINATIONS_OPEN = 4

# Delivery retry backoff in seconds, indexed by the attempt that just failed (1-based).
RETRY_BACKOFF_SECONDS = (60, 300, 900, 3600, 7200)

CHANNEL_FOR_NODE = {
    "notify.alert": Channel.ALERT,
    "notify.email": Channel.EMAIL,
    "notify.webhook": Channel.WEBHOOK,
    "notify.slack": Channel.SLACK,
    "notify.msteams": Channel.MSTEAMS,
    "ticket.jira": Channel.JIRA,
    "ticket.downstream": Channel.DOWNSTREAM,
    "report.generate": Channel.REPORT,
    "notify.sns": Channel.SNS,
}

REPORT_NODE = "report.generate"
# Generate a Report: reports one node may produce in a run; the rest become one skipped delivery.
MAX_REPORTS_PER_NODE = 1000
MAX_REPORT_KEEP_DAYS = 3650


# --------------------------------------------------------------------------------------------------
# Webhook receivers (inbound webhooks, owner answer Q24)
# --------------------------------------------------------------------------------------------------

class AuthMode(models.TextChoices):
    TOKEN = "token", _("URL Token Only")
    HEADER = "header", _("Shared Secret Header")
    HMAC_SHA256 = "hmac_sha256", _("HMAC-SHA256 Signature")
    BASIC = "basic", _("HTTP Basic")


class CycleStatus(models.TextChoices):
    OPEN = "open", _("Open")
    COMPLETE = "complete", _("Complete")
    INCOMPLETE = "incomplete", _("Incomplete")


class ReceiptStatus(models.TextChoices):
    RECEIVED = "received", _("Received")
    DISPATCHED = "dispatched", _("Dispatched")
    NO_LISTENERS = "no_listeners", _("No Listeners")
    DISPATCH_FAILED = "dispatch_failed", _("Dispatch Failed")
    REJECTED = "rejected", _("Rejected")


# A body larger than this is refused unread (413).
MAX_WEBHOOK_BODY = 1_048_576
# JSON nesting and the number of values in one body; deeper or larger bodies are refused (400).
MAX_WEBHOOK_DEPTH = 32
MAX_WEBHOOK_VALUES = 100_000
# Items one receipt can hand to a rule; the rest are counted in the trigger's trace.
MAX_WEBHOOK_ITEMS = 1000
MAX_WEBHOOK_FIELDS = 50
# A receipt the task queue refused is retried every 15 minutes, this many times.
RECEIPT_RETRY_LIMIT = 16
RECEIPT_RETRY_MINUTES = 15
# Receipts deleted per batch when they expire, and batches per prune run.
RECEIPT_PRUNE_BATCH = 1000
RECEIPT_PRUNE_PASSES = 50
DEDUPE_WINDOW_DEFAULT_SECONDS = 86_400
# django-ratelimit rates, counted before the receiver is looked up (so an unknown receiver costs the same).
WEBHOOK_RATE_PER_RECEIVER = "120/m"
WEBHOOK_RATE_PER_ADDRESS = "300/m"
# Sample Payload paths: nesting depth and number of paths listed.
SAMPLE_PATH_DEPTH = 6
SAMPLE_PATH_LIMIT = 500
# Find Findings by a Value: findings one node may find in a run (Pro's default and ceiling).
MAX_LOOKUP_MATCHES = 1000
