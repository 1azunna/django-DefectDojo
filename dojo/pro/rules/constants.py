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

# Trigger node types whose runs are started by an import (see signals.on_import).
FINDING_TRIGGER = "trigger.finding"
IMPORT_TRIGGER = "trigger.import"
EVENT_TRIGGERS = (FINDING_TRIGGER, IMPORT_TRIGGER)
SCHEDULE_TRIGGER = "trigger.schedule"
MANUAL_TRIGGER = "trigger.manual"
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
}
