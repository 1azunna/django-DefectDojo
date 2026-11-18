"""Ingestion Health vocabulary (Pro's ``ingestionHealthVocabulary``), its defaults and the bounds every read keeps to."""
from datetime import timedelta

from django.db import models
from django.utils.translation import gettext_lazy as _

DOCUMENTATION_URL = "https://docs.defectdojo.com/connectors/upstream/ingestion_health/"


class SourceKind(models.TextChoices):
    CONNECTOR = "connector", _("Connector")
    SCHEDULED_RULE = "scheduled_rule", _("Scheduled Rule")
    API_IMPORT = "api_import", _("API Import")


class SourceStatus(models.TextChoices):
    HEALTHY = "healthy", _("Healthy")
    ZERO_RESULT = "zero_result", _("Zero Result")
    VOLUME_DROP = "volume_drop", _("Volume Drop")
    STALE = "stale", _("Stale")
    AUTH_FAILED = "auth_failed", _("Auth Failed")
    NEVER_RAN = "never_ran", _("Never Ran")
    ACKNOWLEDGED = "acknowledged", _("Acknowledged")


class AnomalyKind(models.TextChoices):
    ZERO_RESULT = "zero_result", _("Zero Result")
    VOLUME_DROP = "volume_drop", _("Volume Drop")
    STALE = "stale", _("Stale")
    AUTH_FAILED = "auth_failed", _("Auth Failed")


class AnomalyStatus(models.TextChoices):
    OPEN = "open", _("Open")
    ACKNOWLEDGED = "acknowledged", _("Acknowledged")
    RESOLVED = "resolved", _("Resolved")


# A source's Status is its worst open anomaly, in this order (Pro: Auth Failed, Stale, Zero Result, Volume Drop).
ANOMALY_ORDER = (AnomalyKind.AUTH_FAILED, AnomalyKind.STALE, AnomalyKind.ZERO_RESULT, AnomalyKind.VOLUME_DROP)
# Worst first, for the Status sort.
STATUS_ORDER = (SourceStatus.AUTH_FAILED, SourceStatus.STALE, SourceStatus.ZERO_RESULT, SourceStatus.VOLUME_DROP,
                SourceStatus.ACKNOWLEDGED, SourceStatus.NEVER_RAN, SourceStatus.HEALTHY)
# The anomaly kinds each source kind can raise.
KIND_ANOMALIES = {
    SourceKind.CONNECTOR: (AnomalyKind.AUTH_FAILED, AnomalyKind.STALE, AnomalyKind.ZERO_RESULT,
                           AnomalyKind.VOLUME_DROP),
    SourceKind.SCHEDULED_RULE: (AnomalyKind.STALE,),
    SourceKind.API_IMPORT: (AnomalyKind.STALE, AnomalyKind.ZERO_RESULT, AnomalyKind.VOLUME_DROP),
}

# dd-tag modifiers, after Pro's colours (blue, purple, teal; green, orange, red, gray).
KIND_TAG = {
    SourceKind.CONNECTOR: "dd-tag--low",
    SourceKind.SCHEDULED_RULE: "dd-tag--accent",
    SourceKind.API_IMPORT: "dd-tag--teal",
}
STATUS_TAG = {
    SourceStatus.HEALTHY: "dd-tag--ok",
    SourceStatus.ZERO_RESULT: "dd-tag--high",
    SourceStatus.VOLUME_DROP: "dd-tag--high",
    SourceStatus.STALE: "dd-tag--danger",
    SourceStatus.AUTH_FAILED: "dd-tag--danger",
    SourceStatus.NEVER_RAN: "dd-tag--neutral",
    SourceStatus.ACKNOWLEDGED: "dd-tag--neutral",
}
ANOMALY_STATUS_TAG = {
    AnomalyStatus.OPEN: "dd-tag--high",
    AnomalyStatus.ACKNOWLEDGED: "dd-tag--neutral",
    AnomalyStatus.RESOLVED: "dd-tag--ok",
}

# Pro's documented defaults and bounds (Thresholds and snooze).
DEFAULT_VOLUME_DROP_PERCENT = 50
MIN_VOLUME_DROP_PERCENT, MAX_VOLUME_DROP_PERCENT = 1, 99
DEFAULT_STALE_AFTER_MISSED_RUNS = 3
MIN_STALE_AFTER_MISSED_RUNS, MAX_STALE_AFTER_MISSED_RUNS = 2, 10

# Baselines and history (Pro's "Baseline rules" and "API import streams").
WINDOW = timedelta(days=30)
MIN_BASELINE_RUNS = 3          # samples needed before a zero-result or volume-drop anomaly can open
CONNECTOR_ZERO_STREAK = 2      # successful syncs in a row with zero findings
CONNECTOR_SETTLE = timedelta(hours=1)  # a sync is judged for a volume drop an hour after it finishes
STREAM_MERGE = timedelta(minutes=15)   # API imports this close together are one run, judged this long after the last
MIN_STREAM_INTERVAL = timedelta(minutes=15)
MIN_INTERVAL_RUNS = 3
# A scheduled slot counts as missed only once its dispatcher had time to start it: connectors are queued every
# 5 minutes (connectors.constants.DISPATCH_EVERY_MINUTES) and scheduled rules every 15 (pro-rules-schedule-tick).
CONNECTOR_SLOT_GRACE = timedelta(minutes=15)
RULE_SLOT_GRACE = timedelta(minutes=30)
MAX_COUNTED_MISSED_RUNS = 100  # missed slots are counted up to this many (the threshold is at most 10)

PAGE_SIZES = (10, 25, 50, 100)
MAX_ALERTS_PER_RUN = 200       # anomaly notifications one check sends; the rest go out on the next check
ANOMALY_HISTORY_LIMIT = 100    # anomalies the View Anomalies dialog lists, newest first (Pro's ANOMALY_HISTORY_LIMIT)
REASON_MAX_LENGTH = 2000
REASON_PREVIEW_LENGTH = 80
BULK_BATCH = 500
SEARCH_MAX_LENGTH = 200
