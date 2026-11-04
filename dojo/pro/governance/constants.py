"""Constants shared by the governance pages (audit log, usage log, login settings, providers)."""
import re

from django.db import models
from django.utils.translation import gettext_lazy as _

PAGE_SIZES = (10, 25, 50, 100)
DEFAULT_PAGE_SIZE = 10

# ---------------------------------------------------------------------------
# Audit log (the pghistory event stream upstream already records)
# ---------------------------------------------------------------------------

AUDIT_DEFAULT_WINDOW_DAYS = 31
AUDIT_EXPORT_MAX_ROWS = 10_000
AUDIT_CELL_MAX_CHANGES = 6
# Django's update_last_login is the only writer of this field: an unattributed change of it is a sign-in.
AUDIT_SIGN_IN_FIELD = "last_login"

# Pro's action vocabulary -> the pghistory labels upstream writes.
AUDIT_ACTIONS = {
    "Create": "insert",
    "Update": "update",
    "Delete": "delete",
    "Backfill": "initial_backfill",
}
AUDIT_ACTION_LABELS = {label: action for action, label in AUDIT_ACTIONS.items()}

# Sort keys exposed in the UI -> columns of the event key query.
AUDIT_SORTS = {
    "timestamp": "pgh_created_at",
    "action": "pgh_label",
    "model": "model_key",
    "object_id": "pgh_obj_id",
}

# Field names whose values never leave the server (stored hashes, tokens, webhook headers, ...).
SENSITIVE_KEY = re.compile(r"password|passphrase|secret|token|api_?key|private_?key|credential|header_(name|value)|^key$",
                           re.IGNORECASE)
REDACTED = "[redacted]"


# ---------------------------------------------------------------------------
# Usage log
# ---------------------------------------------------------------------------

class UsageEventType(models.TextChoices):
    IMPORT = "import", _("Import")
    REIMPORT = "reimport", _("Reimport")


class UsageBucket(models.TextChoices):
    DAY = "day", _("Day")
    WEEK = "week", _("Week")
    MONTH = "month", _("Month")


class UsageDimension(models.TextChoices):
    ACTION = "action", _("By Action")
    EVENT_TYPE = "event_type", _("By Event Type")
    EVENT_COUNT = "event_count", _("By Event Count")


# Series of the "By Action" breakdown, in Pro's order. Pro also plots "deleted" (bulk finding deletes);
# upstream offers no hook for bulk deletes, so that series is not metered here and is left out.
USAGE_ACTION_SERIES = ("created", "closed", "reactivated", "untouched")
USAGE_DEFAULT_WEEKS = 6
USAGE_MAX_BUCKETS = 400
