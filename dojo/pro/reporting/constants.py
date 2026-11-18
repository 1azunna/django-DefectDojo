"""Shared vocabulary of the reporting app (no model imports: safe to import anywhere)."""
from django.db import models
from django.utils.translation import gettext_lazy as _


class BlockType(models.TextChoices):
    TABULAR = "tabular", _("Tabular")
    DETAIL = "detail", _("Detail")
    CHART = "chart", _("Chart")
    STOCK = "stock", _("Stock")
    WIDGET = "widget", _("Widget")


# dd-tag modifier per block type (Pro: Detail green, Stock neutral; the others use our palette).
BLOCK_TYPE_TAG = {
    BlockType.TABULAR: "dd-tag--low",
    BlockType.DETAIL: "dd-tag--ok",
    BlockType.CHART: "dd-tag--accent",
    BlockType.STOCK: "dd-tag--neutral",
    BlockType.WIDGET: "dd-tag--info",
}
BLOCK_TYPE_ICON = {
    BlockType.TABULAR: "fa-solid fa-table",
    BlockType.DETAIL: "fa-solid fa-list",
    BlockType.CHART: "fa-solid fa-chart-column",
    BlockType.STOCK: "fa-solid fa-file-lines",
    BlockType.WIDGET: "fa-solid fa-puzzle-piece",
}

REPORT_WIDGET_TYPES = {
    "count": {
        "label": _("Count"),
        "render_kind": "number",
        "description": _("Count of records matching filters"),
        "category": "numbers",
    },
    "mttr_mttd": {
        "label": _("MTTR / MTTD"),
        "render_kind": "chart",
        "description": _("Mean Time to Remediate and Mean Time to Detect"),
        "category": "charts",
    },
    "gauge": {
        "label": _("Gauge"),
        "render_kind": "number",
        "description": _("Pass / universe ratio against thresholds"),
        "category": "numbers",
    },
    "graph": {
        "label": _("Graph"),
        "render_kind": "chart",
        "description": _("Bar, line, area, pie, or doughnut chart"),
        "category": "charts",
    },
    "velocity": {
        "label": _("Finding Velocity"),
        "render_kind": "chart",
        "description": _("Created vs closed findings over time"),
        "category": "charts",
    },
    "aging": {
        "label": _("Vulnerability Aging"),
        "render_kind": "chart",
        "description": _("Open findings grouped by age bracket and severity"),
        "category": "charts",
    },
    "priority_histogram": {
        "label": _("Priority Histogram"),
        "render_kind": "chart",
        "description": _("Findings distribution across priority score bins"),
        "category": "charts",
    },
    "treemap": {
        "label": _("Portfolio Treemap"),
        "render_kind": "chart",
        "description": _("Organization to asset hierarchy sized by finding count"),
        "category": "charts",
    },
    "rate_chart": {
        "label": _("Rate by Category"),
        "render_kind": "chart",
        "description": _("Numerator vs denominator rates across categories"),
        "category": "charts",
    },
    "top_n": {
        "label": _("Top-N Leaderboard"),
        "render_kind": "table",
        "description": _("Ranked list of items by count or metric"),
        "category": "lists",
    },
    "scan_coverage": {
        "label": _("Scan Coverage"),
        "render_kind": "chart",
        "description": _("Assets scanned within time windows"),
        "category": "charts",
    },
}


class StockType(models.TextChoices):
    COVER_PAGE = "cover_page", _("Cover Page")
    TABLE_OF_CONTENTS = "table_of_contents", _("Table of Contents")
    PAGE_BREAK = "page_break", _("Page Break")
    IMAGE = "image", _("Image")
    TEXT_BLOCK = "text_block", _("Text Block")


class OutputFormat(models.TextChoices):
    HTML = "html", _("HTML")
    PDF = "pdf", _("PDF")
    CSV = "csv", _("CSV")
    XLSX = "xlsx", _("Excel")
    JSON = "json", _("JSON")


# File extension and content type of each output. PDF is a print-ready HTML document: no PDF library
# (WeasyPrint) is installed in this edition, so the browser's Print > Save as PDF produces the PDF.
FORMAT_FILE = {
    OutputFormat.HTML: ("html", "text/html; charset=utf-8"),
    OutputFormat.PDF: ("html", "text/html; charset=utf-8"),
    OutputFormat.CSV: ("csv", "text/csv; charset=utf-8"),
    OutputFormat.XLSX: ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    OutputFormat.JSON: ("json", "application/json"),
}
PDF_HELP = _("Server-side PDF rendering needs WeasyPrint, which this instance does not have. The report is "
             "a print-ready HTML document: open it and use your browser's Print, Save as PDF.")


class ReportStatus(models.TextChoices):
    PENDING = "pending", _("Pending")
    RUNNING = "running", _("Running")
    COMPLETED = "completed", _("Completed")
    FAILED = "failed", _("Failed")


STATUS_TAG = {
    ReportStatus.PENDING: "dd-tag--neutral",
    ReportStatus.RUNNING: "dd-tag--accent",
    ReportStatus.COMPLETED: "dd-tag--ok",
    ReportStatus.FAILED: "dd-tag--danger",
}
UNFINISHED_STATUSES = (ReportStatus.PENDING, ReportStatus.RUNNING)


class Variable(models.TextChoices):

    """What a report is generated for. A block narrowed by a variable shows only that object's data."""

    ORGANIZATION = "organization", _("Organization")
    ASSET = "asset", _("Asset")
    ENGAGEMENT = "engagement", _("Engagement")
    TEST = "test", _("Test")


# Placeholder attributes a text field may use, e.g. {{asset.name}}. Anything else renders empty.
PLACEHOLDER_ATTRIBUTES = {
    Variable.ORGANIZATION: ("id", "name"),
    Variable.ASSET: ("id", "name"),
    Variable.ENGAGEMENT: ("id", "name", "version"),
    Variable.TEST: ("id", "title", "version"),
}


DATE_RANGES = (
    (None, _("All Time")),
    (7, _("Past 7 Days")),
    (14, _("Past 14 Days")),
    (30, _("Past 30 Days")),
    (90, _("Past 90 Days")),
    (180, _("Past 180 Days")),
    (365, _("Past Year")),
)
DATE_RANGE_VALUES = tuple(days for days, _label in DATE_RANGES if days)

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

# Theme defaults (Pro's New Report Theme dialog).
DEFAULT_COLORS = {
    "primary_color": "#cc3a00",
    "secondary_color": "#55666a",
    "accent_color": "#cc3a00",
    "text_color": "#3d5155",
    "background_color": "#ffffff",
}
DEFAULT_FONT_SIZE = 11
FONT_SIZE_MIN = 8
FONT_SIZE_MAX = 16
MAX_IMAGE_BYTES = 1024 * 1024

# Volume limits. A report states when a block was cut at its limit; it never drops rows silently.
MAX_TABLE_ROWS = 5000
MAX_DETAIL_ITEMS = 500
PREVIEW_TABLE_ROWS = 25
PREVIEW_DETAIL_ITEMS = 5
MAX_FILTERS = 20
MAX_TEMPLATE_BLOCKS = 60

GENERATION_SOFT_TIME_LIMIT = 900
GENERATION_TIME_LIMIT = 960

PAGE_SIZES = (10, 25, 50, 100)


# ---- schedules (Report Schedules, P2 2.5) ------------------------------------------------------------------

class RunStatus(models.TextChoices):

    """One run of a report schedule: generate as the owner, then email the file to the recipients."""

    PENDING = "pending", _("Pending")
    GENERATING = "generating", _("Generating")
    SENDING = "sending", _("Sending")
    RETRYING = "retrying", _("Retrying")
    SENT = "sent", _("Sent")
    PARTLY_SENT = "partly_sent", _("Partly Sent")  # the mail server refused some recipients and accepted the others
    GENERATED = "generated", _("Generated")  # no recipients: generation only, as Pro's schedules do
    FAILED = "failed", _("Failed")


class RunTrigger(models.TextChoices):
    SCHEDULED = "scheduled", _("Scheduled")
    MANUAL = "manual", _("Run Now")


class Delivery(models.TextChoices):
    ATTACHED = "attached", _("Attached")
    LINKED = "linked", _("Linked")


class Cadence(models.TextChoices):
    HOURLY = "hourly", _("Hourly")
    DAILY = "daily", _("Daily")
    WEEKLY = "weekly", _("Weekly")
    MONTHLY = "monthly", _("Monthly")
    CUSTOM = "custom", _("Custom (cron)")


STATUS_TAG.update({
    RunStatus.GENERATING: "dd-tag--accent",
    RunStatus.SENDING: "dd-tag--accent",
    RunStatus.RETRYING: "dd-tag--warn",
    RunStatus.SENT: "dd-tag--ok",
    RunStatus.PARTLY_SENT: "dd-tag--warn",
    RunStatus.GENERATED: "dd-tag--ok",
})
UNFINISHED_RUN_STATUSES = (RunStatus.PENDING, RunStatus.GENERATING, RunStatus.SENDING, RunStatus.RETRYING)

# Celery's day-of-week numbering (0 is Sunday), in the order the form lists the days.
WEEKDAYS = ((1, _("Monday")), (2, _("Tuesday")), (3, _("Wednesday")), (4, _("Thursday")), (5, _("Friday")),
            (6, _("Saturday")), (0, _("Sunday")))
SCHEDULE_TICK_LIMIT = 25  # schedules (and retries) claimed per beat tick
MAX_SCHEDULES_PER_OWNER = 25
MAX_SCHEDULE_RECIPIENTS = 20
CRON_SEARCH_DAYS = 4 * 366 + 1  # a 29 February cadence still finds its next run
# A file larger than this is not attached: the email links to the run's download page instead. Mail servers
# commonly refuse 10-25 MB messages, and base64 makes an attachment a third larger.
DEFAULT_ATTACHMENT_MAX_BYTES = 5 * 1024 * 1024
MAX_RUN_ATTEMPTS = 3
RETRY_DELAYS_MINUTES = (5, 30)  # after the first and the second failed send
LOST_DISPATCH_MINUTES = 10  # a Pending run not picked up by then is dispatched again (claiming is conditional)
STALLED_RUN_MINUTES = GENERATION_TIME_LIMIT // 60 + 10
RUN_RETENTION_DAYS = 90
RUN_PRUNE_BATCH = 500

# Calendar Feeds & Exports (P2 2.6, owner answer Q12)
CALENDAR_FEED_PREFIX = "ddcal"  # every feed token starts "ddcal_<lookup>_<secret>"
CALENDAR_LOOKUP_LENGTH = 12  # characters of the public lookup part, stored in clear
CALENDAR_SECRET_BYTES = 32  # 256 random bits, so a fast hash (SHA-256) of the token is safe to store
MAX_CALENDAR_FEEDS_PER_USER = 10
MAX_CALENDAR_EVENTS = 1000  # engagements and tests together, per feed response or export
MAX_FEED_DAYS_BEFORE = 365
MAX_FEED_DAYS_AFTER = 730
DEFAULT_FEED_DAYS = 90  # Pro's calendar opens on today -90 .. +90 days
MAX_EXPORT_DAYS = 731  # longest Start Date .. End Date range of a one-off export
CALENDAR_FEED_RATE = "60/h"  # requests per feed token
LAST_USED_RESOLUTION_SECONDS = 300  # Last Used is written at most once per 5 minutes per feed
ENGAGEMENT_TYPES = ("Interactive", "CI/CD")
UNASSIGNED_LEAD = "null"  # Pro's value for "no lead" in the leads filter
