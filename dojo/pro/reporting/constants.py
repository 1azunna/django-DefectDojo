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
