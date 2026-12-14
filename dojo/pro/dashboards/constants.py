"""Vocabulary of the dashboards app: widget types, data models and the limits every widget is clamped to."""
from django.utils.translation import gettext_lazy as _

GRID_COLUMNS = 12
MAX_GRID_ROWS = 200
MAX_WIDGETS = 40
MAX_LAYOUTS_PER_USER = 50
MAX_TITLE_LENGTH = 120

# Upper bounds applied to every user-controlled number in a widget config.
MAX_LIMIT = 50
MAX_WINDOW_DAYS = 365
MAX_BINS = 20

# Widget types: the label shown in the editor's palette and the header icon Pro uses.
WIDGET_TYPES = {
    "count": (_("Count"), "fas fa-arrow-up-9-1"),
    "graph": (_("Graph"), "fas fa-chart-column"),
    "top_n": (_("Top N"), "fas fa-ranking-star"),
    "risk_matrix": (_("Risk Matrix"), "fas fa-table-cells"),
    "priority_histogram": (_("Priority Histogram"), "fas fa-chart-simple"),
    "sla_burndown": (_("SLA Burndown"), "fas fa-hourglass-half"),
    "aging": (_("Aging"), "fas fa-clock-rotate-left"),
    "gauge": (_("Gauge"), "fas fa-gauge-high"),
    "velocity": (_("Velocity"), "fas fa-chart-line"),
    "mttr_mttd": (_("MTTR / MTTD"), "fas fa-stopwatch"),
    "heatmap": (_("Heatmap"), "fas fa-calendar-days"),
    "rate_chart": (_("Rate Chart"), "fas fa-percent"),
    "recent_activity": (_("Recent Activity"), "fas fa-clock"),
    "scan_coverage": (_("Scan Coverage"), "fas fa-satellite-dish"),
    "treemap": (_("Portfolio Treemap"), "fas fa-table-cells-large"),
    "section_break": (_("Section Break"), "fas fa-grip-lines"),
    "my_work": (_("My Work"), "fas fa-user-check"),
    "scan_cadence": (_("Scan Cadence"), "fas fa-calendar-check"),
    "ingestion_health": (_("Ingestion Health Status"), "fas fa-heart-pulse"),
}
# Widgets that render from their config alone (no data request).
STATIC_WIDGET_TYPES = frozenset({"section_break"})

# Data models a widget may query, with the unit label count widgets show.
MODEL_UNITS = {
    "finding": (_("Findings"), _("findings")),
    "product": (_("Assets"), _("assets")),
    "engagement": (_("Engagements"), _("engagements")),
    "test": (_("Tests"), _("tests")),
}

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

# Pro's finding statuses (status_any) and the OSS finding state each one means.
FINDING_STATUSES = (
    "Active", "Verified", "Closed", "Mitigated", "Risk Accepted", "False Positive", "Out of Scope",
    "Duplicate", "Under Review", "Inactive",
)

ENGAGEMENT_STATUSES = (
    "Not Started", "Blocked", "Cancelled", "Completed", "In Progress", "On Hold", "Scheduled",
    "Waiting for Resource",
)

GRADES = ("A", "B", "C", "D", "F")

COUNT_COLORS = ("success", "warning", "danger", "info", "primary", "secondary")

# Chart types the graph widget draws.
CHART_TYPES = ("pie", "doughnut", "bar", "line")
TIME_BUCKETS = ("day", "week", "month")

# Fields a graph or top-N aggregate may group findings by: (label, ORM path of the group value).
FINDING_GROUP_BY = {
    "severity": (_("Severity"), "severity"),
    "risk": (_("Risk"), "pro_priority__risk"),
    "test_type": (_("Test Type"), "test__test_type__name"),
    "product": (_("Asset"), "test__engagement__product__name"),
    "product_type": (_("Organization"), "test__engagement__product__prod_type__name"),
    "date": (_("Discovered Date"), "date"),
    "mitigated": (_("Mitigated Date"), "mitigated"),
}
DATE_GROUP_BY = frozenset({"date", "mitigated"})

MY_WORK_BUCKETS = {
    "assigned": (_("My Team's Queue"), "fas fa-users"),
    "assigned_to_me": (_("Assigned to Me"), "fas fa-user-check"),
    "pending_reviews": (_("Awaiting My Review"), "fas fa-clipboard-check"),
    "requested_reviews": (_("Requested Reviews"), "fas fa-paper-plane"),
    "my_risk_acceptances": (_("My Risk Acceptances"), "fas fa-certificate"),
}

# Grid sizes by widget type (min/max in grid units), used when a widget is added in edit mode.
DEFAULT_SIZES = {
    "count": {"w": 3, "h": 2, "min_w": 2, "min_h": 2, "max_w": 6, "max_h": 4},
    "section_break": {"w": 12, "h": 2, "min_w": 2, "min_h": 2, "max_w": 12, "max_h": 4},
    "gauge": {"w": 4, "h": 3, "min_w": 3, "min_h": 3, "max_w": 8, "max_h": 6},
    "scan_coverage": {"w": 4, "h": 3, "min_w": 3, "min_h": 3, "max_w": 8, "max_h": 5},
    "heatmap": {"w": 12, "h": 4, "min_w": 6, "min_h": 3, "max_w": 12, "max_h": 6},
    "priority_histogram": {"w": 12, "h": 4, "min_w": 6, "min_h": 3, "max_w": 12, "max_h": 8},
    "treemap": {"w": 6, "h": 5, "min_w": 4, "min_h": 3, "max_w": 12, "max_h": 10},
    "scan_cadence": {"w": 6, "h": 5, "min_w": 4, "min_h": 4, "max_w": 12, "max_h": 8},
    "ingestion_health": {"w": 6, "h": 5, "min_w": 4, "min_h": 4, "max_w": 12, "max_h": 8},
}
# Rows the Scan Cadence and Ingestion Health Status widgets list by default (at most MAX_LIMIT).
OPS_WIDGET_DEFAULT_LIMIT = 5
FALLBACK_SIZE = {"w": 6, "h": 5, "min_w": 3, "min_h": 3, "max_w": 12, "max_h": 8}
