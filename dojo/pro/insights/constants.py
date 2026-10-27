"""Shared vocabulary of the insights app (no model imports: safe to import anywhere)."""
from django.utils.translation import gettext_lazy as _

from dojo.pro.prioritization.constants import RiskBand

# Pro's date-range presets (days). No value means all time.
DATE_RANGES = (7, 14, 30, 90, 180, 365)
DATE_RANGE_LABELS = {
    7: _("Past 7 Days"),
    14: _("Past 14 Days"),
    30: _("Past 30 Days"),
    90: _("Past 90 Days"),
    180: _("Past 180 Days"),
    365: _("Past Year"),
}
DEFAULT_DATE_RANGE = 90

# Time buckets, named after the Trunc kinds the database uses.
DAY, WEEK, MONTH, YEAR = "day", "week", "month", "year"


def bucket_for(date_range: int | None) -> str:
    """Pro's bucketing: <=30 days by day, 90 and 365 by week (Monday), 180 by month, all time by year."""
    if date_range is None:
        return YEAR
    if date_range <= 30:
        return DAY
    if date_range == 180:
        return MONTH
    return WEEK


# Input bounds for the filter bar (anything beyond is a validation error, never a silent truncation).
MAX_FILTER_IDS = 200
MAX_TAGS = 20
MAX_TAG_LENGTH = 100

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
# Pro's short keys in every series row.
SEVERITY_KEYS = {"Critical": "c", "High": "h", "Medium": "m", "Low": "l", "Info": "i"}
RISK_BANDS = (RiskBand.URGENT, RiskBand.NEEDS_ACTION, RiskBand.MEDIUM, RiskBand.LOW)  # highest first, as Pro lists them
RISK_KEYS = {RiskBand.URGENT: "ur", RiskBand.NEEDS_ACTION: "nr", RiskBand.MEDIUM: "mr", RiskBand.LOW: "lr"}
# Priority Insights uses the shorter keys of Pro's priority_insights API.
PRIORITY_RISK_KEYS = {RiskBand.URGENT: "u", RiskBand.NEEDS_ACTION: "na", RiskBand.MEDIUM: "m", RiskBand.LOW: "l"}

# "Highly Exploitable Findings": EPSS probability of at least 20%.
HIGH_EPSS = 0.2

# Program Insights noise categories (disjoint, checked in this order).
NOISE_ACTIONABLE = "Actionable Finding"
NOISE_DUPLICATE = "Duplicate"
NOISE_FALSE_POSITIVE = "False Positive"
NOISE_REIMPORT = "Reimport Automation"
NOISE_CATEGORIES = (NOISE_ACTIONABLE, NOISE_DUPLICATE, NOISE_FALSE_POSITIVE, NOISE_REIMPORT)

# Priority Insights histogram: Pro shows 12 equal bands, highest first.
PRIORITY_BINS = 12

# Bounds on grouped results (rows are groups, never findings).
SUMMARY_ROW_LIMIT = 500
TOP_N = 10
SERIES_ROW_LIMIT = 5000

# The five pages: key -> (URL name, title).
PAGES = {
    "executive": ("pro_insights_executive", _("Executive Insights")),
    "priority": ("pro_insights_priority", _("Priority Insights")),
    "program": ("pro_insights_program", _("Program Insights")),
    "remediation": ("pro_insights_remediation", _("Remediation Insights")),
    "tool": ("pro_insights_tool", _("Tool Insights")),
}

# My Work tabs: key -> label, in Pro's order.
MY_WORK_TABS = (
    ("team", _("My Team's Queue"), "fa-solid fa-users"),
    ("assigned", _("Assigned to Me"), "fa-solid fa-user-check"),
    ("review", _("Awaiting My Review"), "fa-solid fa-magnifying-glass"),
    ("requested", _("Requested Reviews"), "fa-solid fa-paper-plane"),
    ("risk", _("My Risk Acceptances"), "fa-solid fa-shield-halved"),
)
MY_WORK_PAGE_SIZE = 25
