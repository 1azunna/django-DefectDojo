"""Shared vocabulary of the prioritization app (no model imports: safe to import from OSS modules)."""
import json
import logging
import os

from django.db import models
from django.utils.translation import gettext_lazy as _


class RiskBand(models.TextChoices):

    """Pro's four risk bands. The display string is the stored value, as in Pro's API."""

    URGENT = "Urgent", _("Urgent")
    NEEDS_ACTION = "Needs Action", _("Needs Action")
    MEDIUM = "Medium", _("Medium")
    LOW = "Low", _("Low")


# Bands that ask for action now. Filter with Finding.objects.filter(pro_priority__risk__in=ACTIONABLE_BANDS).
ACTIONABLE_BANDS = (RiskBand.URGENT, RiskBand.NEEDS_ACTION)

# Lowest to highest; the index is the band's rank.
BAND_ORDER = (RiskBand.LOW, RiskBand.MEDIUM, RiskBand.NEEDS_ACTION, RiskBand.URGENT)

# CSS modifier per band (dd-tag--risk-low, --dd-risk-low, ...).
BAND_SLUG = {
    RiskBand.LOW: "low",
    RiskBand.MEDIUM: "medium",
    RiskBand.NEEDS_ACTION: "needs-action",
    RiskBand.URGENT: "urgent",
}


class Reachability(models.TextChoices):

    """Pro's resolved reachability vocabulary."""

    REACHABLE_RUNTIME = "reachable_runtime", _("Reachable (Runtime)")
    REACHABLE_STATIC = "reachable_static", _("Reachable (Static)")
    POTENTIALLY_REACHABLE = "potentially_reachable", _("Potentially Reachable")
    UNREACHABLE = "unreachable", _("Unreachable")
    UNKNOWN = "unknown", _("Unknown")


CONFIRMED_REACHABLE = (Reachability.REACHABLE_RUNTIME, Reachability.REACHABLE_STATIC)

# A stored verdict is never Unknown: Unknown is the absence of every verdict.
VERDICT_CHOICES = [choice for choice in Reachability.choices if choice[0] != Reachability.UNKNOWN]


class VerdictSourceKind(models.TextChoices):
    SCANNER = "scanner", _("Scanner")
    API = "api", _("API")
    MANUAL = "manual", _("Manual")


MANUAL_SOURCE = "Manual"
# Scanners publish no confidence for an Unreachable verdict. This fork's assumption: 0.9, so the engine's
# default 0.8 ceiling gate can fire. Shown as "90% (default for scanner verdicts)".
SCANNER_UNREACHABLE_CONFIDENCE = 0.9
REACHABILITY_DETAIL_MAX_BYTES = 4096
DEFAULT_REACHABILITY_STALENESS_DAYS = 30

logger = logging.getLogger(__name__)


def reachability_staleness_days() -> int:
    """DD_REACHABILITY_STALENESS_DAYS (default 30), read at call time. A bad value falls back to the default."""
    try:
        days = int(os.environ.get("DD_REACHABILITY_STALENESS_DAYS", DEFAULT_REACHABILITY_STALENESS_DAYS))
    except ValueError:
        logger.warning("DD_REACHABILITY_STALENESS_DAYS is not an integer; using %d", DEFAULT_REACHABILITY_STALENESS_DAYS)
        return DEFAULT_REACHABILITY_STALENESS_DAYS
    return max(1, days)


def reachability_source_staleness_days() -> dict[str, int]:
    """DD_REACHABILITY_SOURCE_STALENESS_DAYS: JSON {"<source name>": days}. Invalid JSON means no overrides."""
    raw = os.environ.get("DD_REACHABILITY_SOURCE_STALENESS_DAYS", "")
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        logger.warning("DD_REACHABILITY_SOURCE_STALENESS_DAYS is not valid JSON; no per-source overrides")
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for source, days in data.items():
        if isinstance(days, int) and not isinstance(days, bool) and days >= 1:
            out[str(source)] = days
    return out


# Severity base: the "Minimum Priority" column of Pro's engine preview table.
SEVERITY_BASE = {"Critical": 35.0, "High": 25.0, "Medium": 15.0, "Low": 5.0, "Info": 0.0}
# Severity weight for the evidence terms: evidence on a Critical counts five times what it counts on an Info.
SEVERITY_WEIGHT = {"Critical": 5.0, "High": 4.0, "Medium": 3.0, "Low": 2.0, "Info": 1.0}
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

# Recommended thresholds as a fraction of the Critical maximum priority (Pro's 10/47/66/100 rule).
THRESHOLD_RATIOS = {
    "low_risk_threshold": 0.10,
    "medium_risk_threshold": 0.47,
    "needs_action_risk_threshold": 0.66,
    "urgent_risk_threshold": 1.00,
}

# Engine multipliers: (field name, label, group). Order matches Pro's segmented controls.
FINDING_SCALARS = (
    ("finding_severity_scalar", _("Severity")),
    ("finding_external_score_scalar", _("Exploitability")),
    ("finding_endpoints_ratio_scalar", _("Endpoints")),
    ("finding_reachability_scalar", _("Reachability")),
)
ASSET_SCALARS = (
    ("product_business_criticality_scalar", _("Business Criticality")),
    ("product_user_records_ratio_scalar", _("User Records")),
    ("product_revenue_ratio_scalar", _("Revenue")),
    ("product_external_audience_scalar", _("External Audience")),
    ("product_internet_accessible_scalar", _("Internet Accessible")),
)
SCALAR_FIELDS = tuple(name for name, _label in FINDING_SCALARS + ASSET_SCALARS)
SCALAR_MIN = 0.0
SCALAR_MAX = 2.0

DEFAULT_ENGINE_NAME = "Default"

# Feed defaults (Pro's Finding Enrichment Settings).
DEFAULT_EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class SLAConfigurationType(models.TextChoices):

    """Pro's ``configuration_type`` of an SLA configuration."""

    SEVERITY = "Severity", _("Severity")
    RISK = "Risk", _("Risk")


# Pro's defaults for a Risk-type SLA configuration (days to remediate per Risk band).
DEFAULT_RISK_SLA_DAYS = {RiskBand.URGENT: 7, RiskBand.NEEDS_ACTION: 30, RiskBand.MEDIUM: 90, RiskBand.LOW: 120}
# RiskSLAConfiguration field prefix per band: <prefix>_risk days, enforce_<prefix>_risk.
RISK_SLA_FIELD = {RiskBand.URGENT: "urgent", RiskBand.NEEDS_ACTION: "needs_action", RiskBand.MEDIUM: "medium",
                  RiskBand.LOW: "low"}
# Pro's business-criticality bands (the values of dojo.Product.business_criticality).
BUSINESS_CRITICALITY_CHOICES = (
    ("very high", _("Very High")), ("high", _("High")), ("medium", _("Medium")), ("low", _("Low")),
    ("very low", _("Very Low")), ("none", _("None")),
)


# Pro's Reachability Probe (Settings > Finding Workflow) and the asset view's Exposure card need a deployed network
# probe, which this edition does not have (Q9, PRO-FEATURE-MAP §4 "Keep locked"): the nav item is locked and the card
# is shown unavailable, both with this reason.
REACHABILITY_PROBE_UNAVAILABLE = _("Needs a deployed network probe, which this edition does not have.")
