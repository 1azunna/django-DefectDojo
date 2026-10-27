"""Shared vocabulary of the explorer app (no model imports: safe to import anywhere)."""
from django.utils.translation import gettext_lazy as _

# --------------------------------------------------------------------------------------------------
# Vulnerability Explorer
# --------------------------------------------------------------------------------------------------

# Pro's TYPE filter options, in Pro's order. Types found in the registry are appended after these.
PRO_ID_TYPES = ("CVE", "GHSA", "OSV", "PYSEC", "RUSTSEC", "SNYK", "GO", "RHSA", "DSA", "DLA")

# Advisory page per identifier type (Pro's URL builder); any other type has no link.
ID_URL_TEMPLATES = {
    "CVE": "https://nvd.nist.gov/vuln/detail/{id}",
    "GHSA": "https://github.com/advisories/{id}",
    "OSV": "https://osv.dev/vulnerability/{id}",
}

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
# Finding.numerical_severity: S0 is the worst. MIN() over it is the worst severity of a group.
NUMERICAL_SEVERITY = {"Critical": "S0", "High": "S1", "Medium": "S2", "Low": "S3", "Info": "S4"}
SEVERITY_BY_NUMERICAL = {code: name for name, code in NUMERICAL_SEVERITY.items()}
SEVERITY_TAG = {"Critical": "dd-tag--critical", "High": "dd-tag--high", "Medium": "dd-tag--medium",
                "Low": "dd-tag--low", "Info": "dd-tag--info"}

PAGE_SIZES = (10, 25, 50, 100)
PANEL_PAGE_SIZES = (10, 25, 50)
# Pro caps the component and dependency breakdowns at 50 rows and says so (``truncated``).
BREAKDOWN_CAP = 50

# --------------------------------------------------------------------------------------------------
# Root causes
# --------------------------------------------------------------------------------------------------

CAUSE_COMPONENT = "component"
CAUSE_CVE = "cve"
CAUSE_TYPES = (CAUSE_COMPONENT, CAUSE_CVE)

# Severity score used when the prioritization engine has scored none of a root cause's findings
# (Pro's ``score_basis = "severity"``): the worst member severity on a 0-100 scale. Pro's formula is
# not published; this mapping is ours and is shown with "Prioritization engine has not scored these findings."
SEVERITY_SCORE = {"S0": 100, "S1": 75, "S2": 50, "S3": 25, "S4": 0}

FEEDBACK_CONFIRMED = "confirmed"
FEEDBACK_REJECTED = "rejected"
FEEDBACK_PROPOSED = "proposed"

# --------------------------------------------------------------------------------------------------
# Assets Needs Attention
# --------------------------------------------------------------------------------------------------

REASON_UNPLACED = "connector_default_org"
REASON_MISSING = "missing_priority_fields"

# The five asset inputs of the prioritization engine, in Pro's order.
PRIORITY_FIELDS = ("business_criticality", "user_records", "revenue", "external_audience", "internet_accessible")
PRIORITY_FIELD_LABELS = {
    "business_criticality": _("Business Criticality"),
    "user_records": _("User Records"),
    "revenue": _("Revenue"),
    "external_audience": _("External Audience"),
    "internet_accessible": _("Internet Accessible"),
}
# What each field does in OUR engine (dojo.pro.prioritization.services, the asset factor that multiplies
# every finding's priority), at the engine's default 1.00x multipliers. Not Pro's numbers.
PRIORITY_FIELD_HELP = {
    "business_criticality": _("Adds up to +0.50 to the asset factor that multiplies each finding's priority "
                              "(very high +0.50, high +0.375, medium +0.25, low +0.125, very low +0.05). "
                              "Not set adds nothing."),
    "user_records": _("Adds up to +0.25 to the asset factor, on a log scale that reaches the maximum at "
                      "10 million records. Not set adds nothing."),
    "revenue": _("Adds up to +0.25 to the asset factor, on a log scale that reaches the maximum at "
                 "1 billion revenue. Not set adds nothing."),
    "external_audience": _("When yes, adds +0.25 to the asset factor."),
    "internet_accessible": _("When yes, adds +0.50 to the asset factor."),
}
# OSS stores these two as non-null booleans (default False): they can never be "not set".
NEVER_MISSING_FIELDS = ("external_audience", "internet_accessible")
