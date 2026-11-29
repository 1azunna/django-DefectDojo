"""Shared vocabulary of the attack surface app (no model imports: safe to import anywhere)."""
from django.utils.translation import gettext_lazy as _

# Pro's location type labels (useLocation), in Pro's order. Domain, IP Address and Certificate are left out, as Pro
# leaves them out while its assetDiscovery flag is off (it is off on Pro's own demo).
LOCATION_TYPES = (
    ("url", _("URL")),
    ("dependency", _("Dependency")),
    ("code", _("Code")),
    ("cloud", _("Cloud Resource")),
    ("image", _("Container Image")),
    ("host", _("Host")),
)
LOCATION_TYPE_LABELS = dict(LOCATION_TYPES)

# A Location's overall status (Active when any of the viewer's references is active) and the status of an
# asset reference.
OVERALL_STATUSES = (("Active", _("Active")), ("Mitigated", _("Mitigated")))
OVERALL_STATUS_TAG = {"Active": "dd-tag--danger", "Mitigated": "dd-tag--ok"}

# The status of a finding reference (FindingLocationStatus), with Pro's labels. Active is red, Mitigated green and
# the three human decisions neutral.
REFERENCE_STATUSES = (
    ("Active", _("Active")),
    ("Mitigated", _("Mitigated")),
    ("FalsePositive", _("False Positive")),
    ("RiskAccepted", _("Risk Accepted")),
    ("OutOfScope", _("Out of Scope")),
)
REFERENCE_STATUS_TAG = {"Active": "dd-tag--danger", "Mitigated": "dd-tag--ok"}
# Everything but Active: the statuses behind Pro's MITIGATED FINDINGS link.
CLOSED_REFERENCE_STATUSES = ("Mitigated", "FalsePositive", "RiskAccepted", "OutOfScope")

# ReferenceDataMixin.RelationshipType, with Pro's labels.
RELATIONSHIPS = (("owned_by", _("Owned By")), ("used_by", _("Used By")))
RELATIONSHIP_LABELS = dict(RELATIONSHIPS)

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

PAGE_SIZES = (10, 25, 50, 100)
# Findings one bulk reference-status change may name: the largest page of the Affected Open Findings table.
MAX_BULK_FINDINGS = PAGE_SIZES[-1]
# Options offered by each multi-select of the URL form (Assets, Findings); the ones already chosen are added on top.
MAX_FORM_OPTIONS = 500
# Months the Open Findings Monthly chart plots at most (the most recent ones with open findings).
MAX_MONTHS = 36

DOCUMENTATION_URL = "https://docs.defectdojo.com/asset_modelling/locations/"
DEVICES_DOCUMENTATION_URL = "https://docs.defectdojo.com/asset_modelling/pro__unmanaged_devices/"

# Pro's dependency support levels (DependencyForm), in Pro's order, with the tag tone Pro gives each. A dependency
# whose level was never set has none: it is shown as unavailable, never as Unknown.
SUPPORT_LEVELS = (
    ("unknown", _("Unknown")),
    ("actively_maintained", _("Actively Maintained")),
    ("security_fixes_only", _("Security Fixes Only")),
    ("community_only", _("Community Supported")),
    ("unsupported", _("Unsupported")),
    ("end_of_life", _("End of Life")),
)
SUPPORT_LEVEL_LABELS = dict(SUPPORT_LEVELS)
SUPPORT_LEVEL_TAG = {
    "unknown": "dd-tag--neutral",
    "actively_maintained": "dd-tag--ok",
    "security_fixes_only": "dd-tag--low",
    "community_only": "dd-tag--warn",
    "unsupported": "dd-tag--danger",
    "end_of_life": "dd-tag--danger",
}
# The SUPPORT LEVEL filter's choice for dependencies whose level was never set.
SUPPORT_LEVEL_NOT_SET = "not_set"
# Dependencies one "Set Support Metadata" submission may name: the largest page of the Dependencies list.
MAX_BULK_DEPENDENCIES = PAGE_SIZES[-1]

# The scan types whose container image the import hook records (the parsers that report the scanned image as an image
# location: Trivy's container_image scans, Anchore Grype and Anchore Enterprise). Other parsers that report images
# (Trivy Operator, Snyk) are left out, as the owner decision names these three scanners.
IMAGE_SCAN_TYPES = frozenset({"Trivy Scan", "Anchore Grype", "Anchore Grype detailed",
                              "Anchore Enterprise Policy Check"})
# Distinct images one capture records (the hook already keeps at most hooks.MAX_IMAGES_PER_IMPORT per import pass).
MAX_IMAGES_PER_CAPTURE = 50

# AI Governance Policies (P7 7.4; spec: ai-sensei.md "AI Governance Policies").
GOVERNANCE_SCAN_TYPE = "AI Governance"  # the test type and title of each asset's governance test
GOVERNANCE_ENGAGEMENT = "AI Governance"  # the engagement that holds it, one per asset
GOVERNANCE_SCOPES = (("global", _("Global")), ("organization", _("Organization")), ("asset", _("Asset")))
# Pro's match types, over the Package URL this edition gives a component (pkg:generic/<name>[@<version>]).
GOVERNANCE_MATCH_TYPES = (
    ("purl", _("Exact Package URL")),
    ("purl_glob", _("Package URL Pattern")),
    ("provider", _("Provider")),
    ("category", _("AI Category")),
)
GOVERNANCE_SEVERITY_DEFAULT = "Medium"  # Pro's "Default for Kind" for AI packages
GOVERNANCE_NEEDS_REVIEW_SEVERITY = "Info"
GOVERNANCE_MATCH_MAX_LENGTH = 255
MAX_GOVERNANCE_POLICIES = 500
GOVERNANCE_DOCUMENTATION_URL = "https://docs.defectdojo.com/"
