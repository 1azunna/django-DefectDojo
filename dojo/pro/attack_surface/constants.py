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
