"""Column definitions (header, sort key, filter widget) for the explorer tables. Built per request."""
from django.utils.translation import gettext_lazy as _

from dojo.models import Risk_Acceptance
from dojo.pro.explorer.constants import CAUSE_TYPES, SEVERITIES
from dojo.pro.explorer.filtering import Column


def vulnerability_columns(type_options):
    return [
        Column("vulnerability_id", _("Vulnerability ID"), sort="vulnerability_id", css="min-w-[11rem]"),
        Column("type", _("Type"), sort="type", kind="select", options=tuple((t, t) for t in type_options)),
        Column("severity", _("Severity"), sort="severity", kind="multi",
               options=tuple((s, s) for s in SEVERITIES)),
        Column("epss_score", _("EPSS Score"), sort="epss_score", kind="number", scale=100.0,
               placeholder="0 - 100"),
        Column("epss_percentile", _("EPSS Percentile"), sort="epss_percentile", kind="number", scale=100.0,
               placeholder="0 - 100"),
        Column("known_exploited", _("Known Exploited"), sort="known_exploited", kind="bool"),
        Column("ransomware_used", _("Ransomware Used"), kind="bool"),
        Column("kev_date", _("KEV Date"), sort="kev_date", kind="date"),
        Column("findings_total", _("Total Findings"), sort="findings_total", kind="number"),
        Column("include_inactive", _("Active Findings"), sort="findings_active", kind="bool",
               filter_label=_("Include Inactive Findings")),
        Column("products_impacted", _("Assets Impacted"), sort="products_impacted", kind="number"),
        Column("engagements_impacted", _("Engagements Impacted"), sort="engagements_impacted", kind="number"),
        Column("first_seen", _("First Seen"), sort="first_seen", kind="date"),
        Column("last_seen", _("Last Seen"), sort="last_seen", kind="date"),
    ]


def test_columns(options):
    """The Tests list. ``options``: ``queries.all_test_filter_options`` (choices from the user's own tests)."""
    return [
        Column("id", _("ID"), sort="id"),
        Column("title", _("Test"), sort="title", css="min-w-[12rem]"),
        Column("test_type", _("Test Type"), sort="test_type", kind="multi", options=tuple(options["test_type"])),
        Column("engagement", _("Engagement"), sort="engagement", kind="text", placeholder=_("Engagement name contains")),
        Column("asset", _("Asset"), sort="asset", kind="multi", options=tuple(options["asset"])),
        Column("environment", _("Environment"), sort="environment", kind="multi", options=tuple(options["environment"])),
        Column("lead", _("Lead"), sort="lead", kind="multi", options=tuple(options["lead"])),
        Column("target_start", _("Target Start"), sort="target_start", kind="date"),
        Column("target_end", _("Target End"), sort="target_end", kind="date"),
        Column("active_findings", _("Active Findings"), sort="active_findings", kind="number"),
        Column("tags", _("Tags"), kind="text", placeholder=_("Tag contains")),
        Column("created", _("Created"), sort="created", default_hidden=True),
        Column("updated", _("Updated"), sort="updated", default_hidden=True),
    ]


def root_cause_columns(asset_options, organization_options):
    return [
        Column("name", _("Root Cause"), sort="display_name", kind="text", placeholder=_("Search by root cause"),
               css="min-w-[16rem]"),
        Column("cause_type", _("Type"), sort="cause_type", kind="multi",
               options=tuple((t, t) for t in CAUSE_TYPES)),
        Column("fixed_version", _("Fix"), sort="fixed_version"),
        Column("cves", _("CVEs"), sort="cve_count"),
        Column("active_member_count", _("Active Findings"), sort="active_member_count", kind="number"),
        Column("product", _("Assets"), sort="product_count", kind="multi", options=tuple(asset_options)),
        Column("prod_type", _("Organizations"), sort="organization_count", kind="multi",
               options=tuple(organization_options)),
        Column("max_priority", _("Priority"), sort="max_priority", kind="number"),
        Column("risk", _("Risk"), sort="risk_rank", kind="multi",
               options=(("Urgent", _("Urgent")), ("Needs Action", _("Needs Action")), ("Medium", _("Medium")),
                        ("Low", _("Low")))),
        Column("muted", _("Muted")),
    ]


def risk_acceptance_columns(owner_options):
    """The Risk Acceptances list. ``owner_options``: owners of the records the user can see."""
    treatments = tuple(Risk_Acceptance.TREATMENT_CHOICES)
    return [
        Column("id", _("ID"), sort="id"),
        Column("name", _("Risk Acceptance"), sort="name", css="min-w-[12rem]"),
        Column("recommendation", _("Security Recommendation"), sort="recommendation", kind="multi",
               options=treatments),
        Column("decision", _("Decision"), sort="decision", kind="multi", options=treatments),
        Column("host", _("Host"), kind="text", placeholder=_("Host contains, e.g. example.com")),
        Column("owner", _("Owner"), sort="owner", kind="multi", options=tuple(owner_options)),
        Column("accepted_by", _("Accepted By"), sort="accepted_by", kind="text"),
        Column("expiration", _("Expiration"), sort="expiration", kind="date"),
        Column("accepted_findings", _("Accepted Findings"), sort="accepted_findings", kind="number"),
        Column("notes", _("Notes"), sort="notes", kind="number"),
    ]


def risk_acceptance_drill_filters():
    """Filters without a column of their own (the Command Center outcome drills link with them)."""
    return [
        Column("expired", _("Expired"), kind="bool"),
        Column("expiration_handled", _("Expiration Handled"), kind="bool"),
    ]
