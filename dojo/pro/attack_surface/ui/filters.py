"""Column definitions (header, sort key, filter widget) for the attack surface tables, with Pro's labels. Built per request."""
from django.utils.translation import gettext_lazy as _

from dojo.labels import get_labels
from dojo.pro.attack_surface import ai
from dojo.pro.attack_surface.constants import (
    LOCATION_TYPES,
    OVERALL_STATUSES,
    RELATIONSHIPS,
    SEVERITIES,
    SUPPORT_LEVEL_NOT_SET,
    SUPPORT_LEVELS,
)
from dojo.pro.explorer.filtering import Column
from dojo.pro.prioritization.constants import RiskBand


def _assets(template):
    return template % {"assets": get_labels().ASSET_PLURAL_LABEL}


def _counts():
    """The count columns every location list ends with (Pro's order)."""
    return [
        Column("overall_status", _("Overall Status"), sort="overall_status", kind="multi", options=OVERALL_STATUSES),
        Column("active_findings", _("Active Findings"), sort="active_findings", kind="number"),
        Column("total_findings", _("Total Findings"), sort="total_findings", kind="number"),
        Column("mitigated_findings", _("Mitigated Findings"), sort="mitigated_findings", kind="number"),
        Column("active_assets", _assets(_("Active %(assets)s")), sort="active_assets", kind="number"),
        Column("total_assets", _assets(_("Total %(assets)s")), sort="total_assets", kind="number"),
        Column("created", _("Created"), sort="created", kind="date", default_hidden=True),
        Column("updated", _("Updated"), sort="updated", kind="date", default_hidden=True),
    ]


def location_columns():
    """All Locations. STATUS and RELATIONSHIP are Pro's relative columns: blank on this unscoped list, as in Pro."""
    return [
        Column("id", _("ID"), sort="id", kind="number"),
        Column("type", _("Type"), sort="type", kind="multi", options=LOCATION_TYPES),
        Column("value", _("Value"), sort="value", kind="text", placeholder=_("Value contains"), css="min-w-[15rem]"),
        Column("tags", _("Tags"), kind="text", placeholder=_("Tag contains")),
        Column("relative_status", _("Status")),
        Column("relative_relationship", _("Relationship")),
        *_counts(),
    ]


def url_columns():
    """All URLs."""
    return [
        Column("url_id", _("ID"), sort="url_id", kind="number"),
        Column("value", _("URL"), sort="value", kind="text", placeholder=_("URL contains"), css="min-w-[15rem]"),
        Column("tags", _("Tags"), kind="text", placeholder=_("Tag contains")),
        Column("protocol", _("Protocol"), sort="protocol", kind="text"),
        Column("host", _("Host"), sort="host", kind="text"),
        Column("port", _("Port"), sort="port", kind="number"),
        Column("path", _("Path"), sort="path", kind="text"),
        Column("query", _("Query"), sort="query", kind="text"),
        Column("fragment", _("Fragment"), sort="fragment", kind="text"),
        Column("user_info", _("User Info"), sort="user_info", kind="text"),
        *_counts(),
    ]


def asset_columns():
    """Referenced By (the location detail's asset references)."""
    return [
        Column("asset", get_labels().ASSET_LABEL, sort="asset", kind="text", css="min-w-[13rem]"),
        Column("status", _("Status"), sort="status", kind="multi", options=OVERALL_STATUSES),
        Column("relationship", _("Relationship"), sort="relationship", kind="multi", options=RELATIONSHIPS),
        Column("created", _("First Seen"), sort="created", kind="date"),
        Column("updated", _("Last Seen"), sort="updated", kind="date"),
    ]


def finding_columns(asset_options):
    """Affected Open Findings. ``asset_options``: ``queries.finding_asset_options``."""
    return [
        Column("severity", _("Severity"), sort="severity", kind="multi", options=tuple((s, _(s)) for s in SEVERITIES)),
        Column("risk", _("Risk"), sort="risk", kind="multi", options=tuple(RiskBand.choices)),
        Column("finding", _("Finding"), sort="finding", kind="text", css="min-w-[16rem]"),
        Column("product", get_labels().ASSET_LABEL, sort="product", kind="multi", options=tuple(asset_options)),
        Column("finding_status", _("Status")),
        Column("sla", _("SLA"), sort="sla"),
    ]


def component_columns():
    """All Components."""
    return [
        Column("component", _("Component"), sort="component", kind="text", placeholder=_("Search by component name"),
               css="min-w-[12rem]"),
        Column("version", _("Version"), sort="version", kind="text", placeholder=_("Search by component version")),
        Column("active", _("Active Findings"), sort="active", kind="number"),
        Column("duplicate", _("Duplicate Findings"), sort="duplicate", kind="number"),
        Column("total", _("Total Findings"), sort="total", kind="number"),
    ]


def _severities():
    return tuple((s, _(s)) for s in SEVERITIES)


def dependency_columns():
    """
    All Dependencies (Pro's DependenciesTable), plus ORGANIZATION (a record belongs to one Organization here) and the
    spec's SEVERITY (worst open severity), hidden by default.
    """
    return [
        Column("id", _("ID"), sort="id", kind="number"),
        Column("dependency", _("Dependency"), sort="dependency", kind="text", placeholder=_("Search by dependency"),
               css="min-w-[16rem]"),
        Column("tags", _("Tags"), kind="text", placeholder=_("Tag contains")),
        Column("organization", get_labels().ORG_LABEL, sort="organization", kind="text",
               placeholder=_("Search by organization")),
        Column("package_type", _("Package Type"), sort="package_type", kind="text",
               placeholder=_("Search by package type")),
        Column("namespace", _("Namespace"), sort="namespace", kind="text", placeholder=_("Search by namespace")),
        Column("name", _("Name"), sort="name", kind="text", placeholder=_("Search by name")),
        Column("version", _("Version"), sort="version", kind="text", placeholder=_("Search by version")),
        *_counts()[:6],
        Column("supplier", _("Supplier"), sort="supplier", kind="text", placeholder=_("Search by supplier")),
        Column("author", _("Author"), sort="author", kind="text", placeholder=_("Search by author"),
               default_hidden=True),
        Column("support_level", _("Support Level"), sort="support_level", kind="multi",
               options=((SUPPORT_LEVEL_NOT_SET, _("Not Set")), *SUPPORT_LEVELS)),
        Column("end_of_support", _("End of Support"), sort="end_of_support", kind="date"),
        Column("severity", _("Severity"), sort="severity", kind="multi", options=_severities(), default_hidden=True),
        Column("created", _("Created"), sort="created", kind="date", default_hidden=True),
        Column("updated", _("Updated"), sort="updated", kind="date", default_hidden=True),
    ]


def code_columns():
    """All Source Code: Pro's Locations table over the user's findings grouped by file path and line."""
    return [
        Column("type", _("Type")),
        Column("value", _("Value"), sort="value", kind="text", placeholder=_("Path contains"), css="min-w-[18rem]"),
        Column("line", _("Line"), sort="line", kind="number", default_hidden=True),
        *_counts()[:6],
        Column("severity", _("Severity"), sort="severity", kind="multi", options=_severities()),
    ]


def image_columns():
    """
    All Images (Pro's AllLocations over image locations, with the filters Pro's docs name: registry, repository, tag
    and whether the digest is known), plus ORGANIZATION (an image belongs to one Organization here) and BUILT FROM.
    """
    return [
        Column("id", _("ID"), sort="id", kind="number"),
        Column("value", _("Image"), sort="value", kind="text", placeholder=_("Image contains"), css="min-w-[18rem]"),
        Column("organization", get_labels().ORG_LABEL, sort="organization", kind="text",
               placeholder=_("Search by organization")),
        Column("registry", _("Registry"), sort="registry", kind="text", placeholder=_("Search by registry")),
        Column("repository", _("Repository"), sort="repository", kind="text", placeholder=_("Search by repository")),
        Column("tag", _("Tag"), sort="tag", kind="text", placeholder=_("Search by tag")),
        Column("digest", _("Digest"), sort="digest", kind="text", placeholder=_("Search by digest"),
               default_hidden=True),
        Column("digest_known", _("Digest Known"), sort="digest_known", kind="bool"),
        Column("built_from", _("Built From"), sort="built_from", kind="text", placeholder=_("Search by name")),
        *_counts(),
    ]


def host_columns(placeholder):
    """All Domains / All IP Addresses: Pro's Locations table over the hosts of the viewer's URLs, plus URLS."""
    return [
        Column("type", _("Type")),
        Column("value", _("Value"), sort="value", kind="text", placeholder=placeholder, css="min-w-[16rem]"),
        Column("urls", _("URLs"), sort="urls", kind="number"),
        *_counts()[:6],
    ]


def cloud_columns():
    """All Cloud Resources: Pro's Locations table over the Google Cloud projects and connector-reported resources."""
    return [
        Column("type", _("Type")),
        Column("value", _("Value"), sort="value", kind="text", placeholder=_("Value contains"), css="min-w-[14rem]"),
        Column("provider", _("Provider")),
        Column("resource_type", _("Resource Type")),
        Column("sources", _("Sources")),
        Column("assets", get_labels().ASSET_PLURAL_LABEL, sort="assets", kind="text",
               placeholder=_("Search by name"), default_hidden=True),
        *_counts()[:6],
        Column("first_seen", _("First Seen"), sort="first_seen", kind="date", default_hidden=True),
        Column("last_seen", _("Last Seen"), sort="last_seen", kind="date"),
    ]


def certificate_columns():
    """All Certificates (one row per SHA-256 fingerprint), plus ORGANIZATION, as on All Images."""
    return [
        Column("id", _("ID"), sort="id", kind="number"),
        Column("value", _("Certificate"), sort="value", kind="text", placeholder=_("Certificate contains"),
               css="min-w-[14rem]"),
        Column("organization", get_labels().ORG_LABEL, sort="organization", kind="text",
               placeholder=_("Search by organization")),
        Column("subject", _("Subject"), sort="subject", kind="text", placeholder=_("Search by subject"),
               default_hidden=True),
        Column("subject_alt_names", _("Subject Alternative Names"), default_hidden=True),
        Column("issuer", _("Issuer"), sort="issuer", kind="text", placeholder=_("Search by issuer")),
        Column("fingerprint", _("SHA-256 Fingerprint"), sort="fingerprint", kind="text",
               placeholder=_("Search by fingerprint")),
        Column("serial_number", _("Serial Number"), sort="serial_number", kind="text", default_hidden=True),
        Column("not_before", _("Valid From"), sort="not_before", kind="date", default_hidden=True),
        Column("not_after", _("Expires"), sort="not_after", kind="date"),
        *_counts(),
    ]


def ai_columns():
    """The AI Inventory table (Pro's AllAiInventory columns), plus ORGANIZATION, VERSIONS and the finding counts."""
    return [
        Column("name", _("Name"), sort="name", kind="text", placeholder=_("Search by name"), css="min-w-[12rem]"),
        Column("kind", _("Kind"), sort="kind", kind="multi", options=ai.KINDS),
        Column("category", _("Category"), sort="category", kind="multi", options=ai.CATEGORIES),
        Column("provider", _("Provider"), sort="provider", kind="multi",
               options=tuple((provider, provider) for provider in ai.PROVIDERS)),
        Column("authorization", _("Authorization"), sort="authorization", kind="multi", options=ai.AUTHORIZATIONS),
        Column("evidence", _("Evidence")),
        Column("asset", get_labels().ASSET_LABEL, sort="asset", kind="text", placeholder=_("Search by name")),
        Column("organization", get_labels().ORG_LABEL, sort="organization", kind="text",
               placeholder=_("Search by organization"), default_hidden=True),
        Column("versions", _("Versions"), sort="versions", kind="text", placeholder=_("Search by version"),
               default_hidden=True),
        Column("active_findings", _("Active Findings"), sort="active_findings", kind="number", default_hidden=True),
        Column("findings", _("Total Findings"), sort="findings", kind="number", default_hidden=True),
        Column("last_seen", _("Last Seen"), sort="last_seen", kind="date"),
        Column("source_ref", _("Source Ref"), sort="source_ref", kind="text",
               placeholder=_("Search by branch or commit")),
        Column("purl", _("Package URL"), default_hidden=True),
    ]
