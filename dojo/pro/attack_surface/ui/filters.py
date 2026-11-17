"""Column definitions (header, sort key, filter widget) for the attack surface tables, with Pro's labels. Built per request."""
from django.utils.translation import gettext_lazy as _

from dojo.labels import get_labels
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
