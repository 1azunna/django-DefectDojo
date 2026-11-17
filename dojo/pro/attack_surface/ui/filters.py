"""Column definitions (header, sort key, filter widget) for the attack surface tables, with Pro's labels. Built per request."""
from django.utils.translation import gettext_lazy as _

from dojo.labels import get_labels
from dojo.pro.attack_surface.constants import LOCATION_TYPES, OVERALL_STATUSES, RELATIONSHIPS, SEVERITIES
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
