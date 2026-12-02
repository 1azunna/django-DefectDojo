"""
The navigation registry: one declarative tree that drives the rail, the command
palette's Navigate mode, the settings hub and breadcrumb fallbacks.

The tree mirrors Pro's information architecture (sections OVERVIEW, SENSEI + AI,
AGENT SHIELD, CONNECT, ACT, EXPLORE, SETTINGS, with Pro's group and item labels), but an item
only renders when it links to a page that exists in this fork:

* Pro features are linked by their canonical URL name (``pro_*``). An item whose
  name does not reverse is hidden, so pages appear in the rail as soon as the app
  that serves them ships.
* OSS pages are linked by their OSS URL name.
* Pro features with no counterpart in this edition are ``locked``: rendered as a
  non-link with a LOCKED tag and "Not available in this edition" (or their own
  ``locked_title``), never pointed at an unrelated page.

Every item is gated by the same check as the view it links to (see
``services.NavContext``): the OSS ``URL_PERMISSIONS`` table that the
authorization middleware enforces, plus each item's ``visible`` predicate for the
checks a view performs itself (superuser-only pages, feature flags). Both
directions are enforced per role: every item shown opens
(``unittests.pro.test_shell_review``), and every reversible item hidden is a page
the user is denied (``unittests.pro.test_shell_nav_conformance``). A ``visible``
predicate must be the exact check its view performs, never a guess.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache
from typing import TYPE_CHECKING

from django.utils.translation import gettext_lazy as _

from dojo.pro.shell.constants import TAG_BETA, TAG_NEW

if TYPE_CHECKING:
    from dojo.pro.shell.services import NavContext

Predicate = Callable[["NavContext"], bool]


@dataclass(frozen=True)
class NavItem:

    """A leaf (``url_names`` set), a group (``children`` set) or a locked feature (``locked``)."""

    key: str
    label: object  # str, lazy translation, or a zero-arg callable returning one
    icon: str  # Font Awesome class(es); "fa-house" implies "fa-solid fa-house"
    url_names: tuple[str, ...] = ()  # the first name that reverses is the link
    query: str = ""  # query string appended to the link, e.g. "date_range=90"
    children: tuple[NavItem, ...] = ()
    tag: str | None = None  # new | beta (lifecycle state shown next to the label)
    deprecation: str | None = None  # key in dojo.deprecations: shows DEPRECATED while active
    locked: bool = False
    locked_title: object = ""  # the LOCKED tag's tooltip when it is not "Not available in this edition"
    visible: Predicate | None = None  # extra check on top of URL_PERMISSIONS (locked items too)
    active_for: tuple[str, ...] = ()  # other URL names under which this item is the current page
    keywords: tuple[str, ...] = ()  # extra palette search terms
    description: object = ""  # settings hub tile copy
    dom_id: str = ""  # stable element id kept for existing integration tests
    hub_label: object = ""  # settings hub title when it differs from the rail label
    hub_elsewhere: bool = False  # list under "Elsewhere in the app" in the settings hub

    @property
    def is_group(self) -> bool:
        return bool(self.children)


@dataclass(frozen=True)
class NavSection:
    key: str
    label: object
    items: tuple[NavItem, ...] = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Predicates (each mirrors the check inside the linked view)
# ---------------------------------------------------------------------------

def _superuser(ctx: NavContext) -> bool:
    return ctx.is_superuser


def _admin(ctx: NavContext) -> bool:
    # Instance-wide Pro configuration pages are guarded by
    # user_is_configuration_authorized(...), which grants superusers and staff.
    return ctx.is_admin


def _hierarchy_suggestions(ctx: NavContext) -> bool:
    # The view's own check (dojo.pro.hierarchy.ui.advisor): superusers and anyone who can edit an Organization.
    from dojo.pro.hierarchy.suggestions import can_use  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return ctx.authenticated and can_use(ctx.user)


def _locations(ctx: NavContext) -> bool:
    # The attack surface views' own check: they 404 while the Locations feature is off.
    from dojo.location.feature import locations_enabled  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return locations_enabled()


def _rbac_mode(ctx: NavContext) -> bool:
    # The Roles views' own check: they 404 while RBAC mode is off.
    from dojo.pro.rbac import mode  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return mode.enabled()


def _regulatory_profiles(ctx: NavContext) -> bool:
    # The CRA report views' own check: they 404 while regulatory profiles are off (dojo.pro.compliance.ui.cra_views).
    return ctx.authenticated and ctx.compliance_settings.regulatory_profiles_enabled


def _connector_viewer_locations(ctx: NavContext) -> bool:
    # Asset Discovery's own checks, exactly: Locations on (404 when off) and the connector view permission
    # (user_is_configuration_authorized), which a non-staff user can hold directly or through a group.
    from dojo.pro.connectors.constants import VIEW_PERMISSION  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return _locations(ctx) and ctx.config(VIEW_PERMISSION)


def _superuser_locations(ctx: NavContext) -> bool:
    return _superuser(ctx) and _locations(ctx)


def _pci_dss(ctx: NavContext) -> bool:
    # The PCI DSS views' own check: they 404 while PCI DSS is off (dojo.pro.compliance.ui.pci_views).
    return ctx.authenticated and ctx.compliance_settings.pci_dss_enabled


def _eu_evidence_packs(ctx: NavContext) -> bool:
    # The EU Evidence Packs views' own check: they 404 unless both it and Regulatory Profiles are on
    # (dojo.pro.compliance.eu.packs_enabled).
    from dojo.pro.compliance.eu import packs_enabled  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return ctx.authenticated and packs_enabled(ctx.compliance_settings)


def _certification_catalogs(ctx: NavContext) -> bool:
    # The Certification Catalogs views' own check: they 404 unless both it and Regulatory Profiles are on
    # (dojo.pro.compliance.certification.catalogs_enabled).
    from dojo.pro.compliance.certification import catalogs_enabled  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return ctx.authenticated and catalogs_enabled(ctx.compliance_settings)


def _federal_compliance(ctx: NavContext) -> bool:
    # The Federal Compliance views' own check: they 404 while it is off (dojo.pro.compliance.fedramp.federal_enabled).
    from dojo.pro.compliance.fedramp import federal_enabled  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return ctx.authenticated and federal_enabled(ctx.compliance_settings)


def _fda_cyber_device_pack(ctx: NavContext) -> bool:
    # The FDA Cyber Device Pack views' own check: they 404 unless both it and Regulatory Profiles are on
    # (dojo.pro.compliance.fda.fda_enabled).
    from dojo.pro.compliance.fda import fda_enabled  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return ctx.authenticated and fda_enabled(ctx.compliance_settings)


def _agent_shield(ctx: NavContext) -> bool:
    # The Overview and Agent Targets views' own check (dojo.pro.ai_guardrails.agent_shield.can_open): superusers, and
    # everyone who can see AI Inventory (Locations on); a 404 for anyone else.
    return ctx.authenticated and (ctx.is_superuser or _locations(ctx))


def _setting(name: str) -> Predicate:
    return lambda ctx: bool(ctx.setting(name))


def _labels(attr: str) -> Callable[[], object]:
    def resolve():
        from dojo.labels import get_labels  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return getattr(get_labels(), attr)
    return resolve


def _all(*predicates: Predicate) -> Predicate:
    return lambda ctx: all(p(ctx) for p in predicates)


def _pro_home_live(ctx: NavContext) -> bool:
    return ctx.reverse("pro_home") is not None


# ---------------------------------------------------------------------------
# The tree
# ---------------------------------------------------------------------------

def _overview() -> NavSection:
    return NavSection("overview", _("Overview"), (
        NavItem("home", _("Home"), "fa-house", ("pro_home", "dashboard"), keywords=("dashboard",)),
        NavItem("dashboards", _("Dashboards"), "fa-table-columns", ("pro_dashboards",), active_for=("pro_dashboard",)),
        NavItem("insights", _("Insights"), "fa-chart-line", children=(
            NavItem("insights.executive", _("Executive"), "fa-envelope-open-text", ("pro_insights_executive",), query="date_range=90"),
            NavItem("insights.priority", _("Priority"), "fa-gauge-high", ("pro_insights_priority",), query="date_range=90"),
            NavItem("insights.program", _("Program"), "fa-shop-lock", ("pro_insights_program",), query="date_range=90"),
            NavItem("insights.remediation", _("Remediation"), "fa-circle-down", ("pro_insights_remediation",), query="date_range=90"),
            NavItem("insights.tool", _("Tool"), "fa-toolbox", ("pro_insights_tool",), query="date_range=90"),
        )),
        NavItem("metrics", _("Metrics"), "fa-chart-column", keywords=("classic",), children=(
            NavItem("metrics.dashboard_classic", _("Classic Dashboard"), "fa-gauge", ("dashboard",), visible=_pro_home_live),
            NavItem("metrics.dashboard", _("Metrics Dashboard"), "fa-chart-pie", ("metrics",), query="date=5&view=dashboard"),
            NavItem("metrics.critical", _labels("ASSET_METRICS_CRITICAL_LABEL"), "fa-triangle-exclamation", ("critical_product_metrics",)),
            NavItem("metrics.organization", _labels("ORG_METRICS_LABEL"), "fa-bag-shopping", ("metrics_product_type",)),
            NavItem("metrics.organization_counts", _labels("ORG_METRICS_COUNTS_LABEL"), "fa-table-list", ("product_type_counts",)),
            NavItem("metrics.tag_counts", _labels("ASSET_METRICS_TAG_COUNTS_LABEL"), "fa-tags", ("product_tag_counts",)),
            NavItem("metrics.simple", _("Simple Metrics"), "fa-chart-simple", ("simple_metrics",)),
            NavItem("metrics.engineer", _("Engineer Metrics"), "fa-user-gear", ("engineer_metrics",)),
        )),
        NavItem("my_work", _("My Work"), "fa-user-check", ("pro_my_work",), tag=TAG_NEW),
        NavItem("reporting", _("Reporting"), "fa-file-lines", children=(
            NavItem("reporting.generated", _("Generated"), "fa-clock-rotate-left", ("pro_reporting_generated",)),
            NavItem("reporting.schedules", _("Schedules"), "fa-calendar-days", ("pro_reporting_schedules",),
                    active_for=("pro_reporting_schedule_add", "pro_reporting_schedule_edit",
                                "pro_reporting_schedule_runs")),
            NavItem("reporting.templates", _("Templates"), "fa-diagram-predecessor", ("pro_reporting_templates",)),
            NavItem("reporting.blocks", _("Blocks"), "fa-cube", ("pro_reporting_blocks",)),
            NavItem("reporting.themes", _("Themes"), "fa-palette", ("pro_reporting_themes",)),
            NavItem("reporting.builder", _("Report Builder"), "fa-file-pen", ("report_builder",)),
        )),
        NavItem("calendar", _("Calendar"), "fa-calendar", ("engagement_calendar",), active_for=("calendar",),
                visible=_setting("enable_calendar")),
        NavItem("calendar_feeds", _("Calendar Feeds"), "fa-calendar-plus", ("pro_calendar_exports",),
                active_for=("pro_calendar_export_download", "pro_calendar_feed_add", "pro_calendar_feed_rotate"),
                visible=_setting("enable_calendar")),
    ))


def _sensei() -> NavSection:
    return NavSection("sensei", _("Sensei + AI"), (
        NavItem("sensei", _("Sensei"), "fa-robot", ("pro_sensei",),
                active_for=("pro_sensei_fix", "pro_sensei_repository_add", "pro_sensei_repository_edit"),
                keywords=("ai", "fix", "pull request")),
        NavItem("threat_modeling", _("Threat Modeling"), "fa-diagram-project", ("pro_threat_modeling",), visible=_admin,
                active_for=("pro_threat_model", "pro_threat_model_new")),
        NavItem("advisor", _("Advisor"), "fa-wand-magic-sparkles", ("pro_advisor",),
                visible=lambda ctx: ctx.config("pro_sensei.add_advisoranalysis"), active_for=("pro_advisor_analysis",)),
        NavItem("advisor_hierarchy", _("Hierarchy Suggestions"), "fa-sitemap", ("pro_advisor_hierarchy",),
                visible=_hierarchy_suggestions,
                active_for=("pro_advisor_hierarchy_suggestion", "pro_advisor_hierarchy_settings"),
                keywords=("advisor", "hierarchy", "check now", "flat", "name families")),
        NavItem("mcp", _("MCP"), "fa-plug", ("pro_mcp_service",), keywords=("model context protocol", "ai", "claude"),
                description=_("Let AI assistants read DefectDojo through the Model Context Protocol.")),
        NavItem("ai_model_settings", _("AI Model Settings"), "fa-sliders", ("pro_ai_model_settings",),
                visible=_superuser, keywords=("llm", "anthropic", "claude", "bedrock", "vertex"),
                description=_("The language model Sensei and the AI features use.")),
    ))


def _agent_shield_section() -> NavSection:
    # Pro's AGENT SHIELD section (P7 7.3, owner answer Q2), shown whenever one of its items is (no setting: Q18). Each
    # item keeps its page's own check. Pro's Agent Catalog is not built.
    return NavSection("agent_shield", _("Agent Shield"), (
        NavItem("agent_shield.overview", _("Overview"), "fa-shield-halved", ("pro_agent_shield",), tag=TAG_BETA,
                visible=_agent_shield, keywords=("agent shield", "ai agents", "guardrails", "hooked agents")),
        NavItem("agent_shield.ai_inventory", _("AI Inventory"), "fa-robot", ("pro_ai_inventory",),
                visible=_locations, keywords=("ai", "aibom", "shadow ai", "llm", "ai packages", "mcp")),
        # Pro's empty state (P7 7.5, Q28): this edition cannot red-team agents.
        NavItem("agent_shield.agent_targets", _("Agent Targets"), "fa-user-secret", ("pro_agent_targets",),
                visible=_agent_shield, keywords=("ai agents", "red team", "red teaming", "prompt injection")),
        # Superusers only, as the views check (7.2).
        NavItem("agent_shield.prompt_activity", _("Prompt Activity"), "fa-comment-dots",
                ("pro_ai_guardrails_activity",), visible=_superuser,
                keywords=("ai guardrails", "claude code", "hook", "prompts")),
        NavItem("agent_shield.ai_guardrails", _("AI Guardrails"), "fa-user-shield", ("pro_ai_guardrails",),
                visible=_superuser,
                active_for=("pro_ai_guardrails_tab", "pro_ai_guardrails_policy_add", "pro_ai_guardrails_policy_edit"),
                keywords=("claude code", "hook", "prompt policy", "secrets", "blocklist"), hub_elsewhere=True,
                description=_("AI coding agent guardrails: the policies Claude Code's prompts and tool calls are "
                              "checked against.")),
        # P7 7.4; shown where Pro shows it (aiInventory: the users who see AI Inventory), as its views check.
        NavItem("agent_shield.governance_policies", _("AI Governance Policies"), "fa-scale-balanced",
                ("pro_ai_governance_policies",), visible=_locations,
                active_for=("pro_ai_governance_policy_add", "pro_ai_governance_policy_edit"),
                keywords=("ai governance", "authorized", "unauthorized", "shadow ai"), hub_elsewhere=True,
                description=_("Decide which AI packages are authorized; unauthorized ones raise Findings.")),
    ))


def _connect() -> NavSection:
    return NavSection("connect", _("Connect"), (
        NavItem("upstream", _("Upstream"), "fa-cloud-arrow-down", ("pro_connectors_upstream",), visible=_admin,
                hub_label=_("Upstream Connectors"), hub_elsewhere=True,
                description=_("The scanners and tools findings are pulled in from.")),
        # The Downstream page's own check (dojo.pro.connectors.downstream.VIEW_PERMISSION)
        NavItem("downstream", _("Downstream"), "fa-cloud-arrow-up", ("pro_connectors_downstream",),
                visible=lambda ctx: ctx.config("dojo.view_jira_instance"),
                active_for=("pro_connectors_downstream_jira_errors", "pro_connectors_downstream_jira_routing",
                            "pro_connectors_downstream_jira_mapping"),
                hub_label=_("Downstream Connectors"), hub_elsewhere=True,
                description=_("The issue trackers findings are pushed out to.")),
        NavItem("authorization", _("Authorization"), "fa-key", children=(
            NavItem("authorization.providers", _("Providers"), "fa-list", ("pro_authorization_providers",), visible=_superuser,
                    hub_label=_("Authorization Providers"), hub_elsewhere=True, keywords=("sso", "saml", "oidc"),
                    description=_("SAML, OIDC, LDAP, and OAuth sign-in providers.")),
            NavItem("authorization.login", _("Login Settings"), "fa-right-to-bracket", ("pro_login_settings",), visible=_superuser,
                    hub_elsewhere=True, description=_("Session length, password sign-in, and SSO redirection.")),
            NavItem("authorization.mfa", _("MFA Settings"), "fa-shield-halved", ("pro_mfa_settings",),
                    hub_elsewhere=True, keywords=("2fa", "totp", "mfa"),
                    description=_("Two-step sign-in with an authenticator app.")),
        )),
        # The diagnostics view lists the events the user is authorized for, so every signed-in user may open it.
        NavItem("diagnostics", _("Diagnostics"), "fa-stethoscope", ("pro_diagnostics",)),
        NavItem("import", _("Import"), "fa-upload", children=(
            NavItem("import.add_findings", _("Add Findings"), "fa-upload", ("pro_add_findings",), keywords=("import", "scan", "upload")),
            # Each the view's own check (dojo.pro.ingest.constants)
            NavItem("import.smart_upload", _("Smart Upload"), "fa-wand-magic-sparkles", ("pro_smart_upload",),
                    visible=lambda ctx: ctx.config("pro_ingest.add_smartupload"),
                    keywords=("infrastructure", "nmap", "tenable", "nessus", "qualys", "openvas", "nexpose",
                              "nuclei")),
            NavItem("import.unassigned", _("Unassigned Findings"), "fa-list-ul", ("pro_unassigned_findings",),
                    visible=lambda ctx: ctx.config("pro_ingest.view_unassignedfinding"),
                    keywords=("smart upload", "unrouted", "assign")),
            # Pro's "Universal Importer" item opens its External Tools page; this fork lists only DefectDojo-maintained
            # tools there (Pro's binaries are not distributed), so the item carries the page's own name.
            NavItem("import.external_tools", _("External Tools"), "fa-file-arrow-up", ("pro_external_tools",),
                    keywords=("universal importer", "cli", "ci/cd", "github action", "mcp", "api")),
            # The list view's own check (dojo.pro.ingest.constants.VIEW_PERMISSION)
            NavItem("import.universal_parser", _("Universal Parser"), "fa-globe", ("pro_universal_parsers",),
                    visible=lambda ctx: ctx.config("pro_ingest.view_universalparser"),
                    active_for=("pro_universal_parser_new", "pro_universal_parser", "pro_universal_parser_import"),
                    keywords=("csv", "json", "xml", "custom parser")),
        )),
    ))


def _act() -> NavSection:
    psirt_locked = (
        NavItem("psirt.sources", _("Sources & Inventory"), "fa-rss", locked=True, children=(
            NavItem("psirt.sources.sbom", _("Import SBOM"), "fa-file-import", locked=True),
            NavItem("psirt.sources.feeds", _("Advisory Feeds"), "fa-rss", locked=True),
            NavItem("psirt.sources.components", _("Components"), "fa-cubes", locked=True),
            NavItem("psirt.sources.feed_rules", _("Feed Rules"), "fa-filter", locked=True),
            NavItem("psirt.sources.matching_rules", _("Matching Rules"), "fa-filter-circle-dollar", locked=True),
        )),
        NavItem("psirt.triage", _("Triage"), "fa-shield-halved", locked=True, children=(
            NavItem("psirt.triage.feed_findings", _("Feed Findings"), "fa-shield-halved", locked=True),
            NavItem("psirt.triage.cases", _("Cases"), "fa-folder-open", locked=True),
            NavItem("psirt.triage.advisories", _("Advisories"), "fa-file-shield", locked=True),
        )),
        NavItem("psirt.configuration", _("Configuration"), "fa-sliders", locked=True, children=(
            NavItem("psirt.configuration.sla", _("SLA Policies"), "fa-stopwatch", locked=True),
            NavItem("psirt.configuration.settings", _("PSIRT Settings"), "fa-sliders", locked=True),
        )),
    )
    return NavSection("act", _("Act"), (
        NavItem("triage", _("Triage Engine"), "fa-diagram-project", tag=TAG_BETA, keywords=("rules",), children=(
            NavItem("triage.rules", _("Rules"), "fa-list", ("pro_rules",),
                    active_for=("pro_rule", "pro_rule_add", "pro_rule_history", "pro_rule_settings"),
                    visible=lambda ctx: ctx.config("pro_rules.view_rule")),
            NavItem("triage.runs", _("Runs"), "fa-list-check", ("pro_rule_runs",),
                    visible=lambda ctx: ctx.config("pro_rules.view_rule")),
            NavItem("triage.deliveries", _("Deliveries"), "fa-paper-plane", ("pro_rule_deliveries",),
                    visible=lambda ctx: ctx.config("pro_rules.view_rule")),
            NavItem("triage.webhook_receivers", _("Webhook Receivers"), "fa-tower-broadcast", ("pro_webhook_receivers",),
                    active_for=("pro_webhook_receiver", "pro_webhook_receiver_add"),
                    visible=lambda ctx: ctx.config("pro_rules.view_rule")),
            # The export is scoped to the viewer's findings, so any signed-in user may use it.
            NavItem("triage.openvex", _("Export OpenVEX"), "fa-file-export", ("pro_openvex_export",), keywords=("vex",)),
        )),
        NavItem("vulnerability_explorer", _("Vulnerability Explorer"), "fa-bug", ("pro_vulnerability_explorer",),
                active_for=("pro_vulnerability_detail",), keywords=("cve", "vulnerabilities")),
        NavItem("root_causes", _("Root Causes"), "fa-share-nodes", ("pro_root_causes",)),
        NavItem("remediation", _("Remediation Center"), "fa-screwdriver-wrench", tag=TAG_BETA, children=(
            NavItem("remediation.overview", _("Overview"), "fa-chart-simple", ("pro_remediation_overview",)),
            NavItem("remediation.actions", _("Action Queue"), "fa-list-check", ("pro_remediation_actions",),
                    active_for=("pro_remediation_action",)),
            NavItem("remediation.campaigns", _("Campaigns"), "fa-flag", ("pro_remediation_campaigns",),
                    active_for=("pro_remediation_campaign",)),
        )),
        # The list is scoped to the viewer's risk acceptances, so every signed-in user may open it.
        NavItem("risk_acceptances", _("Risk Acceptances"), "fa-circle-check", ("pro_risk_acceptances",),
                active_for=("view_risk_acceptance",)),
        # Analyses are instance-wide records every signed-in user may read; the evidence is scoped to the viewer's
        # assets. Both are a 404 while PCI DSS is off.
        NavItem("targeted_risk_analyses", _("Targeted Risk Analyses"), "fa-scale-balanced",
                ("pro_targeted_risk_analyses",),
                active_for=("pro_targeted_risk_analysis", "pro_targeted_risk_analysis_add",
                            "pro_targeted_risk_analysis_edit"), visible=_pci_dss,
                keywords=("pci", "pci dss", "tra", "12.3.1", "risk analysis")),
        NavItem("pci_scan_evidence", _("PCI Scan Evidence"), "fa-shield-halved", ("pro_pci_scan_evidence",),
                active_for=("pro_pci_asv_scan_add", "pro_pci_asv_scan_edit"), visible=_pci_dss,
                keywords=("pci", "pci dss", "asv", "quarterly scans", "11.3")),
        # Reports are scoped to the viewer's assets; the pages are a 404 while regulatory profiles are off.
        NavItem("cra_reports", _("CRA Article 14 Reports"), "fa-file-shield", ("pro_cra_reports",),
                active_for=("pro_cra_report", "pro_cra_report_add", "pro_cra_report_edit"), visible=_regulatory_profiles,
                keywords=("cra", "cyber resilience act", "article 14", "enisa", "csirt", "early warning")),
        # Evidence and packs are scoped to the viewer's assets; the pages are a 404 while the switch is not in effect.
        NavItem("eu_evidence_packs", _("EU Evidence Packs"), "fa-box-archive", ("pro_eu_evidence",),
                active_for=("pro_eu_evidence_asset", "pro_eu_evidence_override", "pro_eu_evidence_pack"),
                visible=_eu_evidence_packs,
                keywords=("cra", "dora", "evidence pack", "assessor", "eu", "cyber resilience act")),
        # Every asset the viewer may view; the pages are a 404 while the switch is not in effect.
        NavItem("certification_catalogs", _("Certification Catalogs"), "fa-list-check", ("pro_cert_catalogs",),
                active_for=("pro_cert_shared_evidence", "pro_cert_catalog_asset", "pro_cert_override",
                            "pro_cert_pack"),
                visible=_certification_catalogs,
                keywords=("iso 27001", "annex a", "soc 2", "nis2", "shared evidence", "assessor", "auditor")),
        # The viewer's cyber devices; the pages are a 404 while the switch is not in effect.
        NavItem("fda_cyber_device_pack", _("FDA Cyber Device Pack"), "fa-heart-pulse", ("pro_fda_devices",),
                active_for=("pro_fda_asset", "pro_fda_inventory", "pro_fda_override", "pro_fda_pack"),
                visible=_fda_cyber_device_pack,
                keywords=("fda", "524b", "cyber device", "medical device", "sbom", "cyclonedx", "premarket")),
        # The viewer's tracked assets; the pages are a 404 while the switch is off.
        NavItem("federal_compliance", _("Federal Compliance"), "fa-flag-usa", ("pro_fedramp_assets",),
                active_for=("pro_fedramp_items", "pro_fedramp_item", "pro_fedramp_profile", "pro_fedramp_snapshots",
                            "pro_fedramp_snapshot", "pro_cmmc_asset", "pro_cmmc_override", "pro_cmmc_pack",
                            "pro_fedramp_coverage"),
                visible=_federal_compliance,
                keywords=("fedramp", "poa&m", "poam", "conmon", "continuous monitoring", "oscal", "ato", "cmmc",
                          "800-171", "800-53", "sprs", "nist")),
        NavItem("psirt", _("PSIRT"), "fa-shield-virus", locked=True, children=psirt_locked),
    ))


def _explore() -> NavSection:
    return NavSection("explore", _("Explore"), (
        # Pro's group (dojo/pro/attack_surface): Locations, URLs, Dependencies, Source Code, Cloud Resources, Images
        # (container images, Pro's containerImages flag), Domains, IP Addresses and Certificates (Asset Discovery's
        # assetDiscovery) and Components; AI Inventory sits in AGENT SHIELD, as in Pro with agentShield on (7.3). The
        # flagged pages are available here, not locked (owner decision). The OSS endpoint pages stay reachable by their
        # URLs.
        NavItem("attack_surface", _("Attack Surface"), "fa-sitemap", children=(
            NavItem("attack_surface.locations", _("Locations"), "fa-location-dot", ("pro_locations",),
                    active_for=("pro_location",), visible=_locations, keywords=("endpoints", "hosts")),
            NavItem("attack_surface.urls", _("URLs"), "fa-link", ("pro_urls",), active_for=("pro_url_new", "pro_url_edit"),
                    visible=_locations, keywords=("endpoints",)),
            NavItem("attack_surface.dependencies", _("Dependencies"), "fa-cubes", ("pro_dependencies",),
                    active_for=("pro_dependency_new", "pro_dependency_edit"), visible=_locations,
                    keywords=("packages", "purl", "sbom", "supplier")),
            NavItem("attack_surface.source_code", _("Source Code"), "fa-code", ("pro_code_locations",),
                    visible=_locations, keywords=("file path", "code locations")),
            NavItem("attack_surface.cloud_resources", _("Cloud Resources"), "fa-cloud", ("pro_cloud_resources",),
                    visible=_locations, keywords=("cloud", "gcp", "google cloud", "projects", "cspm")),
            NavItem("attack_surface.container_images", _("Images"), "fa-layer-group",
                    ("pro_container_images",), active_for=("pro_container_image",), visible=_locations,
                    keywords=("container images", "docker", "oci", "registry", "trivy", "grype")),
            NavItem("attack_surface.domains", _("Domains"), "fa-globe", ("pro_domains",), visible=_locations,
                    keywords=("dns", "hosts", "subdomains", "asset discovery", "easm")),
            NavItem("attack_surface.ip_addresses", _("IP Addresses"), "fa-network-wired", ("pro_ip_addresses",),
                    visible=_locations, keywords=("ips", "hosts", "network", "asset discovery", "easm")),
            NavItem("attack_surface.certificates", _("Certificates"), "fa-certificate", ("pro_certificates",),
                    visible=_locations, keywords=("tls", "ssl", "x509", "expiry", "asset discovery", "easm")),
            # Pro's Asset Discovery (deviceDiscovery, ConnectorView): EDR-seen devices; Pro's empty state until an EDR
            # connector exists (P8 8.6, Q10). The view's checks: Locations on and the connector view permission.
            NavItem("attack_surface.asset_discovery", _("Asset Discovery"), "fa-laptop", ("pro_unmanaged_devices",),
                    tag=TAG_NEW, visible=_connector_viewer_locations,
                    keywords=("unmanaged devices", "rogue devices", "discovered devices", "no agent", "edr coverage",
                              "shadow it")),
            NavItem("attack_surface.components", _("Components"), "fa-table-cells-large", ("pro_components",),
                    active_for=("components",), dom_id="product_component_view"),
            NavItem("attack_surface.migrate", _("Migrate Endpoints"), "fa-right-left", ("endpoint_migrate",), visible=_superuser),
        )),
        NavItem("organizations", _labels("ORG_PLURAL_LABEL"), "fa-bag-shopping", ("product_type",)),
        NavItem("assets", _labels("ASSET_PLURAL_LABEL"), "fa-boxes-stacked", children=(
            NavItem("assets.hierarchy", _("Hierarchy"), "fa-diagram-project", ("pro_asset_hierarchy",),
                    keywords=("parent", "children", "tree")),
            NavItem("assets.change_plans", _("Change Plans"), "fa-list-check", ("pro_hierarchy_plans",),
                    active_for=("pro_hierarchy_plan",), keywords=("hierarchy", "dry run", "csv")),
            NavItem("assets.all", _("All"), "fa-list", ("product",)),
            NavItem("assets.needs_attention", _("Needs Attention"), "fa-clipboard-check", ("pro_assets_needs_attention",)),
        )),
        NavItem("engagements", _("Engagements"), "fa-inbox", children=(
            NavItem("engagements.active", _("Active"), "fa-circle-dot", ("active_engagements",)),
            NavItem("engagements.all", _("All"), "fa-list", ("all_engagements",)),
            NavItem("engagements.by_asset", _labels("ASSET_ENGAGEMENTS_BY_LABEL"), "fa-boxes-stacked", ("engagements_all",)),
        )),
        # The list is scoped to the viewer's tests, so every signed-in user may open it.
        NavItem("tests", _("Tests"), "fa-vial-virus", ("pro_tests",)),
        NavItem("findings", _("Findings"), "fa-flag", children=(
            NavItem("findings.active", _("Active"), "fa-circle-dot", ("open_findings",), keywords=("open",)),
            NavItem("findings.mitigated", _("Mitigated"), "fa-circle-xmark", ("closed_findings",), keywords=("closed",)),
            NavItem("findings.all", _("All"), "fa-list", ("all_findings",)),
            NavItem("findings.groups", _("Groups"), "fa-object-group", ("open_finding_groups",),
                    active_for=("all_finding_groups", "closed_finding_groups")),
            NavItem("findings.risk_accepted", _("Risk Accepted"), "fa-list-check", ("accepted_findings",)),
            NavItem("findings.templates", _("Templates"), "fa-layer-group", ("templates",)),
        )),
        NavItem("surveys", _("Surveys"), "fa-square-poll-horizontal", visible=_setting("enable_questionnaires"),
                keywords=("questionnaires",), children=(
                    NavItem("surveys.surveys", _("Surveys"), "fa-list", ("questionnaire",)),
                    NavItem("surveys.questions", _("Questions"), "fa-circle-question", ("questions",)),
                )),
        # Archives the viewer may restore; every signed-in user may open it (P3 3.7).
        NavItem("archived", _("Archived"), "fa-box-archive", ("pro_archived",), keywords=("archive", "unarchive", "restore")),
    ))


def _settings() -> NavSection:
    return NavSection("settings", _("Settings"), (
        NavItem("all_settings", _("All Settings"), "fa-grip", ("pro_settings_all",)),
        NavItem("system", _("System"), "fa-gears", children=(
            NavItem("system.settings", _("System Settings"), "fa-gear", ("system_settings",), visible=_superuser,
                    description=_("Instance-wide defaults for deduplication, SLAs, integrations, and passwords.")),
            NavItem("system.appearance", _("Appearance"), "fa-palette", ("pro_settings_appearance",), tag=TAG_NEW,
                    keywords=("theme", "dark mode", "light mode", "colors", "colours", "legibility"),
                    description=_("Theme colors for severity, risk, grade, CVSS, and the primary accent.")),
            # Every signed-in user may open their own Access page (P4 4.4)
            NavItem("system.my_access", _("My Access"), "fa-key", ("pro_my_access",),
                    keywords=("my permissions", "effective access"),
                    description=_("The Organizations, Assets and permissions your account can reach, and why.")),
            NavItem("system.asset_identity", _("Asset Identity"), "fa-fingerprint", ("pro_asset_identity_settings",),
                    visible=_superuser,
                    keywords=("identity", "aliases", "renames", "moves", "tolerance"),
                    description=_("Asset Identity instance settings, including Imports Follow Renames and Moves.")),
            NavItem("system.announcement", _("Announcement Banner"), "fa-bullhorn", ("configure_announcement",),
                    description=_("The message shown across the top of the app to everyone signed in.")),
            NavItem("system.login_banner", _("Login Banner"), "fa-sign-hanging", ("configure_banner",),
                    description=_("The notice shown on the sign-in page before anyone authenticates.")),
            NavItem("system.email", _("Email"), "fa-envelope", ("pro_settings_email",), visible=_superuser,
                    keywords=("smtp", "mail server"),
                    description=_("The SMTP server DefectDojo sends notifications and reports through.")),
        )),
        NavItem("ui_defaults", _("UI Defaults"), "fa-table-cells", children=(
            NavItem("ui_defaults.forms", _("Form Configuration"), "fa-list-check", ("pro_form_configuration",),
                    visible=_superuser, keywords=("forms", "required fields", "optional fields", "field order"),
                    description=_("Choose which fields the create and edit forms show, require extra fields, and "
                                  "expand Optional Fields by default.")),
            # Every signed-in user may open it: personal presets are anyone's, shared ones are read-only (P5 5.3)
            NavItem("ui_defaults.sidebar_presets", _("Sidebar Presets"), "fa-table-list", ("pro_sidebar_presets",),
                    active_for=("pro_sidebar_preset",), keywords=("hide", "sidebar", "navigation", "preset"),
                    description=_("Named sets of hidden sidebar entries, shared with everyone or kept to yourself.")),
            # Every signed-in user may open it: My Defaults is anyone's; the instance tabs are superuser only (P5 5.1)
            NavItem("ui_defaults.defaults", _("Defaults"), "fa-object-group", ("pro_layout_defaults",),
                    active_for=("pro_default_profile", "pro_default_profile_create"),
                    keywords=("layout defaults", "landing page", "default profiles", "restrict customization"),
                    description=_("Instance-wide defaults for dashboards, page layouts, and table views, and the "
                                  "switch that restricts customization to them.")),
        )),
        NavItem("users_permissions", _("Users & Permissions"), "fa-users", dom_id="id_user_menu", children=(
            NavItem("users_permissions.users", _("Users"), "fa-user", ("users",),
                    description=_("People with an account, their status, and what each can reach.")),
            # The view's own check (dojo.pro.identity.access.can_audit): superusers and anyone who may view users (P4 4.4)
            NavItem("users_permissions.permission_audit", _("Permission Audit"), "fa-user-shield",
                    ("pro_permission_audit",), visible=lambda ctx: ctx.config("auth.view_user"),
                    active_for=("pro_user_access",),
                    keywords=("access administration", "effective access", "who can see", "access review"),
                    description=_("What each user can reach and why, from their memberships and permissions.")),
            # Every service user page is superuser-only (P4 4.1)
            NavItem("users_permissions.service_users", _("Service Users"), "fa-robot", ("pro_service_users",),
                    visible=_superuser,
                    active_for=("pro_service_user_add", "pro_service_user", "pro_service_user_edit",
                                "pro_service_user_regenerate"),
                    keywords=("api token", "service account", "automation", "ci/cd", "pipeline", "bot"),
                    description=_("API-only users for pipelines and scanners, each with one token shown once.")),
            # RBAC mode only (R3b): a 404 while DD_PRO_RBAC_ENABLED is unset. Lists the groups the viewer may see.
            NavItem("users_permissions.groups", _("Groups"), "fa-users", ("pro_groups",), visible=_rbac_mode,
                    active_for=("pro_group", "pro_group_history"),
                    keywords=("rbac", "user groups", "teams", "members", "group roles"),
                    description=_("Groups of users, and the roles they hold on organizations and assets.")),
            # Superusers only (R5a); while DD_PRO_RBAC_ENABLED is unset the page says it is unavailable (it needs groups)
            NavItem("users_permissions.unowned_content", _("Unowned Content"), "fa-box-open", ("pro_unowned_content",),
                    visible=_superuser,
                    keywords=("group ownership", "orphaned", "transfer ownership", "deleted owner", "unowned"),
                    description=_("Rules, report templates and schedules whose owner is gone, to transfer to a group "
                                  "or the instance.")),
            # RBAC mode only (R2): the page is a 404 while DD_PRO_RBAC_ENABLED is unset. Anyone signed in may read it.
            NavItem("users_permissions.roles", _("Roles"), "fa-user-tag", ("pro_roles",), visible=_rbac_mode,
                    active_for=("pro_role_users",),
                    keywords=("rbac", "permissions", "custom roles", "owner", "maintainer", "writer", "reader"),
                    description=_("The built-in and custom roles, and the permissions each one grants.")),
        )),
        NavItem("finding_workflow", _("Finding Workflow"), "fa-diagram-project", children=(
            # The page checks the view permission (Pro's Dedupe Pool View); every change is superuser-only.
            NavItem("finding_workflow.dedupe_pools", _("Dedupe Pools"), "fa-object-group", ("pro_dedupe_pools",),
                    visible=lambda ctx: ctx.config("pro_workflow.view_dedupepool"),
                    active_for=("pro_dedupe_pool", "pro_dedupe_pool_members_preview", "pro_dedupe_pool_apply_preview",
                                "pro_dedupe_pool_reset_preview"),
                    keywords=("deduplication", "dedupe", "duplicates", "pools"),
                    description=_("Which assets share deduplication scope, and where their originals collect.")),
            # The page checks the view permission; every change is superuser-only.
            NavItem("finding_workflow.matching_configuration", _("Matching Configuration"), "fa-sliders",
                    ("pro_matching_configuration",),
                    visible=lambda ctx: ctx.config("pro_workflow.view_matchingoverride"),
                    active_for=("pro_matching_tool", "pro_matching_review", "pro_matching_save"),
                    keywords=("deduplication", "hash", "hash code", "matching", "algorithm"),
                    description=_("How each tool's findings are matched for deduplication, per matching kind.")),
            NavItem("finding_workflow.enrichment", _("Finding Enrichment"), "fa-lightbulb", ("pro_finding_enrichment",),
                    visible=_superuser, keywords=("epss", "kev"),
                    description=_("EPSS, KEV, and vulnerability-alias feeds that enrich imported findings.")),
            NavItem("finding_workflow.sla", _("Service Level Agreements"), "fa-handshake", ("pro_sla_list", "sla_config"),
                    visible=_all(_setting("enable_finding_sla"), lambda ctx: ctx.config("dojo.view_sla_configuration")),
                    active_for=("pro_sla_add", "pro_sla_edit", "pro_sla_delete", "pro_sla_mapping_add",
                                "pro_sla_mapping_edit", "pro_sla_mapping_delete", "sla_config", "new_sla_config",
                                "edit_sla_config"),
                    keywords=("sla", "risk-based sla", "criticality"),
                    description=_("Remediation deadlines by severity or risk, assignable per asset.")),
            # Every page is superuser-only (dojo.pro.compliance.ui.preset_views; Q18: no feature flag).
            NavItem("finding_workflow.framework_presets", _("Framework Presets"), "fa-list-check", ("pro_framework_presets",),
                    visible=_superuser, tag=TAG_BETA,
                    active_for=("pro_framework_preset_preview", "pro_framework_preset_apply",
                                "pro_framework_preset_application", "pro_framework_preset_revert"),
                    keywords=("cyber essentials", "essential eight", "ncsc", "asd", "framework", "preset"),
                    description=_("SLA deadlines and scan cadence set from a published scheme's timeframes.")),
            NavItem("finding_workflow.remediation", _("Remediation Center"), "fa-screwdriver-wrench", ("pro_remediation_settings",),
                    tag=TAG_BETA, visible=_admin,
                    description=_("The SLA windows the Remediation Center pills use and when due-date alerts go out.")),
            NavItem("finding_workflow.prioritization", _("Prioritization Engines"), "fa-calculator", ("pro_prioritization_engines",),
                    visible=lambda ctx: ctx.config("pro_prioritization.view_prioritizationengine"), active_for=("pro_prioritization_engine", "pro_prioritization_engine_add", "pro_prioritization_engine_edit"),
                    keywords=("risk", "priority"),
                    description=_("The scoring that decides which findings rise to the top.")),
            # Any signed-in user reads policies; add, edit and delete check the configuration permission themselves.
            NavItem("finding_workflow.mitigation", _("Mitigation Policies"), "fa-shield-halved", ("pro_mitigation_policies",),
                    active_for=("pro_mitigation_policy", "pro_mitigation_policy_add", "pro_mitigation_policy_edit",
                                "pro_mitigation_policy_delete"),
                    keywords=("mitigation", "remediation guidance"),
                    description=_("What counts as mitigated, and the policy applied by default.")),
        )),
        NavItem("configuration", _("Configuration"), "fa-wrench", dom_id="menu_configuration", children=(
            # The page and every definition write check the configuration permission (Pro's CustomFieldManage).
            NavItem("configuration.custom_fields", _("Custom Fields"), "fa-list-ul", ("pro_custom_fields",),
                    visible=lambda ctx: ctx.config("pro_custom_fields.change_customfielddefinition"),
                    keywords=("custom fields", "typed fields", "metadata"),
                    description=_("Define typed custom fields per entity and manage their options.")),
            NavItem("configuration.environments", _("Environments"), "fa-database", ("dev_env",),
                    description=_("The deployment environments engagements and tests are tagged with.")),
            # Upstream's editable lookup tables (dojo/product_attributes): the lists need only a sign-in, and add/edit
            # check the configuration permission themselves.
            NavItem("configuration.platforms", _("Platforms"), "fa-layer-group", ("product_platforms",),
                    active_for=("add_product_platform", "edit_product_platform"),
                    description=_("The platform options assets can be tagged with.")),
            NavItem("configuration.lifecycles", _("Lifecycles"), "fa-recycle", ("product_lifecycles",),
                    active_for=("add_product_lifecycle", "edit_product_lifecycle"),
                    description=_("The lifecycle stages assets can be tagged with.")),
            NavItem("configuration.origins", _("Origins"), "fa-code-branch", ("product_origins",),
                    active_for=("add_product_origin", "edit_product_origin"),
                    description=_("The origin options assets can be tagged with.")),
            NavItem("configuration.regulations", _("Regulations"), "fa-gavel", ("regulations",),
                    description=_("Regulatory regimes assets can be marked as subject to.")),
            NavItem("configuration.regulatory_profiles", _("Regulatory Profiles"), "fa-file-shield",
                    ("pro_regulatory_settings",), visible=_superuser,
                    keywords=("cra", "cyber resilience act", "dora", "critical or important function", "compliance"),
                    description=_("Turn on per-asset CRA and DORA facts: product class, critical function, support "
                                  "period and disclosure contacts.")),
            NavItem("configuration.supply_chain", _("Supply Chain Security"), "fa-box-open",
                    ("pro_supply_chain_settings",), visible=_superuser_locations,
                    keywords=("ossf", "malicious packages", "malware", "osv", "supply chain"),
                    description=_("Sync the OSSF malicious-packages feed nightly and raise Critical Findings for the "
                                  "components it names.")),
            # Any signed-in user reads the policies while Locations is on (the switch does not gate them, so policies can
            # be prepared before the sync is turned on); changes check the scope.
            NavItem("configuration.license_policies", _("License Policies"), "fa-scale-unbalanced",
                    ("pro_supply_chain_license_policies",),
                    active_for=("pro_supply_chain_license_policy_add", "pro_supply_chain_license_policy_edit"),
                    visible=_locations, keywords=("spdx", "licenses", "supply chain", "allow warn block"),
                    description=_("Denied, review and allowed licenses for the supply chain evaluate API.")),
            NavItem("configuration.note_types", _("Note Types"), "fa-note-sticky", ("note_type",),
                    description=_("The kinds of note people can add, and which are mandatory.")),
            NavItem("configuration.test_types", _("Test Types"), "fa-flask-vial", ("test_type",),
                    description=_("The test categories imports and engagements are recorded against.")),
            NavItem("configuration.cicd", _("CI/CD Infrastructure"), "fa-server", ("cicd_infrastructure",),
                    visible=lambda ctx: ctx.config("dojo.view_cicdinfrastructure"),
                    description=_("The build systems findings can be traced back to.")),
            NavItem("configuration.insights_estimates", _("Program Insights Estimates"), "fa-sliders", ("pro_insights_estimates",),
                    visible=lambda ctx: ctx.config("pro_insights.change_insightssettings"),
                    keywords=("hours saved", "cost savings", "noise"),
                    description=_("Analyst minutes and cost saved per suppressed finding, used by Program Insights.")),
            NavItem("configuration.jira", _("Jira"), "fa-brands fa-jira", ("jira",),
                    visible=_all(_setting("enable_jira"), lambda ctx: ctx.config("dojo.view_jira_instance")),
                    description=_("Jira instances that findings and engagements are pushed to.")),
            NavItem("configuration.github", _("GitHub"), "fa-brands fa-github", ("github",),
                    visible=_setting("enable_github"),
                    description=_("GitHub instances that findings are pushed to as issues.")),
            NavItem("configuration.tool_types", _("Tool Types"), "fa-hammer", ("tool_type",), deprecation="tool_type",
                    description=_("Categories for the legacy tool configurations.")),
            NavItem("configuration.tool_configurations", _("Tool Configurations"), "fa-screwdriver-wrench", ("tool_config",),
                    deprecation="tool_configuration",
                    description=_("Credentials for the legacy tool integrations.")),
        )),
        NavItem("notifications", _("Notifications"), "fa-bell", children=(
            NavItem("notifications.personal", _("Personal Notifications"), "fa-user", ("notifications",),
                    active_for=("personal_notifications",),
                    description=_("Which events send a notification, and over which channel.")),
            NavItem("notifications.system", _("System Notifications"), "fa-calendar-check", ("system_notifications",),
                    visible=_superuser, description=_("Instance-wide defaults for events not tied to one user.")),
            NavItem("notifications.template", _("Notification Template"), "fa-clone", ("template_notifications",),
                    visible=_superuser, description=_("The settings every newly created user starts with.")),
            NavItem("notifications.webhooks", _("Notification Webhooks"), "fa-tower-broadcast", ("notification_webhooks",),
                    visible=_all(_setting("enable_webhooks_notifications"), _superuser),
                    description=_("Endpoints that receive notification events as webhooks.")),
        )),
        NavItem("operations", _("Operations"), "fa-gauge-high", children=(
            NavItem("operations.audit_logs", _("Audit Logs"), "fa-clipboard-check", ("pro_audit_log",), visible=_admin,
                    description=_("Who changed what, and when.")),
            NavItem("operations.usage_logs", _("Usage Logs"), "fa-chart-line", ("pro_usage_log",), visible=_admin,
                    description=_("Usage recorded on this instance.")),
            NavItem("operations.scan_cadence", _("Scan Cadence"), "fa-calendar-check", ("pro_scan_cadence",),
                    active_for=("pro_scan_cadence_policy_add", "pro_scan_cadence_policy_edit"),
                    keywords=("attestation", "overdue scans"),
                    description=_("Scan cadence policies, asset status and dated attestations.")),
            NavItem("operations.ingestion_health", _("Ingestion Health"), "fa-heart-pulse", ("pro_ingestion_health",),
                    visible=_admin,
                    active_for=("pro_ingestion_anomalies", "pro_ingestion_acknowledge", "pro_ingestion_thresholds",
                                "pro_ingestion_settings"),
                    keywords=("zero findings", "anomalies", "stale imports"),
                    description=_("Connectors, scheduled rules and API imports that look healthy but are not.")),
            NavItem("operations.celery", _("Celery Status"), "fa-heart-pulse", ("celery_status",), visible=_superuser,
                    keywords=("workers", "queue"),
                    description=_("Whether the background workers are reachable and processing tasks.")),
        )),
        NavItem("license_support", _("License & Support"), "fa-headset", children=(
            NavItem("license_support.support", _("Support"), "fa-life-ring", ("support",), keywords=("upgrade",),
                    description=_("Community and commercial support options for DefectDojo.")),
        )),
    ))


def registry() -> tuple[NavSection, ...]:
    """The full tree, before permission filtering. Built per call: labels are lazy and cheap."""
    return (_overview(), _sensei(), _agent_shield_section(), _connect(), _act(), _explore(), _settings())


SECTION_KEYS = ("overview", "sensei", "agent_shield", "connect", "act", "explore", "settings")

# Items moved to another place keep working under their old keys wherever a key was stored (a sidebar preset's hidden
# and known keys, a landing page): each read maps the old key to the new one through current_key. Nothing stored is
# rewritten; the next save stores the new key. Pins are stored by URL, and a move keeps the URL.
MOVED_KEYS = {
    "attack_surface.ai_inventory": "agent_shield.ai_inventory",  # P7 7.3
    "attack_surface.prompt_activity": "agent_shield.prompt_activity",  # P7 7.3
    "configuration.ai_guardrails": "agent_shield.ai_guardrails",  # P7 7.3
}


def current_key(key):
    """The registry key a stored ``key`` now names: its new key when the item moved, else ``key`` itself."""
    return MOVED_KEYS.get(key, key) if isinstance(key, str) else key


# A sidebar preset names a section as "section:<key>" (section and item keys overlap, e.g. "sensei").
SECTION_KEY_PREFIX = "section:"

# Entries a sidebar preset never hides, as in Pro (Home, All Settings, Sidebar Presets): the way back stays visible.
ALWAYS_SHOWN_KEYS = frozenset({"home", "all_settings", "ui_defaults.sidebar_presets"})


@cache
def preset_keys() -> frozenset[str]:
    """Every key a sidebar preset may hide: each section (prefixed) and each item, group or locked feature."""
    def walk(items):
        for item in items:
            yield item.key
            yield from walk(item.children)

    keys = set()
    for section in registry():
        keys.add(SECTION_KEY_PREFIX + section.key)
        keys.update(walk(section.items))
    return frozenset(keys - ALWAYS_SHOWN_KEYS)
