"""Constants shared by the shell's registry, preference store and views."""

# Key under UserContactInfo.user_state_details that holds the shell preferences.
PREFS_KEY = "shell"

# The Pinned block folds like a section; its key is stored in collapsed_sections next to theirs (as in Pro).
PINNED_SECTION_KEY = "pinned"

THEME_SYSTEM = "system"
THEME_LIGHT = "light"
THEME_DARK = "dark"
THEMES = (THEME_SYSTEM, THEME_LIGHT, THEME_DARK)

MAX_PINS = 30
MAX_PIN_QUERY_KEYS = 10
MAX_PIN_VALUE_LENGTH = 200
MAX_PIN_PATH_LENGTH = 512

# Sidebar presets (P5 5.3)
MAX_PERSONAL_PRESETS = 25  # per user
MAX_SHARED_PRESETS = 50
MAX_PRESET_NAME_LENGTH = 100
MAX_PRESET_DESCRIPTION_LENGTH = 500

# Lifecycle tags a nav item may carry (rendered as dd-tag--<tag>).
TAG_NEW = "new"
TAG_BETA = "beta"
TAG_LOCKED = "locked"
TAG_LEGACY = "legacy"
TAG_DEPRECATED = "deprecated"
TAGS = (TAG_NEW, TAG_BETA, TAG_LOCKED, TAG_LEGACY, TAG_DEPRECATED)

# Quick search (command palette, Search mode).
# "location" is searched only while the Locations feature is on (queries.search_types).
SEARCH_TYPES = ("finding", "asset", "organization", "engagement", "test", "location")
SEARCH_MIN_QUERY = 2
SEARCH_MAX_QUERY = 200
SEARCH_DEFAULT_LIMIT = 12
SEARCH_MAX_LIMIT = 50
SEARCH_DEFAULT_PER_TYPE = 4
SEARCH_MAX_PER_TYPE = 20
SEARCH_RATE_PER_MINUTE = 120

# Appearance instance colours (P5 5.6): the dojo.caching key of the saved singleton, and the largest change body.
INSTANCE_THEME_CACHE_KEY = "pro_shell.instance_theme"
MAX_APPEARANCE_BODY = 4 * 1024

# Instance Defaults and Default Profiles (P5 5.1), Default Landing Page (P5 5.2)
UI_DEFAULTS_CACHE_KEY = "pro_shell.ui_defaults"
MAX_DEFAULT_PROFILES = 50
MAX_PROFILE_USERS = 200
MAX_PROFILE_NAME_LENGTH = 100
MAX_PROFILE_DESCRIPTION_LENGTH = 500
MAX_LANDING_KEY_LENGTH = 100
MAX_DEFAULTS_BODY = 32 * 1024
CUSTOMIZATION_INHERIT = "inherit"
CUSTOMIZATION_ALLOWED = "allowed"
CUSTOMIZATION_RESTRICTED = "restricted"
CUSTOMIZATION_CHOICES = (CUSTOMIZATION_INHERIT, CUSTOMIZATION_ALLOWED, CUSTOMIZATION_RESTRICTED)
# Seconds after sign-in during which the first visit to Home sends the user to their landing page.
LANDING_AFTER_LOGIN_SECONDS = 120
LANDING_SESSION_KEY = "pro_landing_after_login"

# Form Configuration (P5 5.4)
FORM_CONFIG_CACHE_KEY = "pro_shell.form_configurations"
MAX_FORM_CONFIG_BODY = 32 * 1024
MAX_FORM_LABEL_LENGTH = 100
MAX_FORM_HELP_LENGTH = 300
MAX_FORM_DEFAULT_LENGTH = 1000

# Saved table views (P5 5.5). TABLES is the registry of tables that offer saved views: what a view of each may
# store. ``columns`` are the table's column keys (``data-col``) in their built-in order; ``sorts`` the values
# ``o=`` takes (each also with a leading "-"); ``params`` every other query parameter the page reads, with the
# kind of value it takes. A kind is a tuple of allowed values or one of: "text" (at most
# MAX_TABLE_VIEW_VALUE_LENGTH characters), "int", "number", "date", "bool", "op" (a number or date match mode),
# "mode" (include / exclude), or an object kind that names something the viewer may not be allowed to see:
# "product", "product_type", "user", "test_type", "environment", "connector" (ids), and the text filters that
# match object names: "engagement_name", "test_tag", "ra_host", "ra_accepted_by". Object kinds are re-checked
# against each viewer (table_views.py). ``storage`` says where the page's own script keeps columns and density in
# the browser: ("explorer", <data-pro-table>) or ("remediation", <data-rem-table-key>).
TABLE_VIEW_DENSITIES = ("comfortable", "compact")
MAX_TABLE_VIEWS_PER_TABLE = 20  # per owner and table
MAX_SHARED_TABLE_VIEWS_LISTED = 50  # per table, by name
MAX_TABLE_VIEW_NAME_LENGTH = 100
MAX_TABLE_VIEW_QUERY_LENGTH = 2000
MAX_TABLE_VIEW_QUERY_PAIRS = 60
MAX_TABLE_VIEW_VALUE_LENGTH = 200
MAX_TABLE_VIEW_BODY = 8 * 1024
TABLE_VIEW_PARAM = "tv"  # ?tv=<id> applies a saved view; ?tv=default shows the built-in layout
TABLE_VIEW_BUILT_IN = "default"
TABLE_VIEW_SHARE_PERMISSION = "pro_shell.change_tableview"

_PAGE_SIZE = ("10", "25", "50", "100")
_NUMBER_FILTER = ("number", "op")
_DATE_FILTER = ("date", "op")


def _filters(**kinds):
    """Expand ``name=("number", "op")`` into ``{name: "number", name_op: "op"}`` and multi filters into ``_mode``."""
    params = {}
    for name, kind in kinds.items():
        if isinstance(kind, list):  # a multi filter: [value kind]
            params[name], params[f"{name}_mode"] = kind[0], "mode"
        elif kind in {_NUMBER_FILTER, _DATE_FILTER}:
            params[name], params[f"{name}_op"] = kind
        else:
            params[name] = kind
    return params


_REMEDIATION_PARAMS = {
    "search": "text", "view": ("open", "complete", "suppressed", "all"),
    "scope": ("all", "my_teams", "assigned_to_me"), "assigned_to_me": "bool", "my_teams": "bool",
    "source_category": "text", "action_type": "text", "status": "text", "scope_type": "text",
    "max_severity": ("Critical", "High", "Medium", "Low", "Info"), "max_risk": "text", "sla_state": "text",
    "product": "product", "assignee": "user", "unassigned": "bool", "known_exploited": "bool",
    "due_date_after": "date", "page_size": _PAGE_SIZE,
}
_REMEDIATION_COLUMNS = ("due", "sla", "risk", "source", "action", "location", "asset", "findings", "campaign",
                        "assignee", "status", "team", "severity", "risk_score", "priority", "type", "ticket")
_REMEDIATION_SORTS = ("due", "risk", "source", "title", "asset", "findings", "severity", "status", "type")

TABLES = {
    "vulnerability_explorer": {
        "label": "Vulnerability Explorer",
        "storage": ("explorer", "vulnerabilities"),
        "columns": ("vulnerability_id", "type", "severity", "epss_score", "epss_percentile", "known_exploited",
                    "ransomware_used", "kev_date", "findings_total", "include_inactive", "products_impacted",
                    "engagements_impacted", "first_seen", "last_seen"),
        "sorts": ("vulnerability_id", "type", "severity", "epss_score", "epss_percentile", "known_exploited",
                  "kev_date", "findings_total", "findings_active", "products_impacted", "engagements_impacted",
                  "first_seen", "last_seen"),
        "params": {"search": "text", "page_size": _PAGE_SIZE, **_filters(
            type="text", severity=["text"], epss_score=_NUMBER_FILTER, epss_percentile=_NUMBER_FILTER,
            known_exploited="bool", ransomware_used="bool", kev_date=_DATE_FILTER, findings_total=_NUMBER_FILTER,
            include_inactive="bool", products_impacted=_NUMBER_FILTER, engagements_impacted=_NUMBER_FILTER,
            first_seen=_DATE_FILTER, last_seen=_DATE_FILTER)},
    },
    "root_causes": {
        "label": "Root Causes",
        "storage": ("explorer", "root-causes"),
        "columns": ("name", "cause_type", "fixed_version", "cves", "active_member_count", "product", "prod_type",
                    "max_priority", "risk", "muted"),
        "sorts": ("display_name", "cause_type", "fixed_version", "cve_count", "active_member_count", "product_count",
                  "organization_count", "max_priority", "risk_rank"),
        "params": {"search": "text", "include_subsumed": "bool", "page_size": _PAGE_SIZE, **_filters(
            name="text", cause_type=["text"], active_member_count=_NUMBER_FILTER, product=["product"],
            prod_type=["product_type"], max_priority=_NUMBER_FILTER, risk=["text"])},
    },
    "assets_needing_attention": {
        "label": "Needs Attention",
        "storage": ("explorer", "needs-attention"),
        "columns": ("asset", "organization", "reason", "missing", "connector"),
        "sorts": ("name", "organization"),
        "params": {"search": "text", "missing_field": "text", "organization": "product_type",
                   "connector": "connector", "reason": "text", "page_size": _PAGE_SIZE},
    },
    "explorer_tests": {
        "label": "All Tests",
        "storage": ("explorer", "tests"),
        "columns": ("id", "title", "test_type", "engagement", "asset", "environment", "lead", "target_start",
                    "target_end", "active_findings", "tags", "created", "updated"),
        "sorts": ("id", "title", "test_type", "engagement", "asset", "environment", "lead", "target_start",
                  "target_end", "active_findings", "created", "updated"),
        "params": {"search": "text", "page_size": _PAGE_SIZE, **_filters(
            test_type=["test_type"], engagement="engagement_name", asset=["product"], environment=["environment"],
            lead=["user"], target_start=_DATE_FILTER, target_end=_DATE_FILTER, active_findings=_NUMBER_FILTER,
            tags="test_tag")},
    },
    "explorer_risk_acceptances": {
        "label": "All Risk Acceptances",
        "storage": ("explorer", "risk-acceptances"),
        "columns": ("id", "name", "recommendation", "decision", "host", "owner", "accepted_by", "expiration",
                    "accepted_findings", "notes"),
        "sorts": ("id", "name", "recommendation", "decision", "owner", "accepted_by", "expiration",
                  "accepted_findings", "notes"),
        "params": {"search": "text", "page_size": _PAGE_SIZE, "expired": "bool", "expiration_handled": "bool",
                   **_filters(recommendation=["text"], decision=["text"], host="ra_host", owner=["user"],
                              accepted_by="ra_accepted_by", expiration=_DATE_FILTER,
                              accepted_findings=_NUMBER_FILTER, notes=_NUMBER_FILTER)},
    },
    "remediation_actions": {
        "label": "Action Queue",
        "storage": ("remediation", "queue"),
        "columns": _REMEDIATION_COLUMNS,
        "sorts": _REMEDIATION_SORTS,
        "params": _REMEDIATION_PARAMS,
    },
    "remediation_campaign_actions": {
        "label": "Campaign Actions",
        "storage": ("remediation", "campaign"),
        "columns": _REMEDIATION_COLUMNS,
        "sorts": _REMEDIATION_SORTS,
        "params": _REMEDIATION_PARAMS,
    },
}

# Customizable page layouts (P5 5.5 parts 2 and 3). PAGE_LAYOUT_PAGES is the registry of object pages a layout can arrange:
# per page, its ``cards`` in the page's built-in order, keyed by the ``data-pro-card`` attribute the page's template
# puts on each top-level card, with the label and icon the editor shows and the height (in grid rows) a card gets
# when it is added. A layout only reorders, resizes and hides cards the OSS view already rendered and authorized; it
# stores card keys and positions, never data. The pages are Pro's six object pages, in Pro's order.
# PAGE_LAYOUT_PAGES_LATER (object pages Pro offers that are not registered yet) is empty since part 3.
PAGE_LAYOUT_COLUMNS = 12
PAGE_LAYOUT_ROW_PX = 40  # one grid row; a card's height is a minimum, so its content is never cut off
PAGE_LAYOUT_MAX_ROWS = 24  # tallest card, in rows
PAGE_LAYOUT_MAX_Y = 1000
PAGE_LAYOUT_WIDGET_TYPE = "card"
PAGE_LAYOUT_BUILT_IN = "__shipped__"  # the browser's choice of the built-in layout, as Pro stores it
MAX_PAGE_LAYOUTS_PER_PAGE = 20  # per owner and page
MAX_SHARED_PAGE_LAYOUTS_LISTED = 50  # per page, by name
MAX_PAGE_LAYOUT_NAME_LENGTH = 100
MAX_PAGE_LAYOUT_TITLE_LENGTH = 100
MAX_PAGE_LAYOUT_BODY = 32 * 1024

PAGE_LAYOUT_PAGES = {
    "organization": {
        "label": "Organization",
        "cards": {
            "description": {"label": "Description", "icon": "fa-solid fa-align-left", "h": 3},
            "assets": {"label": "Assets", "icon": "fa-solid fa-list-ul", "h": 6},
            "authorized_users": {"label": "Authorized Users", "icon": "fa-solid fa-users", "h": 3},
            "details": {"label": "Organization Details", "icon": "fa-solid fa-circle-info", "h": 3},
        },
    },
    "asset": {
        "label": "Asset",
        "cards": {
            "description": {"label": "Description", "icon": "fa-solid fa-align-left", "h": 3},
            "metrics": {"label": "Metrics", "icon": "fa-solid fa-chart-pie", "h": 3},
            "technologies": {"label": "Technologies", "icon": "fa-solid fa-bolt", "h": 3},
            "regulations": {"label": "Regulations", "icon": "fa-solid fa-gavel", "h": 3},
            "benchmarks": {"label": "Benchmark Progress", "icon": "fa-solid fa-scale-balanced", "h": 3},
            "authorized_users": {"label": "Authorized Users", "icon": "fa-solid fa-users", "h": 3},
            "metadata": {"label": "Metadata", "icon": "fa-solid fa-circle-info", "h": 6},
            "custom_fields": {"label": "Custom Fields", "icon": "fa-solid fa-list-check", "h": 3},
            "exposure": {"label": "Exposure", "icon": "fa-solid fa-satellite-dish", "h": 2},
            "regulatory_profile": {"label": "Regulatory Profile", "icon": "fa-solid fa-file-shield", "h": 3},
            "sla": {"label": "Service Level Agreement", "icon": "fa-solid fa-calendar-check", "h": 5},
            "languages": {"label": "Languages", "icon": "fa-solid fa-language", "h": 5},
            "product_metadata": {"label": "Metadata Fields", "icon": "fa-solid fa-wand-magic-sparkles", "h": 3},
            "contacts": {"label": "Contacts", "icon": "fa-solid fa-users", "h": 3},
            "notifications": {"label": "Notifications", "icon": "fa-solid fa-bell", "h": 5},
        },
    },
    "engagement": {
        "label": "Engagement",
        "cards": {
            "description": {"label": "Description", "icon": "fa-solid fa-align-left", "h": 3},
            "presets": {"label": "Engagement Presets", "icon": "fa-solid fa-sliders", "h": 3},
            "tests": {"label": "Tests", "icon": "fa-solid fa-flask", "h": 5},
            "risk_acceptances": {"label": "Risk Acceptance", "icon": "fa-solid fa-handshake", "h": 3},
            "additional_features": {"label": "Additional Features", "icon": "fa-solid fa-puzzle-piece", "h": 2},
            "details": {"label": "Engagement Details", "icon": "fa-solid fa-circle-info", "h": 8},
            "custom_fields": {"label": "Custom Fields", "icon": "fa-solid fa-list-check", "h": 3},
            "cicd": {"label": "CI/CD Engagement Details", "icon": "fa-solid fa-server", "h": 4},
        },
    },
    "test": {
        "label": "Test",
        "cards": {
            "overview": {"label": "Test Overview", "icon": "fa-solid fa-flask", "h": 4},
            "description": {"label": "Details", "icon": "fa-solid fa-circle-info", "h": 2},
            "import_history": {"label": "Import History", "icon": "fa-solid fa-clock-rotate-left", "h": 2},
            "finding_groups": {"label": "Groups", "icon": "fa-solid fa-layer-group", "h": 2},
            "findings": {"label": "Findings", "icon": "fa-solid fa-bug", "h": 8},
            "files": {"label": "Files", "icon": "fa-solid fa-paperclip", "h": 2},
            "notes": {"label": "Notes", "icon": "fa-solid fa-note-sticky", "h": 4},
        },
    },
    "finding": {
        "label": "Finding",
        "grid_class": "view-finding",  # the OSS wrapper class its description panels are styled under
        "cards": {
            "overview": {"label": "Finding Overview", "icon": "fa-solid fa-bug", "h": 4},
            "risk": {"label": "Risk and Priority", "icon": "fa-solid fa-gauge-high", "h": 6},
            "root_causes": {"label": "Root Causes", "icon": "fa-solid fa-share-nodes", "h": 3},
            "mitigation_policy": {"label": "Mitigation Policy", "icon": "fa-solid fa-scale-balanced", "h": 2},
            "custom_fields": {"label": "Custom Fields", "icon": "fa-solid fa-list-check", "h": 3},
            "vulnerability_ids": {"label": "Additional Vulnerability Ids", "icon": "fa-solid fa-hashtag", "h": 2},
            "cwes": {"label": "Additional CWEs", "icon": "fa-solid fa-hashtag", "h": 2},
            "sast_source": {"label": "Source", "icon": "fa-solid fa-code", "h": 2},
            "sast_sink": {"label": "Sink", "icon": "fa-solid fa-code", "h": 2},
            "location": {"label": "Location and Tracking", "icon": "fa-solid fa-location-dot", "h": 2},
            "injected_parameters": {"label": "Injected Parameters", "icon": "fa-solid fa-syringe", "h": 2},
            "duplicate_cluster": {"label": "Duplicate Cluster", "icon": "fa-solid fa-clone", "h": 2},
            "similar_findings": {"label": "Similar Findings", "icon": "fa-solid fa-clone", "h": 2},
            "import_history": {"label": "Import History", "icon": "fa-solid fa-clock-rotate-left", "h": 2},
            "endpoints": {"label": "Endpoints", "icon": "fa-solid fa-sitemap", "h": 3},
            "description": {"label": "Description", "icon": "fa-solid fa-align-left", "h": 3},
            "files": {"label": "Files", "icon": "fa-solid fa-paperclip", "h": 2},
            "mitigation": {"label": "Mitigation", "icon": "fa-solid fa-shield-halved", "h": 2},
            "request_response": {"label": "Request / Response Pairs", "icon": "fa-solid fa-right-left", "h": 2},
            "impact": {"label": "Impact", "icon": "fa-solid fa-burst", "h": 2},
            "steps_to_reproduce": {"label": "Steps To Reproduce", "icon": "fa-solid fa-list-ol", "h": 2},
            "severity_justification": {"label": "Severity Justification", "icon": "fa-solid fa-gauge-high", "h": 2},
            "references": {"label": "References", "icon": "fa-solid fa-link", "h": 2},
            "sonarqube_history": {"label": "SonarQube Transition History", "icon": "fa-solid fa-clock-rotate-left",
                                  "h": 2},
            "notes": {"label": "Notes", "icon": "fa-solid fa-note-sticky", "h": 4},
        },
    },
    "risk_acceptance": {
        "label": "Risk Acceptance",
        "cards": {
            "expired": {"label": "Expired", "icon": "fa-solid fa-hourglass-end", "h": 1},
            "overview": {"label": "Risk Acceptance", "icon": "fa-solid fa-handshake", "h": 6},
            "decision": {"label": "Decision & Recommendation", "icon": "fa-solid fa-check-to-slot", "h": 3},
            "accepted_findings": {"label": "Findings Accepted", "icon": "fa-solid fa-bug", "h": 5},
            "add_findings": {"label": "Accept Additional Findings", "icon": "fa-solid fa-bug", "h": 4},
            "proof": {"label": "Uploaded Proof", "icon": "fa-solid fa-paperclip", "h": 2},
            "notes": {"label": "Notes", "icon": "fa-solid fa-note-sticky", "h": 4},
        },
    },
}
PAGE_LAYOUT_PAGES_LATER = ()
