"""
The layout catalog shipped with DefectDojo (Pro dashboard-v2 "Shared Templates").

Each template is reproduced from Pro's catalog: same widgets, titles, configs and grid positions.
Only templates whose every widget type is implemented here are shipped (Pro's Command Center and PSIRT
templates need posture, funnel and advisory widgets that are not). Two differences from Pro, both
because this installation has no data for them: "Urgent & Actively Exploited" filters on the CISA KEV
flag (``known_exploited``) instead of a Pro-only exploit-maturity field, and My Work leaves out Pro's
"My Team's Queue" and "Assigned to Me" columns because findings have no assignee here.

``sync_catalog(apps)`` upserts the templates by ``catalog_key``; the data migration calls it with
historical models, and it is safe to call again.
"""
import uuid

CATALOG_NAMESPACE = uuid.UUID("6b1f3f0e-6f4e-4d8e-9a38-1a0f6d2b9c41")

COUNT_SIZE = {"min_w": 2, "min_h": 2, "max_w": 6, "max_h": 4}
CHART_SIZE = {"min_w": 3, "min_h": 3, "max_w": 12, "max_h": 8}
WIDE_SIZE = {"min_w": 4, "min_h": 3, "max_w": 12, "max_h": 8}
TALL_SIZE = {"min_w": 4, "min_h": 4, "max_w": 12, "max_h": 8}
TABLE_SIZE = {"min_w": 4, "min_h": 3, "max_w": 8, "max_h": 8}
GAUGE_SIZE = {"min_w": 3, "min_h": 3, "max_w": 8, "max_h": 6}
FULL_SIZE = {"min_w": 6, "min_h": 3, "max_w": 12, "max_h": 8}
HEATMAP_SIZE = {"min_w": 6, "min_h": 3, "max_w": 12, "max_h": 6}
SECTION_SIZE = {"min_w": 2, "min_h": 2, "max_w": 12, "max_h": 4}
COVERAGE_SIZE = {"min_w": 3, "min_h": 3, "max_w": 8, "max_h": 5}


def _count(title, icon, color, model, filters):
    return ("count", title, {"icon": icon, "color": color, "model": model, "filters": filters}, COUNT_SIZE)


def _active(severity):
    return {"severity": severity, "status_any": "Active"}


def _top_records(model, metric, sort, filters=None, limit=10):
    return {"mode": "records", "sort": sort, "limit": limit, "model": model, "metric": metric,
            "filters": filters or {}, "show_pct": False}


def _top_aggregate(group_by, filters, limit=10):
    return {"mode": "aggregate", "limit": limit, "model": "finding", "filters": filters, "group_by": group_by,
            "show_pct": True}


def _graph(chart_type, group_by, filters, *, stacked=False, time_bucket=None, limit=None):
    return {"limit": limit, "model": "finding", "filters": filters, "stacked": stacked, "group_by": group_by,
            "chart_type": chart_type, "aggregation": "count", "time_bucket": time_bucket}


CLOSED_7 = {"status_any": "Closed", "last_status_update_past_days": 7}
NOT_DUPLICATE = {"duplicate": "false"}
ACTIVE_NOT_DUPLICATE = {"active": "true", "duplicate": "false"}

TEMPLATES = [
    {
        "key": "default-dashboard",
        "name": "Default Dashboard",
        "category": "Overview",
        "icon": "fas fa-house",
        "is_starter": True,
        "description": "The classic dashboard view: 12 at-a-glance counts, severity charts, and top/bottom-graded assets.",
        "widgets": [
            (_count("Passing Products", "fas fa-lock", "success", "product", {"grade": "A,B,C"}), (0, 0, 3, 2)),
            (_count("Active Engagements", "fas fa-calendar-days", "secondary", "engagement",
                    {"status": "Not Started,Blocked,Cancelled,Completed,In Progress,On Hold,Scheduled,Waiting for Resource"}),
             (3, 0, 3, 2)),
            (_count("Last 7 Days", "fas fa-bug", "warning", "finding", {"date_past_days": 7}), (6, 0, 3, 2)),
            (_count("Closed in Last 7 Days", "fas fa-fire-extinguisher", "success", "finding", CLOSED_7), (9, 0, 3, 2)),
            (_count("Accepted in Last 7 Days", "fas fa-certificate", "primary", "finding",
                    {"status_any": "Risk Accepted", "last_status_update_past_days": 7}), (0, 2, 3, 2)),
            (_count("Failing Products", "fas fa-lock-open", "danger", "product", {"grade": "D,F"}), (3, 2, 3, 2)),
            (_count("Approaching SLA Violation", "fas fa-bolt", "info", "finding",
                    {"status_any": "Active", "sla_days_remaining_less_than_equal_to": 7}), (6, 2, 3, 2)),
            (_count("Active Critical Findings", "fas fa-ban", "danger", "finding", _active("Critical")), (9, 2, 3, 2)),
            (_count("Active High Findings", "fas fa-circle-exclamation", "danger", "finding", _active("High")), (0, 4, 3, 2)),
            (_count("Active Medium Findings", "fas fa-flag", "warning", "finding", _active("Medium")), (3, 4, 3, 2)),
            (_count("Active Low Findings", "fas fa-list-check", "info", "finding", _active("Low")), (6, 4, 3, 2)),
            (_count("Scanned in Last 3 Months", "fas fa-gear", "secondary", "product", {"last_scanned_past_days": 90}),
             (9, 4, 3, 2)),
            (("graph", "Findings by Severity", _graph("pie", "severity", NOT_DUPLICATE), CHART_SIZE), (0, 6, 4, 5)),
            (("graph", "Findings by Month (Last 6 Months)",
              _graph("bar", "date", {"duplicate": "false", "date_past_days": 180}, stacked=True, time_bucket="month"),
              CHART_SIZE), (4, 6, 8, 5)),
            (("top_n", "Top 10 Graded Assets", _top_records("product", "numeric_grade", "desc"),
              {"min_w": 4, "min_h": 3, "max_w": 8, "max_h": 8}), (0, 11, 6, 5)),
            (("top_n", "Bottom 10 Graded Assets", _top_records("product", "numeric_grade", "asc"),
              {"min_w": 4, "min_h": 3, "max_w": 8, "max_h": 8}), (6, 11, 6, 5)),
        ],
    },
    {
        "key": "priority-layout",
        "name": "Priority Layout",
        "category": "Triage",
        "icon": "fas fa-bullseye",
        "description": "Triage-focused dashboard built around finding priority. Headline counts, an EPSS × severity "  # noqa: RUF001
                       "risk matrix, the priority queue, SLA pressure, and aging — answering 'what should I work on next?'",
        "widgets": [
            (_count("Open Urgent-Risk Findings", "fas fa-ban", "danger", "finding",
                    {"risk": "Urgent", "status_any": "Active"}), (0, 0, 3, 2)),
            (_count("Open High-Priority Queue", "fas fa-circle-exclamation", "warning", "finding",
                    {"risk": "Urgent,Needs Action", "status_any": "Active"}), (3, 0, 3, 2)),
            (_count("Approaching SLA Violation", "fas fa-bolt", "info", "finding",
                    {"status_any": "Active", "sla_days_remaining_less_than_equal_to": 7}), (6, 0, 3, 2)),
            (_count("Closed in Last 7 Days", "fas fa-fire-extinguisher", "success", "finding", CLOSED_7), (9, 0, 3, 2)),
            (("risk_matrix", "Risk Matrix (Active)", {"x_dim": "severity", "filters": ACTIVE_NOT_DUPLICATE}, WIDE_SIZE),
             (0, 2, 6, 4)),
            (("graph", "Active Findings by Risk", _graph("pie", "risk", ACTIVE_NOT_DUPLICATE), CHART_SIZE), (6, 2, 6, 4)),
            (("priority_histogram", "Priority Distribution (Active)", {"filters": ACTIVE_NOT_DUPLICATE, "bin_count": 10},
              FULL_SIZE), (0, 6, 12, 4)),
            (("top_n", "Top Priority Findings",
              _top_records("finding", "priority", "desc", {"active": "true", "is_mitigated": "false"}), WIDE_SIZE),
             (0, 10, 6, 5)),
            (("top_n", "Top Assets by Open Top-Priority Findings",
              _top_aggregate("product", {"risk": "Urgent,Needs Action", "active": "true", "duplicate": "false"}),
              WIDE_SIZE), (6, 10, 6, 5)),
            (("sla_burndown", "SLA Burndown — Critical & High",
              {"limit": 10, "days_threshold": 30, "include_overdue": True, "severity_filter": ["Critical", "High"]},
              TALL_SIZE), (0, 15, 6, 5)),
            (("aging", "Aging — Active Findings",
              {"filters": ACTIVE_NOT_DUPLICATE, "boundaries": [30, 90, 180], "date_field": "created",
               "severity_filter": []}, TALL_SIZE), (6, 15, 6, 5)),
            (_count("Urgent & Actively Exploited", "fas fa-fire", "danger", "finding",
                    {"risk": "Urgent", "status_any": "Active", "known_exploited": "true"}), (0, 20, 3, 2)),
        ],
    },
    {
        "key": "mitigation-layout",
        "name": "Mitigation Layout",
        "category": "Operations",
        "icon": "fas fa-shield-halved",
        "description": "Remediation-velocity dashboard. Closure counts, SLA compliance, MTTR / velocity, aging, "
                       "oldest-open and recently-mitigated leaderboards, and a year-long mitigation heatmap.",
        "widgets": [
            (_count("Closed in Last 7 Days", "fas fa-fire-extinguisher", "success", "finding", CLOSED_7), (0, 0, 3, 2)),
            (_count("Closed in Last 30 Days", "fas fa-fire-extinguisher", "success", "finding",
                    {"status_any": "Closed", "last_status_update_past_days": 30}), (3, 0, 3, 2)),
            (_count("Risk-Accepted in Last 30 Days", "fas fa-certificate", "primary", "finding",
                    {"status_any": "Risk Accepted", "last_status_update_past_days": 30}), (6, 0, 3, 2)),
            (_count("Active Findings", "fas fa-list-check", "warning", "finding", {"status_any": "Active"}), (9, 0, 3, 2)),
            (("gauge", "SLA Compliance",
              {"label": "within SLA", "model": "finding", "invert": False, "filters": ACTIVE_NOT_DUPLICATE,
               "thresholds": {"ok": 90, "warning": 75}, "pass_filters": {"sla_days_remaining_greater_than_equal_to": 0}},
              GAUGE_SIZE), (0, 2, 4, 3)),
            (("gauge", "Mitigation Rate",
              {"label": "mitigated", "model": "finding", "invert": False, "filters": NOT_DUPLICATE,
               "thresholds": {"ok": 75, "warning": 50}, "pass_filters": {"is_mitigated": "true"}}, GAUGE_SIZE),
             (4, 2, 4, 3)),
            (("gauge", "Scan Coverage (90 days)",
              {"label": "scanned recently", "model": "product", "invert": False, "filters": {},
               "thresholds": {"ok": 80, "warning": 50}, "pass_filters": {"last_scanned_past_days": 90}}, GAUGE_SIZE),
             (8, 2, 4, 3)),
            (("velocity", "Created vs Closed (Last 90 Days)",
              {"filters": NOT_DUPLICATE, "time_bucket": "week", "window_days": 90}, WIDE_SIZE), (0, 5, 6, 4)),
            (("mttr_mttd", "MTTR / MTTD (Last 90 Days)",
              {"filters": NOT_DUPLICATE, "time_bucket": "week", "window_days": 90}, WIDE_SIZE), (6, 5, 6, 4)),
            (("priority_histogram", "Priority Distribution — Closed (Last 90 Days)",
              {"filters": {"duplicate": "false", "is_mitigated": "true", "last_status_update_past_days": 90},
               "bin_count": 10}, FULL_SIZE), (0, 9, 12, 4)),
            (("aging", "Aging — Active Backlog",
              {"filters": ACTIVE_NOT_DUPLICATE, "boundaries": [30, 90, 180], "date_field": "created",
               "severity_filter": []}, TALL_SIZE), (0, 13, 6, 5)),
            (("top_n", "Oldest Open Findings", _top_records("finding", "oldest_open", "asc"), WIDE_SIZE), (6, 13, 6, 5)),
            (("top_n", "Recently Mitigated Findings", _top_records("finding", "recently_mitigated", "desc"), WIDE_SIZE),
             (0, 18, 6, 5)),
            (("top_n", "Top Remediators (Last 90 Days)",
              _top_aggregate("product", {"duplicate": "false", "is_mitigated": "true",
                                         "last_status_update_past_days": 90}), WIDE_SIZE), (6, 18, 6, 5)),
            (("heatmap", "Mitigation Cadence — Last Year",
              {"filters": {"is_mitigated": "true"}, "date_field": "mitigated", "window_days": 365}, HEATMAP_SIZE),
             (0, 23, 12, 4)),
        ],
    },
    {
        "key": "tool-layout",
        "name": "Tool Layout",
        "category": "Tooling",
        "icon": "fas fa-screwdriver-wrench",
        "description": "Scanner-effectiveness dashboard. False-positive and duplicate rates per tool, the "
                       "most-prolific tools, which tools surface critical findings, full test-type distribution, and "
                       "recent test / engagement activity.",
        "widgets": [
            (_count("Active Findings", "fas fa-bug", "warning", "finding", {"status_any": "Active"}), (0, 0, 3, 2)),
            (_count("Active Critical", "fas fa-ban", "danger", "finding", _active("Critical")), (3, 0, 3, 2)),
            (_count("Failing Assets", "fas fa-lock-open", "danger", "product", {"grade": "D,F"}), (6, 0, 3, 2)),
            (_count("Tests Run in Last 7 Days", "fas fa-gear", "secondary", "test", {"updated_past_days": 7}),
             (9, 0, 3, 2)),
            (("rate_chart", "False Positive Rate by Tool",
              {"sort": "rate_desc", "limit": 10, "model": "finding", "invert": True, "filters": NOT_DUPLICATE,
               "group_by": "test_type", "metric_label": "False Positive Rate", "pass_filters": {"false_p": "true"},
               "min_denominator": 5}, WIDE_SIZE), (0, 2, 6, 4)),
            (("rate_chart", "Duplicate Rate by Tool",
              {"sort": "rate_desc", "limit": 10, "model": "finding", "invert": True, "filters": {},
               "group_by": "test_type", "metric_label": "Duplicate Rate", "pass_filters": {"duplicate": "true"},
               "min_denominator": 5}, WIDE_SIZE), (6, 2, 6, 4)),
            (("top_n", "Most Prolific Tools", _top_aggregate("test_type", NOT_DUPLICATE), WIDE_SIZE), (0, 6, 6, 5)),
            (("top_n", "Tools Surfacing Critical Findings",
              _top_aggregate("test_type", {"active": "true", "severity": "Critical", "duplicate": "false"}), WIDE_SIZE),
             (6, 6, 6, 5)),
            (("graph", "Findings by Test Type", _graph("bar", "test_type", NOT_DUPLICATE, limit=15), CHART_SIZE),
             (0, 11, 12, 4)),
            (("recent_activity", "Recent Tests", {"limit": 15, "model": "test"}, TALL_SIZE), (0, 15, 6, 5)),
            (("recent_activity", "Recent Engagements", {"limit": 15, "model": "engagement"}, TALL_SIZE), (6, 15, 6, 5)),
            (("scan_coverage", "Scan Coverage", {"model": "product", "filters": {}, "windows": [30, 90, 180, 365]},
              COVERAGE_SIZE), (0, 20, 4, 3)),
        ],
    },
    {
        "key": "my-work",
        "name": "My Work",
        "category": "Personal",
        "icon": "fas fa-user-check",
        "description": "Personal queue dashboard. Reviews waiting on you, reviews you requested, and the risk "
                       "acceptances you own (each scoped to the signed-in viewer), plus SLA pressure and recent finding "
                       "activity across everything you can see.",
        "widgets": [
            (("section_break", "My Queue",
              {"accent": "primary", "header": "My Queue",
               "description": "Scoped to you: reviews waiting on you, reviews you requested, and the risk acceptances you own."},
              SECTION_SIZE), (0, 0, 12, 2)),
            (("my_work", "My Work",
              {"limit": 10, "buckets": ["pending_reviews", "requested_reviews", "my_risk_acceptances"]}, WIDE_SIZE),
             (0, 2, 12, 5)),
            (("section_break", "Context",
              {"accent": "secondary", "header": "Context",
               "description": "Everything you have access to, not limited to your own work."}, SECTION_SIZE),
             (0, 7, 12, 2)),
            (("sla_burndown", "Approaching SLA Breach",
              {"limit": 10, "days_threshold": 14, "include_overdue": True, "severity_filter": []}, TALL_SIZE),
             (0, 9, 6, 5)),
            (("recent_activity", "Recent Findings", {"limit": 10, "model": "finding"}, TALL_SIZE), (6, 9, 6, 5)),
        ],
    },
]


def build_template(template):
    """Return (widgets, layout) for a catalog template, with stable widget ids."""
    widgets, layout = [], {}
    for index, ((widget_type, title, config, size), (x, y, w, h)) in enumerate(template["widgets"]):
        widget_id = str(uuid.uuid5(CATALOG_NAMESPACE, f"{template['key']}:{index}"))
        widgets.append({"id": widget_id, "type": widget_type, "title": title, "config": config, "refresh_interval": 0})
        layout[widget_id] = {"x": x, "y": y, "w": w, "h": h, **size}
    return widgets, layout


def sync_catalog(layout_model):
    """Create or refresh every catalog template. ``layout_model`` may be a historical model."""
    for template in TEMPLATES:
        widgets, layout = build_template(template)
        layout_model.objects.update_or_create(
            catalog_key=template["key"],
            defaults={
                "owner": None, "name": template["name"], "description": template["description"],
                "category": template["category"], "icon": template["icon"], "is_catalog": True, "is_shared": True,
                "is_starter": template.get("is_starter", False), "widgets": widgets, "layout": layout, "settings": {},
            },
        )
