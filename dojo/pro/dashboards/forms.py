"""Widget configuration schemas: defines fields, input types, and choices for widget settings dialogs."""
from django.utils.translation import gettext_lazy as _

from dojo.pro.dashboards.constants import (
    CHART_TYPES,
    COUNT_COLORS,
    FINDING_GROUP_BY,
    MODEL_UNITS,
    TIME_BUCKETS,
)

REFRESH_CHOICES = (
    (0, _("Off")),
    (30, _("30 seconds")),
    (60, _("1 minute")),
    (300, _("5 minutes")),
    (900, _("15 minutes")),
)

MEASURE_CHOICES = (
    ("rows", _("Total Rows")),
    ("unique_cwes", _("Unique CWEs")),
    ("unique_vulnerability_ids", _("Unique Vulnerability IDs")),
)

FIELDS = {
    "count": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "model", "label": _("Model"), "kind": "select", "default": "finding",
         "choices": [(k, str(v[0])) for k, v in MODEL_UNITS.items()]},
        {"key": "measure", "label": _("Measure"), "kind": "select", "default": "rows",
         "choices": [(k, str(v)) for k, v in MEASURE_CHOICES]},
        {"key": "color", "label": _("Color"), "kind": "select", "default": "primary",
         "choices": [(c, c.capitalize()) for c in COUNT_COLORS]},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "graph": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "model", "label": _("Model"), "kind": "select", "default": "finding",
         "choices": [("finding", str(MODEL_UNITS["finding"][0]))]},
        {"key": "chart_type", "label": _("Chart Type"), "kind": "select", "default": "bar",
         "choices": [(c, c.capitalize()) for c in CHART_TYPES]},
        {"key": "group_by", "label": _("Group By"), "kind": "select", "default": "severity",
         "choices": [(k, str(v[0])) for k, v in FINDING_GROUP_BY.items()]},
        {"key": "measure", "label": _("Measure"), "kind": "select", "default": "rows",
         "choices": [(k, str(v)) for k, v in MEASURE_CHOICES]},
        {"key": "time_bucket", "label": _("Time Bucket"), "kind": "select", "default": "month",
         "choices": [(b, b.capitalize()) for b in TIME_BUCKETS]},
        {"key": "stacked", "label": _("Stacked"), "kind": "bool", "default": False},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "top_n": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "mode", "label": _("Mode"), "kind": "select", "default": "records",
         "choices": [("records", _("Records")), ("aggregate", _("Aggregate"))]},
        {"key": "metric", "label": _("Metric"), "kind": "select", "default": "priority",
         "choices": [("priority", _("Priority")), ("risk_score", _("Risk Score")),
                     ("numeric_grade", _("Product Grade")), ("oldest_open", _("Oldest Open")),
                     ("recently_mitigated", _("Recently Mitigated")), ("epss_score", _("EPSS Score"))]},
        {"key": "limit", "label": _("Limit"), "kind": "number", "default": 10, "min": 1, "max": 50},
        {"key": "sort", "label": _("Sort"), "kind": "select", "default": "desc",
         "choices": [("desc", _("Descending")), ("asc", _("Ascending"))]},
        {"key": "show_pct", "label": _("Show Percentage"), "kind": "bool", "default": True},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "gauge": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "model", "label": _("Model"), "kind": "select", "default": "finding",
         "choices": [(k, str(v[0])) for k, v in MODEL_UNITS.items()]},
        {"key": "warning", "label": _("Warning Threshold"), "kind": "number", "default": 50},
        {"key": "ok", "label": _("OK Threshold"), "kind": "number", "default": 80},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
        {"key": "pass_filters", "label": _("Pass Filters"), "kind": "filters", "default": {}},
    ],
    "velocity": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "window_days", "label": _("Window (Days)"), "kind": "number", "default": 90, "min": 1, "max": 365},
        {"key": "bucket", "label": _("Bucket"), "kind": "select", "default": "week",
         "choices": [(b, b.capitalize()) for b in TIME_BUCKETS]},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "mttr_mttd": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "window_days", "label": _("Window (Days)"), "kind": "number", "default": 90, "min": 1, "max": 365},
        {"key": "bucket", "label": _("Bucket"), "kind": "select", "default": "month",
         "choices": [(b, b.capitalize()) for b in TIME_BUCKETS]},
        {"key": "metric", "label": _("Metric"), "kind": "select", "default": "both",
         "choices": [("both", _("Both MTTR & MTTD")), ("mttr", _("MTTR Only")), ("mttd", _("MTTD Only"))]},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "aging": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "window_days", "label": _("Window (Days)"), "kind": "number", "default": 365, "min": 1, "max": 365},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "priority_histogram": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "bins", "label": _("Bins"), "kind": "number", "default": 10, "min": 2, "max": 20},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "sla_burndown": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "window_days", "label": _("Window (Days)"), "kind": "number", "default": 90, "min": 1, "max": 365},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "risk_matrix": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "heatmap": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "date_field", "label": _("Date Field"), "kind": "select", "default": "mitigated",
         "choices": [("mitigated", _("Mitigated Date")), ("created", _("Created Date")), ("date", _("Discovered Date"))]},
        {"key": "window_days", "label": _("Window (Days)"), "kind": "number", "default": 365, "min": 1, "max": 365},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "rate_chart": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "metric_label", "label": _("Metric Label"), "kind": "text", "default": "Rate"},
        {"key": "invert", "label": _("Invert (Lower is Better)"), "kind": "bool", "default": False},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
        {"key": "pass_filters", "label": _("Pass Filters"), "kind": "filters", "default": {}},
    ],
    "scan_coverage": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
    "recent_activity": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "limit", "label": _("Limit"), "kind": "number", "default": 10, "min": 1, "max": 50},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
    ],
    "section_break": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
    ],
    "my_work": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "limit", "label": _("Limit"), "kind": "number", "default": 10, "min": 1, "max": 50},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
    ],
    "scan_cadence": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "limit", "label": _("Overdue Assets Listed"), "kind": "number", "default": 5, "min": 1, "max": 50},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
    ],
    "ingestion_health": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "limit", "label": _("Sources Listed"), "kind": "number", "default": 5, "min": 1, "max": 50},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
    ],
    "treemap": [
        {"key": "title", "label": _("Title"), "kind": "text", "default": ""},
        {"key": "refresh_interval", "label": _("Refresh interval"), "kind": "select", "default": 0,
         "choices": [(k, str(v)) for k, v in REFRESH_CHOICES]},
        {"key": "filters", "label": _("Filters"), "kind": "filters", "default": {}},
    ],
}


def get_widget_schemas():
    """Returns JSON-serializable dictionary of schemas for all widget types."""
    schemas = {}
    for widget_type, field_list in FIELDS.items():
        schemas[widget_type] = [
            {
                "key": f["key"],
                "label": str(f["label"]),
                "kind": f["kind"],
                "default": f.get("default"),
                "choices": [[c[0], str(c[1])] for c in f["choices"]] if "choices" in f else None,
                "min": f.get("min"),
                "max": f.get("max"),
            }
            for f in field_list
        ]
    return schemas
