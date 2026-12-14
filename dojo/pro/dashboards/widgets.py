"""
Widget data: one function per widget type, each computing its numbers for one viewer.

``widget_data(widget, user)`` validates the widget's config (whitelisted models, fields and filter keys;
every number clamped), starts from the viewer's authorized querysets and returns a JSON-ready dict. A
metric this installation cannot compute comes back as ``{"availability": "unavailable", "reason": ...}``
and is shown as an em dash, never as a made-up number. Each widget runs one grouped query (two or three
for the composite widgets), never one query per row.
"""
from datetime import date, datetime, timedelta
from operator import itemgetter

from django.db.models import Avg, Count, DateTimeField, DurationField, ExpressionWrapper, F, Max, Min, Q
from django.db.models.functions import Cast, TruncDate, TruncDay, TruncMonth, TruncWeek
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.pro.dashboards.constants import (
    CHART_TYPES,
    COUNT_COLORS,
    DATE_GROUP_BY,
    FINDING_GROUP_BY,
    MAX_BINS,
    MAX_LIMIT,
    MAX_WINDOW_DAYS,
    MODEL_UNITS,
    MY_WORK_BUCKETS,
    OPS_WIDGET_DEFAULT_LIMIT,
    SEVERITIES,
    STATIC_WIDGET_TYPES,
    TIME_BUCKETS,
    WIDGET_TYPES,
)
from dojo.pro.dashboards.filtering import (
    WidgetConfigError,
    WidgetUnavailable,
    day_start,
    finding_drill,
    iso,
    model_drill,
    object_url,
    parse_bool,
    parse_int,
    parse_items,
    parse_list,
    parse_object,
    today,
)
from dojo.pro.dashboards.queries import QueryContext, grade_letter

RISK_UNAVAILABLE = _("Risk scoring is not configured: no finding has a priority yet.")
NO_ASSIGNEE = _("Findings have no assignee in this installation.")


def _limit(config, default=10):
    return parse_int(config.get("limit") or default, "limit", 1, MAX_LIMIT)


def _window(config, key="window_days", default=90):
    return parse_int(config.get(key) or default, key, 1, MAX_WINDOW_DAYS)


def _model(config, allowed=("finding",)):
    model = config.get("model") or "finding"
    if model not in allowed:
        raise WidgetConfigError(_("Unsupported model: %(model)s") % {"model": str(model)[:40]})
    return model


def _risk_scoring_available():
    from dojo.pro.prioritization.services import risk_scoring_available  # noqa: PLC0415 -- app registry

    return risk_scoring_available()


def _severity_order(values):
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(values, key=lambda s: order.get(s, len(order)))


# ------------------------------------------------------------------------------------------------
# Count, graph (aggregate) and top-N
# ------------------------------------------------------------------------------------------------


def count_data(config, ctx):
    model = _model(config, tuple(MODEL_UNITS))
    measure = config.get("measure") or "rows"
    if measure not in {"rows", "unique_cwes", "unique_vulnerability_ids"}:
        raise WidgetConfigError(_("Unsupported measure: %(m)s") % {"m": str(measure)[:40]})
    if measure != "rows" and model != "finding":
        raise WidgetConfigError(_("Measure is only supported for the finding model."))
    filters = config.get("filters") or {}
    qs = ctx.filtered(model, filters)
    if model == "finding":
        if measure == "unique_cwes":
            count = qs.exclude(cwe__isnull=True).exclude(cwe=0).aggregate(n=Count("cwe", distinct=True))["n"] or 0
        elif measure == "unique_vulnerability_ids":
            from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415
            count = FindingVulnerabilityReference.objects.filter(finding__in=qs).values("vulnerability_id").distinct().count()
        else:
            count = qs.count()
    else:
        count = qs.count()
    out = {"count": count, "model": model, "unit": str(MODEL_UNITS[model][1]), "drill": model_drill(model, filters)}
    if measure != "rows":
        out["measure"] = measure
    return out


def _bucket_start(value, bucket):
    if isinstance(value, datetime):
        value = timezone.localtime(value).date() if timezone.is_aware(value) else value.date()
    if bucket == "month":
        return value.replace(day=1)
    if bucket == "week":
        return value - timedelta(days=value.weekday())
    return value


def _previous_bucket(value, bucket):
    if bucket == "month":
        return (value - timedelta(days=1)).replace(day=1)
    return value - timedelta(days=7 if bucket == "week" else 1)


MAX_BUCKETS = 400


def _bucket_range(start, end, bucket):
    """
    Bucket starts from ``start`` to ``end``. A range longer than MAX_BUCKETS keeps the most recent buckets
    (it is anchored at ``end``), so a chart over a long history never silently drops today's data.
    """
    first, current, out = _bucket_start(start, bucket), _bucket_start(end, bucket), []
    while current >= first and len(out) < MAX_BUCKETS:
        out.append(current)
        current = _previous_bucket(current, bucket)
    out.reverse()
    return out


TRUNC = {"day": TruncDay, "week": TruncWeek, "month": TruncMonth}


def aggregate_data(config, ctx):
    model = _model(config)
    group_by = config.get("group_by") or "severity"
    if group_by not in FINDING_GROUP_BY:
        raise WidgetConfigError(_("Unsupported group by: %(field)s") % {"field": str(group_by)[:40]})
    if (config.get("aggregation") or "count") != "count":
        raise WidgetConfigError(_("Only count aggregation is supported"))
    chart_type = config.get("chart_type") or "bar"
    if chart_type not in CHART_TYPES:
        raise WidgetConfigError(_("Unsupported chart type"))
    measure = config.get("measure") or "rows"
    if measure not in {"rows", "unique_cwes", "unique_vulnerability_ids"}:
        raise WidgetConfigError(_("Unsupported measure: %(m)s") % {"m": str(measure)[:40]})
    if measure != "rows" and model != "finding":
        raise WidgetConfigError(_("Measure is only supported for the finding model."))

    if measure == "unique_cwes":
        count_agg = Count("cwe", distinct=True, filter=Q(cwe__gt=0))  # as the count widget: CWE 0 means none
    elif measure == "unique_vulnerability_ids":
        count_agg = Count("vulnerability_references__vulnerability", distinct=True)
    else:
        count_agg = Count("id")

    filters = config.get("filters") or {}
    if group_by == "risk" and not _risk_scoring_available():
        raise WidgetUnavailable(RISK_UNAVAILABLE)
    label, path = FINDING_GROUP_BY[group_by]
    qs = ctx.filtered(model, filters)
    payload = {
        "group_by": group_by, "group_by_label": str(label), "model": model,
        "model_label": str(MODEL_UNITS[model][0]), "aggregation": "count", "chart_type": chart_type,
        "measure": measure,
        "stacked": bool(config.get("stacked")), "palette": group_by if group_by in {"severity", "risk"} else None,
    }
    if group_by in DATE_GROUP_BY:
        bucket = config.get("time_bucket") or "month"
        if bucket not in TIME_BUCKETS:
            raise WidgetConfigError(_("Unsupported time bucket"))
        rows = (qs.exclude(**{f"{path}__isnull": True}).annotate(bucket=TRUNC[bucket](path))
                .values("bucket").annotate(n=count_agg).order_by("bucket"))
        counts = {}
        for row in rows:
            key = _bucket_start(row["bucket"], bucket)
            counts[key] = counts.get(key, 0) + row["n"]
        if counts:
            window = filters.get("date_past_days") if group_by == "date" else filters.get("mitigated_past_days")
            start = (today() - timedelta(days=parse_int(window, "window", 0, 3650))) if window else min(counts)
            start = min(start, *counts)
            labels = _bucket_range(start, max(today(), *counts), bucket)
        else:
            start, labels = None, []
        truncated = bool(labels) and labels[0] > _bucket_start(start, bucket)
        payload.update({"time_bucket": bucket, "labels": [d.isoformat() for d in labels],
                        "series": [{"name": "count", "data": [counts.get(d, 0) for d in labels]}], "drills": [],
                        "truncated": truncated, "omitted": sum(n for d, n in counts.items() if d < labels[0]) if truncated else 0})
        return payload
    values = [path, "test__engagement__product_id"] if group_by == "product" else [path]
    if group_by == "test_type":
        values = [path, "test__test_type_id"]
    # Never more than MAX_LIMIT groups (a pie of every asset is unbounded); the cut is reported, not hidden.
    limit = parse_int(config.get("limit") or MAX_LIMIT, "limit", 1, MAX_LIMIT)
    rows = list(qs.values(*values).annotate(n=count_agg).order_by("-n", path)[:limit + 1])
    truncated = len(rows) > limit
    rows = rows[:limit]
    labels, data, drills = [], [], []
    for row in rows:
        name = row[path]
        labels.append(str(name) if name is not None else _("Not scored") if group_by == "risk" else _("None"))
        data.append(row["n"])
        drills.append(_group_drill(group_by, row, filters))
    payload.update({"time_bucket": None, "labels": labels, "series": [{"name": "count", "data": data}],
                    "drills": drills, "truncated": truncated, "omitted": None})
    return payload


def _group_drill(group_by, row, filters):
    if group_by == "severity":
        return finding_drill(filters, {"severity": row["severity"]})
    if group_by == "risk" and row.get("pro_priority__risk"):
        return finding_drill(filters, {"risk": row["pro_priority__risk"]})
    if group_by == "product":
        return finding_drill(filters, {"product": row["test__engagement__product_id"]})
    if group_by == "test_type":
        filters = {k: v for k, v in filters.items() if k != "test_type"}
        return finding_drill(filters, {"test_type_id": row["test__test_type_id"]})
    return None


TOP_RECORD_METRICS = {
    # metric: (model, label, column, formatter)
    "numeric_grade": ("product", _("Product Grade"), _("Grade Score"), "grade"),
    "priority": ("finding", _("Priority"), _("Priority"), "number"),
    "oldest_open": ("finding", _("Oldest Open"), _("Oldest Open"), "age"),
    "recently_mitigated": ("finding", _("Recently Mitigated"), _("Recently Mitigated"), "age"),
    "risk_score": ("finding", _("Risk Score"), _("Risk Score"), "number"),
    "epss_score": ("finding", _("EPSS Score"), _("EPSS"), "pct"),
}
TOP_GROUP_LABELS = {"product": _("Asset"), "test_type": _("Test Type"), "product_type": _("Organization"),
                    "severity": _("Severity"), "risk": _("Risk")}


def top_records_data(config, ctx):
    metric = config.get("metric")
    if metric not in TOP_RECORD_METRICS:
        raise WidgetConfigError(_("Unsupported metric"))
    model, metric_label, column, formatter = TOP_RECORD_METRICS[metric]
    _model(config, (model,))
    sort = "asc" if config.get("sort") == "asc" else "desc"
    limit = _limit(config)
    filters = config.get("filters") or {}
    qs = ctx.filtered(model, filters)
    payload = {"mode": "records", "model": model, "metric": metric, "metric_label": str(metric_label),
               "sort": sort, "formatter": formatter}
    if model == "product":
        settings = ctx.grade_settings()
        if settings is None:
            from dojo.pro.dashboards.filtering import GRADING_OFF  # noqa: PLC0415 -- shared message

            raise WidgetUnavailable(GRADING_OFF)
        graded = qs.filter(prod_numeric_grade__isnull=False, prod_numeric_grade__gt=0)
        order = "prod_numeric_grade" if sort == "asc" else "-prod_numeric_grade"
        rows = [{"id": p["id"], "label": p["name"], "value": p["prod_numeric_grade"],
                 "grade": grade_letter(p["prod_numeric_grade"], settings), "url": object_url("product", p["id"])}
                for p in graded.order_by(order, "name").values("id", "name", "prod_numeric_grade")[:limit]]
        payload.update({"rows": rows, "columns": {"label": str(_("Asset")), "value": str(column),
                                                  "trailing": str(_("Grade"))},
                        "ungraded": qs.count() - graded.count() if rows or qs.exists() else 0})
        return payload
    if metric in {"priority", "risk_score"}:
        if not _risk_scoring_available():
            raise WidgetUnavailable(RISK_UNAVAILABLE)
        field = "pro_priority__priority" if metric == "priority" else "pro_priority__risk_score"
        qs = qs.filter(**{f"{field}__isnull": False})
        order = F(field).asc() if sort == "asc" else F(field).desc()
    elif metric == "epss_score":
        field = "epss_score"
        qs = qs.filter(epss_score__isnull=False)
        order = F(field).asc() if sort == "asc" else F(field).desc()
    elif metric == "oldest_open":
        field = "date"
        qs = qs.filter(active=True)
        order = F("date").asc() if sort == "asc" else F("date").desc()
    else:  # recently_mitigated
        field = "mitigated"
        qs = qs.filter(is_mitigated=True, mitigated__isnull=False)
        order = F("mitigated").desc() if sort == "desc" else F("mitigated").asc()
    records = qs.order_by(order, "id").values("id", "title", "severity", field)[:limit]
    rows = [{"id": r["id"], "label": r["title"], "severity": r["severity"], "value": _jsonable(r[field]),
             "url": object_url("finding", r["id"])} for r in records]
    payload.update({"rows": rows, "columns": {"label": str(_("Finding")), "value": str(column)}})
    return payload


def _jsonable(value):
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, float):
        return round(value, 2)
    return value


def top_aggregate_data(config, ctx):
    group_by = config.get("group_by") or "product"
    if group_by not in TOP_GROUP_LABELS:
        raise WidgetConfigError(_("Unsupported group by"))
    sub = dict(config, group_by=group_by, chart_type="bar", aggregation="count", limit=_limit(config))
    data = aggregate_data(sub, ctx)
    values = data["series"][0]["data"]
    total = ctx.filtered("finding", config.get("filters") or {}).count() if values else 0
    rows = [{"label": label, "value": value, "pct": (value / total) if total else None, "url": drill}
            for label, value, drill in zip(data["labels"], values, data["drills"] or [None] * len(values), strict=False)]
    return {"mode": "aggregate", "group_by": group_by, "rows": rows, "total": total,
            "show_pct": parse_bool(config.get("show_pct", True)),
            "columns": {"label": str(TOP_GROUP_LABELS[group_by]), "value": str(_("Count")),
                        "trailing": str(_("Share"))}}


def top_n_data(config, ctx):
    if (config.get("mode") or "records") == "aggregate":
        return top_aggregate_data(config, ctx)
    return top_records_data(config, ctx)


# ------------------------------------------------------------------------------------------------
# Triage widgets: risk matrix, priority histogram, SLA burndown, aging
# ------------------------------------------------------------------------------------------------

EPSS_ROWS = ((0.8, 1.0), (0.6, 0.8), (0.4, 0.6), (0.2, 0.4), (0.0, 0.2))
MATRIX_SEVERITIES = ("Info", "Low", "Medium", "High", "Critical")


def _matrix_tone(severity_index, epss_index):
    score = severity_index + epss_index
    if score <= 2:
        return "ok"
    if score <= 4:
        return "warn"
    return "high" if score <= 6 else "danger"


def risk_matrix_data(config, ctx):
    if (config.get("x_dim") or "severity") != "severity":
        raise WidgetConfigError(_("Unsupported matrix dimension"))
    filters = config.get("filters") or {}
    qs = ctx.filtered("finding", filters)
    aggregates = {"no_epss": Count("id", filter=Q(epss_score__isnull=True)), "total": Count("id")}
    for r, (lo, hi) in enumerate(EPSS_ROWS):
        epss = Q(epss_score__gte=lo) & (Q(epss_score__lte=hi) if hi >= 1.0 else Q(epss_score__lt=hi))
        for s, severity in enumerate(MATRIX_SEVERITIES):
            aggregates[f"c{r}_{s}"] = Count("id", filter=epss & Q(severity=severity))
    result = qs.aggregate(**aggregates)
    rows = []
    for r, (lo, hi) in enumerate(EPSS_ROWS):
        cells = []
        for s, severity in enumerate(MATRIX_SEVERITIES):
            cells.append({"severity": severity, "count": result[f"c{r}_{s}"],
                          "tone": _matrix_tone(s, len(EPSS_ROWS) - 1 - r),
                          "url": finding_drill(filters, {"severity": severity, "epss_score_greater_than_equal_to": lo,
                                                         "epss_score_less_than": hi})})
        rows.append({"label": f"{lo:.1f}-{hi:.1f}", "cells": cells})
    return {"x_labels": list(MATRIX_SEVERITIES), "rows": rows, "total": result["total"],
            "no_epss": result["no_epss"], "y_label": str(_("EPSS Probability")), "x_label": str(_("Severity"))}


def priority_histogram_data(config, ctx):
    if not _risk_scoring_available():
        raise WidgetUnavailable(RISK_UNAVAILABLE)
    bins_val = config.get("bins") if "bins" in config and config.get("bins") is not None else config.get("bin_count")
    bins = parse_int(bins_val or 10, "bins", 2, MAX_BINS)
    qs = ctx.filtered("finding", config.get("filters") or {}).filter(pro_priority__isnull=False)
    bounds = qs.aggregate(lo=Min("pro_priority__priority"), hi=Max("pro_priority__priority"), n=Count("id"))
    if not bounds["n"]:
        return {"bins": [], "total": 0}
    lo, hi = float(bounds["lo"]), float(bounds["hi"])
    width = (hi - lo) / bins if hi > lo else 1.0
    edges = [lo + width * i for i in range(bins + 1)]
    aggregates = {}
    for i in range(bins):
        upper = Q(pro_priority__priority__lte=edges[i + 1]) if i == bins - 1 else Q(pro_priority__priority__lt=edges[i + 1])
        aggregates[f"b{i}"] = Count("id", filter=Q(pro_priority__priority__gte=edges[i]) & upper)
    counts = qs.aggregate(**aggregates)
    return {"bins": [{"label": f"{edges[i]:.1f}-{edges[i + 1]:.1f}", "from": round(edges[i], 2),
                      "to": round(edges[i + 1], 2), "count": counts[f"b{i}"]} for i in range(bins)],
            "total": bounds["n"], "x_label": str(_("Priority Score")), "y_label": str(_("Findings"))}


def _finding_row(finding, now_date):
    remaining = (finding["sla_expiration_date"] - now_date).days if finding.get("sla_expiration_date") else None
    return {
        "id": finding["id"], "title": finding["title"], "severity": finding["severity"],
        "sla_days_remaining": remaining, "sla_expiration_date": iso(finding.get("sla_expiration_date")),
        "is_overdue": remaining is not None and remaining < 0,
        "product_name": finding.get("test__engagement__product__name"),
        "engagement_name": finding.get("test__engagement__name"), "url": object_url("finding", finding["id"]),
    }


FINDING_ROW_FIELDS = ("id", "title", "severity", "sla_expiration_date", "test__engagement__product__name",
                      "test__engagement__name")


def sla_burndown_data(config, ctx):
    threshold_val = config.get("window_days") if "window_days" in config and config.get("window_days") is not None else config.get("days_threshold")
    threshold = parse_int(threshold_val or 7, "window_days", 0, MAX_WINDOW_DAYS)
    include_overdue = parse_bool(config.get("include_overdue", True), "include_overdue")
    severities = parse_list(config.get("severity_filter"), SEVERITIES, "severity")
    limit = _limit(config)
    now_date = today()
    qs = ctx.filtered("finding", config.get("filters") or {}).filter(
        active=True, sla_expiration_date__isnull=False,
        sla_expiration_date__lte=now_date + timedelta(days=threshold),
    )
    if not include_overdue:
        qs = qs.filter(sla_expiration_date__gte=now_date)
    if severities:
        qs = qs.filter(severity__in=severities)
    summary = qs.aggregate(total=Count("id"), overdue=Count("id", filter=Q(sla_expiration_date__lt=now_date)))
    summary["due_soon"] = summary["total"] - summary["overdue"]
    rows = qs.order_by("sla_expiration_date", "numerical_severity", "id").values(*FINDING_ROW_FIELDS)[:limit]
    return {
        "rows": [_finding_row(f, now_date) for f in rows], "summary": summary, "days_threshold": threshold,
        "window_days": threshold, "severity_filter": severities, "include_overdue": include_overdue,
    }


def aging_data(config, ctx):
    boundaries = sorted({parse_int(b, "boundaries", 1, 3650)
                         for b in parse_items(config.get("boundaries"), "boundaries", (30, 90, 180))})
    date_field = config.get("date_field") or "created"
    if date_field not in {"created", "date"}:
        raise WidgetConfigError(_("Unsupported date field"))
    severities = parse_list(config.get("severity_filter"), SEVERITIES, "severity") or list(SEVERITIES)
    qs = ctx.filtered("finding", config.get("filters") or {}).filter(severity__in=severities)
    now = timezone.localtime()
    window = _window(config, default=365) if "window_days" in config and config.get("window_days") is not None else None
    if window is not None:
        cut_window = now - timedelta(days=window)
        qs = qs.filter(**{f"{date_field}__gte": cut_window.date() if date_field == "date" else cut_window})
    labels, ranges = [], []
    lower = 0
    for edge in [*boundaries, None]:
        labels.append(f"<{edge} days" if lower == 0 else f"{lower}-{edge} days" if edge else f"{lower}+ days")
        ranges.append((lower, edge))
        lower = edge
    aggregates = {}
    for b, (lo, hi) in enumerate(ranges):
        cut_new = now - timedelta(days=lo)
        bucket = Q(**{f"{date_field}__lte": cut_new.date() if date_field == "date" else cut_new})
        if hi is not None:
            cut_old = now - timedelta(days=hi)
            bucket &= Q(**{f"{date_field}__gt": cut_old.date() if date_field == "date" else cut_old})
        for severity in severities:
            aggregates[f"{severity}_{b}"] = Count("id", filter=bucket & Q(severity=severity))
    result = qs.aggregate(**aggregates) if aggregates else {}
    series = [{"name": s, "data": [result[f"{s}_{b}"] for b in range(len(ranges))]} for s in _severity_order(severities)]
    totals = [sum(row["data"][b] for row in series) for b in range(len(ranges))]
    return {
        "labels": labels, "series": series, "totals_by_bucket": totals, "total": sum(totals),
        "critical_total": sum(next((row["data"] for row in series if row["name"] == "Critical"), [0])),
        "oldest_bucket": totals[-1] if totals else 0, "boundaries": boundaries, "date_field": date_field,
        "window_days": window or 365, "severity_filter": severities,
    }


# ------------------------------------------------------------------------------------------------
# Remediation widgets: gauge, velocity, MTTR / MTTD, heatmap, rate chart, scan coverage
# ------------------------------------------------------------------------------------------------


def gauge_data(config, ctx):
    model = _model(config, ("finding", "product", "engagement", "test"))
    base = ctx.filtered(model, config.get("filters") or {})
    pass_q = ctx_q(ctx, model, config.get("pass_filters") or {})
    result = base.aggregate(denominator=Count("id", distinct=True), numerator=Count("id", filter=pass_q, distinct=True))
    denominator, numerator = result["denominator"], result["numerator"]
    thresholds = parse_object(config.get("thresholds"), "thresholds") if "thresholds" in config and config.get("thresholds") is not None else {}
    ok_val = config.get("ok") if "ok" in config and config.get("ok") is not None else thresholds.get("ok", 80)
    warning_val = config.get("warning") if "warning" in config and config.get("warning") is not None else thresholds.get("warning", 50)
    ok = parse_int(ok_val, "ok", 0, 100)
    warning = parse_int(warning_val, "warning", 0, 100)
    invert = parse_bool(config.get("invert", False), "invert")
    pct = round(100.0 * numerator / denominator, 1) if denominator else None
    if pct is None:
        tone = None
    elif invert:
        tone = "ok" if pct <= 100 - ok else "warn" if pct <= 100 - warning else "danger"
    else:
        tone = "ok" if pct >= ok else "warn" if pct >= warning else "danger"
    return {"value": pct, "numerator": numerator, "denominator": denominator,
            "label": str(config.get("label") or "")[:60], "thresholds": {"ok": ok, "warning": warning},
            "invert": invert, "tone": tone, "unit": str(MODEL_UNITS[model][1])}


def ctx_q(ctx, model, filters):
    from dojo.pro.dashboards.filtering import build_q  # noqa: PLC0415 -- keep the import graph shallow

    return build_q(model, filters, ctx)


def _bucketed(qs, field, bucket):
    counts = {}
    for row in qs.annotate(b=TRUNC[bucket](field)).values("b").annotate(n=Count("id")).order_by("b"):
        key = _bucket_start(row["b"], bucket)
        counts[key] = counts.get(key, 0) + row["n"]
    return counts


def velocity_data(config, ctx):
    window = _window(config)
    bucket = config.get("bucket") or config.get("time_bucket") or "week"
    if bucket not in TIME_BUCKETS:
        raise WidgetConfigError(_("Unsupported time bucket"))
    qs = ctx.filtered("finding", config.get("filters") or {})
    cutoff = day_start(window)
    created = _bucketed(qs.filter(created__gte=cutoff), "created", bucket)
    closed = _bucketed(qs.filter(is_mitigated=True, mitigated__gte=cutoff), "mitigated", bucket)
    periods = _bucket_range(cutoff.date(), today(), bucket)
    created_series = [created.get(p, 0) for p in periods]
    closed_series = [closed.get(p, 0) for p in periods]
    return {"periods": [p.isoformat() for p in periods], "created": created_series, "closed": closed_series,
            "created_total": sum(created_series), "closed_total": sum(closed_series),
            "net": sum(created_series) - sum(closed_series), "window_days": window,
            "time_bucket": bucket, "bucket": bucket}


def _days(duration):
    return round(duration.total_seconds() / 86400, 1) if duration is not None else None


def mttr_mttd_data(config, ctx):
    window = _window(config)
    bucket = config.get("bucket") or config.get("time_bucket") or "month"
    if bucket not in TIME_BUCKETS:
        raise WidgetConfigError(_("Unsupported time bucket"))
    metric = config.get("metric") or "both"
    if metric not in {"mttr", "mttd", "both"}:
        raise WidgetConfigError(_("Unsupported metric"))
    qs = ctx.filtered("finding", config.get("filters") or {})
    cutoff = day_start(window)
    discovered = Cast("date", DateTimeField())
    to_fix = ExpressionWrapper(F("mitigated") - discovered, output_field=DurationField())
    to_touch = ExpressionWrapper(F("last_status_update") - discovered, output_field=DurationField())
    closed = qs.filter(is_mitigated=True, mitigated__gte=cutoff)
    touched = qs.filter(last_status_update__gte=cutoff)
    mttr = closed.aggregate(n=Count("id"), avg=Avg(to_fix))
    mttd = touched.aggregate(n=Count("id"), avg=Avg(to_touch))
    weekly = {_bucket_start(r["b"], bucket): _days(r["avg"]) for r in closed.annotate(b=TRUNC[bucket]("mitigated"))
              .values("b").annotate(avg=Avg(to_fix)).order_by("b")}
    weekly_mttd = {_bucket_start(r["b"], bucket): _days(r["avg"])
                   for r in touched.annotate(b=TRUNC[bucket]("last_status_update"))
                   .values("b").annotate(avg=Avg(to_touch)).order_by("b")}
    periods = _bucket_range(cutoff.date(), today(), bucket)
    return {
        "mttr": {"days": _days(mttr["avg"]), "count": mttr["n"],
                 "help": str(_("Mean time to remediate (mitigated - discovered)."))},
        "mttd": {"days": _days(mttd["avg"]), "count": mttd["n"],
                 "help": str(_("Mean time from discovery to the latest status change (last status update - "
                               "discovered). DefectDojo does not record when a finding was first triaged."))},
        "series": {"periods": [p.isoformat() for p in periods], "mttr": [weekly.get(p) for p in periods],
                   "mttd": [weekly_mttd.get(p) for p in periods]},
        "window_days": window,
        "time_bucket": bucket,
        "bucket": bucket,
        "metric": metric,
    }


HEATMAP_FIELDS = {"mitigated": "mitigated", "created": "created", "date": "date"}


def heatmap_data(config, ctx):
    date_field = config.get("date_field") or "mitigated"
    if date_field not in HEATMAP_FIELDS:
        raise WidgetConfigError(_("Unsupported date field"))
    window = _window(config, default=365)
    start = today() - timedelta(days=window - 1)
    qs = ctx.filtered("finding", config.get("filters") or {})
    qs = qs.filter(**{f"{date_field}__gte": start if date_field == "date" else day_start(window - 1)})
    day_expr = F("date") if date_field == "date" else TruncDate(date_field)
    rows = qs.annotate(d=day_expr).values("d").annotate(n=Count("id")).order_by("d")
    days = {r["d"].isoformat(): r["n"] for r in rows if r["d"] is not None}
    peak = max(days.items(), key=itemgetter(1, 0)) if days else None
    return {"days": days, "total": sum(days.values()), "start": start.isoformat(), "end": today().isoformat(),
            "peak": {"date": peak[0], "count": peak[1]} if peak else None, "date_field": date_field,
            "window_days": window}


def rate_chart_data(config, ctx):
    if (config.get("group_by") or "test_type") != "test_type":
        raise WidgetConfigError(_("Unsupported group by"))
    filters = config.get("filters") or {}
    qs = ctx.filtered("finding", filters)
    pass_q = ctx_q(ctx, "finding", config.get("pass_filters") or {})
    minimum = parse_int(config.get("min_denominator") or 1, "min_denominator", 1, 100000)
    rows = (qs.order_by().values("test__test_type_id", "test__test_type__name")
            .annotate(total=Count("id"), hits=Count("id", filter=pass_q)).filter(total__gte=minimum))
    items = [{"label": r["test__test_type__name"], "numerator": r["hits"], "denominator": r["total"],
              "rate": r["hits"] / r["total"] if r["total"] else None,
              "url": finding_drill({k: v for k, v in filters.items() if k != "test_type"},
                                   {"test_type_id": r["test__test_type_id"]})} for r in rows]
    ascending = config.get("sort") == "rate_asc"
    items.sort(key=lambda i: (i["rate"] if ascending else -i["rate"], -i["denominator"], i["label"]))
    return {"rows": items[:_limit(config)], "metric_label": str(config.get("metric_label") or _("Rate"))[:60],
            "invert": parse_bool(config.get("invert", False), "invert"), "group_label": str(_("Test Type"))}


def scan_coverage_data(config, ctx):
    from dojo.pro.dashboards.filtering import scanned_since_q  # noqa: PLC0415 -- shared helper

    windows = sorted({parse_int(w, "windows", 1, MAX_WINDOW_DAYS)
                      for w in parse_items(config.get("windows"), "windows", (30, 90, 180, 365))})
    qs = ctx.filtered("product", config.get("filters") or {})
    aggregates = {"total": Count("id")}
    for days in windows:
        aggregates[f"w{days}"] = Count("id", filter=scanned_since_q(day_start(days)))
    result = qs.aggregate(**aggregates)
    total = result["total"]
    rows = []
    for days in windows:
        scanned = result[f"w{days}"]
        pct = round(100.0 * scanned / total, 1) if total else None
        tone = None if pct is None else "ok" if pct >= 80 else "warn" if pct >= 50 else "danger"
        rows.append({"days": days, "label": f"≤ {days} days", "scanned": scanned, "total": total, "pct": pct, "tone": tone})
    return {"rows": rows, "total": total}


# ------------------------------------------------------------------------------------------------
# Activity widgets: recent activity, my work
# ------------------------------------------------------------------------------------------------


def recent_activity_data(config, ctx):
    model = _model(config, ("finding", "test", "engagement"))
    limit = _limit(config)
    qs = ctx.base(model)
    if model == "finding":
        rows = qs.order_by("-created", "-id").values("id", "title", "severity", "created",
                                                      "test__engagement__product__name", "test__test_type__name")[:limit]
        items = [{"id": f["id"], "title": f["title"], "severity": f["severity"], "when": iso(f["created"]),
                  "subtitle": " · ".join(filter(None, [f["test__engagement__product__name"], f["test__test_type__name"]])),
                  "kind": "finding", "url": object_url("finding", f["id"])} for f in rows]
    elif model == "test":
        rows = qs.order_by("-created", "-id").values("id", "title", "created", "test_type__name", "engagement__name",
                                                      "engagement__product__name")[:limit]
        items = [{"id": t["id"], "title": t["title"] or t["test_type__name"], "when": iso(t["created"]),
                  "subtitle": " · ".join(filter(None, [t["engagement__product__name"], t["engagement__name"]])),
                  "kind": "test", "url": object_url("test", t["id"])} for t in rows]
    else:
        rows = qs.order_by("-created", "-id").values("id", "name", "created", "product__name")[:limit]
        items = [{"id": e["id"], "title": e["name"] or _("Engagement %(id)s") % {"id": e["id"]},
                  "when": iso(e["created"]), "subtitle": e["product__name"], "kind": "engagement",
                  "url": object_url("engagement", e["id"])} for e in rows]
    return {"items": items, "model": model, "limit": limit}


EMPTY_TEXT = {
    "pending_reviews": _("No reviews waiting on you."),
    "requested_reviews": _("You haven't requested any reviews."),
    "my_risk_acceptances": _("You don't own any active risk acceptances."),
}


def my_work_data(config, ctx):
    buckets = parse_list(config.get("buckets") or list(MY_WORK_BUCKETS), MY_WORK_BUCKETS, "bucket")
    limit = _limit(config)
    now_date = today()
    out = {}
    findings = ctx.base("finding")
    for key in buckets:
        label, icon = MY_WORK_BUCKETS[key]
        entry = {"label": str(label), "icon": icon, "empty_text": str(EMPTY_TEXT.get(key, ""))}
        if key in {"assigned", "assigned_to_me"}:
            entry.update({"availability": "unavailable", "reason": str(NO_ASSIGNEE), "total": None, "items": []})
        elif key == "my_risk_acceptances":
            qs = ctx.risk_acceptances().filter(owner=ctx.user).filter(
                Q(expiration_date__isnull=True) | Q(expiration_date__gte=timezone.now())).distinct()
            rows = list(qs.order_by("expiration_date", "id").values("id", "name", "expiration_date",
                                                                   "engagement__id", "engagement__product__name")[:limit])
            entry.update({"availability": "live", "total": qs.count(), "items": [{
                "id": r["id"], "title": r["name"] or _("Risk Acceptance"),
                "expires_in_days": (r["expiration_date"].date() - now_date).days if r["expiration_date"] else None,
                "product_name": r["engagement__product__name"], "type": "risk_acceptance",
                "url": _risk_acceptance_url(r["engagement__id"], r["id"])} for r in rows]})
        else:
            q = Q(under_review=True, reviewers=ctx.user) if key == "pending_reviews" else Q(
                under_review=True, review_requested_by=ctx.user)
            qs = findings.filter(q).distinct()
            rows = qs.order_by("numerical_severity", "sla_expiration_date", "id").values(*FINDING_ROW_FIELDS)[:limit]
            entry.update({"availability": "live", "total": qs.count(),
                          "items": [_finding_row(f, now_date) for f in rows]})
        out[key] = entry
    return {"buckets": out, "order": buckets}


def _risk_acceptance_url(engagement_id, ra_id):
    from django.urls import reverse  # noqa: PLC0415 -- kept local, used rarely

    return reverse("view_risk_acceptance", args=[engagement_id, ra_id]) if engagement_id else None


def treemap_data(config, ctx):
    filters = config.get("filters") or {}
    qs = ctx.filtered("finding", filters)
    qs = qs.exclude(test__engagement__product__isnull=True)
    top_asset_ids = list(
        qs.values("test__engagement__product_id")
        .annotate(n=Count("id"))
        .order_by("-n")
        .values_list("test__engagement__product_id", flat=True)[:MAX_LIMIT],
    )
    if not top_asset_ids:
        return {"rows": [], "total": 0}
    qs = qs.filter(test__engagement__product_id__in=top_asset_ids)
    rows = list(
        qs.values(
            "test__engagement__product__prod_type_id",
            "test__engagement__product__prod_type__name",
            "test__engagement__product_id",
            "test__engagement__product__name",
            "severity",
        )
        .annotate(count=Count("id"))
        .order_by(),
    )
    orgs = {}
    asset_data = {}
    for r in rows:
        org_id = r["test__engagement__product__prod_type_id"]
        org_name = r["test__engagement__product__prod_type__name"] or _("Unassigned")
        prod_id = r["test__engagement__product_id"]
        prod_name = r["test__engagement__product__name"] or f"Asset {prod_id}"
        sev = r["severity"] or "Info"
        cnt = r["count"]

        if org_id not in orgs:
            orgs[org_id] = {"id": org_id, "label": str(org_name), "asset_keys": []}

        key = (org_id, prod_id)
        if key not in asset_data:
            asset_data[key] = {
                "id": prod_id,
                "label": str(prod_name),
                "counts": {},
            }
            orgs[org_id]["asset_keys"].append(key)
        asset_data[key]["counts"][sev] = asset_data[key]["counts"].get(sev, 0) + cnt

    total = 0
    result_rows = []
    for org_info in orgs.values():
        children = []
        for key in org_info["asset_keys"]:
            ad = asset_data[key]
            val = sum(ad["counts"].values())
            worst_sev = next((s for s in SEVERITIES if ad["counts"].get(s, 0) > 0), "Info")
            children.append({
                "id": ad["id"],
                "label": ad["label"],
                "value": val,
                "severity": worst_sev,
            })
            total += val
        children.sort(key=itemgetter("value"), reverse=True)
        result_rows.append({
            "id": org_info["id"],
            "label": org_info["label"],
            "children": children,
            "value": sum(c["value"] for c in children),
        })
    result_rows.sort(key=itemgetter("value"), reverse=True)
    return {"rows": result_rows, "total": total}


# ------------------------------------------------------------------------------------------------
# Operations widgets: Scan Cadence, Ingestion Health Status
# ------------------------------------------------------------------------------------------------

# dd-tag modifier -> the tone the widget bars use.
TAG_TONE = {"dd-tag--ok": "ok", "dd-tag--warn": "warn", "dd-tag--danger": "danger", "dd-tag--high": "warn",
            "dd-tag--neutral": "neutral"}


def _status_rows(order, counts, labels, tags, url):
    return [{"status": str(status), "label": str(labels[status]), "count": counts[status],
             "tone": TAG_TONE.get(tags[status], "neutral"), "url": f"{url}?status={status}"} for status in order]


def scan_cadence_data(config, ctx):
    """
    Pro's Scan Cadence widget: the viewer's status rows of enabled policies, worst first, and the most overdue assets.
    The rows are the page's (``compliance.queries.visible_statuses``: assets the viewer may view, archived ones
    hidden, policies naming a hidden asset left out). Unavailable, not zero, while no enabled policy is visible.
    Three queries whatever the number of assets or policies.
    """
    from django.urls import reverse  # noqa: PLC0415 -- kept local, as object_url

    from dojo.pro.compliance import queries as cadence  # noqa: PLC0415 -- app registry
    from dojo.pro.compliance.constants import STATUS_ORDER, STATUS_TAG, CadenceStatus  # noqa: PLC0415

    limit = _limit(config, OPS_WIDGET_DEFAULT_LIMIT)
    policies = cadence.visible_policies(ctx.user).filter(enabled=True).count()
    if not policies:
        raise WidgetUnavailable(_("No enabled Scan Cadence policy covers assets you can view."))
    rows = cadence.visible_statuses(ctx.user).filter(policy__enabled=True)
    totals = rows.aggregate(total=Count("id"), assets=Count("product_id", distinct=True),
                            **{str(status): Count("id", filter=Q(status=status)) for status in STATUS_ORDER})
    page = reverse("pro_scan_cadence")
    overdue = (rows.filter(status=CadenceStatus.OVERDUE)
               .order_by(F("overdue_since").asc(nulls_last=True), F("last_test_at").asc(nulls_first=True),
                         "policy__name", "product__name", "id")
               .values("product_id", "product__name", "policy_id", "policy__name", "status", "overdue_since",
                       "last_test_at")[:limit])
    counts = {str(status): totals[str(status)] for status in STATUS_ORDER}
    return {
        "counts": counts,
        "rows": _status_rows([str(s) for s in STATUS_ORDER], counts,
                             {str(s): CadenceStatus(s).label for s in STATUS_ORDER},
                             {str(s): STATUS_TAG[s] for s in STATUS_ORDER}, page),
        "total": totals["total"], "assets": totals["assets"], "policies": policies, "url": page, "limit": limit,
        "items": [{"product_id": row["product_id"], "product_name": row["product__name"],
                   "policy_id": row["policy_id"], "policy_name": row["policy__name"], "status": row["status"],
                   "overdue_since": iso(row["overdue_since"]), "last_test_at": iso(row["last_test_at"]),
                   "url": f"{page}?asset={row['product_id']}&policy={row['policy_id']}"} for row in overdue],
    }


def ingestion_health_data(config, ctx):
    """
    Pro's Ingestion Health Status widget: the viewer's sources by status, worst first, their open anomalies and the
    sources that need attention. The sources are the page's (``ingestion.queries.visible_sources``: each kind behind
    its own permission, API import streams only for assets the viewer may view, archived ones hidden). Unavailable,
    not zero, without the connector view permission (the page's) or while the check is switched off. Four queries
    whatever the number of sources.
    """
    from django.db.models import Sum  # noqa: PLC0415
    from django.urls import reverse  # noqa: PLC0415

    from dojo.pro.ingestion import queries as health  # noqa: PLC0415 -- app registry
    from dojo.pro.ingestion.constants import ANOMALY_ORDER, STATUS_ORDER, STATUS_TAG, SourceKind, SourceStatus  # noqa: PLC0415
    from dojo.pro.ingestion.models import IngestionHealthSettings  # noqa: PLC0415

    limit = _limit(config, OPS_WIDGET_DEFAULT_LIMIT)
    if not health.can_open(ctx.user):
        raise WidgetUnavailable(_("Ingestion Health needs the connector view permission."))
    if not IngestionHealthSettings.load().enabled:
        raise WidgetUnavailable(_("Ingestion Health checks are switched off."))
    sources = health.visible_sources(ctx.user)
    totals = sources.aggregate(total=Count("id"), open=Sum("open_anomalies"),
                               **{str(status): Count("id", filter=Q(status=status)) for status in STATUS_ORDER})
    attention = (health.with_names(sources).filter(status__in=[str(kind) for kind in ANOMALY_ORDER])
                 .annotate(rank=health.status_rank())
                 .order_by("rank", F("open_anomalies").desc(), "display_name", "id")
                 .values("id", "display_name", "kind", "status", "open_anomalies")[:limit])
    counts = {str(status): totals[str(status)] for status in STATUS_ORDER}
    page = reverse("pro_ingestion_health")
    return {
        "counts": counts,
        "rows": _status_rows([str(s) for s in STATUS_ORDER], counts,
                             {str(s): SourceStatus(s).label for s in STATUS_ORDER},
                             {str(s): STATUS_TAG[s] for s in STATUS_ORDER}, page),
        "total": totals["total"], "open_anomalies": totals["open"] or 0, "url": page, "limit": limit,
        "items": [{"id": row["id"], "name": row["display_name"], "kind": row["kind"],
                   "kind_label": str(SourceKind(row["kind"]).label), "status": row["status"],
                   "status_label": str(SourceStatus(row["status"]).label), "open_anomalies": row["open_anomalies"],
                   "url": reverse("pro_ingestion_anomalies", args=[row["id"]])} for row in attention],
    }


# ------------------------------------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------------------------------------

HANDLERS = {
    "count": count_data,
    "graph": aggregate_data,
    "top_n": top_n_data,
    "risk_matrix": risk_matrix_data,
    "priority_histogram": priority_histogram_data,
    "sla_burndown": sla_burndown_data,
    "aging": aging_data,
    "gauge": gauge_data,
    "velocity": velocity_data,
    "mttr_mttd": mttr_mttd_data,
    "heatmap": heatmap_data,
    "rate_chart": rate_chart_data,
    "scan_coverage": scan_coverage_data,
    "recent_activity": recent_activity_data,
    "my_work": my_work_data,
    "treemap": treemap_data,
    "scan_cadence": scan_cadence_data,
    "ingestion_health": ingestion_health_data,
}
assert set(HANDLERS) | STATIC_WIDGET_TYPES == set(WIDGET_TYPES)  # noqa: S101 -- import-time consistency check


def widget_data(widget, user):
    """
    Data for one widget, computed for ``user``. Raises WidgetConfigError for an invalid config;
    returns an "unavailable" payload when the metric cannot be computed here.
    """
    widget_type = widget.get("type")
    if widget_type not in HANDLERS:
        raise WidgetConfigError(_("This widget type has no data"))
    config = widget.get("config") or {}
    if not isinstance(config, dict):
        raise WidgetConfigError(_("Widget config must be an object"))
    payload = {"type": widget_type, "generated_at": timezone.now().isoformat()}
    try:
        payload.update(HANDLERS[widget_type](config, QueryContext(user)))
        payload["availability"] = "live"
    except WidgetUnavailable as unavailable:
        payload.update({"availability": "unavailable", "reason": str(unavailable.args[0]) if unavailable.args else ""})
    return payload


def validate_config(widget_type, config):
    """
    Validates a widget configuration without querying the database.
    Raises WidgetConfigError if any key or value is invalid.
    """
    if widget_type in STATIC_WIDGET_TYPES:
        if not isinstance(config, dict):
            raise WidgetConfigError(_("Widget config must be an object"))
        return
    if widget_type not in HANDLERS:
        raise WidgetConfigError(_("Unknown widget type: %(type)s") % {"type": str(widget_type)[:40]})
    if not isinstance(config, dict):
        raise WidgetConfigError(_("Widget config must be an object"))

    class _DummyGradeSettings:
        product_grade_a = 90
        product_grade_b = 80
        product_grade_c = 70
        product_grade_d = 60
        product_grade_f = 50

    class _DummyContext:
        def grade_settings(self):
            return _DummyGradeSettings()

    dummy = _DummyContext()
    from dojo.pro.dashboards.filtering import build_q  # noqa: PLC0415

    if widget_type == "count":
        model = _model(config, tuple(MODEL_UNITS))
        measure = config.get("measure") or "rows"
        if measure not in {"rows", "unique_cwes", "unique_vulnerability_ids"}:
            raise WidgetConfigError(_("Unsupported measure: %(m)s") % {"m": str(measure)[:40]})
        if measure != "rows" and model != "finding":
            raise WidgetConfigError(_("Measure is only supported for the finding model."))
        if "color" in config and config["color"] and config["color"] not in COUNT_COLORS:
            raise WidgetConfigError(_("Unsupported count color: %(c)s") % {"c": str(config["color"])[:40]})
        build_q(model, config.get("filters") or {}, dummy)

    elif widget_type == "graph":
        model = _model(config)
        group_by = config.get("group_by") or "severity"
        if group_by not in FINDING_GROUP_BY:
            raise WidgetConfigError(_("Unsupported group by: %(field)s") % {"field": str(group_by)[:40]})
        if (config.get("aggregation") or "count") != "count":
            raise WidgetConfigError(_("Only count aggregation is supported"))
        chart_type = config.get("chart_type") or "bar"
        if chart_type not in CHART_TYPES:
            raise WidgetConfigError(_("Unsupported chart type"))
        measure = config.get("measure") or "rows"
        if measure not in {"rows", "unique_cwes", "unique_vulnerability_ids"}:
            raise WidgetConfigError(_("Unsupported measure: %(m)s") % {"m": str(measure)[:40]})
        if measure != "rows" and model != "finding":
            raise WidgetConfigError(_("Measure is only supported for the finding model."))
        if group_by in DATE_GROUP_BY:
            bucket = config.get("time_bucket") or "month"
            if bucket not in TIME_BUCKETS:
                raise WidgetConfigError(_("Unsupported time bucket"))
        build_q(model, config.get("filters") or {}, dummy)

    elif widget_type == "top_n":
        mode = config.get("mode") or "records"
        if mode == "aggregate":
            group_by = config.get("group_by") or "product"
            if group_by not in TOP_GROUP_LABELS:
                raise WidgetConfigError(_("Unsupported group by"))
            parse_bool(config.get("show_pct", True))
            model = "finding"
        else:
            metric = config.get("metric") or "priority"
            if metric not in TOP_RECORD_METRICS:
                raise WidgetConfigError(_("Unsupported metric"))
            model = TOP_RECORD_METRICS[metric][0]
            _model(config, (model,))
        _limit(config)
        build_q(model, config.get("filters") or {}, dummy)

    elif widget_type == "gauge":
        model = _model(config, tuple(MODEL_UNITS))
        if "warning" in config and config["warning"] is not None:
            parse_int(config["warning"], "warning", 0, 100)
        if "ok" in config and config["ok"] is not None:
            parse_int(config["ok"], "ok", 0, 100)
        if "thresholds" in config and config["thresholds"] is not None:
            thresholds = parse_object(config["thresholds"], "thresholds")
            if "warning" in thresholds and thresholds["warning"] is not None:
                parse_int(thresholds["warning"], "warning", 0, 100)
            if "ok" in thresholds and thresholds["ok"] is not None:
                parse_int(thresholds["ok"], "ok", 0, 100)
        build_q(model, config.get("filters") or {}, dummy)
        build_q(model, config.get("pass_filters") or {}, dummy)

    elif widget_type == "velocity":
        _window(config)
        bucket = config.get("bucket") or config.get("time_bucket") or "week"
        if bucket not in TIME_BUCKETS:
            raise WidgetConfigError(_("Unsupported bucket"))
        build_q("finding", config.get("filters") or {}, dummy)

    elif widget_type == "mttr_mttd":
        _window(config)
        bucket = config.get("bucket") or config.get("time_bucket") or "month"
        if bucket not in TIME_BUCKETS:
            raise WidgetConfigError(_("Unsupported bucket"))
        metric = config.get("metric") or "both"
        if metric not in {"mttr", "mttd", "both"}:
            raise WidgetConfigError(_("Unsupported metric"))
        build_q("finding", config.get("filters") or {}, dummy)

    elif widget_type == "aging":
        _window(config, default=365)
        build_q("finding", config.get("filters") or {}, dummy)

    elif widget_type == "priority_histogram":
        bins = config.get("bins") if "bins" in config else config.get("bin_count")
        if bins is not None:
            parse_int(bins, "bins", 2, MAX_BINS)
        build_q("finding", config.get("filters") or {}, dummy)

    elif widget_type == "sla_burndown":
        _window(config, default=90)
        build_q("finding", config.get("filters") or {}, dummy)

    elif widget_type == "risk_matrix":
        if (config.get("x_dim") or "severity") != "severity":
            raise WidgetConfigError(_("Unsupported matrix dimension"))
        build_q("finding", config.get("filters") or {}, dummy)

    elif widget_type == "heatmap":
        date_field = config.get("date_field") or "mitigated"
        if date_field not in HEATMAP_FIELDS:
            raise WidgetConfigError(_("Unsupported date field"))
        _window(config, default=365)
        build_q("finding", config.get("filters") or {}, dummy)

    elif widget_type == "rate_chart":
        if (config.get("group_by") or "test_type") != "test_type":
            raise WidgetConfigError(_("Unsupported group by"))
        parse_bool(config.get("invert", False), "invert")
        parse_int(config.get("min_denominator") or 1, "min_denominator", 1, 100000)
        build_q("finding", config.get("filters") or {}, dummy)
        build_q("finding", config.get("pass_filters") or {}, dummy)

    elif widget_type == "scan_coverage":
        for w in parse_items(config.get("windows"), "windows", (30, 90, 180, 365)):
            parse_int(w, "windows", 1, MAX_WINDOW_DAYS)
        build_q("product", config.get("filters") or {}, dummy)

    elif widget_type == "recent_activity":
        _limit(config)

    elif widget_type == "my_work":
        parse_list(config.get("buckets") or list(MY_WORK_BUCKETS), MY_WORK_BUCKETS, "bucket")
        _limit(config)

    elif widget_type == "treemap":
        build_q("finding", config.get("filters") or {}, dummy)

    elif widget_type in {"scan_cadence", "ingestion_health"}:
        _limit(config, OPS_WIDGET_DEFAULT_LIMIT)
