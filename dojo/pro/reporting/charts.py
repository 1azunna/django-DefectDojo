"""
Chart blocks: real aggregations over the requesting user's authorized findings, one grouped query per chart.

Each chart returns a ``ChartData`` (categories x series). ``svg.layout`` turns it into geometry for the
self-contained HTML report; CSV, JSON and Excel output write the same series as a table. Keys and labels
follow Pro's chart catalogue.
"""
from __future__ import annotations

import datetime
from dataclasses import dataclass, field

from django.db.models import Avg, Count, DateField, DurationField, ExpressionWrapper, F, Max, Min, Q, Value
from django.db.models.functions import Cast, Floor, TruncDay, TruncMonth, TruncWeek, TruncYear
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.reporting.constants import SEVERITIES, Variable

SEVERITY_COLORS = {"Critical": "#E5484D", "High": "#F97316", "Medium": "#EAB308", "Low": "#5A83C9", "Info": "#6B7280"}
RISK_COLORS = {RiskBand.URGENT: "#E5484D", RiskBand.NEEDS_ACTION: "#F97316", RiskBand.MEDIUM: "#EAB308",
               RiskBand.LOW: "#62A744"}
STATUS_COLORS = {"Active": "#6390DD", "Mitigated": "#FF7E18", "Risk Accepted": "#FFC408"}
SINGLE = "#06B6D4"
PINK = "#EC4899"
UNSCORED = "#9CA3AF"
NOISE_COLORS = {
    "Actionable Finding": "#6B7280",
    "Duplicate": "#EC4899",
    "False Positive": "#1E97A6",
    "Reimport Automation": "#06B6D4",
}
HOURS_SAVED_COLOR = "#EAB308"

OPEN = Q(active=True, is_mitigated=False, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
FINDING_VARIABLES = {
    Variable.ORGANIZATION: "test__engagement__product__prod_type_id",
    Variable.ASSET: "test__engagement__product_id",
    Variable.ENGAGEMENT: "test__engagement_id",
    Variable.TEST: "test_id",
}
TEST_VARIABLES = {
    Variable.ORGANIZATION: "engagement__product__prod_type_id",
    Variable.ASSET: "engagement__product_id",
    Variable.ENGAGEMENT: "engagement_id",
    Variable.TEST: "id",
}


@dataclass
class Series:
    name: str
    color: str
    values: list


@dataclass
class ChartData:
    kind: str                      # "bar" (one value per category), "stacked" or "line"
    categories: list
    series: list = field(default_factory=list)
    secondary: list = field(default_factory=list)
    unit: str = ""                 # "days", "" (count) ...
    secondary_unit: str = ""       # "hours", ...
    x_label: str = ""
    note: str = ""                 # what the chart counts, shown under it
    unavailable: str = ""          # reason the chart cannot be drawn (e.g. risk scoring not configured)

    @property
    def is_empty(self):
        # A line draws a point at 0 (a same-day fix is 0.0 days); a bar of 0 draws nothing. None is a missing value
        if self.kind == "line":
            return not self.categories or not any(any(v is not None for v in s.values) for s in self.series)
        return not self.categories or not any(any(v for v in s.values) for s in self.series)

    def table(self):
        """(columns, rows) for CSV / JSON / Excel and the HTML data table."""
        columns = [self.x_label or str(_("Category"))] + [s.name for s in self.series]
        rows = [[category] + [s.values[i] for s in self.series] for i, category in enumerate(self.categories)]
        return columns, rows


def _bucket(date_range):
    """Pro's buckets: <=30 days by day, 90 and 365 by week, 180 by month, all time by year."""
    if date_range and date_range <= 30:
        return TruncDay, "day"
    if date_range in {90, 365}:
        return TruncWeek, "week"
    if date_range and date_range <= 180:
        return TruncMonth, "month"
    return TruncYear, "year"


def _label(value, unit):
    if value is None:
        return ""
    if isinstance(value, datetime.datetime):
        value = value.date()
    if unit == "year":
        return str(value.year)
    if unit == "month":
        return value.strftime("%Y-%m")
    return value.isoformat()


def _since(date_range, today):
    return today - datetime.timedelta(days=date_range) if date_range else None


def _by_bucket(queryset, date_path, date_range, series_field, series_values, colors, *, extra=None):
    """Counts per (bucket, series value): one GROUP BY query."""
    trunc, unit = _bucket(date_range)
    rows = (queryset.annotate(bucket=trunc(date_path)).values("bucket", series_field)
            .annotate(n=Count("id")).order_by("bucket"))
    if extra is not None:
        rows = rows.filter(extra)
    buckets, counts = [], {}
    for row in rows:
        label = _label(row["bucket"], unit)
        if label not in counts:
            buckets.append(label)
            counts[label] = {}
        counts[label][row[series_field]] = counts[label].get(row[series_field], 0) + row["n"]
    series = [Series(str(name), colors.get(name, SINGLE), [counts[b].get(name, 0) for b in buckets])
              for name in series_values]
    return buckets, series, unit


def severity_over_time(ctx):
    qs = ctx.findings().filter(active=True)
    buckets, series, unit = _by_bucket(qs, "date", ctx.date_range, "severity", SEVERITIES, SEVERITY_COLORS)
    return ChartData("stacked", buckets, series, x_label=str(_("Date found")),
                     note=_("Active findings by the %(unit)s they were found, split by severity.") % {"unit": unit})


def status_over_time(ctx):
    trunc, unit = _bucket(ctx.date_range)
    rows = (ctx.findings().annotate(bucket=trunc("date")).values("bucket")
            .annotate(active=Count("id", filter=Q(active=True)),
                      mitigated=Count("id", filter=Q(is_mitigated=True)),
                      accepted=Count("id", filter=Q(risk_accepted=True)))
            .order_by("bucket"))
    rows = list(rows)
    buckets = [_label(r["bucket"], unit) for r in rows]
    series = [Series("Active", STATUS_COLORS["Active"], [r["active"] for r in rows]),
              Series("Mitigated", STATUS_COLORS["Mitigated"], [r["mitigated"] for r in rows]),
              Series("Risk Accepted", STATUS_COLORS["Risk Accepted"], [r["accepted"] for r in rows])]
    return ChartData("stacked", buckets, series, x_label=str(_("Date found")),
                     note=_("Findings by the %(unit)s they were found and their current status.") % {"unit": unit})


def _avg_age(queryset, group_field, today):
    age = ExpressionWrapper(Value(today, output_field=DateField()) - F("date"), output_field=DurationField())
    return {row[group_field]: row["avg"] for row in
            queryset.values(group_field).annotate(avg=Avg(age)).order_by()}


def _days(duration):
    if duration is None:
        return 0
    if isinstance(duration, datetime.timedelta):
        return round(duration.total_seconds() / 86400, 1)
    return round(float(duration), 1)


def active_age_by_severity(ctx):
    averages = _avg_age(ctx.findings().filter(active=True), "severity", ctx.today)
    present = [s for s in SEVERITIES if s in averages]
    series = [Series(str(_("Average age")), SINGLE, [_days(averages[s]) for s in present])]
    chart = ChartData("bar", present, series, unit="days", x_label=str(_("Severity")),
                      note=_("Average days since active findings were found, by severity."))
    chart.colors = [SEVERITY_COLORS[s] for s in present]
    return chart


def active_age_by_risk(ctx):
    if not ctx.risk_available:
        return _risk_unavailable(_("Average Finding Age by Risk"))
    averages = _avg_age(ctx.findings().filter(active=True, pro_priority__risk__isnull=False),
                        "pro_priority__risk", ctx.today)
    present = [r for r in RiskBand.values if r in averages]
    series = [Series(str(_("Average age")), SINGLE, [_days(averages[r]) for r in present])]
    chart = ChartData("bar", present, series, unit="days", x_label=str(_("Risk")),
                      note=_("Average days since active findings were found, by risk."))
    chart.colors = [RISK_COLORS[r] for r in present]
    return chart


def average_time_to_remediation(ctx):
    trunc, unit = _bucket(ctx.date_range)
    qs = ctx.findings(date_path="mitigated__date").filter(is_mitigated=True, mitigated__isnull=False)
    duration = ExpressionWrapper(Cast("mitigated", DateField()) - F("date"), output_field=DurationField())
    rows = list(qs.annotate(bucket=trunc("mitigated")).values("bucket").annotate(avg=Avg(duration))
                .order_by("bucket"))
    buckets = [_label(r["bucket"], unit) for r in rows]
    series = [Series(str(_("Average days to remediate")), PINK, [_days(r["avg"]) for r in rows])]
    return ChartData("line", buckets, series, unit="days", x_label=str(_("Date mitigated")),
                     note=_("Average days from the date found to the date mitigated, by the %(unit)s of mitigation.")
                     % {"unit": unit})


def findings_fixed(ctx):
    qs = ctx.findings(date_path="mitigated__date").filter(is_mitigated=True, mitigated__isnull=False)
    buckets, series, unit = _by_bucket(qs, "mitigated", ctx.date_range, "severity", SEVERITIES, SEVERITY_COLORS)
    return ChartData("stacked", buckets, series, x_label=str(_("Date mitigated")),
                     note=_("Mitigated findings by the %(unit)s they were mitigated, split by severity.")
                     % {"unit": unit})


def tests_performed(ctx):
    trunc, unit = _bucket(ctx.date_range)
    rows = list(ctx.tests().annotate(bucket=trunc("created")).values("bucket").annotate(n=Count("id"))
                .order_by("bucket"))
    buckets = [_label(r["bucket"], unit) for r in rows]
    return ChartData("bar", buckets, [Series(str(_("Tests")), SINGLE, [r["n"] for r in rows])],
                     x_label=str(_("Date created")),
                     note=_("Tests created (imported or added) per %(unit)s.") % {"unit": unit})


def assets_tested(ctx):
    trunc, unit = _bucket(ctx.date_range)
    rows = list(ctx.tests().annotate(bucket=trunc("created")).values("bucket")
                .annotate(n=Count("engagement__product_id", distinct=True)).order_by("bucket"))
    buckets = [_label(r["bucket"], unit) for r in rows]
    return ChartData("bar", buckets, [Series(str(_("Assets")), SINGLE, [r["n"] for r in rows])],
                     x_label=str(_("Date tested")),
                     note=_("Distinct assets with at least one test created per %(unit)s.") % {"unit": unit})


def _risk_unavailable(title):
    return ChartData("bar", [], [], unavailable=_(
        "%(title)s needs risk scores, and no finding has been scored by a prioritization engine yet.")
        % {"title": title})


def total_by_risk_category(ctx):
    if not ctx.risk_available:
        return _risk_unavailable(_("Total Findings by Risk Category"))
    counts = dict(ctx.findings().filter(active=True).values_list("pro_priority__risk").annotate(n=Count("id"))
                  .order_by())
    present = [r for r in RiskBand.values if counts.get(r)]
    categories = list(present)
    values = [counts[r] for r in present]
    colors = [RISK_COLORS[r] for r in present]
    if counts.get(None):
        categories.append(str(_("Not scored")))
        values.append(counts[None])
        colors.append(UNSCORED)
    chart = ChartData("bar", categories, [Series(str(_("Active findings")), SINGLE, values)],
                      x_label=str(_("Risk")), note=_("Active findings by risk band."))
    chart.colors = colors
    return chart


def priority_distribution(ctx):
    if not ctx.risk_available:
        return _risk_unavailable(_("Finding Priority Distribution"))
    qs = ctx.findings().filter(active=True, pro_priority__priority__isnull=False)
    top = qs.aggregate(m=Max("pro_priority__priority"))["m"] or 0
    width = max(1, int(-(-top // 10))) if top else 1
    rows = list(qs.annotate(bin=Floor(F("pro_priority__priority") / width)).values("bin").annotate(n=Count("id"))
                .order_by("bin"))
    counts = {int(r["bin"]): r["n"] for r in rows}
    last = max(counts) if counts else -1
    categories = [f"{i * width}-{(i + 1) * width}" for i in range(last + 1)]
    values = [counts.get(i, 0) for i in range(last + 1)]
    return ChartData("bar", categories, [Series(str(_("Active findings")), SINGLE, values)],
                     x_label=str(_("Priority")), note=_("Active findings by priority range."))


def open_findings_over_time(ctx):
    """
    Findings open at the end of each bucket: found by then, not mitigated by then, and not currently a
    duplicate, false positive, out of scope or risk accepted. Status history is not recorded, so a finding's
    current false positive / duplicate / out-of-scope / risk-accepted state is applied to every bucket.
    One aggregate query.
    """
    _trunc, unit = _bucket(ctx.date_range)
    base = ctx.findings(date_path=None).filter(false_p=False, duplicate=False, out_of_scope=False,
                                               risk_accepted=False)
    since = _since(ctx.date_range, ctx.today)
    start = since or base.aggregate(m=Min("date"))["m"]
    if start is None:
        return ChartData("line", [], [], x_label=str(_("Date")))
    ends = _bucket_ends(start, ctx.today, unit)
    aggregates = {}
    for i, end in enumerate(ends):
        open_at = Q(date__lte=end) & (Q(mitigated__isnull=True) | Q(mitigated__date__gt=end))
        aggregates[f"b{i}"] = Count("id", filter=open_at)
    totals = base.aggregate(**aggregates) if aggregates else {}
    categories = [_label(end, unit) for end in ends]
    values = [totals.get(f"b{i}", 0) for i in range(len(ends))]
    return ChartData("line", categories, [Series(str(_("Open findings")), SINGLE, values)],
                     x_label=str(_("Date")),
                     note=_("Findings open at the end of each %(unit)s: found by then, not mitigated by then, and "
                            "not currently a false positive, duplicate, out of scope or risk accepted.")
                     % {"unit": unit})


def _bucket_ends(start, today, unit, limit=60):
    ends = []
    cursor = start
    while cursor <= today and len(ends) < limit * 4:
        if unit == "day":
            end = cursor
            cursor += datetime.timedelta(days=1)
        elif unit == "week":
            end = cursor + datetime.timedelta(days=6 - cursor.weekday())
            cursor = end + datetime.timedelta(days=1)
        elif unit == "month":
            nxt = (cursor.replace(day=1) + datetime.timedelta(days=32)).replace(day=1)
            end = nxt - datetime.timedelta(days=1)
            cursor = nxt
        else:
            end = datetime.date(cursor.year, 12, 31)
            cursor = datetime.date(cursor.year + 1, 1, 1)
        ends.append(min(end, today))
    return ends[-limit:]


def _past_sla(ctx, group_field, label):
    qs = ctx.findings(date_path=None).filter(OPEN, sla_expiration_date__lt=ctx.today)
    rows = list(qs.values(group_field).annotate(n=Count("id")).order_by("-n", group_field)[:15])
    categories = [r[group_field] or "" for r in rows]
    return ChartData("bar", categories, [Series(str(_("Findings past SLA")), PINK, [r["n"] for r in rows])],
                     x_label=label, note=_("Open findings whose SLA expiration date has passed (top 15)."))


def past_sla_by_asset(ctx):
    return _past_sla(ctx, "test__engagement__product__name", str(_("Asset")))


def past_sla_by_organization(ctx):
    return _past_sla(ctx, "test__engagement__product__prod_type__name", str(_("Organization")))


def past_sla_by_severity_by_asset(ctx):
    qs = ctx.findings(date_path=None).filter(OPEN, sla_expiration_date__lt=ctx.today)
    top = [r["test__engagement__product__name"] for r in
           qs.values("test__engagement__product__name").annotate(n=Count("id")).order_by("-n")[:15]]
    rows = qs.filter(test__engagement__product__name__in=top).values(
        "test__engagement__product__name", "severity").annotate(n=Count("id")).order_by()
    counts = {}
    for r in rows:
        counts.setdefault(r["test__engagement__product__name"], {})[r["severity"]] = r["n"]
    series = [Series(s, SEVERITY_COLORS[s], [counts.get(a, {}).get(s, 0) for a in top]) for s in SEVERITIES]
    return ChartData("stacked", top, series, x_label=str(_("Asset")),
                     note=_("Open findings past their SLA expiration date by asset (top 15), split by severity."))


def noise_reduction_by_category(ctx):
    from dojo.pro.insights.constants import NOISE_CATEGORIES  # noqa: PLC0415
    from dojo.pro.insights.queries import _noise_aggregates, noise_annotated  # noqa: PLC0415

    qs = noise_annotated(ctx.findings())
    totals = qs.aggregate(**_noise_aggregates())
    values = [totals["act"], totals["dup"], totals["fp"], totals["ria"]]
    categories = [str(c) for c in NOISE_CATEGORIES]
    series = [Series(str(_("Findings")), SINGLE, values)]
    chart = ChartData("bar", categories, series, x_label=str(_("Category")),
                      note=str(_("Findings by how they were handled: duplicates, false positives and findings closed by reimport are noise.")))
    chart.colors = [NOISE_COLORS[c] for c in NOISE_CATEGORIES]
    return chart


def noise_reduction_hours_saved(ctx):
    from dojo.pro.insights.models import InsightsSettings  # noqa: PLC0415
    from dojo.pro.insights.queries import (  # noqa: PLC0415
        _DUPLICATE,
        _FALSE_POSITIVE,
        _REIMPORT,
        noise_annotated,
    )

    trunc, unit = _bucket(ctx.date_range)
    qs = noise_annotated(ctx.findings())
    rows = list(qs.annotate(bucket=trunc("date")).values("bucket")
                .annotate(
                    dup=Count("id", filter=_DUPLICATE),
                    fp=Count("id", filter=_FALSE_POSITIVE),
                    ria=Count("id", filter=_REIMPORT),
                )
                .order_by("bucket"))
    buckets = [_label(r["bucket"], unit) for r in rows]
    dup_vals = [r["dup"] for r in rows]
    fp_vals = [r["fp"] for r in rows]
    ria_vals = [r["ria"] for r in rows]

    settings = InsightsSettings.load()
    hours_per_finding = settings.hours_per_finding
    hours_saved = [round(hours_per_finding * (r["dup"] + r["fp"] + r["ria"]), 2) for r in rows]

    hours_series = Series(str(_("Hours Saved (Estimated)")), HOURS_SAVED_COLOR, hours_saved)
    series = [
        Series(str(_("Duplicate")), NOISE_COLORS["Duplicate"], dup_vals),
        Series(str(_("False Positive")), NOISE_COLORS["False Positive"], fp_vals),
        Series(str(_("Reimport Automation")), NOISE_COLORS["Reimport Automation"], ria_vals),
        hours_series,
    ]
    secondary = [hours_series]
    note = str(_("Hours are estimated at %(minutes)s minutes per suppressed finding (Program Insights estimates).")) % {
        "minutes": settings.minutes_saved_per_finding,
    }
    return ChartData("stacked", buckets, series, secondary=secondary, x_label=str(_("Date found")),
                     unit=str(_("findings")), secondary_unit=str(_("hours")), note=note)


def average_risk_over_time(ctx):
    if not ctx.risk_available:
        return _risk_unavailable(_("Average Risk Over Time"))
    trunc, unit = _bucket(ctx.date_range)
    qs = ctx.findings().filter(active=True, pro_priority__risk_score__isnull=False)
    rows = list(qs.annotate(bucket=trunc("date")).values("bucket")
                .annotate(ar=Avg("pro_priority__risk_score")).order_by("bucket"))
    buckets = [_label(r["bucket"], unit) for r in rows]
    values = [round(float(r["ar"]), 2) if r["ar"] is not None else 0.0 for r in rows]
    series = [Series(str(_("Average risk score")), SINGLE, values)]
    return ChartData("line", buckets, series, unit="score", x_label=str(_("Date found")),
                     note=str(_("Mean current risk score (0-100) of open findings, by when they were found.")))


@dataclass(frozen=True)
class ChartSpec:
    key: str
    label: str
    model: str
    build: object
    is_time_series: bool = False


def _spec(key, label, model, build, *, series=False):
    return ChartSpec(key, label, model, build, is_time_series=series)


CHARTS = {spec.key: spec for spec in (
    _spec("severity_over_time", _("Active Findings by Severity"), "finding", severity_over_time, series=True),
    _spec("status_over_time", _("Active, Mitigated, and Risk Accepted Findings"), "finding", status_over_time, series=True),
    _spec("active_age_by_severity", _("Average Finding Age by Severity"), "finding", active_age_by_severity),
    _spec("active_age_by_risk", _("Average Finding Age by Risk"), "finding", active_age_by_risk),
    _spec("average_time_to_remediation", _("Average Time to Remediation"), "finding", average_time_to_remediation, series=True),
    _spec("findings_fixed", _("Findings Fixed Over Time"), "finding", findings_fixed, series=True),
    _spec("tests_performed", _("Tests Performed Over Time"), "finding", tests_performed, series=True),
    _spec("total_by_risk_category", _("Total Findings by Risk Category"), "finding", total_by_risk_category),
    _spec("priority_distribution", _("Finding Priority Distribution"), "finding", priority_distribution),
    _spec("open_findings_over_time", _("Open Findings Over Time"), "finding", open_findings_over_time, series=True),
    _spec("noise_reduction_by_category", _("Noise Reduction by Category"), "finding", noise_reduction_by_category),
    _spec("noise_reduction_hours_saved", _("Noise Reduction / Hours Saved Over Time"), "finding", noise_reduction_hours_saved, series=True),
    _spec("average_risk_over_time", _("Average Risk Over Time"), "finding", average_risk_over_time, series=True),
    _spec("past_sla_by_asset", _("Findings Past SLA by Asset"), "asset", past_sla_by_asset),
    _spec("past_sla_by_organization", _("Findings Past SLA by Organization"), "asset", past_sla_by_organization),
    _spec("past_sla_by_severity_by_asset", _("Severity of Findings Past SLA by Asset"), "asset", past_sla_by_severity_by_asset),
    _spec("assets_tested", _("Assets Tested Over Time"), "asset", assets_tested, series=True),
)}
CHART_CHOICES = [(spec.key, spec.label) for spec in CHARTS.values()]


class ChartContext:

    """The data a chart may read: the user's authorized findings and tests, narrowed by variables and date."""

    def __init__(self, user, variables, scope, date_range, today=None, *, risk_available=True):
        self.user = user
        self.variables = variables
        self.scope = scope
        self.date_range = date_range
        self.today = today or timezone.localdate()
        self.risk_available = risk_available

    def _narrow(self, qs, paths):
        for variable in self.variables:
            value = self.scope.value(variable) if self.scope else None
            if variable in paths:
                if value is None:
                    return qs.none()
                qs = qs.filter(**{paths[variable]: value})
        return qs

    def findings(self, date_path="date"):
        from dojo.pro.reporting.registry import base_queryset  # noqa: PLC0415 -- lazy import, avoids circular dependency
        qs = self._narrow(base_queryset("finding", self.user).order_by(), FINDING_VARIABLES)
        since = _since(self.date_range, self.today)
        if since and date_path:
            qs = qs.filter(**{date_path + "__gte": since})
        return qs

    def tests(self):
        from dojo.pro.reporting.registry import base_queryset  # noqa: PLC0415 -- lazy import, avoids circular dependency
        qs = self._narrow(base_queryset("test", self.user).order_by(), TEST_VARIABLES)
        since = _since(self.date_range, self.today)
        if since:
            qs = qs.filter(created__date__gte=since)
        return qs
