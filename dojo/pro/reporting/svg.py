"""
Geometry for server-side SVG charts in HTML reports (no JavaScript in the report, so it prints and archives).

``layout(chart)`` returns plain numbers and strings that ``pro/reporting/output/_chart.html`` draws.
Every label is rendered through Django's auto-escaping; colours come from the chart palette, never from input.
"""
from __future__ import annotations

import math

WIDTH = 720
HEIGHT = 300
LEFT = 56
RIGHT = 16
TOP = 16
BOTTOM = 64
MAX_X_LABELS = 12
LABEL_CHARS = 18


def _nice_max(value):
    if value <= 0:
        return 1
    exponent = math.floor(math.log10(value))
    fraction = value / 10 ** exponent
    for step in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if fraction <= step:
            return step * 10 ** exponent
    return 10 ** (exponent + 1)


def _fmt(value):
    if isinstance(value, float) and not value.is_integer():
        return f"{value:,.1f}"
    return f"{int(value):,}"


def _short(text):
    text = str(text)
    return text if len(text) <= LABEL_CHARS else text[:LABEL_CHARS - 1] + "…"


def layout(chart):
    if chart.unavailable or chart.is_empty:
        return None
    plot_w = WIDTH - LEFT - RIGHT
    plot_h = HEIGHT - TOP - BOTTOM
    n = len(chart.categories)
    secondary = getattr(chart, "secondary", None) or []
    secondary_names = {s.name for s in secondary}
    bar_series = [s for s in chart.series if s.name not in secondary_names] if secondary else chart.series
    if chart.kind == "stacked":
        totals = [sum(s.values[i] or 0 for s in bar_series) for i in range(n)]
    else:
        totals = [max((s.values[i] or 0) for s in bar_series) for i in range(n)]
    top = _nice_max(max(totals) if totals else 0)

    def y(value):
        return TOP + plot_h - (value / top) * plot_h

    ticks = [{"y": round(y(top * i / 4), 1), "label": _fmt(top * i / 4)} for i in range(5)]
    slot = plot_w / max(n, 1)
    every = max(1, math.ceil(n / MAX_X_LABELS))
    x_labels = [{"x": round(LEFT + slot * (i + 0.5), 1), "label": _short(c), "title": str(c)}
                for i, c in enumerate(chart.categories) if i % every == 0]
    result = {"width": WIDTH, "height": HEIGHT, "left": LEFT, "right": WIDTH - RIGHT, "top": TOP,
              "bottom": TOP + plot_h, "ticks": ticks, "x_labels": x_labels, "label_y": TOP + plot_h + 18,
              "bars": [], "lines": [], "unit": chart.unit}
    per_category_colors = getattr(chart, "colors", None)
    if chart.kind in {"bar", "stacked"}:
        bar_w = max(2.0, min(48.0, slot * 0.7))
        for i, category in enumerate(chart.categories):
            x = LEFT + slot * i + (slot - bar_w) / 2
            base = 0
            for s in bar_series:
                value = s.values[i] or 0
                if not value:
                    continue
                y_top = y(base + value)
                y_bottom = y(base)
                color = per_category_colors[i] if per_category_colors and len(chart.series) == 1 else s.color
                result["bars"].append({"x": round(x, 1), "y": round(y_top, 1), "w": round(bar_w, 1),
                                       "h": round(max(y_bottom - y_top, 0.5), 1), "color": color,
                                       "title": f"{category} · {s.name}: {_fmt(value)}"})
                if chart.kind == "stacked":
                    base += value
    else:
        for s in chart.series:
            points = [(round(LEFT + slot * (i + 0.5), 1), round(y(s.values[i] or 0), 1)) for i in range(n)]
            result["lines"].append({
                "color": s.color,
                "points": " ".join(f"{px},{py}" for px, py in points),
                "dots": [{"x": px, "y": py, "title": f"{chart.categories[i]} · {s.name}: {_fmt(s.values[i] or 0)}"}
                         for i, (px, py) in enumerate(points)],
            })
    if secondary:
        sec_totals = [max((s.values[i] or 0) for s in secondary) for i in range(n)]
        sec_top = _nice_max(max(sec_totals) if sec_totals else 0)

        def y_sec(value):
            return TOP + plot_h - (value / sec_top) * plot_h

        for s in secondary:
            points = [(round(LEFT + slot * (i + 0.5), 1), round(y_sec(s.values[i] or 0), 1)) for i in range(n)]
            result["lines"].append({
                "color": s.color,
                "points": " ".join(f"{px},{py}" for px, py in points),
                "dots": [{"x": px, "y": py, "title": f"{chart.categories[i]} · {s.name}: {_fmt(s.values[i] or 0)}"}
                         for i, (px, py) in enumerate(points)],
            })
    legend = []
    if per_category_colors and len(chart.series) == 1:
        legend = [{"label": c, "color": per_category_colors[i]} for i, c in enumerate(chart.categories)]
    else:
        legend = [{"label": s.name, "color": s.color} for s in chart.series]
    result["legend"] = legend
    return result
