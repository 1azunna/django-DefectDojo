"""
Geometry for server-side SVG charts in HTML reports (no JavaScript in the report, so it prints and archives).

``layout(chart)`` returns plain numbers and strings that ``pro/reporting/output/_chart.html`` draws.
Every label is rendered through Django's auto-escaping; colours come from the chart palette, never from input.
"""
from __future__ import annotations

import math
import operator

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


def _line_entries(s, categories, slot, scale):
    """One polyline per run of non-None values, so a missing value draws no point and no dot."""
    runs, run = [], []
    for i in range(len(categories)):
        value = s.values[i]
        if value is None:
            if run:
                runs.append(run)
                run = []
            continue
        run.append((i, round(LEFT + slot * (i + 0.5), 1), round(scale(value), 1)))
    if run:
        runs.append(run)
    return [{
        "color": s.color,
        "points": " ".join(f"{px},{py}" for _i, px, py in run),
        "dots": [{"x": px, "y": py, "title": f"{categories[i]} · {s.name}: {_fmt(s.values[i])}"} for i, px, py in run],
    } for run in runs]


def layout(chart):
    if chart.unavailable or chart.is_empty:
        return None
    secondary = getattr(chart, "secondary", None) or []
    right_margin = LEFT if secondary else RIGHT  # room for the secondary axis labels
    plot_w = WIDTH - LEFT - right_margin
    plot_h = HEIGHT - TOP - BOTTOM
    n = len(chart.categories)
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
    result = {"width": WIDTH, "height": HEIGHT, "left": LEFT, "right": WIDTH - right_margin, "top": TOP,
              "bottom": TOP + plot_h, "ticks": ticks, "ticks_right": [], "x_labels": x_labels,
              "label_y": TOP + plot_h + 18, "bars": [], "lines": [], "unit": chart.unit, "unit_right": ""}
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
            result["lines"].extend(_line_entries(s, chart.categories, slot, y))
    if secondary:
        sec_totals = [max((s.values[i] or 0) for s in secondary) for i in range(n)]
        sec_top = _nice_max(max(sec_totals) if sec_totals else 0)

        def y_sec(value):
            return TOP + plot_h - (value / sec_top) * plot_h

        result["ticks_right"] = [{"y": round(y_sec(sec_top * i / 4), 1), "label": _fmt(sec_top * i / 4)}
                                 for i in range(5)]
        result["unit_right"] = getattr(chart, "secondary_unit", "")

        for s in secondary:
            result["lines"].extend(_line_entries(s, chart.categories, slot, y_sec))
    legend = []
    if per_category_colors and len(chart.series) == 1:
        legend = [{"label": c, "color": per_category_colors[i]} for i, c in enumerate(chart.categories)]
    else:
        legend = [{"label": s.name, "color": s.color} for s in chart.series]
    result["legend"] = legend
    return result


def _worst(row, side):
    s = sum(it["area"] for it in row)
    if s == 0 or side == 0:
        return float("inf")
    max_area = max(it["area"] for it in row)
    min_area = min(it["area"] for it in row)
    if min_area == 0:
        return float("inf")
    return max((side * side * max_area) / (s * s), (s * s) / (side * side * min_area))


def _layout_row(row, r, out):
    s = sum(it["area"] for it in row)
    if r["w"] >= r["h"]:
        col_w = s / r["h"] if r["h"] > 0 else 0
        yy = r["y"]
        for it in row:
            hh = it["area"] / col_w if col_w > 0 else 0
            out.append({"x": r["x"], "y": yy, "w": col_w, "h": hh, "item": it["item"]})
            yy += hh
        return {"x": r["x"] + col_w, "y": r["y"], "w": r["w"] - col_w, "h": r["h"]}
    row_h = s / r["w"] if r["w"] > 0 else 0
    xx = r["x"]
    for it in row:
        ww = it["area"] / row_h if row_h > 0 else 0
        out.append({"x": xx, "y": r["y"], "w": ww, "h": row_h, "item": it["item"]})
        xx += ww
    return {"x": r["x"], "y": r["y"] + row_h, "w": r["w"], "h": r["h"] - row_h}


def _squarify(items, rect):
    total = sum(it.get("value", 0) for it in items)
    if total <= 0 or rect["w"] <= 0 or rect["h"] <= 0:
        return []
    scale = (rect["w"] * rect["h"]) / total
    rest = [
        {"area": it["value"] * scale, "item": it}
        for it in sorted((x for x in items if x.get("value", 0) > 0), key=operator.itemgetter("value"), reverse=True)
    ]
    out = []
    row = []
    r = dict(rect)
    while rest:
        side = min(r["w"], r["h"])
        if side <= 0:
            break
        if not row or _worst([*row, rest[0]], side) <= _worst(row, side):
            row.append(rest.pop(0))
        else:
            r = _layout_row(row, r, out)
            row = []
    if row:
        _layout_row(row, r, out)
    return out


def treemap_layout(width, height, items, *, nested=True):
    group_head = 22
    if not nested:
        return {"tiles": _squarify(items, {"x": 0, "y": 0, "w": width, "h": height}), "groups": []}
    group_items = []
    for g in items:
        val = g.get("value") or sum(c.get("value", 0) for c in g.get("children", []))
        if val > 0:
            group_items.append({**g, "value": val})
    groups = _squarify(group_items, {"x": 0, "y": 0, "w": width, "h": height})
    tiles = []
    for g in groups:
        inner = {
            "x": g["x"] + 2,
            "y": g["y"] + group_head,
            "w": max(0, g["w"] - 4),
            "h": max(0, g["h"] - group_head - 2),
        }
        children = g["item"].get("children") or []
        for tile in _squarify(children, inner):
            tile["group"] = g["item"]
            tiles.append(tile)
    return {"tiles": tiles, "groups": groups}


def treemap(rows, width=WIDTH, height=HEIGHT):
    if not rows:
        return None
    from dojo.pro.reporting.charts import SEVERITIES, SEVERITY_COLORS  # noqa: PLC0415
    layout_res = treemap_layout(width, height, rows, nested=True)
    formatted_groups = [
        {
            "x": round(g["x"], 1),
            "y": round(g["y"], 1),
            "w": round(g["w"], 1),
            "h": round(g["h"], 1),
            "label": g["item"].get("label", ""),
            "title": g["item"].get("label", ""),
        }
        for g in layout_res["groups"]
    ]
    present_severities = set()
    formatted_tiles = []
    for tile in layout_res["tiles"]:
        it = tile["item"]
        sev = it.get("severity", "Info")
        present_severities.add(sev)
        color = SEVERITY_COLORS.get(sev, "#6B7280")
        label = it.get("label", "")
        cnt = it.get("value", 0)
        formatted_tiles.append({
            "x": round(tile["x"], 1),
            "y": round(tile["y"], 1),
            "w": round(tile["w"], 1),
            "h": round(tile["h"], 1),
            "color": color,
            "label": label,
            "title": f"{label}: {cnt} findings ({sev})",
            "show_label": tile["w"] > 48 and tile["h"] > 22,
        })
    legend = [{"label": s, "color": SEVERITY_COLORS[s]} for s in SEVERITIES if s in present_severities]
    return {
        "is_treemap": True,
        "width": width,
        "height": height,
        "groups": formatted_groups,
        "tiles": formatted_tiles,
        "legend": legend,
    }
