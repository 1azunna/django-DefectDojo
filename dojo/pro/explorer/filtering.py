"""
Column filters for the explorer lists (Pro's per-column filter popovers).

A filter is a ``Condition(field, op, value)`` on a *public* column key. Each query function owns a field map
from public keys to ORM lookups (``queries.VULNERABILITY_FIELDS`` ...), so only whitelisted columns can be
filtered and request data never names an ORM path. ``to_q`` turns conditions into ``Q`` objects; on an
aggregated queryset a condition on an annotation becomes a HAVING clause.

Operators (Pro's match modes):
    number  eq / ne / gt / gte / lt / lte  ("Equals", "Not Equals", "Greater Than", ...)
    date    on / before / after
    bool    is                              (Yes / No; NULL, i.e. not enriched, matches neither)
    select  is                              (single choice)
    multi   in / not_in                     (Include / Exclude)
    text    contains
"""
from __future__ import annotations

import datetime
import math
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from django.db.models import Q
from django.utils.translation import gettext_lazy as _

NUMBER_OPS = ("eq", "ne", "gt", "gte", "lt", "lte")
DATE_OPS = ("on", "before", "after")
LOOKUP = {
    "eq": "exact", "gt": "gt", "gte": "gte", "lt": "lt", "lte": "lte",
    "on": "exact", "before": "lt", "after": "gt", "is": "exact", "in": "in", "contains": "icontains",
}
NEGATED = {"ne": "exact", "not_in": "in"}
# Pro's match-mode labels, for the filter popovers.
NUMBER_OP_LABELS = (("eq", _("Equals")), ("ne", _("Not Equals")), ("gt", _("Greater Than")),
                    ("gte", _("Greater Than or Equal To")), ("lt", _("Less Than")), ("lte", _("Less Than or Equal To")))
DATE_OP_LABELS = (("on", _("Date is")), ("before", _("Date is before")), ("after", _("Date is after")))


def filter_widget_context():
    return {"number_ops": NUMBER_OP_LABELS, "date_ops": DATE_OP_LABELS}


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: Any


def to_q(condition: Condition, field_map: dict[str, str]) -> Q:
    lookup = field_map[condition.field]
    if condition.op in NEGATED:
        return ~Q(**{f"{lookup}__{NEGATED[condition.op]}": condition.value})
    return Q(**{f"{lookup}__{LOOKUP[condition.op]}": condition.value})


def apply_conditions(queryset, conditions, field_map):
    for condition in conditions:
        if condition.field in field_map:
            queryset = queryset.filter(to_q(condition, field_map))
    return queryset


# --------------------------------------------------------------------------------------------------
# Request parsing (shared by the list views)
# --------------------------------------------------------------------------------------------------

@dataclass
class Column:

    """One table column: header label, sort key and filter widget."""

    key: str
    label: str
    sort: str | None = None
    kind: str | None = None          # select | multi | number | bool | date | text | None
    options: tuple = ()              # multi: ((value, label), ...)
    scale: float = 1.0               # number: stored value = UI value / scale (EPSS is shown as a percentage)
    filter_label: str = ""           # optional caption inside the popover
    placeholder: str = ""
    css: str = ""
    default_hidden: bool = False     # off until the viewer turns it on in the Columns chooser
    # Filled by parse_columns() for the template:
    state: dict = field(default_factory=dict)

    @property
    def params(self):
        if self.kind in {"number", "date"}:
            return (self.key, f"{self.key}_op")
        if self.kind == "multi":
            return (self.key, f"{self.key}_mode")
        return (self.key,)


def _number(raw):
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _date(raw):
    try:
        return datetime.date.fromisoformat(str(raw))
    except (TypeError, ValueError):
        return None


def parse_column(column: Column, data) -> Condition | None:
    """Validate one column's GET parameters; invalid input is ignored, never trusted."""
    kind = column.kind
    if kind == "multi":
        allowed = {str(value) for value, _label in column.options}
        values = [v for v in data.getlist(column.key) if v in allowed]
        mode = data.get(f"{column.key}_mode") or "include"
        column.state = {"values": values, "mode": "exclude" if mode == "exclude" else "include", "active": bool(values)}
        if values:
            return Condition(column.key, "not_in" if mode == "exclude" else "in", values)
        return None
    if kind == "select":
        allowed = {str(value) for value, _label in column.options}
        raw = data.get(column.key) or ""
        value = raw if raw in allowed else ""
        column.state = {"value": value, "active": bool(value)}
        if value:
            return Condition(column.key, "is", value)
        return None
    if kind == "number":
        op = data.get(f"{column.key}_op") or "eq"
        op = op if op in NUMBER_OPS else "eq"
        raw = (data.get(column.key) or "").strip()
        value = _number(raw) if raw else None
        column.state = {"value": raw if value is not None else "", "op": op, "active": value is not None}
        if value is not None:
            return Condition(column.key, op, value / column.scale)
        return None
    if kind == "date":
        op = data.get(f"{column.key}_op") or "on"
        op = op if op in DATE_OPS else "on"
        value = _date(data.get(column.key))
        column.state = {"value": value.isoformat() if value else "", "op": op, "active": value is not None}
        if value is not None:
            return Condition(column.key, op, value)
        return None
    if kind == "bool":
        raw = (data.get(column.key) or "").lower()
        value = {"true": True, "false": False}.get(raw)
        column.state = {"value": raw if value is not None else "", "active": value is not None}
        if value is not None:
            return Condition(column.key, "is", value)
        return None
    if kind == "text":
        raw = (data.get(column.key) or "").strip()[:200]
        column.state = {"value": raw, "active": bool(raw)}
        if raw:
            return Condition(column.key, "contains", raw)
        return None
    column.state = {"active": False}
    return None


def parse_columns(columns, data):
    """Conditions for every filterable column, plus the template state (hidden inputs, clear links)."""
    conditions = []
    for column in columns:
        condition = parse_column(column, data)
        if condition is not None:
            conditions.append(condition)
    for column in columns:
        keep = query_without(data, *column.params)
        column.state["hidden"] = keep
        column.state["clear_query"] = urlencode(keep)
    return conditions


def query_without(data, *keys):
    """The current GET parameters minus ``keys`` (and the page), as a list of pairs for urlencode."""
    drop = {*keys, "page"}
    return [(key, value) for key, values in data.lists() if key not in drop for value in values]
