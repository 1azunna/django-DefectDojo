"""
Conditions and templates of the Triage Engine.

A condition row is ``{"path": "finding.severity", "op": "eq", "value": "High"}`` (Pro's shape). Every path
is a whitelisted field of a finding or of its test / engagement / asset / organization, with a type that
decides which operators apply. Rows are evaluated two ways that must agree:

* ``condition_q(row, now)`` compiles a row to a ``Q`` on ``Finding`` (SQL pushdown), or returns None when
  the row cannot be expressed in SQL (``matches``: user regexes run in Python only, behind the guards in
  ``check_regex``);
* ``evaluate(row, finding, now)`` evaluates the same row on a loaded ``Finding``.

Comparisons are case-insensitive for text, numeric for numbers and by calendar day for dates. A missing
value (NULL) never satisfies a positive operator and always satisfies its negation, in both evaluators.

Templates (``{{ finding.title }}``) substitute whitelisted tokens only; anything else stays literal. There
is no attribute access and no format-string evaluation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from functools import reduce
from operator import and_, or_

from django.conf import settings
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.pro.rules.constants import (
    MAX_TEMPLATE_LENGTH,
    REGEX_MAX_COMBINATIONS,
    REGEX_MAX_COMBINATIONS_OPEN,
    REGEX_MAX_LENGTH,
    REGEX_MAX_SUBJECT,
)

STRING, SELECT, NUMBER, DATE, DATETIME, BOOLEAN, LIST = "string", "select", "number", "date", "datetime", "boolean", "list"
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
RISK_BANDS = ("Urgent", "Needs Action", "Medium", "Low")
CRITICALITIES = ("very high", "high", "medium", "low", "very low", "none")


@dataclass(frozen=True)
class Field:
    path: str
    label: str
    type: str
    lookup: str  # ORM lookup on Finding
    choices: tuple = ()
    group: str = "finding"


def _f(path, label, kind, lookup, choices=(), group="finding"):
    return Field(path, label, kind, lookup, choices, group)


FIELDS = {f.path: f for f in (
    _f("finding.title", _("Title"), STRING, "title"),
    _f("finding.severity", _("Severity"), SELECT, "severity", SEVERITIES),
    _f("finding.risk", _("Risk"), SELECT, "pro_priority__risk", RISK_BANDS),
    _f("finding.priority", _("Priority"), NUMBER, "pro_priority__priority"),
    _f("finding.cvssv3_score", _("CVSS v3 Score"), NUMBER, "cvssv3_score"),
    _f("finding.cvssv4_score", _("CVSS v4 Score"), NUMBER, "cvssv4_score"),
    _f("finding.epss_score", _("EPSS Score"), NUMBER, "epss_score"),
    _f("finding.epss_percentile", _("EPSS Percentile"), NUMBER, "epss_percentile"),
    _f("finding.known_exploited", _("Known Exploited (KEV)"), BOOLEAN, "known_exploited"),
    _f("finding.ransomware_used", _("Used in Ransomware"), BOOLEAN, "ransomware_used"),
    _f("finding.kev_date", _("KEV Date Added"), DATE, "kev_date"),
    _f("finding.fix_available", _("Fix Available"), BOOLEAN, "fix_available"),
    _f("finding.active", _("Active"), BOOLEAN, "active"),
    _f("finding.verified", _("Verified"), BOOLEAN, "verified"),
    _f("finding.false_p", _("False Positive"), BOOLEAN, "false_p"),
    _f("finding.duplicate", _("Duplicate"), BOOLEAN, "duplicate"),
    _f("finding.is_mitigated", _("Mitigated"), BOOLEAN, "is_mitigated"),
    _f("finding.out_of_scope", _("Out of Scope"), BOOLEAN, "out_of_scope"),
    _f("finding.risk_accepted", _("Risk Accepted"), BOOLEAN, "risk_accepted"),
    _f("finding.under_review", _("Under Review"), BOOLEAN, "under_review"),
    _f("finding.date", _("Discovered On"), DATE, "date"),
    _f("finding.mitigated", _("Mitigated On"), DATETIME, "mitigated"),
    _f("finding.sla_expiration_date", _("SLA Expiration Date"), DATE, "sla_expiration_date"),
    _f("finding.cwe", _("CWE"), NUMBER, "cwe"),
    _f("finding.vulnerability_ids", _("Vulnerability IDs"), LIST, "vulnerability_ids"),
    _f("finding.tags", _("Tags"), LIST, "tags__name"),
    _f("finding.file_path", _("File Path"), STRING, "file_path"),
    _f("finding.line", _("Line"), NUMBER, "line"),
    _f("finding.component_name", _("Component Name"), STRING, "component_name"),
    _f("finding.component_version", _("Component Version"), STRING, "component_version"),
    _f("finding.service", _("Service"), STRING, "service"),
    _f("finding.unique_id_from_tool", _("Unique ID From Tool"), STRING, "unique_id_from_tool"),
    _f("finding.vuln_id_from_tool", _("Vulnerability ID From Tool"), STRING, "vuln_id_from_tool"),
    _f("finding.hash_code", _("Hash Code"), STRING, "hash_code"),
    _f("finding.description", _("Description"), STRING, "description"),
    _f("finding.mitigation", _("Mitigation"), STRING, "mitigation"),
    _f("finding.impact", _("Impact"), STRING, "impact"),
    _f("test.scan_type", _("Scan Type"), STRING, "test__test_type__name", group="test"),
    _f("engagement.name", _("Engagement Name"), STRING, "test__engagement__name", group="engagement"),
    _f("product.name", _("Asset Name"), STRING, "test__engagement__product__name", group="asset"),
    _f("product.business_criticality", _("Asset Criticality"), SELECT, "test__engagement__product__business_criticality",
       CRITICALITIES, group="asset"),
    _f("product.internet_accessible", _("Asset Internet Accessible"), BOOLEAN,
       "test__engagement__product__internet_accessible", group="asset"),
    _f("product.external_audience", _("Asset External Audience"), BOOLEAN,
       "test__engagement__product__external_audience", group="asset"),
    _f("product.tags", _("Asset Tags"), LIST, "test__engagement__product__tags__name", group="asset"),
    _f("product_type.name", _("Organization Name"), STRING, "test__engagement__product__prod_type__name",
       group="organization"),
    _f("ctx.changed_fields", _("Changed Fields"), LIST, None, group="context"),
)}


# A webhook item's named field (Fields of "On an Inbound Webhook"); compared as text, evaluated in Python only.
WEBHOOK_FIELD = re.compile(r"^webhook\.fields\.([a-z][a-z0-9_]{0,49})$")


def field_for(path):
    """The Field of a condition path: a whitelisted finding path or ``webhook.fields.<name>``, else None."""
    field = FIELDS.get(path)
    if field is None and isinstance(path, str) and WEBHOOK_FIELD.match(path):
        field = Field(path, path, STRING, None, group="webhook")
    return field


OPERATORS = {
    "eq": _("equals"), "neq": _("does not equal"), "contains": _("contains"), "not_contains": _("does not contain"),
    "in": _("is one of"), "not_in": _("is not one of"), "has": _("includes"), "not_has": _("does not include"),
    "gt": _("is greater than"), "gte": _("is at least"), "lt": _("is less than"), "lte": _("is at most"),
    "older_than_days": _("is more than N days ago"), "within_last_days": _("is within the last N days"),
    "within_next_days": _("is within the next N days"), "more_than_days_ahead": _("is more than N days ahead"),
    "exists": _("is set"), "not_exists": _("is not set"), "startswith": _("starts with"), "endswith": _("ends with"),
    "matches": _("matches pattern"),
}
NO_VALUE_OPS = frozenset({"exists", "not_exists"})
LIST_VALUE_OPS = frozenset({"in", "not_in"})
DAY_OPS = frozenset({"older_than_days", "within_last_days", "within_next_days", "more_than_days_ahead"})
OPS_BY_TYPE = {
    STRING: ("eq", "neq", "contains", "not_contains", "startswith", "endswith", "in", "not_in", "matches", "exists",
             "not_exists"),
    SELECT: ("eq", "neq", "in", "not_in", "exists", "not_exists"),
    NUMBER: ("eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "exists", "not_exists"),
    DATE: ("eq", "gt", "gte", "lt", "lte", "older_than_days", "within_last_days", "within_next_days",
           "more_than_days_ahead", "exists", "not_exists"),
    BOOLEAN: ("eq", "neq"),
    LIST: ("has", "not_has", "contains", "not_contains", "exists", "not_exists"),
}
OPS_BY_TYPE[DATETIME] = OPS_BY_TYPE[DATE]

# A repeated group that itself repeats or alternates ("(a+)+", "(.*)*", "(a|aa)+", "((ab)*)+") is what makes a
# backtracking engine exponential; such patterns are refused outright rather than run under a timeout that
# Python's re cannot enforce. Backreferences are refused too.
_REPEAT = re.compile(r"[*+]|\{\d*,\d*\}|\{\d+\}")
_SINGLE = re.compile(r"\{0?,?1\}|\{0\}")


def _nested_repetition(pattern):
    """True when a quantified group contains a quantifier or an alternation (scans groups, skips classes)."""
    stack, index, in_class = [False], 0, False
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "(":
            stack.append(False)
        elif char == ")" and len(stack) > 1:
            inner = stack.pop()
            rest = pattern[index + 1:]
            quantified = bool(_REPEAT.match(rest)) and not _SINGLE.match(rest)
            if quantified and inner:
                return True
            stack[-1] = stack[-1] or inner or quantified
        elif char in "*+?{|":
            stack[-1] = True
        index += 1
    return False


_BACKREFERENCE = re.compile(r"\\[1-9]|\(\?P=")


class ConditionError(ValueError):
    pass


def check_regex(pattern):
    """Return the compiled, guarded pattern or raise ConditionError with a message for the user."""
    if not isinstance(pattern, str) or not pattern:
        raise ConditionError(_("A pattern is required."))
    if len(pattern) > REGEX_MAX_LENGTH:
        raise ConditionError(_("Patterns are limited to %(n)s characters.") % {"n": REGEX_MAX_LENGTH})
    if _nested_repetition(pattern):
        raise ConditionError(_("Repeating a group that itself repeats or alternates, such as (a+)+ or (a|aa)+, is not "
                               "allowed: it can take exponential time."))
    if _BACKREFERENCE.search(pattern):
        raise ConditionError(_("Backreferences are not allowed in patterns."))
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ConditionError(_("Invalid pattern: %(error)s") % {"error": exc}) from exc
    if _too_costly(pattern):
        raise ConditionError(_("This pattern can take too long on long text. Use at most one open-ended repeat (*, + "
                               "or {n,}), two when the pattern starts with ^, and bounded counts such as \\d{1,10} "
                               "for the rest."))
    return compiled


_BRACE = re.compile(r"\{(\d*)(,?)(\d*)\}")


def _class_end(pattern, index):
    """The index just past the character class that opens at ``index``."""
    index += 1
    if index < len(pattern) and pattern[index] == "^":
        index += 1
    if index < len(pattern) and pattern[index] == "]":
        index += 1
    while index < len(pattern):
        if pattern[index] == "\\":
            index += 2
            continue
        if pattern[index] == "]":
            return index + 1
        index += 1
    return index


def _shape(pattern):
    """
    (open-ended repeats, combinations, anchored) of a compiled-clean pattern.

    Groups are never quantified around other repeats here (``_nested_repetition`` refuses that), so the work a
    failed search can do is about subject length to the power of the open-ended repeats (one more unless the
    pattern is anchored with ^), times the product of the bounded repeats' ranges and of the alternatives.
    """
    open_ended, combinations, branches = 0, 1, [1]
    anchored = pattern.startswith(("^", "\\A"))
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if char == "[":
            index = _class_end(pattern, index)
            continue
        if char == "(":
            if pattern.startswith("(?#", index):
                end = pattern.find(")", index)
                index = len(pattern) if end < 0 else end + 1
                continue
            branches.append(1)
            index += 2 if pattern.startswith("(?", index) else 1
            continue
        if char == ")":
            if len(branches) > 1:
                combinations *= branches.pop()
            index += 1
            continue
        if char == "|":
            branches[-1] += 1
            anchored = anchored and len(branches) > 1
            index += 1
            continue
        brace = _BRACE.match(pattern, index) if char == "{" else None
        if char in "*+?" or (brace and (brace.group(1) or brace.group(3))):
            if char in "*+":
                open_ended += 1
            elif char == "?":
                combinations *= 2
            else:
                low, comma, high = brace.groups()
                if comma and not high:
                    open_ended += 1
                elif comma:
                    combinations *= max(int(high) - int(low or 0) + 1, 1)
            index = brace.end() if brace else index + 1
            if index < len(pattern) and pattern[index] in "?+":
                index += 1  # a lazy or possessive modifier, not another repeat
            continue
        index += 1
    for count in branches:
        combinations *= count
    return open_ended, combinations, anchored


def _too_costly(pattern):
    open_ended, combinations, anchored = _shape(pattern)
    if open_ended > (2 if anchored else 1):
        return True
    cap = {0: REGEX_MAX_COMBINATIONS, 1: REGEX_MAX_COMBINATIONS_OPEN}.get(open_ended, 1)
    return combinations > cap


def _as_list(value):
    items = value if isinstance(value, (list, tuple)) else str(value or "").split(",")
    return [str(v).strip() for v in items if str(v).strip()]


def _as_bool(value):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    raise ConditionError(_("Use true or false."))


def _as_number(value):
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ConditionError(_("A number is required.")) from exc
    return int(number) if number.is_integer() else number


def _as_date(value):
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except ValueError as exc:
        raise ConditionError(_("A date (YYYY-MM-DD) is required.")) from exc


def _as_days(value):
    days = _as_number(value)
    if not isinstance(days, int) or days < 0 or days > 36500:
        raise ConditionError(_("A whole number of days is required."))
    return days


def normalize(row):
    """Validate one condition row and return it with a typed ``value`` (raises ConditionError)."""
    if not isinstance(row, dict):
        raise ConditionError(_("A condition must be an object."))
    path, op, value = row.get("path"), row.get("op"), row.get("value")
    field = field_for(path)
    if field is None:
        raise ConditionError(_("Unknown field: %(path)s") % {"path": path})
    if op not in OPS_BY_TYPE[field.type]:
        raise ConditionError(_("%(op)s does not apply to %(field)s.") % {"op": op, "field": field.label})
    if op in NO_VALUE_OPS:
        typed = None
    elif op in DAY_OPS:
        typed = _as_days(value)
    elif op == "matches":
        check_regex(value)
        typed = value
    elif op in LIST_VALUE_OPS:
        typed = _as_list(value)
        if not typed:
            raise ConditionError(_("List at least one value."))
        if field.type == NUMBER:
            typed = [_as_number(v) for v in typed]
    elif field.type == BOOLEAN:
        typed = _as_bool(value)
    elif field.type == NUMBER:
        typed = _as_number(value)
    elif field.type in {DATE, DATETIME}:
        typed = _as_date(value)
    else:
        typed = str(value if value is not None else "").strip()
        if not typed:
            raise ConditionError(_("A value is required for %(field)s.") % {"field": field.label})
        if len(typed) > 1000:
            raise ConditionError(_("Values are limited to 1000 characters."))
    return {"path": path, "op": op, "value": typed}


# --------------------------------------------------------------------------------------------------
# SQL pushdown
# --------------------------------------------------------------------------------------------------

def _vuln_q(lookup_suffix, value):
    return (Q(**{f"cve__{lookup_suffix}": value})
            | Q(**{f"vulnerability_references__vulnerability__vulnerability_id__{lookup_suffix}": value}))


def _moment(field, now):
    """The reference point of the day operators: today for dates, now for date-times."""
    return timezone.localdate(now) if field.type == DATE else now


def condition_q(row, now):
    """Compile a normalized row to a Q on Finding, or None when it can only be evaluated in Python."""
    field = field_for(row["path"])
    op, value, lookup = row["op"], row["value"], field.lookup
    if op == "matches" or lookup is None:
        return None
    if field.type == LIST:
        if field.path == "finding.vulnerability_ids":
            if op in {"has", "not_has"}:
                q = _vuln_q("iexact", value)
            elif op in {"contains", "not_contains"}:
                q = _vuln_q("icontains", value)
            else:
                q = (Q(cve__isnull=False) & ~Q(cve="")) | Q(vulnerability_references__isnull=False)
        elif op in {"has", "not_has"}:
            q = Q(**{f"{lookup}__iexact": value})
        elif op in {"contains", "not_contains"}:
            q = Q(**{f"{lookup}__icontains": value})
        else:
            q = Q(**{f"{lookup}__isnull": False})
        # Multi-valued: negations must be "no element matches", which a subquery gives exactly.
        return q if op in {"has", "contains", "exists"} else _not_any(q)
    if op in NO_VALUE_OPS:
        present = Q(**{f"{lookup}__isnull": False})
        if field.type in {STRING, SELECT}:
            present &= ~Q(**{lookup: ""})
        return present if op == "exists" else ~present
    if field.type == DATETIME and op not in DAY_OPS:
        lookup = f"{lookup}__date"
    text = field.type in {STRING, SELECT}
    if op == "eq":
        return Q(**{f"{lookup}__iexact" if text else lookup: value})
    if op == "neq":
        return ~Q(**{f"{lookup}__iexact" if text else lookup: value})
    if op in {"contains", "not_contains"}:
        q = Q(**{f"{lookup}__icontains": value})
        return q if op == "contains" else ~q
    if op == "startswith":
        return Q(**{f"{lookup}__istartswith": value})
    if op == "endswith":
        return Q(**{f"{lookup}__iendswith": value})
    if op in LIST_VALUE_OPS:
        q = reduce(or_, (Q(**{f"{lookup}__iexact": v}) for v in value)) if text else Q(**{f"{lookup}__in": value})
        return q if op == "in" else ~q
    if op in {"gt", "gte", "lt", "lte"}:
        return Q(**{f"{lookup}__{op}": value})
    moment = _moment(field, now)
    delta = timedelta(days=value)
    if op == "older_than_days":
        return Q(**{f"{lookup}__lt": moment - delta})
    if op == "within_last_days":
        return Q(**{f"{lookup}__gte": moment - delta, f"{lookup}__lte": moment})
    if op == "within_next_days":
        return Q(**{f"{lookup}__gte": moment, f"{lookup}__lte": moment + delta})
    if op == "more_than_days_ahead":
        return Q(**{f"{lookup}__gt": moment + delta})
    msg = f"unsupported operator {op}"
    raise ConditionError(msg)


def _not_any(q):
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    return ~Q(id__in=Finding.objects.filter(q).values("id"))


def conditions_q(rows, mode, now):
    """
    Split normalized rows into (Q, python_rows). Returns (None, rows) when nothing can be pushed down.

    With ``mode == "all"`` every pushdown-able row goes to SQL and the rest are checked in Python on the
    survivors. With ``mode == "any"`` a single Python-only row forces every row to Python, because an OR
    cannot be split between the two.
    """
    compiled = [(row, condition_q(row, now)) for row in rows]
    sql = [q for _, q in compiled if q is not None]
    python_rows = [row for row, q in compiled if q is None]
    if not rows:
        return Q(), []
    if mode == "any":
        if python_rows:
            return None, list(rows)
        return reduce(or_, sql), []
    return (reduce(and_, sql) if sql else Q()), python_rows


# --------------------------------------------------------------------------------------------------
# Python evaluation
# --------------------------------------------------------------------------------------------------

def field_value(path, finding, ctx=None):
    """The value of a whitelisted path on a loaded Finding (lists for list fields, None when missing)."""
    if path.startswith("webhook.fields."):
        # A finding found by "Find Findings by a Value" carries the webhook item it was found for.
        return ((ctx or {}).get("webhook_fields") or {}).get(path.removeprefix("webhook.fields."))
    if path == "ctx.changed_fields":
        return list((ctx or {}).get("changed_fields") or [])
    if path == "finding.tags":
        return [t.name for t in finding.tags.all()]
    if path == "finding.vulnerability_ids":
        return list(finding.vulnerability_ids)
    if path in {"finding.risk", "finding.priority"}:
        priority = getattr(finding, "pro_priority", None) if _has_priority(finding) else None
        return getattr(priority, path.split(".")[1], None) if priority else None
    test = finding.test
    if path == "test.scan_type":
        return test.test_type.name
    engagement = test.engagement
    if path == "engagement.name":
        return engagement.name
    product = engagement.product
    if path == "product.tags":
        return [t.name for t in product.tags.all()]
    if path == "product_type.name":
        return product.prod_type.name
    if path.startswith("product."):
        return getattr(product, path.split(".", 1)[1])
    return getattr(finding, path.split(".", 1)[1])


def _has_priority(finding):
    try:
        return finding.pro_priority is not None
    except Exception:
        return False


def _text(value):
    return "" if value is None else str(value)


def evaluate(row, finding, now, ctx=None):
    field = field_for(row["path"])
    return _evaluate_value(field, row["op"], row["value"], field_value(field.path, finding, ctx=ctx), now)


def item_value(path, item):
    """The value of a condition path on a non-finding item (a webhook payload item or an asset item)."""
    if path.startswith("webhook.fields."):
        value = item.get("fields", {}).get(path.removeprefix("webhook.fields."))
    elif path.startswith("ctx."):
        value = item.get("ctx", {}).get(path.removeprefix("ctx."))
    else:
        value = item.get("values", {}).get(path)
    if isinstance(value, list) and not (field_for(path) and field_for(path).type == LIST):
        return ", ".join(_text(v) for v in value)
    return value


def evaluate_item(row, item, now):
    field = field_for(row["path"])
    return _evaluate_value(field, row["op"], row["value"], item_value(field.path, item), now)


def matches_item(rows, mode, item, now):
    if not rows:
        return True
    results = (evaluate_item(row, item, now) for row in rows)
    return any(results) if mode == "any" else all(results)


def _evaluate_value(field, op, value, actual, now):
    if field.type == LIST:
        items = [_text(v).lower() for v in (actual or [])]
        if op in {"exists", "not_exists"}:
            return bool(items) == (op == "exists")
        if op in {"has", "not_has"}:
            return (value.lower() in items) == (op == "has")
        return any(value.lower() in item for item in items) == (op == "contains")
    if op in NO_VALUE_OPS:
        present = actual is not None and not (field.type in {STRING, SELECT} and not actual)
        return present == (op == "exists")
    if op == "matches":
        if actual is None:
            return False
        return check_regex(value).search(_text(actual)[:REGEX_MAX_SUBJECT]) is not None
    negated = op in {"neq", "not_contains", "not_in"}
    if actual is None:
        return negated
    if field.type in {STRING, SELECT}:
        text = _text(actual).lower()
        result = {
            "eq": lambda: text == value.lower(), "neq": lambda: text == value.lower(),
            "contains": lambda: value.lower() in text, "not_contains": lambda: value.lower() in text,
            "startswith": lambda: text.startswith(value.lower()), "endswith": lambda: text.endswith(value.lower()),
            "in": lambda: text in {v.lower() for v in value}, "not_in": lambda: text in {v.lower() for v in value},
        }[op]()
        return not result if negated else result
    if field.type == BOOLEAN:
        return (bool(actual) == value) != negated
    if field.type in {DATE, DATETIME} and isinstance(actual, str):
        try:
            actual = _as_date(actual)
        except ConditionError:
            return negated
    elif field.type == DATETIME and op not in DAY_OPS:
        actual = timezone.localtime(actual).date()
    if op in DAY_OPS:
        moment = _moment(field, now)
        delta = timedelta(days=value)
        return {
            "older_than_days": lambda: actual < moment - delta,
            "within_last_days": lambda: moment - delta <= actual <= moment,
            "within_next_days": lambda: moment <= actual <= moment + delta,
            "more_than_days_ahead": lambda: actual > moment + delta,
        }[op]()
    result = {
        "eq": lambda: actual == value, "neq": lambda: actual == value, "in": lambda: actual in value,
        "not_in": lambda: actual in value, "gt": lambda: actual > value, "gte": lambda: actual >= value,
        "lt": lambda: actual < value, "lte": lambda: actual <= value,
    }[op]()
    return not result if negated else result


def matches(rows, mode, finding, now, ctx=None):
    if not rows:
        return True
    results = (evaluate(row, finding, now, ctx=ctx) for row in rows)
    return any(results) if mode == "any" else all(results)


# --------------------------------------------------------------------------------------------------
# Templates
# --------------------------------------------------------------------------------------------------

TEMPLATE_TOKENS = {
    "finding.id": _("Finding ID"), "finding.title": _("Title"), "finding.severity": _("Severity"),
    "finding.url": _("Finding URL"), "finding.cwe": _("CWE"), "finding.vulnerability_ids": _("Vulnerability IDs"),
    "finding.component_name": _("Component Name"), "finding.component_version": _("Component Version"),
    "finding.file_path": _("File Path"), "test.scan_type": _("Scan Type"), "engagement.name": _("Engagement Name"),
    "product.name": _("Asset Name"), "product_type.name": _("Organization Name"),
    "ctx.rule_name": _("Rule Name"), "ctx.count": _("Item Count"), "ctx.run_id": _("Run ID"),
    "ctx.mode": _("Rule Mode"), "ctx.trigger": _("Trigger"),
    "ctx.changed_fields": _("Changed Fields"),
    "ctx.receipt_id": _("Webhook Receipt ID"), "ctx.item_index": _("Webhook Item Index"),
    "webhook.receiver": _("Webhook Receiver"),
    "ctx.report_url": _("Report Download Link"), "ctx.template_name": _("Report Template"),
    "ctx.asset_name": _("Report Asset"),
    "ctx.cycle_status": _("Scan Group Status"), "ctx.import_summary": _("Scan Group Summary"),
    "ctx.missing_members": _("Scan Group Missing Types"),
}
_TOKEN = re.compile(r"\{\{\s*([a-z_]+\.[a-z_]+(?:\.[a-z0-9_]+)?)\s*\}\}")
_ANY_TOKEN = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")


def known_token(token):
    return token in TEMPLATE_TOKENS or bool(WEBHOOK_FIELD.match(token))


def unknown_tokens(text):
    return sorted({m.group(1) for m in _ANY_TOKEN.finditer(text or "") if not known_token(m.group(1))})


def check_template(text, *, allow_finding=True):
    if len(text or "") > MAX_TEMPLATE_LENGTH:
        raise ConditionError(_("Templates are limited to %(n)s characters.") % {"n": MAX_TEMPLATE_LENGTH})
    unknown = unknown_tokens(text)
    if unknown:
        raise ConditionError(_("Unknown template token: %(tokens)s") % {"tokens": ", ".join(unknown)})
    if not allow_finding:
        per_item = sorted({m.group(1) for m in _TOKEN.finditer(text or "")} - {t for t in TEMPLATE_TOKENS
                                                                                if t.startswith("ctx.")}
                          - {"webhook.receiver"})
        if per_item:
            raise ConditionError(_("This message covers many findings, so only ctx.* tokens apply: %(tokens)s")
                                 % {"tokens": ", ".join(per_item)})


def token_values(finding=None, ctx=None):
    values = {f"ctx.{k}": v for k, v in (ctx or {}).items()}
    if "changed_fields" in (ctx or {}):
        cf = ctx["changed_fields"]
        values["ctx.changed_fields"] = ", ".join(cf) if isinstance(cf, (list, tuple, set)) else str(cf)
    webhook_fields = (ctx or {}).get("webhook_fields")
    if isinstance(webhook_fields, dict):
        values.pop("ctx.webhook_fields", None)
        for name, value in webhook_fields.items():
            values[f"webhook.fields.{name}"] = ", ".join(_text(v) for v in value) if isinstance(value, list) else value
    if "webhook_receiver" in (ctx or {}):
        values["webhook.receiver"] = ctx["webhook_receiver"]
        values.pop("ctx.webhook_receiver", None)
    if finding is not None:

        test = finding.test
        product = test.engagement.product
        values.update({
            "finding.id": finding.id, "finding.title": finding.title, "finding.severity": finding.severity,
            "finding.url": settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(finding.id,)),
            "finding.cwe": finding.cwe or "", "finding.vulnerability_ids": ", ".join(finding.vulnerability_ids),
            "finding.component_name": finding.component_name or "",
            "finding.component_version": finding.component_version or "",
            "finding.file_path": finding.file_path or "", "test.scan_type": test.test_type.name,
            "engagement.name": test.engagement.name, "product.name": product.name,
            "product_type.name": product.prod_type.name,
        })
    return values


def render_template(text, values):
    """Substitute whitelisted ``{{ token }}`` values; unknown tokens are left as written."""
    def substitute(match):
        token = match.group(1)
        return _text(values[token]) if token in values else match.group(0)

    return _TOKEN.sub(substitute, text or "")[:MAX_TEMPLATE_LENGTH]


def vocabulary():
    """The JSON vocabulary the builder renders its condition rows from (Pro's node_types.vocabularies)."""
    return {
        "operators": [{"value": k, "label": str(v)} for k, v in OPERATORS.items()],
        "no_value_operators": sorted(NO_VALUE_OPS),
        "list_value_operators": sorted(LIST_VALUE_OPS),
        "day_operators": sorted(DAY_OPS),
        "finding_fields": [
            {"value": f.path, "label": str(f.label), "type": f.type, "group": f.group,
             "operators": list(OPS_BY_TYPE[f.type]), "choices": list(f.choices)}
            for f in FIELDS.values()
        ],
        "template_tokens": [{"value": k, "label": str(v), "group": k.split(".")[0]} for k, v in TEMPLATE_TOKENS.items()],
        "severities": list(SEVERITIES),
        "transforms": [{"value": k, "label": str(v)} for k, v in TRANSFORMS.items()],
        "field_types": [{"value": k, "label": str(v)} for k, v in FIELD_TYPES.items()],
    }


# --------------------------------------------------------------------------------------------------
# Webhook field transforms and types (Fields of "On an Inbound Webhook", Pro's vocabulary)
# --------------------------------------------------------------------------------------------------

TRANSFORMS = {
    "int": _("whole number"), "float": _("decimal number"), "str": _("text"), "first": _("first entry"),
    "list": _("as a list"), "join": _("joined with commas"), "upper": _("UPPERCASE"), "lower": _("lowercase"),
    "strip": _("trimmed"), "cwe_int": _("CWE number"), "severity": _("normalized severity"),
    "numerical_severity": _("sortable severity code"),
}
FIELD_TYPES = {
    "string": _("Text"), "int": _("Whole Number"), "float": _("Decimal Number"), "bool": _("True or False"),
    "datetime": _("Date and Time"), "string_list": _("List of Text"), "severity": _("Severity"),
}
_SEVERITY_WORDS = {
    "critical": "Critical", "crit": "Critical", "high": "High", "important": "High", "medium": "Medium",
    "moderate": "Medium", "med": "Medium", "low": "Low", "info": "Info", "informational": "Info", "none": "Info",
}
NUMERICAL_SEVERITY = {"Critical": "S0", "High": "S1", "Medium": "S2", "Low": "S3", "Info": "S4"}
_CWE = re.compile(r"(?:cwe[-_ ]?)?(\d{1,6})", re.IGNORECASE)
_MAX_FIELD_TEXT = 1000


class Mismatch(ValueError):  # noqa: N818 -- a value that does not fit its transform or type
    pass


def _scalar_text(value):
    if isinstance(value, (dict, list)):
        raise Mismatch
    return _text(value)


def normalize_severity(value):
    if isinstance(value, bool) or value is None:
        raise Mismatch
    word = _SEVERITY_WORDS.get(str(value).strip().lower())
    if word is None:
        raise Mismatch
    return word


def apply_transform(name, value):
    """Apply one of TRANSFORMS to a payload value; raises Mismatch when it does not fit."""
    if not name or value is None:
        return value
    if name == "first":
        return value[0] if isinstance(value, list) and value else (None if isinstance(value, list) else value)
    if name == "list":
        return value if isinstance(value, list) else [value]
    if name == "join":
        return ", ".join(_scalar_text(v) for v in value) if isinstance(value, list) else _scalar_text(value)
    if name in {"int", "float"}:
        if isinstance(value, bool):
            raise Mismatch
        try:
            number = float(_scalar_text(value).strip())
        except ValueError as exc:
            raise Mismatch from exc
        if name == "float":
            return number
        if not number.is_integer():
            raise Mismatch
        return int(number)
    if name == "cwe_int":
        match = _CWE.fullmatch(_scalar_text(value).strip())
        if match is None:
            raise Mismatch
        return int(match.group(1))
    if name == "severity":
        return normalize_severity(value)
    if name == "numerical_severity":
        return NUMERICAL_SEVERITY[normalize_severity(value)]
    text = _scalar_text(value)
    return {"str": text, "upper": text.upper(), "lower": text.lower(), "strip": text.strip()}[name]


def coerce(kind, value):
    """Turn a (transformed) payload value into a JSON value of a FIELD_TYPES type; raises Mismatch."""
    if value is None:
        return None
    if kind == "string":
        return _scalar_text(value)[:_MAX_FIELD_TEXT]
    if kind == "int":
        return apply_transform("int", value)
    if kind == "float":
        return apply_transform("float", value)
    if kind == "bool":
        if isinstance(value, bool):
            return value
        try:
            return _as_bool(_scalar_text(value))
        except ConditionError as exc:
            raise Mismatch from exc
    if kind == "datetime":
        from django.utils.dateparse import parse_datetime  # noqa: PLC0415 -- only the webhook path needs it

        try:
            parsed = parse_datetime(_scalar_text(value).strip())
        except ValueError as exc:
            raise Mismatch from exc
        if parsed is None:
            raise Mismatch
        return parsed.isoformat()
    if kind == "string_list":
        items = value if isinstance(value, list) else [value]
        return [_scalar_text(v)[:_MAX_FIELD_TEXT] for v in items[:100]]
    if kind == "severity":
        return normalize_severity(value)
    raise Mismatch
