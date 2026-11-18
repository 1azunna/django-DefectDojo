"""
Widget filters: Pro's filter vocabulary, translated key by key into ORM lookups.

A widget config carries ``filters`` such as ``{"severity": "Critical", "status_any": "Active"}``. Every
key is looked up in a per-model whitelist and turned into a ``Q`` by a handler written for that key,
so no user-supplied key or lookup ever reaches ``filter(**...)``. Values are parsed and clamped; an
unknown key or an invalid value raises ``WidgetConfigError`` (the widget shows the message).

``drill_url`` turns the same filters into a link to the matching OSS list page, but only when the
OSS list can express every filter exactly; otherwise it returns None (no link beats a wrong one).
"""
import math
from datetime import date, timedelta
from urllib.parse import urlencode

from django.db.models import Q
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy as _lazy

from dojo.pro.archived import live, live_q
from dojo.pro.dashboards.constants import ENGAGEMENT_STATUSES, FINDING_STATUSES, GRADES, SEVERITIES
from dojo.pro.prioritization.constants import RiskBand

MAX_DAYS = 3650
GRADING_OFF = _lazy("Product grading is turned off. Enable it in System Settings to grade assets.")
MAX_LIST_ITEMS = 25
MAX_TEXT = 200


class WidgetConfigError(ValueError):

    """A widget config asks for something this installation does not support."""


class WidgetUnavailable(Exception):  # noqa: N818 -- a state, not a failure

    """The metric cannot be computed here (a feature is off or has no data source); carries the reason."""


# ------------------------------------------------------------------------------------------------
# Value parsing
# ------------------------------------------------------------------------------------------------


def parse_list(value, allowed=None, key="value"):
    """'A,B' / ['A', 'B'] -> ['A', 'B'] (deduplicated, order kept), each value checked against ``allowed``."""
    if value is None or not str(value).strip():
        return []
    items = value if isinstance(value, (list, tuple)) else str(value).split(",")
    out = []
    for item in items[:MAX_LIST_ITEMS]:
        text = str(item).strip()[:MAX_TEXT]
        if not text:
            continue
        if allowed is not None and text not in allowed:
            raise WidgetConfigError(_("Unsupported %(key)s: %(value)s") % {"key": key, "value": text})
        if text not in out:
            out.append(text)
    return out


def parse_bool(value, key="value"):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    raise WidgetConfigError(_("%(key)s must be true or false") % {"key": key})


def parse_int(value, key="value", lo=-MAX_DAYS, hi=MAX_DAYS):
    """A whole number clamped to [lo, hi]; huge values (10**400, "1e999", "inf") clamp instead of overflowing."""
    if isinstance(value, bool):
        raise WidgetConfigError(_("%(key)s must be a number") % {"key": key})
    if isinstance(value, int):
        return max(lo, min(hi, value))
    try:
        number = float(str(value)[:MAX_TEXT] if isinstance(value, str) else value)
    except (TypeError, ValueError, OverflowError):
        raise WidgetConfigError(_("%(key)s must be a number") % {"key": key}) from None
    if math.isnan(number):
        raise WidgetConfigError(_("%(key)s must be a number") % {"key": key})
    if math.isinf(number):
        return hi if number > 0 else lo
    return max(lo, min(hi, int(number)))


def parse_items(value, key="value", default=(), limit=6):
    """A list setting (``[30, 90]``); anything else is a config error rather than a crash."""
    if value is None or value in ("", []):
        return list(default)
    if not isinstance(value, (list, tuple)):
        raise WidgetConfigError(_("%(key)s must be a list") % {"key": key})
    return list(value[:limit])


def parse_object(value, key="value"):
    """An object setting (``{"ok": 80}``); anything else is a config error rather than a crash."""
    if value is None or value in ("", [], {}):
        return {}
    if not isinstance(value, dict):
        raise WidgetConfigError(_("%(key)s must be an object") % {"key": key})
    return value


def parse_float(value, key="value", lo=0.0, hi=1.0):
    if isinstance(value, bool):
        raise WidgetConfigError(_("%(key)s must be a number") % {"key": key})
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        raise WidgetConfigError(_("%(key)s must be a number") % {"key": key}) from None
    if math.isnan(number):
        raise WidgetConfigError(_("%(key)s must be a number") % {"key": key})
    return max(lo, min(hi, number))


def parse_ids(value, key="value"):
    return [parse_int(item, key, 1, 2**31 - 1) for item in parse_list(value, key=key)]


def today():
    return timezone.localdate()


def day_start(days_ago):
    """Midnight (local time) ``days_ago`` days back, the cut-off OSS date-range filters use."""
    start = timezone.localtime() - timedelta(days=days_ago)
    return start.replace(hour=0, minute=0, second=0, microsecond=0)


# ------------------------------------------------------------------------------------------------
# Finding filters
# ------------------------------------------------------------------------------------------------

FINDING_STATUS_Q = {
    "Active": Q(active=True),
    "Verified": Q(active=True, verified=True),
    "Closed": Q(is_mitigated=True),
    "Mitigated": Q(is_mitigated=True),
    "Risk Accepted": Q(risk_accepted=True),
    "False Positive": Q(false_p=True),
    "Out of Scope": Q(out_of_scope=True),
    "Duplicate": Q(duplicate=True),
    "Under Review": Q(under_review=True),
    "Inactive": Q(active=False),
}
FINDING_BOOLEANS = {
    "active", "verified", "duplicate", "false_p", "out_of_scope", "risk_accepted", "is_mitigated",
    "under_review", "known_exploited", "ransomware_used",
}
FINDING_PAST_DAYS = {
    "date_past_days": ("date", True),
    "created_past_days": ("created", False),
    "last_status_update_past_days": ("last_status_update", False),
    "mitigated_past_days": ("mitigated", False),
}


def _status_q(value):
    statuses = parse_list(value, FINDING_STATUSES, "status")
    query = Q()
    for status in statuses:
        query |= FINDING_STATUS_Q[status]
    return query


def _past_days_q(field, is_date, value, key):
    days = parse_int(value, key, 0, MAX_DAYS)
    cutoff = day_start(days)
    return Q(**{f"{field}__gte": cutoff.date() if is_date else cutoff})


def finding_filter_q(key, value):
    if key in FINDING_BOOLEANS:
        return Q(**{key: parse_bool(value, key)})
    if key in {"status_any", "status"}:
        return _status_q(value)
    if key == "severity":
        return Q(severity__in=parse_list(value, SEVERITIES, key))
    if key == "risk":
        return Q(pro_priority__risk__in=parse_list(value, RiskBand.values, key))
    if key in FINDING_PAST_DAYS:
        field, is_date = FINDING_PAST_DAYS[key]
        return _past_days_q(field, is_date, value, key)
    if key == "sla_days_remaining_less_than_equal_to":
        return Q(sla_expiration_date__lte=today() + timedelta(days=parse_int(value, key)))
    if key == "sla_days_remaining_greater_than_equal_to":
        return Q(sla_expiration_date__gte=today() + timedelta(days=parse_int(value, key)))
    if key == "epss_score_greater_than_equal_to":
        return Q(epss_score__gte=parse_float(value, key))
    if key == "epss_score_less_than":
        bound = parse_float(value, key, 0.0, 1.0)
        # Pro's top EPSS row is 0.8-1.0 inclusive: "< 1" must still match a score of exactly 1.0.
        return Q(epss_score__lt=bound) if bound < 1.0 else Q(epss_score__lte=1.0)
    if key == "test_type":
        return Q(test__test_type__name__in=parse_list(value, key=key))
    if key in {"product", "product_ids"}:
        return Q(test__engagement__product_id__in=parse_ids(value, key))
    if key in {"product_type", "product_type_ids"}:
        return Q(test__engagement__product__prod_type_id__in=parse_ids(value, key))
    if key == "engagement":
        return Q(test__engagement_id__in=parse_ids(value, key))
    raise WidgetConfigError(_("Unsupported finding filter: %(key)s") % {"key": str(key)[:60]})


# ------------------------------------------------------------------------------------------------
# Product, engagement and test filters
# ------------------------------------------------------------------------------------------------


def grade_q(letters, settings):
    """Q over Product.prod_numeric_grade for grade letters, with the OSS display thresholds."""
    bands = {
        "A": Q(prod_numeric_grade__gte=settings.product_grade_a),
        "B": Q(prod_numeric_grade__gte=settings.product_grade_b, prod_numeric_grade__lt=settings.product_grade_a),
        "C": Q(prod_numeric_grade__gte=settings.product_grade_c, prod_numeric_grade__lt=settings.product_grade_b),
        "D": Q(prod_numeric_grade__gte=settings.product_grade_d, prod_numeric_grade__lt=settings.product_grade_c),
        "F": Q(prod_numeric_grade__lte=settings.product_grade_f),
    }
    query = Q()
    for letter in letters:
        query |= bands[letter]
    # An ungraded asset (no numeric grade yet) has no letter: it never passes or fails.
    return query & Q(prod_numeric_grade__isnull=False, prod_numeric_grade__gt=0)


def scanned_since_q(cutoff, product_path="id"):
    """Assets with a test created, or an import or reimport recorded, at or after ``cutoff``."""
    from dojo.models import Test, Test_Import  # noqa: PLC0415 -- model import kept out of module load

    tests = live(Test.objects.filter(created__gte=cutoff)).values("engagement__product_id")
    imports = Test_Import.objects.filter(live_q(Test, "test__"), created__gte=cutoff).values("test__engagement__product_id")
    return Q(**{f"{product_path}__in": tests}) | Q(**{f"{product_path}__in": imports})


def product_filter_q(key, value, context):
    if key == "grade":
        settings = context.grade_settings()
        if settings is None:
            raise WidgetUnavailable(GRADING_OFF)
        return grade_q(parse_list(value, GRADES, key), settings)
    if key == "last_scanned_past_days":
        return scanned_since_q(day_start(parse_int(value, key, 0, MAX_DAYS)))
    if key in {"product_type", "prod_type"}:
        return Q(prod_type_id__in=parse_ids(value, key))
    if key in {"product", "product_ids", "id"}:
        return Q(id__in=parse_ids(value, key))
    raise WidgetConfigError(_("Unsupported asset filter: %(key)s") % {"key": str(key)[:60]})


def engagement_filter_q(key, value):
    if key == "status":
        return Q(status__in=parse_list(value, ENGAGEMENT_STATUSES, key))
    if key == "active":
        return Q(active=parse_bool(value, key))
    if key in {"product", "product_ids"}:
        return Q(product_id__in=parse_ids(value, key))
    if key == "updated_past_days":
        return Q(updated__gte=day_start(parse_int(value, key, 0, MAX_DAYS)))
    if key == "created_past_days":
        return Q(created__gte=day_start(parse_int(value, key, 0, MAX_DAYS)))
    raise WidgetConfigError(_("Unsupported engagement filter: %(key)s") % {"key": str(key)[:60]})


def test_filter_q(key, value):
    if key == "updated_past_days":
        return Q(updated__gte=day_start(parse_int(value, key, 0, MAX_DAYS)))
    if key == "created_past_days":
        return Q(created__gte=day_start(parse_int(value, key, 0, MAX_DAYS)))
    if key == "test_type":
        return Q(test_type__name__in=parse_list(value, key=key))
    if key in {"product", "product_ids"}:
        return Q(engagement__product_id__in=parse_ids(value, key))
    raise WidgetConfigError(_("Unsupported test filter: %(key)s") % {"key": str(key)[:60]})


def build_q(model, filters, context):
    """AND of every filter's Q. ``filters`` must be a dict of whitelisted keys."""
    if not filters:
        return Q()
    if not isinstance(filters, dict):
        raise WidgetConfigError(_("Filters must be an object"))
    if len(filters) > MAX_LIST_ITEMS:
        raise WidgetConfigError(_("Too many filters"))
    query = Q()
    for key, value in filters.items():
        if value is None or value in ("", []):
            continue
        if model == "finding":
            query &= finding_filter_q(key, value)
        elif model == "product":
            query &= product_filter_q(key, value, context)
        elif model == "engagement":
            query &= engagement_filter_q(key, value)
        elif model == "test":
            query &= test_filter_q(key, value)
        else:
            raise WidgetConfigError(_("Unsupported model"))
    return query


# ------------------------------------------------------------------------------------------------
# Drill links to the OSS list pages
# ------------------------------------------------------------------------------------------------

# OSS DateRangeFilter choices ("Past 7 days" ...), keyed by Pro's day counts.
DATE_RANGE_CODES = {7: 2, 30: 3, 90: 4, 365: 7}
FINDING_LIST_BY_STATUS = {
    "Active": "open_findings",
    "Verified": "verified_findings",
    "Closed": "closed_findings",
    "Mitigated": "closed_findings",
    "Risk Accepted": "accepted_findings",
}
FINDING_BOOLEAN_PARAMS = {"duplicate", "is_mitigated"}  # ReportBooleanFilter: 1 = yes, 2 = no


def _pct(fraction):
    return f"{fraction * 100:.4f}".rstrip("0").rstrip(".") or "0"


def _with_query(url, params):
    return f"{url}?{urlencode(params, doseq=True)}" if params else url


def finding_drill(filters, extra=None):
    """Link to the OSS finding list showing exactly these findings, or None."""
    filters = {**(filters or {}), **(extra or {})}
    url_name, params = "all_findings", []
    try:
        for key, value in filters.items():
            if value is None or value in ("", []):
                continue
            if key in {"status_any", "status"}:
                statuses = parse_list(value, FINDING_STATUSES)
                if len(statuses) != 1 or statuses[0] not in FINDING_LIST_BY_STATUS or url_name != "all_findings":
                    return None
                url_name = FINDING_LIST_BY_STATUS[statuses[0]]
            elif key == "active":
                if not parse_bool(value) or url_name not in {"all_findings", "open_findings"}:
                    return None
                url_name = "open_findings"
            elif key == "severity":
                params += [("severity", s) for s in parse_list(value, SEVERITIES)]
            elif key == "risk":
                params += [("risk", band) for band in parse_list(value, RiskBand.values)]
            elif key in FINDING_BOOLEAN_PARAMS:
                params.append((key, 1 if parse_bool(value) else 2))
            elif key in {"date_past_days", "last_status_update_past_days", "mitigated_past_days"}:
                code = DATE_RANGE_CODES.get(parse_int(value, key, 0, MAX_DAYS))
                if code is None:
                    return None
                params.append((key.removesuffix("_past_days"), code))
            elif key in {"product", "product_ids"}:
                params += [("test__engagement__product", pid) for pid in parse_ids(value)]
            elif key == "epss_score_greater_than_equal_to":
                params.append(("epss_score_range_min", _pct(parse_float(value, key))))
            elif key == "epss_score_less_than":
                # OSS ranges are inclusive; EPSS has 5 decimals, so "< x" is "<= x - 0.000001" exactly.
                bound = parse_float(value, key)
                params.append(("epss_score_range_max", _pct(bound - 0.000001) if bound < 1.0 else "100"))
            elif key == "test_type_id":
                params += [("test__test_type", pid) for pid in parse_ids(value)]
            else:
                return None
    except WidgetConfigError:
        return None
    return _with_query(reverse(url_name), params)


def model_drill(model, filters):
    """Link to the OSS list page for a count widget, or None when the list cannot show the same set."""
    filters = {k: v for k, v in (filters or {}).items() if v is not None and v not in ("", [])}
    if model == "finding":
        return finding_drill(filters)
    if model == "product":
        return reverse("product") if not filters else None
    if model == "engagement":
        if set(filters) - {"status"}:
            return None
        try:
            statuses = parse_list(filters.get("status"), ENGAGEMENT_STATUSES)
        except WidgetConfigError:
            return None
        if statuses and set(statuses) != set(ENGAGEMENT_STATUSES):
            return _with_query(reverse("all_engagements"), [("status", s) for s in statuses])
        return reverse("all_engagements")
    return None


def object_url(model, pk):
    names = {"finding": "view_finding", "product": "view_product", "engagement": "view_engagement",
             "test": "view_test"}
    return reverse(names[model], args=[pk]) if model in names and pk else None


def iso(value):
    if value is None:
        return None
    if isinstance(value, date):
        return value.isoformat()
    return str(value)
