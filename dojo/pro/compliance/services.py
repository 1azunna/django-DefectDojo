"""
Scan Cadence business logic: classify an asset, evaluate policies into status rows, send the overdue alerts and build
attestations. No request/response handling here.

How a status is computed (Pro's docs, "How status is calculated"): a policy's qualifying Tests are those of its in-scope
assets (through their Engagement), of a selected type (any type when none is selected), timed by ``Test.target_start``
and never in the future. An asset is compliant through the end of the interval after its last qualifying Test, due
after that and through the end of the grace period, and overdue beyond it; with no qualifying Test it is never scanned,
which is not overdue and never alerts. A reimport into an existing Test keeps that Test's recorded target start, so it
does not count as a new scan (Pro: "represented by that Test's recorded timestamp, not by a separate historical event").

Statuses are stored, not computed per request: Pro shows when each was evaluated, alerts once on the transition into
overdue and keeps ``overdue_since``, and all of that needs the previous state. The evaluator runs hourly (beat), after
each import for the imported asset, and after a policy is saved. Each policy costs a fixed number of queries whatever
its number of assets (one aggregate for the last scans, bulk writes in batches).
"""
import csv
import io
import logging
from collections import Counter
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import urlencode

from django.core.exceptions import ValidationError
from django.db import connection, transaction
from django.db.models import F, Window
from django.db.models.functions import Lag
from django.urls import reverse
from django.utils import timezone
from django.utils.text import slugify
from django.utils.translation import gettext as _

from dojo.models import Product
from dojo.pro.archived import live_q
from dojo.pro.compliance import queries
from dojo.pro.compliance.constants import (
    ATTESTATION_FORMATS,
    BULK_BATCH,
    MAX_ALERTS_PER_RUN,
    MAX_ATTESTATION_ASSETS,
    MAX_ATTESTATION_DAYS,
    CadenceStatus,
    Scope,
)
from dojo.pro.compliance.models import ScanCadencePolicy, ScanCadenceStatus

logger = logging.getLogger(__name__)

# ``alerted_at`` is not rewritten from the rows read above: a concurrent evaluation may have claimed the row since.
_STATUS_FIELDS = ("status", "last_test_at", "last_test_type", "overdue_since")


def classify(last_scan_at, interval_days, grace_days, now):
    """Pro's rule: compliant through the end of the interval, due through the end of the grace period, then overdue."""
    if last_scan_at is None:
        return CadenceStatus.NEVER_SCANNED
    deadline = last_scan_at + timedelta(days=interval_days)
    if now <= deadline:
        return CadenceStatus.COMPLIANT
    if now <= deadline + timedelta(days=grace_days):
        return CadenceStatus.DUE
    return CadenceStatus.OVERDUE


def evaluate_policy(policy, now=None, *, product_ids=None, budget=None) -> Counter:
    """
    Write ``policy``'s status rows (only for ``product_ids`` when given) and send its pending overdue alerts.

    A disabled policy loses its rows, and so does an asset that left the scope. ``overdue_since`` is set when the
    evaluator first sees the asset overdue and cleared once it is not (a new qualifying Test), together with
    ``alerted_at``, so a later overdue transition alerts again. ``budget`` caps the alerts of one run.
    """
    now = now or timezone.now()
    counts = Counter()
    statuses = ScanCadenceStatus.objects.filter(policy=policy)
    if product_ids is not None:
        statuses = statuses.filter(product_id__in=list(product_ids))
    if not policy.enabled:
        counts["removed"] += statuses.delete()[1].get(ScanCadenceStatus._meta.label, 0)
        return counts
    # An archived asset's rows are left exactly as they were (P3 3.7): not re-evaluated, removed or alerted. The first
    # evaluation after the restore picks them up again.
    statuses = statuses.filter(live_q(Product, "product__"))
    scope = queries.products_in_scope(policy)
    if product_ids is not None:
        scope = scope.filter(id__in=list(product_ids))
    in_scope = list(scope.values_list("id", flat=True))
    last = queries.last_scans(policy, scope.values("id"), now) if in_scope else {}
    existing = {row.product_id: row for row in statuses.only("id", "product_id", "status", "last_test_at",
                                                             "last_test_type_id", "overdue_since", "alerted_at")}
    creates, updates = [], []
    for product_id in in_scope:
        last_at, type_id = last.get(product_id, (None, None))
        status = classify(last_at, policy.interval_days, policy.grace_days, now)
        overdue = status == CadenceStatus.OVERDUE
        counts[status] += 1
        row = existing.get(product_id)
        if row is None:
            creates.append(ScanCadenceStatus(policy=policy, product_id=product_id, status=status, last_test_at=last_at,
                                             last_test_type_id=type_id, overdue_since=now if overdue else None,
                                             computed_at=now))
            continue
        values = {"status": status, "last_test_at": last_at, "last_test_type_id": type_id,
                  "overdue_since": (row.overdue_since or now) if overdue else None}
        if any(getattr(row, name) != value for name, value in values.items()):
            for name, value in values.items():
                setattr(row, name, value)
            updates.append(row)
    ScanCadenceStatus.objects.bulk_create(creates, batch_size=BULK_BATCH, ignore_conflicts=True)
    ScanCadenceStatus.objects.bulk_update(updates, _STATUS_FIELDS, batch_size=BULK_BATCH)
    statuses.exclude(status=CadenceStatus.OVERDUE).filter(alerted_at__isnull=False).update(alerted_at=None)
    statuses.update(computed_at=now)
    counts["removed"] += statuses.exclude(product_id__in=scope.values("id")).delete()[1].get(
        ScanCadenceStatus._meta.label, 0)
    counts["assets"] += len(in_scope)
    if policy.notify:
        counts["alerts"] += send_overdue_alerts(policy, statuses, now, budget)
    return counts


def claim_overdue_alerts(statuses, now, limit) -> list:
    """
    Stamp ``alerted_at`` on up to ``limit`` unalerted overdue rows and return them, so each is alerted at most once.

    Evaluations run concurrently (hourly, per policy, per import): the rows are locked with ``skip_locked``, so a second
    evaluation passes over rows another one is claiming, and once that commits it finds them stamped.
    """
    with transaction.atomic():
        ids = list(statuses.filter(status=CadenceStatus.OVERDUE, alerted_at__isnull=True)
                   .select_for_update(skip_locked=True, of=("self",)).order_by("overdue_since", "id")
                   .values_list("id", flat=True)[:limit])
        ScanCadenceStatus.objects.filter(id__in=ids).update(alerted_at=now)
    return list(ScanCadenceStatus.objects.filter(id__in=ids).select_related("product").order_by("overdue_since", "id"))


def send_overdue_alerts(policy, statuses, now, budget=None) -> int:
    """One asset-scoped alert per overdue episode (``alerted_at`` empty), through OSS ``create_notification``."""
    from dojo.notifications.helper import create_notification  # noqa: PLC0415 -- heavy import, only here

    budget = budget if budget is not None else {"left": MAX_ALERTS_PER_RUN}
    if budget["left"] <= 0:
        return 0
    failed = []
    claimed = claim_overdue_alerts(statuses, now, budget["left"])
    for row in claimed:
        product = row.product
        url = reverse("pro_scan_cadence") + "?" + urlencode({"status": CadenceStatus.OVERDUE, "policy": policy.id,
                                                             "asset": product.id})
        title = _("Scan overdue: %(asset)s") % {"asset": product.name}
        description = _("%(asset)s has had no qualifying scan for the policy “%(policy)s” since %(last)s (UTC). "
                        "Interval: %(interval)s days, grace: %(grace)s days.") % {
            "asset": product.name, "policy": policy.name, "last": f"{row.last_test_at.astimezone(UTC):%Y-%m-%d %H:%M}",
            "interval": policy.interval_days, "grace": policy.grace_days}
        try:
            create_notification(event="other", title=title, description=description, url=url, product=product)
        except Exception:
            logger.exception("Scan cadence alert for asset %s and policy %s could not be sent", product.id, policy.id)
            failed.append(row.id)
    if failed:  # released, so the next evaluation retries them
        ScanCadenceStatus.objects.filter(id__in=failed, alerted_at=now).update(alerted_at=None)
    sent = len(claimed) - len(failed)
    budget["left"] -= sent
    return sent


def _enabled_policies():
    return ScanCadencePolicy.objects.filter(enabled=True).prefetch_related("required_test_types").order_by("id")


def evaluate_all(now=None) -> Counter:
    """Every enabled policy; rows of disabled policies are removed. Returns the counts of the run."""
    now = now or timezone.now()
    counts = Counter()
    counts["removed"] += ScanCadenceStatus.objects.filter(policy__enabled=False).delete()[1].get(
        ScanCadenceStatus._meta.label, 0)
    budget = {"left": MAX_ALERTS_PER_RUN}
    for policy in _enabled_policies():
        counts["policies"] += 1
        counts.update(evaluate_policy(policy, now, budget=budget))
    return counts


def evaluate_product(product_id, now=None) -> Counter:
    """Re-evaluate one asset against every enabled policy (after an import)."""
    now = now or timezone.now()
    counts = Counter()
    budget = {"left": MAX_ALERTS_PER_RUN}
    for policy in _enabled_policies():
        counts["policies"] += 1
        counts.update(evaluate_policy(policy, now, product_ids=[product_id], budget=budget))
    return counts


def summarize(counts) -> str:
    return _("Scan cadence evaluated: %(policies)s policies, %(assets)s assets (%(overdue)s overdue, %(never)s never "
             "scanned, %(due)s due, %(compliant)s compliant), %(alerts)s alerts sent, %(removed)s rows removed.") % {
        "policies": counts["policies"], "assets": counts["assets"], "overdue": counts[CadenceStatus.OVERDUE],
        "never": counts[CadenceStatus.NEVER_SCANNED], "due": counts[CadenceStatus.DUE],
        "compliant": counts[CadenceStatus.COMPLIANT], "alerts": counts["alerts"], "removed": counts["removed"]}


# ---------------------------------------------------------------------------
# Attestation
# ---------------------------------------------------------------------------

def utc_today(now=None):
    return (now or timezone.now()).astimezone(UTC).date()


def attestation_window(start: date, end: date, now=None):
    """Inclusive UTC calendar days: (window start, window end); an end of today runs to ``now``. Raises ValidationError."""
    now = now or timezone.now()
    today = utc_today(now)
    if start > today or end > today:
        raise ValidationError(_("Future dates are rejected: the start and end dates must be today (UTC) or earlier."))
    if start > end:
        raise ValidationError(_("The start date must be on or before the end date."))
    if (end - start).days + 1 > MAX_ATTESTATION_DAYS:
        raise ValidationError(_("The window can be at most %(days)s days.") % {"days": MAX_ATTESTATION_DAYS})
    window_start = datetime.combine(start, time.min, tzinfo=UTC)
    window_end = now if end == today else datetime.combine(end + timedelta(days=1), time.min, tzinfo=UTC)
    return window_start, window_end


def _window_stats(policy, product_ids, window_start, window_end):
    """{product id: (count, first, last, longest gap between consecutive scans)} in one query (LAG per asset)."""
    upper = window_end - timedelta(microseconds=1)
    tests = (queries.qualifying_tests(policy, product_ids, upper).filter(target_start__gte=window_start)
             .annotate(pid=F("engagement__product_id"),
                       previous=Window(Lag("target_start"), partition_by=[F("engagement__product_id")],
                                       order_by=F("target_start").asc()))
             .order_by().values("pid", "target_start", "previous"))
    sql, params = tests.query.sql_with_params()
    with connection.cursor() as cursor:
        cursor.execute(
            f"SELECT s.pid, COUNT(*), MIN(s.target_start), MAX(s.target_start), MAX(s.target_start - s.previous) "
            f"FROM ({sql}) s GROUP BY s.pid", params)
        return {pid: (count, first, last, gap) for pid, count, first, last, gap in cursor.fetchall()}


def _days(delta):
    return round(delta.total_seconds() / 86400, 2)


def _iso(value):
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if value else ""


def scope_label(policy):
    from dojo.labels import get_labels  # noqa: PLC0415 -- lazy import, avoids circular dependency

    labels = get_labels()
    if policy.scope_type == Scope.ORGANIZATION:
        return f"{labels.ORG_LABEL}: {policy.product_type.name if policy.product_type_id else ''}"
    if policy.scope_type == Scope.REGULATION:
        return f"{_('Regulation')}: {policy.regulation.name if policy.regulation_id else ''}"
    if policy.scope_type == Scope.CRITICALITY:
        return f"{_('Business Criticality')}: {policy.get_business_criticality_display()}"
    if policy.scope_type == Scope.ASSET:
        return f"{labels.ASSET_LABEL}: {policy.product.name if policy.product_id else ''}"
    return str(Scope.ALL.label)


def _yes(value):
    return _("Yes") if value else _("No")


def attestation_rows(user, policy, start: date, end: date, now=None):
    """
    The attestation as rows: header facts, a blank row, the column titles, one row per in-scope asset ``user`` may view
    (assets with no scan included), ordered by name. Raises ValidationError on a bad window or too many assets.
    """
    now = now or timezone.now()
    window_start, window_end = attestation_window(start, end, now)
    products = queries.products_in_scope(policy).filter(id__in=queries.viewable_products(user).order_by().values("id"))
    total = products.count()
    if total > MAX_ATTESTATION_ASSETS:
        raise ValidationError(_("The policy covers %(count)s assets you can view; an attestation holds at most "
                                "%(max)s. Narrow the policy's scope.") % {"count": total, "max": MAX_ATTESTATION_ASSETS})
    profiles = queries.profiles_enabled()
    assets = list(products.order_by("name", "id").values_list(
        "id", "name", "business_criticality",
        "pro_regulatory_profile__supports_critical_or_important_function" if profiles else "id"))
    ids = products.values("id")
    stats = _window_stats(policy, ids, window_start, window_end) if assets else {}
    last = queries.last_scans(policy, ids, now) if assets else {}
    type_names = [test_type.name for test_type in policy.required_test_types.all()]
    criticality = dict(policy._meta.get_field("business_criticality").choices)
    window_days = _days(window_end - window_start)
    method = _("Qualifying Tests are the Tests of each in-scope asset (through its Engagement) whose type is one of "
               "the selected Test Types (any type when none is selected), timed by their target start; future "
               "timestamps do not count. The longest gap includes both window boundaries and is clipped to the window; "
               "it is compared with the interval without grace. Current status is calculated at generation time, "
               "independently of the window.")
    header = [
        (_("Scan Cadence Attestation"),),
        (_("Requested By"), user.get_full_name() or user.username, user.username),
        (_("Generated At (UTC)"), _iso(now)),
        (_("Window Start (UTC)"), _iso(window_start)),
        (_("Window End (UTC)"), _iso(window_end)),
        (_("Policy"), policy.name),
        (_("Policy ID"), policy.id),
        (_("Scope"), scope_label(policy)),
        (_("Only Critical or Important Functions"), _yes(policy.critical_functions_only),
         ("" if profiles else _("Regulatory profiles are not enabled: High and Very High business criticality is the "
                                "fallback.")) if policy.critical_functions_only else ""),
        (_("Qualifying Test Types"), ", ".join(type_names) or _("Any")),
        (_("Interval (Days)"), policy.interval_days),
        (_("Grace (Days)"), policy.grace_days),
        (_("Alert When an Asset Becomes Overdue"), _yes(policy.notify)),
        (_("Enabled"), _yes(policy.enabled)),
        (_("Method"), method),
        (_("Limits"), _("Uses the current policy and the current Test records: it cannot reconstruct deleted Tests or "
                        "past policy revisions. A dated export, not digitally signed.")),
        (_("Assets"), len(assets)),
        (),
        (_("Policy"), _("Interval (Days)"), _("Asset"), _("Business Criticality"), _("Critical or Important Function"),
         _("Qualifying Tests"), _("First Qualifying Test (UTC)"), _("Last Qualifying Test (UTC)"),
         _("Longest Gap (Days)"), _("Gap Exceeds Interval"), _("Current Status")),
    ]
    rows = []
    for product_id, name, business_criticality, critical_function in assets:
        count, first, last_in_window, inner_gap = stats.get(product_id, (0, None, None, None))
        if count:
            gap = max(first - window_start, window_end - last_in_window, inner_gap or timedelta(0))
        else:
            gap = window_end - window_start
        gap_days = _days(gap)
        status = classify(last.get(product_id, (None, None))[0], policy.interval_days, policy.grace_days, now)
        rows.append((policy.name, policy.interval_days, name, str(criticality.get(business_criticality or "", "")),
                     _yes(critical_function) if profiles else _("Unavailable (regulatory profiles are not enabled)"),
                     count, _iso(first), _iso(last_in_window), gap_days,
                     _yes(gap_days > policy.interval_days), str(CadenceStatus(status).label)))
    return header, rows, window_days


def attestation_filename(policy, start, end, fmt):
    slug = slugify(policy.name)[:60] or f"policy-{policy.id}"
    return f"scan-cadence-{slug}-{start:%Y-%m-%d}-{end:%Y-%m-%d}.{fmt}"


def build_attestation(user, policy, start: date, end: date, fmt, now=None) -> bytes:
    """The attestation file (CSV or XLSX), every text cell stored as text. Raises ValidationError."""
    if fmt not in ATTESTATION_FORMATS:
        raise ValidationError(_("Choose XLSX or CSV."))
    header, rows, _window_days = attestation_rows(user, policy, start, end, now)
    lines = [*header, *rows]
    if fmt == "csv":
        from dojo.utils_spreadsheet import TextCellWriter  # noqa: PLC0415 -- only needed here

        buffer = io.StringIO()
        TextCellWriter(buffer, quoting=csv.QUOTE_MINIMAL).writerows(lines)
        return buffer.getvalue().encode("utf-8")
    from openpyxl import Workbook  # noqa: PLC0415 -- heavy import, only here
    from openpyxl.styles import Font  # noqa: PLC0415

    from dojo.utils_spreadsheet import store_cells_as_text  # noqa: PLC0415

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Attestation"
    for line in lines:
        sheet.append([str(value) if not isinstance(value, int | float) else value for value in line])
    sheet["A1"].font = Font(bold=True)
    for cell in sheet[len(header)]:
        cell.font = Font(bold=True)
    store_cells_as_text(workbook)
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()
