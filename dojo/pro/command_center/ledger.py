"""
The posture ledger: one row of additive inputs per asset per day.

* ``snapshot()`` writes today's live rows (the daily Celery beat task calls it).
* ``reconstruct(days)`` rebuilds past days from finding dates (``backfill_posture_ledger``). A finding counts as
  open from its discovery date until it was mitigated (or, for findings closed as false positive, out of
  scope or accepted, until their last status update). Assets count as scanned on the days their tests were
  performed or created and their imports ran. Reconstructed rows are flagged and never overwrite live rows.
"""
from __future__ import annotations

import logging
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import date, timedelta

from django.db import transaction
from django.utils import timezone

from dojo.models import Finding, Product, Test, Test_Import
from dojo.pro.archived import live, live_q
from dojo.pro.command_center import automation, formula, queries
from dojo.pro.command_center.models import PostureLedgerDay
from dojo.pro.prioritization.constants import ACTIONABLE_BANDS

logger = logging.getLogger(__name__)
CHUNK = 200


def _chunks(items, size=CHUNK):
    items = list(items)
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _scoring_available() -> bool:
    from dojo.pro.prioritization.services import risk_scoring_available  # noqa: PLC0415 -- app registry

    return risk_scoring_available()


def _rule_actions_by_product(product_ids, now):
    if not automation.available():
        return None
    today = timezone.localdate(now)
    start = queries.day_start(today - timedelta(days=formula.MTTR_WINDOW_DAYS - 1))
    answer = automation.rule_actions(product_ids, start, now)
    return None if answer is None else (answer.get("by_product") or {})


def snapshot(product_ids=None) -> int:
    """Write (or refresh) today's live row for every asset. Returns the number of rows written."""
    now = timezone.now()
    today = timezone.localdate(now)
    scored = _scoring_available()
    ids = list(product_ids) if product_ids is not None else list(live(Product.objects.order_by("id")).values_list("id", flat=True))
    written = 0
    for chunk in _chunks(ids):
        inputs = queries.live_inputs_by_product(
            live(Finding.objects.filter(test__engagement__product_id__in=chunk)), chunk, now=now, scored=scored,
            rule_actions=_rule_actions_by_product(chunk, now),
        )
        rows = [PostureLedgerDay(date=today, product_id=pid, inputs=values, score=formula.score_of(values),
                                 formula_version=formula.FORMULA_VERSION, reconstructed=False)
                for pid, values in inputs.items()]
        PostureLedgerDay.objects.bulk_create(
            rows, update_conflicts=True, unique_fields=["date", "product"],
            update_fields=["inputs", "score", "formula_version", "reconstructed", "updated"],
        )
        written += len(rows)
    return written


# ----------------------------------------------------------------------------------------------------
# Reconstruction
# ----------------------------------------------------------------------------------------------------

class _Series:

    """Difference arrays over ``n`` days: add intervals, then read prefix sums."""

    def __init__(self, n):
        self.n = n
        self.diff = [0] * (n + 1)

    def add(self, start: int, end: int, amount=1):
        start, end = max(0, start), min(self.n, end)
        if start < end:
            self.diff[start] += amount
            self.diff[end] -= amount

    def values(self):
        out, running = [], 0
        for i in range(self.n):
            running += self.diff[i]
            out.append(running)
        return out


def _local_date(value):
    return timezone.localdate(value) if value else None


def _closed_on(row) -> date | None:
    """The day a finding stopped being open (None while it is still open)."""
    if row["is_mitigated"] and row["mitigated"]:
        return _local_date(row["mitigated"])
    if row["active"] and not (row["false_p"] or row["out_of_scope"] or row["risk_accepted"] or row["is_mitigated"]):
        return None
    return _local_date(row["last_status_update"]) or _local_date(row["created"]) or row["date"]


def _scan_days(product_ids, today):
    days = defaultdict(set)
    for pid, created, target in live(Test.objects.filter(engagement__product_id__in=product_ids)).values_list(
            "engagement__product_id", "created", "target_start"):
        for stamp in (created, target):
            if stamp and _local_date(stamp) <= today:
                days[pid].add(_local_date(stamp))
    for pid, created in Test_Import.objects.filter(live_q(Test, "test__"), test__engagement__product_id__in=product_ids).values_list(
            "test__engagement__product_id", "created"):
        if created:
            days[pid].add(_local_date(created))
    return {pid: sorted(values) for pid, values in days.items()}


def _any_between(sorted_days, low: date, high: date) -> bool:
    return bisect_right(sorted_days, high) - bisect_left(sorted_days, low) > 0


FINDING_FIELDS = (
    "test__engagement__product_id", "severity", "date", "created", "mitigated", "is_mitigated", "active", "false_p",
    "out_of_scope", "risk_accepted", "last_status_update", "sla_expiration_date", "known_exploited", "kev_date",
    "epss_score", "pro_priority__risk",
)


class _ProductHistory:

    def __init__(self, first: date, n: int, *, scored: bool):
        self.first, self.n, self.scored = first, n, scored
        lead = formula.MTTR_WINDOW_DAYS - 1
        self.lead = lead
        self.sev = {sev: _Series(n) for sev in formula.SEVERITIES}
        self.tracked, self.breached, self.past_ch = _Series(n), _Series(n), _Series(n)
        self.kev, self.prioritized = _Series(n), _Series(n)
        self.epss: dict[int, _Series] = {}
        self.resolved = [0] * (n + lead)      # mitigation events per day, with a 90-day lead-in
        self.mttr_seconds = [0] * (n + lead)
        self.earliest: date | None = None

    def idx(self, day: date | None, default: int) -> int:
        return default if day is None else (day - self.first).days

    def add(self, row):
        start = row["date"]
        if start is None:
            return
        self.earliest = start if self.earliest is None else min(self.earliest, start)
        closed = _closed_on(row)
        s, e = self.idx(start, 0), self.idx(closed, self.n)
        self.sev[row["severity"] if row["severity"] in self.sev else "Info"].add(s, e)
        sla = row["sla_expiration_date"]
        if sla:
            self.tracked.add(s, e)
            breach_start = max(s, self.idx(sla + timedelta(days=1), 0))
            self.breached.add(breach_start, e)
            if row["severity"] in queries.CRITICAL_HIGH:
                self.past_ch.add(breach_start, e)
        if row["known_exploited"]:
            self.kev.add(max(s, self.idx(row["kev_date"], s)), e)
        elif row["epss_score"] is not None:
            bucket = formula.epss_bin(row["epss_score"])
            self.epss.setdefault(bucket, _Series(self.n)).add(s, e)
        if self.scored:
            if row["pro_priority__risk"] in ACTIONABLE_BANDS:
                self.prioritized.add(s, e)
        elif row["known_exploited"] or row["severity"] in queries.CRITICAL_HIGH:
            self.prioritized.add(s, e)
        elif sla:
            self.prioritized.add(max(s, self.idx(sla + timedelta(days=1), 0)), e)
        if row["is_mitigated"] and row["mitigated"]:
            day = _local_date(row["mitigated"])
            pos = (day - self.first).days + self.lead
            if 0 <= pos < self.n + self.lead:
                self.resolved[pos] += 1
                self.mttr_seconds[pos] += max(0, int((row["mitigated"] - queries.day_start(start)).total_seconds()))

    def rows(self, product_id, scan_days, product_first, skip):
        sev = {key: series.values() for key, series in self.sev.items()}
        tracked, breached, past_ch = self.tracked.values(), self.breached.values(), self.past_ch.values()
        kev, prioritized = self.kev.values(), self.prioritized.values()
        epss = {bucket: series.values() for bucket, series in self.epss.items()}
        res_prefix, mttr_prefix = [0], [0]
        for count, seconds in zip(self.resolved, self.mttr_seconds, strict=True):
            res_prefix.append(res_prefix[-1] + count)
            mttr_prefix.append(mttr_prefix[-1] + seconds)
        starts = [d for d in (product_first, self.earliest, scan_days[0] if scan_days else None) if d]
        exists_from = min(starts) if starts else None
        for i in range(self.n):
            day = self.first + timedelta(days=i)
            if exists_from is None or day < exists_from or (day, product_id) in skip:
                continue
            open_by_severity = {key: values[i] for key, values in sev.items()}
            open_total = sum(open_by_severity.values())
            lo, hi = i, i + self.lead + 1  # the 90 days ending on ``day`` in lead-in coordinates
            inputs = formula.empty_inputs()
            inputs.update({
                "open_by_severity": open_by_severity,
                "sla_breached_total": breached[i], "sla_tracked_open": tracked[i], "past_sla_critical_high": past_ch[i],
                "kev_open": kev[i],
                "epss_scored_open": sum(values[i] for values in epss.values()),
                "epss_hist": {str(bucket): values[i] for bucket, values in epss.items() if values[i]},
                "prioritized_open": prioritized[i], "actionable_open": open_total,
                "products_total": 1,
                "products_assessed": 1 if scan_days and scan_days[0] <= day else 0,
                "scanned_90d": 1 if _any_between(scan_days, day - timedelta(days=formula.COVERAGE_WINDOW_DAYS - 1), day) else 0,
                "scanned_30d": 1 if _any_between(scan_days, day - timedelta(days=29), day) else 0,
                "vulnerable_assets": 1 if open_total else 0,
                "mitigated_in_window": res_prefix[hi] - res_prefix[lo],
                "mttr_seconds_sum_window": mttr_prefix[hi] - mttr_prefix[lo],
                "manual_closures_window": res_prefix[hi] - res_prefix[lo],
                "resolved_on_day": self.resolved[i + self.lead],
                "rule_actions_window": None,
            })
            yield PostureLedgerDay(date=day, product_id=product_id, inputs=inputs, score=formula.score_of(inputs),
                                   formula_version=formula.FORMULA_VERSION, reconstructed=True)


def reconstruct(days: int = 365, *, until: date | None = None, product_ids=None) -> dict:
    """
    Rebuild ``days`` past days (ending yesterday, or ``until``) from finding history.

    Existing reconstructed rows in the range are replaced; live rows are kept. Returns counts.
    """
    today = timezone.localdate()
    last = until or today - timedelta(days=1)
    first = last - timedelta(days=days - 1)
    scored = _scoring_available()
    ids = list(product_ids) if product_ids is not None else list(live(Product.objects.order_by("id")).values_list("id", flat=True))
    written = kept = 0
    for chunk in _chunks(ids):
        skip = set(PostureLedgerDay.objects.filter(product_id__in=chunk, date__range=(first, last), reconstructed=False)
                   .values_list("date", "product_id"))
        kept += len(skip)
        scan_days = _scan_days(chunk, last)
        product_first = {pid: _local_date(created) for pid, created in
                         live(Product.objects.filter(id__in=chunk)).values_list("id", "created")}
        histories = {pid: _ProductHistory(first, days, scored=scored) for pid in chunk}
        findings = (live(Finding.objects.filter(test__engagement__product_id__in=chunk, duplicate=False, date__lte=last))
                    .order_by().values(*FINDING_FIELDS))
        for row in findings.iterator(chunk_size=2000):
            histories[row["test__engagement__product_id"]].add(row)
        rows = []
        for pid, history in histories.items():
            rows.extend(history.rows(pid, scan_days.get(pid, []), product_first.get(pid), skip))
        with transaction.atomic():
            PostureLedgerDay.objects.filter(product_id__in=chunk, date__range=(first, last), reconstructed=True).delete()
            PostureLedgerDay.objects.bulk_create(rows, batch_size=1000)
        written += len(rows)
    return {"written": written, "kept_live": kept, "first": first, "last": last}
