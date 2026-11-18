"""
Authorized aggregations for the Command Center.

Every function reads only the scope it is handed: a findings queryset that already went through
``get_authorized_findings`` and the list of product ids from ``get_authorized_products``. Each block is one
grouped query (``order_by()`` clears the default ordering, which would otherwise leak into GROUP BY).
"""
from __future__ import annotations

from datetime import date, datetime, time, timedelta

from django.db.models import Count, DateTimeField, DurationField, ExpressionWrapper, F, Max, Min, Q, Sum
from django.db.models.functions import Cast, Floor
from django.utils import timezone

from dojo.models import Test, Test_Import, Test_Import_Finding_Action
from dojo.pro.archived import live, live_q, live_risk_acceptances
from dojo.pro.command_center import formula
from dojo.pro.prioritization.constants import ACTIONABLE_BANDS, RiskBand

SEVERITIES = formula.SEVERITIES
CRITICAL_HIGH = ("Critical", "High")
PRODUCT = "test__engagement__product_id"

# Open = still needs work: active, not a duplicate, not false positive / out of scope / accepted / mitigated.
OPEN_Q = Q(active=True, duplicate=False, false_p=False, out_of_scope=False, risk_accepted=False, is_mitigated=False)
UNIQUE_Q = Q(duplicate=False)
SILENT_AFTER_DAYS = 7


def day_start(day: date) -> datetime:
    """Midnight at the start of ``day`` in the current time zone (aware)."""
    return timezone.make_aware(datetime.combine(day, time.min))


def between_days(field: str, start: date, end: date) -> Q:
    """``field`` (a DateTimeField) falls on any day from ``start`` to ``end`` inclusive."""
    return Q(**{f"{field}__gte": day_start(start), f"{field}__lt": day_start(end + timedelta(days=1))})


def breached_q(today: date) -> Q:
    return Q(sla_expiration_date__lt=today)


def risk_q(*, scored: bool, today: date) -> dict[str, Q]:
    """
    The actionable risk bands as Q objects.

    With risk scoring, the Prioritization Engine's bands. Without it, the documented fallback:
    Urgent = known exploited, or Critical past its SLA; Needs Action = any other Critical or High, or past SLA.
    """
    if scored:
        return {RiskBand.URGENT: Q(pro_priority__risk=RiskBand.URGENT),
                RiskBand.NEEDS_ACTION: Q(pro_priority__risk=RiskBand.NEEDS_ACTION)}
    urgent = Q(known_exploited=True) | (Q(severity="Critical") & breached_q(today))
    needs_action = ~urgent & (Q(severity__in=CRITICAL_HIGH) | breached_q(today))
    return {RiskBand.URGENT: urgent, RiskBand.NEEDS_ACTION: needs_action}


def actionable_q(*, scored: bool, today: date) -> Q:
    if scored:
        return Q(pro_priority__risk__in=ACTIONABLE_BANDS)
    bands = risk_q(scored=False, today=today)
    return bands[RiskBand.URGENT] | bands[RiskBand.NEEDS_ACTION]


def _resolution_seconds():
    """Seconds from discovery (Finding.date, midnight) to mitigation."""
    return ExpressionWrapper(F("mitigated") - Cast("date", DateTimeField()), output_field=DurationField())


def _resolved_after_discovery() -> Q:
    return Q(mitigated__gte=Cast("date", DateTimeField()))


def _seconds(value) -> int:
    return int(value.total_seconds()) if value else 0


# ----------------------------------------------------------------------------------------------------
# Posture inputs per asset (live)
# ----------------------------------------------------------------------------------------------------

def scan_evidence(product_ids, now: datetime) -> dict[int, dict]:
    """Per asset: first and last scan evidence (tests created or performed, imports and reimports)."""
    evidence: dict[int, dict] = {}

    def note(pid, *stamps):
        row = evidence.setdefault(pid, {"first": None, "last": None})
        for stamp in stamps:
            if stamp is None or stamp > now:
                continue
            row["first"] = stamp if row["first"] is None else min(row["first"], stamp)
            row["last"] = stamp if row["last"] is None else max(row["last"], stamp)

    tests = (live(Test.objects.filter(engagement__product_id__in=product_ids)).order_by()
             .values("engagement__product_id")
             .annotate(first_created=Min("created"), last_created=Max("created"),
                       first_target=Min("target_start"), last_target=Max("target_start", filter=Q(target_start__lte=now))))
    for row in tests:
        note(row["engagement__product_id"], row["first_created"], row["last_created"], row["first_target"],
             row["last_target"])
    imports = (Test_Import.objects.filter(live_q(Test, "test__"), test__engagement__product_id__in=product_ids).order_by()
               .values("test__engagement__product_id").annotate(last=Max("created")))
    for row in imports:
        note(row["test__engagement__product_id"], row["last"])
    return evidence


def live_inputs_by_product(findings, product_ids, *, now: datetime, scored: bool, rule_actions=None) -> dict[int, dict]:
    """
    Additive posture inputs for each asset, as of ``now`` (see ``formula``).

    ``findings`` is an authorized findings queryset; ``rule_actions`` maps product id -> rule actions in the
    90-day window, or is None when no rules ledger exists.
    """
    today = timezone.localdate(now)
    window_start = today - timedelta(days=formula.MTTR_WINDOW_DAYS - 1)
    in_window = between_days("mitigated", window_start, today)
    resolved = Q(is_mitigated=True, duplicate=False) & in_window
    breached = breached_q(today)
    aggregates = {f"open_{sev}": Count("id", filter=OPEN_Q & Q(severity=sev)) for sev in SEVERITIES}
    aggregates.update(
        sla_breached=Count("id", filter=OPEN_Q & breached),
        sla_tracked=Count("id", filter=OPEN_Q & Q(sla_expiration_date__isnull=False)),
        past_sla_ch=Count("id", filter=OPEN_Q & breached & Q(severity__in=CRITICAL_HIGH)),
        kev=Count("id", filter=OPEN_Q & Q(known_exploited=True)),
        epss_scored=Count("id", filter=OPEN_Q & Q(known_exploited=False, epss_score__isnull=False)),
        prioritized=Count("id", filter=OPEN_Q & actionable_q(scored=scored, today=today)),
        mitigated_window=Count("id", filter=resolved),
        mttr_sum=Sum(_resolution_seconds(), filter=resolved & _resolved_after_discovery()),
        resolved_today=Count("id", filter=Q(is_mitigated=True, duplicate=False) & between_days("mitigated", today, today)),
    )
    rows = {row[PRODUCT]: row for row in findings.order_by().values(PRODUCT).annotate(**aggregates)}

    hist: dict[int, dict] = {}
    bins = (findings.filter(OPEN_Q, known_exploited=False, epss_score__isnull=False).order_by()
            .annotate(bucket=Floor(F("epss_score") * formula.EPSS_BINS)).values(PRODUCT, "bucket")
            .annotate(n=Count("id")))
    for row in bins:
        bucket = str(min(formula.EPSS_BINS - 1, max(0, int(row["bucket"] or 0))))
        product_hist = hist.setdefault(row[PRODUCT], {})
        product_hist[bucket] = product_hist.get(bucket, 0) + row["n"]

    evidence = scan_evidence(product_ids, now)
    cutoff_90 = day_start(today - timedelta(days=formula.COVERAGE_WINDOW_DAYS - 1))
    cutoff_30 = day_start(today - timedelta(days=29))
    result = {}
    for pid in product_ids:
        row = rows.get(pid) or {}
        scans = evidence.get(pid) or {}
        open_by_severity = {sev: int(row.get(f"open_{sev}") or 0) for sev in SEVERITIES}
        open_total = sum(open_by_severity.values())
        last = scans.get("last")
        inputs = formula.empty_inputs()
        inputs.update({
            "open_by_severity": open_by_severity,
            "sla_breached_total": int(row.get("sla_breached") or 0),
            "sla_tracked_open": int(row.get("sla_tracked") or 0),
            "past_sla_critical_high": int(row.get("past_sla_ch") or 0),
            "kev_open": int(row.get("kev") or 0),
            "epss_scored_open": int(row.get("epss_scored") or 0),
            "epss_hist": hist.get(pid, {}),
            "prioritized_open": int(row.get("prioritized") or 0),
            "actionable_open": open_total,
            "products_total": 1,
            "products_assessed": 1 if scans.get("first") else 0,
            "scanned_90d": 1 if last and last >= cutoff_90 else 0,
            "scanned_30d": 1 if last and last >= cutoff_30 else 0,
            "vulnerable_assets": 1 if open_total else 0,
            "mitigated_in_window": int(row.get("mitigated_window") or 0),
            "mttr_seconds_sum_window": _seconds(row.get("mttr_sum")),
            "manual_closures_window": int(row.get("mitigated_window") or 0),
            "resolved_on_day": int(row.get("resolved_today") or 0),
            "rule_actions_window": None if rule_actions is None else int(rule_actions.get(pid, 0)),
        })
        result[pid] = inputs
    return result


# ----------------------------------------------------------------------------------------------------
# Scene blocks
# ----------------------------------------------------------------------------------------------------

def window_counts(findings, *, start: date, end: date, prev_start: date, prev_end: date, today: date,
                  scored: bool, jira: bool) -> dict:
    """One aggregate for flow, outcomes, families and the active/MTTR strip."""
    in_window = Q(date__gte=start, date__lte=end)
    in_prev = Q(date__gte=prev_start, date__lte=prev_end)
    resolved = Q(is_mitigated=True, duplicate=False) & between_days("mitigated", start, end)
    resolved_prev = Q(is_mitigated=True, duplicate=False) & between_days("mitigated", prev_start, prev_end)
    breached = breached_q(today)
    bands = risk_q(scored=scored, today=today)
    agg = {
        "ingested": Count("id", filter=in_window),
        "ingested_prev": Count("id", filter=in_prev),
        "unique_prev": Count("id", filter=in_prev & UNIQUE_Q),
        "after_triage": Count("id", filter=in_window & UNIQUE_Q & Q(false_p=False, out_of_scope=False, risk_accepted=False)),
        "actionable_urgent": Count("id", filter=in_window & OPEN_Q & bands[RiskBand.URGENT]),
        "actionable_needs_action": Count("id", filter=in_window & OPEN_Q & bands[RiskBand.NEEDS_ACTION]),
        "known_exploited": Count("id", filter=OPEN_Q & Q(known_exploited=True)),
        "under_review": Count("id", filter=OPEN_Q & Q(under_review=True)),
        "resolved": Count("id", filter=resolved),
        "resolved_prev": Count("id", filter=resolved_prev),
        "resolved_verified": Count("id", filter=resolved & Q(verified=True)),
        "accepted_findings": Count("id", filter=UNIQUE_Q & Q(risk_accepted=True)),
    }
    if jira:
        agg["ticketed"] = Count("id", filter=OPEN_Q & Q(jira_issue__isnull=False))
    for sev in SEVERITIES:
        agg[f"unique_{sev}"] = Count("id", filter=in_window & UNIQUE_Q & Q(severity=sev))
        agg[f"active_{sev}"] = Count("id", filter=OPEN_Q & Q(severity=sev))
        agg[f"needs_attention_{sev}"] = Count("id", filter=OPEN_Q & breached & Q(severity=sev) & Q(severity__in=CRITICAL_HIGH))
        agg[f"resolved_{sev}"] = Count("id", filter=resolved & Q(severity=sev))
        agg[f"accepted_{sev}"] = Count("id", filter=UNIQUE_Q & Q(risk_accepted=True, severity=sev))
        agg[f"mttr_sum_{sev}"] = Sum(_resolution_seconds(), filter=resolved & _resolved_after_discovery() & Q(severity=sev))
        agg[f"mttr_n_{sev}"] = Count("id", filter=resolved & _resolved_after_discovery() & Q(severity=sev))
    row = findings.order_by().aggregate(**agg)
    for sev in SEVERITIES:
        row[f"mttr_sum_{sev}"] = _seconds(row[f"mttr_sum_{sev}"])
    return row


def source_rows(findings, product_ids, *, start: date, end: date) -> list[dict]:
    """Findings discovered in the window by scan type, joined with that scan type's import ledger."""
    volumes = (findings.filter(date__gte=start, date__lte=end).order_by()
               .values("test__test_type_id", "test__test_type__name").annotate(volume=Count("id")))
    imports = (Test_Import.objects.filter(live_q(Test, "test__"), test__engagement__product_id__in=product_ids,
                                          created__lt=day_start(end + timedelta(days=1)))
               .order_by().values("test__test_type_id", "test__test_type__name")
               .annotate(records=Count("id", filter=between_days("created", start, end)), last_seen=Max("created")))
    rows: dict[int, dict] = {}
    for row in volumes:
        rows[row["test__test_type_id"]] = {"id": row["test__test_type_id"], "name": row["test__test_type__name"],
                                           "volume": row["volume"], "records": 0, "last_seen": None}
    for row in imports:
        entry = rows.get(row["test__test_type_id"])
        if entry is None:
            if not row["records"]:
                continue  # a scan type that neither produced findings nor imported in the window
            entry = rows[row["test__test_type_id"]] = {"id": row["test__test_type_id"], "name": row["test__test_type__name"],
                                                       "volume": 0, "records": 0, "last_seen": None}
        entry["records"] = row["records"]
        entry["last_seen"] = row["last_seen"]
    return sorted(rows.values(), key=lambda r: (-r["volume"], -r["records"], r["name"].lower()))


def matched_existing(product_ids, *, start: date, end: date) -> dict:
    """What imports in the window did to findings that already existed (the import ledger)."""
    from dojo.models import (  # noqa: PLC0415 -- constants live with the models
        IMPORT_CLOSED_FINDING,
        IMPORT_CREATED_FINDING,
        IMPORT_REACTIVATED_FINDING,
        IMPORT_UNTOUCHED_FINDING,
    )

    actions = Test_Import_Finding_Action.objects.filter(
        test_import__test__engagement__product_id__in=product_ids,
    ).filter(between_days("test_import__created", start, end)).order_by()
    return actions.aggregate(
        created=Count("id", filter=Q(action=IMPORT_CREATED_FINDING)),
        closed=Count("id", filter=Q(action=IMPORT_CLOSED_FINDING)),
        reactivated=Count("id", filter=Q(action=IMPORT_REACTIVATED_FINDING)),
        untouched=Count("id", filter=Q(action=IMPORT_UNTOUCHED_FINDING)),
        imports=Count("test_import_id", distinct=True),
    )


def risk_acceptance_counts(product_ids, *, now: datetime) -> dict:
    """Accepted risk (decision Accept, not expired) and mitigated with controls (decision Mitigate)."""
    from dojo.models import Risk_Acceptance  # noqa: PLC0415 -- app registry

    acceptances = live_risk_acceptances(Risk_Acceptance.objects.filter(engagement__product_id__in=product_ids)).order_by()
    not_expired = Q(expiration_date__isnull=True) | Q(expiration_date__gt=now)
    accepted = Q(decision=Risk_Acceptance.TREATMENT_ACCEPT) & not_expired
    controls = Q(decision=Risk_Acceptance.TREATMENT_MITIGATE) & not_expired
    return acceptances.aggregate(
        accepted=Count("id", filter=accepted, distinct=True),
        accepted_finding_count=Count("accepted_findings", filter=accepted, distinct=True),
        controls=Count("id", filter=controls, distinct=True),
        controls_finding_count=Count("accepted_findings", filter=controls, distinct=True),
        expiring_30d=Count("id", filter=accepted & Q(expiration_date__gt=now, expiration_date__lte=now + timedelta(days=30)), distinct=True),
        overdue=Count("id", filter=Q(decision=Risk_Acceptance.TREATMENT_ACCEPT, expiration_date__lte=now,
                                     expiration_date_handled__isnull=True), distinct=True),
    )
