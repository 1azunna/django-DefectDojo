"""
Ingestion Health business logic: find the sources, judge each against its own history, open and resolve anomalies,
send their notifications, acknowledge them and save thresholds. No request/response handling here.

Sources (Pro's docs, "Source kinds"): every upstream connector; every enabled Triage Engine rule with a schedule; and
one API import stream per asset and scan type once it had an import through the REST API in the last 30 days (removed
after 30 days without one unless an anomaly is still unresolved). API imports are recorded by the post-import hook
(``IngestionApiImport``), because OSS keeps no record of how a scan arrived; imports made by connectors run in Celery
and belong to the connector's row.

How each kind is judged (Pro's docs, "Anomaly kinds" and "Baseline rules"); each check yields raise, resolve or hold:

* Zero Result. Connector: its two latest successful syncs both submitted no findings and the median of its earlier
  successful syncs of the last 30 days (at least 3) is above zero; resolved by a successful sync with any findings.
  API stream: its latest settled run submitted none against such a baseline; resolved by a settled run with findings.
* Volume Drop. The latest settled successful run (a sync an hour after it finished; an API run 15 minutes after its
  last import) submitted some findings but fewer than the threshold share (default 50%) of the median of the runs
  before it (at least 3); resolved by a later settled run that reaches the threshold. A run with none is a zero result.
* Stale. Connector: it missed ``stale_after_missed_runs`` (default 3) scheduled sync slots in a row; a disabled
  connector or one without a credential has no schedule and is never stale. Rule: it missed that many slots of its
  schedule since its last run. API stream: longer than that many usual intervals since its last import, and longer
  than any gap of the last 30 days. Resolved once the source runs again. A source that never ran shows Never Ran.
* Auth Failed (connectors): its latest discovery or sync refused with HTTP 401 or 403 is newer than its latest
  successful operation; resolved by a successful discovery or sync.

A finding count is what the run's report held: created, reactivated and left untouched (closed ones were not in it).
The check is a fixed number of queries whatever the number of sources (one aggregate per kind, bulk writes), runs
hourly (beat), never on a GET, and does nothing while switched off. Snoozed sources raise nothing new; a source with
"Alert on Zero Results" off raises no zero result. Every anomaly notifies once: claimed race-safely like Scan Cadence
alerts, through OSS ``create_notification``.
"""
import logging
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import pairwise

from django.db import transaction
from django.db.models import Exists, OuterRef, Q, Sum
from django.db.models.functions import Coalesce
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.models import Product
from dojo.pro.archived import live_q
from dojo.pro.connectors.constants import ConnectorType, OperationStatus, OperationType
from dojo.pro.connectors.models import UpstreamConnector, UpstreamOperation
from dojo.pro.connectors.registry import get_spec
from dojo.pro.connectors.services import last_slot
from dojo.pro.ingestion.constants import (
    ANOMALY_ORDER,
    BULK_BATCH,
    CONNECTOR_SETTLE,
    CONNECTOR_SLOT_GRACE,
    CONNECTOR_ZERO_STREAK,
    KIND_ANOMALIES,
    MAX_ALERTS_PER_RUN,
    MAX_COUNTED_MISSED_RUNS,
    MIN_BASELINE_RUNS,
    MIN_INTERVAL_RUNS,
    MIN_STREAM_INTERVAL,
    RULE_SLOT_GRACE,
    STREAM_MERGE,
    WINDOW,
    AnomalyKind,
    AnomalyStatus,
    SourceKind,
    SourceStatus,
)
from dojo.pro.ingestion.models import IngestionAnomaly, IngestionApiImport, IngestionHealthSettings, IngestionSource
from dojo.pro.rules.constants import SCHEDULE_TRIGGER, Frequency, RunStatus
from dojo.pro.rules.models import Rule, RuleRun
from dojo.pro.rules.services import next_run

logger = logging.getLogger(__name__)

RAISE, RESOLVE, HOLD = "raise", "resolve", "hold"
# Pro's last_run_status vocabulary: success, error, timeout, pending, running.
OPERATION_RUN_STATUS = {OperationStatus.QUEUED: "pending", OperationStatus.RUNNING: "running",
                        OperationStatus.SUCCESS: "success", OperationStatus.FAILED: "error",
                        OperationStatus.TIMEOUT: "timeout"}
RULE_RUN_STATUS = {RunStatus.RUNNING: "running", RunStatus.SUCCESS: "success", RunStatus.ERROR: "error"}
RULE_INTERVAL = {Frequency.HOURLY: timedelta(hours=1), Frequency.DAILY: timedelta(days=1),
                 Frequency.WEEKLY: timedelta(days=7)}
_METRIC_FIELDS = ("last_run_at", "last_run_status", "last_result_count", "baseline_median", "baseline_sample_size",
                  "expected_interval_seconds", "longest_gap_seconds", "next_expected_at", "computed_at")


@dataclass
class Check:
    action: str = HOLD
    observed: int | None = None
    baseline: float | None = None


@dataclass
class Verdict:
    metrics: dict = field(default_factory=dict)
    checks: dict = field(default_factory=dict)  # {AnomalyKind: Check}


@dataclass
class Run:
    started: datetime
    ended: datetime
    findings: int


def median(values):
    return float(statistics.median(values)) if values else None


def baseline_of(counts):
    """(median, sample size), the median only once there are MIN_BASELINE_RUNS samples."""
    counts = list(counts)
    return (median(counts) if len(counts) >= MIN_BASELINE_RUNS else None), len(counts)


def judge_volume(count, baseline, percent) -> Check:
    """A settled run with some findings below ``percent`` of the baseline is a drop; one that reaches it resolves."""
    if baseline is None or count is None or count == 0:
        return Check()
    if count < baseline * percent / 100:
        return Check(RAISE, count, baseline)
    return Check(RESOLVE)


def judge_stale(missed, threshold) -> Check:
    return Check(RAISE, missed, None) if missed >= threshold else Check(RESOLVE)


def _seconds(delta):
    return int(delta.total_seconds()) if delta is not None else None


# ---------------------------------------------------------------------------
# Connectors
# ---------------------------------------------------------------------------

def connector_missed_slots(connector, anchor, now) -> int:
    """Sync slots of ``connector``'s schedule after ``anchor`` (its last sync) whose dispatch time has passed."""
    step = timedelta(hours=connector.sync_interval_hours)
    slot = last_slot(now - CONNECTOR_SLOT_GRACE, connector.sync_time, connector.sync_interval_hours)
    floor = max(anchor, connector.created)
    missed = 0
    while slot > floor and missed < MAX_COUNTED_MISSED_RUNS:
        missed += 1
        slot -= step
    return missed


def _connector_history(connector_ids, now):
    """In-window operations per connector (oldest first) and each connector's latest sync, in two queries."""
    found = (Coalesce(Sum("imports__findings_new"), 0) + Coalesce(Sum("imports__findings_reactivated"), 0)
             + Coalesce(Sum("imports__findings_untouched"), 0))
    operations = defaultdict(list)
    for op in (UpstreamOperation.objects.filter(connector_id__in=connector_ids, queued_at__gte=now - WINDOW)
               .annotate(found=found).order_by("connector_id", "queued_at", "id")
               .values("connector_id", "operation", "status", "queued_at", "end_time", "found",
                       "summary__auth_refused")):
        operations[op["connector_id"]].append(op)
    last_sync = {op.connector_id: op for op in (
        UpstreamOperation.objects.filter(connector_id__in=connector_ids, operation=OperationType.SYNC)
        .order_by("connector_id", "-queued_at", "-id").distinct("connector_id")
        .only("id", "connector_id", "status", "queued_at", "start_time", "end_time"))}
    return operations, last_sync


def judge_connector(source, connector, operations, last_sync, now) -> Verdict:
    spec = get_spec(connector.connector_key)
    counts_findings = spec is None or spec.connector_type == ConnectorType.FINDINGS
    syncs = [op for op in operations if op["operation"] == OperationType.SYNC
             and op["status"] == OperationStatus.SUCCESS]
    scheduled = connector.enabled and bool(connector.secret)
    verdict = Verdict()
    metrics = verdict.metrics
    metrics["last_run_at"] = (last_sync.end_time or last_sync.start_time or last_sync.queued_at) if last_sync else None
    metrics["last_run_status"] = OPERATION_RUN_STATUS.get(last_sync.status, "") if last_sync else ""
    metrics["last_result_count"] = syncs[-1]["found"] if syncs and counts_findings else None
    metrics["baseline_median"], metrics["baseline_sample_size"] = (
        baseline_of(op["found"] for op in syncs[:-1]) if counts_findings else (None, 0))
    step = timedelta(hours=connector.sync_interval_hours)
    metrics["expected_interval_seconds"] = _seconds(step) if scheduled else None
    metrics["longest_gap_seconds"] = None
    metrics["next_expected_at"] = (last_slot(now, connector.sync_time, connector.sync_interval_hours) + step
                                   if scheduled else None)

    if counts_findings:
        zero = Check()
        if len(syncs) >= CONNECTOR_ZERO_STREAK and not any(op["found"] for op in syncs[-CONNECTOR_ZERO_STREAK:]):
            baseline, _size = baseline_of(op["found"] for op in syncs[:-CONNECTOR_ZERO_STREAK])
            if baseline:
                zero = Check(RAISE, 0, baseline)
        elif syncs and syncs[-1]["found"]:
            zero = Check(RESOLVE)
        verdict.checks[AnomalyKind.ZERO_RESULT] = zero

        settled = [index for index, op in enumerate(syncs) if op["end_time"] and op["end_time"] <= now - CONNECTOR_SETTLE]
        if settled:
            judged = syncs[settled[-1]]
            baseline, _size = baseline_of(op["found"] for op in syncs[:settled[-1]])
            verdict.checks[AnomalyKind.VOLUME_DROP] = judge_volume(judged["found"], baseline,
                                                                   source.volume_drop_percent)

    if not scheduled:
        verdict.checks[AnomalyKind.STALE] = Check(RESOLVE)  # no sync schedule: never stale
    elif last_sync is not None:
        verdict.checks[AnomalyKind.STALE] = judge_stale(connector_missed_slots(connector, last_sync.queued_at, now),
                                                        source.stale_after_missed_runs)

    refused = [op["queued_at"] for op in operations if op["summary__auth_refused"] is True]
    succeeded = [op["queued_at"] for op in operations if op["status"] == OperationStatus.SUCCESS]
    if refused and (not succeeded or refused[-1] > succeeded[-1]):
        verdict.checks[AnomalyKind.AUTH_FAILED] = Check(RAISE)
    elif succeeded:
        verdict.checks[AnomalyKind.AUTH_FAILED] = Check(RESOLVE)
    return verdict


# ---------------------------------------------------------------------------
# Scheduled rules
# ---------------------------------------------------------------------------

def rule_missed_slots(schedule, anchor, now) -> int:
    """Slots of ``schedule`` after ``anchor`` (the rule's last run) whose tick has passed: actual firings only."""
    slot = next_run(schedule, anchor)
    missed = 0
    while slot is not None and slot <= now - RULE_SLOT_GRACE and missed < MAX_COUNTED_MISSED_RUNS:
        missed += 1
        slot = next_run(schedule, slot)
    return missed


def judge_rule(source, rule, last_run, now) -> Verdict:
    verdict = Verdict()
    interval = RULE_INTERVAL.get((rule.schedule or {}).get("frequency"), RULE_INTERVAL[Frequency.DAILY])
    verdict.metrics.update({
        "last_run_at": last_run.started if last_run else None,
        "last_run_status": RULE_RUN_STATUS.get(last_run.status, "") if last_run else "",
        "last_result_count": None, "baseline_median": None, "baseline_sample_size": 0,
        "expected_interval_seconds": _seconds(interval), "longest_gap_seconds": None,
        "next_expected_at": rule.next_run_at,
    })
    if last_run is not None:
        verdict.checks[AnomalyKind.STALE] = judge_stale(rule_missed_slots(rule.schedule, last_run.started, now),
                                                        source.stale_after_missed_runs)
    return verdict


# ---------------------------------------------------------------------------
# API import streams
# ---------------------------------------------------------------------------

def stream_runs(imports) -> list[Run]:
    """Imports less than STREAM_MERGE apart are one run, their findings summed. ``imports``: (time, findings), sorted."""
    runs = []
    for at, findings in imports:
        if runs and at - runs[-1].ended < STREAM_MERGE:
            runs[-1].ended = at
            runs[-1].findings += findings
        else:
            runs.append(Run(started=at, ended=at, findings=findings))
    return runs


def judge_stream(source, runs, now) -> Verdict:
    verdict = Verdict()
    metrics = verdict.metrics
    if not runs:
        # Kept past the window for an unresolved anomaly: only staleness can still change, from the stored values.
        interval = timedelta(seconds=source.expected_interval_seconds) if source.expected_interval_seconds else None
        longest = timedelta(seconds=source.longest_gap_seconds or 0)
        if interval and source.last_run_at:
            verdict.checks[AnomalyKind.STALE] = _stream_stale(source, source.last_run_at, interval, longest, now)
        return verdict
    settled = [run for run in runs if run.ended <= now - STREAM_MERGE]
    gaps = [later.started - earlier.ended for earlier, later in pairwise(runs)]
    interval = (max(median([gap.total_seconds() for gap in gaps]), MIN_STREAM_INTERVAL.total_seconds())
                if len(runs) >= MIN_INTERVAL_RUNS else None)
    interval = timedelta(seconds=interval) if interval is not None else None
    longest = max(gaps, default=timedelta(0))
    last_at = runs[-1].ended
    metrics.update({
        "last_run_at": last_at, "last_run_status": "success", "last_result_count": runs[-1].findings,
        "expected_interval_seconds": _seconds(interval), "longest_gap_seconds": _seconds(longest),
        "next_expected_at": last_at + interval if interval else None,
    })
    metrics["baseline_median"], metrics["baseline_sample_size"] = baseline_of(run.findings for run in settled[:-1])
    if settled:
        judged = settled[-1]
        baseline, _size = baseline_of(run.findings for run in settled[:-1])
        if judged.findings == 0:
            verdict.checks[AnomalyKind.ZERO_RESULT] = Check(RAISE, 0, baseline) if baseline else Check()
        else:
            verdict.checks[AnomalyKind.ZERO_RESULT] = Check(RESOLVE)
        verdict.checks[AnomalyKind.VOLUME_DROP] = judge_volume(judged.findings, baseline, source.volume_drop_percent)
    if interval:
        verdict.checks[AnomalyKind.STALE] = _stream_stale(source, last_at, interval, longest, now)
    return verdict


def _stream_stale(source, last_at, interval, longest, now) -> Check:
    """Pro: more than N usual intervals without an import, and longer than any gap of the last 30 days."""
    elapsed = now - last_at
    missed = min(int(elapsed / interval), MAX_COUNTED_MISSED_RUNS)
    if elapsed > interval * source.stale_after_missed_runs and elapsed > longest:
        return Check(RAISE, missed, None)
    return Check(RESOLVE)


def _stream_history(now):
    """{(product id, scan type): [Run]} of the last 30 days, from one ordered scan of the recorded imports."""
    imports = defaultdict(list)
    for product_id, scan_type, at, findings in (
            IngestionApiImport.objects.filter(imported_at__gte=now - WINDOW)
            .order_by("product_id", "scan_type", "imported_at", "id")
            .values_list("product_id", "scan_type", "imported_at", "findings").iterator(chunk_size=2000)):
        imports[product_id, scan_type].append((at, findings))
    return {key: stream_runs(rows) for key, rows in imports.items()}


# ---------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------

def _live_source_q(prefix=""):
    """Sources not on an archived asset (P3 3.7): connector and rule sources have no asset and always qualify."""
    return Q(**{f"{prefix}product__isnull": True}) | live_q(Product, f"{prefix}product__")


def _scheduled_rules():
    return Rule.objects.filter(enabled=True, trigger_type=SCHEDULE_TRIGGER).exclude(schedule={})


def sync_sources(now) -> Counter:
    """Create the missing sources and remove those that no longer qualify (see the module docstring)."""
    counts = Counter()
    known_connectors = set(IngestionSource.objects.filter(kind=SourceKind.CONNECTOR).values_list("connector_id",
                                                                                                  flat=True))
    new = [IngestionSource(kind=SourceKind.CONNECTOR, connector_id=cid)
           for cid in UpstreamConnector.objects.exclude(id__in=known_connectors).values_list("id", flat=True)]
    rules = _scheduled_rules().values("id")
    known_rules = set(IngestionSource.objects.filter(kind=SourceKind.SCHEDULED_RULE).values_list("rule_id", flat=True))
    new += [IngestionSource(kind=SourceKind.SCHEDULED_RULE, rule_id=rid)
            for rid in _scheduled_rules().exclude(id__in=known_rules).values_list("id", flat=True)]
    recent = IngestionApiImport.objects.filter(imported_at__gte=now - WINDOW)
    known_streams = set(IngestionSource.objects.filter(kind=SourceKind.API_IMPORT).values_list("product_id",
                                                                                                "scan_type"))
    new += [IngestionSource(kind=SourceKind.API_IMPORT, product_id=pid, scan_type=scan_type)
            for pid, scan_type in recent.order_by().values_list("product_id", "scan_type").distinct()
            if (pid, scan_type) not in known_streams]
    counts["added"] += len(IngestionSource.objects.bulk_create(new, batch_size=BULK_BATCH, ignore_conflicts=True))
    open_anomaly = IngestionAnomaly.objects.filter(source=OuterRef("pk")).exclude(status=AnomalyStatus.RESOLVED)
    imported = recent.filter(product_id=OuterRef("product_id"), scan_type=OuterRef("scan_type"))
    # An archived asset's stream is left as it was (archiving only hides): never removed while it is archived.
    gone = ((Q(kind=SourceKind.SCHEDULED_RULE) & ~Q(rule__in=rules))
            | (Q(kind=SourceKind.API_IMPORT) & ~Exists(imported) & ~Exists(open_anomaly) & _live_source_q()))
    counts["removed"] += IngestionSource.objects.filter(gone).delete()[1].get(IngestionSource._meta.label, 0)
    return counts


def _apply(source, verdict, unresolved, now, creates, resolves, counts):
    """Turn a verdict into anomaly writes: open what was raised (not while snoozed), resolve what recovered."""
    snoozed = source.snooze_until is not None and timezone.localdate(now) <= source.snooze_until
    for kind in KIND_ANOMALIES[source.kind]:
        check = verdict.checks.get(kind, Check())
        current = unresolved.get((source.id, kind))
        if current is not None and check.action == RESOLVE:
            resolves.append(current.id)
            counts["resolved"] += 1
        elif current is None and check.action == RAISE and not snoozed:
            if kind == AnomalyKind.ZERO_RESULT and not source.alert_on_zero_results:
                continue
            creates.append(IngestionAnomaly(source=source, kind=kind, detected_at=now, observed_value=check.observed,
                                            baseline_value=check.baseline))
            counts["opened"] += 1


def source_status(open_kinds, acknowledged, last_run_at) -> str:
    """Pro: the worst open anomaly; else Acknowledged when one is acknowledged; else Never Ran or Healthy."""
    for kind in ANOMALY_ORDER:
        if kind in open_kinds:
            return SourceStatus(kind)
    if acknowledged:
        return SourceStatus.ACKNOWLEDGED
    return SourceStatus.NEVER_RAN if last_run_at is None else SourceStatus.HEALTHY


def refresh_statuses(source_ids=None):
    """Recount each source's open and acknowledged anomalies and set its status (one aggregate, bulk update)."""
    sources = IngestionSource.objects.all() if source_ids is None else IngestionSource.objects.filter(id__in=source_ids)
    rows = (IngestionAnomaly.objects.filter(source__in=sources.values("id")).exclude(status=AnomalyStatus.RESOLVED)
            .values_list("source_id", "kind", "status"))
    open_kinds, acknowledged = defaultdict(set), Counter()
    for source_id, kind, status in rows:
        if status == AnomalyStatus.OPEN:
            open_kinds[source_id].add(kind)
        else:
            acknowledged[source_id] += 1
    updates = []
    for source in sources.only("id", "status", "open_anomalies", "acknowledged_anomalies", "last_run_at"):
        values = {"status": source_status(open_kinds[source.id], acknowledged[source.id], source.last_run_at),
                  "open_anomalies": len(open_kinds[source.id]), "acknowledged_anomalies": acknowledged[source.id]}
        if any(getattr(source, name) != value for name, value in values.items()):
            for name, value in values.items():
                setattr(source, name, value)
            updates.append(source)
    IngestionSource.objects.bulk_update(updates, ("status", "open_anomalies", "acknowledged_anomalies"),
                                        batch_size=BULK_BATCH)


def check_all(now=None) -> Counter:
    """The hourly check: every source judged, anomalies opened and resolved, notifications sent. Returns its counts."""
    now = now or timezone.now()
    counts = Counter()
    if not IngestionHealthSettings.load().enabled:
        counts["disabled"] = 1
        return counts
    counts.update(sync_sources(now))
    # An archived asset's streams are not judged (P3 3.7): no anomaly opens or resolves and no alert goes out while it
    # is archived; the first check after the restore judges them again.
    sources = list(IngestionSource.objects.filter(_live_source_q()).select_related("connector", "rule").order_by("id"))
    connector_ids = [s.connector_id for s in sources if s.kind == SourceKind.CONNECTOR]
    rule_ids = [s.rule_id for s in sources if s.kind == SourceKind.SCHEDULED_RULE]
    operations, last_syncs = _connector_history(connector_ids, now)
    last_runs = {run.rule_id: run for run in RuleRun.objects.filter(rule_id__in=rule_ids)
                 .order_by("rule_id", "-started", "-id").distinct("rule_id").only("id", "rule_id", "status", "started")}
    streams = _stream_history(now)
    unresolved = {(a.source_id, a.kind): a for a in IngestionAnomaly.objects.exclude(status=AnomalyStatus.RESOLVED)
                  .only("id", "source_id", "kind")}
    creates, resolves, updates = [], [], []
    for source in sources:
        counts[source.kind] += 1
        if source.kind == SourceKind.CONNECTOR:
            verdict = judge_connector(source, source.connector, operations.get(source.connector_id, []),
                                      last_syncs.get(source.connector_id), now)
        elif source.kind == SourceKind.SCHEDULED_RULE:
            verdict = judge_rule(source, source.rule, last_runs.get(source.rule_id), now)
        else:
            verdict = judge_stream(source, streams.get((source.product_id, source.scan_type), []), now)
        _apply(source, verdict, unresolved, now, creates, resolves, counts)
        for name, value in {**verdict.metrics, "computed_at": now}.items():
            setattr(source, name, value)
        updates.append(source)
    with transaction.atomic():
        IngestionSource.objects.bulk_update(updates, _METRIC_FIELDS, batch_size=BULK_BATCH)
        IngestionAnomaly.objects.filter(id__in=resolves).exclude(status=AnomalyStatus.RESOLVED).update(
            status=AnomalyStatus.RESOLVED, resolved_at=now)
        # A concurrent check may have opened the same anomaly: the unique constraint keeps one of them.
        IngestionAnomaly.objects.bulk_create(creates, batch_size=BULK_BATCH, ignore_conflicts=True)
        refresh_statuses()
    counts["pruned"] += IngestionApiImport.objects.filter(imported_at__lt=now - WINDOW - timedelta(days=1)).delete()[
        1].get(IngestionApiImport._meta.label, 0)
    counts["alerts"] += send_anomaly_alerts(now)
    return counts


def summarize(counts) -> str:
    return _("Ingestion health checked: %(connectors)s connectors, %(rules)s scheduled rules, %(streams)s API import "
             "streams; %(opened)s anomalies opened, %(resolved)s resolved, %(alerts)s alerts sent.") % {
        "connectors": counts[SourceKind.CONNECTOR], "rules": counts[SourceKind.SCHEDULED_RULE],
        "streams": counts[SourceKind.API_IMPORT], "opened": counts["opened"], "resolved": counts["resolved"],
        "alerts": counts["alerts"]}


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------

def source_name(source) -> str:
    if source.kind == SourceKind.CONNECTOR:
        return source.connector.tool_configuration.name
    if source.kind == SourceKind.SCHEDULED_RULE:
        return source.rule.name
    return f"{source.product.name} / {source.scan_type}"


def anomaly_message(anomaly) -> str:
    """
    What the anomaly means, in Pro's words (its connector tile and threshold help), in the source's own terms: a
    connector's syncs, an API stream's imports, a rule's runs (rules are only ever stale).
    """
    baseline = round(anomaly.baseline_value or 0)
    observed = anomaly.observed_value or 0
    stream = anomaly.source.kind == SourceKind.API_IMPORT
    if anomaly.kind == AnomalyKind.VOLUME_DROP:
        return (_("The last import submitted %(observed)s findings, well below the median of %(count)s per import over "
                  "the last 30 days. Check the tool filters, projects and credentials.") if stream else
                _("The last sync submitted %(observed)s findings, well below the median of %(count)s per sync over the "
                  "last 30 days. Check the tool filters, projects and credentials.")) % {
            "observed": observed, "count": baseline}
    if anomaly.kind == AnomalyKind.STALE:
        if stream:
            return _("The stream went %(count)s of its usual intervals without an import. Check that the service "
                     "feeding it is still importing.") % {"count": observed}
        if anomaly.source.kind == SourceKind.CONNECTOR:
            return _("The source missed %(count)s scheduled syncs in a row. Check that its schedule is enabled and that "
                     "the service feeding it is running.") % {"count": observed}
        return _("The source missed %(count)s scheduled runs in a row. Check that its schedule is enabled and that the "
                 "service feeding it is running.") % {"count": observed}
    if anomaly.kind == AnomalyKind.AUTH_FAILED:
        return _("The tool answered with HTTP 401 or 403. Update the credential in the connector settings.")
    return (_("The latest import succeeded but submitted no findings. Over the last 30 days the source returned a "
              "median of %(count)s findings per import. Check the tool filters, projects and credentials.") if stream else
            _("The latest syncs succeeded but submitted no findings. Over the last 30 days the source returned a median "
              "of %(count)s findings per sync. Check the tool filters, projects and credentials.")) % {"count": baseline}


def anomaly_headline(anomaly) -> str:
    """The connector tile's one-line message (Pro's UpstreamConnections tile)."""
    if anomaly.kind == AnomalyKind.VOLUME_DROP:
        return _("Returned %(observed)s Findings Against a Baseline of %(count)s") % {
            "observed": anomaly.observed_value or 0, "count": round(anomaly.baseline_value or 0)}
    if anomaly.kind == AnomalyKind.STALE:
        return _("Missed %(count)s Scheduled Syncs") % {"count": anomaly.observed_value or 0}
    if anomaly.kind == AnomalyKind.AUTH_FAILED:
        return _("The Tool Refused the Credential")
    return _("Returned 0 Findings Against a Baseline of %(count)s") % {"count": round(anomaly.baseline_value or 0)}


def tile_anomalies(connector_ids) -> dict:
    """{connector id: {"headline", "detail", "acknowledged"}} for the Upstream tiles; empty while switched off."""
    from dojo.pro.ingestion.queries import connector_anomalies  # noqa: PLC0415 -- queries imports this module's peers

    tiles = {}
    for connector_id, anomaly in connector_anomalies(connector_ids).items():
        detail = anomaly_message(anomaly)
        if anomaly.status == AnomalyStatus.ACKNOWLEDGED:
            detail = (_("Acknowledged by %(user)s: %(reason)s") % {"user": anomaly.acknowledged_by.username,
                                                                  "reason": anomaly.reason}
                      if anomaly.acknowledged_by_id else _("Acknowledged: %(reason)s") % {"reason": anomaly.reason})
        tiles[connector_id] = {"headline": anomaly_headline(anomaly), "detail": detail,
                               "acknowledged": anomaly.status == AnomalyStatus.ACKNOWLEDGED}
    return tiles


def claim_alerts(now, limit) -> list:
    """
    Stamp ``notified_at`` on up to ``limit`` open, unnotified anomalies and return them, so each notifies at most once.

    Checks may run concurrently (beat and the command): rows are locked with ``skip_locked``, so a second check
    passes over rows another one is claiming, and finds them stamped once that commits.
    """
    with transaction.atomic():
        # Never about an archived asset (its anomalies page is a 404): those stay unnotified until it is restored.
        ids = list(IngestionAnomaly.objects.filter(_live_source_q("source__"), status=AnomalyStatus.OPEN,
                                                    notified_at__isnull=True)
                   .select_for_update(skip_locked=True, of=("self",)).order_by("detected_at", "id")
                   .values_list("id", flat=True)[:limit])
        IngestionAnomaly.objects.filter(id__in=ids).update(notified_at=now)
    return list(IngestionAnomaly.objects.filter(id__in=ids).select_related(
        "source__connector__tool_configuration", "source__rule", "source__product").order_by("detected_at", "id"))


def send_anomaly_alerts(now, limit=MAX_ALERTS_PER_RUN) -> int:
    """
    One notification per anomaly (Pro's Ingestion Health Warning), through OSS ``create_notification``: an API stream's
    goes to the users who can view its asset, a connector's or rule's to superusers (no asset to scope it to).
    """
    from dojo.notifications.helper import create_notification  # noqa: PLC0415 -- heavy import, only here

    failed = []
    claimed = claim_alerts(now, limit)
    for anomaly in claimed:
        source = anomaly.source
        title = _("Ingestion health: %(kind)s on %(source)s") % {"kind": AnomalyKind(anomaly.kind).label,
                                                                  "source": source_name(source)}
        url = reverse("pro_ingestion_anomalies", args=[source.id])
        try:
            create_notification(event="other", title=title, description=anomaly_message(anomaly), url=url,
                                **({"product": source.product} if source.kind == SourceKind.API_IMPORT else {}))
        except Exception:
            logger.exception("Ingestion health alert for anomaly %s could not be sent", anomaly.id)
            failed.append(anomaly.id)
    if failed:  # released, so the next check retries them
        IngestionAnomaly.objects.filter(id__in=failed, notified_at=now).update(notified_at=None)
    return len(claimed) - len(failed)


# ---------------------------------------------------------------------------
# Writes from the page
# ---------------------------------------------------------------------------

def acknowledge(anomaly_id, *, source, user, reason, now=None) -> bool:
    """
    Acknowledge one open anomaly of ``source`` with a reason. False (nothing saved, the first reason kept) when it was
    acknowledged or resolved meanwhile, or is not this source's.
    """
    now = now or timezone.now()
    with transaction.atomic():
        anomaly = (IngestionAnomaly.objects.select_for_update().filter(id=anomaly_id, source=source,
                                                                       status=AnomalyStatus.OPEN).first())
        if anomaly is None:
            return False
        anomaly.status = AnomalyStatus.ACKNOWLEDGED
        anomaly.reason = reason
        anomaly.acknowledged_at = now
        anomaly.acknowledged_by = user
        anomaly.save(update_fields=["status", "reason", "acknowledged_at", "acknowledged_by"])
        refresh_statuses([source.id])
    return True


def save_settings(*, enabled, user):
    settings = IngestionHealthSettings.load()
    settings.enabled = enabled
    settings.updated_by = user
    settings.save()
    return settings
