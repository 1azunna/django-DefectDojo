"""
Read-side queries of the Connect area: connector tiles with their health, records and operations.

A tile needs the record counts (one grouped query for every connector), the last operation (one query) and
the zero-results streak (one query over the last 30 days of syncs), so the catalog page costs a fixed
number of queries whatever the number of connectors.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db.models import Count, Q, Sum
from django.utils import timezone

from dojo.pro.connectors.constants import (
    STALLED_AFTER,
    UNFINISHED_STATUSES,
    Health,
    OperationStatus,
    OperationType,
    RecordState,
)
from dojo.pro.connectors.models import UpstreamConnector, UpstreamOperation, UpstreamRecord
from dojo.pro.connectors.registry import ConnectorSpec, get_spec

ZERO_RESULTS_WINDOW = timedelta(days=30)


@dataclass
class ZeroResults:
    runs: int
    since: datetime | None


@dataclass
class ConnectorTile:
    connector: UpstreamConnector
    spec: ConnectorSpec | None
    display_name: str
    health: str
    last_operation: UpstreamOperation | None
    records_total: int
    records_mapped: int
    records_unmapped: int
    records_visible: int
    zero_results: ZeroResults | None

    @property
    def operation_noun(self) -> str:
        if self.last_operation and self.last_operation.operation == OperationType.DISCOVER:
            return "discovery"
        return "sync"


def health_of(operation: UpstreamOperation | None, now: datetime | None = None) -> str:
    """Ok | in_progress | stalled | error | never_run, from the connector's last operation."""
    if operation is None:
        return Health.NEVER_RUN
    if operation.status in UNFINISHED_STATUSES:
        started = operation.start_time or operation.queued_at
        if started and started < (now or timezone.now()) - STALLED_AFTER:
            return Health.STALLED
        return Health.IN_PROGRESS
    if operation.status == OperationStatus.SUCCESS:
        return Health.OK
    return Health.ERROR


def _record_counts(connector_ids):
    rows = (UpstreamRecord.objects.filter(connector_id__in=connector_ids).values("connector_id")
            .annotate(total=Count("id", distinct=True),
                      mapped=Count("id", filter=Q(state=RecordState.GOOD, product__isnull=False)
                                   & (Q(api_scan_configuration__isnull=False) | Q(tests__isnull=False)),
                                   distinct=True),
                      unmapped=Count("id", filter=Q(state=RecordState.NEW), distinct=True),
                      missing=Count("id", filter=Q(state=RecordState.MISSING), distinct=True)))
    return {row["connector_id"]: row for row in rows}


def _last_operations(connector_ids):
    latest = {}
    for op in (UpstreamOperation.objects.filter(connector_id__in=connector_ids)
               .order_by("connector_id", "-queued_at", "-id").distinct("connector_id")):
        latest[op.connector_id] = op
    return latest


def _zero_results(connector_ids, now):
    """
    Per connector: how many syncs in a row (most recent first) imported nothing although an earlier sync of
    the last 30 days did import findings. None when there is no such streak.
    """
    syncs = (UpstreamOperation.objects
             .filter(connector_id__in=connector_ids, operation=OperationType.SYNC, status=OperationStatus.SUCCESS,
                     queued_at__gte=now - ZERO_RESULTS_WINDOW)
             .annotate(found=Sum("imports__findings_new") + Sum("imports__findings_reactivated")
                       + Sum("imports__findings_untouched"))
             .order_by("connector_id", "-queued_at")
             .values_list("connector_id", "queued_at", "found"))
    streaks: dict[int, ZeroResults | None] = {}
    done: set[int] = set()
    for connector_id, queued_at, found in syncs:
        if connector_id in done:
            continue
        streak = streaks.setdefault(connector_id, ZeroResults(0, None))
        if found:
            done.add(connector_id)
            if streak.runs == 0:
                streaks[connector_id] = None
            continue
        streak.runs += 1
        streak.since = queued_at
    # A streak that never met an import with findings is "no data yet", not "zero results"
    return {cid: streak for cid, streak in streaks.items() if cid in done and streak}


def connector_tiles(connectors=None, now=None) -> list[ConnectorTile]:
    now = now or timezone.now()
    connectors = list(connectors if connectors is not None
                      else UpstreamConnector.objects.select_related("tool_configuration").order_by("id"))
    ids = [c.id for c in connectors]
    counts = _record_counts(ids)
    last = _last_operations(ids)
    zero = _zero_results(ids, now)
    tiles = []
    for connector in connectors:
        spec = get_spec(connector.connector_key)
        row = counts.get(connector.id, {})
        total = row.get("total", 0)
        op = last.get(connector.id)
        tiles.append(ConnectorTile(
            connector=connector, spec=spec,
            display_name=spec.display_name if spec else connector.connector_key,
            health=health_of(op, now), last_operation=op,
            records_total=total, records_mapped=row.get("mapped", 0), records_unmapped=row.get("unmapped", 0),
            records_visible=total - row.get("missing", 0), zero_results=zero.get(connector.id),
        ))
    return tiles


VALID_RECORD_STATES = set(RecordState.values)


def connector_records(connector: UpstreamConnector, *, mapped: bool, search: str = "",
                      states: tuple[str, ...] | list[str] = ()):
    records = (connector.records
               .select_related("product", "engagement", "finalized_by")
               .prefetch_related("tests__test__test_type"))
    records = records.exclude(state=RecordState.NEW) if mapped else records.filter(state=RecordState.NEW)
    if states:
        valid_states = [s for s in states if s in VALID_RECORD_STATES]
        if valid_states:
            records = records.filter(state__in=valid_states)
    if search:
        records = records.filter(Q(vendor_name__icontains=search) | Q(vendor_id__icontains=search)
                                 | Q(vendor_key_2__icontains=search))
    return records.order_by("vendor_name", "vendor_id", "id")


def connector_operations(connector: UpstreamConnector):
    return (connector.operations.select_related("requested_by")
            .prefetch_related("imports")
            .order_by("-queued_at", "-id"))
