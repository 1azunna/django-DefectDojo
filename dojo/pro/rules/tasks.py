"""
Celery tasks of the Triage Engine.

Beat entries this app needs (CELERY_BEAT_SCHEDULE):
  pro-rules-schedule-tick   dojo.pro.rules.tasks.schedule_tick         timedelta(minutes=15)  (or crontab(minute="*/15"))
  pro-rules-prune-history   dojo.pro.rules.tasks.prune_rule_history    crontab(hour=4, minute=15)
  pro-rules-retry-receipts  dojo.pro.rules.tasks.retry_dispatch_failed crontab(minute="*/15")
  pro-rules-close-import-groups dojo.pro.rules.tasks.close_import_groups crontab(minute="*/5")
"""
from __future__ import annotations

import logging
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.db.models.functions import Coalesce
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.models import Finding, Test
from dojo.pro.archived import live
from dojo.pro.diagnostics.constants import Source, Status
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask
from dojo.pro.rules import egress, services
from dojo.pro.rules.constants import (
    DISPATCH_STALL_HOURS,
    FINDING_TRIGGER,
    IMPORT_TRIGGER,
    MAX_CASCADE_DEPTH,
    PENDING_REDISPATCH_MINUTES,
    QUEUE_MAX_WAITS,
    QUEUE_RETRY_SECONDS,
    RECEIPT_PRUNE_BATCH,
    RECEIPT_PRUNE_PASSES,
    RECEIPT_RETRY_LIMIT,
    RECEIPT_RETRY_MINUTES,
    RETENTION_DAYS,
    RETRY_BACKOFF_SECONDS,
    SCHEDULED_TRIGGERS,
    WEBHOOK_TRIGGER,
    CycleStatus,
    DeliveryStatus,
    Mode,
    ReceiptStatus,
)
from dojo.pro.rules.models import ImportGroupCycle, Rule, RuleDelivery, RuleReport, RuleRun, WebhookReceipt

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def run_rule_task(rule_id, trigger="manual", event=None, triggered_by_id=None, waits=0, **kwargs):
    """Run one rule. When the rule already has a run in progress this run queues behind it."""
    event = event or {}
    depth = event.get("depth", 0)
    source_run_id = event.get("source_run_id")
    rule, run = services.claim_run(rule_id, trigger=trigger, event=event, triggered_by_id=triggered_by_id,
                                  depth=depth, source_run_id=source_run_id)
    if rule is None:
        return None
    if run is None:
        if waits >= QUEUE_MAX_WAITS:
            logger.warning("Triage Engine rule %s: dropped a queued %s run after %s waits", rule_id, trigger, waits)
            return None
        dojo_dispatch_task(run_rule_task, rule_id, trigger=trigger, event=event, triggered_by_id=triggered_by_id,
                           waits=waits + 1, countdown=QUEUE_RETRY_SECONDS, force_async=True)
        return None
    services.execute_run(rule, run)
    return run.id


def event_finding_ids(rule, payload):
    """The finding ids an import event hands to ``rule``, or None when the event does not wake it."""
    trigger = rule.graph and next((n for n in rule.graph.get("nodes", []) if n["type"] == rule.trigger_type), None)
    if trigger is None:
        return None
    config = trigger["config"]
    if rule.trigger_type == FINDING_TRIGGER:
        wanted = {"created": ("new",), "closed": ("closed",), "reopened": ("reactivated",),
                  "updated": (), "any": ("new", "closed", "reactivated")}.get(config.get("on", "created"), ())
        ids = [i for key in wanted for i in payload.get(f"{key}_finding_ids") or []]
        return ids or None
    if rule.trigger_type == IMPORT_TRIGGER:
        scan_types = {s.lower() for s in config.get("scan_types") or []}
        if scan_types and (payload.get("scan_type") or "").lower() not in scan_types:
            return None
        keys = ("new",) if config.get("findings") == "new" else ("new", "reactivated", "untouched")
        ids = [i for key in keys for i in payload.get(f"{key}_finding_ids") or []]
        return ids or None
    return None


@app.task(base=ProTask)
def run_rules_for_import(payload, **kwargs):
    """Fan an import out to every enabled rule whose trigger it wakes (one run task per rule)."""
    rules = list(Rule.objects.filter(enabled=True, trigger_type__in=(FINDING_TRIGGER, IMPORT_TRIGGER)).only(
        "id", "graph", "trigger_type", "trigger_event"))
    if not rules:
        return 0
    if "scan_type" not in payload:
        payload = {**payload, "scan_type": Test.objects.filter(id=payload.get("test_id"))
                   .values_list("test_type__name", flat=True).first() or ""}
    started = 0
    for rule in rules:
        finding_ids = event_finding_ids(rule, payload)
        if not finding_ids:
            continue
        kind = f"finding.{rule.trigger_event}" if rule.trigger_type == FINDING_TRIGGER else "import.landed"
        event = {"type": kind, "source": "import", "test_id": payload.get("test_id"),
                 "product_ids": [payload.get("product_id")], "scan_types": [payload.get("scan_type") or ""],
                 "finding_ids": finding_ids, "occurred_at": payload.get("occurred_at"),
                 "actor_user_id": payload.get("user_id"), "hand_started": False, "depth": 0, "rule_path": []}
        dojo_dispatch_task(run_rule_task, rule.id, trigger=kind, event=event,
                           triggered_by_id=payload.get("user_id"), force_async=True)
        started += 1
    return started


@app.task(base=ProTask)
def run_rules_for_changes(payload, **kwargs):
    """Fan finding changes out to enabled rules matching the event."""
    from dojo.pro.rules.graph import scoped_product_ids  # noqa: PLC0415
    from dojo.pro.rules.models import (  # noqa: PLC0415
        PendingFindingEvent,
        PendingFindingEventGate,
    )

    kind = payload.get("kind")
    actor_id = payload.get("actor_user_id")

    if payload.get("finding_ids") is None:
        with transaction.atomic():
            PendingFindingEventGate.objects.filter(kind=kind, actor_id=actor_id).delete()

        with transaction.atomic():
            claimed = list(
                PendingFindingEvent.objects.select_for_update(skip_locked=True)
                .filter(kind=kind, actor_id=actor_id)
                .values_list("id", "finding_id", "changed_fields", "created_at"),
            )
            if claimed:
                claimed_ids = [row[0] for row in claimed]
                PendingFindingEvent.objects.filter(id__in=claimed_ids).delete()

        if not claimed:
            return 0

        rules = list(Rule.objects.filter(
            enabled=True, trigger_type=FINDING_TRIGGER, trigger_event__in=(kind, "any"),
        ).only("id", "graph", "trigger_type", "trigger_event"))
        if not rules:
            return 0

        finding_fields = {}
        earliest_created = min(row[3] for row in claimed)
        for _, fid, cfields_str, _ in claimed:
            f_set = {f.strip() for f in cfields_str.split(",") if f.strip()} if cfields_str else set()
            if fid not in finding_fields:
                finding_fields[fid] = set(f_set)
            else:
                finding_fields[fid].update(f_set)

        by_field_set = {}
        for fid, f_set in finding_fields.items():
            field_tuple = tuple(sorted(f_set))
            by_field_set.setdefault(field_tuple, []).append(fid)

        occurred_at_str = earliest_created.isoformat() if hasattr(earliest_created, "isoformat") else str(earliest_created)
        started = 0
        for field_tuple, fids in by_field_set.items():
            for rule in rules:
                scoped_products = scoped_product_ids(rule.graph)
                rule_finding_ids = list(fids)
                if scoped_products:
                    rule_finding_ids = list(live(Finding.objects.all()).filter(
                        id__in=rule_finding_ids,
                        test__engagement__product_id__in=scoped_products,
                    ).values_list("id", flat=True))
                    if not rule_finding_ids:
                        continue

                event = {
                    "type": f"finding.{kind}",
                    "source": "hand",
                    "finding_ids": rule_finding_ids,
                    "changed_fields": list(field_tuple),
                    "depth": 0,
                    "rule_path": [],
                    "source_run_id": None,
                    "source_rule_id": None,
                    "actor_user_id": actor_id,
                    "hand_started": False,
                    "occurred_at": occurred_at_str,
                }
                dojo_dispatch_task(run_rule_task, rule.id, trigger=event["type"], event=event,
                                   triggered_by_id=actor_id, force_async=True)
                started += 1
        return started

    depth = payload.get("depth", 0)
    if depth > MAX_CASCADE_DEPTH:
        return 0
    rule_path = payload.get("rule_path") or []
    rules = list(Rule.objects.filter(
        enabled=True, trigger_type=FINDING_TRIGGER, trigger_event__in=(kind, "any"),
    ).exclude(id__in=rule_path).only("id", "graph", "trigger_type", "trigger_event"))
    if not rules:
        return 0

    started = 0
    for rule in rules:
        scoped_products = scoped_product_ids(rule.graph)
        rule_finding_ids = list(payload.get("finding_ids") or [])
        if scoped_products:
            rule_finding_ids = list(live(Finding.objects.all()).filter(
                id__in=rule_finding_ids,
                test__engagement__product_id__in=scoped_products,
            ).values_list("id", flat=True))
            if not rule_finding_ids:
                continue

        event = {
            "type": f"finding.{kind}",
            "source": payload.get("source", "rule"),
            "finding_ids": rule_finding_ids,
            "changed_fields": list(payload.get("changed_fields") or []),
            "depth": depth,
            "rule_path": list(rule_path),
            "source_run_id": payload.get("source_run_id"),
            "source_rule_id": payload.get("source_rule_id"),
            "actor_user_id": actor_id,
            "hand_started": False,
            "occurred_at": payload.get("occurred_at") or timezone.now().isoformat(),
        }
        dojo_dispatch_task(run_rule_task, rule.id, trigger=event["type"], event=event,
                           triggered_by_id=actor_id, force_async=True)
        started += 1
    return started


@app.task(base=ProTask)
def sweep_pending_rule_events(**kwargs):
    """Delete gates older than 5 minutes, and dispatch run_rules_for_changes for keys with pending rows > 5 min."""
    from dojo.pro.rules.models import (  # noqa: PLC0415
        PendingFindingEvent,
        PendingFindingEventGate,
    )

    cutoff = timezone.now() - timedelta(minutes=5)
    PendingFindingEventGate.objects.filter(created_at__lt=cutoff).delete()

    stale_keys = list(
        PendingFindingEvent.objects.filter(created_at__lt=cutoff)
        .values_list("kind", "actor_id")
        .distinct(),
    )
    dispatched = 0
    for kind, actor_id in stale_keys:
        payload = {"kind": kind, "actor_user_id": actor_id}
        dojo_dispatch_task(run_rules_for_changes, payload, force_async=True)
        dispatched += 1
    return dispatched


def redispatch_pending_deliveries():
    """Dispatch live deliveries left PENDING for 10 minutes, since their last replay if any (a refused dispatch)."""
    cutoff = timezone.now() - timedelta(minutes=PENDING_REDISPATCH_MINUTES)
    stuck = list(RuleDelivery.objects.annotate(pending_since=Coalesce("replayed_at", "created_at"))
                 .filter(mode=Mode.LIVE, status=DeliveryStatus.PENDING, pending_since__lt=cutoff)
                 .values_list("id", flat=True))
    dispatched = 0
    for delivery_id in stuck:
        try:
            dojo_dispatch_task(dispatch_delivery, delivery_id, force_async=True)
            dispatched += 1
        except Exception:
            logger.exception("Failed to redispatch Triage Engine delivery %s", delivery_id)
    return dispatched


@app.task(base=ProTask)
def schedule_tick(**kwargs):
    """Every 15 minutes: start each enabled scheduled rule whose slot has come, and book its next slot."""
    try:
        sweep_pending_rule_events()
    except Exception:
        logger.exception("Failed to sweep pending rule events")
    try:
        redispatch_pending_deliveries()
    except Exception:
        logger.exception("Failed to redispatch pending deliveries")

    now = timezone.now()
    due = list(Rule.objects.filter(enabled=True, trigger_type__in=SCHEDULED_TRIGGERS, next_run_at__lte=now)
               .values_list("id", "schedule", "next_run_at"))
    started = 0
    for rule_id, schedule, slot in due:
        # Book the next slot only if no other tick booked it first: the tick that wins starts the run.
        if not Rule.objects.filter(id=rule_id, next_run_at=slot).update(next_run_at=services.next_run(schedule, now)):
            continue
        event = {"type": "schedule", "source": "schedule", "occurred_at": now.isoformat(), "hand_started": False,
                 "depth": 0, "rule_path": []}
        dojo_dispatch_task(run_rule_task, rule_id, trigger="schedule", event=event, force_async=True)
        started += 1
    return started


@app.task(base=ProTask)
def dispatch_delivery(delivery_id, **kwargs):
    """Send one live delivery; retry with backoff up to max_attempts, then mark it dead."""
    with transaction.atomic():
        delivery = RuleDelivery.objects.select_for_update().filter(id=delivery_id).first()
        if delivery is None or delivery.mode != Mode.LIVE or delivery.status not in {
                DeliveryStatus.PENDING, DeliveryStatus.FAILED}:
            return None
        delivery.status = DeliveryStatus.DISPATCHED
        delivery.attempts += 1
        delivery.dispatched_at = timezone.now()
        delivery.save(update_fields=["status", "attempts", "dispatched_at"])
    try:
        response = egress.send(delivery)
    except egress.PermanentError as exc:
        _finish(delivery, DeliveryStatus.SKIPPED if exc.skip else DeliveryStatus.DEAD, str(exc))
        return delivery.status
    except Exception as exc:
        logger.warning("Triage Engine delivery %s attempt %s failed: %s", delivery.id, delivery.attempts, exc)
        if delivery.attempts >= delivery.max_attempts:
            _finish(delivery, DeliveryStatus.DEAD, str(exc))
        else:
            _finish(delivery, DeliveryStatus.FAILED, str(exc))
            backoff = RETRY_BACKOFF_SECONDS[min(delivery.attempts, len(RETRY_BACKOFF_SECONDS)) - 1]
            dojo_dispatch_task(dispatch_delivery, delivery.id, countdown=backoff, force_async=True)
        return delivery.status
    delivery.response = response
    warning = (response or {}).get("warning", "") if isinstance(response, dict) else ""
    _finish(delivery, DeliveryStatus.SENT, warning, sent=True)
    return delivery.status


def _finish(delivery, status, error, *, sent=False):
    import re  # noqa: PLC0415
    delivery.status = status
    sanitized_error = re.sub(r"(\?[^\s'\"<>]+)", "?[REDACTED]", error or "")
    delivery.last_error = sanitized_error[:2000]
    fields = ["status", "last_error", "response", "external_ref", "external_url"]
    if sent:
        delivery.sent_at = timezone.now()
        fields.append("sent_at")
    delivery.save(update_fields=fields)


@app.task(base=ProTask)
def sweep_stalled_deliveries(**kwargs):
    now = timezone.now()
    threshold = now - timedelta(hours=DISPATCH_STALL_HOURS)
    stalled_q = Q(status=DeliveryStatus.DISPATCHED) & (
        Q(dispatched_at__lt=threshold) | Q(dispatched_at__isnull=True, created_at__lt=threshold)
    )
    msg = _("No confirmation within 6 hours: the send was interrupted. Replay it to try again.")
    count = RuleDelivery.objects.filter(stalled_q).update(
        status=DeliveryStatus.DEAD,
        last_error=msg,
    )
    if count:
        record_event(
            source=Source.RULES,
            operation="delivery_sweep",
            status=Status.FAILED,
            summary=f"Marked {count} stalled delivery(ies) as dead after 6 hours without confirmation",
            detail={"stalled_count": count},
        )
    return count


@app.task(base=ProTask)
def prune_rule_history(**kwargs):
    """Delete runs (with their node traces), deliveries and webhook receipts older than the retention window."""
    cutoff = timezone.now() - timedelta(days=RETENTION_DAYS)
    deliveries, _ = RuleDelivery.objects.filter(created_at__lt=cutoff).delete()
    runs, _ = RuleRun.objects.filter(started__lt=cutoff).delete()
    receipts = prune_receipts(cutoff)
    cycles, _ = ImportGroupCycle.objects.exclude(status=CycleStatus.OPEN).filter(closed_at__lt=cutoff).delete()
    return {"runs": runs, "deliveries": deliveries, "receipts": receipts, "cycles": cycles,
            "reports": prune_rule_reports()}


def prune_receipts(cutoff):
    """
    Delete webhook receipts received before ``cutoff`` in batches of RECEIPT_PRUNE_BATCH ids, at most
    RECEIPT_PRUNE_PASSES batches per run (the rest go next run). Replays pointing at a batch are unlinked first, so the
    delete never has to load them for SET_NULL.
    """
    deleted = 0
    for _pass in range(RECEIPT_PRUNE_PASSES):
        ids = list(WebhookReceipt.objects.filter(received_at__lt=cutoff).order_by("id")
                   .values_list("id", flat=True)[:RECEIPT_PRUNE_BATCH])
        if not ids:
            break
        WebhookReceipt.objects.filter(replayed_from_id__in=ids).update(replayed_from=None)
        deleted += WebhookReceipt.objects.filter(id__in=ids).delete()[1].get(WebhookReceipt._meta.label, 0)
    return deleted


def prune_rule_reports(limit=500):
    """Delete the reports Generate a Report made whose Delete Generated Reports After has passed (file included)."""
    from dojo.pro.reporting.services import delete_report  # noqa: PLC0415 -- lazy import, avoids circular dependency

    expired = list(RuleReport.objects.filter(delete_after__lt=timezone.localdate(), report__isnull=False)
                   .select_related("report").order_by("id")[:limit])
    for link in expired:
        delete_report(link.report)
    return len(expired)


# --------------------------------------------------------------------------------------------------
# Webhook receipts
# --------------------------------------------------------------------------------------------------

def _give_up(receipt, reason):
    record_event(source=Source.RULES, operation="webhook_receipt", status=Status.FAILED,
                 summary=_('Webhook receipt #%(id)s of "%(name)s": %(reason)s')
                 % {"id": receipt.id, "name": receipt.receiver.name, "reason": reason},
                 provider=receipt.receiver.name, detail={"receiver_id": receipt.receiver_id, "receipt_id": receipt.id})


@app.task(base=ProTask)
def run_rules_for_receipt(receipt_id, **kwargs):
    """
    Wake every enabled rule that listens to the receipt's receiver: one run task each, run as the rule's owner.

    The receipt row is locked while its rules are queued, and rules already queued for it are remembered in
    ``rules_dispatched``, so a retry or a duplicate task never queues a rule twice (and ``claim_run`` refuses a
    second run of a rule for the same receipt). A refused queue leaves it Dispatch Failed for the 15-minute retry.
    """
    from dojo.pro.rules import webhooks  # noqa: PLC0415 -- webhooks imports this module lazily

    with transaction.atomic():
        receipt = (WebhookReceipt.objects.select_for_update(of=("self",)).select_related("receiver")
                   .filter(id=receipt_id).first())
        if receipt is None or receipt.status not in {ReceiptStatus.RECEIVED, ReceiptStatus.DISPATCH_FAILED}:
            return None
        receiver = receipt.receiver
        receipt.dispatch_attempts += 1
        if not receiver.enabled or not webhooks.receivers_enabled():
            receipt.status = ReceiptStatus.NO_LISTENERS
            receipt.reason = _("The receiver was turned off before its rules were woken.")
            receipt.save(update_fields=["status", "reason", "dispatch_attempts"])
            return receipt.status
        rules = [r for r in Rule.objects.filter(enabled=True, trigger_type=WEBHOOK_TRIGGER,
                                                trigger_event=str(receiver.id)).select_related("owner").order_by("id")
                 if webhooks.can_listen(r.owner, receiver)]
        done = set(receipt.rules_dispatched or [])
        failed = False
        for rule in rules:
            if rule.id in done:
                continue
            event = {"type": "webhook", "source": "webhook", "receipt_id": receipt.id, "receiver_id": receiver.id,
                     "occurred_at": receipt.received_at.isoformat(), "hand_started": False, "depth": 0,
                     "rule_path": []}
            try:
                dojo_dispatch_task(run_rule_task, rule.id, trigger="webhook", event=event, force_async=True)
            except Exception:
                logger.exception("Could not queue rule %s for webhook receipt %s", rule.id, receipt.id)
                failed = True
                break
            done.add(rule.id)
        receipt.rules_dispatched = sorted(done)
        if failed:
            receipt.status = ReceiptStatus.DISPATCH_FAILED
            receipt.reason = _("The task queue refused the delivery. It is retried every 15 minutes.")
            if receipt.dispatch_attempts >= RECEIPT_RETRY_LIMIT:
                receipt.reason = _("Gave up after %(n)s attempts: the task queue kept refusing the delivery.") % {
                    "n": receipt.dispatch_attempts}
                _give_up(receipt, receipt.reason)
        elif done:
            receipt.status, receipt.reason = ReceiptStatus.DISPATCHED, ""
        else:
            receipt.status = ReceiptStatus.NO_LISTENERS
            receipt.reason = _("No enabled rule listens to this receiver.")
        receipt.save(update_fields=["status", "reason", "rules_dispatched", "dispatch_attempts"])
    return receipt.status


@app.task(base=ProTask)
def retry_dispatch_failed(**kwargs):
    """Every 15 minutes: queue again the receipts the task queue refused, and those whose task was lost."""
    lost_before = timezone.now() - timedelta(minutes=RECEIPT_RETRY_MINUTES)
    receipts = list(WebhookReceipt.objects.filter(
        Q(status=ReceiptStatus.DISPATCH_FAILED, dispatch_attempts__lt=RECEIPT_RETRY_LIMIT)
        | Q(status=ReceiptStatus.RECEIVED, received_at__lt=lost_before)).order_by("id").select_related("receiver")[:500])
    queued = 0
    for receipt in receipts:
        try:
            dojo_dispatch_task(run_rules_for_receipt, receipt.id, force_async=True)
            queued += 1
        except Exception:
            logger.exception("Could not queue webhook receipt %s again", receipt.id)
            attempts = receipt.dispatch_attempts + 1
            reason = _("The task queue refused the delivery. It is retried every 15 minutes.")
            if attempts >= RECEIPT_RETRY_LIMIT:
                reason = _("Gave up after %(n)s attempts: the task queue kept refusing the delivery.") % {"n": attempts}
                _give_up(receipt, reason)
            WebhookReceipt.objects.filter(id=receipt.id).update(status=ReceiptStatus.DISPATCH_FAILED,
                                                                dispatch_attempts=attempts, reason=reason)
    return queued


# --------------------------------------------------------------------------------------------------
# When a Group of Scans Has Landed
# --------------------------------------------------------------------------------------------------

@app.task(base=ProTask)
def feed_import_groups(payload, **kwargs):
    """Add a landed import to the group rules' open cycles (queued after the import commits, never in the request)."""
    from dojo.pro.rules import import_groups  # noqa: PLC0415 -- import_groups imports this module lazily

    return import_groups.feed(payload)


@app.task(base=ProTask)
def close_import_groups(**kwargs):
    """Every 5 minutes: close the scan groups that completed and settled, or reached their deadline."""
    from dojo.pro.rules import import_groups  # noqa: PLC0415 -- import_groups imports this module lazily

    return import_groups.close()
