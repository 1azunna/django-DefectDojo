"""Event buffering, listener detection, and classification for Finding-change events and cascades."""
from __future__ import annotations

import contextvars
import logging
from functools import partial

from django.core.cache import cache
from django.core.exceptions import MultipleObjectsReturned
from django.db import IntegrityError, transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.rules.constants import (
    FINDING_CHANGE_DEBOUNCE_SECONDS,
    FINDING_EVENTS,
    FINDING_LISTENER_CACHE_KEY,
    FINDING_TRIGGER,
    LISTENER_CACHE_SECONDS,
)
from dojo.pro.rules.models import PendingFindingEvent, PendingFindingEventGate, Rule

logger = logging.getLogger(__name__)

rule_run_active = contextvars.ContextVar("pro_rules_rule_run_active", default=False)
_events_buffer = contextvars.ContextVar("pro_rules_events_buffer", default=None)
_hand_buffers = contextvars.ContextVar("pro_rules_hand_buffers", default=None)


def _new_val(val):
    if isinstance(val, (tuple, list)) and len(val) == 2:
        return val[1]
    return val


def classify(changed_fields) -> str:
    """
    Classify finding changes into 'reopened', 'closed', or 'updated'.
    - reopened when active turns true
    - closed when is_mitigated, false_p, out_of_scope or risk_accepted turns true / active turns false
    - else updated
    """
    if not changed_fields:
        return "updated"
    if isinstance(changed_fields, dict):
        if "active" in changed_fields:
            val = _new_val(changed_fields["active"])
            if val is True:
                return "reopened"
            if val is False:
                return "closed"
        for field in ("is_mitigated", "false_p", "out_of_scope", "risk_accepted"):
            if field in changed_fields and _new_val(changed_fields[field]) is True:
                return "closed"
        return "updated"
    return "updated"


def listening(kind: str) -> bool:
    """Check if any enabled rule listens for finding changes of this kind (cached for 60s)."""
    cache_key = f"pro_rules_listening_{kind}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached
    is_listening = Rule.objects.filter(
        enabled=True,
        trigger_type=FINDING_TRIGGER,
        trigger_event__in=(kind, "any"),
    ).exists()
    cache.set(cache_key, is_listening, LISTENER_CACHE_SECONDS)
    return is_listening


def clear_listener_cache():
    """Clear cached listener flags."""
    for event in (*FINDING_EVENTS, "any"):
        cache.delete(f"pro_rules_listening_{event}")
    cache.delete(FINDING_LISTENER_CACHE_KEY)


def _is_flush_registered(conn):
    return any(cb[1] == flush for cb in getattr(conn, "run_on_commit", []))


def note(
    finding_id: int,
    kind: str,
    changed_fields,
    *,
    source: str,
    depth: int = 0,
    rule_path=(),
    source_run_id=None,
    source_rule_id=None,
    actor=None,
):
    """Buffer a finding change event for the current transaction (hand edits: savepoint level) and flush on commit."""
    conn = transaction.get_connection()
    actor_id = getattr(actor, "id", actor) if actor else None

    fields = set()
    if isinstance(changed_fields, (list, tuple, set)):
        fields.update(map(str, changed_fields))
    elif isinstance(changed_fields, dict):
        fields.update(map(str, changed_fields.keys()))
    elif changed_fields:
        fields.add(str(changed_fields))

    if depth == 0 and source == "hand":
        _note_hand(conn, (kind, actor_id, finding_id), fields)
        return

    buf = _events_buffer.get()
    is_registered = _is_flush_registered(conn)
    if buf is None or not is_registered:
        buf = {"cascades": {}}
        _events_buffer.set(buf)
    # Keyed by the exact field set too, so one run's cascade never widens a finding's changed fields (G4).
    key = (kind, depth, tuple(rule_path), source_run_id, source_rule_id, actor_id, frozenset(fields))
    if key not in buf["cascades"]:
        buf["cascades"][key] = {
            "kind": kind,
            "source": source,
            "depth": depth,
            "rule_path": list(rule_path),
            "source_run_id": source_run_id,
            "source_rule_id": source_rule_id,
            "actor_user_id": actor_id,
            "finding_ids": {},
            "changed_fields": set(fields),
            "occurred_at": timezone.now().isoformat(),
        }
    # A dict keeps insertion order with an O(1) membership test (G6).
    buf["cascades"][key]["finding_ids"].setdefault(finding_id, None)

    if not is_registered:
        transaction.on_commit(flush)


def _note_hand(conn, hand_key, fields):
    """
    Buffer a hand edit at the current savepoint level: each level has its own buffer and one on_commit flush.

    Django discards the flush registered inside a savepoint when that savepoint rolls back, so its events are
    dropped while the outer levels keep theirs. Several flushes per commit are safe: only the flush that creates
    a key's gate dispatches. Django replaces conn.run_on_commit whenever a commit, a rollback or a savepoint
    rollback drops callbacks, so buffers whose flush is gone are pruned only when that list changes, and a
    buffer left by a rolled-back transaction never stops the next one from registering its flush.
    """
    state = _hand_buffers.get()
    if state is None or state["run_on_commit"] is not conn.run_on_commit:
        pending = {id(func) for _, func, _ in conn.run_on_commit}
        levels = {level: buf for level, buf in (state["levels"] if state else {}).items() if id(buf["flush"]) in pending}
        state = {"run_on_commit": conn.run_on_commit, "levels": levels}
        _hand_buffers.set(state)
    level = tuple(conn.savepoint_ids)
    buf = state["levels"].get(level)
    created = buf is None
    if created:
        buf = {"events": {}}
        buf["flush"] = partial(_flush_hand_buffer, state, level, buf)
        state["levels"][level] = buf
    buf["events"].setdefault(hand_key, set()).update(fields)
    if created:
        # Under autocommit this runs the flush at once, so the event is added first.
        transaction.on_commit(buf["flush"])


def _flush_hand_buffer(state, level, buf):
    """Flush one savepoint level's hand edits via the pending DB tables and the gate."""
    if state["levels"].get(level) is buf:
        del state["levels"][level]
    events, buf["events"] = buf["events"], {}
    by_key = {}
    for (kind, actor_id, finding_id), fields in events.items():
        by_key.setdefault((kind, actor_id), {})[finding_id] = fields
    # One try per key: a failure must not drop the other keys' rows, which the sweep cannot recover.
    for (kind, actor_id), fields_by_finding in by_key.items():
        try:
            _flush_hand_key(kind, actor_id, fields_by_finding)
        except Exception:
            logger.exception("Error flushing %s finding events for actor %s", kind, actor_id)


def flush():
    """Flush buffered cascades via direct dispatch."""
    buf = _events_buffer.get()
    _events_buffer.set(None)
    conn = transaction.get_connection()
    if hasattr(conn, "run_on_commit"):
        conn.run_on_commit = [(s, func, r) for (s, func, r) in conn.run_on_commit if func != flush]
    if not buf:
        return

    # One try per cascade: a failure must not drop the other cascades, which have no sweep.
    for entry in buf.get("cascades", {}).values():
        try:
            _dispatch_cascade(entry)
        except Exception:
            logger.exception("Error dispatching %s cascade of run %s", entry.get("kind"), entry.get("source_run_id"))


def _flush_hand_key(kind, actor_id, fields_by_finding):
    """Store one key's pending rows; only the flush that creates the key's gate dispatches the claiming task."""
    from dojo.pro.rules.tasks import run_rules_for_changes  # noqa: PLC0415 -- celery app import order

    rows = [
        PendingFindingEvent(finding_id=finding_id, kind=kind, actor_id=actor_id, changed_fields=",".join(sorted(fields)))
        for finding_id, fields in fields_by_finding.items()
    ]
    with transaction.atomic():
        PendingFindingEvent.objects.bulk_create(rows)
    try:
        with transaction.atomic():
            gate, gate_created = PendingFindingEventGate.objects.get_or_create(kind=kind, actor_id=actor_id)
    except (IntegrityError, MultipleObjectsReturned):
        # The gate exists, so its task claims these rows too.
        return
    if not gate_created:
        return
    try:
        dojo_dispatch_task(run_rules_for_changes, {"kind": kind, "actor_user_id": actor_id},
                           countdown=FINDING_CHANGE_DEBOUNCE_SECONDS, force_async=True)
    except Exception:
        logger.exception("Failed to dispatch run_rules_for_changes for %s:%s", kind, actor_id)
        # Free the gate so the next flush, or the sweep, dispatches for these rows.
        with transaction.atomic():
            PendingFindingEventGate.objects.filter(pk=gate.pk).delete()


def _dispatch_cascade(entry):
    from dojo.pro.rules.tasks import run_rules_for_changes  # noqa: PLC0415 -- celery app import order

    payload = {
        "kind": entry["kind"],
        "source": entry["source"],
        "finding_ids": list(entry["finding_ids"]),
        "changed_fields": sorted(entry["changed_fields"]),
        "depth": entry["depth"],
        "rule_path": entry["rule_path"],
        "source_run_id": entry["source_run_id"],
        "source_rule_id": entry["source_rule_id"],
        "actor_user_id": entry["actor_user_id"],
        "occurred_at": entry["occurred_at"],
    }
    dojo_dispatch_task(run_rules_for_changes, payload, force_async=True)
