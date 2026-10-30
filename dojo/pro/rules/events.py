"""Event buffering, listener detection, and classification for Finding-change events and cascades."""
from __future__ import annotations

import contextvars
import logging

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.rules.constants import (
    FINDING_EVENTS,
    FINDING_TRIGGER,
    LISTENER_CACHE_SECONDS,
)
from dojo.pro.rules.models import Rule

logger = logging.getLogger(__name__)

rule_run_active = contextvars.ContextVar("pro_rules_rule_run_active", default=False)
_events_buffer = contextvars.ContextVar("pro_rules_events_buffer", default=None)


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
    """Buffer a finding change event for the current transaction and register one on_commit flush."""
    conn = transaction.get_connection()
    buf = _events_buffer.get()
    is_registered = _is_flush_registered(conn)
    if buf is None or not is_registered or "hand" not in buf:
        buf = {"hand": {}, "cascades": {}}
        _events_buffer.set(buf)

    actor_id = getattr(actor, "id", actor) if actor else None

    fields = set()
    if isinstance(changed_fields, (list, tuple, set)):
        fields.update(map(str, changed_fields))
    elif isinstance(changed_fields, dict):
        fields.update(map(str, changed_fields.keys()))
    elif changed_fields:
        fields.add(str(changed_fields))

    if depth == 0 and source == "hand":
        hand_key = (kind, actor_id, finding_id)
        if hand_key not in buf["hand"]:
            buf["hand"][hand_key] = set(fields)
        else:
            buf["hand"][hand_key].update(fields)
    else:
        key = (kind, depth, tuple(rule_path), source_run_id, source_rule_id, actor_id)
        if key not in buf["cascades"]:
            buf["cascades"][key] = {
                "kind": kind,
                "source": source,
                "depth": depth,
                "rule_path": list(rule_path),
                "source_run_id": source_run_id,
                "source_rule_id": source_rule_id,
                "actor_user_id": actor_id,
                "finding_ids": [],
                "changed_fields": set(),
                "occurred_at": timezone.now().isoformat(),
            }
        entry = buf["cascades"][key]
        if finding_id not in entry["finding_ids"]:
            entry["finding_ids"].append(finding_id)
        entry["changed_fields"].update(fields)

    if not is_registered:
        transaction.on_commit(flush)


def flush():
    """Flush buffered events: hand edits via pending DB tables and gate, cascades via direct dispatch."""
    buf = _events_buffer.get()
    _events_buffer.set(None)
    conn = transaction.get_connection()
    if hasattr(conn, "run_on_commit"):
        conn.run_on_commit = [(s, func, r) for (s, func, r) in conn.run_on_commit if func != flush]
    if not buf:
        return

    try:
        from django.db import IntegrityError  # noqa: PLC0415

        from dojo.pro.rules.constants import FINDING_CHANGE_DEBOUNCE_SECONDS  # noqa: PLC0415
        from dojo.pro.rules.models import (  # noqa: PLC0415
            PendingFindingEvent,
            PendingFindingEventGate,
        )
        from dojo.pro.rules.tasks import run_rules_for_changes  # noqa: PLC0415

        hand_events = buf.get("hand", {})
        if hand_events:
            by_key = {}
            for (kind, actor_id, finding_id), fields in hand_events.items():
                fields_str = ",".join(sorted(fields))
                event = PendingFindingEvent(
                    finding_id=finding_id,
                    kind=kind,
                    actor_id=actor_id,
                    changed_fields=fields_str,
                )
                by_key.setdefault((kind, actor_id), []).append(event)

            for (kind, actor_id), events_list in by_key.items():
                with transaction.atomic():
                    PendingFindingEvent.objects.bulk_create(events_list)

                gate_created = False
                try:
                    with transaction.atomic():
                        _, gate_created = PendingFindingEventGate.objects.get_or_create(
                            kind=kind, actor_id=actor_id,
                        )
                except IntegrityError:
                    gate_created = False

                if gate_created:
                    try:
                        payload = {"kind": kind, "actor_user_id": actor_id}
                        dojo_dispatch_task(
                            run_rules_for_changes,
                            payload,
                            countdown=FINDING_CHANGE_DEBOUNCE_SECONDS,
                            force_async=True,
                        )
                    except Exception:
                        logger.exception("Failed to dispatch run_rules_for_changes for %s:%s", kind, actor_id)
                        try:
                            with transaction.atomic():
                                PendingFindingEventGate.objects.filter(kind=kind, actor_id=actor_id).delete()
                        except Exception:
                            logger.exception("Failed to delete gate after dispatch failure")

        cascades = buf.get("cascades", {})
        for entry in cascades.values():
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

    except Exception:
        logger.exception("Error in rules flush")
        return
