"""
Event buffering, listener detection, and classification for Finding-change events and cascades.
"""
from __future__ import annotations

import contextvars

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
    """
    Buffer a finding change event for the current transaction and register one on_commit flush.
    """
    conn = transaction.get_connection()
    buf = _events_buffer.get()
    is_registered = _is_flush_registered(conn)
    if buf is None or not is_registered:
        buf = {}
        _events_buffer.set(buf)

    key = (kind, depth, tuple(rule_path))
    if key not in buf:
        actor_id = getattr(actor, "id", actor) if actor else None
        buf[key] = {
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
    entry = buf[key]
    if finding_id not in entry["finding_ids"]:
        entry["finding_ids"].append(finding_id)
    if isinstance(changed_fields, (list, tuple, set)):
        entry["changed_fields"].update(changed_fields)
    elif isinstance(changed_fields, dict):
        entry["changed_fields"].update(changed_fields.keys())
    elif changed_fields:
        entry["changed_fields"].add(str(changed_fields))

    if not is_registered:
        transaction.on_commit(flush)


def flush():
    """Flush buffered events: dispatch run_rules_for_changes for each key."""
    buf = _events_buffer.get()
    _events_buffer.set(None)
    if not buf:
        return
    from dojo.pro.rules.tasks import run_rules_for_changes  # noqa: PLC0415


    for entry in buf.values():
        payload = {
            "kind": entry["kind"],
            "source": entry["source"],
            "finding_ids": entry["finding_ids"],
            "changed_fields": sorted(entry["changed_fields"]),
            "depth": entry["depth"],
            "rule_path": entry["rule_path"],
            "source_run_id": entry["source_run_id"],
            "source_rule_id": entry["source_rule_id"],
            "actor_user_id": entry["actor_user_id"],
            "occurred_at": entry["occurred_at"],
        }
        dojo_dispatch_task(run_rules_for_changes, payload, force_async=True)
