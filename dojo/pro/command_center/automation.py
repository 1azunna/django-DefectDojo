"""
Automation ledger hook.

DefectDojo OSS keeps no durable record of rule actions, so the Command Center reports automation as
unavailable until a rules engine registers a provider here (call ``register_automation_provider`` from the
rules app's ``ready()``)::

    def rule_actions(product_ids, start, end):
        # start/end are aware datetimes; return None when the ledger cannot answer
        return {
            "by_product": {product_id: actions, ...},       # finding changes made by rules in the window
            "actions": {"closed": n, "duplicate": n, "status_change": n, "updated": n, "created": n,
                        "reopened": n, "notified": n},
            "deliveries": n,                                 # notifications/webhooks delivered by rules
            "retention_days": 180,                           # how far back the ledger goes
        }

    register_automation_provider(rule_actions)
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

ACTION_KEYS = ("closed", "duplicate", "status_change", "updated", "created", "reopened", "notified")
ACTION_LABELS = {
    "closed": "Closed", "duplicate": "Marked duplicate", "status_change": "Status changed", "updated": "Updated",
    "created": "Created", "reopened": "Reopened", "notified": "Notified",
}
_providers: list[Callable] = []


def register_automation_provider(provider: Callable) -> None:
    if provider not in _providers:
        _providers.append(provider)


def available() -> bool:
    return bool(_providers)


def rule_actions(product_ids, start, end) -> dict | None:
    """The first registered provider's answer, or None (no rules ledger, or the provider failed)."""
    for provider in _providers:
        try:
            answer = provider(list(product_ids), start, end)
        except Exception:
            logger.exception("automation provider %r failed", provider)
            return None
        if answer is not None:
            return answer
    return None
