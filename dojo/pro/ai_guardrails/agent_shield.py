"""
The Agent Shield overview's figures (spec: ai-sensei.md, "Agent Shield section, Overview and Agent Targets", 7.3).

Every figure is a number or None with the reason it is unavailable, never 0 in place of unknown. The Prompt Activity
ledger is read only for superusers (its page is theirs alone) in one aggregate; the AI Inventory counts are the
viewer's own, under the Attack Surface statement timeout, and so is the Govern pillar (their unauthorized AI packages,
P7 7.4). A fixed number of queries whatever the data size.
"""
from datetime import timedelta

from django.contrib.postgres.aggregates import ArrayAgg
from django.db.models import Count, Q
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.location.feature import locations_enabled
from dojo.pro.ai_guardrails.constants import AGENT_LABELS, OVERVIEW_WINDOW_DAYS, Action
from dojo.pro.ai_guardrails.models import PromptEvent
from dojo.pro.attack_surface import ai


def can_open(user) -> bool:
    """The Overview and Agent Targets: superusers, and everyone who can see AI Inventory (Locations on)."""
    return user.is_superuser or locations_enabled()


def _figure(key, label, value, reason=""):
    return {"key": key, "label": label, "value": value, "reason": "" if value is not None else reason}


def guardrail_figures(user):
    """The ledger over the window as {agents, users, events, blocked, warned}, or None for anyone but a superuser."""
    if not user.is_superuser:
        return None
    since = timezone.now() - timedelta(days=OVERVIEW_WINDOW_DAYS)
    row = PromptEvent.objects.filter(occurred_at__gte=since).aggregate(
        events=Count("id"), users=Count("user_id", distinct=True),
        blocked=Count("id", filter=Q(decision=Action.BLOCK)), warned=Count("id", filter=Q(decision=Action.WARN)),
        agents=ArrayAgg("agent", distinct=True, order_by=("agent",)))
    row["agents"] = [AGENT_LABELS.get(agent, agent) for agent in row["agents"] or []]
    return row


def inventory_figures(user):
    """
    The viewer's AI packages, AI provider keys and unauthorized AI packages as (packages, keys, unauthorized, reason);
    None when they cannot be counted.
    """
    if not locations_enabled():
        return None, None, None, _("AI Inventory is off while Locations is off.")
    from dojo.pro.attack_surface import queries  # noqa: PLC0415 -- lazy import, avoids circular dependency
    try:
        with queries.statement_timeout():
            summary = queries.ai_summary(user)
    except queries.ReadTimeoutError:
        return None, None, None, _("The AI Inventory took too long to count.")
    return summary["packages"], summary["ai_keys"], summary["authorization"][ai.UNAUTHORIZED], ""


def overview(user):
    ledger = guardrail_figures(user)
    admins_only = _("Only administrators can see this count.")
    packages, keys, unauthorized, inventory_reason = inventory_figures(user)

    def seen(key):
        return None if ledger is None else ledger[key]

    tiles = [
        _figure("agents", _("Agents Covered"), None if ledger is None else len(ledger["agents"]), admins_only),
        _figure("users", _("Users Seen in the Last 7 Days"), seen("users"), admins_only),
        _figure("events", _("Events Matched in the Last 7 Days"), seen("events"), admins_only),
        _figure("blocked", _("Calls Blocked in the Last 7 Days"), seen("blocked"), admins_only),
        _figure("warned", _("Warnings in the Last 7 Days"), seen("warned"), admins_only),
        _figure("collectors", _("Guardrail Collectors"), None,
                _("This edition has no guardrail collectors: each developer's own API token connects the hook.")),
        _figure("scanned_hosts", _("Scanned Hosts"), None, _("This edition does not scan laptops.")),
        _figure("ai_packages", _("AI Packages"), packages, inventory_reason),
        _figure("ai_keys", _("AI Provider Keys"), keys, inventory_reason),
    ]
    pillars = [
        {**_figure("posture", _("Posture"), None, _("This edition does not scan laptops.")),
         "icon": "fa-laptop-code", "description": _("How each agent on a laptop is configured, from laptop scans.")},
        {**_figure("test", _("Test"), None, _("This edition does not red-team agent targets.")),
         "icon": "fa-user-secret", "description": _("What red teaming found in the agent targets.")},
        {**_figure("govern", _("Govern"), unauthorized, inventory_reason),
         "icon": "fa-scale-balanced", "description": _("AI components the governance policies do not authorize.")},
    ]
    empty = (ledger is not None and ledger["events"] == 0 and not packages and not keys)
    return {"tiles": tiles, "pillars": pillars, "agents": None if ledger is None else ledger["agents"],
            "empty": empty, "window_days": OVERVIEW_WINDOW_DAYS}
