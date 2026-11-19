"""
"When a Group of Scans Has Landed" (``trigger.import_group``): wait for a set of scan types to land in an asset.

* ``feed`` runs in Celery after an import commits (``tasks.feed_import_groups``, queued by ``signals.on_import``): for
  each enabled group rule whose owner can see the asset and whose expected scan types include the import's, it opens
  the asset's cycle for the import's group key or adds the scan to it (a later scan of a type replaces the earlier
  one). The open cycle row is locked while it changes, and one open cycle per rule, asset and key is a database
  constraint, so parallel imports of one build land in one cycle.
* ``close`` runs every 5 minutes (``tasks.close_import_groups``) and from Run Now: a cycle is complete once every
  expected type arrived and Settle has passed since the last arrival, incomplete once its deadline passed (Run Now
  closes whatever is open). Closing is a conditional update, so two closers cannot both win, and each closure queues
  one run of the rule as its owner with ``{"type": "import_group.closed", "cycle_id", "status"}``.
* ``items`` builds the run's scan items, one per expected type, on the trigger's ``complete`` or ``incomplete`` output.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.models import Test, Test_Import
from dojo.pro.archived import live, live_q
from dojo.pro.rules.constants import (
    ENTITY_SCAN,
    IMPORT_GROUP_TRIGGER,
    MAX_GROUP_CYCLES_PER_TICK,
    CycleStatus,
)
from dojo.pro.rules.graph import trigger_node
from dojo.pro.rules.models import ImportGroupCycle, Rule
from dojo.product.queries import get_authorized_products

logger = logging.getLogger(__name__)
# A closed cycle with no run is queued again once it is this old, for this long after closing.
REDELIVER_AFTER = timedelta(minutes=10)
REDELIVER_WINDOW = timedelta(days=2)


def _config(rule):
    node = trigger_node(rule.graph or {})
    return node["config"] if node and node["type"] == IMPORT_GROUP_TRIGGER else None


def _visible_products(owner, config):
    if owner is None or not owner.is_active:
        return None
    products = live(get_authorized_products(Permissions.Product_View, user=owner))
    if config.get("products"):
        products = products.filter(id__in=config["products"])
    return products


def expected_types(config, product_id, now):
    """The scan types the group waits for: the listed ones, or every type the asset received within the lookback."""
    if config.get("membership_mode") == "learned":
        since = now - timedelta(days=config.get("lookback_days") or 30)
        names = (Test_Import.objects.filter(live_q(Test, "test__"), test__engagement__product_id=product_id,
                                            created__gte=since)
                 .order_by().values_list("test__test_type__name", flat=True).distinct())
        return sorted(set(names), key=str.lower)
    return list(dict.fromkeys(config.get("members") or []))


def group_key(config, test, test_import):
    """The value imports of one group share: Arrival time only is "", otherwise the import's build, commit or branch."""
    correlate = config.get("correlate_by") or "none"
    if correlate in {"build_id", "commit_hash", "branch_tag"}:
        return str(getattr(test_import, correlate, "") or "")[:255] if test_import is not None else ""
    if correlate == "test_tag":
        prefix = config.get("tag_prefix") or ""
        tags = sorted(t.name for t in test.tags.all() if t.name.startswith(prefix))
        return tags[0][:255] if tags else ""
    return ""


def feed(payload, now=None):
    """Add one landed import to the open cycles of the group rules it belongs to. Returns the cycles touched."""
    now = now or timezone.now()
    rules = list(Rule.objects.filter(enabled=True, trigger_type=IMPORT_GROUP_TRIGGER).select_related("owner"))
    if not rules:
        return 0
    test = (live(Test.objects.filter(id=payload.get("test_id"))).select_related("test_type", "engagement")
            .prefetch_related("tags").first())
    if test is None:
        return 0
    product_id = test.engagement.product_id
    scan_type = test.test_type.name
    test_import = Test_Import.objects.filter(id=payload.get("test_import_id")).first() \
        if payload.get("test_import_id") else None
    touched = 0
    for rule in rules:
        config = _config(rule)
        products = _visible_products(rule.owner, config) if config else None
        if products is None or not products.filter(id=product_id).exists():
            continue
        expected = expected_types(config, product_id, now)
        canonical = {name.lower(): name for name in expected}
        if scan_type.lower() not in canonical:
            continue
        member = {"test_import_id": getattr(test_import, "id", None), "test_id": test.id, "arrived_at": now.isoformat()}
        _add_member(rule, config, product_id, group_key(config, test, test_import), expected,
                    canonical[scan_type.lower()], member, now)
        touched += 1
    return touched


def _add_member(rule, config, product_id, key, expected, scan_type, member, now):
    for _attempt in range(2):
        try:
            with transaction.atomic():
                cycle = (ImportGroupCycle.objects.select_for_update()
                         .filter(rule=rule, product_id=product_id, group_key=key, status=CycleStatus.OPEN).first())
                if cycle is None:
                    cycle = ImportGroupCycle(rule=rule, product_id=product_id, group_key=key, expected=expected,
                                             opened_at=now, deadline=now + timedelta(
                                                 minutes=config.get("max_wait_minutes") or 1440))
                cycle.members = {**(cycle.members or {}), scan_type: member}
                cycle.last_arrival_at = now
                cycle.save()
                return cycle
        except IntegrityError:
            # Another import opened the same cycle first: add to it.
            continue
    return None


def closing_status(cycle, config, now, *, force=False):
    """The status ``cycle`` closes with now, or None while it keeps waiting."""
    arrived = {name.lower() for name in (cycle.members or {})}
    complete = all(name.lower() in arrived for name in cycle.expected or [])
    settle = timedelta(minutes=config.get("settle_minutes") or 0)
    if complete and (force or cycle.last_arrival_at + settle <= now):
        return CycleStatus.COMPLETE
    if force or cycle.deadline <= now:
        return CycleStatus.INCOMPLETE
    return None


def _dispatch_run(rule_id, cycle_id, status, product_id, closed_at):
    from dojo.pro.rules.tasks import run_rule_task  # noqa: PLC0415 -- tasks import this module

    event = {"type": "import_group.closed", "source": "import_group", "cycle_id": cycle_id, "status": status,
             "product_ids": [product_id], "occurred_at": closed_at.isoformat(), "hand_started": False, "depth": 0,
             "rule_path": []}
    dojo_dispatch_task(run_rule_task, rule_id, trigger="import_group", event=event, force_async=True)


def close_one(cycle, status, now, *, listening=True):
    """
    Close ``cycle`` with ``status`` unless another closer already did (a conditional update: exactly one closer wins),
    and queue its run after the close commits, so the run always sees the cycle closed. True when this call won.
    """
    with transaction.atomic():
        won = ImportGroupCycle.objects.filter(id=cycle.id, status=CycleStatus.OPEN).update(status=status, closed_at=now)
        if won and listening:
            rule_id, cycle_id, product_id = cycle.rule_id, cycle.id, cycle.product_id
            # robust: a refused queue is logged and the cycle is redelivered by the next tick (redeliver()).
            transaction.on_commit(lambda: _dispatch_run(rule_id, cycle_id, status, product_id, now), robust=True)
    return bool(won)


def redeliver(now):
    """
    Queue again the closed cycles of enabled rules that have no run yet (their queue refused, or the task was lost),
    closed between REDELIVER_WINDOW and REDELIVER_AFTER ago, at most MAX_GROUP_CYCLES_PER_TICK. claim_run refuses a
    second run of a rule for one cycle, so a cycle whose run is merely queued is not run twice.
    """
    from dojo.pro.rules.models import RuleRun  # noqa: PLC0415 -- models import nothing from here; kept local for clarity

    candidates = list(ImportGroupCycle.objects.exclude(status=CycleStatus.OPEN).filter(
        rule__enabled=True, rule__trigger_type=IMPORT_GROUP_TRIGGER, closed_at__gte=now - REDELIVER_WINDOW,
        closed_at__lte=now - REDELIVER_AFTER).order_by("closed_at", "id")
        .values_list("id", "rule_id", "status", "product_id", "closed_at")[:MAX_GROUP_CYCLES_PER_TICK])
    if not candidates:
        return 0
    ran = set(RuleRun.objects.filter(event__cycle_id__in=[c[0] for c in candidates])
              .values_list("event__cycle_id", flat=True))
    queued = 0
    for cycle_id, rule_id, status, product_id, closed_at in candidates:
        if cycle_id in ran:
            continue
        try:
            _dispatch_run(rule_id, cycle_id, status, product_id, closed_at)
            queued += 1
        except Exception:
            logger.exception("Could not queue the run of scan group %s again", cycle_id)
    return queued


def close(now=None, *, rule_ids=None, force=False):
    """
    Close the open cycles that are due (all of ``rule_ids``' open cycles when ``force``), at most
    MAX_GROUP_CYCLES_PER_TICK, and queue one run per closure after it commits. A disabled or changed rule's cycles
    close without a run. The beat's call (no ``rule_ids``) also redelivers closed cycles whose run never started.
    """
    now = now or timezone.now()
    cycles = ImportGroupCycle.objects.filter(status=CycleStatus.OPEN).select_related("rule")
    if rule_ids is not None:
        cycles = cycles.filter(rule_id__in=rule_ids)
    closed = 0
    for cycle in cycles.order_by("deadline", "id")[:MAX_GROUP_CYCLES_PER_TICK]:
        config = _config(cycle.rule)
        listening = cycle.rule.enabled and config is not None
        status = closing_status(cycle, config or {}, now, force=force or not listening)
        if status is not None and close_one(cycle, status, now, listening=listening) and listening:
            closed += 1
    if rule_ids is None:
        redeliver(now)
    return closed


def items(cycle, owner):
    """(status, [scan item], ctx) for a closed cycle the owner can still see, else (None, [], {})."""
    config = _config(cycle.rule) or {}
    products = _visible_products(owner, config)
    if products is None or cycle.status == CycleStatus.OPEN:
        return None, [], {}
    product = products.select_related("prod_type").filter(id=cycle.product_id).first()
    if product is None:
        return None, [], {}
    members = {name.lower(): value for name, value in (cycle.members or {}).items()}
    arrived = [name for name in cycle.expected if name.lower() in members]
    missing = [name for name in cycle.expected if name.lower() not in members]
    summary = _("%(n)s of %(total)s scans landed: %(names)s") % {
        "n": len(arrived), "total": len(cycle.expected), "names": ", ".join(arrived) or _("none")}
    ctx = {"cycle_status": cycle.status, "import_summary": summary, "missing_members": ", ".join(missing),
           "arrived_count": len(arrived), "expected_count": len(cycle.expected)}
    base = settings.SITE_URL.rstrip("/")
    scan_items = []
    for index, name in enumerate(cycle.expected):
        member = members.get(name.lower())
        item_ctx = {**ctx, "scan_type": name, "member_status": "arrived" if member else "missing"}
        scan_items.append({
            "key": f"s{index}", "entity": ENTITY_SCAN, "product_id": product.id, "fields": None, "ctx": item_ctx,
            "title": f"{product.name}: {name}",
            "values": {"test.scan_type": name, "product.name": product.name, "product_type.name": product.prod_type.name,
                       "product.business_criticality": product.business_criticality},
            "public": {"asset_id": product.id, "asset": product.name, "scan_type": name,
                       "status": item_ctx["member_status"], "test_id": (member or {}).get("test_id"),
                       "arrived_at": (member or {}).get("arrived_at"), "group_key": cycle.group_key,
                       "url": base + reverse("view_product", args=(product.id,))},
        })
    return cycle.status, scan_items, ctx
