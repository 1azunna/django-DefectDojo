"""
Celery tasks of the Remediation Center. The grouping engine only runs here (or from the management command).

Beat entries this app needs (CELERY_BEAT_SCHEDULE); the regroup runs after the nightly priority recalculation (03:30):
  pro-remediation-regroup-nightly    dojo.pro.remediation.tasks.regroup_all            crontab(hour=4, minute=0)
  pro-remediation-due-date-alerts    dojo.pro.remediation.tasks.send_due_date_alerts   crontab(hour=7, minute=0)
"""
import logging
import time

from crum import get_current_user
from django.core.cache import cache
from django.utils import timezone

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask
from dojo.pro.remediation import services

logger = logging.getLogger(__name__)

# After an import or a finding save, regroup once the priority recalculation (30 s debounce) has landed.
PRODUCT_DEBOUNCE_SECONDS = 60
PROVIDER = "Remediation Center"

_recently_scheduled: dict[int, float] = {}


def _product_key(product_id):
    return f"pro_rem_regroup:{product_id}"


def schedule_product_regroup(product_id):
    """Queue at most one regroup per asset per debounce window, whatever the number of saves."""
    if not product_id:
        return None
    now = time.monotonic()
    if _recently_scheduled.get(product_id, 0.0) > now:
        return None
    _recently_scheduled[product_id] = now + PRODUCT_DEBOUNCE_SECONDS
    if len(_recently_scheduled) > 10_000:
        _recently_scheduled.clear()
    if not cache.add(_product_key(product_id), value=True, timeout=PRODUCT_DEBOUNCE_SECONDS):
        return None
    return dojo_dispatch_task(regroup_product_task, product_id, countdown=PRODUCT_DEBOUNCE_SECONDS, force_async=True)


@app.task(base=ProTask)
def regroup_product_task(product_id, **kwargs):
    cache.delete(_product_key(product_id))
    _recently_scheduled.pop(product_id, None)
    try:
        stats = services.regroup_product(product_id)
    except Exception as exc:
        record_event(source=Source.SYSTEM, provider=PROVIDER, operation="regroup", status=Status.FAILED,
                     trigger=Trigger.AUTO, product=product_id, summary="Regrouping the asset's findings failed",
                     detail_message=f"{type(exc).__name__}: {exc}")
        raise
    # Findings moved between assets (an engagement changed asset): the other asset's actions changed too.
    for other in stats.get("also_regroup", ()):
        schedule_product_regroup(other)
    return stats


@app.task(base=ProTask)
def regroup_products(product_ids, trigger=Trigger.AUTO, **kwargs):
    started = timezone.now()
    actor = get_current_user()
    try:
        stats = services.regroup(product_ids)
    except Exception as exc:
        record_event(source=Source.SYSTEM, provider=PROVIDER, operation="regroup", status=Status.FAILED,
                     trigger=trigger, actor=actor, started_at=started, summary="Regrouping findings failed",
                     detail_message=f"{type(exc).__name__}: {exc}")
        raise
    record_event(source=Source.SYSTEM, provider=PROVIDER, operation="regroup", status=Status.SUCCESS, trigger=trigger,
                 actor=actor, started_at=started, detail={"counts": stats},
                 summary=(f"Regrouped {stats.get('findings', 0)} open findings on {stats.get('assets', 0)} assets: "
                          f"{stats.get('created', 0)} actions created, {stats.get('completed', 0)} completed, "
                          f"{stats.get('reopened', 0)} reopened"))
    return stats


@app.task(base=ProTask)
def regroup_all(trigger=Trigger.SCHEDULED, **kwargs):
    """Nightly safety net, "Regroup Now" and ``manage.py regroup_remediation_actions``."""
    started = timezone.now()
    actor = get_current_user()
    try:
        stats = services.regroup()
    except Exception as exc:
        record_event(source=Source.SYSTEM, provider=PROVIDER, operation="regroup", status=Status.FAILED,
                     trigger=trigger, actor=actor, started_at=started, summary="Regrouping all findings failed",
                     detail_message=f"{type(exc).__name__}: {exc}")
        raise
    record_event(source=Source.SYSTEM, provider=PROVIDER, operation="regroup", status=Status.SUCCESS, trigger=trigger,
                 actor=actor, started_at=started, detail={"counts": stats},
                 summary=(f"Regrouped {stats.get('findings', 0)} open findings on {stats.get('assets', 0)} assets: "
                          f"{stats.get('created', 0)} actions created, {stats.get('completed', 0)} completed, "
                          f"{stats.get('reopened', 0)} reopened"))
    return stats


@app.task(base=ProTask)
def send_due_date_alerts(**kwargs):
    """Daily: due-date alerts for open actions (see ``services.due_date_alerts``)."""
    started = timezone.now()
    stats = services.due_date_alerts()
    if stats.get("due") or stats.get("overdue"):
        record_event(source=Source.NOTIFICATION, provider=PROVIDER, operation="due-date alerts", status=Status.SUCCESS,
                     trigger=Trigger.SCHEDULED, started_at=started, detail={"counts": stats},
                     summary=f"Sent {stats['due']} due-date and {stats['overdue']} overdue remediation alerts")
    return stats
