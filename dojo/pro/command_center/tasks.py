"""
Celery tasks of the Command Center.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-posture-ledger-daily   dojo.pro.command_center.tasks.snapshot_posture_ledger   crontab(hour=23, minute=50)

The snapshot runs late in the day so the row reflects the day's work; it is idempotent (re-running replaces
the day's live rows), and the Command Center falls back to live numbers for today in any case.
"""
import logging
import time

from django.utils import timezone

from dojo.celery import app
from dojo.pro.command_center import ledger
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def snapshot_posture_ledger(**kwargs):
    started = timezone.now()
    clock = time.monotonic()
    try:
        written = ledger.snapshot()
    except Exception as error:
        logger.exception("posture ledger snapshot failed")
        record_event(source=Source.SYSTEM, operation="posture snapshot", status=Status.FAILED,
                     summary="Posture ledger snapshot failed", provider="Command Center", trigger=Trigger.SCHEDULED,
                     detail_message=str(error)[:2000], started_at=started, finished_at=timezone.now())
        raise
    record_event(source=Source.SYSTEM, operation="posture snapshot", status=Status.SUCCESS,
                 summary=f"Posture ledger snapshot: {written} asset rows for {timezone.localdate(started)}",
                 provider="Command Center", trigger=Trigger.SCHEDULED,
                 detail={"rows": written, "seconds": round(time.monotonic() - clock, 2)},
                 started_at=started, finished_at=timezone.now())
    return written
