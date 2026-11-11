"""
Celery tasks of the diagnostics app.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-diagnostics-purge-daily  dojo.pro.diagnostics.tasks.purge_diagnostic_events  crontab(hour=4, minute=15)
"""
import logging
from datetime import timedelta

from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dojo.celery import app
from dojo.pro.diagnostics.constants import RETENTION_DAYS, Source, Status
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)
PURGE_BATCH = 5000


@app.task(base=ProTask)
def purge_diagnostic_events(retention_days=RETENTION_DAYS, **kwargs):
    """Delete events older than the retention window, in batches (beat: daily)."""
    from dojo.pro.diagnostics.models import DiagnosticEvent  # noqa: PLC0415 -- app registry

    cutoff = timezone.now() - timedelta(days=int(retention_days))
    deleted = 0
    while True:
        ids = list(DiagnosticEvent.objects.filter(created_at__lt=cutoff).values_list("id", flat=True)[:PURGE_BATCH])
        if not ids:
            break
        deleted += DiagnosticEvent.objects.filter(id__in=ids).delete()[0]
    logger.info("Purged %s diagnostic events older than %s days", deleted, retention_days)
    return deleted


@app.task(base=ProTask)
def record_import_event(*, test_id, product_id, reimport, user_id, counts, trigger, test_import_id=None,
                        started_at=None, finished_at=None, **kwargs):
    """Pro's "Import completed: N created, N closed, N reactivated, N untouched" event for one landed scan."""
    from dojo.models import Test  # noqa: PLC0415 -- app registry

    test = Test.objects.select_related("test_type", "engagement").filter(id=test_id).first()
    scan_type = (test.scan_type or test.test_type.name) if test else ""
    verb = "Reimport" if reimport else "Import"
    summary = (f"{verb} completed: {counts.get('created', 0)} created, {counts.get('closed', 0)} closed, "
               f"{counts.get('reactivated', 0)} reactivated, {counts.get('untouched', 0)} untouched")
    detail = {
        "counts": {**counts, "total": sum(counts.values())},
        "metadata": {"test_id": test_id, "test_import_id": test_import_id, "scan_type": scan_type,
                     "reimport": bool(reimport)},
    }
    return getattr(record_event(
        source=Source.IMPORT, operation="reimport" if reimport else "import", status=Status.SUCCESS,
        summary=summary, provider=scan_type, trigger=trigger, detail=detail, actor=user_id,
        product=test.engagement.product_id if test else None,
        related_object=test,
        started_at=parse_datetime(started_at) if started_at else None,
        finished_at=parse_datetime(finished_at) if finished_at else None,
    ), "id", None)
