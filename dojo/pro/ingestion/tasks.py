"""Celery tasks of the ingestion app: the hourly Ingestion Health check (beat) and the API import record."""
import logging

from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dojo.celery import app
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)

OPERATION = "ingestion_health.check"


def run_check(*, trigger):
    """Run one check and leave one Diagnostics event with its counts (a failure is recorded, then raised)."""
    from dojo.pro.ingestion import services  # noqa: PLC0415 -- app registry

    started_at = timezone.now()
    try:
        counts = services.check_all(started_at)
    except Exception as error:
        record_event(source=Source.SCHEDULING, operation=OPERATION, status=Status.FAILED, trigger=trigger,
                     summary=f"Ingestion health check failed: {type(error).__name__}", started_at=started_at)
        raise
    if counts.get("disabled"):
        return dict(counts)  # switched off: nothing was checked, so nothing is recorded
    record_event(source=Source.SCHEDULING, operation=OPERATION, status=Status.SUCCESS, trigger=trigger,
                 summary=services.summarize(counts), detail={str(k): v for k, v in counts.items()},
                 started_at=started_at)
    return dict(counts)


@app.task(base=ProTask)
def check_ingestion_health(**kwargs):
    """Every source (hourly beat entry ``pro-ingestion-health-check-hourly``)."""
    return run_check(trigger=Trigger.SCHEDULED)


@app.task(base=ProTask)
def record_api_import(product_id, scan_type, reimport, findings, imported_at, **kwargs):
    """Store one REST API import for its stream (dispatched by the post-import hook); nothing while switched off."""
    from dojo.models import Product  # noqa: PLC0415 -- app registry
    from dojo.pro.ingestion.models import IngestionApiImport, IngestionHealthSettings  # noqa: PLC0415

    if not IngestionHealthSettings.load().enabled or not Product.objects.filter(id=product_id).exists():
        return None
    row = IngestionApiImport.objects.create(
        product_id=product_id, scan_type=str(scan_type)[:200], reimport=bool(reimport), findings=max(0, int(findings)),
        imported_at=parse_datetime(str(imported_at)) or timezone.now())
    return row.id
