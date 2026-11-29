"""
Smart Upload tasks (connectors-import.md "Smart Upload and Unassigned Findings"). Both use ProTask, so read-only mode
skips them.

Beat (the single Pro ``CELERY_BEAT_SCHEDULE.update`` block in settings.dist.py):
  pro-ingest-purge-unassigned  dojo.pro.ingest.tasks.purge_unassigned_findings  crontab(hour=3, minute=15)
"""
import logging
from datetime import timedelta

from django.db.models import Exists, OuterRef
from django.utils import timezone

from dojo.celery import app
from dojo.pro.ingest import smart_upload
from dojo.pro.ingest.constants import PURGE_BATCH, STALE_UPLOAD_HOURS, UNASSIGNED_RETENTION_DAYS
from dojo.pro.ingest.models import SmartUpload, UnassignedFinding
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)

__all__ = ["PURGE_BATCH", "purge_unassigned_findings", "run_smart_upload"]


@app.task(base=ProTask)
def run_smart_upload(upload_id, **kwargs):
    """Parse, route and store one queued upload (dispatched on commit by start_smart_upload)."""
    upload = smart_upload.run_smart_upload(upload_id)
    return upload.status if upload is not None else None


@app.task(base=ProTask)
def purge_unassigned_findings(**kwargs):
    """
    Fail uploads stuck queued or running for STALE_UPLOAD_HOURS (deleting their raw file), delete unassigned findings
    older than the retention (owner decision 2026-11-29: 30 days) in batches, then the uploads older than it that no
    row refers to any more (with any file a failed run left). Idempotent.
    """
    now = timezone.now()
    # An upload still queued or running after STALE_UPLOAD_HOURS lost its task: fail it and delete the raw file
    stuck = SmartUpload.objects.filter(status__in=(SmartUpload.Status.QUEUED, SmartUpload.Status.RUNNING),
                                       created__lt=now - timedelta(hours=STALE_UPLOAD_HOURS))
    while True:
        uploads = list(stuck.order_by("id")[:PURGE_BATCH])
        if not uploads:
            break
        for upload in uploads:
            if upload.scan_file:
                upload.scan_file.delete(save=False)
            upload.status = SmartUpload.Status.FAILED
            upload.error = f"The upload did not finish within {STALE_UPLOAD_HOURS} hours."
            upload.finished = now
            upload.save(update_fields=["scan_file", "status", "error", "finished"])
    cutoff = now - timedelta(days=UNASSIGNED_RETENTION_DAYS)
    deleted = 0
    while True:
        ids = list(UnassignedFinding.objects.filter(created__lt=cutoff).order_by().values_list("id", flat=True)[
            :PURGE_BATCH])
        if not ids:
            break
        deleted += UnassignedFinding.objects.filter(id__in=ids).delete()[0]
    stale = SmartUpload.objects.filter(created__lt=cutoff).exclude(
        Exists(UnassignedFinding.objects.filter(upload=OuterRef("pk"))))
    while True:
        uploads = list(stale.order_by("id")[:PURGE_BATCH])
        if not uploads:
            break
        for upload in uploads:
            if upload.scan_file:
                upload.scan_file.delete(save=False)
        SmartUpload.objects.filter(id__in=[upload.id for upload in uploads]).delete()
    logger.info("Purged %s unassigned findings older than %s days", deleted, UNASSIGNED_RETENTION_DAYS)
    return deleted
