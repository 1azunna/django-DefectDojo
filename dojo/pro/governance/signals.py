"""Hooks of the governance app into OSS flows (registered in apps.py)."""
from django.db import transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task


def on_import(event):
    """Post-import hook: queue the usage record for this import/reimport. Only dispatches."""
    from dojo.pro.governance.tasks import record_import_usage  # noqa: PLC0415 -- celery app import order

    finished_at = timezone.now()
    started_at = getattr(event, "started_at", None)
    duration_ms = None
    if started_at is not None:
        duration_ms = max(int((finished_at - started_at).total_seconds() * 1000), 0)
    kwargs = {
        "test_id": event.test_id,
        "product_id": event.product_id,
        "test_import_id": event.test_import_id,
        "reimport": bool(event.reimport),
        "user_id": event.user_id,
        "counts": {
            "created": len(event.new_finding_ids),
            "closed": len(event.closed_finding_ids),
            "reactivated": len(event.reactivated_finding_ids),
            "untouched": len(event.untouched_finding_ids),
        },
        "timestamp": finished_at.isoformat(),
        "duration_ms": duration_ms,
    }
    transaction.on_commit(lambda: dojo_dispatch_task(record_import_usage, **kwargs))
