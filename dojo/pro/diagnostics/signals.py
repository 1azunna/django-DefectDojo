"""Hooks of the diagnostics app into OSS flows (registered in apps.py)."""
import crum
from django.db import transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.diagnostics.services import trigger_from_request


def on_import(event):
    """Post-import hook: queue the "Import completed: ..." diagnostic event. Only dispatches."""
    from dojo.pro.diagnostics.tasks import record_import_event  # noqa: PLC0415 -- celery app import order

    started_at = getattr(event, "started_at", None)
    kwargs = {
        "test_id": event.test_id,
        "product_id": event.product_id,
        "reimport": event.reimport,
        "user_id": event.user_id,
        "test_import_id": event.test_import_id,
        "counts": {
            "created": len(event.new_finding_ids),
            "closed": len(event.closed_finding_ids),
            "reactivated": len(event.reactivated_finding_ids),
            "untouched": len(event.untouched_finding_ids),
        },
        "trigger": str(trigger_from_request(crum.get_current_request())),
        "started_at": started_at.isoformat() if started_at else None,
        "finished_at": timezone.now().isoformat(),
    }
    transaction.on_commit(lambda: dojo_dispatch_task(record_import_event, **kwargs))
