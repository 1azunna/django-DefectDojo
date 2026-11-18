"""Hooks of the ingestion app into OSS flows (registered in apps.py)."""
from django.db import transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task

# The REST routes an API import stream is made of (Pro: /api/v2/import-scan/ and /api/v2/reimport-scan/). Imports from
# the UI, from connectors (Celery, no request) and from any other caller are not API streams.
API_IMPORT_ROUTES = frozenset({"importscan-list", "reimportscan-list"})


def on_import(event):
    """Post-import hook: queue the record of an import that came through the REST API. Only dispatches."""
    from dojo.pro.ingestion.tasks import record_api_import  # noqa: PLC0415 -- celery app import order

    if not event.scan_type or event.route not in API_IMPORT_ROUTES:
        return
    kwargs = {
        "product_id": event.product_id,
        "scan_type": event.scan_type,
        "reimport": event.reimport,
        "findings": len(event.new_finding_ids) + len(event.reactivated_finding_ids) + len(event.untouched_finding_ids),
        "imported_at": timezone.now().isoformat(),
    }
    transaction.on_commit(lambda: dojo_dispatch_task(record_api_import, **kwargs))
