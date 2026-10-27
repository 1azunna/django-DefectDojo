"""
Event hooks of the Triage Engine.

After every import or reimport (``dojo.pro.hooks.register_post_import``) one Celery task is queued, after
the import's transaction commits, that hands the scan's findings to the enabled "On Finding Event" and
"When a Scan Has Landed" rules. Nothing is evaluated in the request. Changes made by rules do not emit
events of their own, so rules never cascade into each other (every run is a root run).
"""
from django.db import transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task


def on_import(event):
    from dojo.pro.rules.tasks import run_rules_for_import  # noqa: PLC0415 -- celery app import order

    if not (event.new_finding_ids or event.closed_finding_ids or event.reactivated_finding_ids
            or event.untouched_finding_ids):
        return
    payload = {
        "test_id": event.test_id, "product_id": event.product_id, "test_import_id": event.test_import_id,
        "reimport": event.reimport, "user_id": event.user_id,
        "new_finding_ids": list(event.new_finding_ids), "closed_finding_ids": list(event.closed_finding_ids),
        "reactivated_finding_ids": list(event.reactivated_finding_ids),
        "untouched_finding_ids": list(event.untouched_finding_ids),
        "occurred_at": timezone.now().isoformat(),
    }
    transaction.on_commit(lambda: dojo_dispatch_task(run_rules_for_import, payload, force_async=True))
