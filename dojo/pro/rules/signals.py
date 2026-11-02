"""
Event hooks of the Triage Engine.

After every import or reimport (``dojo.pro.hooks.register_post_import``) one Celery task is queued, after
the import's transaction commits, that hands the scan's findings to the enabled "On Finding Event" and
"When a Scan Has Landed" rules. Nothing is evaluated in the request. Changes made by rules do not emit
events of their own, so rules never cascade into each other (every run is a root run).
"""
import logging

from django.db import transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task

logger = logging.getLogger(__name__)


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


def on_finding_fields_changed(sender, instance, changed_fields=None, **kwargs):
    """Receive field change events on Finding and buffer them for rules evaluation."""
    try:
        from crum import get_current_user  # noqa: PLC0415
        from django.core.cache import cache  # noqa: PLC0415
        from django.db import transaction  # noqa: PLC0415

        from dojo.pro import hooks  # noqa: PLC0415
        from dojo.pro.rules import events  # noqa: PLC0415

        if hooks.import_in_progress():
            return
        if events.rule_run_active.get():
            return
        if instance.pk is None:
            return
        if not changed_fields:
            return
        kind = events.classify(changed_fields)

        cache_key = f"pro_rules_listening_{kind}"
        cached = cache.get(cache_key)
        if cached is False:
            return
        if cached is None:
            with transaction.atomic():
                if not events.listening(kind):
                    return
        elif not cached:
            return

        actor = get_current_user()
        if not (actor and getattr(actor, "is_authenticated", False)):
            actor = None
        events.note(instance.pk, kind, sorted(changed_fields.keys()), source="hand", actor=actor)
    except Exception:
        logger.exception("Error in finding change listener")
