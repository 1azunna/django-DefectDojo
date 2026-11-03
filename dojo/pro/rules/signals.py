"""
Event hooks of the Triage Engine.

After every import or reimport (``dojo.pro.hooks.register_post_import``) one Celery task is queued, after
the import's transaction commits, that hands the scan's findings to the enabled "On Finding Event" and
"When a Scan Has Landed" rules. Nothing is evaluated in the request. Changes made by rules do not emit
events of their own, so rules never cascade into each other (every run is a root run).
"""
import logging
import threading
import time

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.rules.constants import FINDING_LISTENER_CACHE_KEY, FINDING_TRIGGER, LISTENER_CACHE_SECONDS

logger = logging.getLogger(__name__)

FINDING_LISTENER_UID = "pro_rules_finding_fields"
_listener_lock = threading.Lock()
_listener_checked_at = None  # time.monotonic() of this process's last re-check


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
        # active is NOT NULL, so an old value of None means this instance was loaded while the receiver was
        # disconnected and has no snapshot: every tracked field would look changed, active None->True as "reopened".
        if "active" in changed_fields and changed_fields["active"][0] is None:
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


def _finding_listener_connected() -> bool:
    from fieldsignals import pre_save_changed  # noqa: PLC0415

    return any(getattr(entry[1], "_original_receiver", None) is on_finding_fields_changed
               for entry in pre_save_changed.receivers)


def _connect_finding_listener(*, wanted: bool) -> None:
    from django.db.models.signals import post_init  # noqa: PLC0415
    from fieldsignals import pre_save_changed  # noqa: PLC0415

    from dojo.models import Finding  # noqa: PLC0415
    from dojo.pro.rules.constants import TRACKED_FIELDS  # noqa: PLC0415

    with _listener_lock:
        connected = _finding_listener_connected()
        if wanted and not connected:
            pre_save_changed.connect(on_finding_fields_changed, sender=Finding, fields=TRACKED_FIELDS,
                                     dispatch_uid=FINDING_LISTENER_UID)
        elif connected and not wanted:
            # The registered receiver is fieldsignals' proxy, so disconnect by dispatch_uid, plus the post_init
            # snapshot closure. Never touch pre_save: fieldsignals' hook there also drives OSS's receiver.
            proxy_removed = pre_save_changed.disconnect(sender=Finding, dispatch_uid=FINDING_LISTENER_UID)
            closure_removed = post_init.disconnect(sender=Finding,
                                                   dispatch_uid=(pre_save_changed, on_finding_fields_changed))
            if not (proxy_removed and closure_removed):
                logger.error("Finding change listener: disconnect incomplete (proxy %s, snapshot %s)",
                             proxy_removed, closure_removed)


def sync_finding_listener(*, force=False):
    """
    Connect the Finding field-change receiver only while an enabled On Finding Event rule exists.

    force=False re-checks at most once per LISTENER_CACHE_SECONDS per process and reads the cached flag, querying
    only on a cache miss. force=True (a rule was saved, enabled, disabled or deleted) always queries.
    """
    global _listener_checked_at  # noqa: PLW0603 -- process-local re-check timestamp
    now = time.monotonic()
    with _listener_lock:
        if not force and _listener_checked_at is not None and now - _listener_checked_at < LISTENER_CACHE_SECONDS:
            return
        _listener_checked_at = now
    wanted = None if force else cache.get(FINDING_LISTENER_CACHE_KEY)
    if wanted is None:
        from dojo.pro.rules.models import Rule  # noqa: PLC0415

        wanted = Rule.objects.filter(enabled=True, trigger_type=FINDING_TRIGGER).exists()
        cache.set(FINDING_LISTENER_CACHE_KEY, wanted, LISTENER_CACHE_SECONDS)
    _connect_finding_listener(wanted=wanted)


def _recheck():
    try:
        sync_finding_listener()
    except Exception:
        logger.exception("Finding change listener: re-check failed")


def recheck_on_request(sender, **kwargs):
    _recheck()


def recheck_on_task(sender=None, task=None, **kwargs):
    # An inline (eager) task runs inside a request or test that is already covered; a query here would land
    # inside the caller's assertNumQueries.
    if task is not None and getattr(task.request, "is_eager", False):
        return
    _recheck()
