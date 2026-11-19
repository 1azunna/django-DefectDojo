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
from dojo.pro.rules.constants import (
    FINDING_LISTENER_CACHE_KEY,
    FINDING_TRIGGER,
    IMPORT_GROUP_TRIGGER,
    LISTENER_CACHE_SECONDS,
)

logger = logging.getLogger(__name__)

FINDING_LISTENER_UID = "pro_rules_finding_fields"
_listener_lock = threading.Lock()
# Process-local check state, read and written under _listener_lock
_listener_checked_at = None  # time.monotonic() of this process's last re-check
_startup_checked = False  # this process has run its startup check (check_on_connect)
_rechecks_driven = False  # a request or a worker task has re-checked in this process


def on_import(event):
    from dojo.pro.rules.models import Rule  # noqa: PLC0415 -- app registry
    from dojo.pro.rules.tasks import feed_import_groups, run_rules_for_import  # noqa: PLC0415 -- celery app import order

    # Any import, with or without findings, can complete a group of scans: one indexed check, then a queued task.
    if Rule.objects.filter(enabled=True, trigger_type=IMPORT_GROUP_TRIGGER).exists():
        group = {"test_id": event.test_id, "test_import_id": event.test_import_id, "product_id": event.product_id}
        transaction.on_commit(lambda: dojo_dispatch_task(feed_import_groups, group, force_async=True))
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
        # post_save: hand-created findings do not wake rules (rules-engine.md step 3).
        if kwargs.get("created"):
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
    from fieldsignals import post_save_changed  # noqa: PLC0415

    return any(getattr(entry[1], "_original_receiver", None) is on_finding_fields_changed
               for entry in post_save_changed.receivers)


def _connect_finding_listener(*, wanted: bool) -> None:
    from django.db.models.signals import post_init  # noqa: PLC0415
    from fieldsignals import post_save_changed  # noqa: PLC0415

    from dojo.models import Finding  # noqa: PLC0415
    from dojo.pro.rules.constants import TRACKED_FIELDS  # noqa: PLC0415

    with _listener_lock:
        connected = _finding_listener_connected()
        if wanted and not connected:
            post_save_changed.connect(on_finding_fields_changed, sender=Finding, fields=TRACKED_FIELDS,
                                      dispatch_uid=FINDING_LISTENER_UID)
        elif connected and not wanted:
            # The registered receiver is fieldsignals' proxy, so disconnect by dispatch_uid, plus the post_init
            # snapshot closure. Never touch pre_save or post_save: fieldsignals' hooks there also drive OSS receivers.
            proxy_removed = post_save_changed.disconnect(sender=Finding, dispatch_uid=FINDING_LISTENER_UID)
            closure_removed = post_init.disconnect(sender=Finding,
                                                   dispatch_uid=(post_save_changed, on_finding_fields_changed))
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


def _mark_driven() -> None:
    global _rechecks_driven  # noqa: PLW0603 -- process-local check state
    with _listener_lock:
        _rechecks_driven = True


def recheck_on_request(sender, **kwargs):
    _mark_driven()
    _recheck()


def recheck_on_task(sender=None, task=None, **kwargs):
    # An inline (eager) task runs inside a request, a test or a command that has already checked; a throttled
    # re-check there would land inside the caller's assertNumQueries. It checks only if this process never has.
    if task is not None and getattr(task.request, "is_eager", False):
        with _listener_lock:
            never_checked = _listener_checked_at is None
        if never_checked:
            _recheck()
        return
    _mark_driven()
    _recheck()


def recheck_on_save(sender, **kwargs):
    """
    The periodic re-check of a process with no request or task (a long-running management command or shell).

    A plain pre_save receiver on Finding, always connected: a Finding save re-checks at most once per
    LISTENER_CACHE_SECONDS, so a rule another process enables reaches this one. Saves are rare next to loads, and
    loads stay free. A process that serves requests or runs worker tasks is re-checked by those instead.
    """
    with _listener_lock:
        driven = _rechecks_driven
    if driven or kwargs.get("raw"):  # raw: loaddata
        return
    _recheck()


def check_on_connect(sender, connection, **kwargs):
    """
    Check at startup: on the first default-database connection a process opens once the app registry is ready.

    Management commands and shells have no request or task to re-check from, so this is how they see a rule
    saved before they started; recheck_on_save covers a rule saved while they run. Not in AppConfig.ready(): querying there warns (an error under PYTHONWARNINGS=error).
    """
    global _startup_checked, _listener_checked_at  # noqa: PLW0603 -- process-local check state
    from django.apps import apps  # noqa: PLC0415
    from django.db import DEFAULT_DB_ALIAS  # noqa: PLC0415

    with _listener_lock:
        checked = _startup_checked
    if checked or connection.alias != DEFAULT_DB_ALIAS or not apps.ready:
        return
    from dojo.pro.rules.models import Rule  # noqa: PLC0415

    try:
        if Rule._meta.db_table not in connection.introspection.table_names():
            # migrate on a fresh install, or a test database still being built: no rule can listen yet
            with _listener_lock:
                _startup_checked = True
                _listener_checked_at = time.monotonic()
            return
        # A savepoint when the connection opens inside a transaction, so a failed query poisons nothing
        with transaction.atomic(using=connection.alias):
            sync_finding_listener(force=True)
        with _listener_lock:
            _startup_checked = True
    except Exception:
        logger.exception("Finding change listener: startup check failed")
