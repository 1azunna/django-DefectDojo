"""
Downstream ticketing triggers. Nothing here calls a vendor: each receiver queues a task after the transaction commits.

- A saved finding (``post_save``) or a note added to one (``m2m_changed`` on ``Finding.notes``) queues
  ``tasks.push_downstream`` when an issue tracker assignment covers the finding's engagement or asset; the task
  applies the assignment's configuration (create, update, or nothing).
- While an importer writes findings (``hooks.import_in_progress()``) the receivers do nothing; the import's
  ``run_post_import`` handler queues one ``tasks.push_downstream_test`` for the test instead.
"""
from __future__ import annotations

import logging

from django.core.cache import cache
from django.db import transaction

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro import hooks

logger = logging.getLogger(__name__)

ANY_ASSIGNMENT_CACHE_KEY = "pro_downstream_any_assignment"
ANY_ASSIGNMENT_CACHE_SECONDS = 60


def _any_assignment() -> bool:
    """Whether any assignment exists (cached), so a finding save costs no query on instances without one."""
    from dojo.pro.connectors.models import IssueTrackerAssignment  # noqa: PLC0415 -- app registry

    cached = cache.get(ANY_ASSIGNMENT_CACHE_KEY)
    if cached is None:
        cached = IssueTrackerAssignment.objects.exists()
        cache.set(ANY_ASSIGNMENT_CACHE_KEY, cached, ANY_ASSIGNMENT_CACHE_SECONDS)
    return cached


def forget_assignments(**kwargs):
    cache.delete(ANY_ASSIGNMENT_CACHE_KEY)


def _queue(finding, reason):
    from dojo.pro.connectors import services_downstream  # noqa: PLC0415 -- app registry
    from dojo.pro.connectors.tasks import push_downstream  # noqa: PLC0415 -- celery app import order

    if not _any_assignment():
        return
    engagement = finding.test.engagement
    if not services_downstream.covers_any(engagement.product_id, engagement.id):
        return
    if not services_downstream.downstream_enabled():
        return
    finding_id = finding.id
    transaction.on_commit(lambda: dojo_dispatch_task(push_downstream, finding_id, reason=reason, force_async=True))


def on_finding_saved(sender, instance, **kwargs):
    if kwargs.get("raw") or hooks.import_in_progress() or instance.pk is None:
        return
    try:
        _queue(instance, "change")
    except Exception:
        logger.exception("Downstream push could not be queued for finding %s", instance.pk)


def on_finding_notes_changed(sender, instance, action=None, **kwargs):
    if action != "post_add" or kwargs.get("reverse") or hooks.import_in_progress():
        return
    try:
        _queue(instance, "note")
    except Exception:
        logger.exception("Downstream note push could not be queued for finding %s", instance.pk)


def on_import(event):
    from dojo.pro.connectors import services_downstream  # noqa: PLC0415 -- app registry
    from dojo.pro.connectors.tasks import push_downstream_test  # noqa: PLC0415 -- celery app import order
    from dojo.test.models import Test  # noqa: PLC0415 -- app registry

    finding_ids = sorted({*event.new_finding_ids, *event.closed_finding_ids, *event.reactivated_finding_ids})
    if not finding_ids or not _any_assignment():
        return
    engagement_id = Test.objects.filter(pk=event.test_id).values_list("engagement_id", flat=True).first()
    if not services_downstream.covers_any(event.product_id, engagement_id):
        return
    if not services_downstream.downstream_enabled():
        return
    test_id = event.test_id
    transaction.on_commit(lambda: dojo_dispatch_task(push_downstream_test, test_id, finding_ids, force_async=True))
