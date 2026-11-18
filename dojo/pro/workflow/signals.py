"""
Hooks of the workflow app into OSS flows (registered in apps.py). Each one only queues a Celery task.

* After an import: the findings the scan created receive the default policy.
* After a finding is created outside an import (UI, API, a rule): the same, for that finding.
"""
import logging

from django.db import transaction

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.hooks import import_in_progress
from dojo.pro.workflow.constants import IMPORT_TASK_CHUNK

logger = logging.getLogger(__name__)


def on_import(event):
    from dojo.pro.workflow.tasks import apply_default_to_findings  # noqa: PLC0415 -- celery app import order

    ids = sorted(event.new_finding_ids)
    for start in range(0, len(ids), IMPORT_TASK_CHUNK):
        chunk = ids[start:start + IMPORT_TASK_CHUNK]
        transaction.on_commit(lambda chunk=chunk: dojo_dispatch_task(apply_default_to_findings, chunk))


def finding_saved(sender, instance, created, **kwargs):
    if not created or kwargs.get("raw") or import_in_progress():
        return
    from dojo.pro.workflow.tasks import apply_default_to_findings  # noqa: PLC0415 -- celery app import order

    finding_id = instance.pk
    try:
        transaction.on_commit(lambda: dojo_dispatch_task(apply_default_to_findings, [finding_id]))
    except Exception:  # never break a finding save over its mitigation policy
        logger.exception("Could not queue the default mitigation policy for finding %s", finding_id)
