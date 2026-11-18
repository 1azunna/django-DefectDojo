"""
Celery tasks of the workflow app.

Beat entry (CELERY_BEAT_SCHEDULE):
  pro-mitigation-default-nightly  dojo.pro.workflow.tasks.apply_default_policy  crontab(hour=4, minute=15)

The nightly run starts from the first finding; a run that stops at its bound queues the next one itself.
"""
from crum import get_current_user
from django.utils import timezone

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask
from dojo.pro.workflow import services
from dojo.pro.workflow.constants import APPLY_CHUNK, APPLY_MAX_CHUNKS

OPERATION = "mitigation_policy.apply_default"


@app.task(base=ProTask)
def apply_default_policy(trigger=Trigger.SCHEDULED, after_id=0, max_chunks=None, chunk=None, **kwargs):
    """
    Give the default policy to findings without one: a bounded run that queues the next one after its last finding
    until every finding has a policy (one run at a time; a run that finds another going stops, and that one goes on).
    """
    started = timezone.now()
    max_chunks = max_chunks or APPLY_MAX_CHUNKS
    chunk = chunk or APPLY_CHUNK
    outcome = services.backfill_default(max_chunks=max_chunks, chunk=chunk, after_id=after_id)
    if outcome.get("written"):
        record_event(source=Source.SYSTEM, provider="Mitigation Policies", operation=OPERATION, status=Status.SUCCESS,
                     trigger=trigger, started_at=started, actor=get_current_user(),
                     summary=(f"Default mitigation policy applied to {outcome['written']:,} findings"
                              + ("" if outcome["complete"] else "; the rest follow in the next run")),
                     detail=outcome)
    if "skipped" not in outcome and not outcome["complete"]:
        dojo_dispatch_task(apply_default_policy, trigger=trigger, after_id=outcome["last_id"], max_chunks=max_chunks,
                           chunk=chunk, force_async=True)
    return outcome


@app.task(base=ProTask)
def apply_default_to_findings(finding_ids, **kwargs):
    """New findings (an import, or one created by hand) receive the default policy."""
    return services.apply_default_to_findings(finding_ids)
