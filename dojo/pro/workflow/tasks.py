"""
Celery tasks of the workflow app.

Beat entry (CELERY_BEAT_SCHEDULE):
  pro-mitigation-default-nightly  dojo.pro.workflow.tasks.apply_default_policy  crontab(hour=4, minute=15)

The nightly run starts from the first finding; a run that stops at its bound queues the next one itself.
"""
from crum import get_current_user
from django.contrib.auth import get_user_model
from django.utils import timezone

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask
from dojo.pro.workflow import matching, pools, services
from dojo.pro.workflow.constants import APPLY_CHUNK, APPLY_MAX_CHUNKS

OPERATION = "mitigation_policy.apply_default"
DEDUPE_PROVIDER = "Dedupe Pools"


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


def _user(user_id):
    return get_user_model().objects.filter(pk=user_id).first() if user_id else None


@app.task(base=ProTask)
def rerun_pool_dedupe(pool_id, kind, signature, user_id=None, lock=None, **kwargs):
    """Apply Now: re-run deduplication over one pool and kind (bounded; see pools.rerun) and record the counts."""
    started = timezone.now()
    try:
        outcome = pools.rerun(pool_id, kind, signature)
    finally:
        pools.release_run(pool_id, lock)
    if "skipped" in outcome:
        status, summary = Status.SKIPPED, f"Dedupe pool re-run skipped ({outcome['skipped']})"
    elif outcome.get("failed"):
        status, summary = Status.FAILED, "Dedupe pool re-run failed; nothing was changed by the failed batch"
    else:
        status = Status.SUCCESS
        summary = (f"{outcome['marked']:,} of {outcome['examined']:,} findings marked as duplicates across "
                   f"{outcome['assets']:,} assets")
    record_event(source=Source.SYSTEM, provider=DEDUPE_PROVIDER, operation="dedupe_pool.apply_now", status=status,
                 trigger=Trigger.UI, started_at=started, actor=_user(user_id), summary=summary,
                 detail={"pool_id": pool_id, "kind": kind, **outcome})
    return outcome


@app.task(base=ProTask)
def reset_external_links(pool_id, kind, product_ids, signature, user_id=None, lock=None, **kwargs):
    """Reset External Links: left-behind duplicates become non-duplicates again (bounded; see pools.run_reset)."""
    started = timezone.now()
    user = _user(user_id)
    try:
        outcome = pools.run_reset(pool_id, kind, product_ids, signature, user)
    finally:
        pools.release_run(pool_id, lock)
    if "skipped" in outcome:
        status, summary = Status.SKIPPED, f"Dedupe pool link reset skipped ({outcome['skipped']})"
    else:
        status, summary = Status.SUCCESS, f"{outcome['reset']:,} findings are active again; nothing was deleted"
    record_event(source=Source.SYSTEM, provider=DEDUPE_PROVIDER, operation="dedupe_pool.reset_external_links",
                 status=status, trigger=Trigger.UI, started_at=started, actor=user, summary=summary,
                 detail={"pool_id": pool_id, "kind": kind, "product_ids": list(product_ids), **outcome})
    return outcome


@app.task(base=ProTask)
def rehash_tool(run_id, generation, **kwargs):
    """
    Matching Configuration: recompute one tool's stored hashes, then deduplicate its findings again (bounded; see
    matching.run_rehash). A run that stops at its bound queues the next one itself; a newer save stops it.
    """
    outcome = matching.run_rehash(run_id, generation)
    if outcome.get("continue"):
        dojo_dispatch_task(rehash_tool, run_id, generation, force_async=True)
    return outcome
