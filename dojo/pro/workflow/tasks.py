"""
Celery tasks of the workflow app.

Beat entry (CELERY_BEAT_SCHEDULE):
  pro-mitigation-default-nightly  dojo.pro.workflow.tasks.apply_default_policy  crontab(hour=4, minute=15)
"""
from crum import get_current_user
from django.utils import timezone

from dojo.celery import app
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask
from dojo.pro.workflow import services

OPERATION = "mitigation_policy.apply_default"


@app.task(base=ProTask)
def apply_default_policy(trigger=Trigger.SCHEDULED, **kwargs):
    """Give the default policy to findings without one (bounded per run; the nightly run continues a capped one)."""
    started = timezone.now()
    outcome = services.backfill_default()
    if outcome.get("written"):
        record_event(source=Source.SYSTEM, provider="Mitigation Policies", operation=OPERATION, status=Status.SUCCESS,
                     trigger=trigger, started_at=started, actor=get_current_user(),
                     summary=(f"Default mitigation policy applied to {outcome['written']:,} findings"
                              + ("" if outcome["complete"] else "; the rest follow in the next run")),
                     detail=outcome)
    return outcome


@app.task(base=ProTask)
def apply_default_to_findings(finding_ids, **kwargs):
    """New findings (an import, or one created by hand) receive the default policy."""
    return services.apply_default_to_findings(finding_ids)
