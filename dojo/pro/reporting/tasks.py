"""
Celery tasks of the reporting app.

Reports requested in the UI are generated on request. Report schedules run from one beat entry
(dojo/settings/settings.dist.py, Pro block):

  pro-reporting-schedule-tick   dojo.pro.reporting.tasks.schedule_tick   crontab(minute="*/5")
"""
import logging

from django.utils import timezone

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.read_only import ProTask
from dojo.pro.reporting import schedules, services
from dojo.pro.reporting.constants import GENERATION_SOFT_TIME_LIMIT, GENERATION_TIME_LIMIT, SCHEDULE_TICK_LIMIT

logger = logging.getLogger(__name__)


@app.task(base=ProTask, soft_time_limit=GENERATION_SOFT_TIME_LIMIT, time_limit=GENERATION_TIME_LIMIT)
def generate_report_task(report_id, **kwargs):
    """Render one GeneratedReport. Runs as the report's requester (see services.run_report)."""
    report = services.run_report(report_id)
    return report.status if report is not None else None


@app.task(base=ProTask)
def schedule_tick(**kwargs):
    """
    Every 5 minutes: fail stalled runs, claim due schedules and due retries (each bounded by SCHEDULE_TICK_LIMIT),
    dispatch one run_schedule_task per claimed run, and prune old runs. It generates and sends nothing itself.
    """
    now = timezone.now()
    for step in (schedules.fail_stalled_runs, schedules.prune_runs):
        try:
            step(now)
        except Exception:
            logger.exception("Report schedule tick step %s failed", step.__name__)
    run_ids = schedules.claim_due_schedules(now, SCHEDULE_TICK_LIMIT)
    run_ids += schedules.claim_retries(now, SCHEDULE_TICK_LIMIT)
    for run_id in run_ids:
        dojo_dispatch_task(run_schedule_task, run_id, force_async=True)
    return len(run_ids)


@app.task(base=ProTask, soft_time_limit=GENERATION_SOFT_TIME_LIMIT + 120, time_limit=GENERATION_TIME_LIMIT + 120)
def run_schedule_task(run_id, **kwargs):
    """Generate one schedule run as the schedule's owner and email it (see schedules.execute_run)."""
    return schedules.execute_run(run_id)
