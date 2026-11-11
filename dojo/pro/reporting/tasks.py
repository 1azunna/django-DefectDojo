"""
Celery tasks of the reporting app.

No beat schedule is needed: reports are generated on request.
"""
from dojo.celery import app
from dojo.pro.read_only import ProTask
from dojo.pro.reporting import services
from dojo.pro.reporting.constants import GENERATION_SOFT_TIME_LIMIT, GENERATION_TIME_LIMIT


@app.task(base=ProTask, soft_time_limit=GENERATION_SOFT_TIME_LIMIT, time_limit=GENERATION_TIME_LIMIT)
def generate_report_task(report_id, **kwargs):
    """Render one GeneratedReport. Runs as the report's requester (see services.run_report)."""
    report = services.run_report(report_id)
    return report.status if report is not None else None
