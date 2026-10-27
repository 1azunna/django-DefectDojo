"""
Celery tasks of the connectors app. Every call to an upstream tool runs here, never in a request.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-connectors-dispatch-due  dojo.pro.connectors.tasks.dispatch_due_connectors  timedelta(minutes=5)
"""
import logging

from dojo.celery import app
from dojo.pro.connectors import services

logger = logging.getLogger(__name__)


@app.task
def run_operation(operation_id, **kwargs):
    """Run one queued discovery or sync (queued by ``services.request_operation``)."""
    op = services.execute_operation(operation_id)
    return {"operation": operation_id, "status": op.status if op else "skipped"}


@app.task
def dispatch_due_connectors(**kwargs):
    """Queue the scheduled discoveries and syncs whose time has come."""
    queued = services.dispatch_due()
    return {"queued": [op.id for op in queued]}
