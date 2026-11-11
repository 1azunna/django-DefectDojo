"""
Celery tasks of the identity app.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-identity-purge-login-attempts  dojo.pro.identity.tasks.purge_login_attempts  crontab(hour=5, minute=15)

Every task uses ProTask: while read-only mode is on it is skipped (one Skipped Diagnostics event), so no attempt is
purged until the mode is off.
"""
import logging

from dojo.celery import app
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def purge_login_attempts(**kwargs):
    """Delete login attempts older than 90 days and clear details kept under an expired capture (beat: daily)."""
    from dojo.pro.identity import ledger  # noqa: PLC0415 -- app registry

    deleted = cleared = 0
    while True:
        removed, emptied = ledger.purge_attempts()
        deleted += removed
        cleared += emptied
        if not removed:
            break
    logger.info("Purged %s login attempts and cleared the details of %s", deleted, cleared)
    return {"deleted": deleted, "cleared": cleared}
