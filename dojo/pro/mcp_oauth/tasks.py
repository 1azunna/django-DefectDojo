"""
Celery tasks of the MCP OAuth app.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-mcp-oauth-purge-clients  dojo.pro.mcp_oauth.tasks.purge_expired_clients  crontab(hour=5, minute=0)
"""
import logging

from dojo.celery import app
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def purge_expired_clients(**kwargs):
    """Delete self-registered clients nobody authorized within UNUSED_CLIENT_TTL, batch by batch (beat: daily)."""
    from dojo.pro.mcp_oauth import services  # noqa: PLC0415 -- app registry

    deleted = 0
    while removed := services.purge_unused_clients():
        deleted += removed
    logger.info("Purged %s expired MCP OAuth clients", deleted)
    return deleted
