"""
Celery tasks of the AI Guardrails app.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-ai-guardrails-purge-daily  dojo.pro.ai_guardrails.tasks.purge_prompt_events  crontab(hour=5, minute=45)
"""
import logging
from datetime import timedelta

from django.utils import timezone

from dojo.celery import app
from dojo.pro.ai_guardrails.constants import PURGE_BATCH, RETENTION_DAYS
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def purge_prompt_events(**kwargs):
    """Delete Prompt Activity events older than the 30-day retention (Q1), in batches (beat: daily)."""
    from dojo.pro.ai_guardrails.models import PromptEvent  # noqa: PLC0415 -- app registry

    cutoff = timezone.now() - timedelta(days=RETENTION_DAYS)
    deleted = 0
    while True:
        ids = list(PromptEvent.objects.filter(occurred_at__lt=cutoff).values_list("id", flat=True)[:PURGE_BATCH])
        if not ids:
            break
        deleted += PromptEvent.objects.filter(id__in=ids).delete()[0]
    logger.info("Purged %s prompt events older than %s days", deleted, RETENTION_DAYS)
    return deleted
