"""
Read-only mode for Pro Celery tasks.

Upstream's ReadOnlyModeMiddleware refuses web writes, and dojo.celery's DojoAsyncTask skips tasks named in
CELERY_BEAT_SCHEDULE, but any other task (dispatched by a request, an import hook or another task, or queued
before the mode was turned on) still runs and writes. Every Pro task uses ``ProTask`` as its base
(``@app.task(base=ProTask)``): while read-only mode is on it logs, records one Skipped diagnostic event and
returns None without running.
"""
import logging

from django.conf import settings

from dojo.celery import PgHistoryTask
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event

logger = logging.getLogger(__name__)


def read_only_mode_on() -> bool:
    from dojo.caching import reset_l1_cache  # noqa: PLC0415 -- circular import
    from dojo.utils import get_system_setting  # noqa: PLC0415 -- circular import

    # A prefork worker reuses its thread: read the setting fresh, as DojoAsyncTask.__call__ does
    reset_l1_cache()
    return bool(get_system_setting("read_only_mode"))


class ProTask(PgHistoryTask):
    def __call__(self, *args, **kwargs):
        if not read_only_mode_on():
            return super().__call__(*args, **kwargs)
        scheduled = self.name in {entry["task"] for entry in settings.CELERY_BEAT_SCHEDULE.values()}
        logger.info("Read-only mode is on: skipped task %s", self.name)
        record_event(source=Source.SYSTEM, operation=self.name, status=Status.SKIPPED,
                     summary=f"Skipped {self.name.rsplit('.', 1)[-1]}: read-only mode is on",
                     trigger=Trigger.SCHEDULED if scheduled else Trigger.SYSTEM,
                     actor=kwargs.get("async_user_id"), detail={"task": self.name})
        return None
