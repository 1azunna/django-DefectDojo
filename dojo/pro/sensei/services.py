"""Sensei business logic. Each function that talks to a provider runs only inside a Celery task."""
import logging

from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.diagnostics.constants import Status
from dojo.pro.diagnostics.services import record_event
from dojo.pro.sensei import llm
from dojo.pro.sensei.constants import FINISHED_STATUSES, Provider, RunKind, RunStatus
from dojo.pro.sensei.models import AIModelSettings, SenseiRun

logger = logging.getLogger(__name__)

TEST_PROMPT = "Reply with OK."

_EVENT_STATUS = {RunStatus.SUCCESS: Status.SUCCESS, RunStatus.FAILED: Status.FAILED,
                 RunStatus.REFUSED: Status.FAILED, RunStatus.CANCELLED: Status.SKIPPED}


def request_test_connection(user) -> SenseiRun:
    """Queue a Test Connection of the saved settings; the call itself runs in tasks.test_connection."""
    from dojo.pro.sensei import tasks  # noqa: PLC0415 -- tasks imports this module

    run = SenseiRun.objects.create(kind=RunKind.TEST_CONNECTION, status=RunStatus.QUEUED, actor=user,
                                   subject_label=_("AI Model Settings"))
    transaction.on_commit(lambda: dojo_dispatch_task(tasks.test_connection, run.id, force_async=True))
    return run


def finish_run(run: SenseiRun, status: str, message: str, *, operation: str, product=None, related_object=None,
               detail=None) -> SenseiRun:
    run.status = status
    run.message = message
    run.finished_at = timezone.now()
    run.save()
    record_event(source="sensei", operation=operation, status=_EVENT_STATUS.get(status, Status.FAILED),
                 summary=message, provider=run.provider, actor=run.actor_id, product=product,
                 related_object=related_object or run, started_at=run.started_at, finished_at=run.finished_at,
                 detail=detail)
    return run


def run_test_connection(run_id: int) -> SenseiRun | None:
    """One minimal authenticated call with the saved settings ("Validated <model>")."""
    run = SenseiRun.objects.filter(pk=run_id, kind=RunKind.TEST_CONNECTION).first()
    if run is None or run.status in FINISHED_STATUSES:
        return run
    ai_settings = AIModelSettings.load()
    run.status = RunStatus.RUNNING
    run.started_at = timezone.now()
    run.provider = ai_settings.provider
    run.save(update_fields=["status", "started_at", "provider"])
    if not ai_settings.is_configured:
        return finish_run(run, RunStatus.FAILED, _(llm.NOT_CONFIGURED), operation="ai.test_connection")
    if ai_settings.provider == Provider.BEDROCK and not ai_settings.has_static_aws_keys:
        return finish_run(run, RunStatus.SUCCESS, _(llm.IAM_ROLE_MESSAGE), operation="ai.test_connection")
    try:
        client = llm.build_client(ai_settings)
        run.model = client.model
        message = client.client.messages.create(
            model=client.model, max_tokens=256, output_config={"effort": "low"},
            messages=[{"role": "user", "content": TEST_PROMPT}])
        llm.check_response(message, run)
    except llm.Refused as exc:
        return finish_run(run, RunStatus.REFUSED, exc.message, operation="ai.test_connection")
    except Exception as exc:
        logger.warning("Sensei test connection %s failed: %s", run.pk, type(exc).__name__)
        return finish_run(run, RunStatus.FAILED, llm.error_message(exc), operation="ai.test_connection")
    return finish_run(run, RunStatus.SUCCESS, _("Validated %(model)s") % {"model": run.model or client.model},
                      operation="ai.test_connection")
