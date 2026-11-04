"""Sensei business logic. Each function that talks to a provider runs only inside a Celery task."""
import logging

from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.diagnostics.constants import Status
from dojo.pro.diagnostics.services import record_event
from dojo.pro.sensei import llm, scm
from dojo.pro.sensei.constants import (
    DEFAULT_BASE_URLS,
    FINISHED_STATUSES,
    Provider,
    RepositoryStatus,
    RunKind,
    RunStatus,
)
from dojo.pro.sensei.models import AIModelSettings, SenseiAssetSettings, SenseiRepository, SenseiRun
from dojo.utils import dojo_crypto_encrypt
from dojo.utils_ssrf import SSRFError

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


# ---------------------------------------------------------------------------
# Repositories and asset consent (#36)
# ---------------------------------------------------------------------------

class SenseiError(Exception):
    def __init__(self, message):
        super().__init__(message)
        self.message = message


def destination_label(ai_settings) -> str:
    """Where Sensei would send an asset's data: the provider and its endpoint, as the egress dialog names them."""
    provider = Provider(ai_settings.provider).label
    if ai_settings.provider == Provider.VERTEX:
        where = f"{ai_settings.vertex_project_id or '?'} / {ai_settings.vertex_region or 'global'}"
    elif ai_settings.base_url:
        where = ai_settings.base_url
    elif ai_settings.provider == Provider.BEDROCK:
        where = f"AWS {ai_settings.aws_region or '?'}"
    else:
        where = DEFAULT_BASE_URLS[Provider.ANTHROPIC]
    return f"{provider} at {where}"


def asset_opted_in(product, ai_settings) -> bool:
    """Fixes are on for the asset and its consent names the current provider and endpoint."""
    try:
        consent = product.pro_sensei_settings
    except SenseiAssetSettings.DoesNotExist:
        return False
    return bool(ai_settings.is_configured and consent.fixes_enabled
                and consent.egress_destination == destination_label(ai_settings))


def _event(operation, summary, *, user, product, related_object=None, status=Status.SUCCESS, detail=None):
    record_event(source="sensei", operation=operation, status=status, summary=summary, actor=user, product=product,
                 related_object=related_object, detail=detail)


def _dispatch_check(repo):
    from dojo.pro.sensei import tasks  # noqa: PLC0415 -- tasks imports this module

    repo_id = repo.id
    transaction.on_commit(lambda: dojo_dispatch_task(tasks.check_repository, repo_id, force_async=True))


def _checked_base_url(api_base_url):
    if api_base_url:
        try:
            scm.check_api_base_url(api_base_url)
        except SSRFError as exc:
            raise SenseiError(_("The API Base URL is not allowed: it must be a public https URL.")) from exc
    return api_base_url or ""


def link_repository(product, *, provider, full_name, api_base_url, token, user) -> SenseiRepository:
    api_base_url = _checked_base_url(api_base_url)
    if not token:
        raise SenseiError(_("Enter an access token."))
    repo = SenseiRepository.objects.create(
        product=product, provider=provider, full_name=full_name, api_base_url=api_base_url,
        access_token=dojo_crypto_encrypt(token), token_base_url=api_base_url,
        status=RepositoryStatus.NOT_CONFIGURED, created_by=user)
    _dispatch_check(repo)
    _event("repo.link", _("Linked %(repo)s") % {"repo": full_name}, user=user, product=product, related_object=repo)
    return repo


def update_repository(repo, *, product, provider, full_name, api_base_url, token, user) -> SenseiRepository:
    api_base_url = _checked_base_url(api_base_url)
    if token:
        repo.access_token = dojo_crypto_encrypt(token)
        repo.token_base_url = api_base_url
    elif repo.access_token and api_base_url != repo.token_base_url:
        raise SenseiError(_(scm.TOKEN_FOR_OTHER_BASE_URL))
    repo.product, repo.provider, repo.full_name, repo.api_base_url = product, provider, full_name, api_base_url
    repo.status = RepositoryStatus.NOT_CONFIGURED
    repo.last_error = ""
    repo.save()
    if repo.access_token:
        _dispatch_check(repo)
    _event("repo.configure", _("Configured %(repo)s") % {"repo": full_name}, user=user, product=product,
           related_object=repo)
    return repo


def replace_token(repo, token, *, user) -> SenseiRepository:
    repo.access_token = dojo_crypto_encrypt(token)
    repo.token_base_url = repo.api_base_url
    repo.status = RepositoryStatus.NOT_CONFIGURED
    repo.last_error = ""
    repo.save(update_fields=["access_token", "token_base_url", "status", "last_error", "updated_at"])
    _dispatch_check(repo)
    _event("repo.token_replace", _("Replaced the access token of %(repo)s") % {"repo": repo.full_name}, user=user,
           product=repo.product, related_object=repo)
    return repo


def remove_token(repo, *, user) -> SenseiRepository:
    repo.access_token = ""
    repo.token_base_url = ""
    repo.status = RepositoryStatus.NOT_CONFIGURED
    repo.save(update_fields=["access_token", "token_base_url", "status", "updated_at"])
    _event("repo.token_remove", _("Removed the access token of %(repo)s") % {"repo": repo.full_name}, user=user,
           product=repo.product, related_object=repo)
    return repo


def unlink_repository(repo, *, user) -> None:
    product, label = repo.product, repo.full_name
    repo.delete()
    _event("repo.unlink", _("Unlinked %(repo)s") % {"repo": label}, user=user, product=product)


def set_asset_opt_in(product, enabled, *, user, ai_settings) -> SenseiAssetSettings:
    if enabled and not ai_settings.is_configured:
        raise SenseiError(_("Sensei needs an AI provider. A superuser sets one under AI Model Settings."))
    consent, _created = SenseiAssetSettings.objects.select_for_update().get_or_create(product=product)
    consent.fixes_enabled = bool(enabled)
    if enabled:
        consent.egress_acknowledged_by = user
        consent.egress_acknowledged_at = timezone.now()
        consent.egress_destination = destination_label(ai_settings)
    consent.save()
    _event("asset.opt_in" if enabled else "asset.opt_out",
           (_("Sensei fixes turned on; data may go to %(dest)s") % {"dest": consent.egress_destination}) if enabled
           else _("Sensei fixes turned off"), user=user, product=product, related_object=consent)
    return consent


def check_repository(repo_id) -> SenseiRepository | None:
    """Celery only: read the repository with its token; record its default branch and status."""
    repo = SenseiRepository.objects.select_related("product").filter(pk=repo_id).first()
    if repo is None:
        return None
    try:
        info = scm.client_for(repo).get_repo()
    except scm.ScmError as exc:
        repo.status, repo.last_error = RepositoryStatus.ERROR, exc.message
        status = Status.FAILED
    else:
        repo.status, repo.last_error = RepositoryStatus.ACTIVE, ""
        repo.default_branch = str(info["default_branch"])[:255]
        web_url = str(info.get("web_url") or "")
        repo.web_url = web_url[:500] if web_url.startswith("https://") else ""
        status = Status.SUCCESS
    repo.last_checked_at = timezone.now()
    repo.save(update_fields=["status", "last_error", "default_branch", "web_url", "last_checked_at", "updated_at"])
    _event("repo.check", repo.last_error or _("Repository reachable"), user=None, product=repo.product,
           related_object=repo, status=status)
    return repo


def fixes_used_today() -> int:
    """Sensei fixes started since local midnight across the instance."""
    midnight = timezone.localtime().replace(hour=0, minute=0, second=0, microsecond=0)
    return SenseiRun.objects.filter(kind=RunKind.FIX, created_at__gte=midnight).count()
