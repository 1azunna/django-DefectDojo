"""Sensei business logic. Each function that talks to a provider runs only inside a Celery task."""
import hashlib
import logging
from datetime import timedelta

from celery.exceptions import SoftTimeLimitExceeded
from django.db import IntegrityError, transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.finding.queries import get_authorized_findings
from dojo.models import Dojo_User
from dojo.pro.connectors.mcp import site_url_builder
from dojo.pro.diagnostics.constants import Status
from dojo.pro.diagnostics.services import record_event
from dojo.pro.remediation.constants import ActionStatus, Rule, SourceCategory
from dojo.pro.remediation.models import RemediationAction
from dojo.pro.remediation.services import add_comment, set_ticket
from dojo.pro.sensei import llm, scm
from dojo.pro.sensei.constants import (
    DEFAULT_BASE_URLS,
    FINISHED_STATUSES,
    OPEN_FIX_STATUSES,
    FixOrigin,
    FixStatus,
    Provider,
    RepositoryStatus,
    RunKind,
    RunStatus,
    RunTrigger,
)
from dojo.pro.sensei.models import AIModelSettings, FixCandidate, SenseiAssetSettings, SenseiRepository, SenseiRun
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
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
    validated = _("Validated %(model)s") % {"model": run.model or client.model}
    if client.credential_source:
        # Which platform source resolved, never a credential value
        validated = _("%(validated)s with the platform's credentials: %(source)s") % {
            "validated": validated, "source": client.credential_source}
    return finish_run(run, RunStatus.SUCCESS, validated, operation="ai.test_connection")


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
        access_token=dojo_crypto_encrypt(token), token_base_url=api_base_url, token_provider=provider,
        status=RepositoryStatus.NOT_CONFIGURED, created_by=user)
    _dispatch_check(repo)
    _event("repo.link", _("Linked %(repo)s") % {"repo": full_name}, user=user, product=product, related_object=repo)
    return repo


def update_repository(repo, *, product, provider, full_name, api_base_url, token, user) -> SenseiRepository:
    """
    A saved token stays bound to the provider and API Base URL it was saved for: changing either needs a new token in
    the same submit, and re-entering the saved one is refused, so the old token is never sent to the new host.
    """
    api_base_url = _checked_base_url(api_base_url)
    rebinding = bool(repo.access_token) and (provider, api_base_url) != (repo.token_provider, repo.token_base_url)
    if rebinding and not token:
        raise SenseiError(_(scm.TOKEN_FOR_OTHER_BASE_URL) if provider == repo.token_provider
                          else _(scm.TOKEN_FOR_OTHER_PROVIDER))
    if rebinding and token == prepare_for_view(repo.access_token):
        raise SenseiError(_(scm.SAME_TOKEN_FOR_NEW_BINDING))
    if token:
        repo.access_token = dojo_crypto_encrypt(token)
        repo.token_base_url, repo.token_provider = api_base_url, provider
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
    repo.token_base_url, repo.token_provider = repo.api_base_url, repo.provider
    repo.status = RepositoryStatus.NOT_CONFIGURED
    repo.last_error = ""
    repo.save(update_fields=["access_token", "token_base_url", "token_provider", "status", "last_error",
                             "updated_at"])
    _dispatch_check(repo)
    _event("repo.token_replace", _("Replaced the access token of %(repo)s") % {"repo": repo.full_name}, user=user,
           product=repo.product, related_object=repo)
    return repo


def remove_token(repo, *, user) -> SenseiRepository:
    repo.access_token = ""
    repo.token_base_url = repo.token_provider = ""
    repo.status = RepositoryStatus.NOT_CONFIGURED
    repo.save(update_fields=["access_token", "token_base_url", "token_provider", "status", "updated_at"])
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


# ---------------------------------------------------------------------------
# Fix agent (#37)
# ---------------------------------------------------------------------------

def fixes_used_today() -> int:
    """
    Fixes started since local midnight across the instance. Each start and each retry creates its fix run when it is
    accepted (inside the quota lock), so counting the day's fix runs counts every quota use.
    """
    midnight = timezone.localtime().replace(hour=0, minute=0, second=0, microsecond=0)
    return SenseiRun.objects.filter(kind=RunKind.FIX, created_at__gte=midnight).count()


NO_QUOTA = "No fix quota is set."
QUOTA_EXHAUSTED = "Your fix quota is exhausted."


def quota_message(ai_settings, used=None) -> str:
    """Why Approve is unavailable right now, or "" when a fix may start."""
    if not ai_settings.daily_fix_quota:
        return _(NO_QUOTA)
    if (fixes_used_today() if used is None else used) >= ai_settings.daily_fix_quota:
        return _(QUOTA_EXHAUSTED)
    return ""


def _check_can_fix(action, *, repository, user, ai_settings):
    if not user.is_active or not user_has_permission(user, action.product, Permissions.Product_Edit):
        raise SenseiError(_("You cannot edit this asset."))
    if repository is None or repository.product_id != action.product_id:
        raise SenseiError(_("Choose a repository linked to this asset."))
    if repository.status != RepositoryStatus.ACTIVE or not repository.access_token:
        raise SenseiError(_("The repository is not active. Check its access token."))
    if not asset_opted_in(action.product, ai_settings):
        raise SenseiError(_("Sensei fixes are not turned on for this asset."))
    if action.rule != Rule.COMPONENT or action.source_category != SourceCategory.SCA:
        raise SenseiError(_("Sensei fixes dependency upgrades only."))
    if action.suppressed or action.status == ActionStatus.COMPLETE:
        raise SenseiError(_("This remediation action is closed."))


def _consume_quota(ai_settings):
    """Inside start_fix's or retry_fix's own transaction: lock the settings row, then refuse when the quota is used up."""
    locked = AIModelSettings.objects.select_for_update().filter(pk=ai_settings.pk).first() if ai_settings.pk else None
    if locked is None or not locked.daily_fix_quota:
        raise SenseiError(_(NO_QUOTA))
    if fixes_used_today() >= locked.daily_fix_quota:
        raise SenseiError(_(QUOTA_EXHAUSTED))
    return locked


def _default_base_branch(repository) -> str:
    """The pull request base: the default branch recorded on the connection, never text from a request or the model."""
    try:
        return scm.check_base_branch(repository.default_branch)
    except scm.ScmError as exc:
        raise SenseiError(_("The repository's default branch is not known or not valid. Check the repository.")) \
            from exc


def _dispatch_fix(fix):
    from dojo.pro.sensei import tasks  # noqa: PLC0415 -- tasks imports this module

    fix_id = fix.id
    transaction.on_commit(lambda: dojo_dispatch_task(tasks.run_fix_agent, fix_id, force_async=True))


def start_fix(action, *, repository, base_branch, user, origin=FixOrigin.ACTION) -> FixCandidate:
    """
    Start one fix (consumes one from the daily quota). Atomic by itself, whatever the caller does: the settings row is
    locked (FOR UPDATE) before the day's fixes are counted, and the run and candidate are inserted under that lock.
    """
    with transaction.atomic():
        # Decide on the current rows, not on the caller's copies (consent, suppression and status may have changed)
        action = RemediationAction.objects.select_related("product").get(pk=action.pk)
        repository = SenseiRepository.objects.filter(pk=repository.pk).first() if repository is not None else None
        ai_settings = AIModelSettings.load()
        _check_can_fix(action, repository=repository, user=user, ai_settings=ai_settings)
        default_branch = _default_base_branch(repository)
        if (base_branch or "").strip() not in {"", default_branch}:
            raise SenseiError(_("Sensei opens pull requests against the repository's default branch (%(branch)s) "
                                "only.") % {"branch": default_branch})
        base_branch = default_branch
        _consume_quota(ai_settings)
        if FixCandidate.objects.filter(action=action, status__in=OPEN_FIX_STATUSES).exists():
            raise SenseiError(_("A fix is already in progress for this action."))
        try:
            with transaction.atomic():
                fix = FixCandidate.objects.create(action=action, product=action.product, repository=repository,
                                                  origin=origin, base_branch=base_branch, requested_by=user,
                                                  run=_new_fix_run(action, user, origin))
        except IntegrityError as exc:
            raise SenseiError(_("A fix is already in progress for this action.")) from exc
        _dispatch_fix(fix)
    return fix


def _new_fix_run(action, user, origin):
    return SenseiRun.objects.create(kind=RunKind.FIX, status=RunStatus.QUEUED, trigger=RunTrigger.MANUAL, actor=user,
                                    product=action.product, subject_label=f"{FixOrigin(origin).label}: {action.title}"[:255],
                                    subject_url=reverse("pro_remediation_action", args=[action.id]))


def retry_fix(fix, *, user) -> FixCandidate:
    """
    Run a failed fix again (consumes one from the daily quota). Atomic by itself, with start_fix's lock order: the
    settings row first (before the count and the run insert), then the fix row, re-read so a stale copy cannot retry
    twice.
    """
    if fix.status != FixStatus.FAILED:
        raise SenseiError(_("Only a failed fix can be retried."))
    with transaction.atomic():
        ai_settings = AIModelSettings.load()
        action = RemediationAction.objects.select_related("product").get(pk=fix.action_id)
        repository = SenseiRepository.objects.filter(pk=fix.repository_id).first()
        _check_can_fix(action, repository=repository, user=user, ai_settings=ai_settings)
        _consume_quota(ai_settings)
        fix = FixCandidate.objects.select_for_update().select_related("action").get(pk=fix.pk)
        if fix.status != FixStatus.FAILED:
            raise SenseiError(_("Only a failed fix can be retried."))
        if FixCandidate.objects.filter(action=fix.action, status__in=OPEN_FIX_STATUSES).exclude(pk=fix.pk).exists():
            raise SenseiError(_("A fix is already in progress for this action."))
        fix.status = FixStatus.IN_PROGRESS
        fix.attempts += 1
        fix.requested_by = user
        fix.failure_reason = ""
        fix.base_sha = ""
        fix.run = _new_fix_run(fix.action, user, fix.origin)
        fix.reviewed_by = fix.reviewed_at = None
        fix.save(update_fields=["status", "attempts", "requested_by", "failure_reason", "base_sha", "run",
                                "reviewed_by", "reviewed_at", "updated_at"])
        _dispatch_fix(fix)
    return fix


def reject_fix(fix, *, user, note) -> FixCandidate:
    note = (note or "").strip()
    if not note:
        raise SenseiError(_("Say why the proposal is rejected."))
    if fix.status != FixStatus.AWAITING_REVIEW or fix.reviewed_at is not None:
        raise SenseiError(_("Only a proposal awaiting review can be rejected."))
    fix.status = FixStatus.REJECTED
    fix.reviewed_by, fix.reviewed_at, fix.review_note = user, timezone.now(), note[:4000]
    fix.save(update_fields=["status", "reviewed_by", "reviewed_at", "review_note", "updated_at"])
    _event("fix.reject", _("Rejected the Sensei fix of %(action)s") % {"action": fix.action.title[:200]},
           user=user, product=fix.product, related_object=fix)
    return fix


def request_pull_request(fix, *, user) -> FixCandidate:
    if fix.status != FixStatus.AWAITING_REVIEW:
        raise SenseiError(_("Only a proposal awaiting review can be opened as a pull request."))
    if not user_has_permission(user, fix.product, Permissions.Product_Edit):
        raise SenseiError(_("You cannot edit this asset."))
    claimed = (FixCandidate.objects.filter(pk=fix.pk, status=FixStatus.AWAITING_REVIEW, reviewed_at__isnull=True)
               .update(reviewed_by=user, reviewed_at=timezone.now(), updated_at=timezone.now()))
    if not claimed:
        raise SenseiError(_("A pull request was already requested for this proposal."))
    fix_id, user_id = fix.id, user.id

    def dispatch():
        from dojo.pro.sensei import tasks  # noqa: PLC0415 -- tasks imports this module

        dojo_dispatch_task(tasks.open_pull_request, fix_id, user_id, force_async=True)

    transaction.on_commit(dispatch)
    return fix


def _fail_fix(fix, reason, run=None):
    fix.status = FixStatus.FAILED
    fix.failure_reason = reason
    fix.save(update_fields=["status", "failure_reason", "updated_at"])


def _fix_event(fix, run, status, summary, *, user):
    record_event(source="sensei", operation="fix.propose", status=status, summary=summary, actor=user,
                 product=fix.product, related_object=fix, provider=run.provider if run else "",
                 started_at=run.started_at if run else None,
                 detail={"run_id": run.id if run else None, "tool_turns": run.tool_turns if run else 0,
                         "input_tokens": run.input_tokens if run else None,
                         "output_tokens": run.output_tokens if run else None})


def _finish_fix_run(fix, run, status, message, *, user):
    run.status = status
    run.message = message[:4000]
    run.finished_at = timezone.now()
    run.save()
    event_status = Status.SUCCESS if status == RunStatus.SUCCESS else Status.FAILED
    _fix_event(fix, run, event_status, message, user=user)


def run_fix(fix_id) -> FixCandidate | None:
    """Celery only: run the agent for an in-progress fix and store its proposal (or why it failed)."""
    from dojo.pro.sensei import agent  # noqa: PLC0415 -- the agent imports the SDK's tool runner

    fix = (FixCandidate.objects.select_related("action__product", "repository", "requested_by", "run")
           .filter(pk=fix_id).first())
    if fix is None or fix.status != FixStatus.IN_PROGRESS:
        return fix
    user, action = fix.requested_by, fix.action
    run = fix.run or _new_fix_run(action, user, fix.origin)
    ai_settings = AIModelSettings.load()
    run.status, run.started_at, run.provider = RunStatus.RUNNING, timezone.now(), ai_settings.provider
    run.save(update_fields=["status", "started_at", "provider"])
    state = None
    try:
        if user is None or not user.is_active or not user_has_permission(user, fix.product, Permissions.Product_Edit):
            raise agent.AgentFailed(_("The user who started this fix can no longer edit the asset."))
        if not asset_opted_in(fix.product, ai_settings):
            raise agent.AgentFailed(_("Sensei fixes are no longer turned on for this asset."))
        if fix.repository is None or fix.repository.product_id != fix.product_id:
            raise agent.AgentFailed(_("The repository is no longer linked to this asset."))
        client = scm.client_for(fix.repository)
        fix.base_sha = client.get_branch(fix.base_branch)
        fix.save(update_fields=["base_sha", "updated_at"])
        llm_client = llm.build_client(ai_settings)
        run.model = llm_client.model
        members = frozenset(get_authorized_findings(Permissions.Finding_View, user=user)
                            .filter(pro_remediation_membership__action=action, active=True)
                            .values_list("id", flat=True))
        state = agent.AgentState(user=user, action=action, client=client, base_sha=fix.base_sha, member_ids=members)
        agent.run_agent(state, llm_client, run)
    except llm.Refused as exc:
        status, reason = RunStatus.REFUSED, exc.message
    except (agent.AgentFailed, llm.LlmError, scm.ScmError) as exc:
        status, reason = RunStatus.FAILED, exc.message
    except SoftTimeLimitExceeded:
        status, reason = RunStatus.FAILED, _("Sensei ran out of time.")
    except Exception as exc:
        logger.warning("Sensei fix %s failed: %s", fix.pk, type(exc).__name__)
        status, reason = RunStatus.FAILED, llm.error_message(exc)
    else:
        status, reason = RunStatus.SUCCESS, _("Proposal ready for review.")
    if state is not None:
        run.transcript = state.transcript
        fix.tried_edits = state.tried_edits
    fix.model = run.model
    fix.run = run
    if status == RunStatus.SUCCESS:
        proposal = state.proposal
        fix.status = FixStatus.AWAITING_REVIEW
        fix.summary, fix.rationale = proposal["summary"], proposal["rationale"]
        fix.upgrade_risk, fix.test_plan = proposal["upgrade_risk"], proposal["test_plan"]
        fix.notes_for_reviewer, fix.files, fix.diff = (proposal["notes_for_reviewer"], proposal["files"],
                                                       proposal["diff"])
        fix.failure_reason = ""
    else:
        fix.status, fix.failure_reason = FixStatus.FAILED, reason
    fix.save()
    _finish_fix_run(fix, run, status, reason, user=user)
    return fix


def _pr_body(fix, reviewer) -> str:
    risk = fix.upgrade_risk or {}
    findings = (get_authorized_findings(Permissions.Finding_View, user=reviewer)
                .filter(pro_remediation_membership__action=fix.action, active=True).order_by("id")[:50])
    build_url = site_url_builder()
    lines = [f"## {_('Summary')}", fix.summary, "", f"## {_('Why This Change')}", fix.rationale, "",
             f"## {_('Upgrade Risk')}",
             (f"{_('Level')}: {risk.get('level', '')}; {_('Major version upgrade')}: "
              f"{_('Yes') if risk.get('major_version') else _('No')}"), str(risk.get("breaking_changes", "")), "",
             f"## {_('Test Plan')}", fix.test_plan, "", f"## {_('Notes for the Reviewer')}", fix.notes_for_reviewer,
             "", f"## {_('Open Findings')}"]
    lines += [f"- [{f.title}]({build_url(reverse('view_finding', args=[f.id]))})" for f in findings]
    lines += ["", _("Proposed by an AI model (%(model)s) and approved by %(reviewer)s in DefectDojo. Findings close "
                    "when the next scan no longer reports them.") % {"model": fix.model or "?",
                                                                      "reviewer": reviewer.username}]
    return "\n".join(lines)[:60000]


def open_pull_request(fix_id, user_id) -> FixCandidate | None:
    """
    Celery only, deterministic, no model: commit exactly the reviewed files on a new sensei/ branch and open a pull
    request (a merge request on GitLab). It never merges and never changes a finding.
    """
    fix = FixCandidate.objects.select_related("action", "product", "repository").filter(pk=fix_id).first()
    reviewer = Dojo_User.objects.filter(pk=user_id).first()
    if fix is None or fix.status != FixStatus.AWAITING_REVIEW or reviewer is None:
        return fix
    try:
        if not reviewer.is_active or not user_has_permission(reviewer, fix.product, Permissions.Product_Edit):
            raise SenseiError(_("The reviewer can no longer edit this asset."))
        if fix.repository is None:
            raise SenseiError(_("The repository is no longer linked to this asset."))
        base_branch = _default_base_branch(fix.repository)
        if fix.base_branch != base_branch:
            raise SenseiError(_("The repository's default branch changed since the proposal; run the fix again."))
        client = scm.client_for(fix.repository)
        head = client.get_branch(base_branch)
        for item in fix.files:
            content = client.read_file(item["path"], head)
            if hashlib.sha256(content).hexdigest() != item["before_sha256"]:
                raise SenseiError(_("The base branch changed since the proposal; run the fix again."))
        branch = f"{scm.BRANCH_PREFIX}fix-{fix.action_id}-{fix.id}"
        title = f"Sensei: {fix.action.title}"[:250]
        client.create_branch(branch, fix.base_sha)
        client.commit_files(branch, fix.base_sha, [{"path": f["path"], "content": f["after"]} for f in fix.files],
                            title)
        number, url = client.open_pull_request(title, _pr_body(fix, reviewer), branch, base_branch)
    except (SenseiError, scm.ScmError) as exc:
        _fail_fix(fix, exc.message)
        _event("fix.open_pr", exc.message, user=reviewer, product=fix.product, related_object=fix,
               status=Status.FAILED)
        return fix
    fix.status, fix.branch_name, fix.pr_number = FixStatus.PR_OPEN, branch, number
    fix.pr_url = url if url.startswith("https://") else ""
    fix.save(update_fields=["status", "branch_name", "pr_number", "pr_url", "updated_at"])
    if fix.pr_url:
        if not fix.action.ticket_url:
            set_ticket(fix.action, fix.pr_url, user=reviewer)
        else:
            add_comment(fix.action, f"Sensei opened {fix.pr_url}", user=reviewer)
    _event("fix.open_pr", _("Opened %(url)s") % {"url": fix.pr_url or f"#{number}"}, user=reviewer,
           product=fix.product, related_object=fix)
    return fix


SYNC_BATCH = 200
PR_STATES = {"merged": FixStatus.PR_MERGED, "closed": FixStatus.PR_CLOSED}


def sync_pull_requests() -> int:
    """Celery beat: move open Sensei pull requests to merged or closed. At most SYNC_BATCH per tick."""
    changed = 0
    fixes = (FixCandidate.objects.filter(status=FixStatus.PR_OPEN, pr_number__isnull=False)
             .select_related("repository").order_by("updated_at", "id")[:SYNC_BATCH])
    for fix in fixes:
        try:
            state = scm.client_for(fix.repository).get_pull_request(fix.pr_number) if fix.repository else "open"
        except scm.ScmError as exc:
            logger.info("Sensei PR sync for fix %s: %s", fix.pk, exc.message)
            FixCandidate.objects.filter(pk=fix.pk).update(updated_at=timezone.now())
            continue
        if state in PR_STATES:
            FixCandidate.objects.filter(pk=fix.pk, status=FixStatus.PR_OPEN).update(status=PR_STATES[state],
                                                                                   updated_at=timezone.now())
            changed += 1
        else:
            FixCandidate.objects.filter(pk=fix.pk).update(updated_at=timezone.now())
    return changed


RUN_RETENTION_DAYS = 180


def prune_runs() -> int:
    """Celery beat: clear the transcript of runs older than RUN_RETENTION_DAYS."""
    cutoff = timezone.now() - timedelta(days=RUN_RETENTION_DAYS)
    return SenseiRun.objects.filter(created_at__lt=cutoff).exclude(transcript=[]).update(transcript=[])
