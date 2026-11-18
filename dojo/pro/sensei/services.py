"""Sensei business logic. Each function that talks to a provider runs only inside a Celery task."""
import hashlib
import logging
from datetime import timedelta

import crum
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
from dojo.pro.archived import live, live_q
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
    ConnectionKind,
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
    if repo.uses_app and not token and (provider, full_name, api_base_url) != (repo.provider, repo.full_name,
                                                                             repo.api_base_url):
        # The installation's token is minted for this repository on this GitHub only
        raise SenseiError(_("This repository is connected through the GitHub App. Enter an access token to change "
                            "its provider, name or API Base URL."))
    if token:
        repo.access_token = dojo_crypto_encrypt(token)
        repo.token_base_url, repo.token_provider = api_base_url, provider
        repo.connection_kind, repo.installation = ConnectionKind.PAT, None
    repo.product, repo.provider, repo.full_name, repo.api_base_url = product, provider, full_name, api_base_url
    repo.status = RepositoryStatus.NOT_CONFIGURED
    repo.last_error = ""
    repo.save()
    if repo.has_credential:
        _dispatch_check(repo)
    _event("repo.configure", _("Configured %(repo)s") % {"repo": full_name}, user=user, product=product,
           related_object=repo)
    return repo


def replace_token(repo, token, *, user) -> SenseiRepository:
    """Save a token; a repository connected through a GitHub App goes back to the token (D2.7)."""
    repo.access_token = dojo_crypto_encrypt(token)
    repo.token_base_url, repo.token_provider = repo.api_base_url, repo.provider
    repo.connection_kind, repo.installation = ConnectionKind.PAT, None
    repo.status = RepositoryStatus.NOT_CONFIGURED
    repo.last_error = ""
    repo.save(update_fields=["access_token", "token_base_url", "token_provider", "connection_kind", "installation",
                             "status", "last_error", "updated_at"])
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
    if repository.status != RepositoryStatus.ACTIVE or not repository.has_credential:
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
        members = frozenset(live(get_authorized_findings(Permissions.Finding_View, user=user))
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
    findings = (live(get_authorized_findings(Permissions.Finding_View, user=reviewer))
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
             .select_related("repository__installation__registration").order_by("updated_at", "id")[:SYNC_BATCH])
    clients = {}  # one client per repository per tick: a GitHub App mints one token for it, not one per PR
    for fix in fixes:
        try:
            if fix.repository and fix.repository_id not in clients:
                clients[fix.repository_id] = scm.client_for(fix.repository)
            state = clients[fix.repository_id].get_pull_request(fix.pr_number) if fix.repository else "open"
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


# ---------------------------------------------------------------------------
# Threat Modeling: push to findings
# ---------------------------------------------------------------------------

def _threat_narrative(threat) -> str:
    from dojo.pro.sensei.threat_model import stride_label  # noqa: PLC0415 -- threat_model imports this module

    lines = [(f"- {threat['title']} ({stride_label(threat['stride'])}; {_('attacker')}: {threat['attacker']}, "
              f"{_('skill')}: {threat['skill']})")]
    for number, step in enumerate(threat.get("attack_path") or [], start=1):
        prerequisite = f" ({_('prerequisite')}: {step['prerequisite']})" if step.get("prerequisite") else ""
        lines.append(f"  {number}. {step['step']}{prerequisite}")
    return "\n".join(lines)


def _requirement_description(requirement, threats) -> str:
    parts = [requirement["statement"], "", f"{_('Mitigates')}:"]
    parts += [_threat_narrative(threats[threat_id]) for threat_id in requirement["mitigates"] if threat_id in threats]
    return "\n".join(parts)


def _requirement_cwe(requirement, threats) -> int:
    """The first mitigated threat's CWE (already limited to THREAT_CWES when assembled), or 0."""
    return next((threats[t]["cwe"] for t in requirement["mitigates"] if t in threats and threats[t]["cwe"]), 0)


def _threat_model_test(version, user):
    from dojo.models import Engagement, Test, Test_Type  # noqa: PLC0415 -- app registry
    from dojo.pro.sensei.constants import THREAT_MODEL_ENGAGEMENT, THREAT_MODEL_TEST_TYPE  # noqa: PLC0415

    if version.test_id and Test.objects.filter(pk=version.test_id).exists():
        return version.test
    product = version.threat_model.product
    today = timezone.localdate()
    engagement = Engagement.objects.filter(product=product, name=THREAT_MODEL_ENGAGEMENT).order_by("id").first()
    if engagement is None:
        engagement = Engagement.objects.create(product=product, name=THREAT_MODEL_ENGAGEMENT, target_start=today,
                                               target_end=today, status="In Progress",
                                               engagement_type="Interactive", lead=user)
    test_type, _created = Test_Type.objects.get_or_create(name=THREAT_MODEL_TEST_TYPE)
    now = timezone.now()
    test = Test.objects.create(engagement=engagement, test_type=test_type, scan_type=THREAT_MODEL_TEST_TYPE,
                               title=f"{version.threat_model.name} v{version.version}"[:255], target_start=now,
                               target_end=now, lead=user)
    version.test = test
    version.save(update_fields=["test", "updated_at"])
    return test


def push_threat_model(version, requirement_keys, user) -> dict:
    """
    Turn the selected requirements of a generated version into findings in the asset's "Sensei Threat Modeling"
    engagement (one test per version, one finding per requirement), then close, through close_finding, the earlier
    versions' findings whose requirement is no longer in this version. Touches no other finding.
    """
    from dojo.finding.helper import close_finding  # noqa: PLC0415 -- the OSS status helper
    from dojo.models import Finding  # noqa: PLC0415 -- app registry
    from dojo.pro.sensei.constants import THREAT_MODEL_TAG, ThreatModelStatus  # noqa: PLC0415
    from dojo.pro.sensei.models import ThreatModel, ThreatModelFinding, ThreatModelVersion  # noqa: PLC0415
    from dojo.pro.sensei.threat_model import stride_tag  # noqa: PLC0415 -- threat_model imports this module

    product = version.threat_model.product
    if not (user.is_active and user_has_permission(user, product, Permissions.Product_Edit)
            and user_has_permission(user, product, Permissions.Finding_Add)):
        raise SenseiError(_("You cannot add findings to this asset."))
    with transaction.atomic(), crum.impersonate(user):
        ThreatModel.objects.select_for_update().get(pk=version.threat_model_id)
        version = ThreatModelVersion.objects.select_related("threat_model__product", "test").get(pk=version.pk)
        if version.status != ThreatModelStatus.SUCCESS:
            raise SenseiError(_("Only a generated threat model can be pushed to findings."))
        requirements = {r["key"]: r for r in version.result.get("requirements", [])}
        selected = [key for key in dict.fromkeys(requirement_keys or []) if key in requirements]
        if not selected:
            raise SenseiError(_("Select the requirements to push."))
        threats = {t["id"]: t for t in version.result.get("threats", [])}
        test = _threat_model_test(version, user)
        tag = f"tm-v{version.version}"
        links = {link.requirement_key: link for link in ThreatModelFinding.objects
                 .filter(threat_model=version.threat_model, requirement_key__in=selected).select_related("finding")}
        created = updated = 0
        for key in selected:
            requirement = requirements[key]
            severity = requirement["priority"]
            fields = {"description": _requirement_description(requirement, threats),
                      "mitigation": requirement["verification"], "severity": severity,
                      "numerical_severity": Finding.get_numerical_severity(severity),
                      "cwe": _requirement_cwe(requirement, threats)}
            link = links.get(key)
            if link is not None:
                finding = link.finding
                for name, value in fields.items():
                    setattr(finding, name, value)
                finding.save(dedupe_option=False, rules_option=False, product_grading_option=False,
                             issue_updater_option=False, push_to_jira=False, user=user)
                updated += 1
            else:
                finding = Finding(test=test, title=requirement["statement"][:511], active=True, verified=False,
                                  reporter=user, date=timezone.localdate(), **fields)
                finding.save(dedupe_option=False, rules_option=False, product_grading_option=False,
                             issue_updater_option=False, push_to_jira=False, user=user)
                ThreatModelFinding.objects.create(threat_model=version.threat_model, requirement_key=key,
                                                  finding=finding)
                finding.tags.add(THREAT_MODEL_TAG)
                created += 1
            finding.tags.add(tag)
            for threat_id in requirement["mitigates"]:
                if threat_id in threats:
                    finding.tags.add(stride_tag(threats[threat_id]["stride"]))
        # Requirements dropped by this version: close the earlier versions' findings, through the OSS helper only
        earlier_tests = (ThreatModelVersion.objects.filter(threat_model=version.threat_model,
                                                           version__lt=version.version, test__isnull=False)
                         .values("test_id"))
        # An archived finding keeps its state (P3 3.7); the next push after the restore closes it if still dropped.
        stale = (ThreatModelFinding.objects.filter(live_q(Finding, "finding__"), threat_model=version.threat_model,
                                                   finding__active=True, finding__test_id__in=earlier_tests)
                 .exclude(requirement_key__in=list(requirements)).select_related("finding"))
        note = _("Requirement no longer in threat model version %(n)s.") % {"n": version.version}
        now = timezone.now()
        closed = 0
        for link in stale:
            close_finding(finding=link.finding, user=user, is_mitigated=True, mitigated=now, mitigated_by=user,
                          false_p=False, out_of_scope=False, duplicate=False, note_entry=note)
            closed += 1
        summary = _("Pushed %(name)s v%(n)s: %(created)s created, %(updated)s updated, %(closed)s closed.") % {
            "name": version.threat_model.name, "n": version.version, "created": created, "updated": updated,
            "closed": closed}
        _event("threat_model.push", summary, user=user, product=product, related_object=version,
               detail={"version_id": version.id, "created": created, "updated": updated, "closed": closed})
    return {"created": created, "updated": updated, "closed": closed}
