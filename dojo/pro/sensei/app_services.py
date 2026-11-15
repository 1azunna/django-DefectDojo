"""
Sensei GitHub App connections: registering the App (manifest flow or manual entry), its installations, onboarding
repositories through it and disconnecting it. No HTTP here except through ``github_app``, which Celery tasks, the two
GitHub callback views and the onboarding form (one access check per typed repository) call.

An installation's repositories are never listed (owner decision 2026-11-15). A repository is typed as owner/repo and
onboarded once GitHub mints a token for that one repository that can only read metadata; the poll, Refresh and the
setup callback re-check onboarded repositories the same way.

The manifest flow's ``state`` is ``secrets.token_urlsafe(32)``, kept in the user's session with the user's id, the
GitHub host, the organization and the time. The callback pops it before anything else (single use, whatever happens
next), compares it in constant time, and accepts it only from the same user within MANIFEST_TTL.
"""
from __future__ import annotations

import hmac
import logging
import secrets
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro import github_app as app_auth
from dojo.pro.diagnostics.constants import Status
from dojo.pro.sensei import github_app
from dojo.pro.sensei.constants import ConnectionKind, RepositoryStatus, ScmProvider
from dojo.pro.sensei.github_app import GitHubAppError
from dojo.pro.sensei.models import GitHubAppInstallation, GitHubAppRegistration, SenseiRepository
from dojo.pro.sensei.services import SenseiError, _dispatch_check, _event
from dojo.utils import dojo_crypto_encrypt

logger = logging.getLogger(__name__)

MANIFEST_SESSION_KEY = "pro_sensei_github_manifest"
MANIFEST_TTL = timedelta(hours=1)  # GitHub's code lasts an hour too
MAX_REGISTRATIONS = 10
# Repositories per onboarding form: each one is checked on GitHub while the user waits
MAX_ONBOARD = 10
# Access checks per poll (one token request each, against GitHub's 2,000 token requests per hour per App); a larger
# estate is spread over the following days
MAX_VERIFY_PER_RUN = 200
# A definite answer that the installation cannot reach the repository, established by GitHub: 404 (no installation),
# 422 (no access), or a repository of another account than the installation's known one
NO_ACCESS = frozenset({"installation_not_found", "permission_missing", "validation_failed", "not_found"})
# Local data that cannot be checked (a malformed stored name, an installation without its account login): nothing is
# requested and nothing changes
UNVERIFIABLE = frozenset({"unscoped", "account_unknown"})
ACCOUNT_UNKNOWN = github_app.ACCOUNT_UNKNOWN
# GitHub asks to slow down: the rest of the run waits for the next one
STOP_RUN = frozenset({"rate_limited", "forbidden"})
DISCONNECTED = "The GitHub App connection was disconnected."
REMOVED = "The GitHub App was removed from this account."
LOST_ACCESS = "The GitHub App can no longer push to this repository."


def _dispatch(task, *args):
    transaction.on_commit(lambda: dojo_dispatch_task(task, *args, force_async=True))


# ----------------------------------------------------------------------------------------------- manifest flow

def start_manifest(session, user, *, org: str, host_text: str) -> tuple[str, str]:
    """Validate the form, store a fresh state in the session and return (GitHub's form URL, the manifest JSON)."""
    import json  # noqa: PLC0415 -- only here

    org = (org or "").strip()
    if org and not github_app.valid_org(org):
        raise GitHubAppError(code="org_invalid", message=_("Enter the organization's login, as it appears in its GitHub URL."))
    host = github_app.parse_host(host_text)
    github_app.check_host(host)
    if GitHubAppRegistration.objects.count() >= MAX_REGISTRATIONS:
        raise GitHubAppError(code="too_many", message=_("This instance already has %(count)s App registrations.")
                             % {"count": MAX_REGISTRATIONS})
    state = secrets.token_urlsafe(32)
    session[MANIFEST_SESSION_KEY] = {"state": state, "user": user.id, "web": host.web_origin, "api": host.api_base,
                                     "org": org, "at": timezone.now().isoformat()}
    return github_app.manifest_post_url(host, org, state), json.dumps(github_app.build_manifest())


def take_manifest_state(session, user, state: str) -> github_app.Host:
    """Pop the session's state (single use) and return its host, or raise GitHubAppError("state_invalid")."""
    from datetime import datetime  # noqa: PLC0415 -- only here

    entry = session.pop(MANIFEST_SESSION_KEY, None)
    invalid = GitHubAppError(code="state_invalid", message=_("The request did not come from this session's App creation."))
    if not isinstance(entry, dict) or not isinstance(entry.get("state"), str) or not state:
        raise invalid
    if not hmac.compare_digest(entry["state"].encode(), str(state).encode()) or entry.get("user") != user.id:
        raise invalid
    try:
        created = datetime.fromisoformat(entry["at"])
    except (KeyError, TypeError, ValueError):
        raise invalid from None
    if timezone.now() - created > MANIFEST_TTL or created > timezone.now():
        raise GitHubAppError(code="state_expired", message=_("The App creation took longer than an hour. Start again."))
    return github_app.Host(entry["web"], entry["api"])


def _origin_of(url: str, web_origin: str) -> str:
    url = str(url or "")
    return url[:500] if url.startswith(web_origin.rstrip("/") + "/") else ""


def finish_manifest(session, user, *, code: str, state: str) -> GitHubAppRegistration:
    """The manifest callback: check the state, convert the code (GitHub, synchronously, D2.5), store the App."""
    host = take_manifest_state(session, user, state)
    data = github_app.convert_manifest(host, code)
    owner = data.get("owner") if isinstance(data.get("owner"), dict) else {}
    try:
        with transaction.atomic():
            registration = GitHubAppRegistration.objects.create(
                label=str(data.get("name") or "")[:255], slug=str(data.get("slug") or "")[:255],
                app_id=int(data["id"]), client_id=str(data.get("client_id") or "")[:64],
                html_url=_origin_of(data.get("html_url"), host.web_origin),
                owner_login=str(owner.get("login") or "")[:255], owner_type=str(owner.get("type") or "")[:32],
                private_key=dojo_crypto_encrypt(str(data["pem"])),
                client_secret=dojo_crypto_encrypt(str(data["client_secret"])) if data.get("client_secret") else "",
                webhook_secret=dojo_crypto_encrypt(str(data["webhook_secret"])) if data.get("webhook_secret") else "",
                web_base_url=host.web_origin, api_base_url=host.api_base,
                created_for_origin=github_app.site_origin(), requested_permissions=dict(github_app.SENSEI_PERMISSIONS),
                last_checked_at=timezone.now(), created_by=user)
    except IntegrityError:
        raise GitHubAppError(code="already_registered", message=_("This App is already registered on this instance.")) from None
    _event("github_app.create", _("Created the GitHub App %(name)s") % {"name": registration.name}, user=user, product=None,
           related_object=registration)
    return registration


def save_manual(user, *, app_id: int, private_key: str, client_id: str, client_secret: str, webhook_secret: str,
                host_text: str) -> GitHubAppRegistration:
    """Manual setup: the PEM must parse and the host must be https (checked by the form); verified by a task."""
    from dojo.pro.sensei import tasks  # noqa: PLC0415 -- tasks imports this module

    host = github_app.parse_host(host_text)
    github_app.check_host(host)
    if GitHubAppRegistration.objects.count() >= MAX_REGISTRATIONS:
        raise GitHubAppError(code="too_many", message=_("This instance already has %(count)s App registrations.")
                             % {"count": MAX_REGISTRATIONS})
    if GitHubAppRegistration.objects.filter(api_base_url=host.api_base, app_id=app_id).exists():
        raise GitHubAppError(code="already_registered", message=_("This App is already registered on this instance."))
    registration = GitHubAppRegistration.objects.create(
        app_id=app_id, client_id=client_id[:64], private_key=dojo_crypto_encrypt(private_key),
        client_secret=dojo_crypto_encrypt(client_secret) if client_secret else "",
        webhook_secret=dojo_crypto_encrypt(webhook_secret) if webhook_secret else "",
        web_base_url=host.web_origin, api_base_url=host.api_base,
        requested_permissions=dict(github_app.SENSEI_PERMISSIONS), created_by=user)
    _dispatch(tasks.verify_github_app, registration.id)
    _event("github_app.configure", _("Saved the GitHub App %(id)s") % {"id": app_id}, user=user, product=None,
           related_object=registration)
    return registration


def verify_registration(registration_id) -> GitHubAppRegistration | None:
    """Celery only: GET /app with the JWT; record the App's slug, page and owner, then look up its installations."""
    registration = GitHubAppRegistration.objects.filter(pk=registration_id).first()
    if registration is None:
        return None
    try:
        data = github_app.get_app(registration)
    except GitHubAppError as exc:
        registration.last_error = exc.message
    else:
        owner = data.get("owner") if isinstance(data.get("owner"), dict) else {}
        registration.slug = str(data.get("slug") or "")[:255]
        registration.label = registration.label or str(data.get("name") or "")[:255]
        registration.html_url = _origin_of(data.get("html_url"), registration.web_base_url)
        registration.owner_login = str(owner.get("login") or "")[:255]
        registration.owner_type = str(owner.get("type") or "")[:32]
        registration.client_id = registration.client_id or str(data.get("client_id") or "")[:64]
        registration.last_error = ""
    registration.last_checked_at = timezone.now()
    registration.save()
    if not registration.last_error:
        sync_installations(registration.id)
    return registration


# ----------------------------------------------------------------------------------------------- installations

def _parse_time(value):
    from django.utils.dateparse import parse_datetime  # noqa: PLC0415 -- only here

    return parse_datetime(value) if isinstance(value, str) else None


def upsert_installation(registration, data: dict) -> GitHubAppInstallation:
    account = data.get("account") if isinstance(data.get("account"), dict) else {}
    permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    installation, _created = GitHubAppInstallation.objects.update_or_create(
        registration=registration, installation_id=int(data["id"]), defaults={
            "account_login": str(account.get("login") or "")[:255], "account_type": str(account.get("type") or "")[:32],
            "repository_selection": str(data.get("repository_selection") or "")[:16],
            "granted_permissions": {str(k): str(v) for k, v in permissions.items()},
            "suspended_at": _parse_time(data.get("suspended_at")), "last_synced_at": timezone.now()})
    return installation


def _detach(installations, message: str) -> int:
    return SenseiRepository.objects.filter(installation__in=installations).update(
        installation=None, status=RepositoryStatus.NOT_CONFIGURED, last_error=message, updated_at=timezone.now())


def _lacks_push(installation) -> bool:
    return bool(app_auth.missing_permissions(installation.granted_permissions, {"contents": "write"}))


def _detach_without_push(installations) -> int:
    """Repositories of installations that no longer grant contents: write: nothing can push to them."""
    lacking = [installation for installation in installations if _lacks_push(installation)]
    return _detach(lacking, LOST_ACCESS) if lacking else 0


def sync_installations(registration_id) -> int | None:
    """
    Celery only (polling, D2.1; also verification and Refresh): upsert the App's installations, with the App's JWT.
    Only a complete listing forgets the ones it does not list (their repositories kept, Not Configured); a listing
    that stopped at its page cap removes nothing. An installation that no longer grants contents: write loses its
    repositories (kept, Not Configured). None when GitHub could not be asked (nothing is changed then).
    """
    registration = GitHubAppRegistration.objects.filter(pk=registration_id).first()
    if registration is None:
        return None
    try:
        rows = github_app.list_installations(registration)
    except GitHubAppError as exc:
        GitHubAppRegistration.objects.filter(pk=registration.pk).update(last_error=exc.message,
                                                                        last_checked_at=timezone.now())
        return None
    with transaction.atomic():
        installations = [upsert_installation(registration, row) for row in rows]
        seen = {installation.installation_id for installation in installations}
        _detach_without_push(installations)
        if rows.complete:
            gone = registration.installations.exclude(installation_id__in=seen)
            _detach(gone, REMOVED)
            gone.delete()
        GitHubAppRegistration.objects.filter(pk=registration.pk).update(last_error="", last_checked_at=timezone.now())
    return len(seen)


def finish_installation(user, raw_installation_id) -> GitHubAppInstallation:
    """
    The setup URL callback. GitHub's installation_id is never trusted: it is looked up with each registered App's
    JWT (GitHub, synchronously, D2.5) and accepted only when one of them owns it. The repositories onboarded through
    it are re-checked by a task.
    """
    try:
        installation_id = int(str(raw_installation_id or ""))
    except ValueError:
        raise GitHubAppError(code="unknown_installation", message=_("GitHub did not report a valid installation.")) from None
    if installation_id <= 0:
        raise GitHubAppError(code="unknown_installation", message=_("GitHub did not report a valid installation."))
    for registration in GitHubAppRegistration.objects.order_by("id")[:MAX_REGISTRATIONS]:
        try:
            data = github_app.get_installation(registration, installation_id)
        except GitHubAppError as exc:
            logger.info("Sensei GitHub App %s installation lookup: %s", registration.pk, exc.code)
            continue
        if data is None:
            continue
        with transaction.atomic():
            installation = upsert_installation(registration, data)
            _detach_without_push([installation])
            request_verify(installation)
        _event("github_app.install", _("Installed on %(account)s") % {"account": installation.account_login},
               user=user, product=None, related_object=registration)
        return installation
    raise GitHubAppError(code="unknown_installation", message=_("No App registered on this instance has this installation."))


def _lose(repo) -> None:
    SenseiRepository.objects.filter(pk=repo.pk, installation_id=repo.installation_id).update(
        installation=None, status=RepositoryStatus.NOT_CONFIGURED, last_error=LOST_ACCESS, updated_at=timezone.now())


def verify_repositories(*, registration_ids=None, installation_id=None, day=None) -> dict:
    """
    Celery only (the poll, Refresh, the setup callback's task): re-check repositories onboarded through the App, each
    with a token for that one repository that can only read metadata. A definite "no access" (404, 422, or a
    repository of another account) makes the repository Not Configured (kept, never deleted); local data that cannot
    be checked (a malformed name, an installation without its account login) changes nothing, is recorded as a
    failed Diagnostics event and counted as invalid; any other error (5xx, network, rate limit) changes nothing, and
    a rate limit ends the run. At most MAX_VERIFY_PER_RUN are checked per
    run, starting each day further along the list, so a larger estate is covered over the following days.
    """
    repos = SenseiRepository.objects.filter(connection_kind=ConnectionKind.GITHUB_APP, installation__isnull=False)
    if registration_ids is not None:
        repos = repos.filter(installation__registration_id__in=registration_ids)
    if installation_id is not None:
        repos = repos.filter(installation_id=installation_id)
    ids = list(repos.order_by("id").values_list("id", flat=True))
    summary = {"verified": 0, "lost": 0, "transient": 0, "deferred": 0, "invalid": 0}
    start = 0 if len(ids) <= MAX_VERIFY_PER_RUN else (
        (day or timezone.localdate()).toordinal() * MAX_VERIFY_PER_RUN) % len(ids)
    window = (ids[start:] + ids[:start])[:MAX_VERIFY_PER_RUN]
    summary["deferred"] = len(ids) - len(window)
    for index, repo_id in enumerate(window):
        repo = SenseiRepository.objects.select_related("installation__registration", "product").filter(
            pk=repo_id, connection_kind=ConnectionKind.GITHUB_APP, installation__isnull=False).first()
        if repo is None:
            continue
        try:
            github_app.verify_repository(repo.installation, repo.full_name)
        except GitHubAppError as exc:
            if exc.code in NO_ACCESS:
                _lose(repo)
                summary["lost"] += 1
                continue
            if exc.code in UNVERIFIABLE:
                _event("github_app.verify_repository", exc.message, user=None, product=repo.product,
                       related_object=repo, status=Status.FAILED)
                summary["invalid"] += 1
                continue
            logger.info("Sensei GitHub App repository %s access check: %s", repo.pk, exc.code)
            summary["transient"] += 1
            if exc.code in STOP_RUN:
                summary["deferred"] += len(window) - index - 1
                break
            continue
        summary["verified"] += 1
    return summary


def refresh_registration(registration_id) -> int | None:
    """Celery only (Refresh): the App's installations with its JWT, then its onboarded repositories re-checked."""
    count = sync_installations(registration_id)
    if count is not None:
        verify_repositories(registration_ids=[registration_id])
    return count


def poll_installations() -> dict:
    """
    Celery beat, daily (D2.1: no webhook): every registered App's installations (with the App's JWT), then the
    repositories onboarded through the Apps GitHub answered for, each re-checked alone (``verify_repositories``).
    No installation's repositories are listed, and no write-capable token is minted here.
    """
    summary = {"registrations": 0, "installations": 0, "failed": 0}
    synced = []
    for registration_id in GitHubAppRegistration.objects.order_by("id").values_list("id", flat=True)[:MAX_REGISTRATIONS]:
        summary["registrations"] += 1
        count = sync_installations(registration_id)
        if count is None:
            summary["failed"] += 1
            continue
        synced.append(registration_id)
        summary["installations"] += count
    summary.update(verify_repositories(registration_ids=synced))
    return summary


def request_verify(installation) -> None:
    from dojo.pro.sensei import tasks  # noqa: PLC0415 -- tasks imports this module

    _dispatch(tasks.refresh_github_app_repositories, installation.id)


def request_sync(registration) -> None:
    from dojo.pro.sensei import tasks  # noqa: PLC0415 -- tasks imports this module

    _dispatch(tasks.sync_github_app_installations, registration.id)


def request_remove_installation(installation, user) -> None:
    from dojo.pro.sensei import tasks  # noqa: PLC0415 -- tasks imports this module

    _dispatch(tasks.remove_github_app_installation, installation.id, user.id)


def remove_installation(installation_id, user_id) -> None:
    """Celery only: uninstall the App from the account on GitHub, then forget the installation here."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, avoids circular dependency

    installation = GitHubAppInstallation.objects.select_related("registration").filter(pk=installation_id).first()
    if installation is None:
        return
    user = Dojo_User.objects.filter(pk=user_id).first()
    try:
        github_app.delete_installation(installation)
    except GitHubAppError as exc:
        _event("github_app.remove_installation", exc.message, user=user, product=None, related_object=installation.registration,
               status=Status.FAILED)
        return
    with transaction.atomic():
        _detach([installation], REMOVED)
        installation.delete()
    _event("github_app.remove_installation", _("Removed from %(account)s") % {"account": installation.account_login},
           user=user, product=None, related_object=installation.registration)


def disconnect(registration, user) -> int:
    """
    Forget the App and its installations here (Pro: "clears the local config and recorded installations"). Its
    repositories stay, Not Configured (D2.6). Nothing is sent to GitHub: the App is deleted there by its owner.
    """
    with transaction.atomic():
        detached = _detach(registration.installations.all(), DISCONNECTED)
        name = registration.name
        registration.delete()
    _event("github_app.disconnect", _("Disconnected the GitHub App %(name)s") % {"name": name}, user=user, product=None)
    return detached


# ----------------------------------------------------------------------------------------------- status

def permissions_status(registration) -> dict:
    """Pro's app_permissions: each installation's missing permissions and where to approve them."""
    required = registration.requested_permissions or github_app.SENSEI_PERMISSIONS
    rows = []
    for installation in registration.installations.all():
        missing = github_app.app_auth.missing_permissions(installation.granted_permissions, required)
        rows.append({"installation": installation, "installation_id": installation.installation_id,
                     "up_to_date": not missing,
                     "missing": [{"permission": name, "required": level,
                                  "granted": (installation.granted_permissions or {}).get(name) or _("none")}
                                 for name, level in missing.items()],
                     "approve_url": github_app.installation_url(installation),
                     "settings_url": github_app.settings_url(registration)})
    return {"configured": True, "needs_update": any(not row["up_to_date"] for row in rows), "installations": rows}


def origin_mismatch(registration) -> bool:
    return bool(registration.created_for_origin) and registration.created_for_origin != github_app.site_origin()


# ----------------------------------------------------------------------------------------------- onboarding

def onboard(installation, product, full_names, *, user) -> list[dict]:
    """
    Onboard typed owner/repo names through the App onto ``product`` (names already validated by the form). Each
    repository must belong to the installation's account, checked before any request, and is saved only once GitHub
    mints a token for that one repository that can only read metadata (``verify_repository``); a refusal is that
    row's error and saves nothing for it. After an error that is not a refusal (5xx, network, rate limit) the
    remaining rows are not checked. A repository already linked with an access token on the same GitHub is switched to
    the App and its token is cleared (Pro: "the pasted token is removed and the connection is used from then on").
    One row per name: {"full_name", "repo" (saved, or None), "error"}.
    """
    if _lacks_push(installation):
        raise SenseiError(_("The GitHub App installation does not grant Contents (write), so Sensei cannot push to "
                            "its repositories. Approve the App's requested permissions on GitHub."))
    registration = installation.registration
    api_base = "" if registration.api_base_url == app_auth.endpoints("github.com")[1] else registration.api_base_url
    account = installation.account_login or ""
    rows, stopped = [], False
    for name in list(dict.fromkeys(full_names or []))[:MAX_ONBOARD]:
        row = {"full_name": name, "repo": None, "error": ""}
        rows.append(row)
        if not account:
            row["error"] = _(ACCOUNT_UNKNOWN)
            continue
        if name.partition("/")[0].casefold() != account.casefold():
            row["error"] = _("%(repo)s is not a repository of %(account)s, the account this installation is on.") % {
                "repo": name, "account": account}
            continue
        existing = SenseiRepository.objects.filter(product=product, provider=ScmProvider.GITHUB,
                                                   full_name__iexact=name).first()
        if existing is not None and (existing.api_base_url or "") != api_base:
            row["error"] = _("%(repo)s is already linked to this asset on another GitHub host.") % {"repo": name}
            continue
        if stopped:
            row["error"] = _("Not checked. Nothing was saved for it: submit it again.")
            continue
        try:
            github_app.verify_repository(installation, name)
        except GitHubAppError as exc:
            if exc.code in NO_ACCESS:
                row["error"] = _("The GitHub App installation cannot access %(repo)s, or it does not exist. Grant the "
                                 "installation access to it on GitHub.") % {"repo": name}
            else:
                row["error"], stopped = _("%(error)s Nothing was saved for it.") % {"error": exc.message}, True
            continue
        row["repo"] = _save_app_repository(installation, product, name, api_base, user=user)
    return rows


def _save_app_repository(installation, product, name, api_base, *, user) -> SenseiRepository:
    with transaction.atomic():
        repo = SenseiRepository.objects.select_for_update().filter(
            product=product, provider=ScmProvider.GITHUB, full_name__iexact=name).first()
        replaced = repo is not None and bool(repo.access_token)
        if repo is None:
            repo = SenseiRepository(product=product, provider=ScmProvider.GITHUB, full_name=name, created_by=user)
        repo.api_base_url = api_base
        repo.connection_kind, repo.installation = ConnectionKind.GITHUB_APP, installation
        repo.access_token = repo.token_base_url = repo.token_provider = ""
        repo.status, repo.last_error = RepositoryStatus.NOT_CONFIGURED, ""
        repo.save()
        _dispatch_check(repo)
        if replaced:
            _event("repo.token_replaced_by_app", _("%(repo)s now uses the GitHub App; its access token was "
                                                   "removed") % {"repo": repo.full_name}, user=user, product=product,
                   related_object=repo)
        else:
            _event("repo.link", _("Linked %(repo)s through the GitHub App") % {"repo": repo.full_name}, user=user,
                   product=product, related_object=repo)
    return repo
