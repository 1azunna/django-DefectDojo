"""
View As User (P4 4.5, R5b): a superuser browses as another user, read-only, for at most an hour, audited.

RBAC mode only (Q7: View As is part of the RBAC programme and stays unavailable meanwhile). With
``DD_PRO_RBAC_ENABLED`` unset the start view is a 404 and the middleware drops any leftover state and does nothing else.

How it works:
- State lives in the superuser's own session (``SESSION_KEY``: an id, the superuser, the target, the start time). The
  target's session, password, tokens and ``last_login`` are never read or written: nothing signs in as the target.
  Start and Stop give the session a new key (no session fixation). Logging out or the session expiring ends it.
- ``ViewAsMiddleware`` (one ``Pro:`` line in settings.dist.py, right after LoginSettingsMiddleware) re-checks the state
  on every request: RBAC on, the same active superuser, the target still an active, non-superuser, non-service account,
  and less than ``MAX_SECONDS`` since the start (server clock; the browser never supplies it). Otherwise View As ends
  and is audited. The middleware before it (sessions, authentication, MFA, LoginRequired, Login Settings) sees the
  real user, so the superuser's own MFA and password-reset state still gate every page. From here on ``request.user``
  (and with it crum's current user, DRF's SessionAuthentication, templates, the request caches and every OSS or RBAC
  permission check and list) is the target. ``request.pro_view_as`` keeps the real user.
- Read-only, three layers: every non-safe method is refused before the view runs (Stop and logout aside, which end
  View As and run as the real user); a safe request runs with a per-connection execute wrapper that refuses any
  data-changing SQL statement, so a GET handler with a side effect (a file access token, a get-or-create) is refused
  instead of writing; and Celery publishing from the request is refused (``app.send_task``), so no task is queued
  under the target's identity. Pages that read the user's own credentials (``CREDENTIAL_URLS``) are refused outright.
- Finding images: OSS ``pic_token`` (report pages) writes a FileAccessToken per image, and the image link deletes it.
  While viewing as someone the tag links the image through ``access_file`` instead, for an owner the target may view
  (that view checks the target's permission again when the image is fetched), and writes nothing; with no such owner
  the image has no link. The token link itself (``download_finding_pic``) stays refused.
- Audit: Diagnostics events (source System, operation ``view_as_*``) with ids only: start, stop (stopped, logged out,
  expired or ended), and each refused request (method, path, and the refused statement's verb and table).
"""
import logging
import re
import time
import uuid
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime

from crum import impersonate
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db import connections, transaction
from django.http import HttpResponseForbidden, HttpResponseRedirect, HttpResponseServerError, JsonResponse
from django.shortcuts import render
from django.urls import Resolver404, resolve, reverse
from django.utils.cache import add_never_cache_headers
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _

from dojo.pro.rbac import mode

logger = logging.getLogger(__name__)

SESSION_KEY = "pro_view_as"
MAX_SECONDS = 3600
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
BANNER_SOURCE = "pro_rbac_view_as"
OPERATION_START = "view_as_start"
OPERATION_STOP = "view_as_stop"
OPERATION_REFUSED = "view_as_refused"

STOPPED = "stopped"
LOGGED_OUT = "logged_out"
EXPIRED = "expired"
ENDED = "ended"  # the superuser or the target no longer qualifies, or RBAC mode is off

# Pages that show or manage the signed-in user's own credentials: never the target's, even to read.
CREDENTIAL_URLS = frozenset({
    "api_v2_key", "change_password", "pro_mfa_settings", "pro_mfa_settings_data", "pro_mfa_status", "pro_mfa_setup",
    "pro_mfa_verify", "pro_mfa_regenerate", "pro_mfa_disable", "pro_mcp_my_clients", "pro_mcp_oauth_authorize",
    "pro_calendar_feed_add", "pro_calendar_feed_rotate", "pro_calendar_feed_revoke",
})

READ_ONLY = _("View As is read-only: nothing was saved.")

# Statements that change data or schema.
_WRITE_VERBS = frozenset({
    "INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "CREATE", "ALTER", "DROP", "GRANT", "REVOKE", "COPY",
    "REFRESH", "CALL", "DO", "LOCK", "CLUSTER", "REINDEX", "VACUUM", "COMMENT", "IMPORT", "SECURITY",
})
# Statements that only read, or manage the transaction or the session. Any other leading word (WITH, EXPLAIN, none at
# all) is searched for a nested write, such as a data-modifying WITH.
_READ_VERBS = frozenset({
    "SELECT", "SHOW", "SET", "RESET", "BEGIN", "START", "COMMIT", "ROLLBACK", "END", "SAVEPOINT", "RELEASE", "VALUES",
    "TABLE", "FETCH", "CLOSE", "MOVE",
})
_COMMENT = re.compile(r"--[^\n]*|/\*.*?\*/", re.DOTALL)
# Whitespace, comments and opening parentheses before a statement's first word
_LEADING = re.compile(r"(?:\s+|\(|--[^\n]*(?:\n|\Z)|/\*.*?\*/)*", re.DOTALL)
_WORD = re.compile(r"[A-Za-z]+")
_NAME = r'("[^"]*"|[\w.$]+)'
_TARGET = re.compile(
    rf"\A(?:INSERT\s+INTO|UPDATE(?:\s+ONLY)?|DELETE\s+FROM(?:\s+ONLY)?|TRUNCATE(?:\s+TABLE)?(?:\s+ONLY)?"
    rf"|MERGE\s+INTO(?:\s+ONLY)?)\s+{_NAME}", re.IGNORECASE)
_NESTED_WRITE = re.compile(
    rf"\b(INSERT\s+INTO|DELETE\s+FROM(?:\s+ONLY)?|MERGE\s+INTO(?:\s+ONLY)?)\s+{_NAME}"
    rf"|\b(UPDATE)(?:\s+ONLY)?\s+{_NAME}(?:\s+(?:AS\s+)?\w+)?\s+SET\b", re.IGNORECASE)

_active = ContextVar("pro_view_as_active", default=None)
_audit_open = ContextVar("pro_view_as_audit_open", default=False)
_send_task_original = None
_pic_token_tag = None  # the OSS pic_token tag, restored by uninstall()


class ViewAsRefused(PermissionDenied):

    """A write attempted while viewing as another user. A PermissionDenied, so anything that escapes is a 403."""

    def __init__(self, statement=""):
        super().__init__(str(READ_ONLY))
        self.statement = statement


class Session:

    """One request's View As: the real user, the target and the session state; ``refused`` collects refused writes."""

    def __init__(self, real, target, state):
        self.real = real
        self.target = target
        self.state = state
        self.refused = []

    @property
    def ends_at(self):
        return datetime.fromtimestamp(self.state["started"] + MAX_SECONDS, tz=UTC)


# ---------- rules ----------

def _is_service_user(user):
    from dojo.pro.identity.service_users import is_service_user  # noqa: PLC0415 -- lazy import, app registry

    return is_service_user(user)


def actor_refusal(actor):
    """Why ``actor`` may not use View As at all, or None."""
    if not mode.enabled():
        return _("View As needs RBAC mode.")
    if actor is None or not actor.is_authenticated or not actor.is_active or not actor.is_superuser:
        return _("Only superusers can use View As.")
    return None


def target_refusal(actor, target):
    """Why ``actor`` may not view as ``target``, or None. The same rules hold on every request while it lasts."""
    if (reason := actor_refusal(actor)) is not None:
        return reason
    if target is None or target.pk == actor.pk:
        return _("Choose another user.")
    if target.is_superuser:
        return _("You cannot view as another superuser.")
    if not target.is_active:
        return _("You cannot view as a disabled user.")
    if _is_service_user(target):
        return _("You cannot view as a service user: it cannot sign in to the UI.")
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.rbac.queries import get_authorized_users  # noqa: PLC0415 -- lazy import, app registry

    if not get_authorized_users(Permissions.Product_View, user=actor).filter(pk=target.pk).exists():
        return _("Choose another user.")
    return None


def can_start(request, target):
    """True when the signed-in user may start View As as ``target`` from this session (the Access page button)."""
    return getattr(request, "pro_view_as", None) is None and target_refusal(request.user, target) is None


def _mfa_refusal(request):
    from dojo.pro.identity import mfa  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.identity.constants import OK  # noqa: PLC0415 -- lazy import, app registry

    # MFAMiddleware already keeps an unverified session on the challenge; this is the same rule, checked again here
    if mfa.session_state(request) != OK:
        return _("Complete multi-factor authentication first.")
    return None


# ---------- start and stop ----------

def start(request, target):
    """Start viewing as ``target``. Returns None, or why it was refused (nothing changes then)."""
    actor = request.user
    reason = target_refusal(actor, target) or _mfa_refusal(request)
    if reason is not None:
        return reason
    if request.session.get(SESSION_KEY):
        return _("Stop View As first.")
    request.session.cycle_key()
    state = {"id": uuid.uuid4().hex, "by": actor.pk, "target": target.pk, "started": int(time.time())}
    request.session[SESSION_KEY] = state
    _audit(request, OPERATION_START, state, actor.pk,
           f"View As started: user {actor.pk} as user {target.pk}", expires_at=state["started"] + MAX_SECONDS)
    return None


def stop(request, reason=STOPPED):
    """End View As in this session (audited). Returns the state that ended, or None when none was active."""
    state = request.session.pop(SESSION_KEY, None)
    if not isinstance(state, dict):
        return None
    request.session.cycle_key()
    actor = state.get("by")
    _audit(request, OPERATION_STOP, state, actor,
           f"View As ended ({reason}): user {actor} as user {state.get('target')}", reason=reason,
           seconds=max(0, int(time.time()) - int(state.get("started") or 0)))
    return state


def _audit(request, operation, state, actor_id, summary, **detail):
    from dojo.pro.diagnostics.constants import Source, Status  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.diagnostics.services import record_event, trigger_from_request  # noqa: PLC0415 -- app registry

    detail = {"target_id": state.get("target"), **detail}
    status = Status.SKIPPED if operation == OPERATION_REFUSED else Status.SUCCESS
    with audit_writes():
        record_event(source=Source.SYSTEM, operation=operation, status=status, summary=summary,
                     trigger=trigger_from_request(request), actor=actor_id, detail=detail,
                     correlation_id=str(state.get("id") or ""))


@contextmanager
def audit_writes():
    """The audit's own INSERT passes the write guard."""
    token = _audit_open.set(True)
    try:
        yield
    finally:
        _audit_open.reset(token)


# ---------- the write guard ----------

def write_statement(sql):
    """
    ``"VERB table"`` when ``sql`` changes data or schema, else None. Every statement of a batch is checked, after any
    leading whitespace, comments and parentheses. A statement led by anything but a known read (a WITH, an EXPLAIN, an
    unknown or missing word) is a write when it holds a nested INSERT, UPDATE, DELETE or MERGE. The text is read with
    comments removed and as sent, and a write in either reading counts (fail closed).
    """
    sql = str(sql)
    return _first_write(_COMMENT.sub(" ", sql)) or _first_write(sql)


def _unquoted(name):
    return name.strip(chr(34))


def _first_write(sql):
    for statement in sql.split(";"):
        body = statement[_LEADING.match(statement).end():]
        if not body:
            continue
        word = _WORD.match(body)
        verb = word.group(0).upper() if word else ""
        if verb in _WRITE_VERBS:
            target = _TARGET.match(body)
            return f"{verb} {_unquoted(target.group(1))}" if target else verb
        if verb not in _READ_VERBS and (nested := _NESTED_WRITE.search(body)):
            if nested.group(1):
                return f"{nested.group(1).split()[0].upper()} {_unquoted(nested.group(2))}"
            return f"UPDATE {_unquoted(nested.group(4))}"
    return None


def _refuse_writes(execute, sql, params, many, context):
    session = _active.get()
    if session is not None and not _audit_open.get():
        statement = write_statement(sql)
        if statement is not None:
            session.refused.append(statement)
            raise ViewAsRefused(statement)
    return execute(sql, params, many, context)


@contextmanager
def read_only(session):
    """Within: ``session`` is active, every data-changing statement and every Celery publish raises ViewAsRefused."""
    token = _active.set(session)
    try:
        with ExitStack() as stack:
            for connection in connections.all():
                stack.enter_context(connection.execute_wrapper(_refuse_writes))
            yield
    finally:
        _active.reset(token)


def _send_task(*args, **kwargs):
    session = _active.get()
    if session is not None:
        statement = f"TASK {args[0] if args else kwargs.get('name', '')}"
        session.refused.append(statement)
        raise ViewAsRefused(statement)
    return _send_task_original(*args, **kwargs)


def _guarded(content, request, session):
    """A streaming body runs after the middleware returns: it stays under the write guard while it is read."""
    try:
        with transaction.atomic(), read_only(session):
            yield from content
    except ViewAsRefused as refused:
        # The body is cut short where the write was refused; the headers are already sent
        _audit_refused(request, session, refused.statement)


def install():
    """
    Refuse Celery publishing while a request views as someone, link finding images without a token, and show the
    banner (RbacConfig.enable; tests).
    """
    global _send_task_original  # noqa: PLW0603 -- the one saved original, restored by uninstall()
    from dojo.celery import app  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.shell import banners  # noqa: PLC0415 -- lazy import, app registry

    if _send_task_original is None:
        _send_task_original = app.send_task
        app.send_task = _send_task
    _install_pic_token()
    banners.register(banner)


def uninstall():
    global _send_task_original  # noqa: PLW0603 -- see install()
    from dojo.celery import app  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.shell import banners  # noqa: PLC0415 -- lazy import, app registry

    if _send_task_original is not None:
        app.send_task = _send_task_original
        _send_task_original = None
    _uninstall_pic_token()
    banners.unregister(banner)


def is_installed():
    return _send_task_original is not None


# ---------- finding images ----------

def image_url(user, image):
    """
    A link to ``image`` that writes nothing: ``access_file`` through its first owner (finding, test, engagement) that
    ``user`` may view, or "" when there is none. ``access_file`` checks the permission again when the image is fetched,
    and serves the original size (every OSS ``pic_token`` caller asks for the original).
    """
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, app registry
    from dojo.pro.rbac.authorization import user_has_permission  # noqa: PLC0415 -- lazy import, app registry

    for obj_type, owners, permission in (("Finding", image.finding_set, Permissions.Finding_View),
                                         ("Test", image.test_set, Permissions.Test_View),
                                         ("Engagement", image.engagement_set, Permissions.Engagement_View)):
        for owner in owners.all():
            if user_has_permission(user, owner, permission):
                return reverse("access_file", args=(image.pk, owner.pk, obj_type))
    return ""


def _pic_token(context, image, size):
    """The ``pic_token`` tag: OSS's own (a FileAccessToken) unless the request views as someone."""
    from dojo.templatetags import display_tags  # noqa: PLC0415 -- lazy import, app registry

    session = _active.get()
    if session is None:
        return display_tags.pic_token(context, image, size)
    return image_url(session.target, image)


def _reset_templates():
    """Compiled templates hold the tag they were parsed with: drop them, so the next render parses again."""
    from django.template import engines  # noqa: PLC0415 -- lazy import, template engines

    for engine in engines.all():
        for loader in getattr(getattr(engine, "engine", None), "template_loaders", []):
            if hasattr(loader, "reset"):
                loader.reset()


def _install_pic_token():
    global _pic_token_tag  # noqa: PLW0603 -- the one saved original, restored by _uninstall_pic_token()
    from dojo.templatetags import display_tags  # noqa: PLC0415 -- lazy import, app registry

    if _pic_token_tag is None:
        _pic_token_tag = display_tags.register.tags["pic_token"]
        display_tags.register.simple_tag(_pic_token, takes_context=True, name="pic_token")
        _reset_templates()


def _uninstall_pic_token():
    global _pic_token_tag  # noqa: PLW0603 -- see _install_pic_token()
    from dojo.templatetags import display_tags  # noqa: PLC0415 -- lazy import, app registry

    if _pic_token_tag is not None:
        display_tags.register.tags["pic_token"] = _pic_token_tag
        _pic_token_tag = None
        _reset_templates()


# ---------- the request ----------

def _url_name(request):
    try:
        match = resolve(request.path_info, getattr(request, "urlconf", None))
    except Resolver404:
        return None
    return match.view_name


def _wants_json(request):
    return (request.path_info.lstrip("/").startswith(f"{settings.URL_PREFIX}api/v")  # as ReadOnlyModeMiddleware
            or request.content_type == "application/json"
            or request.headers.get("HX-Request") == "true"
            or request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or "application/json" in request.headers.get("Accept", ""))


def refusal_response(request, message=None):
    """The answer to a refused request: JSON 403 for API and script calls, else a 403 page with Stop."""
    message = str(message or READ_ONLY)
    if _wants_json(request):
        response = JsonResponse({"detail": message}, status=403)
    elif request.method not in SAFE_METHODS:
        messages.error(request, message, extra_tags="alert-danger")
        referer = request.headers.get("Referer", "")
        if not url_has_allowed_host_and_scheme(referer, allowed_hosts={request.get_host()},
                                               require_https=request.is_secure()):
            referer = reverse("home")
        response = HttpResponseRedirect(referer)
    else:
        response = render(request, "pro/rbac/view_as_refused.html", {"message": message}, status=403)
    add_never_cache_headers(response)
    return response


def _ended_reason(request, state):
    """Why the View As in ``state`` must end now, or None while it holds. Loads and returns the target too."""
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, app registry

    actor = request.user
    if not isinstance(state, dict) or not mode.enabled():
        return ENDED, None
    if not actor.is_authenticated or actor.pk != state.get("by"):
        return ENDED, None
    try:
        started = int(state.get("started"))
    except (TypeError, ValueError):
        return ENDED, None
    now = int(time.time())
    if now - started >= MAX_SECONDS or started > now + 60:
        return EXPIRED, None
    target = Dojo_User.objects.filter(pk=state.get("target")).first()
    if target_refusal(actor, target) is not None:
        return ENDED, None
    return None, target


def _ended_message(reason):
    if reason == EXPIRED:
        return _("View As ended: it lasts at most one hour.")
    return _("View As ended.")


class ViewAsMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        session = getattr(request, "session", None)
        state = session.get(SESSION_KEY) if session is not None else None
        if not state:
            return self.get_response(request)
        reason, target = _ended_reason(request, state)
        if reason is not None:
            stop(request, reason)
            if request.method not in SAFE_METHODS:
                # A form rendered as the target must not run as the superuser now that View As is over
                return refusal_response(request, _ended_message(reason) + " " + str(READ_ONLY))
            messages.warning(request, _ended_message(reason), extra_tags="alert-warning")
            return self.get_response(request)
        name = _url_name(request)
        if name == "logout":
            stop(request, LOGGED_OUT)
            return self.get_response(request)
        if name == "pro_view_as_stop" and request.method == "POST":
            return self.get_response(request)  # as the real user; the view is CSRF-protected
        view_as = Session(request.user, target, state)
        if request.method not in SAFE_METHODS:
            _audit_refused(request, view_as, "")
            return refusal_response(request)
        request.pro_view_as = view_as
        request.user = target
        request._cached_user = target
        # impersonate: a page rendered here (a refusal) reads the target through crum too, as the views do
        with read_only(view_as), impersonate(target):
            if name in CREDENTIAL_URLS:
                view_as.refused.append("credentials")
                response = refusal_response(request, _("View As does not show or change the user's own credentials."))
            else:
                # Its own transaction (a savepoint inside one): a refused statement marks it for rollback, and it is
                # rolled back here, so the refusal page below and the audit after it run on a clean connection
                try:
                    with transaction.atomic():
                        response = self.get_response(request)
                except Exception:
                    # A handler that turns the refusal into its own error (download_finding_pic: PermissionDenied)
                    # renders the error page in the broken transaction, and that page fails too
                    if not view_as.refused:
                        raise
                    response = HttpResponseServerError()
                if view_as.refused and (response.status_code >= 500 or response.status_code in {400, 403}):
                    response = refusal_response(request)
        if getattr(response, "streaming", False):
            response.streaming_content = _guarded(response.streaming_content, request, view_as)
        if view_as.refused:
            _audit_refused(request, view_as, view_as.refused[0])
        add_never_cache_headers(response)
        return response

    def process_exception(self, request, exception):
        if isinstance(exception, ViewAsRefused) and getattr(request, "pro_view_as", None) is not None:
            return HttpResponseForbidden()  # replaced by the refusal page once the transaction is rolled back
        return None


def _audit_refused(request, view_as, statement):
    _audit(request, OPERATION_REFUSED, view_as.state, view_as.real.pk,
           f"View As refused a write: user {view_as.real.pk} as user {view_as.target.pk}",
           method=request.method, path=request.path, statement=statement)


# ---------- the banner ----------

def banner(request):
    """While viewing as someone: who, read-only, and when it ends (``dojo.pro.shell.banners``; Stop is added by JS)."""
    view_as = getattr(request, "pro_view_as", None)
    if view_as is None:
        return None
    return {
        "source": BANNER_SOURCE,
        "style": "warning",
        "message": _("You are viewing as %(user)s. Read-only: changes are refused. "
                     "View As ends at %(time)s UTC at the latest.") % {
            "user": view_as.target.username, "time": view_as.ends_at.strftime("%H:%M")},
    }


def client_config(request):
    """The shell config's ``viewAs`` entry (shell.js adds the Stop button to the banner), or None."""
    view_as = getattr(request, "pro_view_as", None)
    if view_as is None:
        return None
    return {"stopUrl": reverse("pro_view_as_stop"), "label": _("Stop View As"), "user": view_as.target.username,
            "endsAt": view_as.ends_at.isoformat()}
