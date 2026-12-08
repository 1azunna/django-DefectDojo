"""
Jira push errors: OSS Jira push failures, kept where Pro shows them (connectors-import.md "Jira push errors").

Recording. ``dojo.jira.helper.log_jira_alert`` and ``log_jira_cannot_be_pushed_reason`` each carry one ``Pro:`` line
(owner decision 2026-11-29) that calls ``dojo.pro.hooks.jira_push_failed``; the connectors app registers
``record_push_failure`` there. One ``JiraPushError`` row is kept per target (finding, finding group or engagement),
Jira instance and project key, operation, error type and code (a database constraint, nulls equal): a repeat raises
its attempt count and refreshes its message and timestamp instead of adding a row, so an ineligible finding that is
pushed on every save does not flood the table, and two workers recording the same error at once end with one row.
A failure with no Jira instance or project key is not stored: no page could show it. The message is sanitized (see
``sanitize``) and bounded before it is stored.

Clearing. A ``JIRA_Issue`` save clears the rows of its finding, finding group or engagement only when it reflects a
successful outbound push: the OSS helper saves the issue after Jira created or updated it (and when a user links an
existing issue). Two saves are not that and clear nothing: saves made while handling the inbound Jira webhook (the
pghistory context source "jira_webhook", or its url, or the current request's path, is a ``web_hook`` /
``jira_web_hook`` route), and reassignments (``update_fields`` limited to finding, finding_group and engagement).
The ``jira_status_reconciliation`` management command saves issues outside any webhook context, so it clears them in
every mode, including ``import_status_from_jira`` (an inbound read).

Reading. ``authorized_errors(user)`` holds the rows of live findings (``Finding_View``), finding groups
(``Finding_Group_View``) and engagements (``Engagement_View``) the user may view, and the rows tied only to a Jira
project the user may see (``visible_projects``: its engagement with ``Engagement_View``, or, for a project with no
engagement, its asset with ``Product_View``); archived targets are hidden (``dojo.pro.archived``), and so are the rows
of a ``JIRA_Project`` stamped ``archived_at`` (owner decision 2026-12-08, as on Ticket Routing). A project row whose
``JIRA_Project`` was deleted is visible to superusers only. ``authorized_projects`` is the page's own gate: the errors
page answers 404 unless the viewer may see a live (not archived) ``JIRA_Project`` of that instance and key.
"""
from __future__ import annotations

import base64
import logging
import re
from urllib.parse import urlsplit

import crum
from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Count, F, Q
from django.urls import Resolver404, resolve
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import live, live_q
from dojo.pro.connectors.constants import (
    JIRA_ERROR_ORIGINAL_MESSAGE_MAX,
    JIRA_ERROR_USER_MESSAGE_MAX,
    DownstreamErrorType,
    JiraPushOperation,
)
from dojo.pro.diagnostics.services import REDACTED, redact_text
from dojo.pro.safe_logging import log_error

logger = logging.getLogger(__name__)

PUSH_FAILED = "push_failed"
CANNOT_BE_PUSHED = "cannot_be_pushed"
# The longest text that is sanitized at all: the OSS message can carry the whole issue payload
MAX_INPUT = 20_000
_HTTP_STATUS = re.compile(r"\bJiraError HTTP (\d{3})\b")
# The jira client's error text dumps request and response headers (Authorization, cookies): such lines are dropped
_HEADER_LINE = re.compile(r"(?i)\b(request|response)\s+headers\s*=")
_IN_GROUP = "finding already pushed as part of Finding Group"
# (message fragment, error type, code) for the OSS failures that carry no HTTP status
_KNOWN = (
    ("cannot be pushed to JIRA as there is no JIRA configuration", DownstreamErrorType.DOJO,
     "error_no_jira_configuration"),
    ("JIRA instance has been deleted or is not available", DownstreamErrorType.DOJO, "error_no_jira_instance"),
    ("JIRA connection could not be established", DownstreamErrorType.VENDOR, "error_connection"),
    ("jira instance could not be connected", DownstreamErrorType.VENDOR, "error_connection"),
    ("Failed to find a jira issue template", DownstreamErrorType.INTERNAL, "error_template"),
)
# A quoted value, double or single, with backslash escapes; one line at most. Each branch scans forward only, so the
# patterns below stay linear.
_QUOTED = r"\"(?:[^\"\\\r\n]|\\.)*\"|'(?:[^'\\\r\n]|\\.)*'"
# Header values, wherever they appear: a quoted value (a dict repr, a quoted proxy echo) up to its closing quote,
# otherwise (a raw header line such as "Authorization: Digest username="bot", nonce=...") the rest of the line
_HEADER_VALUE = re.compile(r"(?i)\b(proxy-authorization|authorization|set-cookie|cookie)([\"']?\s*[:=]\s*)"
                           r"(" + _QUOTED + r"|[^\r\n]*)")
# Session cookies (JSESSIONID, PHPSESSID, ASP.NET_SessionId, connect.sid, Atlassian's session and XSRF tokens), quoted
# or not, also outside a Cookie header
_SESSION_COOKIE = re.compile(r"(?i)\b(jsessionid|phpsessid|asp\.net_sessionid|connect\.sid|"
                             r"[a-z0-9_.\-]{0,40}session[a-z0-9_.\-]{0,40}|atlassian\.xsrf\.token)="
                             r"(" + _QUOTED + r"|[^;\s\"',&]+)")
# A credential-named key, quoted or not, then : or = and a quoted or bare value (JSON, Python reprs, query strings)
_CREDENTIAL_NAME_PATTERN = (r"[a-z0-9_.\-]{0,40}(?:password|passwd|passphrase|pwd|secret|token|api[_\-]?key|access[_\-]?key|"
               r"private[_\-]?key|session[_\-]?id|credentials?)[a-z0-9_.\-]{0,40}")
_KEY_VALUE = re.compile(r"(?i)([\"']?)\b(" + _CREDENTIAL_NAME_PATTERN + r")\1(\s*[:=]\s*)"
                        r"(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[^\s,;&}\])]+)")
# Any userinfo in a URL: user:password@ and a single token@
_USERINFO = re.compile(r"(?<=://)[^/\s@\"'<>]+(?=@)")  # never across quotes or angle brackets
# Webhook routes (dojo/jira/urls.py): a JIRA_Issue saved while handling one reflects Jira's change, not a push
WEBHOOK_URL_NAMES = frozenset({"web_hook", "web_hook_secret", "jira_web_hook", "jira_web_hook_secret"})
# The pghistory context source the OSS webhook view sets around its processing
WEBHOOK_SOURCE = "jira_webhook"
REASSIGNMENT_FIELDS = frozenset({"finding", "finding_group", "engagement"})


def sanitize(text, secrets=()) -> str:
    """
    The text without NUL characters, the jira client's header dumps, the given secrets and the values of
    ``settings.ADDITIONAL_HEADERS``, header values (Authorization, Proxy-Authorization, Cookie, Set-Cookie), session
    cookies, credential-named key/value pairs (quoted or not), URL userinfo, and whatever Diagnostics'
    ``redact_text`` masks; not yet truncated. Works without a Jira instance.
    """
    raw = str(text or "")[:MAX_INPUT].replace("\x00", "")
    clean = "\n".join(line for line in raw.splitlines() if not _HEADER_LINE.search(line))
    extra = tuple(str(value) for value in (getattr(settings, "ADDITIONAL_HEADERS", None) or {}).values())
    for secret in (*secrets, *extra):
        if secret and len(secret) >= 4:
            clean = clean.replace(secret, REDACTED)
    clean = _HEADER_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_redacted_like(m.group(3))}", clean)
    clean = _SESSION_COOKIE.sub(lambda m: f"{m.group(1)}={_redacted_like(m.group(2))}", clean)
    clean = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}{REDACTED}", clean)
    clean = _USERINFO.sub(REDACTED, clean)
    clean, _ = redact_text(clean)
    return clean.strip()


def _redacted_like(value: str) -> str:
    """[redacted], inside the same quotes when the value was quoted."""
    quote = value[:1] if value[:1] in {'"', "'"} and len(value) > 1 and value[-1:] == value[:1] else ""
    return f"{quote}{REDACTED}{quote}"


def _secrets(instance) -> tuple[str, ...]:
    if instance is None or not instance.password:
        return ()
    basic = base64.b64encode(f"{instance.username or ''}:{instance.password}".encode()).decode()
    return (instance.password, basic)


def _target(obj):
    """(finding, finding group, engagement) the failure belongs to; all None for a project or instance failure."""
    from dojo.models import Engagement, Finding, Finding_Group  # noqa: PLC0415 -- app registry

    if isinstance(obj, Finding):
        return obj, None, None
    if isinstance(obj, Finding_Group):
        return None, obj, None
    if isinstance(obj, Engagement):
        return None, None, obj
    return None, None, None


def _jira(obj):
    """(JIRA_Project or None, JIRA_Instance or None) the push went to."""
    from dojo.jira import helper as jira_helper  # noqa: PLC0415 -- the OSS helper imports this module's hook
    from dojo.jira.models import JIRA_Instance  # noqa: PLC0415 -- app registry

    if isinstance(obj, JIRA_Instance):
        return None, obj
    # jira_enabled=True: the OSS caller already decided Jira is on, and the cached System_Settings may lag behind
    project = jira_helper.get_jira_project(obj, jira_enabled=True)
    return project, (project.jira_instance if project is not None else None)


def _operation(obj, finding, group, engagement) -> str:
    from dojo.jira import helper as jira_helper  # noqa: PLC0415 -- the OSS helper imports this module's hook

    if engagement is not None:
        return JiraPushOperation.EPIC
    if finding is None and group is None:
        return JiraPushOperation.PUSH
    return JiraPushOperation.UPDATE if jira_helper.has_jira_issue(obj) else JiraPushOperation.CREATE


def _classify(text: str, kind: str, obj, finding, group) -> tuple[str, str]:
    """(error type, code): an HTTP status from Jira, an OSS eligibility code, or a known OSS failure."""
    from dojo.jira import helper as jira_helper  # noqa: PLC0415 -- the OSS helper imports this module's hook

    if kind == CANNOT_BE_PUSHED:
        if text.strip() == _IN_GROUP:
            return DownstreamErrorType.DOJO, "error_in_finding_group"
        code = ""
        if finding is not None or group is not None:
            code = jira_helper.can_be_pushed_to_jira(obj)[2] or ""
        return DownstreamErrorType.DOJO, code
    if match := _HTTP_STATUS.search(text):
        return DownstreamErrorType.VENDOR, match.group(1)
    for fragment, error_type, code in _KNOWN:
        if fragment in text:
            return error_type, code
    return DownstreamErrorType.EMPTY, ""


def record_push_failure(error, obj, *, kind: str) -> None:
    """
    Record one failed push (the hook handler; ``dojo.pro.hooks.jira_push_failed`` runs it in a savepoint and logs
    whatever it raises). A matching open row gets one more attempt; otherwise a row is added.
    """
    from dojo.pro.connectors.models import JiraPushError  # noqa: PLC0415 -- app registry

    text = str(error or "")
    finding, group, engagement = _target(obj)
    project, instance = _jira(obj)
    error_type, code = _classify(text, kind, obj, finding, group)
    original = sanitize(text, _secrets(instance))
    first_line = next((line.strip() for line in original.splitlines() if line.strip()), "")
    values = {
        "user_message": first_line[:JIRA_ERROR_USER_MESSAGE_MAX],
        "original_message": original[:JIRA_ERROR_ORIGINAL_MESSAGE_MAX],
        "jira_project": project,
    }
    key = {
        "finding": finding, "finding_group": group, "engagement": engagement, "jira_instance": instance,
        "project_key": (project.project_key or "")[:200] if project is not None else "",
        "operation": _operation(obj, finding, group, engagement), "error_type": error_type, "code": code[:64],
    }
    if instance is None or not key["project_key"]:
        return  # no page could show it: the errors page is per Jira instance and project key
    now = timezone.now()
    if JiraPushError.objects.filter(**key).update(attempts=F("attempts") + 1, timestamp=now, **values):
        return
    try:
        with transaction.atomic():
            JiraPushError.objects.create(**key, **values, first_seen=now, timestamp=now)
    except IntegrityError:
        # Another worker inserted the same error since the update above (pro_conn_jira_err_unique)
        JiraPushError.objects.filter(**key).update(attempts=F("attempts") + 1, timestamp=now, **values)


def _from_jira_webhook() -> bool:
    """
    Whether the current save happens while handling the inbound Jira webhook: the pghistory context's source is
    "jira_webhook" (dojo/jira/views.py sets it), else its url resolves to a webhook route, else (no url, or a url that
    does not resolve, as under a sub-path mount or FORCE_SCRIPT_NAME) the current request's path_info does.
    """
    metadata = {}
    try:
        from pghistory import runtime  # noqa: PLC0415 -- the context of the request or task being run

        context = getattr(runtime._tracker, "value", None)  # pghistory has no public getter
        metadata = dict(getattr(context, "metadata", None) or {})
    except Exception:  # a pghistory change must not break the save
        metadata = {}
    if metadata.get("source") == WEBHOOK_SOURCE:
        return True
    for url in (str(metadata.get("url") or ""), getattr(crum.get_current_request(), "path_info", "") or ""):
        if not url:
            continue
        try:
            return resolve(urlsplit(url).path).url_name in WEBHOOK_URL_NAMES
        except Resolver404:
            continue
    return False


def clear_for_issue(sender, instance, *, raw=False, update_fields=None, **kwargs) -> None:
    """
    post_save of JIRA_Issue: clears the target's errors when the save reflects a successful outbound push (see the
    module docstring: inbound webhook saves and reassignments clear nothing). Never raises.
    """
    if raw:
        return
    if update_fields is not None and set(update_fields) <= REASSIGNMENT_FIELDS:
        return  # reassign_jira_issue_to_finding: the issue moved, nothing was pushed
    target = Q()
    if instance.finding_id:
        target |= Q(finding_id=instance.finding_id)
    if instance.finding_group_id:
        target |= Q(finding_group_id=instance.finding_group_id)
    if instance.engagement_id:
        target |= Q(engagement_id=instance.engagement_id)
    if not target:
        return
    from dojo.pro.connectors.models import JiraPushError  # noqa: PLC0415 -- app registry

    try:
        if _from_jira_webhook():
            return  # Jira told us about its issue; whether our pushes work is unknown
        with transaction.atomic():
            JiraPushError.objects.filter(target).delete()
    except Exception:
        log_error(logger, "Pro could not clear the Jira push errors of JIRA_Issue %s", instance.pk)


def _visible(user):
    """(finding ids, finding group ids, viewable asset ids, engagement ids) ``user`` may see, all live."""
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415 -- app registry
    from dojo.finding_group.queries import get_authorized_finding_groups  # noqa: PLC0415 -- app registry
    from dojo.models import Engagement, Test  # noqa: PLC0415 -- app registry
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- app registry

    findings = live(get_authorized_findings(Permissions.Finding_View, user=user)).order_by().values("id")
    groups = (get_authorized_finding_groups(Permissions.Finding_Group_View, user=user)
              .filter(live_q(Test, "test__")).order_by().values("id"))
    products = live(get_authorized_products(Permissions.Product_View, user)).order_by().values("id")
    # Engagement_View, not Product_View: an RBAC role can grant one without the other
    engagement_products = live(get_authorized_products(Permissions.Engagement_View, user)).order_by().values("id")
    engagements = live(Engagement.objects.filter(product__in=engagement_products)).order_by().values("id")
    return findings, groups, products, engagements


def authorized_errors(user):
    """The rows ``user`` may see (see the module docstring)."""
    from dojo.pro.connectors.models import JiraPushError  # noqa: PLC0415 -- app registry

    findings, groups, products, engagements = _visible(user)
    no_finding, no_group, no_engagement = (Q(finding__isnull=True), Q(finding_group__isnull=True),
                                           Q(engagement__isnull=True))
    project_only = no_finding & no_group & no_engagement
    condition = (Q(finding__in=findings)
                 | (no_finding & Q(finding_group__in=groups))
                 | (no_finding & no_group & Q(engagement__in=engagements))
                 # The scope of visible_projects: a project stored with both belongs to its engagement
                 | (project_only & (Q(jira_project__engagement__isnull=True, jira_project__product__in=products)
                                    | Q(jira_project__engagement__in=engagements))))
    if getattr(user, "is_superuser", False):
        condition |= project_only & Q(jira_project__isnull=True)
    # An archived Jira project hides its errors (a deleted one, jira_project NULL, is decided above)
    return JiraPushError.objects.filter(condition).filter(
        Q(jira_project__isnull=True) | Q(jira_project__archived_at__isnull=True))


def visible_projects(user):
    """
    The ``JIRA_Project`` rows whose live asset (``Product_View``) or live engagement (``Engagement_View``) ``user``
    may see: the scope of the errors page gate and of Ticket Routing (``jira_routing``).
    """
    from dojo.jira.models import JIRA_Project  # noqa: PLC0415 -- app registry

    _findings, _groups, products, engagements = _visible(user)
    # A row OSS stored with both an asset and an engagement belongs to the engagement: Engagement_View decides it
    return JIRA_Project.objects.filter(Q(engagement__isnull=True, product__in=products)
                                       | Q(engagement__in=engagements))


def authorized_projects(user, instance, project_key: str):
    """
    The ``JIRA_Project`` rows of ``instance`` and ``project_key`` whose live asset or engagement ``user`` sees, not
    stamped archived: an archived project's errors page is the same 404 as an unknown key's.
    """
    return visible_projects(user).filter(jira_instance=instance, project_key=project_key, archived_at__isnull=True)


def errors_for(instance, project_key: str, user):
    return authorized_errors(user).filter(jira_instance=instance, project_key=project_key)


def counts_by_project(user, instance_ids) -> dict[tuple[int, str], int]:
    """{(instance id, project key): the number of rows ``user`` may see}, in one query."""
    rows = (authorized_errors(user).filter(jira_instance_id__in=list(instance_ids)).order_by()
            .values("jira_instance_id", "project_key").annotate(n=Count("id")))
    return {(row["jira_instance_id"], row["project_key"]): row["n"] for row in rows}
