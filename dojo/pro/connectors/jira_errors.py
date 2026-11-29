"""
Jira push errors: OSS Jira push failures, kept where Pro shows them (connectors-import.md "Jira push errors").

Recording. ``dojo.jira.helper.log_jira_alert`` and ``log_jira_cannot_be_pushed_reason`` each carry one ``Pro:`` line
(owner decision 2026-11-29) that calls ``dojo.pro.hooks.jira_push_failed``; the connectors app registers
``record_push_failure`` there. One ``JiraPushError`` row is kept per target (finding, finding group or engagement),
Jira instance and project key, operation, error type and code: a repeat raises its attempt count and refreshes its
message and timestamp instead of adding a row, so an ineligible finding that is pushed on every save does not flood
the table. The message is stripped of credentials (the instance's password and its Basic header, header dumps, and
everything Diagnostics' ``redact_text`` masks) and bounded before it is stored.

Clearing. When the OSS helper saves a ``JIRA_Issue`` (it does so once Jira created or updated the issue),
``clear_for_issue`` deletes the rows of that issue's finding, finding group or engagement.

Reading. ``authorized_errors(user)`` holds the rows of the findings, finding groups and engagements the user may view,
plus the rows tied to no target (a failure of the project itself), which anyone who may open the page sees.
"""
from __future__ import annotations

import base64
import logging
import re

from django.db import transaction
from django.db.models import Count, F, Q
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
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


def sanitize(text, secrets=()) -> str:
    """The text without header dumps, the given secrets or anything credential-shaped; not yet truncated."""
    lines = [line for line in str(text or "")[:MAX_INPUT].splitlines() if not _HEADER_LINE.search(line)]
    clean = "\n".join(lines)
    for secret in secrets:
        if secret and len(secret) >= 4:
            clean = clean.replace(secret, REDACTED)
    clean, _ = redact_text(clean)
    return clean.strip()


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
    now = timezone.now()
    if JiraPushError.objects.filter(**key).update(attempts=F("attempts") + 1, timestamp=now, **values):
        return
    JiraPushError.objects.create(**key, **values, first_seen=now, timestamp=now)


def clear_for_issue(sender, instance, *, raw=False, **kwargs) -> None:
    """post_save of JIRA_Issue: the target's push went through, so its errors are cleared. Never raises."""
    if raw:
        return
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
        with transaction.atomic():
            JiraPushError.objects.filter(target).delete()
    except Exception:
        log_error(logger, "Pro could not clear the Jira push errors of JIRA_Issue %s", instance.pk)


def authorized_errors(user):
    """The rows ``user`` may see: their finding, finding group or engagement is viewable, or they have no target."""
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415 -- app registry
    from dojo.finding_group.queries import get_authorized_finding_groups  # noqa: PLC0415 -- app registry
    from dojo.pro.connectors.models import JiraPushError  # noqa: PLC0415 -- app registry
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- app registry

    findings = get_authorized_findings(Permissions.Finding_View, user=user).order_by().values("id")
    groups = get_authorized_finding_groups(Permissions.Finding_Group_View, user=user).order_by().values("id")
    products = get_authorized_products(Permissions.Product_View, user).order_by().values("id")
    no_finding = Q(finding__isnull=True)
    no_group = Q(finding_group__isnull=True)
    return JiraPushError.objects.filter(
        Q(finding__in=findings)
        | (no_finding & Q(finding_group__in=groups))
        | (no_finding & no_group & Q(engagement__product__in=products))
        | (no_finding & no_group & Q(engagement__isnull=True)))


def errors_for(instance, project_key: str, user):
    return authorized_errors(user).filter(jira_instance=instance, project_key=project_key)


def counts_by_project(user, instance_ids) -> dict[tuple[int, str], int]:
    """{(instance id, project key): the number of rows ``user`` may see}, in one query."""
    rows = (authorized_errors(user).filter(jira_instance_id__in=list(instance_ids)).order_by()
            .values("jira_instance_id", "project_key").annotate(n=Count("id")))
    return {(row["jira_instance_id"], row["project_key"]): row["n"] for row in rows}
