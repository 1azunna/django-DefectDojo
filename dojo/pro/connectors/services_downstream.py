"""
Downstream ticketing: which mapping a finding goes to, and pushing it there (Celery tasks only).

``push`` is idempotent. The link row (``DownstreamTicket``) is claimed in a transaction that locks the finding (and
its group) before anything is sent, so a second worker updates the ticket instead of creating another. When a crash
lands between the vendor's create and the row's update, the retry lists the issues the token created since the
claim and adopts the one whose body carries this link's hidden marker. Every step (issue, project item, field
options, notes) is saved as soon as it succeeds, so a retry resumes where the last attempt stopped.

A finding in a finding group pushes its group's ticket, as OSS Jira does. Status follows OSS Jira's order:
false positive, then risk accepted, then mitigated or inactive (closed), else active.
"""
from __future__ import annotations

import hashlib
import logging
import re
import secrets
from datetime import datetime, timedelta

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.connectors.constants import (
    AUTO_CREATE_CONFIGS,
    AUTO_UPDATE_CONFIGS,
    SEVERITY_KEYS,
    STATUS_KEYS,
    VENDOR_CACHE_TTL,
    DownstreamErrorType,
    TicketState,
    TicketStatus,
)
from dojo.pro.connectors.downstream_registry import integrator_for, message_integrators, ticket_integrators
from dojo.pro.connectors.integrators.base import (
    RetryLater,
    StaleVendorIdsError,
    VendorError,
    connector_lock,
    redacted,
    reserve_create,
)
from dojo.pro.connectors.models import (
    DownstreamConnector,
    DownstreamError,
    DownstreamSettings,
    DownstreamTicket,
    IssueTrackerAssignment,
    IssueTrackerMapping,
)

logger = logging.getLogger(__name__)

DEFAULT_LABEL = "defectdojo"
ADOPT_WINDOW = timedelta(minutes=5)
# 32 random bytes (256 bits), URL-safe base64
MARKER_NONCE_BYTES = 32
# GitHub's issue state and state_reason for each finding status (owner decision D1.3)
STATE_FOR_STATUS = {
    TicketStatus.ACTIVE: (TicketState.OPEN, "reopened"),
    TicketStatus.CLOSED: (TicketState.CLOSED, "completed"),
    TicketStatus.FALSE_POSITIVE: (TicketState.CLOSED, "not_planned"),
    TicketStatus.RISK_ACCEPTED: (TicketState.CLOSED, "not_planned"),
}
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def downstream_enabled() -> bool:
    return DownstreamSettings.load().enabled


def ticket_connectors():
    """The enabled connectors that accept tickets (the Triage Engine's "Create a Downstream Ticket" connections)."""
    types = [spec.integration_type for spec in ticket_integrators()]
    return DownstreamConnector.objects.filter(enabled=True, integration_type__in=types).order_by("label", "id")


def message_connectors():
    """The enabled connectors that accept messages (the Triage Engine's "Publish to an SNS Topic" connections)."""
    types = [spec.integration_type for spec in message_integrators()]
    return DownstreamConnector.objects.filter(enabled=True, integration_type__in=types).order_by("label", "id")


# --------------------------------------------------------------------------------------------------
# What a finding maps to
# --------------------------------------------------------------------------------------------------

def group_of(finding):
    """The finding's group (lowest id), the target OSS Jira pushes for a grouped finding."""
    return finding.finding_group_set.order_by("id").first()


def assignment_for(finding, *, connector: DownstreamConnector | None = None) -> IssueTrackerAssignment | None:
    """The assignment that covers the finding: its engagement's wins over its asset's; disabled connectors never."""
    engagement = finding.test.engagement
    rows = (IssueTrackerAssignment.objects.select_related("mapping__connector")
            .filter(Q(engagement_id=engagement.id) | Q(product_id=engagement.product_id),
                    mapping__connector__enabled=True))
    if connector is not None:
        rows = rows.filter(mapping__connector=connector)
    assignments = list(rows.order_by("id"))
    return (next((a for a in assignments if a.engagement_id), None)
            or next((a for a in assignments if a.product_id), None))


def ticket_status(obj) -> str:
    findings = list(obj.findings.all()) if hasattr(obj, "findings") else [obj]
    if any(f.active and not (f.false_p or f.risk_accepted or f.is_mitigated) for f in findings):
        return TicketStatus.ACTIVE
    if findings and all(f.false_p for f in findings):
        return TicketStatus.FALSE_POSITIVE
    if findings and all(f.risk_accepted for f in findings):
        return TicketStatus.RISK_ACCEPTED
    return TicketStatus.CLOSED


def _severity(obj) -> str:
    findings = list(obj.findings.all()) if hasattr(obj, "findings") else [obj]
    return min((f.severity for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 5), default="Info")


def passes_creation_filter(finding, assignment: IssueTrackerAssignment) -> bool:
    """Minimum Severity and Active Findings Only filter automatic creation only (Pro's help text)."""
    if assignment.minimum_severity and SEVERITY_ORDER.get(finding.severity, 5) > SEVERITY_ORDER.get(
            assignment.minimum_severity, 5):
        return False
    return not (assignment.active_only and ticket_status(finding) != TicketStatus.ACTIVE)


# --------------------------------------------------------------------------------------------------
# Ticket content
# --------------------------------------------------------------------------------------------------

def _site_url(path: str) -> str:
    return settings.SITE_URL.rstrip("/") + path


def marker(ticket: DownstreamTicket) -> str:
    """
    The hidden marker of a ticket's issue: the claim's random nonce, stored before the issue is created. Nothing
    public (site, mapping or finding ids) goes into it, so nobody can plant an issue that a retry would adopt.
    """
    return f"<!-- defectdojo:{ticket.marker_nonce} -->"


def new_nonce() -> str:
    return secrets.token_urlsafe(MARKER_NONCE_BYTES)


def severity_label(severity: str) -> str:
    """The severity label (owner decision D1.7), as OSS's GitHub push names it."""
    return f"security / {severity}"


_BACKTICKS = re.compile(r"`+")
_ZWJ = "\u200d"
_TITLE_MENTION = re.compile(r"@(?=\w)")
_TITLE_ISSUE = re.compile(r"#(?=\d)")
_TITLE_GH = re.compile(r"\b(gh)-(?=\d)", re.IGNORECASE)


def title_text(text) -> str:
    """
    An issue title from finding text. GitHub titles are not Markdown but do render @mentions and issue references
    (#1, owner/repo#1, GH-1): a zero-width joiner after each @ and between # or GH and the number keeps the text as
    it reads while nothing notifies or links.
    """
    text = " ".join(str(text or "").split())
    text = _TITLE_MENTION.sub("@" + _ZWJ, text)
    text = _TITLE_ISSUE.sub("#" + _ZWJ, text)
    return _TITLE_GH.sub(lambda m: m.group(1) + _ZWJ + "-", text)


def _fence(text: str, minimum: int) -> str:
    return "`" * max(minimum, max((len(run) for run in _BACKTICKS.findall(text)), default=0) + 1)


def inline_text(text) -> str:
    """
    Finding text inline in an issue: one line in a code span whose backtick fence is longer than any run in the
    text, so GitHub renders it literally (no mention, issue reference, link, image, HTML or emphasis).
    """
    text = " ".join(str(text or "").split())
    if not text:
        return ""
    fence = _fence(text, 1)
    return f"{fence} {text} {fence}"


def block_text(text) -> list[str]:
    """Free finding text (description, notes, ...) in a fenced code block whose fence no line of it can close."""
    text = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    if not text.strip():
        return []
    fence = _fence(text, 3)
    return [f"{fence}text", text, fence]


def _section(title, text):
    block = block_text(text)
    return [f"### {title}", "", *block, ""] if block else []


def ticket_content(ticket: DownstreamTicket, finding, group=None) -> tuple[str, str, list[str]]:
    severity = _severity(group or finding)
    if group is not None:
        title = title_text(group.name)
        lines = [f"**{_('Severity')}:** {severity}", "", f"### {_('Findings')}", ""]
        lines.extend(f"- {inline_text(member.title)} ({member.severity}): "
                     f"[{_('View')}]({_site_url(reverse('view_finding', args=(member.id,)))})"
                     for member in group.findings.order_by("id"))
        lines += ["", f"[{_('View in DefectDojo')}]({_site_url(reverse('view_finding_group', args=(group.id,)))})"]
    else:
        title = title_text(finding.title)
        lines = [f"**{_('Severity')}:** {severity}", ""]
        if finding.cwe:
            lines += [f"**CWE:** CWE-{finding.cwe}", ""]
        vulnerability_ids = [str(v) for v in (finding.vulnerability_ids or []) if v]
        if vulnerability_ids:
            lines += [f"**{_('Vulnerability IDs')}:** {inline_text(', '.join(vulnerability_ids))}", ""]
        if finding.component_name:
            component = f"{finding.component_name} {finding.component_version or ''}".strip()
            lines += [f"**{_('Component')}:** {inline_text(component)}", ""]
        if finding.file_path:
            lines += [f"**{_('File Path')}:** {inline_text(finding.file_path)}", ""]
        lines += _section(_("Description"), finding.description)
        lines += _section(_("Mitigation"), finding.mitigation)
        lines += _section(_("Impact"), finding.impact)
        lines += _section(_("References"), finding.references)
        lines.append(f"[{_('View in DefectDojo')}]({_site_url(reverse('view_finding', args=(finding.id,)))})")
    lines += ["", marker(ticket)]
    return title, "\n".join(lines), [DEFAULT_LABEL, severity_label(severity)]


def _content_hash(title, body, labels) -> str:
    return hashlib.sha256("\x00".join([title, body, *labels]).encode()).hexdigest()


# --------------------------------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------------------------------

def record_error(mapping, exc, *, finding=None, group=None) -> DownstreamError:
    if isinstance(exc, (VendorError, RetryLater)):
        code, message = exc.code, exc.message
        error_type = getattr(exc, "error_type", DownstreamErrorType.VENDOR)
        original = getattr(exc, "original", "")
    else:
        code, message, error_type, original = "internal", _("The push failed."), DownstreamErrorType.INTERNAL, \
            type(exc).__name__
    return DownstreamError.objects.create(
        mapping=mapping, finding=finding, finding_group=group, error_type=error_type, code=code[:32],
        user_message=redacted(message), original_message=redacted(original))


# --------------------------------------------------------------------------------------------------
# Push
# --------------------------------------------------------------------------------------------------

def client_for(connector: DownstreamConnector, *, repository: str = "", session=None):
    """The connector's client; a GitHub App's installation token is limited to ``repository`` when given."""
    from dojo.pro.connectors.integrators.github import AppCredential  # noqa: PLC0415 -- requests, on use
    from dojo.utils import prepare_for_view  # noqa: PLC0415 -- lazy import, avoids circular dependency

    spec = integrator_for(connector)
    if spec is None:
        raise VendorError(code="unsupported", message=_("This connector type is not available in this edition."),
                          error_type=DownstreamErrorType.DOJO)
    if not connector.secret:
        raise VendorError(code="no_token", message=_("No token is stored for this connector."), error_type=DownstreamErrorType.DOJO)
    if spec.accepts_messages:
        return spec.client_class()((connector.vendor_details or {}).get("access_key_id", ""),
                                   prepare_for_view(connector.secret), session=session, location=connector.location)
    if connector.uses_app:
        app = AppCredential(app_id=connector.app_id, installation_id=connector.installation_id,
                            private_key=prepare_for_view(connector.secret))
        return spec.client_class()(location=connector.location, app=app, repository=repository, session=session)
    return spec.client_class()(location=connector.location, token=prepare_for_view(connector.secret),
                               session=session)


def resolved(mapping: IssueTrackerMapping, client, *, force=False) -> dict:
    cache = mapping.vendor_cache or {}
    fresh = bool(cache.get("resolved_at")) and timezone.now() - datetime.fromisoformat(cache["resolved_at"]) \
        < VENDOR_CACHE_TTL
    if cache and fresh and not force:
        return cache
    cache = client.resolve(mapping.identifiers or {}, mapping.severity_mapping or {}, mapping.status_mapping or {},
                           SEVERITY_KEYS, STATUS_KEYS)
    cache["resolved_at"] = timezone.now().isoformat()
    IssueTrackerMapping.objects.filter(pk=mapping.pk).update(vendor_cache=cache)
    mapping.vendor_cache = cache
    return cache


def _save(ticket, **fields):
    for name, value in fields.items():
        setattr(ticket, name, value)
    ticket.save(update_fields=list(fields))


def _claim(mapping, finding, group, *, allow_create):
    from dojo.models import Finding, Finding_Group  # noqa: PLC0415 -- lazy import, avoids circular dependency

    target = {"finding_group_id": group.id} if group else {"finding_id": finding.id}
    with transaction.atomic():
        Finding.objects.select_for_update().filter(id=finding.id).first()
        if group is not None:
            Finding_Group.objects.select_for_update().filter(id=group.id).first()
        ticket = DownstreamTicket.objects.filter(mapping=mapping, **target).first()
        if ticket is None:
            if not allow_create:
                return None, False
            return DownstreamTicket.objects.create(mapping=mapping, pending_since=timezone.now(),
                                                   marker_nonce=new_nonce(), **target), True
        if not ticket.external_id and not allow_create:
            return None, False
        if not ticket.external_id and not ticket.marker_nonce:
            ticket.marker_nonce = new_nonce()
            ticket.save(update_fields=["marker_nonce"])
        return ticket, False


def push(finding, mapping: IssueTrackerMapping, *, allow_create=True, allow_update=True, client=None) -> dict:
    """
    Create or update the ticket of ``finding`` (or its group) under ``mapping``. Returns {"operation", "ticket"}.

    Raises RetryLater (the caller retries) or VendorError (already recorded as a DownstreamError).
    """
    group = group_of(finding)
    try:
        with connector_lock(mapping.connector_id):
            client = client or client_for(mapping.connector,
                                          repository=str((mapping.identifiers or {}).get("repository_name") or ""))
            try:
                return _push(client, finding, group, mapping, allow_create=allow_create, allow_update=allow_update)
            except StaleVendorIdsError:
                # An option or field was recreated (new id), or the cache is stale: resolve again, once
                IssueTrackerMapping.objects.filter(pk=mapping.pk).update(vendor_cache={})
                mapping.vendor_cache = {}
                return _push(client, finding, group, mapping, allow_create=allow_create, allow_update=allow_update)
    except VendorError as exc:
        record_error(mapping, exc, finding=finding, group=group)
        raise


def _push(client, finding, group, mapping, *, allow_create, allow_update):
    cache = resolved(mapping, client)
    ticket, claimed = _claim(mapping, finding, group, allow_create=allow_create)
    if ticket is None:
        return {"operation": "skipped", "ticket": None}
    repo = cache["repository"]
    title, body, labels = ticket_content(ticket, finding, group)
    digest = _content_hash(title, body, labels)
    operation = "updated"
    if not ticket.external_id:
        issue = None
        if not claimed and ticket.pending_since:
            # Only the token's own issue, created after this claim, carrying this claim's nonce; never a guess
            matches = client.find_marked_issues(repo, marker(ticket), since=ticket.pending_since - ADOPT_WINDOW,
                                                creator=client.token_login(), created_after=ticket.pending_since)
            if len(matches) > 1:
                raise VendorError(code="adopt_ambiguous", message=_(
                    "Several issues carry this finding's marker, so none was linked. Link the right one by hand or "
                    "delete the others."), original=", ".join(f"#{m['number']}" for m in matches))
            issue = matches[0] if matches else None
        if issue is None:
            reserve_create(mapping.connector_id)
            issue = client.create_issue(repo, title=title, body=body, labels=labels)
            operation = "created"
        else:
            operation = "adopted"
        _save(ticket, external_id=issue["number"], external_node_id=issue["node_id"], url=issue["url"],
              state=issue["state"] or TicketState.OPEN, content_hash=digest if operation == "created" else "")
        allow_update = True  # a ticket this push created or adopted is brought fully up to date
    if not ticket.item_id:
        _save(ticket, item_id=client.add_item(cache["project_id"], ticket.external_node_id))
    if allow_update and ticket.content_hash != digest:
        client.update_issue(repo, ticket.external_id, title=title, body=body, labels=labels)
        _save(ticket, content_hash=digest)
    status = ticket_status(group or finding)
    if allow_update:
        state, reason = STATE_FOR_STATUS[status]
        if ticket.state != state:
            client.update_issue(repo, ticket.external_id, state=state, state_reason=reason)
            _save(ticket, state=state)
        fields = cache["fields"]
        severity_option = (mapping.severity_mapping or {}).get(_severity(group or finding).lower(), "")
        if ticket.last_severity_option != severity_option:
            client.set_option(cache["project_id"], ticket.item_id, fields["severity"]["id"],
                              fields["severity"]["options"][severity_option])
            _save(ticket, last_severity_option=severity_option)
        status_option = (mapping.status_mapping or {}).get(status, "")
        if ticket.last_status_option != status_option:
            client.set_option(cache["project_id"], ticket.item_id, fields["status"]["id"],
                              fields["status"]["options"][status_option])
            _save(ticket, last_status_option=status_option)
        if mapping.push_notes:
            _push_notes(client, repo, ticket, finding, group)
    if operation == "updated" and not allow_update:
        operation = "unchanged"
    _save(ticket, pending_since=None, last_pushed_at=timezone.now())
    return {"operation": operation, "ticket": ticket}


def _push_notes(client, repo, ticket, finding, group):
    from dojo.models import Notes  # noqa: PLC0415 -- lazy import, avoids circular dependency

    finding_ids = list(group.findings.values_list("id", flat=True)) if group else [finding.id]
    posted = set(ticket.posted_note_ids or [])
    notes = (Notes.objects.filter(finding__id__in=finding_ids, private=False).exclude(id__in=posted)
             .select_related("author").order_by("id").distinct())
    for note in notes:
        author = note.author.username if note.author else ""
        entry = "\n".join(block_text(note.entry))
        client.add_comment(repo, ticket.external_id, f"**{inline_text(author)}:**\n\n{entry}" if author else entry)
        posted.add(note.id)
        _save(ticket, posted_note_ids=sorted(posted))


# --------------------------------------------------------------------------------------------------
# Automatic and manual pushes
# --------------------------------------------------------------------------------------------------

def linked_ticket(finding, mapping) -> DownstreamTicket | None:
    group = group_of(finding)
    target = {"finding_group": group} if group else {"finding": finding}
    return DownstreamTicket.objects.filter(mapping=mapping, **target).exclude(external_id="").first()


def auto_push(finding, *, reason="change") -> str:
    """What the post-save receiver's task does for one finding: create, update or nothing (by the config)."""
    if not downstream_enabled():
        return "disabled"
    assignment = assignment_for(finding)
    if assignment is None:
        return "no_assignment"
    if linked_ticket(finding, assignment.mapping) is not None:
        if assignment.config not in AUTO_UPDATE_CONFIGS:
            return "not_configured"
        return push(finding, assignment.mapping, allow_create=False)["operation"]
    if reason == "note" or assignment.config not in AUTO_CREATE_CONFIGS:
        return "not_configured"
    if not passes_creation_filter(finding, assignment):
        return "filtered"
    return push(finding, assignment.mapping, allow_update=False)["operation"]


def covers_any(product_id, engagement_id) -> bool:
    return IssueTrackerAssignment.objects.filter(
        Q(engagement_id=engagement_id) | Q(product_id=product_id), mapping__connector__enabled=True).exists()


def request_push(user, findings) -> dict:
    """
    The manual "Push to Connector" for findings the user may edit: queue one task per finding with an assignment.

    Returns Pro's push result: {"reason": sent|partly_sent|disabled|no_assignment, "sent", "not_sent"}.
    PermissionError when the user cannot edit one of the findings.
    """
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- celery app import order
    from dojo.pro.connectors.tasks import push_downstream  # noqa: PLC0415 -- celery app import order

    findings = list(findings)
    for finding in findings:
        if not user_has_permission(user, finding, Permissions.Finding_Edit):
            raise PermissionError(finding.id)
    if not downstream_enabled():
        return {"reason": "disabled", "sent": 0, "not_sent": len(findings)}
    queued, missing = [], 0
    for finding in findings:
        assignment = assignment_for(finding)
        if assignment is None:
            missing += 1
            continue
        queued.append((finding.id, assignment.mapping_id))
    for finding_id, mapping_id in queued:
        transaction.on_commit(lambda f=finding_id, m=mapping_id: dojo_dispatch_task(
            push_downstream, f, mapping_id=m, manual=True, force_async=True))
    if not queued:
        reason = "no_assignment"
    elif missing:
        reason = "partly_sent"
    else:
        reason = "sent"
    return {"reason": reason, "sent": len(queued), "not_sent": missing}


# --------------------------------------------------------------------------------------------------
# Configuration (web requests: these never contact a vendor)
# --------------------------------------------------------------------------------------------------

def save_connector(spec, data: dict, *, user, connector: DownstreamConnector | None = None) -> DownstreamConnector:
    from dojo.utils import dojo_crypto_encrypt  # noqa: PLC0415 -- lazy import, avoids circular dependency

    connector = connector or DownstreamConnector(integration_type=spec.integration_type, created_by=user)
    location_changed = connector.pk is not None and connector.location != data["location"]
    credentials_changed = connector.pk is not None and (
        connector.auth_type, connector.app_id, connector.installation_id) != (
        data["auth_type"], data.get("app_id", ""), data.get("installation_id", ""))
    if "access_key_id" in data:  # Amazon SNS: the key's ID is an identifier, kept with the encrypted secret
        # Location is the region Test Connection checked: a new one makes the last result stale
        credentials_changed = credentials_changed or location_changed or (
            connector.pk is not None and (connector.vendor_details or {}).get("access_key_id") != data["access_key_id"])
        connector.vendor_details = {**(connector.vendor_details or {}), "access_key_id": data["access_key_id"]}
    connector.label = data["label"]
    connector.location = data["location"]
    connector.auth_type = data["auth_type"]
    connector.app_id = data.get("app_id", "")
    connector.installation_id = data.get("installation_id", "")
    # data["secret"]: a new token or App private key; blank keeps the stored one (the form allows that only for the
    # same kind of credential on the same Location)
    if data.get("secret"):
        connector.secret = dojo_crypto_encrypt(data["secret"])
    if data.get("secret") or credentials_changed:
        connector.vendor_details = {k: v for k, v in (connector.vendor_details or {}).items() if k != "last_test"}
    connector.save()
    if location_changed or credentials_changed or data.get("secret"):
        # Resolved ids belong to the old host or token
        IssueTrackerMapping.objects.filter(connector=connector).update(vendor_cache={})
    return connector


def save_mapping(connector, values: dict, *, mapping: IssueTrackerMapping | None = None) -> IssueTrackerMapping:
    mapping = mapping or IssueTrackerMapping(connector=connector)
    for name, value in values.items():
        setattr(mapping, name, value)
    mapping.vendor_cache = {}
    mapping.save()
    return mapping


def save_assignment(data: dict, *, assignment: IssueTrackerAssignment | None = None) -> IssueTrackerAssignment:
    assignment = assignment or IssueTrackerAssignment()
    for name in ("mapping", "config", "product", "engagement", "minimum_severity", "active_only"):
        setattr(assignment, name, data.get(name))
    assignment.minimum_severity = assignment.minimum_severity or ""
    assignment.save()
    return assignment


def set_enabled(*, enabled: bool, user) -> DownstreamSettings:
    settings_row = DownstreamSettings.objects.order_by("id").first() or DownstreamSettings()
    settings_row.enabled = enabled
    settings_row.updated_by = user
    settings_row.save()
    return settings_row
