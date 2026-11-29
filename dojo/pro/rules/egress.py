"""
Egress: In-App Alert, Email, Webhook, Slack, Microsoft Teams, Jira, downstream ticket, Amazon SNS and report deliveries.

Every outbound side effect is written to the RuleDelivery ledger first. In simulate mode the row is
``simulated`` and nothing is ever sent; in live mode it is ``pending`` and ``tasks.dispatch_delivery``
sends it after the run commits. Sending goes through the OSS notification machinery:

* alerts: ``AlertNotificationManger`` (one Alerts row per recipient);
* email: the OSS mail template (``notifications/mail/other.tpl``) rendered by ``EmailNotificationManger`` and
  sent with the instance's mail settings;
* webhooks: an OSS ``Notification_Webhooks`` endpoint (its URL and auth header) or a URL, posted only through
  ``dojo.utils_ssrf.make_ssrf_safe_session`` with the instance's webhook timeout, signed with HMAC-SHA256
  when the node has a signing secret.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from datetime import timedelta
from urllib.parse import urlparse

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.core.mail import EmailMessage
from django.db import transaction
from django.db.models import Prefetch, prefetch_related_objects
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo import __version__ as dd_version
from dojo.jira import services as jira_services
from dojo.models import Dojo_User, Finding_Group, System_Settings
from dojo.notifications.helper import AlertNotificationManger, EmailNotificationManger
from dojo.notifications.models import Notification_Webhooks
from dojo.pro.archived import is_live
from dojo.pro.rules import conditions, recipients
from dojo.pro.rules.conditions import render_template, token_values
from dojo.pro.rules.constants import (
    CHANNEL_FOR_NODE,
    MAX_DIGEST_ITEMS,
    MAX_ITEM_DELIVERIES,
    MAX_PAYLOAD_ITEMS,
    MAX_REPORTS_PER_NODE,
    REPORT_NODE,
    Channel,
    DeliveryStatus,
    Fidelity,
    Mode,
)
from dojo.pro.rules.models import RuleDelivery, RuleSecret
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from dojo.utils_ssrf import SSRFError, make_ssrf_safe_session, validate_url_for_ssrf

logger = logging.getLogger(__name__)
EVENT_NAME = "rules_engine"


class PermanentError(Exception):

    """
    The delivery can never succeed as configured. ``skip`` marks reasons that are about this instance's
    setup (a channel switched off, nobody to send to): the row becomes Skipped. Otherwise (a blocked
    destination, a 4xx answer) it becomes Dead without further retries.
    """

    def __init__(self, message, *, skip=False):
        super().__init__(message)
        self.skip = skip


def finding_entry(finding):
    product = finding.test.engagement.product
    return {
        "id": finding.id, "title": finding.title, "severity": finding.severity,
        "url": settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(finding.id,)),
        "asset": product.name, "asset_id": product.id, "vulnerability_ids": list(finding.vulnerability_ids),
    }


def _escape_slack(text: str) -> str:
    if not text:
        return ""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


_TEAMS_MARKUP = re.compile(r"([\\\[\]()<*_])")
_TEAMS_LEADING_MARKER = re.compile(r"^(\s*)(?:([-+#>])|(\d+)\.)")
# A zero-width space (U+200B) after "scheme:" and after a dot that precedes a letter: an autolinker then
# finds no "scheme://", "www." host, domain or e-mail address, while the text reads the same.
_TEAMS_AUTOLINK = re.compile(r"(?<=:)(?=//)|(?<=\.)(?=[^\W\d_])")
_ZERO_WIDTH_SPACE = "\u200b"


def _escape_teams(text) -> str:
    """
    Neutralise Teams Markdown (links, autolinks, bold, italic, lists, headings, quotes) in a TextBlock or Fact.

    One pass over backslash, [ ] ( ) < * and _ so an escaped backslash can never re-arm a bracket; backslash escapes
    cannot stop an autolinker, so bare URLs, hosts and e-mail addresses are broken with a zero-width space; a
    leading "-", "+", "#", ">" or "<digits>." is escaped so the line is not a list, heading or quote.
    """
    if not text:
        return ""
    escaped = _TEAMS_MARKUP.sub(r"\\\1", str(text).replace("\r", " ").replace("\n", " "))
    escaped = _TEAMS_AUTOLINK.sub(_ZERO_WIDTH_SPACE, escaped)
    return _TEAMS_LEADING_MARKER.sub(_escape_teams_list_marker, escaped, count=1)


def _escape_teams_list_marker(match) -> str:
    indent, sign, digits = match.groups()
    return f"{indent}\\{sign}" if sign else f"{indent}{digits}\\."


def _slack_payload(lines, facts, ctx, *, channel=""):
    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"Triage Engine: {ctx['rule_name']}"[:150]},
        },
    ]
    for item in lines:
        if isinstance(item, (list, tuple)):
            line, url = item[0], item[1]
        elif isinstance(item, dict):
            line, url = item.get("line") or item.get("text", ""), item.get("url")
        else:
            line, url = str(item), None
        escaped_line = _escape_slack(line)
        text = f"<{url}|{escaped_line}>" if url else escaped_line
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": text},
        })

    total_count = ctx.get("count", len(lines))
    more = total_count - len(lines)
    if more > 0:
        blocks.append({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": f"_... and {more} more finding(s)_"}],
        })

    if facts:
        fact_fields = []
        for f in facts:
            if isinstance(f, (list, tuple)):
                label, val = f[0], f[1]
            elif isinstance(f, dict):
                label, val = f.get("label"), f.get("value")
            else:
                label = conditions.TEMPLATE_TOKENS.get(f, str(f))
                val = ctx.get(f, "")
            if val:
                fact_fields.append({"type": "mrkdwn", "text": f"*{label}*:\n{_escape_slack(val)}"})
        if fact_fields:
            blocks.append({"type": "section", "fields": fact_fields[:10]})

    fallback_text = f"{ctx['rule_name']}: {total_count} finding(s)"
    payload = {
        "text": fallback_text,
        "blocks": blocks,
    }
    if channel:
        payload["channel"] = channel
    return payload


def _teams_payload(lines, facts, ctx, *, run=None):
    body = [
        {
            "type": "TextBlock",
            "size": "Medium",
            "weight": "Bolder",
            "text": f"Triage Engine: {_escape_teams(ctx['rule_name'])}",
            "wrap": True,
        },
    ]
    for item in lines:
        if isinstance(item, (list, tuple)):
            line, url = item[0], item[1]
        elif isinstance(item, dict):
            line, url = item.get("line") or item.get("text", ""), item.get("url")
        else:
            line, url = str(item), None
        # The finding URL is SITE_URL + reverse(): it stays the only live link.
        text = f"[{_escape_teams(line)}]({url})" if url else _escape_teams(line)
        body.append({
            "type": "TextBlock",
            "text": text,
            "wrap": True,
        })

    total_count = ctx.get("count", len(lines))
    more = total_count - len(lines)
    if more > 0:
        body.append({
            "type": "TextBlock",
            "text": f"_... and {more} more finding(s)_",
            "isSubtle": True,
            "wrap": True,
        })

    if facts:
        fact_items = []
        for f in facts:
            if isinstance(f, (list, tuple)):
                label, val = f[0], f[1]
            elif isinstance(f, dict):
                label, val = f.get("label"), f.get("value")
            else:
                label = conditions.TEMPLATE_TOKENS.get(f, str(f))
                val = ctx.get(f, "")
            if val:
                fact_items.append({"title": _escape_teams(label), "value": _escape_teams(val)})
        if fact_items:
            body.append({
                "type": "FactSet",
                "facts": fact_items,
            })

    run_url = _runs_url(run)
    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    if run_url:
        card["actions"] = [
            {"type": "Action.OpenUrl", "title": "View in DefectDojo", "url": run_url},
        ]
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": card,
            },
        ],
    }


def jira_lookups(findings):
    """
    Load the Jira issue of each finding and of its group in bulk, and return get_project memoized per engagement.

    Sets each finding's ``finding_group`` (``finding_group_set.all().first()``, so the lowest id) from the prefetch,
    so the ticket.jira node's has_issue / get_project calls stay at a fixed number of queries per call. The
    engagement's and the asset's Jira projects (what get_project reads) are prefetched too, so findings spread over
    many engagements cost no more than findings in one. Jira enablement is read once here and passed on, because
    get_project otherwise reads System_Settings on every call, and nothing caches that row when
    SETTINGS_CACHE_L1_TTL is -1 or a long task outlives the TTL.
    """
    prefetch_related_objects(findings, "jira_issue",
                             Prefetch("finding_group_set", queryset=Finding_Group.objects.select_related("jira_issue")),
                             "test__engagement__jira_project", "test__engagement__product__jira_project_set")
    for finding in findings:
        groups = list(finding.finding_group_set.all())
        finding.__dict__["finding_group"] = min(groups, key=lambda group: group.id) if groups else None
    if not jira_services.is_enabled():
        return lambda _finding: None
    projects = {}

    def project_of(finding):
        engagement_id = finding.test.engagement_id
        if engagement_id not in projects:
            projects[engagement_id] = jira_services.get_project(finding, jira_enabled=True)
        return projects[engagement_id]

    return project_of


def record(node, findings, ctx, *, rule, run, mode):
    """
    Write the deliveries one egress node produces for ``findings`` and return (rows, summary).

    Batch nodes write one row covering every finding (the payload lists at most MAX_PAYLOAD_ITEMS); a
    webhook with "One Message per Item" writes one row per finding, up to MAX_ITEM_DELIVERIES.
    """
    type_, config = node["type"], node["config"]
    channel = CHANNEL_FOR_NODE[type_]
    status = DeliveryStatus.SIMULATED if mode == Mode.SIMULATE else DeliveryStatus.PENDING
    system_settings = System_Settings.objects.get()
    destination, target = _destination(type_, config, run_owner=getattr(rule, "owner", None), system_settings=system_settings)
    # Slack rows are "exact": resolve the channel now, so the stored payload is the body sent.
    slack_channel = (destination.get("channel") or system_settings.slack_channel or "") if type_ == "notify.slack" else ""
    secret = ""
    if type_ == "notify.webhook" and rule is not None and getattr(rule, "pk", None):
        secret = RuleSecret.objects.filter(rule=rule, node_id=node["id"]).values_list("value", flat=True).first() or ""
    common = {
        "rule": rule if getattr(rule, "pk", None) else None, "rule_name": ctx["rule_name"], "run": run,
        "node_id": node["id"], "channel": channel, "target": target[:500], "destination": destination,
        "signing_secret": secret, "mode": mode, "status": status,
    }
    rows = []
    if type_ in {"notify.webhook", "notify.slack", "notify.msteams"} and config.get("per_item"):
        for finding in findings[:MAX_ITEM_DELIVERIES]:
            values = token_values(finding, ctx)
            url = settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(finding.id,))
            if type_ == "notify.webhook":
                payload = _webhook_payload(ctx, [finding_entry(finding)], len(findings))
                title = render_template("{{ finding.title }}", values)[:500]
            elif type_ == "notify.slack":
                msg_tpl = config.get("message") or "{{finding.severity}}: {{finding.title}} ({{product.name}})"
                line = render_template(msg_tpl, values)
                facts = [(conditions.TEMPLATE_TOKENS.get(k, k), values.get(k, "")) for k in config.get("facts", []) if values.get(k)]
                payload = _slack_payload([(line, url)], facts, {**ctx, "count": 1}, channel=slack_channel)
                title = line[:500]
            else:  # notify.msteams
                msg_tpl = config.get("message") or "{{finding.severity}}: {{finding.title}} ({{product.name}})"
                line = render_template(msg_tpl, values)
                facts = [(conditions.TEMPLATE_TOKENS.get(k, k), values.get(k, "")) for k in config.get("facts", []) if values.get(k)]
                payload = _teams_payload([(line, url)], facts, {**ctx, "count": 1}, run=run)
                title = line[:500]

            rows.append(RuleDelivery(**common, title=title, payload=payload, payload_fidelity=Fidelity.EXACT,
                                     finding=finding, finding_title=finding.title[:511],
                                     product=finding.test.engagement.product))
        skipped = max(0, len(findings) - MAX_ITEM_DELIVERIES)
    elif type_ == "notify.slack":
        digest_limit = min(int(config.get("digest_count") or 10), MAX_DIGEST_ITEMS)
        lines = []
        first = findings[0] if len(findings) == 1 else None
        for f in findings[:digest_limit]:
            v = token_values(f, ctx)
            msg_tpl = config.get("message") or "{{finding.severity}}: {{finding.title}} ({{product.name}})"
            line = render_template(msg_tpl, v)
            url = settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(f.id,))
            lines.append((line, url))
        gv = token_values(findings[0] if findings else None, ctx)
        facts = [(conditions.TEMPLATE_TOKENS.get(k, k), gv.get(k, "")) for k in config.get("facts", []) if gv.get(k)]
        payload = _slack_payload(lines, facts, ctx, channel=slack_channel)
        title = _("%(n)s finding(s) from %(rule)s") % {"n": len(findings), "rule": ctx["rule_name"]}
        rows.append(RuleDelivery(**common, title=title[:500], payload=payload, payload_fidelity=Fidelity.EXACT,
                                 finding=first, finding_title=(first.title[:511] if first else ""),
                                 product=(first.test.engagement.product if first else None)))
        skipped = 0
    elif type_ == "notify.msteams":
        digest_limit = min(int(config.get("digest_count") or 10), MAX_DIGEST_ITEMS)
        lines = []
        first = findings[0] if len(findings) == 1 else None
        for f in findings[:digest_limit]:
            v = token_values(f, ctx)
            msg_tpl = config.get("message") or "{{finding.severity}}: {{finding.title}} ({{product.name}})"
            line = render_template(msg_tpl, v)
            url = settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(f.id,))
            lines.append((line, url))
        gv = token_values(findings[0] if findings else None, ctx)
        facts = [(conditions.TEMPLATE_TOKENS.get(k, k), gv.get(k, "")) for k in config.get("facts", []) if gv.get(k)]
        payload = _teams_payload(lines, facts, ctx, run=run)
        title = _("%(n)s finding(s) from %(rule)s") % {"n": len(findings), "rule": ctx["rule_name"]}
        rows.append(RuleDelivery(**common, title=title[:500], payload=payload, payload_fidelity=Fidelity.EXACT,
                                 finding=first, finding_title=(first.title[:511] if first else ""),
                                 product=(first.test.engagement.product if first else None)))
        skipped = 0
    elif type_ == "notify.sns":
        rows = _record_sns(findings, config, ctx, common)
        skipped = max(0, len(findings) - MAX_ITEM_DELIVERIES) if config.get("per_item") else 0
    elif type_ == "ticket.jira":
        seen_groups = set()
        skipped_already_ticketed = 0
        skipped_no_project = 0
        skip_existing = config.get("skip_existing", True)
        update_existing = config.get("update_existing", False)
        project_of = jira_lookups(findings[:MAX_ITEM_DELIVERIES])
        for finding in findings[:MAX_ITEM_DELIVERIES]:
            fg = getattr(finding, "finding_group", None)
            if fg is not None:
                if fg.id in seen_groups:
                    skipped_already_ticketed += 1
                    continue
                seen_groups.add(fg.id)

            has_issue = jira_services.has_issue(finding) or (fg is not None and jira_services.has_issue(fg))
            if has_issue:
                if skip_existing or not update_existing:
                    skipped_already_ticketed += 1
                    continue
                operation = "update"
            else:
                operation = "create"

            jira_project = project_of(finding)
            if not jira_project:
                skipped_no_project += 1
                row_status = DeliveryStatus.SKIPPED
                error_msg = str(_("No Jira project is configured for this asset or engagement."))
                project_key = ""
            else:
                row_status = status
                error_msg = ""
                project_key = jira_project.project_key or ""

            payload = {
                "finding_id": finding.id,
                "operation": operation,
                "jira_project": project_key,
                "summary": finding.title,
            }
            row_common = {k: v for k, v in common.items() if k not in {"target", "status"}}
            rows.append(RuleDelivery(
                **row_common,
                target=project_key[:500],
                status=row_status,
                last_error=error_msg,
                title=finding.title[:500],
                payload=payload,
                payload_fidelity=Fidelity.DOJO_REQUEST,
                finding=finding,
                finding_title=finding.title[:511],
                product=finding.test.engagement.product,
            ))
        skipped = max(0, len(findings) - MAX_ITEM_DELIVERIES)
    elif type_ == "ticket.downstream":
        rows, counts = _record_downstream(findings[:MAX_ITEM_DELIVERIES], config, common, status)
        skipped = max(0, len(findings) - MAX_ITEM_DELIVERIES)
    elif type_ == REPORT_NODE:
        rows, skipped = _record_reports(report_scopes(config, findings=findings), config, common), 0
    else:
        values = token_values(None, ctx)
        entries = [finding_entry(f) for f in findings[:MAX_PAYLOAD_ITEMS]]
        first = findings[0] if len(findings) == 1 else None
        if type_ == "notify.alert":
            title = render_template(config["title"], values)
            payload = {"title": title, "description": render_template(config["description"], values),
                       "url": _runs_url(run), "count": len(findings), "findings": entries}
            fidelity = Fidelity.RENDERED
        elif type_ == "notify.email":
            title = render_template(config["subject"], values)
            payload = {"subject": title, "body": render_template(config["body"], values), "url": _runs_url(run),
                       "count": len(findings), "findings": entries}
            fidelity = Fidelity.RENDERED
        else:
            title = _("%(n)s finding(s) from %(rule)s") % {"n": len(findings), "rule": ctx["rule_name"]}
            payload = _webhook_payload(ctx, entries, len(findings))
            fidelity = Fidelity.EXACT
        rows.append(RuleDelivery(**common, title=title[:500], payload=payload, payload_fidelity=fidelity,
                                 finding=first, finding_title=(first.title[:511] if first else ""),
                                 product=(first.test.engagement.product if first else None)))
        skipped = 0
    if run is not None and rows:
        RuleDelivery.objects.bulk_create(rows)
    if type_ == "ticket.jira":
        summary = {
            "recorded": len(rows),
            "skipped_already_ticketed": skipped_already_ticketed,
            "skipped_no_project": skipped_no_project,
        }
    elif type_ == "ticket.downstream":
        summary = {"recorded": len(rows), **counts}
    else:
        summary = {"recorded": len(rows)}
    if skipped:
        summary["skipped_limit"] = skipped
    return rows, summary


def item_entry(item):
    """A non-finding item as it appears in a delivery payload: its index or id and its named values."""
    entry = {"entity": item["entity"]}
    if item.get("fields") is not None and item["entity"] == "payload":
        entry.update({"index": item["ctx"].get("item_index"), "fields": item["fields"]})
    else:
        entry.update(item.get("public") or {})
    return entry


def record_items(node, items, ctx, *, rule, run, mode):
    """
    Write the deliveries of an In-App Alert, Email or Webhook node over non-finding items (webhook payload items).

    Batch messages render ctx tokens only and list at most MAX_PAYLOAD_ITEMS items; a webhook with "One Message per
    Item" writes one row per item, up to MAX_ITEM_DELIVERIES. Payloads carry ``"entity"``, ``"items"`` and an empty
    ``"findings"`` list (Pro's shape for non-finding rules).
    """
    type_, config = node["type"], node["config"]
    status = DeliveryStatus.SIMULATED if mode == Mode.SIMULATE else DeliveryStatus.PENDING
    system_settings = System_Settings.objects.get()
    destination, target = _destination(type_, config, run_owner=getattr(rule, "owner", None),
                                       system_settings=system_settings)
    secret = ""
    if type_ == "notify.webhook" and rule is not None and getattr(rule, "pk", None):
        secret = RuleSecret.objects.filter(rule=rule, node_id=node["id"]).values_list("value", flat=True).first() or ""
    entity = items[0]["entity"] if items else "payload"
    common = {
        "rule": rule if getattr(rule, "pk", None) else None, "rule_name": ctx["rule_name"], "run": run,
        "node_id": node["id"], "channel": CHANNEL_FOR_NODE[type_], "target": target[:500], "destination": destination,
        "signing_secret": secret, "mode": mode, "status": status,
    }
    rows, skipped = [], 0
    if type_ == REPORT_NODE:
        rows = _record_reports(report_scopes(config, items=items), config, common)
    elif type_ == "notify.webhook" and config.get("per_item"):
        for item in items[:MAX_ITEM_DELIVERIES]:
            payload = {**_webhook_payload(ctx, [], len(items)), "entity": entity, "items": [item_entry(item)]}
            title = item.get("title") or _("Item %(n)s from %(rule)s") % {
                "n": item["ctx"].get("item_index", ""), "rule": ctx["rule_name"]}
            rows.append(RuleDelivery(**common, title=title[:500], payload=payload, payload_fidelity=Fidelity.EXACT,
                                     product_id=item.get("product_id")))
        skipped = max(0, len(items) - MAX_ITEM_DELIVERIES)
    else:
        values = token_values(None, {**ctx, "webhook_receiver": (items[0]["ctx"].get("webhook_receiver", "")
                                                                 if items else "")})
        entries = [item_entry(i) for i in items[:MAX_PAYLOAD_ITEMS]]
        if type_ == "notify.alert":
            title = render_template(config["title"], values)
            payload = {"title": title, "description": render_template(config["description"], values),
                       "url": _runs_url(run), "count": len(items), "entity": entity, "items": entries, "findings": []}
            fidelity = Fidelity.RENDERED
        elif type_ == "notify.email":
            title = render_template(config["subject"], values)
            payload = {"subject": title, "body": render_template(config["body"], values), "url": _runs_url(run),
                       "count": len(items), "entity": entity, "items": entries, "findings": []}
            fidelity = Fidelity.RENDERED
        else:
            title = _("%(n)s item(s) from %(rule)s") % {"n": len(items), "rule": ctx["rule_name"]}
            payload = {**_webhook_payload(ctx, [], len(items)), "entity": entity, "items": entries}
            fidelity = Fidelity.EXACT
        product_ids = {i.get("product_id") for i in items}
        rows.append(RuleDelivery(**common, title=title[:500], payload=payload, payload_fidelity=fidelity,
                                 product_id=next(iter(product_ids)) if len(product_ids) == 1 else None))
    if run is not None and rows:
        RuleDelivery.objects.bulk_create(rows)
    summary = {"recorded": len(rows)}
    if skipped:
        summary["skipped_limit"] = skipped
    return rows, summary


def report_scopes(config, *, findings=(), items=()):
    """
    [(scope type, object id, label, asset id)] of the reports a Generate a Report node produces: one with the template's
    own scope, one per distinct asset (of the findings or the asset items), or one per triggering import's test.
    """
    if config.get("scope") == "each_asset":
        seen = {}
        for finding in findings:
            product = finding.test.engagement.product
            seen.setdefault(product.id, product.name)
        for item in items:
            if item.get("product_id"):
                seen.setdefault(item["product_id"], (item.get("public") or {}).get("name", ""))
        return [("asset", pid, name, pid) for pid, name in seen.items()]
    if config.get("scope") == "trigger_tests":
        seen = {}
        for finding in findings:
            test = finding.test
            seen.setdefault(test.id, (f"{test.engagement.product.name} / {test.engagement.name} / {test}",
                                      test.engagement.product_id))
        return [("test", tid, label, pid) for tid, (label, pid) in seen.items()]
    return [("", None, "", None)]


def _record_reports(scopes, config, common):
    """One Report delivery per report to produce, up to MAX_REPORTS_PER_NODE, then one skipped row for the rest."""
    from dojo.pro.reporting.models import ReportTemplate  # noqa: PLC0415 -- lazy import, avoids circular dependency

    template = ReportTemplate.objects.filter(id=config.get("template")).values("id", "name").first()
    name = template["name"] if template else str(_("Deleted template"))
    rows = []
    for scope_type, scope_id, label, product_id in scopes[:MAX_REPORTS_PER_NODE]:
        payload = {"template_id": config.get("template"), "template_name": name, "format": config.get("file_format"),
                   "scope_type": scope_type, "scope_id": scope_id, "scope_label": label,
                   "announce_to": list(config.get("announce_to") or []),
                   "message": config.get("notify_message_template") or "",
                   "delete_after_days": int(config.get("delete_after_days") or 0)}
        rows.append(RuleDelivery(**{**common, "target": (label or str(_("Template scope")))[:500],
                                    "destination": {}}, title=name[:500], payload=payload,
                                 payload_fidelity=Fidelity.SUMMARY, product_id=product_id))
    if len(scopes) > MAX_REPORTS_PER_NODE:
        more = len(scopes) - MAX_REPORTS_PER_NODE
        rows.append(RuleDelivery(**{**common, "status": DeliveryStatus.SKIPPED, "destination": {}}, title=name[:500],
                                 payload={"skipped": more}, payload_fidelity=Fidelity.SUMMARY,
                                 last_error=str(_("Report ceiling reached: %(n)s more not generated.") % {"n": more})))
    return rows


def _sns_line(finding, ctx, config):
    values = token_values(finding, ctx)
    line = render_template(config.get("message") or "{{finding.severity}}: {{finding.title}} ({{product.name}})", values)
    return line, settings.SITE_URL.rstrip("/") + reverse("view_finding", args=(finding.id,)), values


def _record_sns(findings, config, ctx, common):
    """
    "Publish to an SNS Topic": exact rows whose payload is the Publish parameters (topic, subject, message). One row
    per finding with One Message per Item (up to MAX_ITEM_DELIVERIES), else one digest listing ``digest_count``.
    """
    from dojo.pro.connectors.integrators.sns import clean_subject, clip_message  # noqa: PLC0415 -- requests, on use

    topic_arn = (common["destination"] or {}).get("topic_arn", "")
    rows = []
    if config.get("per_item"):
        for finding in findings[:MAX_ITEM_DELIVERIES]:
            line, url, values = _sns_line(finding, ctx, config)
            payload = {"topic_arn": topic_arn, "subject": clean_subject(render_template(config.get("subject", ""), values)),
                       "message": clip_message(f"{line}\n{url}")}
            rows.append(RuleDelivery(**common, title=line[:500], payload=payload, payload_fidelity=Fidelity.EXACT,
                                     finding=finding, finding_title=finding.title[:511],
                                     product=finding.test.engagement.product))
        return rows
    limit = min(int(config.get("digest_count") or 10), MAX_DIGEST_ITEMS)
    title = _("%(n)s finding(s) from %(rule)s") % {"n": len(findings), "rule": ctx["rule_name"]}
    lines = [title]
    for finding in findings[:limit]:
        line, url, _values = _sns_line(finding, ctx, config)
        lines.extend((f"- {line}", f"  {url}"))
    if len(findings) > limit:
        lines.append(_("...and %(n)s more.") % {"n": len(findings) - limit})
    subject = clean_subject(render_template(config.get("subject", ""), token_values(None, ctx)))
    first = findings[0] if len(findings) == 1 else None
    rows.append(RuleDelivery(**common, title=title[:500], payload={"topic_arn": topic_arn, "subject": subject,
                                                                    "message": clip_message("\n".join(lines))},
                             payload_fidelity=Fidelity.EXACT, finding=first,
                             finding_title=(first.title[:511] if first else ""),
                             product=(first.test.engagement.product if first else None)))
    return rows


def _record_downstream(findings, config, common, status):
    """One row per finding (one per finding group) for "Create a Downstream Ticket"; skips like ticket.jira."""
    from dojo.pro.connectors import services_downstream  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.connectors.models import DownstreamConnector  # noqa: PLC0415 -- lazy import, avoids circular dependency

    connector = DownstreamConnector.objects.filter(id=(common["destination"] or {}).get("connector_id")).first()
    skip_existing = config.get("skip_existing", True)
    update_existing = config.get("update_existing", False)
    seen_groups, rows = set(), []
    counts = {"skipped_already_ticketed": 0, "skipped_no_assignment": 0}
    for finding in findings:
        group = services_downstream.group_of(finding)
        if group is not None:
            if group.id in seen_groups:
                counts["skipped_already_ticketed"] += 1
                continue
            seen_groups.add(group.id)
        assignment = services_downstream.assignment_for(finding, connector=connector) if connector else None
        operation = "create"
        if assignment is not None and services_downstream.linked_ticket(finding, assignment.mapping):
            if skip_existing or not update_existing:
                counts["skipped_already_ticketed"] += 1
                continue
            operation = "update"
        row_status, error_msg = status, ""
        if assignment is None:
            counts["skipped_no_assignment"] += 1
            row_status = DeliveryStatus.SKIPPED
            error_msg = str(_("No connector is assigned to this asset or its engagement, so nothing was sent."))
        row_common = {k: v for k, v in common.items() if k != "status"}
        rows.append(RuleDelivery(
            **row_common, status=row_status, last_error=error_msg, title=finding.title[:500],
            payload={"finding_id": finding.id, "operation": operation, "summary": finding.title,
                     "mapping_id": assignment.mapping_id if assignment else None},
            payload_fidelity=Fidelity.DOJO_REQUEST, finding=finding, finding_title=finding.title[:511],
            product=finding.test.engagement.product))
    return rows, counts


def _runs_url(run):
    path = reverse("pro_rule_runs")
    return f"{settings.SITE_URL.rstrip('/')}{path}?run={run.id}" if run is not None else settings.SITE_URL


def _webhook_payload(ctx, entries, count):
    return {
        "event": EVENT_NAME, "rule": {"id": ctx.get("rule_id"), "name": ctx["rule_name"]},
        "run": {"id": ctx.get("run_id"), "trigger": ctx.get("trigger"), "mode": ctx.get("mode")},
        "count": count, "findings": entries,
    }


def _destination(type_, config, run_owner=None, system_settings=None):
    if type_ == "notify.alert":
        users = list(Dojo_User.objects.filter(id__in=config.get("recipients") or [], is_active=True)
                     .values_list("username", flat=True))
        if not users:
            return {"recipients": [], "superusers": True}, _("All superusers")
        return {"recipients": users}, ", ".join(users)
    if type_ == "notify.email":
        addresses = list(config.get("recipients") or [])
        if not addresses and run_owner is not None and run_owner.email:
            addresses = [run_owner.email]
        return {"recipients": addresses}, ", ".join(addresses)
    if type_ == "notify.slack":
        channel = (config.get("destination") or "").strip()
        target = channel
        if not target and system_settings and system_settings.slack_channel:
            target = system_settings.slack_channel
        return {"channel": channel}, str(target or _("Default channel"))
    if type_ == "notify.msteams":
        host = urlparse(system_settings.msteams_url).netloc if system_settings and system_settings.msteams_url else ""
        return {}, host or str(_("Microsoft Teams"))
    if type_ == "ticket.jira":
        return {}, str(_("Jira"))
    if type_ == "notify.sns":
        from dojo.pro.connectors.models import DownstreamConnector  # noqa: PLC0415 -- lazy import, avoids circular dependency

        topic_arn = str(config.get("topic_arn") or "").strip()
        connector = DownstreamConnector.objects.filter(id=config.get("connection") or None).first() \
            if str(config.get("connection") or "").isdigit() else None
        name = topic_arn.rsplit(":", 1)[-1]
        if connector is None:
            return {"connector_id": None, "topic_arn": topic_arn}, f"{_('Deleted connector')} - {name}"
        return {"connector_id": connector.id, "topic_arn": topic_arn}, f"Amazon SNS - {connector.label} - {name}"
    if type_ == "ticket.downstream":
        from dojo.pro.connectors.models import DownstreamConnector  # noqa: PLC0415 -- lazy import, avoids circular dependency

        connector = DownstreamConnector.objects.filter(id=config.get("connection") or None).first() \
            if str(config.get("connection") or "").isdigit() else None
        if connector is None:
            return {"connector_id": None}, str(_("Deleted connector"))
        return {"connector_id": connector.id}, f"{connector.integration_type} - {connector.label}"
    endpoint_id = config.get("endpoint")
    if endpoint_id:
        endpoint = Notification_Webhooks.objects.filter(id=endpoint_id).values("id", "name").first()
        return {"endpoint_id": endpoint_id}, (endpoint["name"] if endpoint else _("Deleted endpoint"))
    return {"url": config.get("url", "")}, config.get("url", "")


# --------------------------------------------------------------------------------------------------
# Sending (called by tasks.dispatch_delivery, never in a request)
# --------------------------------------------------------------------------------------------------

def send(delivery, system_settings=None):
    """Send one delivery. Returns a dict for ``response``; raises PermanentError or another exception."""
    system_settings = system_settings or System_Settings.objects.get()
    if delivery.channel == Channel.ALERT:
        return _send_alert(delivery)
    if delivery.channel == Channel.EMAIL:
        return _send_email(delivery, system_settings)
    if delivery.channel == Channel.SLACK:
        return _send_slack(delivery, system_settings)
    if delivery.channel == Channel.MSTEAMS:
        return _send_msteams(delivery, system_settings)
    if delivery.channel == Channel.JIRA:
        return _send_jira(delivery)
    if delivery.channel == Channel.DOWNSTREAM:
        return _send_downstream(delivery)
    if delivery.channel == Channel.REPORT:
        return _send_report(delivery)
    if delivery.channel == Channel.SNS:
        return _send_sns(delivery)
    return _send_webhook(delivery, system_settings)


def _send_alert(delivery):
    destination = delivery.destination or {}
    users = Dojo_User.objects.filter(is_active=True)
    users = users.filter(is_superuser=True) if destination.get("superusers") else \
        users.filter(username__in=destination.get("recipients") or [])
    users = list(users)
    if not users:
        raise PermanentError(_("No active recipient to alert."), skip=True)
    manager = AlertNotificationManger()
    payload = delivery.payload or {}
    for user in users:
        manager.send_alert_notification("other", user=user, title=payload.get("title") or delivery.title,
                                        description=payload.get("description", ""), url=payload.get("url"),
                                        icon="diagram-project")
    return {"alerted": len(users)}


def _send_email(delivery, system_settings):
    if not system_settings.enable_mail_notifications:
        raise PermanentError(_("Email notifications are switched off for this instance."), skip=True)
    addresses = [a for a in (delivery.destination or {}).get("recipients") or [] if "@" in a]
    if not addresses:
        raise PermanentError(_("No email address to send to."), skip=True)
    payload = delivery.payload or {}
    if payload.get("report_id"):
        return _send_announcement(delivery, addresses, system_settings)
    if recipients.restricted():
        finding_ids = [e["id"] for e in payload.get("findings") or [] if isinstance(e, dict) and e.get("id")]
        product_ids = [e["id"] for e in payload.get("items") or []
                       if isinstance(e, dict) and e.get("entity") == "asset" and e.get("id")]
        if refused := recipients.refused_addresses(addresses, finding_ids, product_ids):
            # Dead, not Skipped: the rule names someone it may not email, and nothing was sent to anyone.
            listed = _("every asset the email lists") if product_ids else _("every finding the email lists")
            raise PermanentError(_("Not sent: Triage Engine emails go only to active DefectDojo users who can see "
                                   "%(listed)s, and %(a)s is not one. Change the rule's recipients, or ask a superuser "
                                   "to turn off this restriction under Triage Engine Settings.")
                                 % {"listed": listed, "a": ", ".join(refused)})
    manager = EmailNotificationManger(system_settings=system_settings)
    body = manager._create_notification_message(
        "other", None, "mail", {"title": payload.get("subject"), "description": payload.get("body", ""),
                                "url": payload.get("url")})
    subject = f"{system_settings.team_name} notification: {payload.get('subject') or delivery.title}"
    email = EmailMessage(subject, body, system_settings.email_from, addresses,
                         headers={"From": f"{system_settings.email_from}"})
    email.content_subtype = "html"
    email.send(fail_silently=False)
    return {"recipients": len(addresses)}


def _send_report(delivery):
    """
    Generate one report as the rule owner (never the person who pressed Run Now), synchronously in this Celery task, as
    Report Schedules do. The owner must still be active and able to view the report's object (``resolve_scope``); a
    retry reuses the report it already made. When the node names recipients, a separate Email delivery announces it.
    """
    from dojo.pro.diagnostics.constants import Trigger  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.reporting import services as reporting  # noqa: PLC0415 -- see above
    from dojo.pro.reporting.constants import ReportStatus  # noqa: PLC0415 -- see above
    from dojo.pro.reporting.models import ReportTemplate  # noqa: PLC0415 -- see above
    from dojo.pro.rules.models import RuleReport  # noqa: PLC0415 -- see above

    payload = delivery.payload or {}
    owner = delivery.rule.owner if delivery.rule_id and delivery.rule else None
    if owner is None or not owner.is_active:
        raise PermanentError(_("The rule owner no longer exists or is inactive, so no report was generated."))
    template = ReportTemplate.objects.filter(id=payload.get("template_id")).first()
    if template is None:
        raise PermanentError(_("The report template was deleted."), skip=True)
    try:
        scope = reporting.resolve_scope(owner, payload.get("scope_type") or "", payload.get("scope_id"))
    except reporting.ScopeArchivedError as exc:
        raise PermanentError(str(exc), skip=True) from exc
    except PermissionDenied as exc:
        raise PermanentError(_("The rule owner can no longer view %(scope)s, so no report was generated.")
                             % {"scope": payload.get("scope_label") or _("the report's object")}) from exc
    days = int(payload.get("delete_after_days") or 0)
    link, _created = RuleReport.objects.get_or_create(
        delivery=delivery, defaults={"delete_after": timezone.localdate() + timedelta(days=days) if days else None})
    report = link.report
    if report is None:
        report = reporting.new_report(template=template, user=owner, file_format=payload.get("format") or "pdf",
                                      scope=scope, name=f"{delivery.rule_name} run #{delivery.run_id}")
        RuleReport.objects.filter(id=link.id).update(report=report)
    if report.status == ReportStatus.PENDING:
        report = reporting.run_report(report.id, trigger=Trigger.AUTO)
    if report.status != ReportStatus.COMPLETED:
        raise PermanentError(_("Not generated: %(error)s") % {"error": report.error_message or report.status})
    delivery.external_ref = f"report #{report.id}"
    delivery.external_url = settings.SITE_URL.rstrip("/") + reverse("pro_reporting_generated_download",
                                                                   args=(report.id,))
    announced = _announce_report(delivery, report, owner, payload)
    return {"report_id": report.id, "announcement": announced}


def _announce_report(delivery, report, owner, payload):
    """The announcement: a separate live Email delivery, queued after commit. None when nobody is named."""
    from dojo.pro.reporting import schedules  # noqa: PLC0415 -- lazy import, avoids circular dependency

    addresses = list(payload.get("announce_to") or [])
    if not addresses or RuleDelivery.objects.filter(run_id=delivery.run_id, node_id=delivery.node_id,
                                                    payload__report_id=report.id).exists():
        return None
    values = token_values(None, {"report_url": delivery.external_url, "template_name": payload.get("template_name", ""),
                                 "asset_name": payload.get("scope_label", "") if payload.get("scope_type") == "asset"
                                 else "", "rule_name": delivery.rule_name})
    body = render_template(payload.get("message") or "Report ready: {{ctx.report_url}}", values)
    announcement = RuleDelivery.objects.create(
        rule=delivery.rule, rule_name=delivery.rule_name, run=delivery.run, node_id=delivery.node_id,
        channel=Channel.EMAIL, target=", ".join(addresses)[:500], destination={"recipients": addresses},
        title=str(_("Report ready: %(name)s") % {"name": report.name})[:500], mode=Mode.LIVE,
        status=DeliveryStatus.PENDING, payload_fidelity=Fidelity.RENDERED, product_id=delivery.product_id,
        payload={"subject": str(_("Report ready: %(name)s") % {"name": report.name}), "body": body,
                 "url": delivery.external_url, "report_id": report.id, "findings": [],
                 "coverage": schedules.coverage(owner, report.scope_type, report.scope_id)})

    def queue():
        from dojo.pro.rules.services import _dispatch_deliveries  # noqa: PLC0415 -- services imports this module

        _dispatch_deliveries([announcement.id])

    transaction.on_commit(queue, robust=True)
    return announcement.id


def _send_announcement(delivery, addresses, system_settings):
    """
    Email that a report is ready, to recipients who pass Report Schedules' rule: active users who can see every asset,
    organization and finding the report covers (``schedules.refused_recipients``). One refusal stops the whole email.
    The report is attached up to the Report Schedules attachment limit; it is never linked for a download.
    """
    from dojo.pro.reporting import schedules  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.reporting import services as reporting  # noqa: PLC0415 -- see above
    from dojo.pro.reporting.constants import FORMAT_FILE, ReportStatus  # noqa: PLC0415 -- see above
    from dojo.pro.reporting.models import GeneratedReport  # noqa: PLC0415 -- see above

    payload = delivery.payload or {}
    if refused := schedules.refused_recipients(addresses, payload.get("coverage") or {}):
        raise PermanentError(_("Not sent: report announcements go only to active DefectDojo users who can see "
                               "everything the report covers, and %(a)s is not one.") % {"a": ", ".join(refused)})
    report = GeneratedReport.objects.filter(id=payload["report_id"], status=ReportStatus.COMPLETED).first()
    if report is None or not report.file:
        raise PermanentError(_("The report no longer exists."), skip=True)
    lines = [payload.get("body") or ""]
    attach = (report.file_size or 0) <= schedules.attachment_max_bytes()
    lines.append(_("The report is attached.") if attach else _(
        "The report is larger than the attachment limit, so it is not attached. Ask the rule owner for it."))
    email = EmailMessage(f"{system_settings.team_name} notification: {payload.get('subject') or delivery.title}",
                         "\n\n".join(str(line) for line in lines), system_settings.email_from, bcc=addresses,
                         headers={"From": f"{system_settings.email_from}"})
    if attach:
        with report.file.open("rb") as handle:
            email.attach(reporting.file_name(report), handle.read(), FORMAT_FILE[report.file_format][1])
    email.send(fail_silently=False)
    return {"recipients": len(addresses), "attached": attach}


def _send_slack(delivery, system_settings):
    if not system_settings.enable_slack_notifications:
        raise PermanentError(_("Slack notifications are switched off for this instance. "
                               "Turn them on under System Settings."), skip=True)
    token = system_settings.slack_token
    if not token:
        raise PermanentError(_("No Slack token is set in System Settings."), skip=True)
    url = "https://slack.com/api/chat.postMessage"
    try:
        validate_url_for_ssrf(url)
    except SSRFError as exc:
        raise PermanentError(_("Blocked destination: %(reason)s") % {"reason": exc}) from exc

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": f"DefectDojo-{dd_version}",
    }
    body = dict(delivery.payload or {})
    if "channel" not in body:
        # A row recorded before the channel was stored in its payload: keep sending it to the default channel.
        dest_channel = (delivery.destination or {}).get("channel") or system_settings.slack_channel
        if dest_channel:
            body["channel"] = dest_channel
    encoded = json.dumps(body, sort_keys=True).encode()
    session = make_ssrf_safe_session()
    try:
        response = session.post(url, data=encoded, headers=headers,
                                timeout=system_settings.webhooks_notifications_timeout or 10,
                                allow_redirects=False)
    except SSRFError as exc:
        raise PermanentError(_("Blocked destination: %(reason)s") % {"reason": exc}) from exc
    finally:
        session.close()

    if response.status_code == 429 or response.status_code >= 500:
        msg = f"Slack answered HTTP {response.status_code}."
        raise RuntimeError(msg)
    if 400 <= response.status_code < 500:
        raise PermanentError(_("Slack answered HTTP %(code)s.") % {"code": response.status_code})

    try:
        data = response.json()
    except Exception as exc:
        msg = "Invalid JSON answer from Slack."
        raise RuntimeError(msg) from exc

    if not data.get("ok"):
        error = data.get("error", "unknown_error")
        permanent = {
            "invalid_auth", "account_inactive", "token_revoked", "channel_not_found", "not_in_channel",
        }
        if error in permanent:
            raise PermanentError(_("Slack error: %(error)s") % {"error": error})
        msg = f"Slack error: {error}"
        raise RuntimeError(msg)

    ts = data.get("ts", "")
    delivery.external_ref = ts
    return {"status_code": response.status_code, "ts": ts}


def _send_msteams(delivery, system_settings):
    if not system_settings.enable_msteams_notifications:
        raise PermanentError(_("Microsoft Teams notifications are switched off for this instance. "
                               "Turn them on under System Settings."), skip=True)
    url = system_settings.msteams_url
    if not url:
        raise PermanentError(_("No Microsoft Teams webhook URL is set in System Settings."), skip=True)
    try:
        validate_url_for_ssrf(url)
    except SSRFError as exc:
        raise PermanentError(_("Blocked destination: %(reason)s") % {"reason": exc}) from exc

    headers = {
        "User-Agent": f"DefectDojo-{dd_version}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    encoded = json.dumps(delivery.payload or {}, sort_keys=True).encode()
    session = make_ssrf_safe_session()
    try:
        response = session.post(url, data=encoded, headers=headers,
                                timeout=system_settings.webhooks_notifications_timeout or 10,
                                allow_redirects=False)
    except SSRFError as exc:
        raise PermanentError(_("Blocked destination: %(reason)s") % {"reason": exc}) from exc
    except Exception as exc:
        from urllib.parse import urlsplit  # noqa: PLC0415
        host = urlsplit(url).netloc
        msg = f"{exc.__class__.__name__} connecting to {host}"
        raise RuntimeError(msg) from None
    finally:
        session.close()

    result = {"status_code": response.status_code}
    if 200 <= response.status_code < 300:
        return result
    if 400 <= response.status_code < 500 and response.status_code not in {408, 429}:
        raise PermanentError(_("The endpoint answered HTTP %(code)s.") % {"code": response.status_code})
    msg = f"The endpoint answered HTTP {response.status_code}."
    raise RuntimeError(msg)


def _send_webhook(delivery, system_settings):
    if not system_settings.enable_webhooks_notifications:
        raise PermanentError(_("Outbound webhooks are switched off for this instance. Turn them on under System "
                               "Settings."), skip=True)
    destination = delivery.destination or {}
    headers = {
        "User-Agent": f"DefectDojo-{dd_version}", "Content-Type": "application/json", "Accept": "application/json",
        "X-DefectDojo-Event": EVENT_NAME, "X-DefectDojo-Instance": settings.SITE_URL,
        "X-DefectDojo-Delivery": str(delivery.id),
    }
    if destination.get("endpoint_id"):
        endpoint = Notification_Webhooks.objects.filter(id=destination["endpoint_id"]).first()
        if endpoint is None:
            raise PermanentError(_("The webhook endpoint was deleted."), skip=True)
        url = endpoint.url
        if endpoint.header_name:
            headers[endpoint.header_name] = endpoint.header_value or ""
    else:
        url = destination.get("url") or ""
    try:
        validate_url_for_ssrf(url)
    except SSRFError as exc:
        raise PermanentError(_("Blocked destination: %(reason)s") % {"reason": exc}) from exc
    body = json.dumps(delivery.payload or {}, sort_keys=True, separators=(",", ":")).encode()
    if delivery.signing_secret:
        secret = prepare_for_view(delivery.signing_secret)
        digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        headers["X-DefectDojo-Signature"] = f"sha256={digest}"
    session = make_ssrf_safe_session()
    try:
        response = session.post(url, data=body, headers=headers, timeout=system_settings.webhooks_notifications_timeout,
                                allow_redirects=False)
    except SSRFError as exc:
        raise PermanentError(_("Blocked destination: %(reason)s") % {"reason": exc}) from exc
    except Exception as exc:
        from urllib.parse import urlsplit  # noqa: PLC0415
        host = urlsplit(url).netloc
        msg = f"{exc.__class__.__name__} connecting to {host}"
        raise RuntimeError(msg) from None
    finally:
        session.close()
    result = {"status_code": response.status_code}
    if 200 <= response.status_code < 300:
        return result
    if 400 <= response.status_code < 500 and response.status_code not in {408, 429}:
        raise PermanentError(_("The endpoint answered HTTP %(code)s.") % {"code": response.status_code})
    msg = f"The endpoint answered HTTP {response.status_code}."
    raise RuntimeError(msg)


def _send_jira(delivery):
    from dojo.jira.models import JIRA_Issue  # noqa: PLC0415
    from dojo.models import Finding, Finding_Group  # noqa: PLC0415

    finding_id = delivery.finding_id or (delivery.payload or {}).get("finding_id")
    if not finding_id:
        raise PermanentError(_("The finding was deleted."), skip=True)

    with transaction.atomic():
        finding = Finding.objects.select_for_update().filter(id=finding_id).first()
        if not finding:
            raise PermanentError(_("The finding was deleted."), skip=True)
        if not is_live(finding):  # archived after the run (P3 3.7): never sent while archived
            raise PermanentError(_("The finding is archived, so nothing was sent."), skip=True)

        group = None
        fg = getattr(finding, "finding_group", None)
        if fg:
            group_id = getattr(finding, "finding_group_id", None) or fg.id
            group = Finding_Group.objects.select_for_update().filter(id=group_id).first()

        can_push, reason, _code = jira_services.can_be_pushed(finding)
        if not can_push:
            err_msg = str(reason or _("The finding cannot be pushed to Jira."))
            raise PermanentError(err_msg, skip=True)

        had_link = JIRA_Issue.objects.filter(finding_id=finding.id).exists()
        if not had_link and group:
            had_link = JIRA_Issue.objects.filter(finding_group_id=group.id).exists()

        operation = (delivery.payload or {}).get("operation", "create")
        if operation == "create":
            if had_link:
                raise PermanentError(_("The finding already has a Jira issue."), skip=True)

        # OSS push sends the group, not the member, when the finding is grouped: only the target's own link
        # tells whether this push created the ticket.
        target = {"finding_group_id": group.id} if group else {"finding_id": finding.id}
        had_target_link = JIRA_Issue.objects.filter(**target).exists()

        result = jira_services.push(finding, force_sync=True)

        target_issue = JIRA_Issue.objects.filter(**target).first()
        issue = target_issue
        if not issue and group:
            issue = JIRA_Issue.objects.filter(finding_id=finding.id).first()
        if not issue:
            issue = jira_services.get_issue(finding)
            if not issue and group:
                issue = jira_services.get_issue(group)

        if not jira_services.push_succeeded(result):
            if not had_target_link and target_issue:
                jira_key = issue.jira_key or ""
                url = (jira_services.get_issue_url(issue) if issue else "") or jira_services.get_url(finding) or ""
                delivery.external_ref = jira_key
                delivery.external_url = url
                warning = _("Jira issue %(key)s was created, but a follow-up step failed; see the Jira alert for details.") % {"key": jira_key}
                return {
                    "operation": operation,
                    "jira_key": jira_key,
                    "warning": warning,
                }
            err_detail = (
                result[1]
                if isinstance(result, tuple) and len(result) > 1 and result[1]
                else _("Failed to push finding to Jira.")
            )
            msg = str(err_detail)
            raise RuntimeError(msg)

        jira_key = issue.jira_key if issue else ""
        url = (jira_services.get_issue_url(issue) if issue else "") or jira_services.get_url(finding) or ""
        delivery.external_ref = jira_key
        delivery.external_url = url
        return {"operation": operation, "jira_key": jira_key}


def _send_downstream(delivery):
    from dojo.models import Finding  # noqa: PLC0415
    from dojo.pro.connectors import services_downstream  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.connectors.integrators.base import RetryLater, VendorError  # noqa: PLC0415 -- lazy import
    from dojo.pro.connectors.models import DownstreamConnector  # noqa: PLC0415 -- lazy import, avoids circular dependency

    finding_id = delivery.finding_id or (delivery.payload or {}).get("finding_id")
    connector = DownstreamConnector.objects.filter(id=(delivery.destination or {}).get("connector_id"),
                                                   enabled=True).first()
    if connector is None:
        raise PermanentError(_("The connector was deleted or disabled."), skip=True)
    if not services_downstream.downstream_enabled():
        raise PermanentError(_("Downstream Connectors are turned off, so nothing was sent."), skip=True)
    operation = (delivery.payload or {}).get("operation", "create")
    with transaction.atomic():
        finding = Finding.objects.select_for_update().select_related("test__engagement").filter(id=finding_id).first()
        if finding is None:
            raise PermanentError(_("The finding was deleted."), skip=True)
        if not is_live(finding):  # archived after the run (P3 3.7): never sent while archived
            raise PermanentError(_("The finding is archived, so nothing was sent."), skip=True)
        assignment = services_downstream.assignment_for(finding, connector=connector)
        if assignment is None:
            raise PermanentError(_("No connector is assigned to this asset or its engagement, so nothing was sent."),
                                 skip=True)
        if operation == "create" and services_downstream.linked_ticket(finding, assignment.mapping):
            raise PermanentError(_("The finding already has a ticket."), skip=True)
    try:
        result = services_downstream.push(finding, assignment.mapping, allow_update=operation == "update")
    except VendorError as exc:
        raise PermanentError(str(exc.message)) from None
    except RetryLater as exc:
        raise RuntimeError(str(exc.message)) from None
    ticket = result["ticket"]
    if ticket is not None:
        identifiers = assignment.mapping.identifiers or {}
        owner = (assignment.mapping.vendor_cache or {}).get("owner_login", "")
        delivery.external_ref = f"{owner}/{identifiers.get('repository_name', '')}#{ticket.external_id}"[:255]
        delivery.external_url = ticket.url
    return {"operation": result["operation"], "ticket": delivery.external_ref}


def _send_sns(delivery):
    """
    Publish one "Publish to an SNS Topic" row (Celery only). A deleted or disabled connector, or Downstream Connectors
    switched off, is Skipped. SNS refusing the request (credentials, topic, a malformed answer) is Dead; throttling,
    a 5xx or a network error is retried with the delivery backoff. Each failure records a diagnostic event.
    """
    from dojo.pro.connectors import services_downstream  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.connectors.integrators.base import RetryLater, VendorError  # noqa: PLC0415 -- lazy import
    from dojo.pro.connectors.integrators.sns import (  # noqa: PLC0415 -- requests, on use
        check_same_partition,
        parse_topic_arn,
    )
    from dojo.pro.connectors.models import DownstreamConnector  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.diagnostics.constants import Source, Status  # noqa: PLC0415 -- lazy import
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- lazy import

    types = [spec.integration_type for spec in services_downstream.message_integrators()]
    connector = DownstreamConnector.objects.filter(id=(delivery.destination or {}).get("connector_id"), enabled=True,
                                                   integration_type__in=types).first()
    if connector is None:
        raise PermanentError(_("The connector was deleted or disabled."), skip=True)
    if not services_downstream.downstream_enabled():
        raise PermanentError(_("Downstream Connectors are turned off, so nothing was sent."), skip=True)
    payload = delivery.payload or {}
    topic_arn = payload.get("topic_arn", "")

    def failed(exc, *, retry):
        record_event(source=Source.INTEGRATOR, operation="sns_publish", status=Status.FAILED, provider="Amazon SNS",
                     summary=f"Publishing Triage Engine delivery {delivery.id} to {topic_arn} over {connector.label} "
                             f"failed: {exc.message}",
                     detail={"delivery_id": delivery.id, "connector_id": connector.id, "topic_arn": topic_arn,
                             "code": exc.code, "retry": retry},
                     config_label=connector.label, config_id=connector.id)

    try:
        # The connector may have moved to another partition since the rule was saved: never send its key there
        check_same_partition(parse_topic_arn(topic_arn), connector.location)
        message_id = services_downstream.client_for(connector).publish(topic_arn, payload.get("message", ""),
                                                                       payload.get("subject", ""))
    except VendorError as exc:
        failed(exc, retry=False)
        raise PermanentError(str(exc.message)) from None
    except RetryLater as exc:
        failed(exc, retry=True)
        raise RuntimeError(str(exc.message)) from None
    delivery.external_ref = message_id[:255]
    return {"message_id": message_id, "topic_arn": topic_arn}


def store_secret(rule, node_id, value):
    RuleSecret.objects.update_or_create(rule=rule, node_id=node_id, defaults={"value": dojo_crypto_encrypt(value)})


def now():
    return timezone.now()
