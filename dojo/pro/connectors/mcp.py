"""
DefectDojo MCP service: a Model Context Protocol server over Streamable HTTP (JSON responses).

Security model
--------------
* Off by default; an instance superuser turns it on from the MCP Service page. While it is off the endpoint
  answers 404 to everyone.
* Authentication is a bearer credential only (no session, no basic auth), so a cross-site request
  cannot ride a browser session and the endpoint needs no CSRF exemption of its own (DRF exempts token-only
  views because they carry no ambient credentials). Two kinds are accepted, both in the Authorization header:
  an MCP OAuth access token ("Bearer <token>", issued by dojo.pro.mcp_oauth for this resource only), and the
  user's REST API token in any of the forms Pro accepts: "Token <key>", "Bearer <key>", "Bearer Token <key>"
  or the bare key. A 401 carries the RFC 9728 challenge that leads a client to the OAuth metadata.
* Every core tool is read-only and scoped by ``get_authorized_*`` for the token's user, so an assistant sees
  exactly what the user sees in the UI.
* The MCP toolsets (``mcp_toolsets.py``: Asset Hierarchy, Reporting, Dashboards) are each off until a superuser turns
  them on from the MCP Service page. Their read tools reuse the services the UI reads through. Their write tools also
  need the toolset's write switch and the ``mcp:write`` scope (a REST API token has it, an MCP OAuth token never does),
  call the UI's own services and permission checks, and are audited as diagnostics events. The endpoint is exempt from
  the read-only middleware (its reads must answer), so while read-only mode is on the write tools are not listed and a
  call is refused (and audited) before it runs.
* An Origin header, when a browser sends one, must be this site (DNS rebinding protection).

Protocol
--------
JSON-RPC 2.0 over POST (single messages and batches). ``initialize``, ``ping``, ``tools/list`` and
``tools/call`` are answered with ``application/json``; notifications get 202 with no body. There is no
server-initiated stream, so GET answers 405 as the Streamable HTTP transport allows. Sessions are not used.
"""
from __future__ import annotations

import datetime
import functools
import json
import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

import crum
from dateutil.relativedelta import relativedelta
from django.conf import settings
from django.db.models import Avg, Count, DateField, DurationField, ExpressionWrapper, F, Q
from django.db.models.functions import TruncMonth, TruncQuarter, TruncWeek
from django.http import Http404
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext_lazy
from rest_framework import exceptions
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import APIView

import dojo
from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.pro.archived import live
from dojo.pro.connectors.models import McpServiceSettings
from dojo.pro.explorer.rootcauses import root_causes
from dojo.pro.mcp_oauth.authentication import InsufficientScope, McpOAuthAuthentication
from dojo.pro.mcp_oauth.constants import MCP_SCOPE, MCP_WRITE_SCOPE
from dojo.pro.mcp_oauth.metadata import www_authenticate
from dojo.pro.prioritization.services import risk_scoring_available
from dojo.pro.read_only import read_only_mode_on
from dojo.pro.remediation.constants import ActionStatus, ActionType
from dojo.pro.remediation.queries import authorized_actions
from dojo.pro.remediation.services import OPEN_FINDING_Q
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.user.authentication import ExpiringTokenAuthentication

logger = logging.getLogger(__name__)

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_LIMIT = 100
DEFAULT_LIMIT = 25
TEXT_LIMIT = 4000
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
ACTION_FINDINGS_LIMIT = 100
MAX_WINDOW_DAYS = 3650
TREND_PERIODS = {"week": TruncWeek, "month": TruncMonth, "quarter": TruncQuarter}
MAX_TREND_PERIODS = 12
MAX_OFFSET = 10_000
MAX_ID = 2_147_483_647  # the id columns are 32-bit (DEFAULT_AUTO_FIELD is AutoField)

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def mcp_enabled() -> bool:
    # API tokens on for this instance: its System Settings, seeded from DD_API_TOKENS_ENABLED (upstream 3.6.0)
    return bool(get_behaviour_setting("API_TOKENS_ENABLED")) and McpServiceSettings.load().enabled


# --------------------------------------------------------------------------------------------------
# Tools (read-only, authorized for the token's user)
# --------------------------------------------------------------------------------------------------

class ToolError(Exception):

    """A tool call that cannot be answered; the message is returned to the assistant."""


def _limit(args: dict) -> int:
    return _bounded_int(args, "limit", DEFAULT_LIMIT, 1, MAX_LIMIT)


def _offset(args: dict) -> int:
    return _bounded_int(args, "offset", 0, 0, MAX_OFFSET)


def _int_arg(args: dict, name: str, *, required: bool = False) -> int | None:
    value = args.get(name)
    if value in {None, ""}:
        if required:
            msg = f"{name} is required"
            raise ToolError(msg)
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        msg = f"{name} must be an integer"
        raise ToolError(msg) from exc


def _text(value, limit: int = TEXT_LIMIT) -> str:
    value = value or ""
    return value if len(value) <= limit else value[:limit] + "… (truncated)"


def _severities(args: dict) -> list[str]:
    value = args.get("severity")
    if value is None or value in ("", []):
        return []
    values = value if isinstance(value, list) else [value]
    cleaned = [str(v).strip().capitalize() for v in values]
    if bad := [v for v in cleaned if v not in SEVERITIES]:
        msg = f"Unknown severity: {', '.join(bad)}. Use {', '.join(SEVERITIES)}."
        raise ToolError(msg)
    return cleaned


def _list_organizations(user, args, build_url):
    organizations = live(get_authorized_product_types(Permissions.Product_Type_View))
    if name := (args.get("name_contains") or "").strip():
        organizations = organizations.filter(name__icontains=name)
    total = organizations.count()
    offset, limit = _offset(args), _limit(args)
    rows = organizations.order_by("name")[offset:offset + limit]
    return {"count": total, "results": [
        {"id": o.id, "name": o.name, "critical": o.critical_product, "key": o.key_product,
         "url": build_url(reverse("view_product_type", args=[o.id]))} for o in rows]}


def _list_assets(user, args, build_url):
    assets = live(get_authorized_products(Permissions.Product_View, user)).select_related("prod_type")
    if (organization_id := _int_arg(args, "organization_id")) is not None:
        assets = assets.filter(prod_type_id=organization_id)
    if name := (args.get("name_contains") or "").strip():
        assets = assets.filter(name__icontains=name)
    total = assets.count()
    offset, limit = _offset(args), _limit(args)
    rows = list(assets.order_by("name")[offset:offset + limit])
    counts = {}
    if rows:
        counts = dict(live(get_authorized_findings(Permissions.Finding_View, user=user))
                      .filter(active=True, test__engagement__product__in=rows)
                      .order_by().values("test__engagement__product").annotate(n=Count("id"))
                      .values_list("test__engagement__product", "n"))
    return {"count": total, "results": [
        {"id": p.id, "name": p.name, "organization": p.prod_type.name, "organization_id": p.prod_type_id,
         "business_criticality": p.business_criticality or None, "active_findings": counts.get(p.id, 0),
         "url": build_url(reverse("view_product", args=[p.id]))} for p in rows]}


def _finding_summary(finding, build_url) -> dict:
    return {
        "id": finding.id, "title": finding.title, "severity": finding.severity, "active": finding.active,
        "verified": finding.verified, "false_positive": finding.false_p, "risk_accepted": finding.risk_accepted,
        "mitigated": finding.is_mitigated, "date": finding.date.isoformat() if finding.date else None,
        "cwe": finding.cwe or None, "component": finding.component_name or None,
        "component_version": finding.component_version or None, "file_path": finding.file_path or None,
        "epss_score": finding.epss_score, "known_exploited": finding.known_exploited,
        "asset": finding.test.engagement.product.name, "asset_id": finding.test.engagement.product_id,
        "engagement": finding.test.engagement.name, "test": str(finding.test),
        "scan_type": finding.test.test_type.name,
        "url": build_url(reverse("view_finding", args=[finding.id])),
    }


def _findings_queryset(user):
    return (live(get_authorized_findings(Permissions.Finding_View, user=user))
            .select_related("test__engagement__product", "test__test_type"))


def _search_findings(user, args, build_url):
    findings = _findings_queryset(user)
    active = args.get("active", True)
    if active is not None:
        findings = findings.filter(active=bool(active))
    if severities := _severities(args):
        findings = findings.filter(severity__in=severities)
    if (asset_id := _int_arg(args, "asset_id")) is not None:
        findings = findings.filter(test__engagement__product_id=asset_id)
    if title := (args.get("title_contains") or "").strip():
        findings = findings.filter(title__icontains=title)
    if vuln_id := (args.get("vulnerability_id") or "").strip():
        # The entity store (vulnerability_references) plus the legacy cve column; one row per finding
        findings = findings.filter(Q(vulnerability_references__vulnerability__vulnerability_id__iexact=vuln_id)
                                   | Q(cve__iexact=vuln_id)).distinct()
    if args.get("known_exploited") is True:
        findings = findings.filter(known_exploited=True)
    total = findings.count()
    offset, limit = _offset(args), _limit(args)
    rows = findings.order_by("-date", "-id").distinct()[offset:offset + limit]
    return {"count": total, "results": [_finding_summary(f, build_url) for f in rows]}


def _get_finding(user, args, build_url):
    finding_id = _int_arg(args, "finding_id", required=True)
    finding = (_findings_queryset(user).filter(pk=finding_id)
               .prefetch_related("vulnerability_references__vulnerability").first())
    if finding is None:
        msg = f"Finding {finding_id} does not exist or is not visible to you."
        raise ToolError(msg)
    data = _finding_summary(finding, build_url)
    data.update({
        "description": _text(finding.description), "mitigation": _text(finding.mitigation),
        "impact": _text(finding.impact), "references": _text(finding.references),
        "steps_to_reproduce": _text(finding.steps_to_reproduce), "cvssv3": finding.cvssv3 or None,
        "cvssv3_score": finding.cvssv3_score, "vulnerability_ids": finding.vulnerability_ids,
        "duplicate": finding.duplicate, "under_review": finding.under_review,
        "mitigated_date": finding.mitigated.isoformat() if finding.mitigated else None,
        "sla_expiration_date": finding.sla_expiration_date.isoformat() if finding.sla_expiration_date else None,
    })
    return data


def _finding_counts(user, args, build_url):
    findings = live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(active=True)
    if (asset_id := _int_arg(args, "asset_id")) is not None:
        findings = findings.filter(test__engagement__product_id=asset_id)
    if (organization_id := _int_arg(args, "organization_id")) is not None:
        findings = findings.filter(test__engagement__product__prod_type_id=organization_id)
    counts = dict(findings.order_by().values("severity").annotate(n=Count("id")).values_list("severity", "n"))
    by_severity = {severity: counts.get(severity, 0) for severity in SEVERITIES}
    return {"active_findings": sum(by_severity.values()), "by_severity": by_severity}


def _bounded_int(args: dict, name: str, default: int, low: int, high: int) -> int:
    value = _int_arg(args, name)
    if value is None:
        return default
    if not low <= value <= high:
        msg = f"{name} must be between {low} and {high}"
        raise ToolError(msg)
    return value


def _choice(args: dict, name: str, choices) -> str | None:
    value = args.get(name)
    if value in {None, ""}:
        return None
    if value not in choices:
        msg = f"Unknown {name}: {value}. Use {', '.join(choices)}."
        raise ToolError(msg)
    return value


def _bool_arg(args: dict, name: str, *, default: bool = False) -> bool:
    value = args.get(name, default)
    if value is None:
        return default
    if not isinstance(value, bool):
        msg = f"{name} must be true or false"
        raise ToolError(msg)
    return value


def _iso(value) -> str | None:
    return value.isoformat() if value else None


def _scoped_findings(user, args):
    """Findings the user may view, narrowed to one asset or organization when asked."""
    findings = live(get_authorized_findings(Permissions.Finding_View, user=user))
    if (asset_id := _int_arg(args, "asset_id")) is not None:
        findings = findings.filter(test__engagement__product_id=asset_id)
    if (organization_id := _int_arg(args, "organization_id")) is not None:
        findings = findings.filter(test__engagement__product__prod_type_id=organization_id)
    return findings.order_by()


def _period_start(day: datetime.date, period: str) -> datetime.date:
    if period == "week":
        return day - datetime.timedelta(days=day.weekday())
    if period == "month":
        return day.replace(day=1)
    return day.replace(month=3 * ((day.month - 1) // 3) + 1, day=1)


def _shift(start: datetime.date, period: str, n: int) -> datetime.date:
    if period == "week":
        return start + datetime.timedelta(weeks=n)
    return start + relativedelta(months=n * (1 if period == "month" else 3))


def _finding_trend(user, args, build_url):
    period = _choice(args, "period", tuple(TREND_PERIODS)) or "month"
    periods = _bounded_int(args, "periods", 4, 1, MAX_TREND_PERIODS)
    findings = _scoped_findings(user, args)
    if severities := _severities(args):
        findings = findings.filter(severity__in=severities)
    starts = [_shift(_period_start(timezone.localdate(), period), period, -n) for n in range(periods - 1, -1, -1)]
    first, after = starts[0], _shift(starts[-1], period, 1)
    trunc = TREND_PERIODS[period]
    opened = dict(findings.filter(duplicate=False, date__gte=first, date__lt=after)
                  .annotate(bucket=trunc("date")).values("bucket").annotate(n=Count("id"))
                  .values_list("bucket", "n"))
    closed = dict(findings.filter(is_mitigated=True, mitigated__date__gte=first, mitigated__date__lt=after)
                  .annotate(bucket=trunc("mitigated", output_field=DateField())).values("bucket")
                  .annotate(n=Count("id")).values_list("bucket", "n"))
    return {"period": period, "results": [
        {"start": start.isoformat(), "end": (_shift(start, period, 1) - datetime.timedelta(days=1)).isoformat(),
         "opened": opened.get(start, 0), "closed": closed.get(start, 0)} for start in starts]}


SLA_BUCKETS = ("breached", "due_7_days", "due_30_days", "on_track", "no_sla")


def _sla_bucket_filters(today: datetime.date) -> dict:
    in_7, in_30 = today + datetime.timedelta(days=7), today + datetime.timedelta(days=30)
    return {
        "breached": Q(sla_expiration_date__lt=today),
        "due_7_days": Q(sla_expiration_date__gte=today, sla_expiration_date__lte=in_7),
        "due_30_days": Q(sla_expiration_date__gt=in_7, sla_expiration_date__lte=in_30),
        "on_track": Q(sla_expiration_date__gt=in_30),
        "no_sla": Q(sla_expiration_date__isnull=True),
    }


def _sla_summary(user, args, build_url):
    window_days = _bounded_int(args, "window_days", 90, 1, MAX_WINDOW_DAYS)
    findings = _scoped_findings(user, args)
    today = timezone.localdate()
    rows = (findings.filter(active=True).values("severity")
            .annotate(**{bucket: Count("id", filter=q) for bucket, q in _sla_bucket_filters(today).items()}))
    by_severity = {severity: dict.fromkeys(SLA_BUCKETS, 0) for severity in SEVERITIES}
    for row in rows:
        if row["severity"] in by_severity:
            by_severity[row["severity"]] = {bucket: row[bucket] for bucket in SLA_BUCKETS}
    closed = findings.filter(is_mitigated=True,
                             mitigated__date__gte=today - datetime.timedelta(days=window_days)).aggregate(
        closed_in_window=Count("id"),
        closed_with_sla=Count("id", filter=Q(sla_expiration_date__isnull=False)),
        closed_within_sla=Count("id", filter=Q(sla_expiration_date__isnull=False,
                                               mitigated__date__lte=F("sla_expiration_date"))))
    with_sla = closed["closed_with_sla"]
    return {
        "active": {bucket: sum(counts[bucket] for counts in by_severity.values()) for bucket in SLA_BUCKETS},
        "by_severity": by_severity, "window_days": window_days, **closed,
        "closed_within_sla_pct": round(100 * closed["closed_within_sla"] / with_sla, 1) if with_sla else None,
    }


def _scanner_summary(user, args, build_url):
    window_days = _bounded_int(args, "window_days", 90, 1, MAX_WINDOW_DAYS)
    findings = _scoped_findings(user, args)
    if name := (args.get("name_contains") or "").strip():
        findings = findings.filter(test__test_type__name__icontains=name)
    fixed = Q(is_mitigated=True, mitigated__date__gte=timezone.localdate() - datetime.timedelta(days=window_days))
    groups = (findings.values("test__test_type__name").annotate(
        n_total=Count("id"),
        n_active=Count("id", filter=Q(active=True)),
        n_active_critical_high=Count("id", filter=Q(active=True, severity__in=("Critical", "High"))),
        n_verified=Count("id", filter=Q(verified=True)),
        n_false_positive=Count("id", filter=Q(false_p=True)),
        n_mitigated_in_window=Count("id", filter=fixed),
        time_to_fix=Avg(ExpressionWrapper(F("mitigated__date") - F("date"), output_field=DurationField()),
                        filter=fixed),
    ))
    total = groups.count()
    offset, limit = _offset(args), _limit(args)
    rows = groups.order_by("test__test_type__name")[offset:offset + limit]
    return {"count": total, "window_days": window_days, "results": [
        {"scanner": row["test__test_type__name"], "findings": row["n_total"], "active": row["n_active"],
         "active_critical_high": row["n_active_critical_high"], "verified": row["n_verified"],
         "false_positive": row["n_false_positive"], "mitigated_in_window": row["n_mitigated_in_window"],
         "mean_days_to_fix": (round(row["time_to_fix"].total_seconds() / 86400, 1)
                              if row["time_to_fix"] is not None else None)} for row in rows]}


def _action_row(action, build_url, *, with_risk: bool) -> dict:
    return {
        "id": action.id, "title": action.title, "action_type": action.action_type, "status": action.status,
        "suppressed": action.suppressed, "asset": action.product.name, "asset_id": action.product_id,
        "component": action.component_name or None, "target_version": action.target_version or None,
        "open_findings": action.open_findings, "max_severity": action.max_severity or None,
        "max_risk": action.max_risk if with_risk else None, "due_date": _iso(action.due_date),
        "url": build_url(reverse("pro_remediation_action", args=[action.id])),
    }


def _list_remediation_actions(user, args, build_url):
    actions = authorized_actions(user).select_related("product")
    if (asset_id := _int_arg(args, "asset_id")) is not None:
        actions = actions.filter(product_id=asset_id)
    status = _choice(args, "status", ActionStatus.values)
    if action_type := _choice(args, "action_type", ActionType.values):
        actions = actions.filter(action_type=action_type)
    if status:
        actions = actions.filter(status=status)
    elif not _bool_arg(args, "include_complete"):
        actions = actions.exclude(status=ActionStatus.COMPLETE)
    total = actions.count()
    offset, limit = _offset(args), _limit(args)
    rows = actions.order_by("severity_rank", F("due_date").asc(nulls_last=True), "id")[offset:offset + limit]
    with_risk = risk_scoring_available()
    return {"count": total, "results": [_action_row(action, build_url, with_risk=with_risk) for action in rows]}


def _get_remediation_action(user, args, build_url):
    action_id = _int_arg(args, "action_id", required=True)
    action = authorized_actions(user).select_related("product").filter(pk=action_id).first()
    if action is None:
        msg = f"Remediation action {action_id} does not exist or is not visible to you."
        raise ToolError(msg)
    members = list(live(get_authorized_findings(Permissions.Finding_View, user=user))
                   .filter(OPEN_FINDING_Q, pro_remediation_membership__action=action)
                   .prefetch_related("vulnerability_references__vulnerability")
                   .order_by("numerical_severity", "id")[:ACTION_FINDINGS_LIMIT + 1])
    data = _action_row(action, build_url, with_risk=risk_scoring_available())
    data.update({
        "rationale_text": _text(action.rationale_text), "solution": _text(action.solution),
        "current_versions": action.current_versions, "target_alternatives": action.target_alternatives,
        "major_upgrade": action.major_upgrade, "scope_type": action.scope_type, "scope_label": action.scope_label,
        "scope_detail": action.scope_detail, "findings_truncated": len(members) > ACTION_FINDINGS_LIMIT,
        "findings": [
            {"id": f.id, "title": f.title, "severity": f.severity, "component": f.component_name or None,
             "component_version": f.component_version or None, "file_path": f.file_path or None,
             "line": f.line, "cwe": f.cwe or None, "vulnerability_ids": f.vulnerability_ids,
             "url": build_url(reverse("view_finding", args=[f.id]))}
            for f in members[:ACTION_FINDINGS_LIMIT]],
    })
    return data


def _list_root_causes(user, args, build_url):
    rows, _order = root_causes(user, search=(args.get("search") or "").strip())
    limit = _limit(args)
    return {"count": len(rows), "results": [
        {"identity_key": row["identity_key"], "kind": row["cause_type"], "label": row["display_name"],
         "active": row["active_member_count"], "assets": row["product_count"],
         "organizations": row["organization_count"], "cves": row["cve_count"],
         "score": row["max_priority"] if row["score_basis"] == "priority" else row["severity_score"],
         "score_basis": row["score_basis"]} for row in rows[:limit]]}


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    input_schema: dict
    handler: Any
    toolset: str = ""  # "" for a core tool; else a key of TOOLSETS
    write: bool = False

    def describe(self) -> dict:
        annotations = {"readOnlyHint": not self.write, "openWorldHint": False}
        if self.write:
            annotations.update({"destructiveHint": False, "idempotentHint": False})
        return {"name": self.name, "title": self.title, "description": self.description,
                "inputSchema": self.input_schema, "annotations": annotations}


_PAGING = {
    "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": DEFAULT_LIMIT},
    "offset": {"type": "integer", "minimum": 0, "maximum": MAX_OFFSET, "default": 0},
}
_ID = {"type": "integer", "minimum": 1, "maximum": MAX_ID}

TOOLS: tuple[Tool, ...] = (
    Tool("list_organizations", "List organizations",
         "Organizations (product types) visible to you, with their ids.",
         {"type": "object", "properties": {"name_contains": {"type": "string"}, **_PAGING}}, _list_organizations),
    Tool("list_assets", "List assets",
         "Assets (products) visible to you, with their organization and their number of active findings.",
         {"type": "object", "properties": {"organization_id": _ID,
                                           "name_contains": {"type": "string"}, **_PAGING}}, _list_assets),
    Tool("search_findings", "Search findings",
         "Findings visible to you, newest first. Active findings only unless active is false or null.",
         {"type": "object", "properties": {
             "severity": {"type": "array", "items": {"type": "string", "enum": list(SEVERITIES)}},
             "active": {"type": ["boolean", "null"], "default": True},
             "asset_id": _ID, "title_contains": {"type": "string"},
             "vulnerability_id": {"type": "string", "description": "A CVE or other vulnerability id."},
             "known_exploited": {"type": "boolean", "description": "Only findings in the CISA KEV catalog."},
             **_PAGING}}, _search_findings),
    Tool("get_finding", "Get a finding",
         "One finding visible to you, with its description, mitigation and references.",
         {"type": "object", "properties": {"finding_id": _ID}, "required": ["finding_id"]},
         _get_finding),
    Tool("count_active_findings", "Count active findings",
         "Active findings visible to you, by severity, optionally for one asset or organization.",
         {"type": "object", "properties": {"asset_id": _ID, "organization_id": _ID}},
         _finding_counts),
    Tool("finding_trend", "Finding trend",
         "Findings opened (non-duplicate, by finding date) and closed (mitigated, by mitigation date) in each of "
         "the last periods, the current one included. No backlog series is available: DefectDojo keeps no history "
         "of past finding states.",
         {"type": "object", "properties": {
             "period": {"type": "string", "enum": list(TREND_PERIODS), "default": "month"},
             "periods": {"type": "integer", "minimum": 1, "maximum": MAX_TREND_PERIODS, "default": 4},
             "asset_id": _ID, "organization_id": _ID,
             "severity": {"type": "array", "items": {"type": "string", "enum": list(SEVERITIES)}}}},
         _finding_trend),
    Tool("sla_summary", "SLA summary",
         "Active findings by SLA state (breached, due within 7 or 30 days, on track, no SLA), overall and by "
         "severity, and the findings closed in the last window_days with how many closed by their SLA date. "
         "closed_within_sla_pct is over closed findings that had an SLA date, and null when there were none.",
         {"type": "object", "properties": {
             "asset_id": _ID, "organization_id": _ID,
             "window_days": {"type": "integer", "minimum": 1, "maximum": MAX_WINDOW_DAYS, "default": 90}}},
         _sla_summary),
    Tool("scanner_summary", "Scanner summary",
         "One row per scanner (test type): findings reported, active, active Critical and High, verified and false "
         "positive (any status), mitigated in the last window_days, and the mean days from finding date to "
         "mitigation over that window (null when nothing was mitigated). DefectDojo holds no licence or "
         "running-cost data.",
         {"type": "object", "properties": {
             "asset_id": _ID, "organization_id": _ID,
             "window_days": {"type": "integer", "minimum": 1, "maximum": MAX_WINDOW_DAYS, "default": 90},
             "name_contains": {"type": "string"}, **_PAGING}},
         _scanner_summary),
    Tool("list_remediation_actions", "List remediation actions",
         "Remediation Center actions (one fix that resolves a group of findings) on assets visible to you, most "
         "severe first. Complete actions are left out unless include_complete is true or status asks for them.",
         {"type": "object", "properties": {
             "asset_id": _ID, "status": {"type": "string", "enum": list(ActionStatus.values)},
             "action_type": {"type": "string", "enum": list(ActionType.values)},
             "include_complete": {"type": "boolean", "default": False}, **_PAGING}},
         _list_remediation_actions),
    Tool("get_remediation_action", "Get a remediation action",
         f"One remediation action visible to you, with its rationale, solution, versions and scope, and up to "
         f"{ACTION_FINDINGS_LIMIT} of its open findings.",
         {"type": "object", "properties": {"action_id": _ID}, "required": ["action_id"]},
         _get_remediation_action),
    Tool("list_root_causes", "List root causes",
         "Root causes (a vulnerable component version, or a CVE no single component covers) across the active "
         "findings visible to you, highest score first. score is the highest risk priority when findings are "
         "scored, otherwise a severity score (score_basis says which).",
         {"type": "object", "properties": {
             "search": {"type": "string"},
             "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": DEFAULT_LIMIT}}},
         _list_root_causes),
)
TOOLS_BY_NAME = {tool.name: tool for tool in TOOLS}

_JSON_TYPES = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "array": list,
               "object": dict, "null": type(None)}
_TYPE_WORDS = {"string": "a string", "integer": "an integer", "number": "a number", "boolean": "true or false",
               "array": "an array", "object": "an object", "null": "null"}


def _is_json_type(value, type_name: str) -> bool:
    if type_name in {"integer", "number"} and isinstance(value, bool):
        return False  # bool is an int subclass in Python, never a JSON number
    return isinstance(value, _JSON_TYPES[type_name])


def _within(value, low, high) -> bool:
    return (low is None or value >= low) and (high is None or value <= high)


def _check_type(path: str, value, schema: dict) -> None:
    declared = schema.get("type")
    if declared is not None:
        names = [declared] if isinstance(declared, str) else list(declared)
        if not any(_is_json_type(value, name) for name in names):
            msg = f"{path} must be {' or '.join(_TYPE_WORDS[name] for name in names)}"
            raise ToolError(msg)
    if isinstance(value, str) and "maxLength" in schema and len(value) > schema["maxLength"]:
        msg = f"{path} must be at most {schema['maxLength']} characters"
        raise ToolError(msg)
    if _is_json_type(value, "integer") and not _within(value, schema.get("minimum"), schema.get("maximum")):
        low, high = schema.get("minimum"), schema.get("maximum")
        bounds = (f"between {low} and {high}" if low is not None and high is not None
                  else f"at least {low}" if low is not None else f"at most {high}")
        msg = f"{path} must be {bounds}"
        raise ToolError(msg)
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            _check_type(f"{path}[{index}]", item, schema["items"])


def validate_arguments(schema: dict, arguments: dict) -> None:
    """
    Check arguments against a tool's inputSchema: required names, JSON types (array items included), the minimum and
    maximum of integers (so no out-of-range id or offset reaches the database), the maxLength of strings and, when the
    schema sets additionalProperties to false, unknown names. Enums stay with the handlers, which normalise them
    (severity case).
    """
    properties = schema.get("properties", {})
    for name in schema.get("required", ()):
        if name not in arguments:
            msg = f"{name} is required"
            raise ToolError(msg)
    if schema.get("additionalProperties", True) is False and (unknown := sorted(set(arguments) - set(properties))):
        msg = f"Unknown argument: {', '.join(map(str, unknown))}"
        raise ToolError(msg)
    for name, value in arguments.items():
        if name in properties:
            _check_type(name, value, properties[name])


# --------------------------------------------------------------------------------------------------
# JSON-RPC
# --------------------------------------------------------------------------------------------------

def _error(message_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}}


def _result(message_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def _initialize(params: dict) -> dict:
    requested = params.get("protocolVersion")
    version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
    return {
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": "DefectDojo", "title": "DefectDojo", "version": dojo.__version__},
        "instructions": "Read-only access to the DefectDojo findings, assets and organizations the token's user "
                        "is authorized to view, with finding trends, SLA status and per-scanner summaries, the "
                        "Remediation Center's remediation actions (one fix for a group of findings) and root "
                        "causes (vulnerable components and CVEs shared across findings). Every finding, asset, "
                        "organization and action carries a url to the item in DefectDojo.",
    }


def site_url_builder():
    """A build_url for callers with no request (Celery, the shell): joins settings.SITE_URL with the path."""
    base = (getattr(settings, "SITE_URL", "") or "").rstrip("/") + "/"

    def build_url(path):
        return urljoin(base, path.lstrip("/"))

    return build_url


# --------------------------------------------------------------------------------------------------
# Toolsets: which toolset tools a caller may list and run
# --------------------------------------------------------------------------------------------------

TOOLSETS = {"hierarchy": gettext_lazy("Asset Hierarchy"), "reporting": gettext_lazy("Reporting"),
            "dashboards": gettext_lazy("Dashboards")}


def toolset_tools() -> tuple[Tool, ...]:
    from dojo.pro.connectors.mcp_toolsets import TOOLSET_TOOLS  # noqa: PLC0415 -- lazy import, the toolsets import this module
    return TOOLSET_TOOLS


@functools.cache
def _toolset_tools_by_name() -> dict:
    return {tool.name: tool for tool in toolset_tools()}


def find_tool(name) -> Tool | None:
    return TOOLS_BY_NAME.get(name) or _toolset_tools_by_name().get(name)


@dataclass(frozen=True)
class Access:

    """
    The toolsets turned on, those whose write tools are on, the caller's scopes and whether read-only mode is on (read
    once per request).
    """

    toolsets: frozenset = frozenset()
    write_toolsets: frozenset = frozenset()
    scopes: frozenset = frozenset({MCP_SCOPE})
    read_only: bool = False

    def refusal(self, tool: Tool) -> str | None:
        """Why the caller may not list or run ``tool``; None when they may (every core tool)."""
        if not tool.toolset:
            return None
        label = TOOLSETS[tool.toolset]
        if tool.toolset not in self.toolsets:
            return f"The {label} toolset is turned off on the MCP Service page."
        if tool.write and tool.toolset not in self.write_toolsets:
            return f"The {label} write tools are turned off on the MCP Service page."
        if tool.write and self.read_only:
            return read_only_refusal(tool)
        if tool.write and MCP_WRITE_SCOPE not in self.scopes:
            return (f"{tool.name} changes data and needs a token with the {MCP_WRITE_SCOPE} scope. MCP OAuth tokens carry "
                    f"{MCP_SCOPE} only: use your REST API token.")
        return None

    def tools(self) -> list[Tool]:
        return [*TOOLS, *(tool for tool in toolset_tools() if self.refusal(tool) is None)]


def tool_access(scopes=(MCP_SCOPE,)) -> Access:
    """The Access of a caller holding ``scopes``, from the switches on the MCP Service page."""
    row = McpServiceSettings.load()
    enabled = frozenset(key for key in TOOLSETS if getattr(row, f"{key}_tools"))
    return Access(toolsets=enabled, write_toolsets=frozenset(key for key in enabled if getattr(row, f"{key}_write_tools")),
                  scopes=frozenset(scopes), read_only=read_only_mode_on())


def read_only_refusal(tool: Tool) -> str:
    return (f"Read-only mode is on: {tool.name} changes data and is refused until a superuser turns read-only mode off "
            "in System Settings.")


def _audit_write(user, tool: Tool, arguments, *, ok: bool, outcome: str) -> None:
    """A diagnostics event for one write tool call, done or refused (record_event never raises)."""
    from dojo.pro.diagnostics.constants import Source, Status, Trigger  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- lazy import, avoids circular dependency

    record_event(source=Source.SYSTEM, provider="MCP", operation=f"mcp {tool.name}",
                 status=Status.SUCCESS if ok else Status.FAILED, trigger=Trigger.API, actor=user,
                 summary=f"MCP {tool.name} {'done' if ok else 'refused'} for {getattr(user, 'username', '')}",
                 detail={"tool": tool.name, "toolset": tool.toolset, "arguments": arguments},
                 detail_message=outcome)


def run_tool(user, name, arguments, *, build_url, access: Access | None = None) -> dict:
    """
    Run one tool as ``user`` and return its data. Raises ToolError for an unknown tool, bad arguments, or a toolset
    tool ``access`` refuses.

    The in-process entry point (the Sensei agent, the shell): the handler sees exactly what ``user`` may view. Without
    ``access`` the stored switches apply with the mcp:read scope only, so an in-process caller never runs a write tool.
    """
    tool = find_tool(name)
    if tool is None:
        msg = f"Unknown tool: {name}"
        raise ToolError(msg)
    if access is None:
        access = tool_access()
    if arguments is None:
        arguments = {}
    if not tool.write:
        return _run(user, tool, arguments, build_url, access)
    try:
        data = _run(user, tool, arguments, build_url, access)
    except ToolError as exc:
        _audit_write(user, tool, arguments, ok=False, outcome=str(exc))
        raise
    except Exception as exc:
        _audit_write(user, tool, arguments, ok=False, outcome=f"Internal error ({type(exc).__name__})")
        raise
    _audit_write(user, tool, arguments, ok=True, outcome=json.dumps(data, default=str)[:TEXT_LIMIT])
    return data


def _run(user, tool: Tool, arguments, build_url, access: Access) -> dict:
    if (reason := access.refusal(tool)) is not None:
        raise ToolError(reason)
    if tool.write and read_only_mode_on():  # read fresh: an Access may be built by hand or before the mode changed
        raise ToolError(read_only_refusal(tool))
    if not isinstance(arguments, dict):
        msg = "arguments must be an object"
        raise ToolError(msg)
    validate_arguments(tool.input_schema, arguments)
    with crum.impersonate(user):
        return tool.handler(user, arguments, build_url)


def _call_tool(user, params: dict, build_url, access: Access) -> dict:
    name = params.get("name")
    if find_tool(name) is None:
        msg = f"Unknown tool: {name}"
        raise ValueError(msg)
    arguments = params.get("arguments") or {}
    if not isinstance(arguments, dict):
        msg = "arguments must be an object"
        raise TypeError(msg)
    try:
        data = run_tool(user, name, arguments, build_url=build_url, access=access)
    except ToolError as exc:
        return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
    return {"content": [{"type": "text", "text": json.dumps(data, default=str)}], "structuredContent": data,
            "isError": False}


def handle_message(user, message, build_url, access: Access | None = None) -> dict | None:
    """
    Answer one JSON-RPC message; None for a notification (or a response sent by the client). ``access``: what the
    caller may use of the toolsets (by default the stored switches with the mcp:read scope).
    """
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, INVALID_REQUEST, "Invalid JSON-RPC 2.0 message")
    method = message.get("method")
    if "id" not in message:
        return None  # a notification (notifications/initialized, notifications/cancelled, ...)
    message_id = message["id"]
    if not isinstance(method, str):
        return None if ("result" in message or "error" in message) else _error(message_id, INVALID_REQUEST,
                                                                               "Missing method")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return _error(message_id, INVALID_PARAMS, "params must be an object")
    try:
        if method == "initialize":
            return _result(message_id, _initialize(params))
        if method == "ping":
            return _result(message_id, {})
        if method == "tools/list":
            access = access or tool_access()
            return _result(message_id, {"tools": [tool.describe() for tool in access.tools()]})
        if method == "tools/call":
            return _result(message_id, _call_tool(user, params, build_url, access or tool_access()))
    except (TypeError, ValueError) as exc:
        return _error(message_id, INVALID_PARAMS, str(exc))
    except Exception:
        logger.exception("MCP: %s failed", method)
        return _error(message_id, INTERNAL_ERROR, "Internal error")
    return _error(message_id, METHOD_NOT_FOUND, f"Method not found: {method}")


# --------------------------------------------------------------------------------------------------
# HTTP endpoint
# --------------------------------------------------------------------------------------------------

class McpTokenAuthentication(ExpiringTokenAuthentication):

    """The REST API token as the last part of the Authorization header: Token, Bearer, Bearer Token or bare."""

    def authenticate(self, request):
        # The same gate as ExpiringTokenAuthentication.authenticate, which this method replaces
        if not get_behaviour_setting("API_TOKENS_ENABLED"):
            return None
        header = request.headers.get("Authorization", "").strip()
        if not header:
            return None
        parts = header.split()
        if len(parts) > 1 and parts[0].lower() not in {"bearer", "token"}:
            return None
        if len(parts) == 3 and parts[1].lower() != "token":
            msg = "Invalid token header."
            raise exceptions.AuthenticationFailed(msg)
        if len(parts) > 3:
            msg = "Invalid token header."
            raise exceptions.AuthenticationFailed(msg)
        return self.authenticate_credentials(parts[-1])

    def authenticate_header(self, request):
        return www_authenticate()


class McpEndpoint(APIView):
    # OAuth first: a bearer value that is not an OAuth access token falls through to the REST API token
    authentication_classes = (McpOAuthAuthentication, McpTokenAuthentication)
    permission_classes = (IsAuthenticated,)
    renderer_classes = (JSONRenderer,)
    parser_classes = ()  # the body is read as JSON-RPC below
    schema = None  # not part of the REST API schema
    http_method_names = ["post", "get", "delete", "options"]

    def initial(self, request, *args, **kwargs):
        if not mcp_enabled():
            raise Http404
        origin = request.headers.get("Origin")
        if origin and not url_has_allowed_host_and_scheme(origin, allowed_hosts={request.get_host()}):
            msg = "Origin not allowed"
            raise exceptions.PermissionDenied(msg)
        super().initial(request, *args, **kwargs)

    def handle_exception(self, exc):
        response = super().handle_exception(exc)
        if isinstance(exc, InsufficientScope):
            response["WWW-Authenticate"] = www_authenticate("insufficient_scope")
        return response

    @staticmethod
    def scopes(request):
        """An MCP OAuth token's own scopes; the REST API token is the user's full API access (it writes there too)."""
        if isinstance(request.successful_authenticator, McpOAuthAuthentication):
            return request.auth.scope.split()
        return (MCP_SCOPE, MCP_WRITE_SCOPE)

    def get(self, request, *args, **kwargs):
        # No server-initiated stream is offered (Streamable HTTP lets a server answer 405 here)
        return Response(status=405, headers={"Allow": "POST"})

    def delete(self, request, *args, **kwargs):
        return Response(status=405, headers={"Allow": "POST"})

    def post(self, request, *args, **kwargs):
        try:
            payload = json.loads(request.body or b"")
        except (ValueError, UnicodeDecodeError):
            return Response(_error(None, PARSE_ERROR, "Parse error"), status=400)

        def build_url(path):
            return request.build_absolute_uri(path)

        access = tool_access(self.scopes(request))
        if isinstance(payload, list):
            if not payload:
                return Response(_error(None, INVALID_REQUEST, "Empty batch"), status=400)
            responses = [r for r in (handle_message(request.user, m, build_url, access) for m in payload)
                         if r is not None]
            if not responses:
                return Response(status=202)
            return Response(responses)
        response = handle_message(request.user, payload, build_url, access)
        if response is None:
            return Response(status=202)
        return Response(response, status=400 if response.get("error", {}).get("code") in
                        {PARSE_ERROR, INVALID_REQUEST} else 200)
