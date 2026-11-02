"""
DefectDojo MCP service: a read-only Model Context Protocol server over Streamable HTTP (JSON responses).

Security model
--------------
* Off by default; an instance superuser turns it on from the MCP Service page. While it is off the endpoint
  answers 404 to everyone.
* Authentication is the user's REST API token only (no session, no basic auth), so a cross-site request
  cannot ride a browser session and the endpoint needs no CSRF exemption of its own (DRF exempts token-only
  views because they carry no ambient credentials). The token is read from the Authorization header in any of
  the forms Pro accepts: "Token <key>", "Bearer <key>", "Bearer Token <key>" or the bare key.
* Every tool is read-only and scoped by ``get_authorized_*`` for the token's user, so an assistant sees
  exactly what the user sees in the UI.
* An Origin header, when a browser sends one, must be this site (DNS rebinding protection).

Protocol
--------
JSON-RPC 2.0 over POST (single messages and batches). ``initialize``, ``ping``, ``tools/list`` and
``tools/call`` are answered with ``application/json``; notifications get 202 with no body. There is no
server-initiated stream, so GET answers 405 as the Streamable HTTP transport allows. Sessions are not used.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

import crum
from django.conf import settings
from django.db.models import Count, Q
from django.http import Http404
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from rest_framework import exceptions
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import APIView

import dojo
from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.pro.connectors.models import McpServiceSettings
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types
from dojo.user.authentication import ExpiringTokenAuthentication

logger = logging.getLogger(__name__)

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_LIMIT = 100
DEFAULT_LIMIT = 25
TEXT_LIMIT = 4000
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def mcp_enabled() -> bool:
    return bool(getattr(settings, "API_TOKENS_ENABLED", True)) and McpServiceSettings.load().enabled


# --------------------------------------------------------------------------------------------------
# Tools (read-only, authorized for the token's user)
# --------------------------------------------------------------------------------------------------

class ToolError(Exception):

    """A tool call that cannot be answered; the message is returned to the assistant."""


def _limit(args: dict) -> int:
    try:
        value = int(args.get("limit", DEFAULT_LIMIT))
    except (TypeError, ValueError) as exc:
        msg = "limit must be an integer"
        raise ToolError(msg) from exc
    return max(1, min(value, MAX_LIMIT))


def _offset(args: dict) -> int:
    try:
        return max(0, int(args.get("offset", 0)))
    except (TypeError, ValueError) as exc:
        msg = "offset must be an integer"
        raise ToolError(msg) from exc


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
    organizations = get_authorized_product_types(Permissions.Product_Type_View)
    if name := (args.get("name_contains") or "").strip():
        organizations = organizations.filter(name__icontains=name)
    total = organizations.count()
    offset, limit = _offset(args), _limit(args)
    rows = organizations.order_by("name")[offset:offset + limit]
    return {"count": total, "results": [
        {"id": o.id, "name": o.name, "critical": o.critical_product, "key": o.key_product,
         "url": build_url(reverse("view_product_type", args=[o.id]))} for o in rows]}


def _list_assets(user, args, build_url):
    assets = get_authorized_products(Permissions.Product_View, user).select_related("prod_type")
    if (organization_id := _int_arg(args, "organization_id")) is not None:
        assets = assets.filter(prod_type_id=organization_id)
    if name := (args.get("name_contains") or "").strip():
        assets = assets.filter(name__icontains=name)
    total = assets.count()
    offset, limit = _offset(args), _limit(args)
    rows = list(assets.order_by("name")[offset:offset + limit])
    counts = {}
    if rows:
        counts = dict(get_authorized_findings(Permissions.Finding_View, user=user)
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
    return (get_authorized_findings(Permissions.Finding_View, user=user)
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
    findings = get_authorized_findings(Permissions.Finding_View, user=user).filter(active=True)
    if (asset_id := _int_arg(args, "asset_id")) is not None:
        findings = findings.filter(test__engagement__product_id=asset_id)
    if (organization_id := _int_arg(args, "organization_id")) is not None:
        findings = findings.filter(test__engagement__product__prod_type_id=organization_id)
    counts = dict(findings.order_by().values("severity").annotate(n=Count("id")).values_list("severity", "n"))
    by_severity = {severity: counts.get(severity, 0) for severity in SEVERITIES}
    return {"active_findings": sum(by_severity.values()), "by_severity": by_severity}


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    input_schema: dict
    handler: Any

    def describe(self) -> dict:
        return {"name": self.name, "title": self.title, "description": self.description,
                "inputSchema": self.input_schema, "annotations": {"readOnlyHint": True, "openWorldHint": False}}


_PAGING = {
    "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": DEFAULT_LIMIT},
    "offset": {"type": "integer", "minimum": 0, "default": 0},
}

TOOLS: tuple[Tool, ...] = (
    Tool("list_organizations", "List organizations",
         "Organizations (product types) visible to you, with their ids.",
         {"type": "object", "properties": {"name_contains": {"type": "string"}, **_PAGING}}, _list_organizations),
    Tool("list_assets", "List assets",
         "Assets (products) visible to you, with their organization and their number of active findings.",
         {"type": "object", "properties": {"organization_id": {"type": "integer"},
                                           "name_contains": {"type": "string"}, **_PAGING}}, _list_assets),
    Tool("search_findings", "Search findings",
         "Findings visible to you, newest first. Active findings only unless active is false or null.",
         {"type": "object", "properties": {
             "severity": {"type": "array", "items": {"type": "string", "enum": list(SEVERITIES)}},
             "active": {"type": ["boolean", "null"], "default": True},
             "asset_id": {"type": "integer"}, "title_contains": {"type": "string"},
             "vulnerability_id": {"type": "string", "description": "A CVE or other vulnerability id."},
             "known_exploited": {"type": "boolean", "description": "Only findings in the CISA KEV catalog."},
             **_PAGING}}, _search_findings),
    Tool("get_finding", "Get a finding",
         "One finding visible to you, with its description, mitigation and references.",
         {"type": "object", "properties": {"finding_id": {"type": "integer"}}, "required": ["finding_id"]},
         _get_finding),
    Tool("count_active_findings", "Count active findings",
         "Active findings visible to you, by severity, optionally for one asset or organization.",
         {"type": "object", "properties": {"asset_id": {"type": "integer"}, "organization_id": {"type": "integer"}}},
         _finding_counts),
)
TOOLS_BY_NAME = {tool.name: tool for tool in TOOLS}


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
                        "is authorized to view. Every result carries a url to the item in DefectDojo.",
    }


def _call_tool(user, params: dict, build_url) -> dict:
    name = params.get("name")
    tool = TOOLS_BY_NAME.get(name)
    if tool is None:
        msg = f"Unknown tool: {name}"
        raise ValueError(msg)
    arguments = params.get("arguments") or {}
    if not isinstance(arguments, dict):
        msg = "arguments must be an object"
        raise TypeError(msg)
    try:
        with crum.impersonate(user):
            data = tool.handler(user, arguments, build_url)
    except ToolError as exc:
        return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
    return {"content": [{"type": "text", "text": json.dumps(data, default=str)}], "structuredContent": data,
            "isError": False}


def handle_message(user, message, build_url) -> dict | None:
    """Answer one JSON-RPC message; None for a notification (or a response sent by the client)."""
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
            return _result(message_id, {"tools": [tool.describe() for tool in TOOLS]})
        if method == "tools/call":
            return _result(message_id, _call_tool(user, params, build_url))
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
        return 'Bearer realm="DefectDojo MCP"'


class McpEndpoint(APIView):
    authentication_classes = (McpTokenAuthentication,)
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

        if isinstance(payload, list):
            if not payload:
                return Response(_error(None, INVALID_REQUEST, "Empty batch"), status=400)
            responses = [r for r in (handle_message(request.user, m, build_url) for m in payload) if r is not None]
            if not responses:
                return Response(status=202)
            return Response(responses)
        response = handle_message(request.user, payload, build_url)
        if response is None:
            return Response(status=202)
        return Response(response, status=400 if response.get("error", {}).get("code") in
                        {PARSE_ERROR, INVALID_REQUEST} else 200)
