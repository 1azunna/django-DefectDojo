"""
SonarQube connector parser: the JSON report SonarQubeFetcher writes (issues and hotspots, each tagged ``dd_kind``).

Severity follows the OSS SonarQube API importer upstream removed in 3.6.0: an issue's BLOCKER, CRITICAL, MAJOR, MINOR
and INFO become Critical, High, Medium, Low and Info; a hotspot's vulnerabilityProbability CRITICAL, HIGH, MEDIUM and
LOW become the same-named severity, anything else Info. ``unique_id_from_tool`` is the issue key, and
``hotspot:<key>`` for a hotspot, as that importer set them, so tests it imported reimport by the same keys.
"""
from __future__ import annotations

import json
import pathlib
import urllib.parse
from typing import TYPE_CHECKING

import dateutil.parser
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.models import Finding

if TYPE_CHECKING:
    from dojo.models import Test

SCAN_SONARQUBE = "SonarQube - Connectors Import"
TITLE_MAX = 511
ISSUE_SEVERITIES = {"BLOCKER": "Critical", "CRITICAL": "High", "MAJOR": "Medium", "MINOR": "Low", "INFO": "Info"}
HOTSPOT_SEVERITIES = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
HOTSPOT_CONFIDENCE = {"HIGH": 1, "MEDIUM": 4, "LOW": 7}
ISSUE_TAGS = {"VULNERABILITY": "vulnerability", "BUG": "bug", "CODE_SMELL": "code_smell"}


def _text(value) -> str:
    return value if isinstance(value, str) else ""


def _line(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _date(value):
    try:
        return dateutil.parser.parse(value).date()
    except (TypeError, ValueError, OverflowError):
        return timezone.now().date()


def _title(message: str, fallback: str) -> str:
    title = message.strip() or fallback
    return title if len(title) <= TITLE_MAX else title[: TITLE_MAX - 3] + "..."


def _file_path(component: str, project: str) -> str:
    """``<project>:<path>`` is how SonarQube names a file component; the path is the part after the project key."""
    if project and component.startswith(f"{project}:"):
        return component[len(project) + 1:]
    return component


def _link(server: str, path: str, **params) -> str:
    if not server.startswith("https://"):
        return ""
    return f"{server}/{path}?{urllib.parse.urlencode(params)}"


class SonarQubeConnectorParser:

    def __init__(self, options: dict | None = None):
        self.options = options or {}

    def get_scan_types(self):
        return [SCAN_SONARQUBE]

    def get_label_for_scan_types(self, scan_type):
        return SCAN_SONARQUBE

    def get_description_for_scan_types(self, scan_type):
        return _("SonarQube issues and security hotspots imported by the SonarQube upstream connector.")

    def get_findings(self, scan_file, test: Test) -> list[Finding]:
        if hasattr(scan_file, "read"):
            content = scan_file.read()
            if isinstance(content, bytes):
                content = content.decode("utf-8")
            data = json.loads(content) if content.strip() else []
        else:
            with pathlib.Path(scan_file).open(encoding="utf-8") as f:
                data = json.load(f)
        if not isinstance(data, list):
            msg = _("Invalid SonarQube connector report: expected a JSON list.")
            raise TypeError(msg)
        findings = []
        for item in data:
            if not isinstance(item, dict) or not _text(item.get("key")):
                continue
            if item.get("dd_kind") == "hotspot":
                findings.append(self._hotspot(item, test))
            elif item.get("dd_kind") == "issue":
                findings.append(self._issue(item, test))
        return findings

    @staticmethod
    def _issue(issue: dict, test: Test) -> Finding:
        key, project = issue["key"], _text(issue.get("project"))
        component, rule = _text(issue.get("component")), _text(issue.get("rule"))
        issue_type, status = _text(issue.get("type")), _text(issue.get("status"))
        message = _text(issue.get("message"))
        tags = [t for t in issue.get("tags") or [] if isinstance(t, str) and t.strip()]
        lines = [message, "", f"**Rule:** {rule}", f"**Type:** {issue_type}", f"**Severity:** {issue.get('severity')}",
                 f"**Status:** {status}", f"**Component:** {component}"]
        if _line(issue.get("line")):
            lines.append(f"**Line:** {issue['line']}")
        impacts = [f"{i.get('softwareQuality')}: {i.get('severity')}" for i in issue.get("impacts") or []
                   if isinstance(i, dict)]
        if impacts:
            lines.append(f"**Impacts:** {', '.join(impacts)}")
        if tags:
            lines.append(f"**Tags:** {', '.join(tags)}")
        link = _link(_text(issue.get("dd_server")), "project/issues", id=project, issues=key, open=key)
        finding = Finding(
            test=test,
            title=_title(message, rule or key),
            description="\n".join(lines),
            severity=ISSUE_SEVERITIES.get(_text(issue.get("severity")).upper(), "Info"),
            references=f"[Issue permalink]({link})" if link else "",
            file_path=_file_path(component, project) or None,
            line=_line(issue.get("line")),
            date=_date(issue.get("creationDate")),
            static_finding=True,
            dynamic_finding=False,
            active=True,
            unique_id_from_tool=key,
            vuln_id_from_tool=rule or None,
        )
        finding.unsaved_tags = [ISSUE_TAGS.get(issue_type, "issue")]
        return finding

    @staticmethod
    def _hotspot(hotspot: dict, test: Test) -> Finding:
        key, project = hotspot["key"], _text(hotspot.get("project"))
        component, rule = _text(hotspot.get("component")), _text(hotspot.get("ruleKey"))
        probability = _text(hotspot.get("vulnerabilityProbability")).upper()
        message = _text(hotspot.get("message"))
        lines = [message, "", f"**Rule:** {rule}", f"**Security Category:** {hotspot.get('securityCategory')}",
                 f"**Vulnerability Probability:** {probability}", f"**Status:** {hotspot.get('status')}",
                 f"**Component:** {component}"]
        if _line(hotspot.get("line")):
            lines.append(f"**Line:** {hotspot['line']}")
        link = _link(_text(hotspot.get("dd_server")), "security_hotspots", id=project, hotspots=key)
        finding = Finding(
            test=test,
            title=_title(message, rule or key),
            description="\n".join(lines),
            severity=HOTSPOT_SEVERITIES.get(probability, "Info"),
            references=f"[Hotspot permalink]({link})" if link else "",
            file_path=_file_path(component, project) or None,
            line=_line(hotspot.get("line")),
            date=_date(hotspot.get("creationDate")),
            static_finding=True,
            dynamic_finding=False,
            active=True,
            scanner_confidence=HOTSPOT_CONFIDENCE.get(probability, 7),
            unique_id_from_tool=f"hotspot:{key}",
            vuln_id_from_tool=rule or None,
        )
        finding.unsaved_tags = ["hotspot"]
        return finding
