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
# Finding column sizes (dojo/finding/models.py): unique_id_from_tool and vuln_id_from_tool 500, file_path 4000,
# line an integer
UNIQUE_ID_MAX = 500
VULN_ID_MAX = 500
FILE_PATH_MAX = 4000
LINE_MAX = 2_147_483_647
DATE_MAX = 64


def _text(value) -> str:
    """A vendor string, NUL bytes removed (PostgreSQL refuses them); anything that is not a string is ""."""
    return value.replace("\x00", "") if isinstance(value, str) else ""


def _line(value) -> int | None:
    """A positive line number that fits the integer column, else None."""
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= LINE_MAX:
        return value
    return None


def _date(value):
    if isinstance(value, str) and len(value) <= DATE_MAX:
        try:
            return dateutil.parser.parse(value).date()
        except (TypeError, ValueError, OverflowError):
            pass
    return timezone.now().date()


def _list(value) -> list:
    return value if isinstance(value, list) else []


def finding_key(item: dict, kind: str) -> str:
    """
    The finding's unique_id_from_tool (the issue key, ``hotspot:<key>`` for a hotspot). ValueError when SonarQube gave
    no usable key: one longer than the column is never truncated, since two cut keys could collide.
    """
    key = _text(item.get("key")).strip()
    uid = f"hotspot:{key}" if kind == "hotspot" else key
    if not key or len(uid) > UNIQUE_ID_MAX:
        msg = (_("SonarQube returned an issue without a usable key (empty, not text, or longer than %(max)s "
                 "characters).") if kind == "issue" else
               _("SonarQube returned a hotspot without a usable key (empty, not text, or longer than %(max)s "
                 "characters).")) % {"max": UNIQUE_ID_MAX}
        raise ValueError(msg)
    return uid


def _title(message: str, fallback: str) -> str:
    title = message.strip() or fallback
    return title if len(title) <= TITLE_MAX else title[: TITLE_MAX - 3] + "..."


def _file_path(component: str, project: str) -> str | None:
    """``<project>:<path>`` is how SonarQube names a file component; the path is the part after the project key."""
    if project and component.startswith(f"{project}:"):
        component = component[len(project) + 1:]
    return component[:FILE_PATH_MAX] or None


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
            if not isinstance(item, dict):
                msg = _("Invalid SonarQube connector report: every item must be an object.")
                raise TypeError(msg)
            if item.get("dd_kind") == "hotspot":
                findings.append(self._hotspot(item, test))
            elif item.get("dd_kind") == "issue":
                findings.append(self._issue(item, test))
        return findings

    @staticmethod
    def _issue(issue: dict, test: Test) -> Finding:
        key, project = finding_key(issue, "issue"), _text(issue.get("project"))
        component, rule = _text(issue.get("component")), _text(issue.get("rule"))
        issue_type, status = _text(issue.get("type")), _text(issue.get("status"))
        severity, message = _text(issue.get("severity")).upper(), _text(issue.get("message"))
        tags = [_text(t).strip() for t in _list(issue.get("tags")) if _text(t).strip()]
        line = _line(issue.get("line"))
        lines = [message, "", f"**Rule:** {rule}", f"**Type:** {issue_type}", f"**Severity:** {severity}",
                 f"**Status:** {status}", f"**Component:** {component}"]
        if line:
            lines.append(f"**Line:** {line}")
        impacts = [f"{_text(i.get('softwareQuality'))}: {_text(i.get('severity'))}" for i in _list(issue.get("impacts"))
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
            severity=ISSUE_SEVERITIES.get(severity, "Info"),
            references=f"[Issue permalink]({link})" if link else "",
            file_path=_file_path(component, project),
            line=line,
            date=_date(issue.get("creationDate")),
            static_finding=True,
            dynamic_finding=False,
            active=True,
            unique_id_from_tool=key,
            vuln_id_from_tool=rule[:VULN_ID_MAX] or None,
        )
        finding.unsaved_tags = [ISSUE_TAGS.get(issue_type, "issue")]
        return finding

    @staticmethod
    def _hotspot(hotspot: dict, test: Test) -> Finding:
        uid, project = finding_key(hotspot, "hotspot"), _text(hotspot.get("project"))
        key = uid.removeprefix("hotspot:")
        component, rule = _text(hotspot.get("component")), _text(hotspot.get("ruleKey"))
        probability = _text(hotspot.get("vulnerabilityProbability")).upper()
        message = _text(hotspot.get("message"))
        line = _line(hotspot.get("line"))
        lines = [message, "", f"**Rule:** {rule}", f"**Security Category:** {_text(hotspot.get('securityCategory'))}",
                 f"**Vulnerability Probability:** {probability}", f"**Status:** {_text(hotspot.get('status'))}",
                 f"**Component:** {component}"]
        if line:
            lines.append(f"**Line:** {line}")
        link = _link(_text(hotspot.get("dd_server")), "security_hotspots", id=project, hotspots=key)
        finding = Finding(
            test=test,
            title=_title(message, rule or key),
            description="\n".join(lines),
            severity=HOTSPOT_SEVERITIES.get(probability, "Info"),
            references=f"[Hotspot permalink]({link})" if link else "",
            file_path=_file_path(component, project),
            line=line,
            date=_date(hotspot.get("creationDate")),
            static_finding=True,
            dynamic_finding=False,
            active=True,
            scanner_confidence=HOTSPOT_CONFIDENCE.get(probability, 7),
            unique_id_from_tool=uid,
            vuln_id_from_tool=rule[:VULN_ID_MAX] or None,
        )
        finding.unsaved_tags = ["hotspot"]
        return finding
