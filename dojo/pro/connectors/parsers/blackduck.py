"""
Black Duck connector parser: the JSON report BlackDuckFetcher writes (the vulnerable BOM components of one project
version, as ``vulnerable-bom-components`` lists them).

Each item becomes a finding titled ``<vulnerability> in <component>:<version>``, as Pro's Black Duck connector and the
OSS BlackDuck API importer upstream removed in 3.6.0 title them; severity is Black Duck's CRITICAL, HIGH, MEDIUM or LOW,
anything else Info. ``unique_id_from_tool`` is ``<vulnerability>|<component id>/<component version id>[|<origin id>]``:
the removed importer used the vulnerability name alone, so one advisory in two components collided into one finding.
"""
from __future__ import annotations

import json
import math
import pathlib
import re
import urllib.parse
from typing import TYPE_CHECKING

import dateutil.parser
from django.utils.translation import gettext as _

from dojo.models import Finding

if TYPE_CHECKING:
    from dojo.models import Test

SCAN_BLACKDUCK = "Black Duck - Connectors Import"
SEVERITIES = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
# Finding column sizes (dojo/finding/models.py): title 511, unique_id_from_tool 500, component_name 500,
# component_version 100, a vulnerability id 50, cwe an integer
TITLE_MAX = 511
UNIQUE_ID_MAX = 500
COMPONENT_NAME_MAX = 500
COMPONENT_VERSION_MAX = 100
INT_MAX = 2_147_483_647
DATE_MAX = 64
VULNERABILITY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,49}")
CWE = re.compile(r"CWE-(\d{1,10})")
BLACKDUCK_ID = r"[A-Za-z0-9][A-Za-z0-9-]{0,63}"
COMPONENT_VERSION_PATH = re.compile(rf"(?:/[^/]+)*/api/components/({BLACKDUCK_ID})/versions/({BLACKDUCK_ID})")


def _text(value) -> str:
    """A vendor string, NUL bytes removed (PostgreSQL refuses them); anything that is not a string is ""."""
    return value.replace("\x00", "") if isinstance(value, str) else ""


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _date(value):
    if isinstance(value, str) and len(value) <= DATE_MAX:
        try:
            return dateutil.parser.parse(value).date()
        except (TypeError, ValueError, OverflowError):
            pass
    return None


def _score(value) -> str:
    """A CVSS score as text when it is a finite number (not a bool) a float can hold, else ""."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return ""
    try:
        number = float(value)  # an int too large for a float (JSON allows 10**400) raises OverflowError
    except OverflowError:
        return ""
    return f"{value:g}" if math.isfinite(number) else ""


def _cwe(value) -> int | None:
    match = CWE.fullmatch(_text(value).strip().upper())
    if match and 0 < int(match.group(1)) <= INT_MAX:
        return int(match.group(1))
    return None


def _vulnerability_id(value) -> str:
    value = _text(value).strip()
    return value if VULNERABILITY_ID.fullmatch(value) else ""


def component_version_ids(href) -> tuple[str, str] | None:
    """(component id, component version id) from a componentVersion link's path; its host is never used."""
    try:
        path = urllib.parse.urlsplit(_text(href).strip()).path
    except ValueError:
        return None
    match = COMPONENT_VERSION_PATH.fullmatch(path)
    return (match.group(1), match.group(2)) if match else None


def finding_key(item: dict) -> str:
    """
    The finding's unique_id_from_tool. ValueError when Black Duck gave no usable key: no vulnerability name (or one
    holding the "|" separator), no readable component version, or a key longer than the column, which is never
    truncated, since two cut keys could collide.
    """
    name = _text(_dict(item.get("vulnerabilityWithRemediation")).get("vulnerabilityName")).strip()
    ids = component_version_ids(item.get("componentVersion"))
    origin = _text(item.get("componentVersionOriginId")).strip()
    uid = "|".join([name, f"{ids[0]}/{ids[1]}", *([origin] if origin else [])]) if ids else ""
    if not name or "|" in name or not ids or len(uid) > UNIQUE_ID_MAX:
        msg = _("Black Duck returned a vulnerable component without a usable key (no vulnerability name or component "
                "version, or longer than %(max)s characters).") % {"max": UNIQUE_ID_MAX}
        raise ValueError(msg)
    return uid


def _title(name: str, component: str, version: str) -> str:
    title = f"{name} in {component}:{version}"
    return title if len(title) <= TITLE_MAX else title[: TITLE_MAX - 3] + "..."


class BlackDuckConnectorParser:

    def __init__(self, options: dict | None = None):
        self.options = options or {}

    def get_scan_types(self):
        return [SCAN_BLACKDUCK]

    def get_label_for_scan_types(self, scan_type):
        return SCAN_BLACKDUCK

    def get_description_for_scan_types(self, scan_type):
        return _("Black Duck vulnerable BOM components imported by the Black Duck upstream connector.")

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
            msg = _("Invalid Black Duck connector report: expected a JSON list.")
            raise TypeError(msg)
        findings = []
        for item in data:
            if not isinstance(item, dict):
                msg = _("Invalid Black Duck connector report: every item must be an object.")
                raise TypeError(msg)
            findings.append(self._finding(item, test))
        return findings

    @staticmethod
    def _finding(item: dict, test: Test) -> Finding:
        uid = finding_key(item)
        vuln = _dict(item.get("vulnerabilityWithRemediation"))
        name = _text(vuln.get("vulnerabilityName")).strip()
        component = _text(item.get("componentName")).strip()
        version = _text(item.get("componentVersionName")).strip()
        origin = _text(item.get("componentVersionOriginId")).strip()
        status = _text(vuln.get("remediationStatus")).strip()
        related = _vulnerability_id(_text(vuln.get("relatedVulnerability")).rstrip("/").rpartition("/")[2])
        lines = [_text(vuln.get("description")).strip(), "", f"**Component:** {component} {version}".rstrip()]
        if origin:
            lines.append(f"**Origin:** {origin}")
        if status:
            lines.append(f"**Remediation Status:** {status}")
        if source := _text(vuln.get("source")).strip():
            lines.append(f"**Source:** {source}")
        for label, key in ((_("Base Score"), "baseScore"), (_("Overall Score"), "overallScore")):
            if score := _score(vuln.get(key)):
                lines.append(f"**{label}:** {score}")
        if related:
            lines.append(f"**Related Vulnerability:** {related}")
        finding = Finding(
            test=test,
            title=_title(name, component, version),
            description="\n".join(lines).strip(),
            severity=SEVERITIES.get(_text(vuln.get("severity")).strip().upper(), "Info"),
            component_name=component[:COMPONENT_NAME_MAX] or None,
            component_version=version[:COMPONENT_VERSION_MAX] or None,
            publish_date=_date(vuln.get("vulnerabilityPublishedDate")),
            static_finding=True,
            dynamic_finding=False,
            active=True,
            unique_id_from_tool=uid,
        )
        if cwe := _cwe(vuln.get("cweId")):
            finding.cwe = cwe
        finding.unsaved_vulnerability_ids = list(dict.fromkeys(
            v for v in (_vulnerability_id(name), related) if v))
        return finding
