"""
Edgescan connector parser: the JSON report EdgescanFetcher writes (the open vulnerabilities of one record's assets, as
``GET /api/v1/vulnerabilities.json`` lists them, each reduced to the fields read here).

Each vulnerability becomes an active dynamic finding titled as on Edgescan. Severity is Edgescan's 1-5 (Info, Low,
Medium, High, Critical), anything else Info, as the OSS Edgescan API importer upstream removed in 3.6.0 mapped it
(dojo/tools/api_edgescan/parser.py at 6156006d0^). ``unique_id_from_tool`` is the vulnerability ID, as that importer
set it, so tests it imported are reimported without duplicates. CWEs (``CWE-<n>``), CVEs and a CVSS v3 vector are
kept where Edgescan provides them, as the importer and Pro's page do
(https://docs.defectdojo.com/connectors/toolreference/edgescan/, accessed 2026-12-09).
"""
from __future__ import annotations

import json
import math
import pathlib
import re
from typing import TYPE_CHECKING

import dateutil.parser
from cvss import parser as cvss_parser
from django.utils.translation import gettext as _

from dojo.models import Finding

if TYPE_CHECKING:
    from dojo.models import Test

SCAN_EDGESCAN = "Edgescan - Connectors Import"
SEVERITIES = {1: "Info", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
OPEN = "open"
# The vulnerability fields the report keeps (the fetcher copies these, the parser reads them)
FIELDS = ("name", "description", "remediation", "severity", "status", "location", "layer", "label", "risk", "threat",
          "cvss_score", "cvss_vector", "cvss_version", "cwes", "cves", "date_opened")
# Finding column sizes (dojo/finding/models.py): title 511, cvssv3 117; description and mitigation are text, bounded
TITLE_MAX = 511
TEXT_MAX = 10_000
SHORT_MAX = 500
LOCATION_MAX = 2_000
DATE_MAX = 64
SCORE_MAX = 1_000  # risk and threat are small integers (1-5 in the guide); anything larger is dropped
LIST_MAX = 50
VECTOR_MAX = 117
ID_MAX = 10**12 - 1  # Edgescan IDs are integers; one of more than 12 digits is not an ID this connector accepts
CWE_ID = re.compile(r"CWE-([0-9]{1,7})")
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")


def is_edgescan_id(value) -> bool:
    """A positive integer (not a bool) of at most ID_MAX: what Edgescan uses for asset and vulnerability IDs."""
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= ID_MAX


def _text(value, limit: int = TEXT_MAX) -> str:
    """A vendor string, NUL bytes removed (PostgreSQL refuses them) and cut to ``limit``; anything else is ""."""
    return value.replace("\x00", "").strip()[:limit] if isinstance(value, str) else ""


def _date(value):
    if isinstance(value, str) and len(value) <= DATE_MAX:
        try:
            return dateutil.parser.parse(value).date()
        except (TypeError, ValueError, OverflowError):
            pass
    return None


def _score(value) -> int | None:
    """A small non-negative integer (not a bool, not a float that is not whole), else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        value = int(value)
    return value if isinstance(value, int) and 0 <= value <= SCORE_MAX else None


def _cvss_score(value) -> float | None:
    """A CVSS score 0-10 (an int or a finite float, not a bool), else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int) and not 0 <= value <= 10:
        return None
    value = float(value)
    return value if math.isfinite(value) and 0 <= value <= 10 else None


def finding_key(item) -> str:
    """
    The finding's unique_id_from_tool: the Edgescan vulnerability ID as text. ValueError when Edgescan gave no usable
    one (an item that is not an object, or an ID that is not a positive integer).
    """
    if not isinstance(item, dict) or not is_edgescan_id(item.get("id")):
        msg = _("Edgescan returned a vulnerability without a usable ID.")
        raise ValueError(msg)
    return str(item["id"])


def cwes(value) -> list[int]:
    """
    The CWE numbers of the strings ``CWE-<n>`` in a list (at most LIST_MAX are read); anything else, and CWE-0 (no CWE:
    0 is the Finding column's "none"), is left out.
    """
    if not isinstance(value, list):
        return []
    found = []
    for entry in value[:LIST_MAX]:
        match = CWE_ID.fullmatch(entry.strip()) if isinstance(entry, str) else None
        if match and int(match.group(1)) > 0 and int(match.group(1)) not in found:
            found.append(int(match.group(1)))
    return found


def cves(value) -> list[str]:
    """The CVE IDs among the strings of a list (NUL stripped, at most LIST_MAX read); anything else is left out."""
    if not isinstance(value, list):
        return []
    found = []
    for entry in value[:LIST_MAX]:
        text = _text(entry, 40)
        if CVE_ID.fullmatch(text) and text not in found:
            found.append(text)
    return found


def cvss3(vector, version) -> str | None:
    """The cleaned CVSS v3 vector when Edgescan says the vector is v3 and it parses, else None."""
    if version != 3 or isinstance(version, bool) or not isinstance(vector, str) or len(vector) > VECTOR_MAX:
        return None
    try:
        parsed = cvss_parser.parse_cvss_from_text(vector)
    except Exception:  # a vendor vector the library cannot read is left out, never a failed import
        return None
    for item in parsed:
        clean = item.clean_vector()
        if isinstance(clean, str) and clean.startswith("CVSS:3.") and len(clean) <= VECTOR_MAX:
            return clean
    return None


def _title(value, fallback: str) -> str:
    title = " ".join(_text(value, TITLE_MAX * 2).split()) or fallback
    return title if len(title) <= TITLE_MAX else title[: TITLE_MAX - 3] + "..."


class EdgescanConnectorParser:

    def __init__(self, options: dict | None = None):
        self.options = options or {}

    def get_scan_types(self):
        return [SCAN_EDGESCAN]

    def get_label_for_scan_types(self, scan_type):
        return SCAN_EDGESCAN

    def get_description_for_scan_types(self, scan_type):
        return _("Edgescan vulnerabilities imported by the Edgescan upstream connector.")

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
            msg = _("Invalid Edgescan connector report: expected a JSON list.")
            raise TypeError(msg)
        findings = []
        for item in data:
            if not isinstance(item, dict):
                msg = _("Invalid Edgescan connector report: every item must be an object.")
                raise TypeError(msg)
            findings.append(self._finding(item, test))
        return findings

    @staticmethod
    def _finding(item: dict, test: Test) -> Finding:
        uid = finding_key(item)
        if item.get("status") != OPEN:
            msg = _("Edgescan returned a vulnerability that is not open.")
            raise ValueError(msg)
        details = [f"**{_('Status')}:** {OPEN}"]
        if location := _text(item.get("location"), LOCATION_MAX):
            details.append(f"**{_('Location')}:** {location}")
        for label, key in ((_("Layer"), "layer"), (_("Label"), "label")):
            if value := _text(item.get(key), SHORT_MAX):
                details.append(f"**{label}:** {value}")
        for label, key in ((_("Risk"), "risk"), (_("Threat"), "threat")):
            if (score := _score(item.get(key))) is not None:
                details.append(f"**{label}:** {score}")
        if (score := _cvss_score(item.get("cvss_score"))) is not None:
            details.append(f"**{_('CVSS score')}:** {score:g}")
        severity = item.get("severity")
        finding = Finding(
            test=test,
            title=_title(item.get("name"), _("Edgescan vulnerability %(id)s") % {"id": uid}),
            description="\n".join([_text(item.get("description")), "", *details]).strip(),
            mitigation=_text(item.get("remediation")) or None,
            severity=SEVERITIES.get(severity, "Info") if is_edgescan_id(severity) else "Info",
            static_finding=False,
            dynamic_finding=True,
            active=True,
            unique_id_from_tool=uid,
        )
        if found_cwes := cwes(item.get("cwes")):
            finding.cwe = found_cwes[0]
            finding.unsaved_cwes = found_cwes
        if found_cves := cves(item.get("cves")):
            finding.unsaved_vulnerability_ids = found_cves
        if vector := cvss3(item.get("cvss_vector"), item.get("cvss_version")):
            finding.cvssv3 = vector
        if date := _date(item.get("date_opened")):
            finding.date = date
        return finding
