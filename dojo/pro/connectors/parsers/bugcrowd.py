"""
Bugcrowd connector parser: the JSON report BugcrowdFetcher writes (the submissions of one program, as
``GET /submissions`` lists them, each reduced to its ID, the attributes read here, the program code and target name).

Each submission becomes a dynamic finding titled as on Bugcrowd. Severity is Bugcrowd's priority 1-5 (P1 Critical ...
P5 Info), anything else Info. ``unique_id_from_tool`` is the submission ID, as the OSS Bugcrowd API importer upstream
removed in 3.6.0 set it, so tests it imported are reimported without duplicates. States follow Pro's Bugcrowd connector
page (https://docs.defectdojo.com/connectors/toolreference/bugcrowd/, accessed 2026-12-09): New active, not verified;
Triaged and Unresolved active, verified; Resolved mitigated; Informational inactive; Not Applicable inactive, severity
Info; Not Reproducible false positive; Out of Scope out of scope. Triaging submissions never reach the report.
"""
from __future__ import annotations

import json
import pathlib
import re
import urllib.parse
from typing import TYPE_CHECKING

import dateutil.parser
from django.utils.translation import gettext as _

from dojo.models import Finding

if TYPE_CHECKING:
    from dojo.models import Test

SCAN_BUGCROWD = "Bugcrowd - Connectors Import"
SEVERITIES = {1: "Critical", 2: "High", 3: "Medium", 4: "Low", 5: "Info"}
STATES = ("new", "triaged", "unresolved", "resolved", "informational", "not_applicable", "not_reproducible",
          "out_of_scope")
TRIAGING = "triaging"  # a Bugcrowd state Pro never imports
# Finding column sizes (dojo/finding/models.py): title 511; description, mitigation and steps are text, bounded here
TITLE_MAX = 511
TEXT_MAX = 10_000
SHORT_MAX = 2_000
DATE_MAX = 64
BUGCROWD_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
TRACKER = "https://tracker.bugcrowd.com"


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


def priority(value) -> int | None:
    """Bugcrowd's priority (1 = P1 ... 5 = P5) when it is one of those integers (not a bool), else None."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value in SEVERITIES else None


def is_bugcrowd_id(value) -> bool:
    return isinstance(value, str) and BUGCROWD_ID.fullmatch(value) is not None


def finding_key(item: dict) -> str:
    """
    The finding's unique_id_from_tool: the submission ID. ValueError when Bugcrowd gave no usable one (not a
    submission, no ID, an ID that is not a Bugcrowd ID, or attributes that are not an object).
    """
    if (not isinstance(item, dict) or item.get("type") != "submission"
            or not is_bugcrowd_id(item.get("id")) or not isinstance(item.get("attributes"), dict)):
        msg = _("Bugcrowd returned a submission without a usable ID.")
        raise ValueError(msg)
    return item["id"]


def tracker_link(program_code: str, submission_id: str) -> str:
    return f"{TRACKER}/{urllib.parse.quote(program_code, safe='')}/submissions/{submission_id}"


def _title(value, fallback: str) -> str:
    title = " ".join(_text(value, TITLE_MAX * 2).split()) or fallback
    return title if len(title) <= TITLE_MAX else title[: TITLE_MAX - 3] + "..."


class BugcrowdConnectorParser:

    def __init__(self, options: dict | None = None):
        self.options = options or {}

    def get_scan_types(self):
        return [SCAN_BUGCROWD]

    def get_label_for_scan_types(self, scan_type):
        return SCAN_BUGCROWD

    def get_description_for_scan_types(self, scan_type):
        return _("Bugcrowd submissions imported by the Bugcrowd upstream connector.")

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
            msg = _("Invalid Bugcrowd connector report: expected a JSON list.")
            raise TypeError(msg)
        findings = []
        for item in data:
            if not isinstance(item, dict):
                msg = _("Invalid Bugcrowd connector report: every item must be an object.")
                raise TypeError(msg)
            findings.append(self._finding(item, test))
        return findings

    @staticmethod
    def _finding(item: dict, test: Test) -> Finding:
        uid = finding_key(item)
        attrs = item["attributes"]
        state = attrs.get("state")
        if state not in STATES:
            msg = _("Bugcrowd returned a submission in a state the connector does not know.")
            raise ValueError(msg)
        program = _text(item.get("dd_program"), 200)
        link = tracker_link(program, uid) if program else ""
        level = priority(attrs.get("severity"))
        description = _text(attrs.get("description"))
        details = [f"**Severity:** P{level}" if level else "", f"**State:** {state}"]
        if target := _text(item.get("dd_target"), 500):
            details.append(f"**Target:** {target}")
        if vrt := _text(attrs.get("vrt_id"), 500):
            details.append(f"**VRT:** {vrt}")
        if bug_url := _text(attrs.get("bug_url"), SHORT_MAX):
            details.append(f"**Bug URL:** {bug_url}")
        if link:
            details.append(f"**Bugcrowd link:** {link}")
        finding = Finding(
            test=test,
            title=_title(attrs.get("title"), _("Bugcrowd submission %(id)s") % {"id": uid}),
            description="\n".join([description, "", *[d for d in details if d]]).strip(),
            mitigation=_text(attrs.get("remediation_advice")) or None,
            steps_to_reproduce=description or None,
            severity=SEVERITIES.get(level, "Info"),
            static_finding=False,
            dynamic_finding=True,
            active=state in {"new", "triaged", "unresolved"},
            verified=state != "new",
            is_mitigated=state == "resolved",
            false_p=state == "not_reproducible",
            out_of_scope=state == "out_of_scope",
            references=link or None,
            unique_id_from_tool=uid,
        )
        if state == "not_applicable":
            finding.severity = "Info"
        if date := _date(attrs.get("submitted_at")):
            finding.date = date
        return finding
