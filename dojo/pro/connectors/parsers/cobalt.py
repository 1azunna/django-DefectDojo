"""
Cobalt.io connector parser: the JSON report CobaltFetcher writes (the findings of one asset, as ``GET /findings``
lists them, each reduced to its ID, the resource fields read here and the finding's Cobalt.io link when it is on the
configured server).

Each finding becomes a dynamic finding titled as on Cobalt.io. Severity is Cobalt.io's informational / low / medium /
high / critical (Info ... Critical), anything else Info. ``unique_id_from_tool`` is the finding ID, as the OSS Cobalt.io
API importer upstream removed in 3.6.0 set it, so tests it imported are reimported without duplicates. States follow
that importer (dojo/tools/api_cobalt/parser.py at 6156006d0^), which Pro's page names the same states for
(https://docs.defectdojo.com/connectors/toolreference/cobalt_io/, accessed 2026-12-09): valid_fix mitigated, invalid
false positive, out_of_scope out of scope, wont_fix risk accepted, duplicate a duplicate; new and triaging not verified;
every state but valid_fix, invalid and out_of_scope active.
"""
from __future__ import annotations

import json
import math
import pathlib
import re
from typing import TYPE_CHECKING

import dateutil.parser
from django.utils.translation import gettext as _

from dojo.models import Finding

if TYPE_CHECKING:
    from dojo.models import Test

SCAN_COBALT = "Cobalt.io - Connectors Import"
SEVERITIES = {"informational": "Info", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}
STATES = ("carried_over", "check_fix", "duplicate", "invalid", "need_fix", "new", "out_of_scope", "triaging",
          "valid_fix", "wont_fix")
# The resource fields the report keeps (the fetcher copies these, the parser reads them)
FIELDS = ("title", "description", "severity", "state", "impact", "likelihood", "affected_targets", "proof_of_concept",
          "suggested_fix", "severity_justification", "type_category", "tag", "pentest_id", "asset_id", "created_at")
# Finding column sizes (dojo/finding/models.py): title 511; description, mitigation and steps are text, bounded here
TITLE_MAX = 511
TEXT_MAX = 10_000
SHORT_MAX = 500
TARGET_MAX = 2_000
TARGETS_MAX = 50
DATE_MAX = 64
SCORE_MAX = 1_000  # impact and likelihood are small integers (5, 4 in the docs); anything larger is dropped
COBALT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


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


def is_cobalt_id(value) -> bool:
    return isinstance(value, str) and COBALT_ID.fullmatch(value) is not None


def finding_key(item) -> str:
    """
    The finding's unique_id_from_tool: the Cobalt.io finding ID. ValueError when Cobalt.io gave no usable one (an item
    or resource that is not an object, or an ID that is not a Cobalt.io ID).
    """
    resource = item.get("resource") if isinstance(item, dict) else None
    if not isinstance(resource, dict) or not is_cobalt_id(resource.get("id")):
        msg = _("Cobalt.io returned a finding without a usable ID.")
        raise ValueError(msg)
    return resource["id"]


def targets(value) -> list[str]:
    """The affected targets that are strings (NUL stripped, each cut to TARGET_MAX), at most TARGETS_MAX of them."""
    if not isinstance(value, list):
        return []
    return [t for t in (_text(v, TARGET_MAX) for v in value[:TARGETS_MAX]) if t]


def _title(value, fallback: str) -> str:
    title = " ".join(_text(value, TITLE_MAX * 2).split()) or fallback
    return title if len(title) <= TITLE_MAX else title[: TITLE_MAX - 3] + "..."


class CobaltConnectorParser:

    def __init__(self, options: dict | None = None):
        self.options = options or {}

    def get_scan_types(self):
        return [SCAN_COBALT]

    def get_label_for_scan_types(self, scan_type):
        return SCAN_COBALT

    def get_description_for_scan_types(self, scan_type):
        return _("Cobalt.io pentest findings imported by the Cobalt.io upstream connector.")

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
            msg = _("Invalid Cobalt.io connector report: expected a JSON list.")
            raise TypeError(msg)
        findings = []
        for item in data:
            if not isinstance(item, dict):
                msg = _("Invalid Cobalt.io connector report: every item must be an object.")
                raise TypeError(msg)
            findings.append(self._finding(item, test))
        return findings

    @staticmethod
    def _finding(item: dict, test: Test) -> Finding:
        uid = finding_key(item)
        resource = item["resource"]
        state = resource.get("state")
        if state not in STATES:
            msg = _("Cobalt.io returned a finding in a state the connector does not know.")
            raise ValueError(msg)
        link = _text(item.get("dd_link"), TARGET_MAX)
        description = _text(resource.get("description"))
        details = [f"**State:** {state}"]
        for label, key in ((_("Impact"), "impact"), (_("Likelihood"), "likelihood")):
            if (score := _score(resource.get(key))) is not None:
                details.append(f"**{label}:** {score}")
        for label, key in ((_("Tag"), "tag"), (_("Type"), "type_category"), (_("Pentest"), "pentest_id")):
            if value := _text(resource.get(key), SHORT_MAX):
                details.append(f"**{label}:** {value}")
        if affected := targets(resource.get("affected_targets")):
            details.append(f"**{_('Affected targets')}:** {', '.join(affected)}")
        if justification := _text(resource.get("severity_justification"), 2_000):
            details.append(f"**{_('Severity justification')}:** {justification}")
        if link:
            details.append(f"**{_('Cobalt.io link')}:** {link}")
        finding = Finding(
            test=test,
            title=_title(resource.get("title"), _("Cobalt.io finding %(id)s") % {"id": uid}),
            description="\n".join([description, "", *details]).strip(),
            mitigation=_text(resource.get("suggested_fix")) or None,
            steps_to_reproduce=_text(resource.get("proof_of_concept")) or None,
            severity=SEVERITIES.get(resource.get("severity"), "Info") if isinstance(resource.get("severity"), str)
            else "Info",
            static_finding=False,
            dynamic_finding=True,
            active=state not in {"valid_fix", "invalid", "out_of_scope"},
            verified=state not in {"new", "triaging"},
            is_mitigated=state == "valid_fix",
            false_p=state == "invalid",
            out_of_scope=state == "out_of_scope",
            risk_accepted=state == "wont_fix",
            duplicate=state == "duplicate",
            references=link or None,
            unique_id_from_tool=uid,
        )
        if date := _date(resource.get("created_at")):
            finding.date = date
        return finding
