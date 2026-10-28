"""Wiz issues connector parser."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import TYPE_CHECKING

from django.utils.translation import gettext as _

from dojo.tools.wiz.parser import WizParser

if TYPE_CHECKING:
    from dojo.models import Finding, Test


class WizIssuesParser:

    """
    Parser for Wiz Issues CSV reports with Framework Tags support.

    Extracts Framework Tags mapped from Controls, rewinds, delegates to OSS WizParser,
    and attaches unsaved_tags to the resulting Finding objects.
    """

    def __init__(self, options: dict | None = None):
        self.options = options or {}

    def get_scan_types(self):
        return ["Wiz Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Wiz Scan"

    def get_description_for_scan_types(self, scan_type):
        return _("Wiz scan results in csv file format.")

    def get_findings(self, scan_file, test: Test) -> list[Finding]:
        if isinstance(scan_file, (str, Path)):
            with open(scan_file, "rb") as f:
                return self.get_findings(f, test)

        framework_tags_by_id: dict[str, list[str]] = {}

        if hasattr(scan_file, "read"):
            content = scan_file.read()
            if isinstance(content, bytes):
                text_content = content.decode("utf-8")
            else:
                text_content = content
            reader = csv.DictReader(io.StringIO(text_content))
            for row in reader:
                issue_id = row.get("Issue ID")
                raw_tags = row.get("Framework Tags")
                if issue_id and raw_tags:
                    try:
                        tags = json.loads(raw_tags)
                        if isinstance(tags, list):
                            framework_tags_by_id[issue_id] = [str(t) for t in tags]
                    except Exception:
                        pass

            if hasattr(scan_file, "seek"):
                scan_file.seek(0)
            findings = WizParser().get_findings(scan_file, test)
        else:
            findings = []

        for finding in findings:
            if finding.unique_id_from_tool in framework_tags_by_id:
                tags = list(getattr(finding, "unsaved_tags", None) or [])
                for t in framework_tags_by_id[finding.unique_id_from_tool]:
                    if t not in tags:
                        tags.append(t)
                finding.unsaved_tags = tags

        return findings
