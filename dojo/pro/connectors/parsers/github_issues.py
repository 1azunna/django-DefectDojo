"""GitHub issues connector parser for GitHub Advanced Security connector."""
from __future__ import annotations

import json
import operator
import pathlib
from datetime import datetime
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import dateutil.parser
from django.utils.translation import gettext as _

from dojo.models import Finding
from dojo.pro.connectors.registry import parse_issue_severity_labels

if TYPE_CHECKING:
    from dojo.models import Test

SCAN_GITHUB_ISSUES = "GitHub:Issues - Connectors Import"


class GitHubIssuesParser:

    def __init__(self, options: dict | None = None):
        self.options = options or {}
        raw_sev_labels = self.options.get("issue_severity_labels")
        self.severity_map = parse_issue_severity_labels(raw_sev_labels)
        self.default_severity = self.options.get("default_issue_severity") or "Medium"

    def get_scan_types(self):
        return [SCAN_GITHUB_ISSUES]

    def get_label_for_scan_types(self, scan_type):
        return SCAN_GITHUB_ISSUES

    def get_description_for_scan_types(self, scan_type):
        return _("GitHub issues imported by the GitHub Advanced Security upstream connector.")

    def get_findings(self, scan_file, test: Test):
        if hasattr(scan_file, "read"):
            content = scan_file.read()
            if isinstance(content, bytes):
                content = content.decode("utf-8")
            data = json.loads(content) if content.strip() else []
        elif isinstance(scan_file, str):
            with pathlib.Path(scan_file).open(encoding="utf-8") as f:
                data = json.load(f)
        elif isinstance(scan_file, list):
            data = scan_file
        else:
            data = []

        if not isinstance(data, list):
            msg = _("Invalid GitHub issues report format, expected a JSON list.")
            raise TypeError(msg)

        findings = []
        for issue in data:
            if not isinstance(issue, dict):
                continue
            if issue.get("pull_request"):
                continue

            node_id = issue.get("node_id") or str(issue.get("id", ""))
            title = issue.get("title") or _("GitHub Issue #%(num)s") % {"num": issue.get("number", "")}
            body = (issue.get("body") or "").strip()
            number = issue.get("number")
            author = (issue.get("user") or {}).get("login") if isinstance(issue.get("user"), dict) else None
            html_url = issue.get("html_url") or ""

            # Extract repository name
            repo = issue.get("repository")
            repo_full_name = None
            if isinstance(repo, dict):
                repo_full_name = repo.get("full_name")
            if not repo_full_name and html_url:
                parsed = urlparse(html_url)
                parts = parsed.path.strip("/").split("/")
                if len(parts) >= 2:
                    repo_full_name = f"{parts[0]}/{parts[1]}"

            # Labels and tags
            raw_labels = issue.get("labels") or []
            label_names = []
            for lbl in raw_labels:
                if isinstance(lbl, dict):
                    name = lbl.get("name")
                    if name:
                        label_names.append(str(name))
                elif isinstance(lbl, str) and lbl.strip():
                    label_names.append(lbl.strip())

            # Severity computation
            matched_severities = []
            for name in label_names:
                lbl_lower = name.lower()
                if lbl_lower in self.severity_map:
                    matched_severities.append(self.severity_map[lbl_lower])

            if matched_severities:
                # Highest rank wins: tuple is (severity_title, rank)
                matched_severities.sort(key=operator.itemgetter(1), reverse=True)
                severity = matched_severities[0][0]
            else:
                severity = self.default_severity

            # Date computation
            finding_date = None
            if created_at := issue.get("created_at"):
                try:
                    finding_date = dateutil.parser.isoparse(created_at).date()
                except Exception:
                    finding_date = datetime.now().date()
            else:
                finding_date = datetime.now().date()

            # Description construction
            desc_lines = []
            if body:
                desc_lines.extend((body, ""))
            if repo_full_name:
                desc_lines.append(f"**Repository**: {repo_full_name}")
            if number is not None:
                desc_lines.append(f"**Issue Number**: #{number}")
            if author:
                desc_lines.append(f"**Author**: {author}")
            if label_names:
                desc_lines.append(f"**Labels**: {', '.join(label_names)}")

            description = "\n".join(desc_lines).strip() or title

            finding = Finding(
                test=test,
                title=title,
                description=description,
                severity=severity,
                date=finding_date,
                url=html_url,
                unique_id_from_tool=node_id,
                active=True,
                verified=True,
            )
            finding.unsaved_tags = label_names
            findings.append(finding)

        return findings
