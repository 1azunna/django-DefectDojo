"""
A fake FETCH finding connector for the connector framework tests.

Until upstream 3.6.0 the framework tests drove the Cobalt.io and SonarQube connectors through the OSS API
importers (``dojo/tools/api_*``), which upstream removed. ``FAKE_SPEC`` stands in as the generic connector: a FETCH
spec whose fetcher (``FakeFetcher``) answers from class-level state the test sets, and whose one subtype imports a
"Generic Findings Import" report through the OSS importer. ``fake_supported`` adds the spec to
``registry.SUPPORTED`` for a test class.
"""
import json
from unittest.mock import patch

import requests

from dojo.pro.connectors.constants import ConnectorType, Engine
from dojo.pro.connectors.fetchers.base import CheckResult, Fetcher, Report
from dojo.pro.connectors.registry import ConnectorSpec, DiscoveredRecord, FieldSpec, KeySpec, SubtypeSpec

FAKE_KEY = "pro-test-tool"
FAKE_SCAN_TYPE = "Generic Findings Import"
EMPTY_REPORT = b'{"findings": []}'


class FakeFetcher(Fetcher):

    """
    Answers from class-level state: ``records`` for discovery, ``findings[vendor_id]`` for a fetch.

    With ``http_path`` set, discovery instead GETs ``<location><http_path>`` through a ``requests.Session`` it builds
    itself, as a vendor's own client would (the egress tests: ``egress.enforce`` must pin it too), and reads the
    records from a ``{"components": [{"key", "name"}]}`` body.
    """

    records: list[DiscoveredRecord] = []
    findings: dict[str, list[dict]] = {}
    error: Exception | None = None  # raised by check() and fetch() when set
    calls: list[tuple] = []  # (secret, options, vendor_id) per fetch
    http_path: str | None = None

    @classmethod
    def reset(cls):
        cls.records, cls.findings, cls.error, cls.calls, cls.http_path = [], {}, None, [], None

    def check(self) -> CheckResult:
        if FakeFetcher.error is not None:
            raise FakeFetcher.error
        return CheckResult(visible=len(FakeFetcher.records))

    def discover(self):
        if FakeFetcher.http_path is None:
            return list(FakeFetcher.records)
        response = requests.Session().get(f"{self.ctx.location.rstrip('/')}{FakeFetcher.http_path}", timeout=5)
        response.raise_for_status()
        return [DiscoveredRecord(c["key"], c.get("name") or c["key"]) for c in response.json().get("components", [])]

    def fetch(self, record, subtype) -> Report:
        if FakeFetcher.error is not None:
            raise FakeFetcher.error
        FakeFetcher.calls.append((self.ctx.secret, dict(self.ctx.options), record.vendor_id))
        items = FakeFetcher.findings.get(record.vendor_id, [])
        return Report(json.dumps({"findings": items}).encode(), "report.json", len(items))


FAKE_SPEC = ConnectorSpec(
    key=FAKE_KEY,
    display_name="Test Tool",
    connector_type=ConnectorType.FINDINGS,
    engine=Engine.FETCH,
    fetcher="unittests.pro.connector_fakes.FakeFetcher",
    location_default="https://tool.example.com",
    import_fields=(FieldSpec("organization_token", "Organization Token", "The organization the token reads."),),
    subtypes=(SubtypeSpec("default", "Test Tool", FAKE_SCAN_TYPE, empty_report=EMPTY_REPORT,
                          file_name="report.json"),),
    record_key=KeySpec("Asset ID", "The asset to import findings from."),
)


def finding(title, severity="High", **extra):
    """One "Generic Findings Import" item."""
    return {"title": title, "severity": severity, "description": f"{title} description",
            "date": "2026-11-01", **extra}


def fake_supported():
    """A ``patch.dict`` adding ``FAKE_SPEC`` to the supported connectors (use with ``enterClassContext``)."""
    return patch.dict("dojo.pro.connectors.registry.SUPPORTED", {FAKE_KEY: FAKE_SPEC})
