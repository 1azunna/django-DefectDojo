"""Tests for the Wiz upstream connector."""
from __future__ import annotations

import io
import json
from datetime import time
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

import requests
from django.utils import timezone

from dojo.models import Finding, Product
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import (
    ConnectorType,
    Engine,
    OperationStatus,
    OperationType,
    RecordKind,
    RecordState,
)
from dojo.pro.connectors.fetchers.base import (
    AuthError,
    FetchError,
    RecordView,
)
from dojo.pro.connectors.fetchers.wiz import (
    WIZ_AUDIENCE,
    WIZ_TOKEN_URL,
    WizFetcher,
)
from dojo.pro.connectors.models import UpstreamRecord, UpstreamRecordTest
from dojo.pro.connectors.registry import (
    catalog,
    get_spec,
    normalize_wiz_location,
    subtype_on,
)
from dojo.pro.connectors.ui.forms import RecordForm, UpstreamConnectorForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import (
    SECRET,
    SSRF_CHECK,
    ConnectorWorldMixin,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "wiz"


class MockResponse:

    def __init__(self, json_data, status_code=200, headers=None, text=None):
        self._json_data = json_data
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text if text is not None else (json.dumps(json_data) if json_data is not None else "")

    def json(self):
        if self._json_data is not None:
            return self._json_data
        msg = "No JSON in response"
        raise ValueError(msg)


class _RedirectingTokenAdapter(requests.adapters.BaseAdapter):

    """Transport that records every request; the Wiz token URL answers with a redirect to another host."""

    def __init__(self, status):
        super().__init__()
        self.status = status
        self.sent = []

    def send(self, request, **kwargs):
        self.sent.append(request)
        resp = requests.Response()
        resp.request = request
        resp.url = request.url
        resp.raw = io.BytesIO(b"")
        if request.url == WIZ_TOKEN_URL:
            resp.status_code = self.status
            resp.headers["Location"] = "https://attacker.example/token"
            resp._content = b""
        else:
            resp.status_code = 200
            resp.headers["Content-Type"] = "application/json"
            resp._content = json.dumps({"access_token": "t"}).encode("utf-8")
        return resp

    def close(self):
        pass


def _body_text(request):
    body = request.body or ""
    return body.decode("utf-8") if isinstance(body, bytes) else body


class WizConnectorTest(ConnectorWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.ssrf_patcher = patch(SSRF_CHECK)
        self.ssrf_patcher.start()
        self.addCleanup(self.ssrf_patcher.stop)

        with Path(FIXTURES_DIR / "token.json").open(encoding="utf-8") as f:
            self.token_data = json.load(f)
        with Path(FIXTURES_DIR / "projects_page1.json").open(encoding="utf-8") as f:
            self.projects_p1 = json.load(f)
        with Path(FIXTURES_DIR / "projects_page2.json").open(encoding="utf-8") as f:
            self.projects_p2 = json.load(f)
        with Path(FIXTURES_DIR / "issues_page1.json").open(encoding="utf-8") as f:
            self.issues_p1 = json.load(f)
        with Path(FIXTURES_DIR / "issues_page2.json").open(encoding="utf-8") as f:
            self.issues_p2 = json.load(f)
        with Path(FIXTURES_DIR / "vulnerabilities_page1.json").open(encoding="utf-8") as f:
            self.vulns_p1 = json.load(f)
        with Path(FIXTURES_DIR / "vulnerabilities_page2.json").open(encoding="utf-8") as f:
            self.vulns_p2 = json.load(f)

    def _make_wiz_connector(self, client_id="mock-client-id", **options):
        spec = get_spec("wiz")
        opts = {
            "client_id": client_id,
            "import_types": ["issues", "vulnerabilities"],
            **options,
        }
        data = {
            "label": "Wiz Connector",
            "location": "https://api.us17.app.wiz.io/graphql",
            "secret": SECRET,
            "minimum_severity": "Info",
            "enabled": True,
            "sync_interval_hours": 24,
            "sync_time": time(0, 15),
            "discovery_interval_hours": 24,
            "discovery_time": time(0, 0),
            **opts,
        }
        return services.save_connector(spec, data, user=self.admin)

    def _mock_request_handler(self, request_fn):
        """Routing mock for Wiz token and GraphQL calls."""
        def handler(*args, **kwargs):
            url = kwargs.get("url") or (args[1] if len(args) >= 2 else (args[0] if args else ""))
            if url == WIZ_TOKEN_URL:
                return MockResponse(self.token_data)

            body = kwargs.get("json") or {}
            query = body.get("query") or ""
            variables = body.get("variables") or {}

            if "CheckProjects" in query or "totalCount" in query:
                return MockResponse({"data": {"projects": {"totalCount": 2}}})

            if "DiscoverProjects" in query:
                if variables.get("after") == "cursor-proj-1":
                    return MockResponse(self.projects_p2)
                return MockResponse(self.projects_p1)

            if "issuesV2" in query:
                if variables.get("after") == "cursor-issue-1":
                    return MockResponse(self.issues_p2)
                return MockResponse(self.issues_p1)

            if "vulnerabilityFindings" in query:
                filter_by = variables.get("filterBy") or {}
                if "severity" in filter_by or any(s == "INFORMATIONAL" for s in filter_by.get("vendorSeverity", [])):
                    return MockResponse({"errors": [{"message": "Field 'severity' or value 'INFORMATIONAL' rejected by Wiz schema"}]})
                if variables.get("after") == "cursor-vuln-1":
                    return MockResponse(self.vulns_p2)
                return MockResponse(self.vulns_p1)

            return MockResponse({"data": {}})

        return handler

    def test_spec_registered_and_in_catalog(self):
        spec = get_spec("wiz")
        self.assertIsNotNone(spec)
        self.assertEqual(spec.key, "wiz")
        self.assertEqual(spec.display_name, "Wiz")
        self.assertEqual(spec.connector_type, ConnectorType.FINDINGS)
        self.assertEqual(spec.engine, Engine.FETCH)
        self.assertTrue(spec.available)
        self.assertTrue(spec.tenant_covers_projects)
        self.assertEqual(spec.immutable_fields, ("minimum_severity",))
        self.assertEqual(spec.location_hosts, (".app.wiz.io",))

        # Check normalization
        self.assertEqual(normalize_wiz_location("https://api.us17.app.wiz.io"), "https://api.us17.app.wiz.io/graphql")
        self.assertEqual(normalize_wiz_location("https://api.us17.app.wiz.io/graphql"), "https://api.us17.app.wiz.io/graphql")

        # In catalog
        cat = catalog()
        wiz_entry = next((s for s in cat if s.key == "wiz"), None)
        self.assertIsNotNone(wiz_entry)
        self.assertTrue(wiz_entry.available)

    def test_token_uses_client_credentials_and_secret_is_never_logged(self):
        connector = self._make_wiz_connector(client_id="my-client-id-123")
        spec = get_spec("wiz")
        ctx = services.fetch_context(connector, spec)
        fetcher = WizFetcher(ctx)

        sent_payloads = []

        def mock_post(url, *args, **kwargs):
            sent_payloads.append((url, kwargs.get("data")))
            return MockResponse(self.token_data)

        with patch.object(ctx.session, "post", side_effect=mock_post):
            token = fetcher.get_token()

        self.assertEqual(token, "mock-wiz-access-token-12345")
        self.assertEqual(len(sent_payloads), 1)
        url, data = sent_payloads[0]
        self.assertEqual(url, WIZ_TOKEN_URL)
        self.assertEqual(data["grant_type"], "client_credentials")
        self.assertEqual(data["audience"], WIZ_AUDIENCE)
        self.assertEqual(data["client_id"], "my-client-id-123")
        self.assertEqual(data["client_secret"], SECRET)

        # Token is cached in memory
        with patch.object(ctx.session, "post", side_effect=mock_post):
            token2 = fetcher.get_token()
        self.assertEqual(token2, token)
        self.assertEqual(len(sent_payloads), 1)

        # Refusal 401 raises AuthError
        fetcher._access_token = None
        with patch.object(ctx.session, "post", return_value=MockResponse(None, status_code=401)), self.assertRaises(AuthError):
            fetcher.get_token()

        # Secret is never logged: the token success path, the token refusal path and a DISCOVER whose token
        # call is refused, with the "dojo" logger lowered to DEBUG for the whole block
        refused = MockResponse(None, status_code=401)
        with self.assertLogs("dojo", level="DEBUG") as cm:
            with patch("requests.Session.request", side_effect=self._mock_request_handler(None)), \
                 patch("requests.Session.post", side_effect=self._mock_request_handler(None)):
                self.assertEqual(WizFetcher(services.fetch_context(connector, spec)).get_token(),
                                 "mock-wiz-access-token-12345")
            with patch("requests.Session.request", return_value=refused), \
                 patch("requests.Session.post", return_value=refused):
                with self.assertRaises(AuthError):
                    WizFetcher(services.fetch_context(connector, spec)).get_token()
                op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
                op = services.execute_operation(op.id)
        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertTrue(cm.output)
        for entry in cm.output:
            self.assertNotIn(SECRET, entry)
        for err in op.errors:
            self.assertNotIn(SECRET, err)

    def test_discovery_lists_projects_and_tenant(self):
        connector = self._make_wiz_connector(client_id="abcde12345")
        spec = get_spec("wiz")
        ctx = services.fetch_context(connector, spec)
        fetcher = WizFetcher(ctx)

        with patch.object(ctx.session, "request", side_effect=self._mock_request_handler(None)), \
             patch.object(ctx.session, "post", side_effect=self._mock_request_handler(None)):
            check_result = fetcher.check()
            records = list(fetcher.discover())

        self.assertEqual(check_result.visible, 3)  # 2 projects + 1 tenant
        self.assertEqual(check_result.warnings, ())

        self.assertEqual(len(records), 3)
        tenant_rec = records[0]
        self.assertEqual(tenant_rec.vendor_id, "tenant")
        self.assertEqual(tenant_rec.vendor_name, "Wiz Tenant abcde")
        self.assertEqual(tenant_rec.kind, RecordKind.TENANT)
        self.assertEqual(tenant_rec.attributes["SCOPE"], "tenant")

        p1_rec = records[1]
        self.assertEqual(p1_rec.vendor_id, "proj-1")
        self.assertEqual(p1_rec.vendor_name, "Production App")
        self.assertEqual(p1_rec.kind, RecordKind.PROJECT)
        self.assertEqual(p1_rec.attributes["PROJECT_SLUG"], "production-app")

        p2_rec = records[2]
        self.assertEqual(p2_rec.vendor_id, "proj-2")
        self.assertEqual(p2_rec.vendor_name, "Staging App")
        self.assertEqual(p2_rec.kind, RecordKind.PROJECT)

    def test_tenant_without_projects_has_only_the_tenant_record(self):
        connector = self._make_wiz_connector(client_id="empty123")
        spec = get_spec("wiz")
        ctx = services.fetch_context(connector, spec)
        fetcher = WizFetcher(ctx)

        def mock_empty_handler(*args, **kwargs):
            url = kwargs.get("url") or (args[1] if len(args) >= 2 else (args[0] if args else ""))
            if url == WIZ_TOKEN_URL:
                return MockResponse(self.token_data)
            body = kwargs.get("json") or {}
            query = body.get("query") or ""
            if "CheckProjects" in query or "totalCount" in query:
                return MockResponse({"data": {"projects": {"totalCount": 0}}})
            if "DiscoverProjects" in query:
                return MockResponse({"data": {"projects": {"nodes": [], "pageInfo": {"hasNextPage": False}}}})
            return MockResponse({"data": {}})

        with patch.object(ctx.session, "request", side_effect=mock_empty_handler), \
             patch.object(ctx.session, "post", side_effect=mock_empty_handler):
            check_result = fetcher.check()
            records = list(fetcher.discover())

        self.assertEqual(check_result.visible, 1)  # only tenant
        self.assertEqual(len(check_result.warnings), 1)
        self.assertIn("only the tenant record is available", check_result.warnings[0])

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].vendor_id, "tenant")
        self.assertEqual(records[0].kind, RecordKind.TENANT)

    def test_issues_import_through_oss_wiz_parser_with_framework_tags(self):
        connector = self._make_wiz_connector()
        spec = get_spec("wiz")
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="proj-1",
            vendor_name="Production App",
            attributes={"PROJECT_ID": "proj-1", "PROJECT_NAME": "Production App", "SCOPE": "project"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        subtype_issues = next(s for s in spec.subtypes if s.key == "issues")
        UpstreamRecordTest.objects.create(
            record=rec,
            subtype=subtype_issues.key,
            enabled=True,
        )

        with patch("requests.Session.request", side_effect=self._mock_request_handler(None)), \
             patch("requests.Session.post", side_effect=self._mock_request_handler(None)):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertGreaterEqual(op.findings_new, 2)

        # Verify finding 1
        f1 = Finding.objects.filter(unique_id_from_tool="issue-001").first()
        self.assertIsNotNone(f1)
        self.assertEqual(f1.title, "S3 Bucket Allows Public Read Access")
        self.assertEqual(f1.severity, "High")
        self.assertTrue(f1.active)

        # Tags built from NIST SP 800-53, PCI DSS, CIS
        tags = list(f1.tags.values_list("name", flat=True))
        self.assertIn("nist_sp_800-53_revision_5:ac-6(3)", tags)
        self.assertIn("pci_dss_4.0:1.1", tags)
        self.assertIn("cis_aws_foundations_1.4.0:2.1.1", tags)

        # Other framework (ISO/IEC 27001) in description
        self.assertIn("ISO/IEC 27001", f1.description)
        self.assertIn("A.9.2.3", f1.description)

        # Verify finding 2
        f2 = Finding.objects.filter(unique_id_from_tool="issue-002").first()
        self.assertIsNotNone(f2)
        self.assertEqual(f2.title, "Security Group Allows Unrestricted SSH")
        self.assertEqual(f2.severity, "Medium")
        tags2 = list(f2.tags.values_list("name", flat=True))
        self.assertIn("nist_sp_800-53_revision_5:sc-7", tags2)

    def test_vulnerabilities_import_through_oss_wiz_parser(self):
        connector = self._make_wiz_connector()
        spec = get_spec("wiz")
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="proj-1",
            vendor_name="Production App",
            attributes={"PROJECT_ID": "proj-1", "PROJECT_NAME": "Production App", "SCOPE": "project"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        subtype_vulns = next(s for s in spec.subtypes if s.key == "vulnerabilities")
        UpstreamRecordTest.objects.create(
            record=rec,
            subtype=subtype_vulns.key,
            enabled=True,
        )

        with patch("requests.Session.request", side_effect=self._mock_request_handler(None)), \
             patch("requests.Session.post", side_effect=self._mock_request_handler(None)):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertGreaterEqual(op.findings_new, 2)

        # Verify finding 1
        vf1 = Finding.objects.filter(unique_id_from_tool="vuln-001").first()
        self.assertIsNotNone(vf1)
        self.assertEqual(vf1.title, "Libcurl: CVE-2023-38545")
        self.assertEqual(vf1.severity, "Critical")
        self.assertEqual(vf1.component_name, "libcurl")
        self.assertEqual(vf1.component_version, "7.88.1")
        tags1 = list(vf1.tags.values_list("name", flat=True))
        self.assertTrue(any("Env" in t for t in tags1))

        # Verify finding 2
        vf2 = Finding.objects.filter(unique_id_from_tool="vuln-002").first()
        self.assertIsNotNone(vf2)
        self.assertEqual(vf2.title, "Nginx: CVE-2023-44487")
        self.assertEqual(vf2.severity, "High")
        self.assertEqual(vf2.component_name, "nginx")
        self.assertEqual(vf2.component_version, "1.24.0")

    def test_vulnerabilities_requests_vendor_severity_without_informational(self):
        connector = self._make_wiz_connector(minimum_severity="Info")
        spec = get_spec("wiz")
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="proj-1",
            vendor_name="Production App",
            attributes={"PROJECT_ID": "proj-1", "PROJECT_NAME": "Production App", "SCOPE": "project"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        subtype_vulns = next(s for s in spec.subtypes if s.key == "vulnerabilities")
        UpstreamRecordTest.objects.create(
            record=rec,
            subtype=subtype_vulns.key,
            enabled=True,
        )

        captured_variables = []

        def mock_capture(*args, **kwargs):
            url = kwargs.get("url") or (args[1] if len(args) >= 2 else (args[0] if args else ""))
            if url == WIZ_TOKEN_URL:
                return MockResponse(self.token_data)
            body = kwargs.get("json") or {}
            query = body.get("query") or ""
            variables = body.get("variables") or {}
            if "vulnerabilityFindings" in query:
                captured_variables.append(variables)
                if variables.get("after") == "cursor-vuln-1":
                    return MockResponse(self.vulns_p2)
                return MockResponse(self.vulns_p1)
            return MockResponse({"data": {}})

        with patch("requests.Session.request", side_effect=mock_capture), \
             patch("requests.Session.post", side_effect=mock_capture):
            ctx = services.fetch_context(connector, spec)
            fetcher = WizFetcher(ctx)
            view = RecordView(
                vendor_id=rec.vendor_id,
                vendor_name=rec.vendor_name,
                vendor_key_2=rec.vendor_key_2,
                kind=rec.kind,
                attributes=rec.attributes,
            )
            report = fetcher.fetch(view, subtype_vulns)

        self.assertIsNotNone(report)
        self.assertTrue(len(captured_variables) > 0)
        filter_by = captured_variables[0].get("filterBy", {})
        self.assertIn("vendorSeverity", filter_by)
        self.assertNotIn("severity", filter_by)
        self.assertNotIn("INFORMATIONAL", filter_by["vendorSeverity"])
        self.assertEqual(filter_by["vendorSeverity"], ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])

    def test_deselecting_vulnerabilities_closes_them(self):
        connector = self._make_wiz_connector()
        spec = get_spec("wiz")
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="proj-1",
            vendor_name="Production App",
            attributes={"PROJECT_ID": "proj-1", "PROJECT_NAME": "Production App", "SCOPE": "project"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        subtype_issues = next(s for s in spec.subtypes if s.key == "issues")
        subtype_vulns = next(s for s in spec.subtypes if s.key == "vulnerabilities")
        UpstreamRecordTest.objects.create(record=rec, subtype=subtype_issues.key, enabled=True)
        UpstreamRecordTest.objects.create(record=rec, subtype=subtype_vulns.key, enabled=True)

        with patch("requests.Session.request", side_effect=self._mock_request_handler(None)), \
             patch("requests.Session.post", side_effect=self._mock_request_handler(None)):
            # Initial sync: both are imported
            op1 = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op1 = services.execute_operation(op1.id)

        self.assertEqual(op1.status, OperationStatus.SUCCESS, op1.errors)
        self.assertTrue(Finding.objects.filter(unique_id_from_tool="vuln-001", active=True).exists())
        self.assertTrue(Finding.objects.filter(unique_id_from_tool="issue-001", active=True).exists())

        # Deselect vulnerabilities in options
        update_data = {
            "label": connector.label,
            "location": connector.location,
            "secret": "",
            "import_types": ["issues"],
        }
        services.save_connector(spec, update_data, connector=connector, user=self.admin)
        connector.refresh_from_db()
        self.assertEqual(connector.options.get("import_types"), ["issues"])
        self.assertFalse(subtype_on(subtype_vulns, connector.options))

        with patch("requests.Session.request", side_effect=self._mock_request_handler(None)), \
             patch("requests.Session.post", side_effect=self._mock_request_handler(None)):
            # Second sync: vulnerabilities subtype is deselected, closes findings
            op2 = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op2 = services.execute_operation(op2.id)

        self.assertEqual(op2.status, OperationStatus.SUCCESS, op2.errors)
        self.assertGreaterEqual(op2.findings_closed, 2)

        # Vulnerabilities are closed / mitigated
        vf1 = Finding.objects.get(unique_id_from_tool="vuln-001")
        self.assertFalse(vf1.active)
        self.assertTrue(vf1.is_mitigated)

        # Issues remain active
        f1 = Finding.objects.get(unique_id_from_tool="issue-001")
        self.assertTrue(f1.active)

    def test_graphql_error_mid_pagination_closes_nothing(self):
        connector = self._make_wiz_connector()
        spec = get_spec("wiz")
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="proj-1",
            vendor_name="Production App",
            attributes={"PROJECT_ID": "proj-1", "PROJECT_NAME": "Production App", "SCOPE": "project"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        subtype_issues = next(s for s in spec.subtypes if s.key == "issues")
        UpstreamRecordTest.objects.create(record=rec, subtype=subtype_issues.key, enabled=True)

        with patch("requests.Session.request", side_effect=self._mock_request_handler(None)), \
             patch("requests.Session.post", side_effect=self._mock_request_handler(None)):
            op1 = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op1 = services.execute_operation(op1.id)

        self.assertEqual(op1.status, OperationStatus.SUCCESS)
        self.assertTrue(Finding.objects.filter(unique_id_from_tool="issue-001", active=True).exists())

        # Second sync: mid-pagination error on page 2
        def mock_error_mid_pagination(*args, **kwargs):
            url = kwargs.get("url") or (args[1] if len(args) >= 2 else (args[0] if args else ""))
            if url == WIZ_TOKEN_URL:
                return MockResponse(self.token_data)
            body = kwargs.get("json") or {}
            variables = body.get("variables") or {}
            if variables.get("after") == "cursor-issue-1":
                return MockResponse({"errors": [{"message": "Rate limit exceeded or internal GraphQL error"}]})
            return MockResponse(self.issues_p1)

        with patch("requests.Session.request", side_effect=mock_error_mid_pagination), \
             patch("requests.Session.post", side_effect=mock_error_mid_pagination):
            op2 = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op2 = services.execute_operation(op2.id)

        self.assertEqual(op2.status, OperationStatus.FAILED)
        # Finding is still active (not closed due to error)
        f1 = Finding.objects.get(unique_id_from_tool="issue-001")
        self.assertTrue(f1.active)

    def test_token_redirect_is_refused_and_secret_stays_with_wiz(self):
        connector = self._make_wiz_connector()
        spec = get_spec("wiz")
        for status in (307, 308):
            with self.subTest(status=status):
                ctx = services.fetch_context(connector, spec)
                adapter = _RedirectingTokenAdapter(status)
                ctx.session.mount("https://", adapter)
                fetcher = WizFetcher(ctx)

                with self.assertRaises(FetchError) as cm:
                    fetcher.get_token()

                self.assertIn(str(status), str(cm.exception))
                self.assertNotIn(SECRET, str(cm.exception))
                hosts = [urlparse(req.url).hostname for req in adapter.sent]
                self.assertNotIn("attacker.example", hosts)
                secret_hosts = [urlparse(req.url).hostname for req in adapter.sent if SECRET in _body_text(req)]
                self.assertEqual(secret_hosts, ["auth.app.wiz.io"])

    def _wiz_record(self, connector, subtype_key):
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="proj-1",
            vendor_name="Production App",
            attributes={"PROJECT_ID": "proj-1", "PROJECT_NAME": "Production App", "SCOPE": "project"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        UpstreamRecordTest.objects.create(record=rec, subtype=subtype_key, enabled=True)
        return rec

    def _sync(self, connector):
        with patch("requests.Session.request", side_effect=self._mock_request_handler(None)), \
             patch("requests.Session.post", side_effect=self._mock_request_handler(None)):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            return services.execute_operation(op.id)

    def _assert_over_row_cap_fails_and_closes_nothing(self, subtype_key, unique_id):
        connector = self._make_wiz_connector()
        self._wiz_record(connector, subtype_key)
        op1 = self._sync(connector)
        self.assertEqual(op1.status, OperationStatus.SUCCESS, op1.errors)
        self.assertTrue(Finding.objects.filter(unique_id_from_tool=unique_id, active=True).exists())
        finding_count = Finding.objects.count()

        with patch("dojo.pro.connectors.fetchers.base.MAX_FINDINGS_PER_REPORT", 1):
            op2 = self._sync(connector)

        self.assertEqual(op2.status, OperationStatus.FAILED)
        errors = " ".join(op2.errors)
        self.assertIn("more than 1 findings", errors)
        self.assertNotIn("50 MB", errors)
        self.assertEqual(Finding.objects.count(), finding_count)
        self.assertTrue(Finding.objects.get(unique_id_from_tool=unique_id).active)

    def test_issues_over_row_cap_fails_and_closes_nothing(self):
        self._assert_over_row_cap_fails_and_closes_nothing("issues", "issue-001")

    def test_vulnerabilities_over_row_cap_fails_and_closes_nothing(self):
        self._assert_over_row_cap_fails_and_closes_nothing("vulnerabilities", "vuln-001")

    def test_pull_at_exactly_row_cap_succeeds(self):
        connector = self._make_wiz_connector()
        self._wiz_record(connector, "issues")
        with patch("dojo.pro.connectors.fetchers.base.MAX_FINDINGS_PER_REPORT", 2):
            op = self._sync(connector)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertTrue(Finding.objects.filter(unique_id_from_tool="issue-001", active=True).exists())
        self.assertTrue(Finding.objects.filter(unique_id_from_tool="issue-002", active=True).exists())

    def test_location_outside_wiz_is_refused(self):
        spec = get_spec("wiz")
        form_data = {
            "label": "Wiz Invalid Host",
            "location": "https://api.evil.com/graphql",
            "secret": SECRET,
            "client_id": "client-123",
            "import_types": ["issues"],
            "minimum_severity": "Info",
            "sync_interval_hours": 24,
            "sync_hour": 0,
            "sync_minute": 15,
            "sync_ampm": "AM",
            "discovery_interval_hours": 24,
            "discovery_hour": 0,
            "discovery_minute": 0,
            "discovery_ampm": "AM",
        }
        form = UpstreamConnectorForm(form_data, spec=spec)
        self.assertFalse(form.is_valid())
        self.assertIn("location", form.errors)
        self.assertIn(".app.wiz.io", form.errors["location"][0])

    def test_minimum_severity_is_immutable_on_edit(self):
        connector = self._make_wiz_connector(minimum_severity="Medium")
        spec = get_spec("wiz")

        # Edit form disables minimum_severity
        form = UpstreamConnectorForm(spec=spec, connector=connector)
        self.assertTrue(form.fields["minimum_severity"].disabled)

        # Service update ignores changes to minimum_severity
        update_data = {
            "label": "Renamed Wiz",
            "location": connector.location,
            "secret": "",
            "minimum_severity": "Critical",
            "client_id": "client-123",
            "import_types": ["issues"],
        }
        services.save_connector(spec, update_data, connector=connector, user=self.admin)
        connector.refresh_from_db()
        self.assertEqual(connector.label, "Renamed Wiz")
        self.assertEqual(connector.minimum_severity, "Medium")  # Kept original!

    TENANT_AND_PROJECTS_WARNING = ("The tenant record also imports the findings of every project; "
                                   "mapping both imports them twice.")

    def _auto_map_discovery(self, connector, handler):
        with patch("requests.Session.request", side_effect=handler), \
             patch("requests.Session.post", side_effect=handler):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            return services.execute_operation(op.id)

    def test_auto_map_maps_projects_and_leaves_the_tenant_unmapped(self):
        connector = self._make_wiz_connector(auto_map=True, auto_map_organization=self.prod_type)

        op = self._auto_map_discovery(connector, self._mock_request_handler(None))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        records = {r.vendor_id: r for r in connector.records.all()}
        self.assertEqual(set(records), {"tenant", "proj-1", "proj-2"})
        for vendor_id in ("proj-1", "proj-2"):
            self.assertEqual(records[vendor_id].state, RecordState.GOOD, vendor_id)
            self.assertIsNotNone(records[vendor_id].product_id, vendor_id)
        self.assertEqual(records["tenant"].kind, RecordKind.TENANT)
        self.assertEqual(records["tenant"].state, RecordState.NEW)
        self.assertIsNone(records["tenant"].product_id)
        self.assertNotIn(self.TENANT_AND_PROJECTS_WARNING, op.warnings)

        # A later discovery still leaves the tenant unmapped, and stays quiet
        op = self._auto_map_discovery(connector, self._mock_request_handler(None))
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertIsNone(connector.records.get(vendor_id="tenant").product_id)
        self.assertNotIn(self.TENANT_AND_PROJECTS_WARNING, op.warnings)

    def test_auto_map_of_projects_next_to_a_hand_mapped_tenant_warns_once(self):
        connector = self._make_wiz_connector(auto_map=True, auto_map_organization=self.prod_type)
        UpstreamRecord.objects.create(connector=connector, vendor_id="tenant", vendor_name="Wiz Tenant abcde",
                                      kind=RecordKind.TENANT, product=self.asset_a, state=RecordState.GOOD,
                                      mapped_at=timezone.now())

        op = self._auto_map_discovery(connector, self._mock_request_handler(None))

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(self.asset_a.id, connector.records.get(vendor_id="tenant").product_id)
        self.assertTrue(all(connector.records.get(vendor_id=v).product_id for v in ("proj-1", "proj-2")))
        self.assertEqual(op.warnings.count(self.TENANT_AND_PROJECTS_WARNING), 1, op.warnings)

    def test_auto_map_of_a_tenant_without_projects_does_not_warn(self):
        connector = self._make_wiz_connector(client_id="empty123", auto_map=True,
                                             auto_map_organization=self.prod_type)

        def empty_tenant(*args, **kwargs):
            url = kwargs.get("url") or (args[1] if len(args) >= 2 else (args[0] if args else ""))
            if url == WIZ_TOKEN_URL:
                return MockResponse(self.token_data)
            query = (kwargs.get("json") or {}).get("query") or ""
            if "CheckProjects" in query or "totalCount" in query:
                return MockResponse({"data": {"projects": {"totalCount": 0}}})
            if "DiscoverProjects" in query:
                return MockResponse({"data": {"projects": {"nodes": [], "pageInfo": {"hasNextPage": False}}}})
            return MockResponse({"data": {}})

        op = self._auto_map_discovery(connector, empty_tenant)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        tenant = connector.records.get(vendor_id="tenant")
        self.assertEqual(tenant.state, RecordState.GOOD)
        self.assertIsNotNone(tenant.product_id)
        self.assertNotIn(self.TENANT_AND_PROJECTS_WARNING, op.warnings)

    def test_mapping_tenant_and_project_warns(self):
        connector = self._make_wiz_connector()
        UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="proj-1",
            vendor_name="Production App",
            kind=RecordKind.PROJECT,
            product=self.asset_a,
            state=RecordState.GOOD,
        )
        t_rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="tenant",
            vendor_name="Wiz Tenant abcde",
            kind=RecordKind.TENANT,
            state=RecordState.NEW,
        )

        form = RecordForm(
            {"state": RecordState.GOOD, "product": self.asset_b.id},
            products=Product.objects.all(),
            record=t_rec,
        )
        self.assertTrue(form.is_valid())
        self.assertTrue(any("imports them twice" in w for w in form.warnings))
