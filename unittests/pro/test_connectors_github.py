"""Tests for GitHub connectors: GitHub Advanced Security (findings) and GitHub (assets)."""
from __future__ import annotations

import dataclasses
import io
import json
from datetime import time
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Product, Test
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import (
    OperationStatus,
    OperationType,
    RecordKind,
    RecordState,
)
from dojo.pro.connectors.fetchers.base import (
    CheckResult,
    FetchContext,
    FetchError,
    RateLimited,
    RecordView,
)
from dojo.pro.connectors.fetchers.github import (
    GitHubApi,
    GitHubRepositoriesFetcher,
    GitHubSecurityFetcher,
)
from dojo.pro.connectors.models import UpstreamRecord, UpstreamRecordTest
from dojo.pro.connectors.registry import (
    catalog,
    get_spec,
    subtype_on,
    validate_issue_severity_labels,
)
from dojo.pro.connectors.ui.forms import UpstreamConnectorForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import (
    SECRET,
    SSRF_CHECK,
    ConnectorWorldMixin,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "scans" / "pro" / "github"


class MockResponse:

    def __init__(self, json_data, status_code=200, headers=None, text=None, links=None):
        self._json_data = json_data
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text if text is not None else (json.dumps(json_data) if json_data is not None else "")
        self.links = links or {}

    def json(self):
        if self._json_data is not None:
            return self._json_data
        msg = "No JSON in response"
        raise ValueError(msg)


class GitHubConnectorsTest(ConnectorWorldMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.ssrf_patcher = patch(SSRF_CHECK)
        self.ssrf_patcher.start()
        self.addCleanup(self.ssrf_patcher.stop)

    def _make_ghas_connector(self, organization="test-org", **options):
        spec = get_spec("github-security")
        opts = {
            "organization": organization,
            "issue_labels": "security",
            "default_issue_severity": "Medium",
            **options,
        }
        data = {
            "label": "GHAS Connector",
            "location": "https://api.github.com",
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

    def _make_github_asset_connector(self, *, auto_map=True, **extra):
        spec = get_spec("github")
        data = {
            "label": "GitHub Assets",
            "location": "https://api.github.com",
            "secret": SECRET,
            "enabled": True,
            "auto_map": auto_map,
            "sync_interval_hours": 24,
            "sync_time": time(0, 15),
            "discovery_interval_hours": 24,
            "discovery_time": time(0, 0),
            **extra,
        }
        return services.save_connector(spec, data, user=self.admin)

    def test_ghas_discovery_skips_archived_repositories(self):
        connector = self._make_ghas_connector(organization="acme")
        spec = get_spec("github-security")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubSecurityFetcher(ctx)

        repos = [
            {"id": 101, "name": "active-repo", "full_name": "acme/active-repo", "archived": False, "has_issues": True},
            {"id": 102, "name": "archived-repo", "full_name": "acme/archived-repo", "archived": True, "has_issues": True},
        ]

        with patch.object(fetcher.api, "paginate_link", return_value=iter(repos)):
            discovered = fetcher.discover()

        self.assertEqual(len(discovered), 1)
        self.assertEqual(discovered[0].vendor_id, "101")
        self.assertEqual(discovered[0].vendor_name, "active-repo")
        self.assertEqual(discovered[0].attributes["REPO_FULL_NAME"], "acme/active-repo")

    def test_code_scanning_imports_through_github_sast(self):
        connector = self._make_ghas_connector()
        spec = get_spec("github-security")
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="101",
            vendor_name="repo-1",
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        subtype = spec.effective_subtypes[0]  # code_scanning
        UpstreamRecordTest.objects.create(
            record=rec,
            subtype=subtype.key,
            enabled=True,
        )

        with Path(FIXTURES_DIR / "code_scanning.json").open(encoding="utf-8") as f:
            alerts_data = json.load(f)

        def mock_request(method, url, **kwargs):
            return alerts_data, MockResponse(alerts_data)

        with patch("dojo.pro.connectors.fetchers.github.GitHubApi.request", side_effect=mock_request):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_new, 1)
        finding = Finding.objects.filter(test__test_type__name="Github SAST Scan").first()
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "High")
        self.assertIn("clear-text storage of sensitive information", finding.title.lower())

    def _sync_one_subtype(self, subtype_key, transport):
        """Map repo-1 with only ``subtype_key`` enabled and run one SYNC with only the HTTP transport faked."""
        connector = self._make_ghas_connector()
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="101",
            vendor_name="repo-1",
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        UpstreamRecordTest.objects.create(record=rec, subtype=subtype_key, enabled=True)
        with patch("requests.Session.request", autospec=True, side_effect=transport):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            return services.execute_operation(op.id)

    def test_dependabot_imports_the_fixture_through_github_vulnerability(self):
        with Path(FIXTURES_DIR / "dependabot.json").open(encoding="utf-8") as f:
            alerts = json.load(f)
        calls = []

        def transport(_session, method, url, **kwargs):
            calls.append((method, url))
            if method == "POST" and url == "https://api.github.com/graphql":
                return MockResponse(alerts)
            return MockResponse({"message": "unexpected"}, status_code=500)

        op = self._sync_one_subtype("dependabot", transport)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        node = alerts["data"]["repository"]["vulnerabilityAlerts"]["nodes"][0]
        self.assertEqual(op.findings_new, len(alerts["data"]["repository"]["vulnerabilityAlerts"]["nodes"]))
        finding = Finding.objects.get(test__test_type__name="Github Vulnerability Scan",
                                      unique_id_from_tool=node["id"])
        self.assertEqual(finding.severity, "High")
        self.assertEqual(finding.component_name, node["securityVulnerability"]["package"]["name"])
        self.assertEqual(finding.file_path, node["vulnerableManifestPath"])
        self.assertEqual(finding.title.lower(), node["securityVulnerability"]["advisory"]["summary"].lower())
        self.assertEqual(calls, [("POST", "https://api.github.com/graphql")])

    def test_secret_scanning_imports_the_fixture_with_its_repository(self):
        with Path(FIXTURES_DIR / "secret_scanning.json").open(encoding="utf-8") as f:
            alerts = json.load(f)
        calls = []

        def transport(_session, method, url, **kwargs):
            calls.append((method, url))
            if method == "GET" and url == "https://api.github.com/repos/test-org/repo-1/secret-scanning/alerts":
                return MockResponse(alerts)
            return MockResponse({"message": "unexpected"}, status_code=500)

        op = self._sync_one_subtype("secret_scanning", transport)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_new, len(alerts))
        alert = alerts[0]
        finding = Finding.objects.get(test__test_type__name="Github Secrets Detection Report Scan")
        self.assertEqual(finding.title.lower(), f"exposed secret detected: {alert['secret_type_display_name']}".lower())
        self.assertEqual(finding.file_path, alert["first_location_detected"]["path"])
        self.assertEqual(finding.line, alert["first_location_detected"]["start_line"])
        self.assertIn("**Repository**: test-org/repo-1", finding.description)
        self.assertEqual(len(calls), 1)

    def test_code_scanning_null_security_severity_level_normalized(self):
        import io  # noqa: PLC0415

        from dojo.tools.github_sast.parser import GithubSASTParser  # noqa: PLC0415

        connector = self._make_ghas_connector()
        spec = get_spec("github-security")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubSecurityFetcher(ctx)
        view = RecordView(
            vendor_id="101",
            vendor_name="repo-1",
            vendor_key_2="",
            kind=RecordKind.PROJECT,
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
        )
        subtype = [st for st in spec.effective_subtypes if st.key == "code_scanning"][0]
        alert_payload = [
            {
                "number": 1,
                "html_url": "https://github.com/test-org/repo-1/security/code-scanning/1",
                "state": "open",
                "rule": {
                    "id": "js/sample-rule",
                    "description": "Sample rule",
                    "security_severity_level": None,
                    "severity": "warning",
                },
                "most_recent_instance": {
                    "commit_sha": "abc1234",
                    "location": {"path": "src/app.js", "start_line": 10},
                    "message": {"text": "A problem occurred"},
                },
            },
        ]
        with patch.object(fetcher.api, "request", return_value=(alert_payload, MockResponse(alert_payload))):
            report = fetcher.fetch(view, subtype)

        parser = GithubSASTParser()
        findings = parser.get_findings(io.BytesIO(report.content), None)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Medium")

    def test_dependabot_pages_graphql_into_github_vulnerability(self):
        connector = self._make_ghas_connector()
        spec = get_spec("github-security")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubSecurityFetcher(ctx)
        view = RecordView(
            vendor_id="101",
            vendor_name="repo-1",
            vendor_key_2="",
            kind=RecordKind.PROJECT,
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
        )
        subtype = [st for st in spec.effective_subtypes if st.key == "dependabot"][0]

        page_1 = {
            "data": {
                "repository": {
                    "url": "https://github.com/test-org/repo-1",
                    "vulnerabilityAlerts": {
                        "pageInfo": {"hasNextPage": True, "endCursor": "cursor_1"},
                        "nodes": [{"id": "node_1", "number": 1, "securityVulnerability": {"severity": "HIGH", "package": {"name": "p1"}, "advisory": {"summary": "Alert 1", "description": "Desc 1"}}}],
                    },
                },
            },
        }
        page_2 = {
            "data": {
                "repository": {
                    "url": "https://github.com/test-org/repo-1",
                    "vulnerabilityAlerts": {
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                        "nodes": [{"id": "node_2", "number": 2, "securityVulnerability": {"severity": "LOW", "package": {"name": "p2"}, "advisory": {"summary": "Alert 2", "description": "Desc 2"}}}],
                    },
                },
            },
        }

        call_count = 0

        def mock_request(method, url, **kwargs):
            nonlocal call_count
            call_count += 1
            data = page_1 if call_count == 1 else page_2
            return data, MockResponse(data)

        with patch.object(fetcher.api, "request", side_effect=mock_request):
            report = fetcher.fetch(view, subtype)

        self.assertEqual(report.count, 2)
        parsed_payload = json.loads(report.content.decode("utf-8"))
        nodes = parsed_payload["data"]["repository"]["vulnerabilityAlerts"]["nodes"]
        self.assertEqual(len(nodes), 2)
        self.assertEqual(nodes[0]["id"], "node_1")
        self.assertEqual(nodes[1]["id"], "node_2")

    def test_dependabot_graphql_rate_limit_raises(self):
        connector = self._make_ghas_connector()
        spec = get_spec("github-security")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubSecurityFetcher(ctx)
        view = RecordView(
            vendor_id="101",
            vendor_name="repo-1",
            vendor_key_2="",
            kind=RecordKind.PROJECT,
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
        )
        subtype = [st for st in spec.effective_subtypes if st.key == "dependabot"][0]

        rate_limit_payload = {
            "errors": [
                {"type": "RATE_LIMITED", "message": "API rate limit exceeded for user"},
            ],
        }

        with patch.object(fetcher.api, "request", return_value=(rate_limit_payload, MockResponse(rate_limit_payload, status_code=200))):
            with self.assertRaises(RateLimited) as cm:
                fetcher.fetch(view, subtype)
            self.assertIn("Rate limit", str(cm.exception))

    def test_dependabot_graphql_generic_errors_raise_fetch_error(self):
        from dojo.pro.connectors.fetchers.base import FetchError  # noqa: PLC0415
        connector = self._make_ghas_connector()
        spec = get_spec("github-security")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubSecurityFetcher(ctx)
        view = RecordView(
            vendor_id="101",
            vendor_name="repo-1",
            vendor_key_2="",
            kind=RecordKind.PROJECT,
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
        )
        subtype = [st for st in spec.effective_subtypes if st.key == "dependabot"][0]

        err_payload = {
            "errors": [
                {"message": "Could not resolve to a Repository with the name 'test-org/repo-1'."},
            ],
        }

        with patch.object(fetcher.api, "request", return_value=(err_payload, MockResponse(err_payload, status_code=200))):
            with self.assertRaises(FetchError) as cm:
                fetcher.fetch(view, subtype)
            self.assertIn("GraphQL errors", str(cm.exception))

    def test_github_secrets_detection_report_scan_deduplication_settings(self):
        from django.conf import settings  # noqa: PLC0415
        self.assertEqual("hash_code", settings.DEDUPLICATION_ALGORITHM_PER_PARSER.get("Github Secrets Detection Report Scan"))
        self.assertEqual(["title", "file_path", "line"], settings.HASHCODE_FIELDS_PER_SCANNER.get("Github Secrets Detection Report Scan"))

    def test_secret_scanning_requests_hide_secret(self):
        connector = self._make_ghas_connector()
        spec = get_spec("github-security")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubSecurityFetcher(ctx)
        view = RecordView(
            vendor_id="101",
            vendor_name="repo-1",
            vendor_key_2="",
            kind=RecordKind.PROJECT,
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
        )
        subtype = [st for st in spec.effective_subtypes if st.key == "secret_scanning"][0]

        alerts = [
            {"number": 1, "secret_type": "api_key", "html_url": "https://example.com"},
        ]

        requested_params = {}

        def mock_request(method, url, params=None, **kwargs):
            nonlocal requested_params
            requested_params = params or {}
            return alerts, MockResponse(alerts)

        with patch.object(fetcher.api, "request", side_effect=mock_request):
            report = fetcher.fetch(view, subtype)

        self.assertEqual(requested_params.get("hide_secret"), "true")
        parsed = json.loads(report.content.decode("utf-8"))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].get("repository"), {"full_name": "test-org/repo-1"})

    def test_disabled_family_is_skipped_not_resolved(self):
        connector = self._make_ghas_connector()
        spec = get_spec("github-security")
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="101",
            vendor_name="repo-1",
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        subtype = spec.effective_subtypes[0]  # code_scanning
        row = UpstreamRecordTest.objects.create(
            record=rec,
            subtype=subtype.key,
            enabled=True,
        )

        # Create an existing finding for this test
        test = Test.objects.create(
            engagement=self.asset_a.engagement_set.first(),
            test_type_id=1,
            target_start=timezone.now(),
            target_end=timezone.now(),
        )
        row.test = test
        row.imported_at = timezone.now()
        row.save()
        existing_finding = Finding.objects.create(
            test=test,
            title="Pre-existing alert",
            severity="Medium",
            active=True,
            is_mitigated=False,
            reporter=self.admin,
        )

        def mock_request(method, url, **kwargs):
            return None, MockResponse(None, status_code=404)

        with patch("dojo.pro.connectors.fetchers.github.GitHubApi.request", side_effect=mock_request):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_closed, 0)
        existing_finding.refresh_from_db()
        self.assertTrue(existing_finding.active)
        self.assertFalse(existing_finding.is_mitigated)
        self.assertEqual((op.summary or {}).get("skipped"), 1)

    def test_repo_without_issues_skips_the_issue_sync_and_closes_nothing(self):
        connector = self._make_ghas_connector(issue_labels="security")
        with Path(FIXTURES_DIR / "issues.json").open(encoding="utf-8") as f:
            issues_data = json.load(f)
        world = {"has_issues": True, "issues": issues_data}
        calls = []

        def transport(_session, method, url, **kwargs):
            path = urlparse(url).path
            calls.append(path)
            if path == "/orgs/test-org":
                return MockResponse({"login": "test-org"})
            if path == "/orgs/test-org/repos":
                return MockResponse([{"id": 101, "name": "repo-1", "full_name": "test-org/repo-1",
                                      "has_issues": world["has_issues"]}])
            if path == "/repos/test-org/repo-1/issues":
                return MockResponse(world["issues"])
            return MockResponse({"message": "unexpected"}, status_code=500)

        def run(operation):
            with patch("requests.Session.request", autospec=True, side_effect=transport):
                op = services.request_operation(connector, operation, user=self.admin)
                return services.execute_operation(op.id)

        op = run(OperationType.DISCOVER)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        record = connector.records.get(vendor_id="101")
        services.map_record(record, product=self.asset_a)
        record.tests.exclude(subtype="issues").update(enabled=False)
        op = run(OperationType.SYNC)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        finding = Finding.objects.get(unique_id_from_tool="MDU6SXNzdWUxMDAx")
        self.assertTrue(finding.active)

        # Issues are turned off on the repository; the issues endpoint would now return nothing
        world["has_issues"] = False
        world["issues"] = []
        op = run(OperationType.DISCOVER)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        record.refresh_from_db()
        self.assertIn("HAS_ISSUES", record.attributes)
        self.assertFalse(record.attributes["HAS_ISSUES"])

        calls.clear()
        op = run(OperationType.SYNC)
        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertEqual(op.findings_closed, 0)
        self.assertEqual((op.summary or {}).get("skipped"), 1)
        outcome = op.imports.get(subtype="issues")
        self.assertFalse(outcome.succeeded)
        self.assertIn("Issues are not enabled", outcome.skipped_reason)
        self.assertNotIn("/repos/test-org/repo-1/issues", calls)
        finding.refresh_from_db()
        self.assertTrue(finding.active)
        self.assertFalse(finding.is_mitigated)

    def test_rate_limit_is_not_feature_disabled(self):
        connector = self._make_ghas_connector()
        spec = get_spec("github-security")
        ctx = services.fetch_context(connector, spec)
        api = GitHubApi(ctx)

        resp_403_exhausted = MockResponse({}, status_code=403, headers={"X-RateLimit-Remaining": "0"})
        with self.assertRaises(RateLimited):
            api.check_rate_limit(resp_403_exhausted)

        resp_403_retry = MockResponse({}, status_code=403, headers={"Retry-After": "60"})
        with self.assertRaises(RateLimited):
            api.check_rate_limit(resp_403_retry)

        resp_429 = MockResponse({}, status_code=429)
        with self.assertRaises(RateLimited):
            api.check_rate_limit(resp_429)

        # A 403 WITHOUT rate limit headers does NOT raise RateLimited
        resp_403_forbidden = MockResponse({}, status_code=403, headers={"X-RateLimit-Remaining": "100"})
        api.check_rate_limit(resp_403_forbidden)  # Does not raise RateLimited

        # Through a fetch: an exhausted 403 on code scanning (whose 403 otherwise means "not enabled") is a
        # rate limit, not FeatureDisabled
        fetcher = GitHubSecurityFetcher(ctx)
        exhausted = MockResponse({"message": "API rate limit exceeded"}, status_code=403,
                                 headers={"X-RateLimit-Remaining": "0"})
        with patch("requests.Session.request", return_value=exhausted), self.assertRaises(RateLimited):
            fetcher.fetch(self._repo_view(), self._ghas_subtype("code_scanning"))

    def test_issues_need_issue_labels_and_exclude_pull_requests(self):
        spec = get_spec("github-security")
        subtype_issues = [st for st in spec.effective_subtypes if st.key == "issues"][0]

        # Inactive when issue_labels is blank
        self.assertFalse(subtype_on(subtype_issues, {}))
        self.assertFalse(subtype_on(subtype_issues, {"issue_labels": ""}))
        self.assertTrue(subtype_on(subtype_issues, {"issue_labels": "security"}))

        connector = self._make_ghas_connector(issue_labels="security")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubSecurityFetcher(ctx)
        view = RecordView(
            vendor_id="101",
            vendor_name="repo-1",
            vendor_key_2="",
            kind=RecordKind.PROJECT,
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
        )

        with Path(FIXTURES_DIR / "issues.json").open(encoding="utf-8") as f:
            issues_data = json.load(f)

        def mock_request(method, url, **kwargs):
            return issues_data, MockResponse(issues_data)

        with patch.object(fetcher.api, "request", side_effect=mock_request):
            report = fetcher.fetch(view, subtype_issues)

        parsed = json.loads(report.content.decode("utf-8"))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["number"], 42)
        self.assertNotIn("pull_request", parsed[0])

    def test_issue_severity_labels_validation(self):
        with self.assertRaises(ValidationError) as ctx_err:
            validate_issue_severity_labels("InvalidSev=label1")
        self.assertIn("Unknown severity 'InvalidSev'", str(ctx_err.exception))

        with self.assertRaises(ValidationError) as ctx_err:
            validate_issue_severity_labels("Critical=bug; High=bug")
        self.assertIn("cannot be mapped to multiple severities", str(ctx_err.exception))

        # Valid cases pass without error
        validate_issue_severity_labels("Critical=sev-1,blocker; High=sev-2; Medium=sev-3; Low=sev-4; Info=chore")
        validate_issue_severity_labels("")
        validate_issue_severity_labels(None)

    def test_closed_issue_resolves_and_reopened_issue_reopens_same_finding(self):
        connector = self._make_ghas_connector(issue_labels="security")
        spec = get_spec("github-security")
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="101",
            vendor_name="repo-1",
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        subtype = [st for st in spec.effective_subtypes if st.key == "issues"][0]
        UpstreamRecordTest.objects.create(
            record=rec,
            subtype=subtype.key,
            enabled=True,
        )

        issue_payload = [
            {
                "id": 1001,
                "node_id": "MDU6SXNzdWUxMDAx",
                "number": 42,
                "title": "SQL Injection in User Profile endpoint",
                "body": "User input is concatenated directly into query.",
                "state": "open",
                "html_url": "https://github.com/test-org/repo-1/issues/42",
                "created_at": "2024-04-01T08:00:00Z",
                "labels": [{"name": "security"}],
            },
        ]

        # Run 1: Open issue imported
        with patch("dojo.pro.connectors.fetchers.github.GitHubApi.request", return_value=(issue_payload, MockResponse(issue_payload))):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.findings_new, 1)
        finding = Finding.objects.filter(unique_id_from_tool="MDU6SXNzdWUxMDAx").first()
        self.assertIsNotNone(finding)
        self.assertTrue(finding.active)
        self.assertFalse(finding.is_mitigated)
        initial_finding_id = finding.id

        # Run 2: Issue closed in GitHub -> returned as empty list
        with patch("dojo.pro.connectors.fetchers.github.GitHubApi.request", return_value=([], MockResponse([]))):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.findings_closed, 1)
        finding.refresh_from_db()
        self.assertFalse(finding.active)
        self.assertTrue(finding.is_mitigated)

        # Run 3: Issue reopened in GitHub
        with patch("dojo.pro.connectors.fetchers.github.GitHubApi.request", return_value=(issue_payload, MockResponse(issue_payload))):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.findings_reactivated, 1)
        finding.refresh_from_db()
        self.assertTrue(finding.active)
        self.assertFalse(finding.is_mitigated)
        self.assertEqual(finding.id, initial_finding_id)

    def test_ghes_location_uses_api_graphql(self):
        spec = get_spec("github-security")
        connector = self._make_ghas_connector()
        ctx = services.fetch_context(connector, spec)
        ctx_ghes = FetchContext(
            connector_id=ctx.connector_id,
            label=ctx.label,
            location="https://ghes.corp.example.com/api/v3",
            secret=ctx.secret,
            options=ctx.options,
            minimum_severity=ctx.minimum_severity,
            session=ctx.session,
            deadline=ctx.deadline,
        )
        api = GitHubApi(ctx_ghes)
        self.assertEqual(api.graphql_url, "https://ghes.corp.example.com/api/graphql")

    def _ghas_ctx(self, location):
        connector = self._make_ghas_connector()
        ctx = services.fetch_context(connector, get_spec("github-security"))
        return dataclasses.replace(ctx, location=location)

    def test_ghe_com_location_uses_tenant_graphql(self):
        api = GitHubApi(self._ghas_ctx("https://api.octocorp.ghe.com/"))
        self.assertEqual(api.graphql_url, "https://api.octocorp.ghe.com/graphql")

    def test_ghe_com_dependabot_posts_to_tenant_graphql(self):
        ctx = self._ghas_ctx("https://api.octocorp.ghe.com")
        fetcher = GitHubSecurityFetcher(ctx)
        view = RecordView(
            vendor_id="101",
            vendor_name="repo-1",
            vendor_key_2="",
            kind=RecordKind.PROJECT,
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
        )
        subtype = [st for st in get_spec("github-security").effective_subtypes if st.key == "dependabot"][0]
        page = {
            "data": {
                "repository": {
                    "url": "https://octocorp.ghe.com/test-org/repo-1",
                    "vulnerabilityAlerts": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                },
            },
        }
        calls = []

        def transport(method, url, **kwargs):
            calls.append((method, url))
            return MockResponse(page)

        with patch.object(ctx.session, "request", side_effect=transport):
            report = fetcher.fetch(view, subtype)

        self.assertEqual(report.count, 0)
        self.assertEqual(calls, [("POST", "https://api.octocorp.ghe.com/graphql")])
        self.assertFalse([url for _method, url in calls if urlparse(url).hostname == "api.github.com"])

    def test_unrecognised_location_is_refused(self):
        for location in (
            "https://github.example.com",
            "https://api.octocorp.ghe.com.evil.example",
            "https://evil.example/api.github.com",
        ):
            with self.subTest(location=location), self.assertRaises(FetchError):
                GitHubApi(self._ghas_ctx(location))

    def test_connector_form_refuses_unrecognised_location(self):
        form_data = {
            "label": "GHAS Evil",
            "location": "https://api.octocorp.ghe.com.evil.example",
            "secret": SECRET,
            "organization": "test-org",
            "default_issue_severity": "Medium",
            "minimum_severity": "Info",
            "sync_interval_hours": 24,
            "sync_hour": 12,
            "sync_minute": 15,
            "sync_ampm": "AM",
            "discovery_interval_hours": 24,
            "discovery_hour": 12,
            "discovery_minute": 0,
            "discovery_ampm": "AM",
        }
        form = UpstreamConnectorForm(form_data, spec=get_spec("github-security"))
        self.assertFalse(form.is_valid())
        self.assertIn("location", form.errors)
        self.assertIn("ghe.com", form.errors["location"][0])

    HTTP_LOCATIONS = (
        "http://ghe.example/api/v3",
        "http://api.github.com",
        "http://api.octocorp.ghe.com",
    )

    def test_http_location_is_refused(self):
        for location in self.HTTP_LOCATIONS:
            with self.subTest(location=location), self.assertRaisesMessage(FetchError, "must use https"):
                GitHubApi(self._ghas_ctx(location))

    def test_connector_form_refuses_http_location(self):
        form_data = {
            "label": "GHAS Cleartext",
            "location": "http://ghe.example/api/v3",
            "secret": SECRET,
            "organization": "test-org",
            "default_issue_severity": "Medium",
            "minimum_severity": "Info",
            "sync_interval_hours": 24,
            "sync_hour": 12,
            "sync_minute": 15,
            "sync_ampm": "AM",
            "discovery_interval_hours": 24,
            "discovery_hour": 12,
            "discovery_minute": 0,
            "discovery_ampm": "AM",
        }
        form = UpstreamConnectorForm(form_data, spec=get_spec("github-security"))
        self.assertFalse(form.is_valid())
        self.assertIn("location", form.errors)
        self.assertIn("must use https", form.errors["location"][0])

    def test_http_location_fails_connector_check_without_sending_the_token(self):
        connector = self._make_ghas_connector()
        # A row saved before this check existed: the form would refuse it today.
        tool_config = connector.tool_configuration
        type(tool_config).objects.filter(pk=tool_config.pk).update(url="http://ghe.example/api/v3")
        calls = []

        def transport(self, method, url, **kwargs):
            calls.append((method, url, kwargs.get("headers")))
            return MockResponse([])

        with patch("requests.Session.request", autospec=True, side_effect=transport):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertTrue(any("must use https" in err for err in op.errors), op.errors)
        self.assertEqual(calls, [])

    @staticmethod
    def _repo_view():
        return RecordView(
            vendor_id="101",
            vendor_name="repo-1",
            vendor_key_2="",
            kind=RecordKind.PROJECT,
            attributes={"REPO_FULL_NAME": "test-org/repo-1"},
        )

    @staticmethod
    def _ghas_subtype(key):
        return next(st for st in get_spec("github-security").effective_subtypes if st.key == key)

    @staticmethod
    def _paged_transport(pages, calls):
        """Fake ctx.session.request: serve (items, next_url) pages in order and record every requested URL."""
        remaining = iter(pages)

        def transport(method, url, **kwargs):
            calls.append(url)
            items, next_url = next(remaining)
            return MockResponse(items, links={"next": {"url": next_url}} if next_url else None)

        return transport

    def _assert_cross_host_next_link_refused(self, run, page_1_items):
        calls = []
        pages = [(page_1_items, "https://attacker.example/x?page=2"), (page_1_items, None)]
        with self.assertRaises(FetchError):
            run(self._paged_transport(pages, calls))
        self.assertNotIn("attacker.example", [urlparse(url).hostname for url in calls])

    def test_discover_refuses_cross_host_next_link(self):
        fetcher = GitHubSecurityFetcher(self._ghas_ctx("https://api.github.com"))

        def run(transport):
            with patch.object(fetcher.ctx.session, "request", side_effect=transport):
                fetcher.discover()

        self._assert_cross_host_next_link_refused(run, [{"id": 1, "name": "r1", "full_name": "test-org/r1"}])

    def _assert_fetch_refuses_cross_host_next_link(self, subtype_key, page_1_items):
        fetcher = GitHubSecurityFetcher(self._ghas_ctx("https://api.github.com"))

        def run(transport):
            with patch.object(fetcher.ctx.session, "request", side_effect=transport):
                fetcher.fetch(self._repo_view(), self._ghas_subtype(subtype_key))

        self._assert_cross_host_next_link_refused(run, page_1_items)

    def test_code_scanning_refuses_cross_host_next_link(self):
        self._assert_fetch_refuses_cross_host_next_link("code_scanning", [{"number": 1, "rule": {"severity": "error"}}])

    def test_secret_scanning_refuses_cross_host_next_link(self):
        self._assert_fetch_refuses_cross_host_next_link("secret_scanning", [{"number": 1, "secret_type": "api_key"}])

    def test_issues_refuses_cross_host_next_link(self):
        self._assert_fetch_refuses_cross_host_next_link("issues", [{"number": 1, "title": "Issue 1"}])

    def test_same_host_next_link_with_default_port_is_followed(self):
        fetcher = GitHubSecurityFetcher(self._ghas_ctx("https://api.github.com"))
        calls = []
        pages = [
            ([{"number": 1, "rule": {"security_severity_level": "high"}}],
             "https://api.github.com:443/repos/test-org/repo-1/code-scanning/alerts?page=2"),
            ([{"number": 2, "rule": {"security_severity_level": "low"}}], None),
        ]
        with patch.object(fetcher.ctx.session, "request", side_effect=self._paged_transport(pages, calls)):
            report = fetcher.fetch(self._repo_view(), self._ghas_subtype("code_scanning"))

        self.assertEqual(len(calls), 2)
        self.assertEqual(report.count, 2)
        self.assertEqual([alert["number"] for alert in json.loads(report.content)], [1, 2])

    def test_ghes_same_host_next_link_is_followed(self):
        fetcher = GitHubSecurityFetcher(self._ghas_ctx("https://ghes.corp.example.com/api/v3"))
        calls = []
        pages = [
            ([{"id": 1, "name": "r1", "full_name": "test-org/r1"}],
             "https://ghes.corp.example.com/api/v3/organizations/1/repos?page=2"),
            ([{"id": 2, "name": "r2", "full_name": "test-org/r2"}], None),
        ]
        with patch.object(fetcher.ctx.session, "request", side_effect=self._paged_transport(pages, calls)):
            records = fetcher.discover()

        self.assertEqual(calls[1], "https://ghes.corp.example.com/api/v3/organizations/1/repos?page=2")
        self.assertEqual({r.vendor_name for r in records}, {"r1", "r2"})

    def test_code_scanning_over_row_cap_raises(self):
        fetcher = GitHubSecurityFetcher(self._ghas_ctx("https://api.github.com"))
        alert = {"rule": {"security_severity_level": "high"}}
        pages = [
            ([{**alert, "number": 1}, {**alert, "number": 2}],
             "https://api.github.com/repos/test-org/repo-1/code-scanning/alerts?page=2"),
            ([{**alert, "number": 3}, {**alert, "number": 4}], None),
        ]
        with patch("dojo.pro.connectors.fetchers.base.MAX_FINDINGS_PER_REPORT", 3), \
             patch.object(fetcher.ctx.session, "request", side_effect=self._paged_transport(pages, [])), \
             self.assertRaises(FetchError) as cm:
            fetcher.fetch(self._repo_view(), self._ghas_subtype("code_scanning"))
        self.assertIn("more than 3 findings", str(cm.exception))

    def test_dependabot_over_row_cap_raises(self):
        fetcher = GitHubSecurityFetcher(self._ghas_ctx("https://api.github.com"))

        def page(node_ids, has_next):
            return {
                "data": {
                    "repository": {
                        "url": "https://github.com/test-org/repo-1",
                        "vulnerabilityAlerts": {
                            "pageInfo": {"hasNextPage": has_next, "endCursor": "c1" if has_next else None},
                            "nodes": [{"id": node_id} for node_id in node_ids],
                        },
                    },
                },
            }

        pages = [(page(["n1", "n2"], has_next=True), None), (page(["n3"], has_next=False), None)]
        calls = []
        with patch("dojo.pro.connectors.fetchers.base.MAX_FINDINGS_PER_REPORT", 2), \
             patch.object(fetcher.ctx.session, "request", side_effect=self._paged_transport(pages, calls)), \
             self.assertRaises(FetchError) as cm:
            fetcher.fetch(self._repo_view(), self._ghas_subtype("dependabot"))
        self.assertEqual(len(calls), 2)
        self.assertIn("more than 2 findings", str(cm.exception))

    def test_repository_without_alerts_returns_empty_report(self):
        from dojo.tools.github_sast.parser import GithubSASTParser  # noqa: PLC0415
        from dojo.tools.github_secrets_detection_report.parser import (  # noqa: PLC0415
            GithubSecretsDetectionReportParser,
        )

        for key, parser in (("code_scanning", GithubSASTParser()), ("secret_scanning", GithubSecretsDetectionReportParser())):
            with self.subTest(subtype=key):
                fetcher = GitHubSecurityFetcher(self._ghas_ctx("https://api.github.com"))
                subtype = self._ghas_subtype(key)
                with patch.object(fetcher.ctx.session, "request", side_effect=self._paged_transport([([], None)], [])):
                    report = fetcher.fetch(self._repo_view(), subtype)

                self.assertEqual(report.content, subtype.empty_report)
                self.assertEqual(report.count, 0)
                self.assertEqual(parser.get_findings(io.BytesIO(report.content), None), [])

    def test_asset_discovery_follows_link_pagination(self):
        connector = self._make_github_asset_connector()
        spec = get_spec("github")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubRepositoriesFetcher(ctx)

        p1_data = [{"id": 1, "name": "repo-p1", "owner": {"login": "user-a", "type": "User"}}]
        p2_data = [{"id": 2, "name": "repo-p2", "owner": {"login": "user-a", "type": "User"}}]

        call_idx = 0

        def mock_request(method, url, **kwargs):
            nonlocal call_idx
            call_idx += 1
            if call_idx == 1:
                return p1_data, MockResponse(p1_data, links={"next": {"url": "https://api.github.com/user/repos?page=2"}})
            return p2_data, MockResponse(p2_data)

        with patch.object(fetcher.api, "request", side_effect=mock_request):
            records = fetcher.discover()

        self.assertEqual(len(records), 2)
        names = {r.vendor_name for r in records}
        self.assertEqual(names, {"repo-p1", "repo-p2"})

    def test_org_repos_go_to_org_display_name(self):
        connector = self._make_github_asset_connector(auto_map=True)
        spec = get_spec("github")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubRepositoriesFetcher(ctx)

        repos = [
            {"id": 201, "name": "service-x", "full_name": "corp-org/service-x", "owner": {"login": "corp-org", "type": "Organization"}},
        ]
        org_details = {"name": "Corporate Engineering"}

        def mock_request(method, url, **kwargs):
            if "/orgs/corp-org" in url:
                return org_details, MockResponse(org_details)
            return repos, MockResponse(repos)

        with patch.object(fetcher.api, "request", side_effect=mock_request):
            records = fetcher.discover()

        self.assertEqual(records[0].organization_name, "Corporate Engineering")

        # Now test asset discovery sync creates the product under "Corporate Engineering"
        with patch.object(GitHubRepositoriesFetcher, "check", return_value=CheckResult(visible=1)), \
             patch.object(GitHubRepositoriesFetcher, "discover", return_value=records):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        product = Product.objects.filter(name="service-x").first()
        self.assertIsNotNone(product)
        self.assertEqual(product.prod_type.name, "Corporate Engineering")

    def test_same_named_repositories_map_by_full_name(self):
        connector = self._make_github_asset_connector(auto_map=True)
        repos = [
            {"id": 301, "name": "api", "full_name": "org-alpha/api", "owner": {"login": "org-alpha", "type": "User"}},
            {"id": 302, "name": "api", "full_name": "org-beta/api", "owner": {"login": "org-beta", "type": "User"}},
        ]

        spec = get_spec("github")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubRepositoriesFetcher(ctx)

        with patch.object(fetcher.api, "paginate_link", return_value=iter(repos)):
            discovered = fetcher.discover()

        with patch.object(GitHubRepositoriesFetcher, "check", return_value=CheckResult(visible=1)), \
             patch.object(GitHubRepositoriesFetcher, "discover", return_value=discovered):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        self.assertTrue(Product.objects.filter(name="api").exists())
        self.assertTrue(Product.objects.filter(name="org-beta/api").exists())

    def test_personal_repos_go_to_github_connector_organization(self):
        connector = self._make_github_asset_connector(auto_map=True)
        repos = [
            {"id": 401, "name": "my-tool", "full_name": "alice/my-tool", "owner": {"login": "alice", "type": "User"}},
        ]

        spec = get_spec("github")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubRepositoriesFetcher(ctx)

        with patch.object(fetcher.api, "paginate_link", return_value=iter(repos)):
            discovered = fetcher.discover()

        self.assertEqual(discovered[0].organization_name, "")

        with patch.object(GitHubRepositoriesFetcher, "check", return_value=CheckResult(visible=1)), \
             patch.object(GitHubRepositoriesFetcher, "discover", return_value=discovered):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        product = Product.objects.filter(name="my-tool").first()
        self.assertIsNotNone(product)
        self.assertEqual(product.prod_type.name, "GitHub Connector")

    def test_auto_map_off_creates_no_asset(self):
        connector = self._make_github_asset_connector(auto_map=False)
        repos = [
            {"id": 501, "name": "unmapped-tool", "full_name": "alice/unmapped-tool", "owner": {"login": "alice", "type": "User"}},
        ]

        spec = get_spec("github")
        ctx = services.fetch_context(connector, spec)
        fetcher = GitHubRepositoriesFetcher(ctx)

        with patch.object(fetcher.api, "paginate_link", return_value=iter(repos)):
            discovered = fetcher.discover()

        with patch.object(GitHubRepositoriesFetcher, "check", return_value=CheckResult(visible=1)), \
             patch.object(GitHubRepositoriesFetcher, "discover", return_value=discovered):
            op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        rec = UpstreamRecord.objects.filter(connector=connector, vendor_id="501").first()
        self.assertIsNotNone(rec)
        self.assertEqual(rec.state, RecordState.NEW)
        self.assertIsNone(rec.product)
        self.assertFalse(Product.objects.filter(name="unmapped-tool").exists())

    def test_asset_sync_flags_missing_repos(self):
        connector = self._make_github_asset_connector()
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="601",
            vendor_name="vanishing-repo",
            state=RecordState.GOOD,
            product=self.asset_a,
        )

        with patch.object(GitHubRepositoriesFetcher, "check", return_value=CheckResult(visible=0)), \
             patch.object(GitHubRepositoriesFetcher, "discover", return_value=[]):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.SUCCESS, op.errors)
        rec.refresh_from_db()
        self.assertEqual(rec.state, RecordState.MISSING)

    def test_rate_limit_fails_cleanly(self):
        connector = self._make_github_asset_connector()
        rec = UpstreamRecord.objects.create(
            connector=connector,
            vendor_id="701",
            vendor_name="repo-active",
            state=RecordState.GOOD,
            product=self.asset_a,
        )
        exhausted = MockResponse({"message": "API rate limit exceeded"}, status_code=403,
                                 headers={"X-RateLimit-Remaining": "0"})

        with patch("requests.Session.request", return_value=exhausted):
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(op.status, OperationStatus.FAILED)
        self.assertTrue(any("GitHub rate limit reached" in err for err in op.errors), op.errors)
        rec.refresh_from_db()
        # Record remains in GOOD state, NOT marked MISSING
        self.assertEqual(rec.state, RecordState.GOOD)

    def test_ui_catalog_and_new_views(self):
        entries = catalog()
        ghas_spec = [e for e in entries if e.key == "github-security"][0]
        gh_spec = [e for e in entries if e.key == "github"][0]
        self.assertTrue(ghas_spec.available)
        self.assertTrue(gh_spec.available)

        self.client.force_login(self.admin)

        # Catalog page contains both tiles
        resp = self.client.get(reverse("pro_connectors_upstream"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "GitHub Advanced Security")
        self.assertContains(resp, "GitHub")

        # New connector form for github-security shows organization and issue fields
        resp = self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "github-security"}))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Organization")
        self.assertContains(resp, "Issue Labels")

        # New connector form for github has fixed location and no import fields
        resp = self.client.get(reverse("pro_connectors_upstream_new", kwargs={"key": "github"}))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "https://api.github.com")
        self.assertNotContains(resp, "Issue Labels")
