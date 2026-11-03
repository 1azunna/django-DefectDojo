"""Tests for the partial-failure guard during upstream connector API pulls."""
from datetime import time, timedelta
from unittest.mock import patch

from django.utils import timezone

from dojo.importers.services import import_scan
from dojo.models import Product_API_Scan_Configuration, Test, Tool_Configuration, Tool_Type
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType
from dojo.pro.connectors.parsers.sonarqube import SonarQubeConnectorParser
from dojo.pro.connectors.registry import get_spec
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.tools.api_sonarqube.api_client import SonarQubeAPI
from dojo.tools.api_sonarqube.importer import SonarQubeApiImporter
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

SECRET = "sonarqube-secret-token"
SSRF_CHECK = "dojo.pro.connectors.services.validate_url_for_ssrf"

PROJECT_DATA = {"key": "demo_project", "name": "Demo Project"}
ISSUES_DATA = [
    {
        "key": "issue-1",
        "status": "OPEN",
        "type": "VULNERABILITY",
        "message": "SQL Injection vulnerability in login",
        "component": "app/auth.py",
        "line": 42,
        "rule": "squid:S2077",
        "severity": "CRITICAL",
        "project": "demo_project",
    },
]
HOTSPOTS_DATA = [
    {
        "key": "hotspot-1",
        "status": "TO_REVIEW",
        "message": "Verify pseudo-random number generator usage",
        "component": "app/crypto.py",
        "line": 15,
        "vulnerabilityProbability": "HIGH",
        "project": "demo_project",
    },
]
RULE_DATA = {
    "rule": {
        "htmlDesc": "<p>Format SQL queries with bind variables.</p>",
        "sysTags": ["cwe:89"],
    },
}
HOTSPOT_RULE_DATA = {
    "vulnerabilityDescription": "<p>PRNG is predictable.</p>",
    "fixRecommendations": "Use secrets module (CWE-338)",
    "riskDescription": "Predictable cryptographic tokens.",
}


class _CountResponse:
    def __init__(self, body, status_code=200):
        self.body = body
        self.status_code = status_code
        self.ok = status_code < 400

    def json(self):
        return self.body


class CountTransport:

    """Fakes requests.Session.get for the page-size-1 count requests; any other URL is recorded, never raised."""

    def __init__(self, issues=10, hotspots=10):
        self.bodies = {
            "/issues/search": {"paging": {"total": issues}},
            "/hotspots/search": {"paging": {"total": hotspots}},
        }
        self.calls = []
        self.unexpected = []

    def get(self, session, url, params=None, **kwargs):
        for suffix, body in self.bodies.items():
            if url.endswith(suffix) and (params or {}).get("ps") == 1:
                self.calls.append((suffix, dict(params), kwargs))
                return _CountResponse(body)
        self.unexpected.append((url, params))
        return _CountResponse({}, status_code=599)

    def patch(self):
        return patch("requests.Session.get", autospec=True, side_effect=self.get)

    def params(self, suffix):
        return [params for called, params, _kwargs in self.calls if called == suffix]


class ConnectorWorldMixin(ProWorldMixin):
    @classmethod
    def make_connector(cls, key="sonarqube", label="SonarQube Prod", **extra):
        spec = get_spec(key)
        data = {
            "label": label,
            "location": "https://sonar.example.com",
            "secret": SECRET,
            "minimum_severity": "Info",
            "enabled": True,
            "sync_interval_hours": 24,
            "sync_time": time(0, 15),
            "discovery_interval_hours": 24,
            "discovery_time": time(0, 0),
            **extra,
        }
        return services.save_connector(spec, data, user=cls.admin)


class PartialFailureGuardTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.connector = self.make_connector()
        self.record = services.add_record(
            self.connector, vendor_id="demo_project", vendor_name="Demo Project", product=self.asset_a,
        )
        self.transport = CountTransport()

    def _default_patches(self):
        return (
            patch.object(SonarQubeAPI, "test_product_connection", autospec=True, return_value="ok"),
            patch.object(SonarQubeAPI, "get_project", autospec=True, return_value=PROJECT_DATA),
            patch.object(SonarQubeAPI, "find_project", autospec=True, return_value=PROJECT_DATA),
            patch.object(SonarQubeAPI, "find_issues", autospec=True, return_value=ISSUES_DATA),
            patch.object(SonarQubeAPI, "get_rule", autospec=True, return_value=RULE_DATA),
            patch.object(SonarQubeAPI, "find_hotspots", autospec=True, return_value=HOTSPOTS_DATA),
            patch.object(SonarQubeAPI, "get_hotspot_rule", autospec=True, return_value=HOTSPOT_RULE_DATA),
            patch(SSRF_CHECK),
            self.transport.patch(),
        )

    def test_hotspot_failure_fails_the_sync_and_closes_nothing(self):
        # 1. First sync imports both issues and hotspots successfully
        with self._default_patches()[0], self._default_patches()[1], self._default_patches()[2], \
             self._default_patches()[3], self._default_patches()[4], self._default_patches()[5], \
             self._default_patches()[6], self._default_patches()[7], self._default_patches()[8]:
            op1 = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
            op1 = services.execute_operation(op1.id)

        self.assertEqual(OperationStatus.SUCCESS, op1.status, op1.errors)
        self.record.refresh_from_db()
        test = self.record.test
        self.assertIsNotNone(test)
        initial_findings = list(test.finding_set.all())
        self.assertEqual(2, len(initial_findings))
        for finding in initial_findings:
            self.assertTrue(finding.active)
            self.assertFalse(finding.is_mitigated)

        # 2. Second sync fails when find_hotspots raises
        with patch.object(SonarQubeAPI, "test_product_connection", autospec=True, return_value="ok"), \
             patch.object(SonarQubeAPI, "get_project", autospec=True, return_value=PROJECT_DATA), \
             patch.object(SonarQubeAPI, "find_issues", autospec=True, return_value=ISSUES_DATA), \
             patch.object(SonarQubeAPI, "get_rule", autospec=True, return_value=RULE_DATA), \
             patch.object(SonarQubeAPI, "find_hotspots", autospec=True, side_effect=RuntimeError("Hotspots service unavailable")), \
             patch(SSRF_CHECK), self.transport.patch():
            op2 = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
            op2 = services.execute_operation(op2.id)

        self.assertEqual(OperationStatus.FAILED, op2.status)
        self.assertTrue(any(self.record.display_name in err for err in op2.errors))
        self.assertTrue(any("Hotspots service unavailable" in err for err in op2.errors))

        # Assert open hotspot and issue findings of the first sync are STILL active and nothing closed
        for finding in initial_findings:
            finding.refresh_from_db()
            self.assertTrue(finding.active)
            self.assertFalse(finding.is_mitigated)
            self.assertIsNone(finding.mitigated)

        # Assert Diagnostics event reads "Sync failed: <record>: <error>"
        diag = DiagnosticEvent.objects.filter(source="connector").order_by("-id").first()
        self.assertIsNotNone(diag)
        self.assertIn("Sync failed:", diag.summary)
        self.assertIn(self.record.display_name, diag.summary)
        self.assertIn("Hotspots service unavailable", diag.summary)

    def test_issue_failure_fails_the_sync(self):
        with patch.object(SonarQubeAPI, "test_product_connection", autospec=True, return_value="ok"), \
             patch.object(SonarQubeAPI, "get_project", autospec=True, return_value=PROJECT_DATA), \
             patch.object(SonarQubeAPI, "find_issues", autospec=True, side_effect=RuntimeError("Issues API network timeout")), \
             patch.object(SonarQubeAPI, "find_hotspots", autospec=True, return_value=HOTSPOTS_DATA), \
             patch(SSRF_CHECK), self.transport.patch():
            op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertTrue(any(self.record.display_name in err for err in op.errors))
        self.assertTrue(any("Issues API network timeout" in err for err in op.errors))

    def test_first_import_failure_leaves_no_empty_test(self):
        # Create a new record with no test
        record2 = services.add_record(
            self.connector, vendor_id="proj_clean", vendor_name="Proj Clean", product=self.asset_b,
        )
        self.assertIsNone(record2.test)

        with patch.object(SonarQubeAPI, "test_product_connection", autospec=True, return_value="ok"), \
             patch.object(SonarQubeAPI, "get_project", autospec=True, return_value={"key": "proj_clean", "name": "Proj Clean"}), \
             patch.object(SonarQubeAPI, "find_issues", autospec=True, side_effect=RuntimeError("Parsing failed")), \
             patch(SSRF_CHECK), self.transport.patch():
            op = services.request_operation(self.connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)

        self.assertEqual(OperationStatus.FAILED, op.status)
        record2.refresh_from_db()
        self.assertIsNone(record2.test)

        spec = get_spec(self.connector.connector_key)
        engagement = services.connector_engagement(self.connector, spec, self.asset_b, self.admin, create=False)
        if engagement:
            self.assertEqual(0, Test.objects.filter(engagement=engagement, title=record2.display_name[:255]).count())

    def test_oss_api_import_outside_connectors_is_unchanged(self):
        # Create a direct OSS Tool_Configuration and Product_API_Scan_Configuration
        tool_type, _ = Tool_Type.objects.get_or_create(name="SonarQube")
        tool_config = Tool_Configuration.objects.create(
            name="SonarQube OSS Direct",
            tool_type=tool_type,
            authentication_type="API",
            url="https://sonar.example.com",
            api_key=SECRET,
        )
        api_config = Product_API_Scan_Configuration.objects.create(
            product=self.asset_a,
            tool_configuration=tool_config,
            service_key_1="demo_project",
        )
        engagement = self.asset_a.engagement_set.create(
            name="Direct OSS Engagement",
            target_start=timezone.now().date(),
            target_end=(timezone.now() + timedelta(days=30)).date(),
            lead=self.admin,
        )

        # find_hotspots raises an exception, but outside connector sync strict_api_pull is False,
        # so OSS importer catches it, sends sonarqube_failed notification, and returns gathered issues
        with patch.object(SonarQubeAPI, "get_project", autospec=True, return_value=PROJECT_DATA), \
             patch.object(SonarQubeAPI, "find_issues", autospec=True, return_value=ISSUES_DATA), \
             patch.object(SonarQubeAPI, "get_rule", autospec=True, return_value=RULE_DATA), \
             patch.object(SonarQubeAPI, "find_hotspots", autospec=True, side_effect=RuntimeError("Hotspots down in OSS")):
            result = import_scan(
                user=self.admin,
                scan_file=None,
                scan_type="SonarQube API Import",
                engagement=engagement,
                api_scan_configuration=api_config,
                auto_create_context=True,
            )

        self.assertIsNotNone(result.test)
        self.assertEqual(1, result.test.finding_set.count())
        finding = result.test.finding_set.first()
        self.assertIn("SQL Injection", finding.title)


ISSUE_CAP_ERROR = (
    "This project has 10,001 issues of the selected types; SonarQube's API returns at most 10,000, so the sync "
    "stopped rather than close the rest. Select fewer issue types for this connector."
)
HOTSPOT_CAP_ERROR = (
    "This project has 10,001 security hotspots; SonarQube's API returns at most 10,000, so the sync stopped rather "
    "than close the rest. Clear Security Hotspots in this connector's Security Issue Types."
)


class SonarQubeResultCapTest(ConnectorWorldMixin, DojoTestCase):

    """VC8: a strict pull reads paging.total first and fails above SonarQube's 10,000-result cap."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def _connector_with_record(self, label="SonarQube Cap", product=None, **extra):
        connector = self.make_connector(label=label, **extra)
        record = services.add_record(
            connector, vendor_id="demo_project", vendor_name="Demo Project", product=product or self.asset_a,
        )
        return connector, record

    def _sync(self, connector, transport, issues=ISSUES_DATA, hotspots=HOTSPOTS_DATA):
        with patch.object(SonarQubeAPI, "test_product_connection", autospec=True, return_value="ok"), \
             patch.object(SonarQubeAPI, "get_project", autospec=True, return_value=PROJECT_DATA), \
             patch.object(SonarQubeAPI, "find_project", autospec=True, return_value=PROJECT_DATA), \
             patch.object(SonarQubeAPI, "find_issues", autospec=True, return_value=issues) as find_issues, \
             patch.object(SonarQubeAPI, "get_rule", autospec=True, return_value=RULE_DATA), \
             patch.object(SonarQubeAPI, "find_hotspots", autospec=True, return_value=hotspots) as find_hotspots, \
             patch.object(SonarQubeAPI, "get_hotspot_rule", autospec=True, return_value=HOTSPOT_RULE_DATA), \
             patch(SSRF_CHECK), transport.patch():
            op = services.request_operation(connector, OperationType.SYNC, user=self.admin)
            op = services.execute_operation(op.id)
        self.assertEqual([], transport.unexpected)
        return op, find_issues, find_hotspots

    def _assert_issue_params(self, params, organization=None):
        expected = {"componentKeys": "demo_project", "types": "VULNERABILITY", "p": 1, "ps": 1}
        if organization:
            expected["organization"] = organization
        self.assertEqual(expected, params)

    def _assert_hotspot_params(self, params, organization=None):
        expected = {"projectKey": "demo_project", "p": 1, "ps": 1}
        if organization:
            expected["organization"] = organization
        self.assertEqual(expected, params)

    def _first_sync(self, connector, record):
        op, _issues, _hotspots = self._sync(connector, CountTransport())
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        record.refresh_from_db()
        findings = {f.unique_id_from_tool: f for f in record.test.finding_set.all()}
        self.assertEqual({"issue-1", "hotspot:hotspot-1"}, set(findings))
        return findings

    def _assert_open(self, finding):
        finding.refresh_from_db()
        self.assertTrue(finding.active)
        self.assertFalse(finding.is_mitigated)
        self.assertIsNone(finding.mitigated)

    def test_issues_over_the_cap_fail_the_sync_and_close_nothing(self):
        connector, record = self._connector_with_record()
        findings = self._first_sync(connector, record)

        transport = CountTransport(issues=10_001)
        op, find_issues, _hotspots = self._sync(connector, transport, issues=[])

        self.assertEqual(OperationStatus.FAILED, op.status)
        # The message ends the error as written: a ValueError would come back wrapped as '["..."]'
        self.assertTrue(any(err.endswith(f": {ISSUE_CAP_ERROR}") for err in op.errors), op.errors)
        self.assertFalse(any("['" in err or '["' in err for err in op.errors), op.errors)
        find_issues.assert_not_called()
        self.assertEqual(1, len(transport.params("/issues/search")))
        self._assert_issue_params(transport.params("/issues/search")[0])
        self._assert_open(findings["issue-1"])

    def test_hotspots_over_the_cap_fail_the_sync_and_close_nothing(self):
        connector, record = self._connector_with_record()
        findings = self._first_sync(connector, record)

        transport = CountTransport(hotspots=10_001)
        op, _issues, find_hotspots = self._sync(connector, transport, hotspots=[])

        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertTrue(any(err.endswith(f": {HOTSPOT_CAP_ERROR}") for err in op.errors), op.errors)
        self.assertFalse(any("['" in err or '["' in err for err in op.errors), op.errors)
        find_hotspots.assert_not_called()
        self._assert_hotspot_params(transport.params("/hotspots/search")[0])
        self._assert_open(findings["hotspot:hotspot-1"])
        self._assert_open(findings["issue-1"])

    def test_exactly_ten_thousand_results_proceed(self):
        connector, _record = self._connector_with_record(organization="acme")
        transport = CountTransport(issues=10_000, hotspots=10_000)
        op, find_issues, find_hotspots = self._sync(connector, transport)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        find_issues.assert_called_once()
        find_hotspots.assert_called_once()
        self.assertEqual(1, len(transport.params("/issues/search")))
        self.assertEqual(1, len(transport.params("/hotspots/search")))
        self._assert_issue_params(transport.params("/issues/search")[0], organization="acme")
        self._assert_hotspot_params(transport.params("/hotspots/search")[0], organization="acme")
        for _suffix, _params, kwargs in transport.calls:
            self.assertEqual({"User-Agent": "DefectDojo"}, kwargs["headers"])
            self.assertIn("timeout", kwargs)

    def test_each_count_runs_only_for_the_kinds_the_connector_imports(self):
        issues_only, _record = self._connector_with_record(label="Issues Only", issue_types=["VULNERABILITY"])
        transport = CountTransport(hotspots=10_001)
        op, _issues, find_hotspots = self._sync(issues_only, transport)
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual([], transport.params("/hotspots/search"))
        self.assertEqual(1, len(transport.params("/issues/search")))
        find_hotspots.assert_not_called()

        hotspots_only, _record = self._connector_with_record(
            label="Hotspots Only", product=self.asset_b, issue_types=["HOTSPOT"],
        )
        transport = CountTransport(issues=10_001)
        op, find_issues, _hotspots = self._sync(hotspots_only, transport)
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual([], transport.params("/issues/search"))
        self.assertEqual(1, len(transport.params("/hotspots/search")))
        find_issues.assert_not_called()

    def test_count_uses_the_branch_the_import_uses(self):
        connector, record = self._connector_with_record(organization="acme")
        self._first_sync(connector, record)
        # A connector sync reimports into the record's test, so its branch is the test's Branch Tag
        record.refresh_from_db()
        Test.objects.filter(id=record.test.id).update(branch_tag="release-1")

        transport = CountTransport()
        op, find_issues, find_hotspots = self._sync(connector, transport)

        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual("release-1", find_issues.call_args.kwargs["branch"])
        self.assertEqual("release-1", find_hotspots.call_args.kwargs["branch"])
        issue_params = transport.params("/issues/search")
        hotspot_params = transport.params("/hotspots/search")
        self.assertEqual(1, len(issue_params))
        self.assertEqual(1, len(hotspot_params))
        self.assertEqual({"componentKeys": "demo_project", "types": "VULNERABILITY", "p": 1, "ps": 1,
                          "organization": "acme", "branch": "release-1"}, issue_params[0])
        self.assertEqual({"projectKey": "demo_project", "p": 1, "ps": 1, "organization": "acme",
                          "branch": "release-1"}, hotspot_params[0])

    def test_count_without_a_total_fails_the_sync(self):
        connector, _record = self._connector_with_record()
        transport = CountTransport()
        transport.bodies["/issues/search"] = {"paging": {}}
        op, find_issues, _hotspots = self._sync(connector, transport)

        self.assertEqual(OperationStatus.FAILED, op.status)
        errors = " ".join(op.errors)
        self.assertIn("/issues/search", errors)
        self.assertIn("200", errors)
        find_issues.assert_not_called()

    def test_outside_a_strict_pull_no_count_is_requested(self):
        tool_type, _ = Tool_Type.objects.get_or_create(name="SonarQube")
        tool_config = Tool_Configuration.objects.create(
            name="SonarQube Not Strict", tool_type=tool_type, authentication_type="API",
            url="https://sonar.example.com/api", api_key=SECRET, extras="VULNERABILITY",
        )
        api_config = Product_API_Scan_Configuration.objects.create(
            product=self.asset_a, tool_configuration=tool_config, service_key_1="demo_project",
        )
        test = Test.objects.create(
            engagement=self.test_a.engagement, test_type=self.test_type, target_start=timezone.now(),
            target_end=timezone.now(), api_scan_configuration=api_config,
        )
        transport = CountTransport(issues=10_001, hotspots=10_001)
        with patch.object(SonarQubeApiImporter, "import_issues", return_value=[]) as import_issues, \
             patch.object(SonarQubeApiImporter, "import_hotspots", return_value=[]) as import_hotspots, \
             patch.object(SonarQubeAPI, "get_project", autospec=True, return_value=PROJECT_DATA), \
             transport.patch():
            findings = SonarQubeConnectorParser(options={"hotspots": True}).get_findings(None, test)

        self.assertEqual([], findings)
        self.assertEqual([], transport.calls)
        self.assertEqual([], transport.unexpected)
        import_issues.assert_called_once_with(test)
        import_hotspots.assert_called_once_with(test)
