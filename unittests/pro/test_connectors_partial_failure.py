"""Tests for the partial-failure guard during upstream connector API pulls."""
from datetime import time, timedelta
from unittest.mock import patch

from django.utils import timezone

from dojo.importers.services import import_scan
from dojo.models import Product_API_Scan_Configuration, Test, Tool_Configuration, Tool_Type
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType
from dojo.pro.connectors.registry import get_spec
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.tools.api_sonarqube.api_client import SonarQubeAPI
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
        )

    def test_hotspot_failure_fails_the_sync_and_closes_nothing(self):
        # 1. First sync imports both issues and hotspots successfully
        with self._default_patches()[0], self._default_patches()[1], self._default_patches()[2], \
             self._default_patches()[3], self._default_patches()[4], self._default_patches()[5], \
             self._default_patches()[6], self._default_patches()[7]:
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
             patch(SSRF_CHECK):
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
             patch(SSRF_CHECK):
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
             patch(SSRF_CHECK):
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
