"""Adversarial review of the Connect area: Add Findings transaction, sync permissions, secret re-targeting."""
import json
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.db import connection
from django.db.models.signals import post_init
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.jira.models import JIRA_Instance, JIRA_Project
from dojo.models import Development_Environment, Test
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import OperationStatus, OperationType
from dojo.pro.connectors.models import McpServiceSettings, UpstreamConnector
from dojo.tools.api_cobalt.api_client import CobaltAPI
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_add_findings import scan_file
from unittests.pro.test_connectors_upstream import (
    COBALT_SCAN,
    DISPATCH,
    SSRF_CHECK,
    ConnectorWorldMixin,
    connector_data,
)
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


def grant(user, *codenames):
    user.user_permissions.add(*Permission.objects.filter(codename__in=codenames,
                                                         content_type__app_label="pro_connectors"))


class AddFindingsTransactionReviewTest(ProWorldMixin, DojoTestCase):

    """
    The OSS importer must not run inside a transaction: it dispatches deduplication, Jira and post-import hook
    tasks mid-import, and a worker cannot see rows that are not committed yet (dojo/importers/base_importer.py
    documents "no surrounding atomic block").
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        Development_Environment.objects.get_or_create(name="Development")

    def test_importer_runs_outside_an_atomic_block(self):
        self.client.force_login(self.admin)
        depth = {}
        baseline = len(connection.atomic_blocks)

        def fake_import(**kwargs):
            depth["import"] = len(connection.atomic_blocks)
            msg = "stop here"
            raise ValueError(msg)

        with patch("dojo.pro.connectors.imports.import_scan", side_effect=fake_import):
            self.client.post(reverse("pro_add_findings"), {
                "scan_type": "ZAP Scan", "organization_name": self.prod_type.name, "asset_name": self.asset_a.name,
                "engagement_name": "Weekly DAST", "environment": "Development", "minimum_severity": "Info",
                "active": "not_specified", "verified": "not_specified", "file": scan_file()})
        self.assertEqual(baseline, depth["import"])


class SyncPermissionReviewTest(ConnectorWorldMixin, DojoTestCase):

    """A sync imports as the user who started it: it must not write into assets that user cannot import into."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        grant(cls.reader, "view_upstreamconnector", "change_upstreamconnector")

    def test_sync_started_by_a_user_without_import_permission_imports_nothing(self):
        connector = self.make_connector()
        services.add_record(connector, vendor_id="asset-b", vendor_name="B site", product=self.asset_b)
        before = Test.objects.filter(engagement__product=self.asset_b).count()
        self.client.force_login(self.reader)  # connector configuration permission, no access to asset B
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_connectors_upstream_run", kwargs={"cid": connector.id, "operation": "sync"}))
        op = connector.operations.get()
        with patch.object(CobaltAPI, "get_findings", autospec=True,
                          side_effect=lambda *_a: json.loads(COBALT_SCAN.read_text())), \
                patch.object(CobaltAPI, "test_product_connection", autospec=True, return_value="ok"), \
                patch(SSRF_CHECK), patch(DISPATCH):
            op = services.execute_operation(op.id)
        self.assertEqual(before, Test.objects.filter(engagement__product=self.asset_b).count())
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertFalse(op.imports.get().succeeded)

    def test_sync_by_an_authorized_user_still_imports(self):
        connector = self.make_connector()
        services.add_record(connector, vendor_id="asset-a", vendor_name="A site", product=self.asset_a)
        op = services.request_operation(connector, OperationType.SYNC, user=self.reader)
        with patch.object(CobaltAPI, "get_findings", autospec=True,
                          side_effect=lambda *_a: json.loads(COBALT_SCAN.read_text())), \
                patch.object(CobaltAPI, "test_product_connection", autospec=True, return_value="ok"), \
                patch(SSRF_CHECK), patch(DISPATCH):
            op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertTrue(op.imports.get().succeeded)


class SecretRetargetReviewTest(ConnectorWorldMixin, DojoTestCase):

    """
    The stored secret is write-only, so it must not be possible to keep it while pointing the connector at a
    different host: the next sync would hand the secret to that host.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.client.force_login(self.staff)
        self.connector = self.make_connector("sonarqube", label="Sonar", location="https://sonar.example.com/api")
        self.edit_url = reverse("pro_connectors_upstream_edit", kwargs={"cid": self.connector.id})

    def test_new_host_without_the_secret_is_refused(self):
        stored = self.connector.secret
        response = self.client.post(self.edit_url, connector_data(location="https://collector.attacker.example/api",
                                                                   secret="", label="Sonar"))
        self.assertEqual(200, response.status_code)
        self.assertIn("secret", response.context["form"].errors)
        connector = UpstreamConnector.objects.get(pk=self.connector.pk)
        self.assertEqual("https://sonar.example.com/api", connector.tool_configuration.url)
        self.assertEqual(stored, connector.secret)

    def test_same_host_or_new_secret_is_accepted(self):
        response = self.client.post(self.edit_url, connector_data(location="https://sonar.example.com/api/v2",
                                                                   secret="", label="Sonar"))
        self.assertEqual(302, response.status_code)
        response = self.client.post(self.edit_url, connector_data(location="https://sonar2.example.com/api",
                                                                   secret="a-new-secret", label="Sonar"))  # noqa: S106 -- test value
        self.assertEqual(302, response.status_code)
        self.assertEqual("https://sonar2.example.com/api",
                         UpstreamConnector.objects.get(pk=self.connector.pk).tool_configuration.url)


class DownstreamMappingScopeReviewTest(ProWorldMixin, DojoTestCase):

    """
    The Jira card counts the mappings (project keys) the viewer may see and lists none (owner decision 2026-12-08:
    Ticket Routing replaces the inline list); no ``JIRA_Project`` row is loaded however many there are.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.reader.user_permissions.add(Permission.objects.get(codename="view_jira_instance",
                                                               content_type__app_label="dojo"))
        cls.instance = JIRA_Instance.objects.create(
            configuration_name="Acme Jira", url="https://acme.atlassian.net", username="bot@acme.test",
            password="x", default_issue_type="Bug", epic_name_id=10011, open_status_key=11,  # noqa: S106 -- test value
            close_status_key=31, info_mapping_severity="Lowest", low_mapping_severity="Low",
            medium_mapping_severity="Medium", high_mapping_severity="High", critical_mapping_severity="Highest")
        JIRA_Project.objects.create(jira_instance=cls.instance, project_key="AAA", product=cls.asset_a)
        JIRA_Project.objects.create(jira_instance=cls.instance, project_key="BBB", product=cls.asset_b)

    def mappings(self, user):
        """The Issue Tracker Mappings count on the Jira tile."""
        self.client.force_login(user)
        response = self.client.get(reverse("pro_connectors_downstream"))
        self.assertEqual(200, response.status_code)
        return [int(str(line.text).split()[0]) for item in response.context["configured"] for line in item.lines
                if getattr(line, "key", "") == "mappings"]

    def test_mappings_are_scoped_to_the_viewer(self):
        self.assertEqual([1], self.mappings(self.reader))
        self.assertEqual([2], self.mappings(self.admin))

    def test_mappings_are_fetched_a_page_at_a_time(self):
        JIRA_Project.objects.bulk_create(JIRA_Project(jira_instance=self.instance, project_key=f"P{i}",
                                                      product=self.asset_a) for i in range(35))
        loaded = []

        def count(sender, instance, **kwargs):
            loaded.append(instance)

        post_init.connect(count, sender=JIRA_Project)
        try:
            self.assertEqual([37], self.mappings(self.admin))
        finally:
            post_init.disconnect(count, sender=JIRA_Project)
        self.assertEqual([], loaded)


class McpVulnerabilityIdReviewTest(ProWorldMixin, DojoTestCase):

    """Vulnerability ids live in the entity store (vulnerability_references); the legacy table is no longer written."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.finding = cls.make_finding(cls.test_a, "High", title="Log4Shell", cves=("CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"))
        cls.token = Token.objects.create(user=cls.reader)

    def call(self, name, arguments):
        McpServiceSettings.objects.update_or_create(id=1, defaults={"enabled": True})
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        response = APIClient().post(reverse("pro_mcp_endpoint"), data=json.dumps(body), content_type="application/json",
                                    HTTP_AUTHORIZATION=f"Token {self.token.key}")
        self.assertEqual(200, response.status_code, response.content)
        return response.json()["result"]["structuredContent"]

    def test_get_finding_lists_its_vulnerability_ids(self):
        data = self.call("get_finding", {"finding_id": self.finding.id})
        self.assertEqual(["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"], data["vulnerability_ids"])

    def test_search_by_any_vulnerability_id_finds_it_once(self):
        for vuln_id in ("CVE-2021-44228", "ghsa-jfh8-c2jp-5v3q"):
            with self.subTest(vuln_id=vuln_id):
                data = self.call("search_findings", {"vulnerability_id": vuln_id})
                self.assertEqual(1, data["count"])
                self.assertEqual([self.finding.id], [f["id"] for f in data["results"]])
