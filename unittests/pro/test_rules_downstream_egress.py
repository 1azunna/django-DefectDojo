"""
Triage Engine "Create a Downstream Ticket" (ticket.downstream): one generic step for every ticketing integrator
(owner decision D1.5). Simulate writes rows and sends nothing; live deliveries go through the same
services_downstream.push as Push to Connector, faked only at the GitHub transport.
"""
from __future__ import annotations

from unittest.mock import patch

from django.core.cache import cache

from dojo.pro.connectors.constants import AssignmentConfig
from dojo.pro.connectors.integrators import base as integrator_base
from dojo.pro.connectors.models import (
    DownstreamConnector,
    DownstreamSettings,
    DownstreamTicket,
    IssueTrackerAssignment,
    IssueTrackerMapping,
)
from dojo.pro.rules import nodes, tasks
from dojo.pro.rules.constants import Channel, DeliveryStatus, Fidelity, Mode
from dojo.pro.rules.models import RuleDelivery
from dojo.pro.rules.services import RuleValidationError
from dojo.utils import dojo_crypto_encrypt
from unittests.dojo_test_case import DojoTestCase
from unittests.pro import github_ticketing_fakes as gh
from unittests.pro.sensei_fakes import ConnectRecorder
from unittests.pro.test_connectors_downstream_github import SEVERITY, STATUS
from unittests.pro.test_rules_fixtures import RulesWorldMixin, manual


class DownstreamTicketNodeTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.connector = DownstreamConnector.objects.create(
            integration_type="GitHub", label="Acme GitHub", location=f"https://github.com/{gh.OWNER}",
            secret=dojo_crypto_encrypt(gh.TOKEN))
        cls.mapping = IssueTrackerMapping.objects.create(
            connector=cls.connector, label="App board",
            identifiers={"project_number": str(gh.PROJECT_NUMBER), "repository_name": gh.REPO},
            severity_mapping=SEVERITY, status_mapping=STATUS)
        IssueTrackerAssignment.objects.create(mapping=cls.mapping, product=cls.asset_a,
                                              config=AssignmentConfig.NO_AUTO_FEATURE)

    def setUp(self):
        super().setUp()
        cache.clear()
        self.enterContext(patch.object(integrator_base.time, "sleep"))
        self.sockets = ConnectRecorder()
        self.enterContext(self.sockets.installed())

    def tearDown(self):
        self.assertEqual([], self.sockets.addresses)
        super().tearDown()

    def step(self, **config):
        return ("ticket.downstream", {"connection": str(self.connector.id), "skip_existing": True,
                                      "update_existing": False, **config})

    def test_simulate_writes_a_simulated_row_and_sends_nothing(self):
        finding = self.make_finding(self.test_a, "Critical", title="Simulated")
        rule = self.save(manual(), self.step(), name="Downstream simulate", mode=Mode.SIMULATE)
        transport = gh.GitHubTransport([])
        with transport.installed():
            run = self.run_rule(rule)
        self.assertEqual([], transport.requests)
        delivery = RuleDelivery.objects.get(run_id=run.id, finding=finding)
        self.assertEqual((Channel.DOWNSTREAM, DeliveryStatus.SIMULATED, Fidelity.DOJO_REQUEST, "GitHub - Acme GitHub"),
                         (delivery.channel, delivery.status, delivery.payload_fidelity, delivery.target))
        self.assertEqual({"finding_id": finding.id, "operation": "create", "summary": finding.title,
                          "mapping_id": self.mapping.id}, delivery.payload)

    def test_live_sends_through_the_same_service_and_records_external_ref(self):
        finding = self.make_finding(self.test_a, "Critical", title="Live")
        rule = self.save(manual(), self.step(), name="Downstream live", mode=Mode.LIVE)
        run = self.run_rule(rule)
        delivery = RuleDelivery.objects.get(run_id=run.id, finding=finding)
        self.assertEqual(DeliveryStatus.PENDING, delivery.status)
        transport = gh.GitHubTransport([gh.resolve(), gh.create_issue(), gh.add_item(),
                                        gh.set_option("F_PRIORITY", "OPT_P4"), gh.set_option("F_STATUS", "OPT_IP")])
        with transport.installed():
            status = tasks.dispatch_delivery(delivery.id)
        transport.assert_complete(self)
        self.assertEqual(DeliveryStatus.SENT, status)
        delivery.refresh_from_db()
        self.assertEqual(f"{gh.OWNER}/{gh.REPO}#12", delivery.external_ref)
        self.assertEqual(f"https://github.com/{gh.OWNER}/{gh.REPO}/issues/12", delivery.external_url)
        self.assertTrue(DownstreamTicket.objects.filter(mapping=self.mapping, finding=finding, external_id="12").exists())

    def test_live_create_refused_when_a_ticket_exists(self):
        finding = self.make_finding(self.test_a, "Critical", title="Linked")
        rule = self.save(manual(), self.step(), name="Downstream live", mode=Mode.LIVE)
        run = self.run_rule(rule)
        delivery = RuleDelivery.objects.get(run_id=run.id, finding=finding)
        DownstreamTicket.objects.create(mapping=self.mapping, finding_id=finding.id, external_id="5",
                                        external_node_id="I_5")
        transport = gh.GitHubTransport([])
        with transport.installed():
            self.assertEqual(DeliveryStatus.SKIPPED, tasks.dispatch_delivery(delivery.id))
        self.assertEqual([], transport.requests)

    def test_finding_without_assignment_is_skipped(self):
        finding = self.make_finding(self.test_b, "Critical", title="Unassigned")
        rule = self.save(manual(), self.step(), name="Downstream live", mode=Mode.LIVE)
        run = self.run_rule(rule)
        delivery = RuleDelivery.objects.get(run_id=run.id, finding=finding)
        self.assertEqual(DeliveryStatus.SKIPPED, delivery.status)
        self.assertIn("No connector is assigned", delivery.last_error)

    def test_global_switch_off_skips_live_deliveries(self):
        finding = self.make_finding(self.test_a, "Critical", title="Switched off")
        rule = self.save(manual(), self.step(), name="Downstream live", mode=Mode.LIVE)
        run = self.run_rule(rule)
        DownstreamSettings.objects.create(enabled=False)
        delivery = RuleDelivery.objects.get(run_id=run.id, finding=finding)
        transport = gh.GitHubTransport([])
        with transport.installed():
            self.assertEqual(DeliveryStatus.SKIPPED, tasks.dispatch_delivery(delivery.id))
        self.assertEqual([], transport.requests)
        self.assertIn("ticket.downstream", nodes.unavailable_nodes())

    def test_connection_must_be_a_ticketing_connector(self):
        with self.assertRaises(RuleValidationError):
            self.save(manual(), self.step(connection="999999"), name="Bad connection")
        clean, errors = nodes.validate_config("ticket.downstream", {"connection": str(self.connector.id)})
        self.assertEqual([], errors)
        self.assertEqual(str(self.connector.id), clean["connection"])
