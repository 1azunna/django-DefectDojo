"""The rules automation ledger that feeds the Command Center's Automation card."""
from datetime import timedelta

from django.utils import timezone

from dojo.pro.command_center import automation as cc_automation
from dojo.pro.rules.automation import rule_actions
from dojo.pro.rules.constants import Mode
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin, cond, manual


def status(value):
    return ("finding.set_status", {"status": value, "note": ""})


class RuleActionsLedgerTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.high_a = self.make_finding(self.test_a, "High", title="High A")
        self.high_b = self.make_finding(self.test_b, "High", title="High B")
        now = timezone.now()
        self.window = (now - timedelta(days=1), now + timedelta(minutes=5))

    def ledger(self, product_ids):
        return rule_actions(product_ids, *self.window)

    def test_provider_is_registered_for_the_command_center(self):
        self.assertTrue(cc_automation.available())

    def test_live_status_change_counts_per_asset_and_action(self):
        self.run_rule(self.save(manual(cond("finding.severity", "eq", "High")), status("false_positive")))
        answer = self.ledger([self.asset_a.id, self.asset_b.id])
        self.assertEqual({self.asset_a.id: 1, self.asset_b.id: 1}, answer["by_product"])
        self.assertEqual(2, answer["actions"]["closed"])
        self.assertEqual(0, answer["actions"]["updated"])

    def test_scope_excludes_assets_the_caller_did_not_ask_for(self):
        self.run_rule(self.save(manual(cond("finding.severity", "eq", "High")), status("false_positive")))
        answer = self.ledger([self.asset_a.id])
        self.assertEqual({self.asset_a.id: 1}, answer["by_product"])
        self.assertEqual(1, answer["actions"]["closed"])

    def test_simulate_mode_changes_count_but_send_nothing(self):
        # Simulate changes findings for real and only holds back egress, so the changes are automation.
        rule = self.save(manual(cond("finding.severity", "eq", "High")), status("false_positive"), mode=Mode.SIMULATE)
        self.run_rule(rule)
        answer = self.ledger([self.asset_a.id, self.asset_b.id])
        self.assertEqual({self.asset_a.id: 1, self.asset_b.id: 1}, answer["by_product"])
        self.assertEqual(0, answer["deliveries"])

    def test_no_rule_activity_reports_zero_not_missing(self):
        answer = self.ledger([self.asset_a.id])
        self.assertEqual({}, answer["by_product"])
        self.assertEqual(0, sum(answer["actions"].values()))
