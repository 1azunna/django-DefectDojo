"""Triage Engine runs: finding actions through OSS helpers, simulate vs live, preview, rollback, owner scope."""
from unittest.mock import patch

from dojo.finding import helper as finding_helper
from dojo.models import Finding, Notes, System_Settings
from dojo.pro.rules import actions, services
from dojo.pro.rules.constants import DeliveryStatus, Mode, NodeStatus, RunStatus
from dojo.pro.rules.models import RuleDelivery, RuleRun, RuleRunNode
from dojo.risk_acceptance import helper as ra_helper
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin, chain, cond, manual

ON_COMMIT = "dojo.pro.rules.services._dispatch_deliveries"


def _if(*rows):
    return ("filter.if", {"conditions": list(rows), "mode": "all"})


def status(value, note=""):
    return ("finding.set_status", {"status": value, "note": note})


class FindingActionTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.high = self.make_finding(self.test_a, "High", title="High A")
        self.low = self.make_finding(self.test_a, "Low", title="Low A")
        Finding.objects.filter(id=self.low.id).update(verified=False)
        self.low.refresh_from_db()
        self.other = self.make_finding(self.test_b, "High", title="High B")

    def test_false_positive_closes_through_helper_without_claiming_a_fix(self):
        rule = self.save(manual(cond("finding.title", "eq", "High A")), status("false_positive"))
        with patch.object(finding_helper, "close_finding", wraps=finding_helper.close_finding) as close:
            run = self.run_rule(rule)
        self.assertEqual(RunStatus.SUCCESS, run.status)
        close.assert_called_once()
        kwargs = close.call_args.kwargs
        self.assertFalse(kwargs["is_mitigated"])
        self.assertTrue(kwargs["false_p"])
        self.assertFalse(kwargs["out_of_scope"])
        self.high.refresh_from_db()
        self.assertTrue(self.high.false_p)
        self.assertFalse(self.high.active)
        self.assertTrue(self.high.notes.filter(entry__icontains="false positive").exists())
        self.assertEqual({"entity": "finding", "scanned": 1, "changed": 1, "left_alone": 0}, {
            k: run.stats[k] for k in ("entity", "scanned", "changed", "left_alone")})

    def test_mitigated_and_out_of_scope_use_close_finding(self):
        rule = self.save(manual(cond("finding.severity", "eq", "High"), products=[self.asset_a.id]),
                         status("mitigated", "Fixed in {{ product.name }}"))
        with patch.object(finding_helper, "close_finding", wraps=finding_helper.close_finding) as close:
            self.run_rule(rule)
        self.assertTrue(close.call_args.kwargs["is_mitigated"])
        self.high.refresh_from_db()
        self.assertTrue(self.high.is_mitigated)
        self.assertFalse(self.high.active)
        self.assertTrue(self.high.notes.filter(entry="Fixed in Pro Asset A").exists())
        self.other.refresh_from_db()
        self.assertTrue(self.other.active, "outside the asset scope")

    def test_verified_uses_verify_finding_and_skips_verified_ones(self):
        rule = self.save(manual(products=[self.asset_a.id]), status("verified"))
        with patch.object(finding_helper, "verify_finding", wraps=finding_helper.verify_finding) as verify:
            run = self.run_rule(rule)
        verify.assert_called_once()
        self.low.refresh_from_db()
        self.assertTrue(self.low.verified)
        node = RuleRunNode.objects.get(run=run, node_type="finding.set_status")
        self.assertEqual({"affected": 1, "unchanged": 1}, node.summary)

    def test_risk_accept_uses_helper_respects_asset_setting_and_severity_cap(self):
        self.asset_a.enable_simple_risk_acceptance = True
        self.asset_a.save()
        rule = self.save(manual(), ("finding.risk_accept", {"max_severity": "Low"}))
        with patch.object(ra_helper, "simple_risk_accept", wraps=ra_helper.simple_risk_accept) as accept:
            run = self.run_rule(rule)
        accept.assert_called_once()
        self.low.refresh_from_db()
        self.assertTrue(self.low.risk_accepted)
        self.assertFalse(self.low.active)
        self.high.refresh_from_db()
        self.assertFalse(self.high.risk_accepted)
        node = RuleRunNode.objects.get(run=run, node_type="finding.risk_accept")
        self.assertEqual(2, node.summary["skipped_gated"])  # the two High findings
        # Asset B does not allow simple risk acceptance.
        low_b = self.make_finding(self.test_b, "Low", title="Low B")
        run = self.run_rule(rule)
        node = RuleRunNode.objects.get(run=run, node_type="finding.risk_accept")
        self.assertEqual(1, node.summary["skipped_not_eligible"])
        low_b.refresh_from_db()
        self.assertFalse(low_b.risk_accepted)

    def test_set_severity_recomputes_and_notes(self):
        rule = self.save(manual(cond("finding.title", "eq", "Low A")), ("finding.set_severity", {"severity": "Critical"}))
        self.run_rule(rule)
        self.low.refresh_from_db()
        self.assertEqual("Critical", self.low.severity)
        self.assertEqual("S0", self.low.numerical_severity)
        self.assertTrue(self.low.notes.filter(entry__startswith="Severity changed from Low to Critical").exists())

    def test_tags_and_notes_are_idempotent(self):
        rule = self.save(manual(products=[self.asset_a.id]), ("finding.add_tags", {"tags": ["Needs-Triage"]}),
                         ("finding.add_note", {"note": "Seen by {{ ctx.rule_name }}"}))
        first = self.run_rule(rule)
        second = self.run_rule(rule)
        self.assertEqual(2, first.stats["changed"])
        self.assertEqual(0, second.stats["changed"])
        self.assertEqual(["needs-triage"], [t.name for t in self.high.tags.all()])
        self.assertEqual(1, self.high.notes.filter(entry="Seen by Rule").count())

    def test_set_field_append_and_reopen(self):
        rule = self.save(manual(cond("finding.title", "eq", "High A")),
                         ("finding.set_field", {"field": "mitigation", "mode": "append", "value": "Upgrade."}))
        self.run_rule(rule)
        self.high.refresh_from_db()
        self.assertEqual("m\n\nUpgrade.", self.high.mitigation)
        finding_helper.close_finding(finding=self.high, user=self.admin, is_mitigated=True, mitigated=None,
                                     mitigated_by=self.admin, false_p=False, out_of_scope=False, duplicate=False)
        reopen = self.save(manual(cond("finding.title", "eq", "High A")), status("reopen"), name="Reopen")
        self.run_rule(reopen)
        self.high.refresh_from_db()
        self.assertTrue(self.high.active)
        self.assertFalse(self.high.is_mitigated)
        self.assertIsNone(self.high.mitigated)


class RunModesTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_webhooks_notifications = True
        settings.save()
        self.critical = self.make_finding(self.test_a, "Critical", title="Crit A")
        self.medium = self.make_finding(self.test_a, "Medium", title="Med A")

    def _state(self):
        return (list(Finding.objects.order_by("id").values_list("id", "severity", "active", "false_p", "verified")),
                Notes.objects.count(), RuleRun.objects.count(), RuleDelivery.objects.count(),
                sorted(Finding.tags.tag_model.objects.values_list("name", flat=True)))

    def test_preview_writes_nothing(self):
        graph = chain(manual(), _if(cond("finding.severity", "eq", "Critical")),
                      ("finding.set_severity", {"severity": "Low"}), ("finding.add_tags", {"tags": ["x"]}),
                      _if(cond("finding.severity", "eq", "Low")),
                      ("notify.alert", {"title": "t", "description": "d", "recipients": []}))
        before = self._state()
        result = services.preview(graph=graph, user=self.admin, name="P", limit=25)
        self.assertEqual(before, self._state())
        self.assertEqual([], result["errors"])
        self.assertEqual(2, result["scanned"])
        self.assertEqual(1, result["changed"])
        traces = {n["node_type"]: n for n in result["nodes"]}
        self.assertEqual({"true": 1, "false": 1}, result["nodes"][1]["output_counts"])
        # The second If sees the planned (unsaved) severity change.
        self.assertEqual({"true": 1, "false": 0}, result["nodes"][4]["output_counts"])
        self.assertEqual({"would_record": 1}, traces["notify.alert"]["summary"])
        self.assertEqual("Crit A", traces["finding.set_severity"]["changes"][0]["title"])

    def test_preview_cap(self):
        result = services.preview(graph=chain(manual()), user=self.admin, name="P", limit=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(1, result["scanned"])

    def test_simulate_changes_findings_and_records_simulated_egress(self):
        rule = self.save(manual(), ("finding.add_tags", {"tags": ["sim"]}),
                         ("notify.webhook", {"endpoint": None, "url": "https://hooks.example.com/x", "per_item": True}),
                         mode=Mode.SIMULATE)
        with patch(ON_COMMIT) as dispatch, self.captureOnCommitCallbacks(execute=True):
            run = self.run_rule(rule)
        self.assertEqual(2, run.stats["changed"])
        self.assertEqual({DeliveryStatus.SIMULATED}, set(RuleDelivery.objects.values_list("status", flat=True)))
        self.assertEqual(2, RuleDelivery.objects.count())
        dispatch.assert_not_called()  # nothing pending: simulated rows are never sent

    def test_live_egress_is_pending_and_dispatched_after_commit(self):
        rule = self.save(manual(), ("notify.alert", {"title": "T {{ ctx.rule_name }}", "description": "{{ ctx.count }}",
                                                     "recipients": []}))
        with patch(ON_COMMIT) as dispatch, self.captureOnCommitCallbacks(execute=True):
            run = self.run_rule(rule)
        delivery = RuleDelivery.objects.get(run=run)
        self.assertEqual(DeliveryStatus.PENDING, delivery.status)
        self.assertEqual("T Rule", delivery.payload["title"])
        self.assertEqual("2", delivery.payload["description"])
        dispatch.assert_called_once_with([delivery.id])

    def test_error_rolls_back_every_change_and_sends_nothing(self):
        rule = self.save(manual(), ("finding.add_tags", {"tags": ["rolled"]}),
                         ("notify.alert", {"title": "t", "description": "d", "recipients": []}),
                         ("finding.set_severity", {"severity": "Info"}))
        real = actions._APPLIES["finding.set_severity"]

        def explode(finding, *args):
            if finding.title == "Med A":
                msg = "boom"
                raise RuntimeError(msg)
            return real(finding, *args)

        with patch.dict(actions._APPLIES, {"finding.set_severity": explode}), patch(ON_COMMIT) as dispatch:
            run = self.run_rule(rule)
        self.assertEqual(RunStatus.ERROR, run.status)
        self.assertIn("boom", run.error)
        self.assertTrue(run.stats["rolled_back"])
        self.assertFalse(Finding.objects.filter(tags__name="rolled").exists())
        self.assertEqual({"Critical", "Medium"}, set(Finding.objects.values_list("severity", flat=True)))
        self.assertFalse(RuleDelivery.objects.exists())
        dispatch.assert_not_called()
        nodes = {n.node_type: n for n in run.nodes.all()}
        self.assertEqual(NodeStatus.ERROR, nodes["finding.set_severity"].status)

    def test_runs_as_owner_and_leaves_other_assets_alone(self):
        other = self.make_finding(self.test_b, "Critical", title="Crit B")
        rule = self.save(manual(), ("finding.add_tags", {"tags": ["owned"]}), user=self.reader)
        run = self.run_rule(rule)
        self.assertEqual(2, run.stats["scanned"])
        self.assertFalse(other.tags.filter(name="owned").exists())
        self.assertTrue(self.critical.tags.filter(name="owned").exists())

    def test_one_run_at_a_time_and_stalled_runs_are_released(self):
        rule = self.save(manual())
        _, first = services.claim_run(rule.id, trigger="manual", event={})
        _, second = services.claim_run(rule.id, trigger="manual", event={})
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        RuleRun.objects.filter(id=first.id).update(started=first.started.replace(year=first.started.year - 1))
        _, third = services.claim_run(rule.id, trigger="manual", event={})
        self.assertIsNotNone(third)
        first.refresh_from_db()
        self.assertEqual(RunStatus.ERROR, first.status)
