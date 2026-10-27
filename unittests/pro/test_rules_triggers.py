"""Triage Engine triggers: the post-import hook, event fan-out, schedule tick, Run Now queueing."""
from datetime import timedelta
from unittest.mock import patch

from django.utils import timezone

from dojo.pro.hooks import ImportEvent
from dojo.pro.rules import signals, tasks
from dojo.pro.rules.models import Rule, RuleRun
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin, cond

TASKS_DISPATCH = "dojo.pro.rules.tasks.dojo_dispatch_task"


def finding_trigger(on="created", **extra):
    return ("trigger.finding", {"on": on, "products": [], "conditions": [], "mode": "all", **extra})


def import_trigger(scan_types=(), findings="all"):
    return ("trigger.import", {"scan_types": list(scan_types), "findings": findings, "products": [], "conditions": [],
                               "mode": "all"})


class ImportHookTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.new = self.make_finding(self.test_a, "Critical", title="New crit")
        self.kept = self.make_finding(self.test_a, "Low", title="Untouched")

    def _event(self, **ids):
        return ImportEvent(test_id=self.test_a.id, product_id=self.asset_a.id, test_import_id=None, reimport=True,
                           user_id=self.admin.id, **ids)

    def test_hook_only_dispatches_after_commit(self):
        with patch("dojo.pro.rules.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=False) as callbacks:
            signals.on_import(self._event(new_finding_ids=(self.new.id,)))
            dispatch.assert_not_called()
        self.assertEqual(1, len(callbacks))
        with patch("dojo.pro.rules.signals.dojo_dispatch_task") as dispatch:
            callbacks[0]()
        payload = dispatch.call_args.args[1]
        self.assertEqual([self.new.id], payload["new_finding_ids"])
        self.assertEqual(self.test_a.id, payload["test_id"])

    def test_hook_ignores_empty_imports(self):
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            signals.on_import(self._event())
        self.assertEqual([], callbacks)

    def test_fan_out_picks_matching_enabled_rules(self):
        created = self.save(finding_trigger("created"), ("finding.add_tags", {"tags": ["new"]}), name="Created")
        self.save(finding_trigger("closed"), ("finding.add_tags", {"tags": ["closed"]}), name="Closed")
        self.save(finding_trigger("created"), ("finding.add_tags", {"tags": ["off"]}), name="Off", enabled=False)
        scan = self.save(import_trigger(["pro unit scan"]), ("finding.add_tags", {"tags": ["landed"]}), name="Landed")
        self.save(import_trigger(["Trivy Scan"]), ("finding.add_tags", {"tags": ["trivy"]}), name="Other scanner")
        payload = {"test_id": self.test_a.id, "product_id": self.asset_a.id, "user_id": self.admin.id,
                   "new_finding_ids": [self.new.id], "untouched_finding_ids": [self.kept.id]}
        with patch(TASKS_DISPATCH) as dispatch:
            started = tasks.run_rules_for_import(payload)
        self.assertEqual(2, started)
        by_rule = {c.args[1]: c.kwargs["event"] for c in dispatch.call_args_list}
        self.assertEqual({created.id, scan.id}, set(by_rule))
        self.assertEqual([self.new.id], by_rule[created.id]["finding_ids"])
        self.assertEqual("finding.created", by_rule[created.id]["type"])
        self.assertEqual({self.new.id, self.kept.id}, set(by_rule[scan.id]["finding_ids"]))

    def test_event_run_only_touches_event_findings(self):
        rule = self.save(finding_trigger("created"), ("finding.add_tags", {"tags": ["new"]}))
        event = {"type": "finding.created", "finding_ids": [self.new.id]}
        tasks.run_rule_task(rule.id, trigger="finding.created", event=event)
        self.assertTrue(self.new.tags.filter(name="new").exists())
        self.assertFalse(self.kept.tags.filter(name="new").exists())
        run = RuleRun.objects.get(rule=rule)
        self.assertEqual((1, 1, 0), (run.stats["scanned"], run.changed, run.depth))

    def test_hand_started_event_rule_sweeps_its_scope(self):
        rule = self.save(finding_trigger("created", conditions=[cond("finding.severity", "eq", "Low")]),
                         ("finding.add_tags", {"tags": ["swept"]}))
        tasks.run_rule_task(rule.id, trigger="manual", event={"type": "manual", "sweep": True})
        self.assertTrue(self.kept.tags.filter(name="swept").exists())
        self.assertFalse(self.new.tags.filter(name="swept").exists())

    def test_busy_rule_queues_the_run(self):
        rule = self.save(finding_trigger("created"))
        RuleRun.objects.create(rule=rule, rule_name=rule.name, trigger="manual")
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertIsNone(tasks.run_rule_task(rule.id, trigger="manual", event={}))
        self.assertEqual(1, dispatch.call_args.kwargs["waits"])
        self.assertEqual(60, dispatch.call_args.kwargs["countdown"])
        self.assertEqual(1, RuleRun.objects.filter(rule=rule).count())


class ScheduleTickTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_tick_starts_due_rules_and_books_the_next_slot(self):
        schedule = ("trigger.schedule", {"frequency": "hourly", "minute": "15", "hour": "0", "weekday": "0",
                                         "products": [], "conditions": [], "mode": "all"})
        due = self.save(schedule, name="Due")
        later = self.save(schedule, name="Later")
        off = self.save(schedule, name="Off", enabled=False)
        self.assertIsNone(off.next_run_at)
        past = timezone.now() - timedelta(minutes=20)
        Rule.objects.filter(id=due.id).update(next_run_at=past)
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(1, tasks.schedule_tick())
        self.assertEqual(due.id, dispatch.call_args.args[1])
        due.refresh_from_db()
        self.assertGreater(due.next_run_at, timezone.now())
        self.assertEqual(15, timezone.localtime(due.next_run_at).minute)
        later.refresh_from_db()
        self.assertGreater(later.next_run_at, timezone.now())

    def test_overdue_flag(self):
        schedule = ("trigger.schedule", {"frequency": "daily", "minute": "0", "hour": "6", "weekday": "0",
                                         "products": [], "conditions": [], "mode": "all"})
        rule = self.save(schedule)
        self.assertFalse(rule.overdue)
        rule.next_run_at = timezone.now() - timedelta(minutes=16)
        self.assertTrue(rule.overdue)
        rule.enabled = False
        self.assertFalse(rule.overdue)


class PruneTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_prune_removes_runs_past_retention(self):
        rule = self.save(("trigger.manual", {"products": [], "conditions": [], "mode": "all"}))
        old = RuleRun.objects.create(rule=rule, rule_name="x", trigger="manual",
                                     started=timezone.now() - timedelta(days=181))
        fresh = RuleRun.objects.create(rule=rule, rule_name="x", trigger="manual")
        tasks.prune_rule_history()
        self.assertFalse(RuleRun.objects.filter(id=old.id).exists())
        self.assertTrue(RuleRun.objects.filter(id=fresh.id).exists())
