"""Triage Engine triggers: the post-import hook, event fan-out, schedule tick, Run Now queueing."""
from datetime import timedelta
from unittest.mock import patch

from django.urls import reverse
from django.utils import timezone

from dojo.models import Product, Test, Test_Import, Test_Type
from dojo.pro.hooks import ImportEvent
from dojo.pro.rules import import_groups, services, signals, tasks
from dojo.pro.rules.constants import CycleStatus, DeliveryStatus
from dojo.pro.rules.models import ImportGroupCycle, Rule, RuleDelivery, RuleRun, RuleRunNode
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_rules_fixtures import RulesWorldMixin, chain, cond, manual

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


class FindingChangeEventTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.new = self.make_finding(self.test_a, "Critical", title="New crit")

    def _drain_tasks(self, captured_calls):
        queue = list(captured_calls)
        while queue:
            call = queue.pop(0)
            func, args, kwargs = call[0], call[1], call[2]
            call_kwargs = {k: v for k, v in kwargs.items() if k not in {"countdown", "force_async"}}
            with patch("dojo.pro.rules.events.dojo_dispatch_task", side_effect=lambda f, *a, **kw: queue.append((f, a, kw))), \
                 patch("dojo.pro.rules.tasks.dojo_dispatch_task", side_effect=lambda f, *a, **kw: queue.append((f, a, kw))), \
                 self.captureOnCommitCallbacks(execute=True):
                func(*args, **call_kwargs)

    def test_hand_close_wakes_closed_rule(self):
        rule = self.save(finding_trigger("closed"), ("finding.add_tags", {"tags": ["closed-tag"]}), name="On Close")
        finding = self.make_finding(self.test_a, "High", title="To Close")
        from dojo.pro.rules import events  # noqa: PLC0415
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            finding.active = False
            finding.is_mitigated = True
            finding.save()
        dispatch.assert_called_once()
        self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])
        run = RuleRun.objects.get(rule=rule)
        self.assertEqual([finding.id], run.event["finding_ids"])

    def test_import_save_emits_nothing(self):
        from dojo.pro.hooks import mark_import_in_progress, unmark_import_in_progress  # noqa: PLC0415
        from dojo.pro.rules import events  # noqa: PLC0415
        self.save(finding_trigger("closed"), ("finding.add_tags", {"tags": ["closed-tag"]}), name="On Close")
        finding = self.make_finding(self.test_a, "High", title="Import Finding")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            token = mark_import_in_progress()
            try:
                finding.active = False
                finding.is_mitigated = True
                finding.save()
            finally:
                unmark_import_in_progress(token)
        dispatch.assert_not_called()

    def test_no_listener_no_dispatch(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        Rule.objects.all().delete()
        events.clear_listener_cache()
        finding = self.make_finding(self.test_a, "High", title="No Listener Finding")
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            finding.severity = "Medium"
            finding.save()
        dispatch.assert_not_called()
        # Listener check: first call queries DB, subsequent call hits cache (0 queries)
        events.clear_listener_cache()
        with self.assertNumQueries(1):
            self.assertFalse(events.listening("updated"))
        with self.assertNumQueries(0):
            self.assertFalse(events.listening("updated"))

    def test_rule_change_cascades_with_depth(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        rule1 = self.save(
            manual(cond("finding.title", "eq", "Cascade Finding")),
            ("finding.set_severity", {"severity": "Low"}),
            name="Rule 1",
        )
        rule2 = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["cascaded"]}), name="Rule 2")
        self.make_finding(self.test_a, "High", title="Cascade Finding")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            run1 = self.run_rule(rule1)
        self.assertEqual(0, run1.depth)
        self.assertEqual([{"count": 1, "type": "finding.updated"}], run1.stats.get("cascaded_events"))
        dispatch.assert_called_once()
        payload = dispatch.call_args.args[1]
        self.assertEqual("updated", payload["kind"])
        self.assertEqual(1, payload["depth"])
        self.assertEqual([rule1.id], payload["rule_path"])
        self.assertEqual(run1.id, payload["source_run_id"])
        self.assertEqual(rule1.id, payload["source_rule_id"])

        with patch(TASKS_DISPATCH) as rule_dispatch:
            started = tasks.run_rules_for_changes(payload)
        self.assertEqual(1, started)
        self.assertEqual(rule2.id, rule_dispatch.call_args.args[1])
        r2_event = rule_dispatch.call_args.kwargs["event"]
        self.assertEqual(1, r2_event["depth"])
        self.assertEqual(run1.id, r2_event["source_run_id"])

        tasks.run_rule_task(rule2.id, trigger=r2_event["type"], event=r2_event)
        run2 = RuleRun.objects.filter(rule=rule2).first()
        self.assertIsNotNone(run2)
        self.assertEqual(1, run2.depth)
        self.assertEqual(run1.id, run2.source_run_id)

    def test_delivery_dispatch_failure_keeps_run_and_cascade(self):
        rule = self.save(
            manual(cond("finding.title", "eq", "Dispatch Refused")),
            ("finding.set_severity", {"severity": "Low"}),
            ("notify.alert", {"title": "t", "description": "d", "recipients": []}),
            name="Dispatch refused",
        )
        self.make_finding(self.test_a, "High", title="Dispatch Refused")

        def refuse_delivery(task, *args, **kwargs):
            if task is tasks.dispatch_delivery:
                msg = "broker down"
                raise RuntimeError(msg)

        with patch("dojo.celery_dispatch.dojo_dispatch_task", side_effect=refuse_delivery), \
                patch("dojo.pro.rules.events.dojo_dispatch_task") as cascade_dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            run = self.run_rule(rule)
        cascade_dispatch.assert_called_once()
        self.assertIs(tasks.run_rules_for_changes, cascade_dispatch.call_args.args[0])
        self.assertEqual(run.id, cascade_dispatch.call_args.args[1]["source_run_id"])
        delivery = RuleDelivery.objects.get(run=run)
        self.assertEqual(DeliveryStatus.PENDING, delivery.status)

    def test_cascade_stops_at_depth_3(self):
        from dojo.pro.rules import events, services  # noqa: PLC0415
        from dojo.pro.rules.constants import MAX_CASCADE_DEPTH  # noqa: PLC0415
        rule1 = self.save(finding_trigger("updated"), ("finding.set_severity", {"severity": "Low"}), name="Depth 3 Rule")
        self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["stopped"]}), name="Depth 4 Rule")
        finding = self.make_finding(self.test_a, "High", title="Depth 3 Finding")
        events.clear_listener_cache()
        claimed, run = services.claim_run(
            rule1.id, trigger="finding.updated",
            event={"type": "finding.updated", "depth": MAX_CASCADE_DEPTH, "finding_ids": [finding.id]},
            depth=MAX_CASCADE_DEPTH,
        )
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            services.execute_run(claimed, run)
        self.assertEqual([], run.stats.get("cascaded_events", []))
        dispatch.assert_not_called()

    def test_rule_never_runs_twice_in_chain(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        rule = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["cycle"]}), name="Loop Rule")
        events.clear_listener_cache()
        payload = {
            "kind": "updated",
            "depth": 1,
            "rule_path": [rule.id],
            "finding_ids": [self.new.id],
            "changed_fields": ["severity"],
        }
        with patch(TASKS_DISPATCH) as dispatch:
            started = tasks.run_rules_for_changes(payload)
        self.assertEqual(0, started)
        dispatch.assert_not_called()

    def test_preview_emits_nothing(self):
        from dojo.pro.rules import events, services  # noqa: PLC0415
        from unittests.pro.test_rules_fixtures import chain, manual  # noqa: PLC0415
        self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["preview-woken"]}), name="Listener")
        self.make_finding(self.test_a, "High", title="Preview Finding")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            res = services.preview(
                graph=chain(manual(cond("finding.title", "eq", "Preview Finding")), ("finding.set_severity", {"severity": "Low"})),
                user=self.admin,
                name="Preview",
            )
        self.assertEqual(1, res["changed"])
        dispatch.assert_not_called()

    def test_bulk_save_one_dispatch_per_transaction(self):
        from django.db import transaction  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        rule = self.save(finding_trigger("closed"), ("finding.add_tags", {"tags": ["bulk-tag"]}), name="Bulk Listener")
        findings = [self.make_finding(self.test_a, "High", title=f"Bulk {i}") for i in range(5)]
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True), \
                transaction.atomic():
            for f in findings:
                f.active = False
                f.is_mitigated = True
                f.save()
        dispatch.assert_called_once()
        self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])
        run = RuleRun.objects.get(rule=rule)
        self.assertEqual(sorted([f.id for f in findings]), sorted(run.event["finding_ids"]))

    def test_bulk_save_autocommit_debounces_to_one_dispatch(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        from dojo.pro.rules.constants import FINDING_CHANGE_DEBOUNCE_SECONDS  # noqa: PLC0415
        rule = self.save(finding_trigger("closed"), ("finding.add_tags", {"tags": ["bulk-tag"]}), name="Autocommit Listener")
        findings = [self.make_finding(self.test_a, "High", title=f"Autocommit {i}") for i in range(5)]
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch:
            for f in findings:
                with self.captureOnCommitCallbacks(execute=True):
                    f.active = False
                    f.is_mitigated = True
                    f.save()
        dispatch.assert_called_once()
        self.assertEqual({"kind": "closed", "actor_user_id": None}, dispatch.call_args.args[1])
        self.assertEqual(FINDING_CHANGE_DEBOUNCE_SECONDS, dispatch.call_args.kwargs.get("countdown"))
        self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])
        run = RuleRun.objects.get(rule=rule)
        self.assertEqual(sorted([f.id for f in findings]), sorted(run.event["finding_ids"]))

    def test_failed_hand_save_notes_no_event(self):
        from django.db.models.signals import pre_save  # noqa: PLC0415

        from dojo.models import Finding  # noqa: PLC0415
        from dojo.pro.rules import events  # noqa: PLC0415
        from dojo.pro.rules.models import PendingFindingEvent  # noqa: PLC0415
        self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["g3"]}), name="G3 Listener")
        events.clear_listener_cache()
        finding = Finding.objects.get(id=self.new.id)

        def refuse(sender, instance, **kwargs):
            msg = "save refused"
            raise RuntimeError(msg)

        pre_save.connect(refuse, sender=Finding, weak=False, dispatch_uid="g3_refuse_save")
        self.addCleanup(pre_save.disconnect, sender=Finding, dispatch_uid="g3_refuse_save")
        with patch("dojo.pro.rules.events.dojo_dispatch_task"), self.captureOnCommitCallbacks(execute=True):
            finding.title = "G3 never saved"
            with self.assertRaises(RuntimeError):
                finding.save()
        self.assertFalse(PendingFindingEvent.objects.filter(finding_id=finding.id).exists())

    def test_hand_created_finding_notes_no_event(self):
        from dojo.models import Finding  # noqa: PLC0415
        from dojo.pro.rules import events  # noqa: PLC0415
        from dojo.pro.rules.models import PendingFindingEvent  # noqa: PLC0415
        self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["g3"]}), name="G3 Listener")
        events.clear_listener_cache()
        finding = Finding(test=self.test_a, title="G3 created by hand", severity="High", reporter=self.admin,
                          active=True, verified=True, description="d", mitigation="m", impact="i")
        finding.severity = "Low"
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            finding.save()
        self.assertFalse(PendingFindingEvent.objects.filter(finding_id=finding.id).exists())
        dispatch.assert_not_called()

    def test_hand_events_of_a_rolled_back_savepoint_are_dropped(self):
        from django.db import transaction  # noqa: PLC0415

        from dojo.models import Finding  # noqa: PLC0415
        from dojo.pro.rules import events  # noqa: PLC0415
        from dojo.pro.rules.models import PendingFindingEvent  # noqa: PLC0415
        self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["g3"]}), name="G3 Listener")
        events.clear_listener_cache()
        other = self.make_finding(self.test_a, "High", title="G3 B")
        kept = Finding.objects.get(id=self.new.id)
        dropped = Finding.objects.get(id=other.id)
        with patch("dojo.pro.rules.events.dojo_dispatch_task"), self.captureOnCommitCallbacks(execute=True), \
                transaction.atomic():
            kept.title = "G3 A kept"
            kept.save()
            try:
                with transaction.atomic():
                    dropped.title = "G3 B rolled back"
                    dropped.save()
                    msg = "roll back the savepoint"
                    raise RuntimeError(msg)
            except RuntimeError:
                pass
        self.assertEqual(1, PendingFindingEvent.objects.filter(finding_id=kept.id).count())
        self.assertFalse(PendingFindingEvent.objects.filter(finding_id=dropped.id).exists())

    def test_run_rules_for_changes_skips_out_of_scope_rules(self):
        rule_in_scope = self.save(
            finding_trigger("closed", products=[self.asset_a.id]),
            ("finding.add_tags", {"tags": ["in-scope"]}),
            name="In Scope Rule",
        )
        self.save(
            finding_trigger("closed", products=[self.asset_b.id]),
            ("finding.add_tags", {"tags": ["out-of-scope"]}),
            name="Out Of Scope Rule",
        )
        finding = self.make_finding(self.test_a, "High", title="Scope Check")
        payload = {
            "kind": "closed",
            "finding_ids": [finding.id],
            "changed_fields": ["is_mitigated"],
        }
        with patch(TASKS_DISPATCH) as dispatch:
            started = tasks.run_rules_for_changes(payload)
        self.assertEqual(1, started)
        self.assertEqual(rule_in_scope.id, dispatch.call_args.args[1])

    def test_changed_fields_condition_and_template(self):
        from dojo.pro.rules import conditions  # noqa: PLC0415
        row = cond("ctx.changed_fields", "has", "severity")
        finding = self.make_finding(self.test_a, "High", title="Cond Finding")
        now = timezone.now()
        self.assertTrue(conditions.matches([row], "all", finding, now, ctx={"changed_fields": ["severity", "title"]}))
        self.assertFalse(conditions.matches([row], "all", finding, now, ctx={"changed_fields": ["description"]}))
        tokens = conditions.token_values(finding, ctx={"changed_fields": ["severity", "title"]})
        self.assertEqual("severity, title", tokens["ctx.changed_fields"])
        rendered = conditions.render_template("Fields changed: {{ ctx.changed_fields }}", tokens)
        self.assertEqual("Fields changed: severity, title", rendered)

    def test_run_list_renders_source_run_link(self):
        from django.urls import reverse  # noqa: PLC0415

        from unittests.pro.test_rules_fixtures import manual  # noqa: PLC0415
        rule = self.save(manual(), name="Source Rule")
        run1 = RuleRun.objects.create(rule=rule, rule_name=rule.name, trigger="manual")
        RuleRun.objects.create(rule=rule, rule_name=rule.name, trigger="finding.closed", depth=1, source_run=run1)
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_rule_runs"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, f"#{run1.id}")
        self.assertContains(response, "from run")

    def test_lapse(self):
        import time  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        rule = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["updated"]}), name="Updated Rule")
        finding_a = self.make_finding(self.test_a, "High", title="Finding A")
        finding_b = self.make_finding(self.test_a, "High", title="Finding B")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch:
            with self.captureOnCommitCallbacks(execute=True):
                finding_a.title = "Finding A Updated"
                finding_a.save()
            time.sleep(3)
            with self.captureOnCommitCallbacks(execute=True):
                finding_b.title = "Finding B Updated"
                finding_b.save()
            self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])
        runs = RuleRun.objects.filter(rule=rule)
        seen_ids = []
        for r in runs:
            seen_ids.extend(r.event["finding_ids"])
        self.assertEqual(sorted(seen_ids), sorted([finding_a.id, finding_b.id]))

    def test_separate_worker(self):
        from django.core.cache import cache  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        rule = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["updated"]}), name="Worker Rule")
        finding_a = self.make_finding(self.test_a, "High", title="Worker Finding A")
        finding_b = self.make_finding(self.test_a, "High", title="Worker Finding B")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch:
            with self.captureOnCommitCallbacks(execute=True):
                finding_a.title = "Worker A Updated"
                finding_a.save()
            with self.captureOnCommitCallbacks(execute=True):
                finding_b.title = "Worker B Updated"
                finding_b.save()
            cache.clear()
            self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])
        runs = RuleRun.objects.filter(rule=rule)
        seen_ids = []
        for r in runs:
            seen_ids.extend(r.event["finding_ids"])
        self.assertEqual(sorted(seen_ids), sorted([finding_a.id, finding_b.id]))

    def test_bulk(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        rule = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["bulk-tag"]}), name="Bulk 300 Rule")
        findings = [self.make_finding(self.test_a, "High", title=f"Bulk 300 {i}") for i in range(300)]
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch:
            for f in findings:
                with self.captureOnCommitCallbacks(execute=True):
                    f.title = f"{f.title} Updated"
                    f.save()
            self.assertEqual(1, len(dispatch.call_args_list))
            self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])
        runs = list(RuleRun.objects.filter(rule=rule))
        self.assertEqual(1, len(runs))
        self.assertEqual(sorted([f.id for f in findings]), sorted(runs[0].event["finding_ids"]))

    def test_bulk_interleaved(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        rule = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["interleaved"]}), name="Interleaved Rule")
        findings_1 = [self.make_finding(self.test_a, "High", title=f"Interleaved 1 {i}") for i in range(150)]
        findings_2 = [self.make_finding(self.test_a, "High", title=f"Interleaved 2 {i}") for i in range(150)]
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch:
            for f in findings_1:
                with self.captureOnCommitCallbacks(execute=True):
                    f.title = f"{f.title} Updated"
                    f.save()
        self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])

        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch2:
            for f in findings_2:
                with self.captureOnCommitCallbacks(execute=True):
                    f.title = f"{f.title} Updated"
                    f.save()
            self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch2.call_args_list])

        runs = list(RuleRun.objects.filter(rule=rule))
        self.assertEqual(2, len(runs))
        all_ids = []
        for r in runs:
            all_ids.extend(r.event["finding_ids"])
        expected_ids = [f.id for f in findings_1] + [f.id for f in findings_2]
        self.assertEqual(sorted(all_ids), sorted(expected_ids))

    def test_cross_kind(self):
        import time  # noqa: PLC0415

        from crum import impersonate  # noqa: PLC0415
        from django.db import transaction  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        closed_rule = self.save(finding_trigger("closed"), name="Cross Closed Rule")
        updated_rule = self.save(finding_trigger("updated"), name="Cross Updated Rule")
        finding_a = self.make_finding(self.test_a, "High", title="Cross A")
        finding_b = self.make_finding(self.test_a, "High", title="Cross B")
        finding_c = self.make_finding(self.test_a, "High", title="Cross C")
        events.clear_listener_cache()

        dispatches = []
        with patch("dojo.pro.rules.events.dojo_dispatch_task", side_effect=lambda f, *a, **kw: dispatches.append((f, a, kw))), \
                impersonate(self.admin):
            with self.captureOnCommitCallbacks(execute=True):
                finding_c.title = "Cross C Updated"
                finding_c.save()
            time.sleep(3)

            with self.captureOnCommitCallbacks(execute=True), transaction.atomic():
                finding_a.active = False
                finding_a.is_mitigated = True
                finding_a.save()
                finding_b.title = "Cross B Updated"
                finding_b.save()

            self._drain_tasks(dispatches)

        closed_runs = RuleRun.objects.filter(rule=closed_rule)
        closed_ids = []
        for r in closed_runs:
            closed_ids.extend(r.event["finding_ids"])
        self.assertEqual([finding_a.id], closed_ids)

        updated_runs = RuleRun.objects.filter(rule=updated_rule)
        updated_ids = []
        for r in updated_runs:
            updated_ids.extend(r.event["finding_ids"])
        self.assertEqual(sorted([finding_b.id, finding_c.id]), sorted(updated_ids))
        self.assertEqual({self.admin.id}, {r.triggered_by_id for r in (*closed_runs, *updated_runs)})

    def test_g4(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        rule = self.save(
            finding_trigger("updated", conditions=[cond("ctx.changed_fields", "has", "severity")]),
            ("finding.add_tags", {"tags": ["severity-changed"]}),
            name="G4 Rule",
        )
        f1 = self.make_finding(self.test_a, "High", title="G4 Finding 1")
        f2 = self.make_finding(self.test_a, "High", title="G4 Finding 2")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch:
            with self.captureOnCommitCallbacks(execute=True):
                f1.severity = "Medium"
                f1.save()
            with self.captureOnCommitCallbacks(execute=True):
                f2.title = "G4 Finding 2 Renamed"
                f2.save()
        # One task claimed both: the two saves dispatched once, and that task starts one run per field set.
        dispatch.assert_called_once()
        payload = dispatch.call_args.args[1]
        with patch(TASKS_DISPATCH) as rule_dispatch:
            self.assertEqual(2, tasks.run_rules_for_changes(payload))
        claimed = {tuple(c.kwargs["event"]["changed_fields"]): c.kwargs["event"]["finding_ids"]
                   for c in rule_dispatch.call_args_list}
        self.assertEqual({("severity",): [f1.id], ("title",): [f2.id]}, claimed)
        with patch(TASKS_DISPATCH) as later_dispatch:
            self.assertEqual(0, tasks.run_rules_for_changes(payload))
        later_dispatch.assert_not_called()
        self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in rule_dispatch.call_args_list])

        f1.refresh_from_db()
        f2.refresh_from_db()
        self.assertTrue(f1.tags.filter(name="severity-changed").exists())
        self.assertFalse(f2.tags.filter(name="severity-changed").exists())

        runs = list(RuleRun.objects.filter(rule=rule))
        all_ids = []
        for r in runs:
            all_ids.extend(r.event.get("finding_ids", []))
        self.assertEqual(1, all_ids.count(f1.id))
        self.assertEqual(1, all_ids.count(f2.id))

    def test_g4_cascade_keeps_each_findings_field_set(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        source = self.save(
            manual(cond("finding.title", "eq", "G4C A"), cond("finding.title", "eq", "G4C B"), mode="any"),
            ("finding.set_severity", {"severity": "Low"}),
            ("finding.add_tags", {"tags": ["g4c"]}),
            name="G4 Source",
        )
        downstream = self.save(
            finding_trigger("updated", conditions=[cond("ctx.changed_fields", "has", "severity")]),
            ("finding.add_tags", {"tags": ["severity-cascaded"]}),
            name="G4 Downstream",
        )
        a = self.make_finding(self.test_a, "High", title="G4C A")
        b = self.make_finding(self.test_a, "Low", title="G4C B")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            self.run_rule(source)
        dispatched = {(tuple(c.args[1]["changed_fields"]), tuple(c.args[1]["finding_ids"]))
                      for c in dispatch.call_args_list}
        self.assertEqual({(("severity", "tags"), (a.id,)), (("tags",), (b.id,))}, dispatched)
        self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])
        self.assertTrue(a.tags.filter(name="severity-cascaded").exists())
        self.assertFalse(b.tags.filter(name="severity-cascaded").exists())
        self.assertTrue(RuleRun.objects.filter(rule=downstream).exists())

    def test_isolation_note_raises(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["t"]}), name="Iso 1")
        finding = self.make_finding(self.test_a, "High", title="Iso Finding 1")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.note", side_effect=RuntimeError("note failure")), \
                self.assertLogs("dojo.pro.rules.signals", level="ERROR"), self.captureOnCommitCallbacks(execute=True):
            finding.title = "Iso Finding 1 Updated"
            finding.save()
        finding.refresh_from_db()
        self.assertEqual("Iso Finding 1 Updated", finding.title)

    def test_isolation_database_error_in_receiver(self):
        from django.db import connection  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["t"]}), name="Iso 2")
        finding = self.make_finding(self.test_a, "High", title="Iso Finding 2")
        events.clear_listener_cache()

        orig_filter = Rule.objects.filter

        def broken_filter(*args, **kwargs):
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1/0")
            return orig_filter(*args, **kwargs)

        with patch.object(Rule.objects, "filter", side_effect=broken_filter), \
                self.assertLogs("dojo.pro.rules.signals", level="ERROR"), self.captureOnCommitCallbacks(execute=True):
            finding.title = "Iso Finding 2 Updated"
            finding.save()
        finding.refresh_from_db()
        self.assertEqual("Iso Finding 2 Updated", finding.title)

    def test_isolation_flush_dispatch_raises_and_sweep(self):
        from dojo.pro.rules import events, tasks  # noqa: PLC0415
        rule = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["swept"]}), name="Sweep Rule")
        finding = self.make_finding(self.test_a, "High", title="Sweep Finding")
        events.clear_listener_cache()

        with patch("dojo.pro.rules.events.dojo_dispatch_task", side_effect=RuntimeError("dispatch down")), \
                self.assertLogs("dojo.pro.rules.events", level="ERROR"), self.captureOnCommitCallbacks(execute=True):
            finding.title = "Sweep Finding Updated"
            finding.save()

        from dojo.pro.rules.models import (  # noqa: PLC0415
            PendingFindingEvent,
            PendingFindingEventGate,
        )
        # The save succeeds, the error is logged, the pending row exists, and no gate remains.
        self.assertTrue(PendingFindingEvent.objects.filter(finding_id=finding.id).exists())
        self.assertFalse(PendingFindingEventGate.objects.exists())

        # Backdate the row's created_at by 6 minutes, run schedule_tick with the dispatch captured, and run the tasks.
        PendingFindingEvent.objects.filter(finding_id=finding.id).update(
            created_at=timezone.now() - timedelta(minutes=6),
        )

        with patch(TASKS_DISPATCH) as tick_dispatch:
            tasks.schedule_tick()
            self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in tick_dispatch.call_args_list])

        runs = RuleRun.objects.filter(rule=rule)
        all_ids = []
        for r in runs:
            all_ids.extend(r.event["finding_ids"])
        self.assertEqual([finding.id], all_ids)

        # Run schedule_tick again: nothing is dispatched and no pending rows remain.
        with patch(TASKS_DISPATCH) as tick_dispatch2:
            tasks.schedule_tick()
            tick_dispatch2.assert_not_called()
        self.assertFalse(PendingFindingEvent.objects.filter(finding_id=finding.id).exists())

        # A row younger than 5 minutes is not swept.
        young_event = PendingFindingEvent.objects.create(
            finding_id=finding.id,
            kind="updated",
            changed_fields="title",
        )
        with patch(TASKS_DISPATCH) as tick_dispatch3:
            tasks.schedule_tick()
            tick_dispatch3.assert_not_called()
        young_event.delete()

    def test_isolation_cascade_dispatch_raises(self):
        from dojo.pro.rules import events  # noqa: PLC0415
        from dojo.pro.rules.constants import RunStatus  # noqa: PLC0415
        rule1 = self.save(
            manual(cond("finding.title", "eq", "Cascade Iso Finding")),
            ("finding.set_severity", {"severity": "Low"}),
            name="Cascade Rule 1",
        )
        self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["cascaded"]}), name="Cascade Rule 2")
        finding = self.make_finding(self.test_a, "High", title="Cascade Iso Finding")
        events.clear_listener_cache()

        with patch("dojo.pro.rules.events.dojo_dispatch_task", side_effect=RuntimeError("cascade dispatch down")), \
                self.assertLogs("dojo.pro.rules.events", level="ERROR"), \
                self.captureOnCommitCallbacks(execute=True):
            run = self.run_rule(rule1)

        self.assertEqual(RunStatus.SUCCESS, run.status)
        self.assertNotIn("rolled_back", run.stats)
        finding.refresh_from_db()
        self.assertEqual("Low", finding.severity)

    def test_disabled_rule(self):
        from dojo.pro.rules import events, tasks  # noqa: PLC0415
        from dojo.pro.rules.models import (  # noqa: PLC0415
            PendingFindingEvent,
            PendingFindingEventGate,
        )
        rule = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["off"]}), name="To Disable")
        finding = self.make_finding(self.test_a, "High", title="Disable Finding")
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch:
            with self.captureOnCommitCallbacks(execute=True):
                finding.title = "Disable Finding Updated"
                finding.save()
            payload = dispatch.call_args.args[1]

        rule.enabled = False
        rule.save()

        res = tasks.run_rules_for_changes(payload)
        self.assertEqual(0, res)
        self.assertFalse(PendingFindingEvent.objects.exists())
        self.assertFalse(PendingFindingEventGate.objects.exists())

    def test_hand_edits_carry_the_user(self):
        from crum import impersonate  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        from dojo.pro.rules.models import PendingFindingEvent, PendingFindingEventGate  # noqa: PLC0415
        rule = self.save(finding_trigger("updated"), ("finding.add_tags", {"tags": ["by-user"]}), name="User Rule")
        findings = [self.make_finding(self.test_a, "High", title=f"User Finding {i}") for i in range(2)]
        events.clear_listener_cache()
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, impersonate(self.admin):
            for f in findings:
                with self.captureOnCommitCallbacks(execute=True):
                    f.title = f"{f.title} Updated"
                    f.save()
        dispatch.assert_called_once()
        self.assertEqual({"kind": "updated", "actor_user_id": self.admin.id}, dispatch.call_args.args[1])
        rows = PendingFindingEvent.objects.filter(finding_id__in=[f.id for f in findings])
        self.assertEqual([self.admin.id, self.admin.id], list(rows.values_list("actor_id", flat=True)))
        self.assertEqual([("updated", self.admin.id)], list(PendingFindingEventGate.objects.values_list("kind", "actor_id")))

        self._drain_tasks([(c.args[0], c.args[1:], c.kwargs) for c in dispatch.call_args_list])
        run = RuleRun.objects.get(rule=rule)
        self.assertEqual(sorted(f.id for f in findings), sorted(run.event["finding_ids"]))
        self.assertEqual(self.admin.id, run.event["actor_user_id"])
        self.assertEqual(self.admin.id, run.triggered_by_id)

    def test_flush_isolates_each_key_and_cascade(self):
        from django.db import connection, transaction  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        from dojo.pro.rules.models import PendingFindingEvent, PendingFindingEventGate  # noqa: PLC0415
        self.save(finding_trigger("closed"), name="Key Closed Rule")
        self.save(finding_trigger("updated"), name="Key Updated Rule")
        source = self.save(manual(cond("finding.title", "eq", "Key Cascade")), ("finding.set_severity", {"severity": "Low"}),
                           name="Key Source Rule")
        finding_a = self.make_finding(self.test_a, "High", title="Key A")
        finding_b = self.make_finding(self.test_a, "High", title="Key B")
        finding_c = self.make_finding(self.test_a, "High", title="Key Cascade")
        events.clear_listener_cache()

        get_or_create = PendingFindingEventGate.objects.get_or_create

        def gate_fails_for_closed(**kwargs):
            if kwargs["kind"] == "closed":
                with connection.cursor() as cursor:
                    cursor.execute("SELECT 1/0")
            return get_or_create(**kwargs)

        # One flush holds two hand keys, (closed) first and (updated) second, and the source rule's cascade.
        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                patch.object(PendingFindingEventGate.objects, "get_or_create", side_effect=gate_fails_for_closed), \
                self.assertLogs("dojo.pro.rules.events", level="ERROR"), \
                self.captureOnCommitCallbacks(execute=True), transaction.atomic():
            finding_a.active = False
            finding_a.is_mitigated = True
            finding_a.save()
            finding_b.title = "Key B Updated"
            finding_b.save()
            run = self.run_rule(source)

        self.assertEqual(2, dispatch.call_count)
        hand, cascade = (c.args[1] for c in dispatch.call_args_list)
        self.assertEqual({"kind": "updated", "actor_user_id": None}, hand)
        self.assertEqual(([finding_c.id], 1, run.id), (cascade["finding_ids"], cascade["depth"], cascade["source_run_id"]))
        self.assertEqual(["title"], list(PendingFindingEvent.objects.filter(finding_id=finding_b.id, kind="updated")
                                          .values_list("changed_fields", flat=True)))
        self.assertTrue(PendingFindingEventGate.objects.filter(kind="updated").exists())
        # The failed key keeps its rows for the sweep, and holds no gate.
        self.assertTrue(PendingFindingEvent.objects.filter(finding_id=finding_a.id, kind="closed").exists())
        self.assertFalse(PendingFindingEventGate.objects.filter(kind="closed").exists())

    def test_flush_isolates_each_cascade(self):
        from django.db import transaction  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        self.save(finding_trigger("updated"), name="Cascade Listener Rule")
        first = self.save(manual(cond("finding.title", "eq", "Cascade One")), ("finding.set_severity", {"severity": "Low"}),
                          name="First Source Rule")
        second = self.save(manual(cond("finding.title", "eq", "Cascade Two")), ("finding.set_severity", {"severity": "Low"}),
                           name="Second Source Rule")
        self.make_finding(self.test_a, "High", title="Cascade One")
        finding_two = self.make_finding(self.test_a, "High", title="Cascade Two")
        events.clear_listener_cache()
        dispatched = []

        def first_cascade_fails(task, payload, **kwargs):
            dispatched.append(payload)
            if len(dispatched) == 1:
                msg = "broker down"
                raise RuntimeError(msg)

        # One flush holds the cascades of two source runs; the first one's dispatch fails.
        with patch("dojo.pro.rules.events.dojo_dispatch_task", side_effect=first_cascade_fails), \
                self.assertLogs("dojo.pro.rules.events", level="ERROR"), \
                self.captureOnCommitCallbacks(execute=True), transaction.atomic():
            run_one = self.run_rule(first)
            run_two = self.run_rule(second)

        self.assertEqual([run_one.id, run_two.id], [payload["source_run_id"] for payload in dispatched])
        self.assertEqual([finding_two.id], dispatched[1]["finding_ids"])

    def test_gate_unique_per_kind_with_null_actor(self):
        from django.db import IntegrityError, transaction  # noqa: PLC0415

        from dojo.pro.rules.models import PendingFindingEventGate  # noqa: PLC0415
        PendingFindingEventGate.objects.create(kind="updated")
        with self.assertRaises(IntegrityError), transaction.atomic():
            PendingFindingEventGate.objects.create(kind="updated")
        PendingFindingEventGate.objects.create(kind="closed")
        PendingFindingEventGate.objects.create(kind="updated", actor=self.admin)
        self.assertEqual(3, PendingFindingEventGate.objects.count())

    def test_gate_unique_per_kind_and_actor(self):
        from django.db import IntegrityError, transaction  # noqa: PLC0415

        from dojo.pro.rules.models import PendingFindingEventGate  # noqa: PLC0415
        PendingFindingEventGate.objects.create(kind="updated", actor=self.admin)
        with self.assertRaises(IntegrityError), transaction.atomic():
            PendingFindingEventGate.objects.create(kind="updated", actor=self.admin)
        PendingFindingEventGate.objects.create(kind="updated", actor=self.reader)
        PendingFindingEventGate.objects.create(kind="closed", actor=self.admin)
        self.assertEqual(3, PendingFindingEventGate.objects.count())

    def test_duplicate_gates_count_as_an_existing_gate(self):
        from django.db import connection  # noqa: PLC0415

        from dojo.pro.rules import events  # noqa: PLC0415
        from dojo.pro.rules.models import PendingFindingEvent, PendingFindingEventGate  # noqa: PLC0415
        self.save(finding_trigger("updated"), name="Duplicate Gate Rule")
        finding = self.make_finding(self.test_a, "High", title="Duplicate Gate Finding")
        events.clear_listener_cache()
        # Without the partial index (rolled back with the test) two NULL-actor gates can exist, as on PostgreSQL 14
        # before 0006; get_or_create then raises MultipleObjectsReturned.
        partial = next(c for c in PendingFindingEventGate._meta.constraints if c.condition is not None)
        with connection.schema_editor() as editor:
            editor.remove_constraint(PendingFindingEventGate, partial)
        PendingFindingEventGate.objects.bulk_create([PendingFindingEventGate(kind="updated") for _ in range(2)])

        with patch("dojo.pro.rules.events.dojo_dispatch_task") as dispatch, \
                self.assertNoLogs("dojo.pro.rules.events", level="ERROR"), \
                self.captureOnCommitCallbacks(execute=True):
            finding.title = "Duplicate Gate Finding Updated"
            finding.save()
        dispatch.assert_not_called()
        self.assertEqual(["title"], list(PendingFindingEvent.objects.filter(finding_id=finding.id, kind="updated")
                                          .values_list("changed_fields", flat=True)))
        self.assertEqual(2, PendingFindingEventGate.objects.filter(kind="updated").count())


def scan_absence(interval_days=3, scan_types=(), products=()):
    return ("trigger.scan_absence", {"frequency": "daily", "minute": "0", "hour": "6", "weekday": "0",
                                     "interval_days": interval_days, "scan_types": list(scan_types),
                                     "products": list(products)})


ABSENCE_ALERT = ("notify.alert", {"title": "Missing scans", "description": "{{ ctx.count }} pair(s)", "recipients": []})


class ScanAbsenceTest(PinnedRulesListenerMixin, RulesWorldMixin, DojoTestCase):

    """On a Missing Scan: asset and scan type pairs whose latest scan (Scan Cadence's Test.target_start) is too old."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        self.age(self.test_a, days=10)
        self.age(self.test_b, days=10)

    @staticmethod
    def age(test, *, days):
        Test.objects.filter(id=test.id).update(target_start=timezone.now() - timedelta(days=days))

    def run_absence(self, *trigger, user=None):
        rule = self.save(scan_absence(*trigger) if not isinstance(trigger[0], tuple) else trigger[0], ABSENCE_ALERT,
                         name=f"Absence {RuleRun.objects.count()}", user=user)
        run = self.run_rule(rule, event={"type": "schedule"}, trigger="schedule")
        self.assertEqual("S", run.status, run.error)
        delivery = RuleDelivery.objects.filter(run=run).first()
        return run, (delivery.payload["items"] if delivery else [])

    def pairs(self, items):
        return [(i["name"], i["scan_type"], i["never_imported"]) for i in items]

    def test_overdue_pair_emitted(self):
        self.age(self.test_b, days=1)
        run, items = self.run_absence(3)
        self.assertEqual("asset", run.stats["entity"])
        self.assertEqual([("Pro Asset A", "Pro Unit Scan", False)], self.pairs(items))
        self.assertEqual((7, 3, "asset"), (items[0]["days_overdue"], items[0]["expected_interval_days"],
                                            items[0]["entity"]))
        self.assertTrue(items[0]["url"].endswith(reverse("view_product", args=(self.asset_a.id,))))

    def test_recent_import_not_emitted(self):
        self.age(self.test_a, days=1)
        self.age(self.test_b, days=2)
        run, items = self.run_absence(3)
        self.assertEqual(([], 0), (items, run.stats["scanned"]))

    def test_future_test_is_not_a_scan(self):
        self.age(self.test_b, days=1)
        self.make_test(self.asset_a)  # target_start now: a scan
        Test.objects.filter(engagement__product=self.asset_a).exclude(id=self.test_a.id).update(
            target_start=timezone.now() + timedelta(days=5))
        _run, items = self.run_absence(3)
        self.assertEqual([("Pro Asset A", "Pro Unit Scan", False)], self.pairs(items))

    def test_never_imported_listed_type_emitted_first(self):
        _run, items = self.run_absence(3, ["zap scan", "PRO UNIT SCAN"])
        self.assertEqual([("Pro Asset A", "zap scan", True), ("Pro Asset B", "zap scan", True),
                          ("Pro Asset A", "PRO UNIT SCAN", False), ("Pro Asset B", "PRO UNIT SCAN", False)],
                         self.pairs(items))
        self.assertIsNone(items[0]["days_overdue"])
        self.assertEqual("", items[0]["last_import"])

    def test_empty_scan_types_checks_received_only(self):
        Product.objects.create(name="Never Scanned", prod_type=self.prod_type, description="n")
        _run, items = self.run_absence(3)
        self.assertEqual({"Pro Asset A", "Pro Asset B"}, {i["name"] for i in items})
        self.assertFalse(any(i["never_imported"] for i in items))

    def test_owner_cannot_see_asset_not_emitted(self):
        _run, items = self.run_absence(3, user=self.reader)
        self.assertEqual(["Pro Asset A"], [i["name"] for i in items])
        _run, items = self.run_absence(scan_absence(3, products=[self.asset_a.id]))
        self.assertEqual(["Pro Asset A"], [i["name"] for i in items])

    def test_archived_asset_not_emitted(self):
        Product.objects.filter(id=self.asset_b.id).update(archived_at=timezone.now())
        _run, items = self.run_absence(3, ["Pro Unit Scan"])
        self.assertEqual(["Pro Asset A"], [i["name"] for i in items])

    def test_schedule_tick_starts_scan_absence_rule(self):
        rule = self.save(scan_absence(), ABSENCE_ALERT, name="Absence tick")
        self.assertTrue(rule.is_scheduled)
        self.assertIsNotNone(rule.next_run_at)
        Rule.objects.filter(id=rule.id).update(next_run_at=timezone.now() - timedelta(minutes=20))
        with patch(TASKS_DISPATCH) as dispatch:
            self.assertEqual(1, tasks.schedule_tick())
        self.assertEqual(rule.id, dispatch.call_args.args[1])
        rule.refresh_from_db()
        self.assertGreater(rule.next_run_at, timezone.now())

    def test_query_count_bounded(self):
        from django.db import connection  # noqa: PLC0415 -- test-local
        from django.test.utils import CaptureQueriesContext  # noqa: PLC0415 -- test-local

        from dojo.pro.rules.engine import Executor  # noqa: PLC0415 -- test-local

        graph = services.save_rule(user=self.admin, name="Count", mode="simulate", enabled=False,
                                   graph=chain(scan_absence(3, ["Pro Unit Scan", "ZAP Scan"]), ABSENCE_ALERT)).graph
        counts = []
        for extra in (0, 10):
            for _ in range(extra):
                self.age(self.make_test(Product.objects.create(name=f"P{extra}-{_}", prod_type=self.prod_type,
                                                               description="x")), days=9)
            with CaptureQueriesContext(connection) as ctx:
                result = Executor(graph=graph, owner=self.admin, rule_name="Count", mode="simulate", preview=True,
                                  preview_limit=500, event={"type": "preview"}).execute()
            self.assertEqual(4 + 2 * extra, result.scanned)
            counts.append(len(ctx.captured_queries))
        self.assertEqual(counts[0], counts[1], counts)

    def test_items_are_capped(self):
        with patch("dojo.pro.rules.engine.MAX_SCAN_ABSENCE_ITEMS", 1):
            run, items = self.run_absence(3)
        self.assertEqual(1, len(items))
        self.assertEqual({"truncated": 1}, RuleRunNode.objects.get(run=run, node_id="n1").summary)

    def test_finding_node_after_scan_absence_refused(self):
        with self.assertRaises(services.RuleValidationError) as caught:
            self.save(scan_absence(), ("finding.add_tags", {"tags": ["x"]}), name="Bad")
        self.assertIn("Add Tags works on findings; this rule's trigger emits assets.", caught.exception.errors)

    def test_template_previews_asset_items(self):
        from dojo.pro.rules.templates_library import BY_SLUG  # noqa: PLC0415 -- test-local

        rule = services.create_from_template(BY_SLUG["fedramp-class-c-machine-cadence"], self.admin)
        self.assertEqual((False, "simulate", "trigger.scan_absence"), (rule.enabled, rule.mode, rule.trigger_type))
        result = services.preview(graph=rule.graph, user=self.admin, name=rule.name)
        self.assertEqual(2, result["scanned"])
        self.assertEqual({"would_record": 1}, result["nodes"][1]["summary"])

    def test_email_recipient_must_see_every_listed_asset(self):
        from django.core import mail  # noqa: PLC0415 -- test-local

        from dojo.models import System_Settings  # noqa: PLC0415 -- test-local

        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.enable_mail_notifications = True
        system_settings.save()
        self.reader.email = "reader@example.com"
        self.reader.save()
        email = ("notify.email", {"recipients": ["reader@example.com"], "subject": "Missing", "body": "{{ ctx.count }}"})
        both = self.save(scan_absence(3), email, name="Both assets")
        only_a = self.save(scan_absence(3, products=[self.asset_a.id]), email, name="Asset A")
        statuses = {}
        for rule in (both, only_a):
            run = self.run_rule(rule, event={"type": "schedule"}, trigger="schedule")
            delivery = RuleDelivery.objects.get(run=run)
            statuses[rule.name] = tasks.dispatch_delivery(delivery.id)
            delivery.refresh_from_db()
            if rule is both:
                self.assertIn("who can see every asset the email lists, and reader@example.com is not one",
                              delivery.last_error)
        self.assertEqual({"Both assets": DeliveryStatus.DEAD, "Asset A": DeliveryStatus.SENT}, statuses)
        self.assertEqual(1, len(mail.outbox))

    def test_interval_outside_1_to_365_refused(self):
        for days in (0, 366):
            with self.subTest(days=days), self.assertRaises(services.RuleValidationError) as caught:
                self.save(scan_absence(days), ABSENCE_ALERT, name=f"Interval {days}")
            self.assertIn("On a Missing Scan: Expected within (days) must be between 1 and 365.", caught.exception.errors)
        self.save(scan_absence(365), ABSENCE_ALERT, name="Interval 365")


GROUP_DISPATCH = "dojo.pro.rules.import_groups.dojo_dispatch_task"


def import_group(members=("Pro Unit Scan", "ZAP Scan"), **extra):
    config = {"products": [], "membership_mode": "explicit", "members": list(members), "lookback_days": 30,
              "correlate_by": "none", "tag_prefix": "", "cycle_mode": "rolling", "max_wait_minutes": 60,
              "settle_minutes": 2, "on_failure": "wait_for_deadline", **extra}
    return ("trigger.import_group", config)


GROUP_ALERT = ("notify.alert", {"title": "Group {{ ctx.cycle_status }}", "description": "{{ ctx.import_summary }}",
                                "recipients": []})


class ImportGroupTest(RulesWorldMixin, DojoTestCase):

    """When a Group of Scans Has Landed: cycles opened by imports, closed complete or incomplete, one run each."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.zap, _ = Test_Type.objects.get_or_create(name="ZAP Scan")

    @classmethod
    def save(cls, *steps, name="Rule", user=None, mode="live", enabled=True):
        """As RulesWorldMixin.save, but the chain continues on the trigger's first output (complete)."""
        from unittests.pro.test_rules_webhooks import flow  # noqa: PLC0415 -- shared graph helper

        return services.save_rule(user=user or cls.admin, name=name, mode=mode, enabled=enabled, graph=flow(*steps))

    def land(self, asset, test_type=None, *, now=None, build_id=None, tags=()):
        test = Test.objects.create(engagement=self.test_a.engagement if asset == self.asset_a else self.test_b.engagement,
                                   test_type=test_type or self.test_type, scan_type=(test_type or self.test_type).name,
                                   target_start=timezone.now(), target_end=timezone.now())
        if tags:
            test.tags.add(*tags)
        test_import = Test_Import.objects.create(test=test, type="import", build_id=build_id)
        return import_groups.feed({"test_id": test.id, "test_import_id": test_import.id},
                                  now=now or timezone.now()), test

    def close(self, now):
        """Close due groups (the beat) with the post-commit dispatches executed; returns (closed, queued events)."""
        with patch(GROUP_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            closed = import_groups.close(now)
        return closed, [c.kwargs["event"] for c in dispatch.call_args_list]

    def test_first_arrival_opens_cycle(self):
        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        now = timezone.now()
        touched, test = self.land(self.asset_a, now=now)
        self.assertEqual(1, touched)
        cycle = ImportGroupCycle.objects.get()
        self.assertEqual((rule.id, self.asset_a.id, "", CycleStatus.OPEN, ["Pro Unit Scan", "ZAP Scan"]),
                         (cycle.rule_id, cycle.product_id, cycle.group_key, cycle.status, cycle.expected))
        self.assertEqual(test.id, cycle.members["Pro Unit Scan"]["test_id"])
        self.assertEqual(now + timedelta(minutes=60), cycle.deadline)

    def test_same_type_replaces_member(self):
        self.save(import_group(), GROUP_ALERT, name="Group")
        _touched, first = self.land(self.asset_a)
        later = timezone.now() + timedelta(minutes=5)
        _touched, second = self.land(self.asset_a, now=later)
        cycle = ImportGroupCycle.objects.get()
        self.assertEqual(second.id, cycle.members["Pro Unit Scan"]["test_id"])
        self.assertEqual(later, cycle.last_arrival_at)
        self.assertNotEqual(first.id, second.id)

    def test_complete_after_settle(self):
        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        now = timezone.now()
        self.land(self.asset_a, now=now)
        self.land(self.asset_a, self.zap, now=now + timedelta(minutes=1))
        self.assertEqual((0, []), self.close(now + timedelta(minutes=2)))  # settling
        closed, events = self.close(now + timedelta(minutes=3, seconds=1))
        self.assertEqual(1, closed)
        self.assertEqual("complete", events[0]["status"])
        self.assertEqual((0, []), self.close(now + timedelta(minutes=4)))  # closed once
        run = self.run_rule(rule, event=events[0], trigger="import_group")
        self.assertEqual("S", run.status, run.error)
        trigger = RuleRunNode.objects.get(run=run, node_id="n1")
        self.assertEqual(({"complete": 2}, {"arrived": 2, "expected": 2}), (trigger.output_counts, trigger.summary))
        delivery = RuleDelivery.objects.get(run=run)
        self.assertEqual("Group complete", delivery.title)
        self.assertEqual("2 of 2 scans landed: Pro Unit Scan, ZAP Scan", delivery.payload["description"])
        self.assertEqual(("scan", ["arrived", "arrived"]),
                         (delivery.payload["entity"], [i["status"] for i in delivery.payload["items"]]))
        # The same closure delivered twice runs the rule once.
        self.assertIsNone(tasks.run_rule_task(rule.id, trigger="import_group", event=events[0]))

    def test_incomplete_at_deadline(self):
        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        now = timezone.now()
        self.land(self.asset_a, now=now)
        self.assertEqual((0, []), self.close(now + timedelta(minutes=59)))
        closed, events = self.close(now + timedelta(minutes=60))
        self.assertEqual((1, "incomplete"), (closed, events[0]["status"]))
        run = self.run_rule(rule, event=events[0], trigger="import_group")
        trigger = RuleRunNode.objects.get(run=run, node_id="n1")
        self.assertEqual(({"incomplete": 2}, {"arrived": 1, "expected": 2}), (trigger.output_counts, trigger.summary))
        # The alert hangs off "complete", so an incomplete group sends nothing.
        self.assertFalse(RuleDelivery.objects.filter(run=run).exists())
        self.assertEqual(0, RuleRunNode.objects.get(run=run, node_id="n2").input_count)

    def test_group_by_build_id_separates_cycles(self):
        self.save(import_group(correlate_by="build_id"), GROUP_ALERT, name="Group")
        self.land(self.asset_a, build_id="b1")
        self.land(self.asset_a, build_id="b2")
        self.land(self.asset_a, self.zap, build_id="b1")
        cycles = {c.group_key: c for c in ImportGroupCycle.objects.all()}
        self.assertEqual({"b1", "b2"}, set(cycles))
        self.assertEqual({"Pro Unit Scan", "ZAP Scan"}, set(cycles["b1"].members))
        self.assertEqual({"Pro Unit Scan"}, set(cycles["b2"].members))

    def test_group_by_test_tag_prefix(self):
        self.save(import_group(correlate_by="test_tag", tag_prefix="pipeline:"), GROUP_ALERT, name="Group")
        self.land(self.asset_a, tags=("alpha", "pipeline:42"))
        self.land(self.asset_a, self.zap, tags=("pipeline:43",))
        self.assertEqual({"pipeline:42", "pipeline:43"}, set(ImportGroupCycle.objects.values_list("group_key", flat=True)))

    def test_run_now_closes_open_cycles(self):
        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        self.land(self.asset_a)
        self.land(self.asset_b)
        self.land(self.asset_b, self.zap)
        self.client.force_login(self.admin)
        with patch(GROUP_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_rule_run_now", args=(rule.id,)))
        statuses = sorted(c.kwargs["event"]["status"] for c in dispatch.call_args_list)
        self.assertEqual(["complete", "incomplete"], statuses)
        self.assertFalse(ImportGroupCycle.objects.filter(status=CycleStatus.OPEN).exists())
        with patch(GROUP_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_rule_run_now", args=(rule.id,)))
        dispatch.assert_not_called()

    def test_out_of_scope_import_ignored(self):
        self.save(import_group(products=[self.asset_a.id]), GROUP_ALERT, name="Scoped")
        self.assertEqual(0, self.land(self.asset_b)[0])
        other, _ = Test_Type.objects.get_or_create(name="Other Scan")
        self.assertEqual(0, self.land(self.asset_a, other)[0])
        self.assertFalse(ImportGroupCycle.objects.exists())

    def test_owner_who_cannot_see_the_asset_is_not_fed(self):
        self.save(import_group(), GROUP_ALERT, name="Reader group", user=self.reader)
        self.assertEqual(0, self.land(self.asset_b)[0])
        self.assertEqual(1, self.land(self.asset_a)[0])

    def test_archived_asset_not_fed(self):
        self.save(import_group(), GROUP_ALERT, name="Group")
        Product.objects.filter(id=self.asset_b.id).update(archived_at=timezone.now())
        self.assertEqual(0, self.land(self.asset_b)[0])

    def test_asset_archived_after_closing_runs_with_no_items(self):
        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        self.land(self.asset_a)
        self.land(self.asset_a, self.zap)
        _closed, events = self.close(timezone.now() + timedelta(minutes=5))
        Product.objects.filter(id=self.asset_a.id).update(archived_at=timezone.now())
        run = self.run_rule(rule, event=events[0], trigger="import_group")
        self.assertEqual((0, {"asset_unavailable": 1}),
                         (run.stats["scanned"], RuleRunNode.objects.get(run=run, node_id="n1").summary))
        self.assertFalse(RuleDelivery.objects.filter(run=run).exists())

    def test_learned_mode_expects_recent_types(self):
        Test_Import.objects.create(test=self.test_a, type="import")
        old = Test.objects.create(engagement=self.test_a.engagement, test_type=self.zap, scan_type="ZAP Scan",
                                  target_start=timezone.now(), target_end=timezone.now())
        Test_Import.objects.filter(id=Test_Import.objects.create(test=old, type="import").id).update(
            created=timezone.now() - timedelta(days=40))
        self.save(import_group(membership_mode="learned", members=[], lookback_days=30), GROUP_ALERT, name="Learned")
        self.land(self.asset_a)
        self.assertEqual(["Pro Unit Scan"], ImportGroupCycle.objects.get().expected)

    def test_hook_queues_the_feed_after_commit_only_with_a_group_rule(self):
        event = ImportEvent(test_id=self.test_a.id, product_id=self.asset_a.id, test_import_id=None, reimport=False,
                            user_id=self.admin.id)
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            signals.on_import(event)
        self.assertEqual([], callbacks)
        self.save(import_group(), GROUP_ALERT, name="Group")
        with patch("dojo.pro.rules.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=False) as callbacks:
            signals.on_import(event)
            dispatch.assert_not_called()
        with patch("dojo.pro.rules.signals.dojo_dispatch_task") as dispatch:
            callbacks[0]()
        self.assertEqual(tasks.feed_import_groups, dispatch.call_args.args[0])
        self.assertEqual(self.test_a.id, dispatch.call_args.args[1]["test_id"])
        self.assertTrue(dispatch.call_args.kwargs["force_async"])

    def test_one_open_cycle_per_rule_asset_and_key(self):
        from django.db import IntegrityError, transaction  # noqa: PLC0415 -- test-local

        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        self.land(self.asset_a)
        with self.assertRaises(IntegrityError), transaction.atomic():
            ImportGroupCycle.objects.create(rule=rule, product=self.asset_a, group_key="", deadline=timezone.now())

    def test_disabled_rule_closes_without_a_run(self):
        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        self.land(self.asset_a)
        Rule.objects.filter(id=rule.id).update(enabled=False)
        self.assertEqual((0, []), self.close(timezone.now()))
        self.assertEqual(CycleStatus.INCOMPLETE, ImportGroupCycle.objects.get().status)

    def test_finding_node_after_group_trigger_refused(self):
        with self.assertRaises(services.RuleValidationError) as caught:
            self.save(import_group(), ("finding.add_tags", {"tags": ["x"]}), name="Bad")
        self.assertIn("Add Tags works on findings; this rule's trigger emits scans.", caught.exception.errors)
        with self.assertRaises(services.RuleValidationError) as caught:
            self.save(import_group(members=()), GROUP_ALERT, name="Empty")
        self.assertIn("When a Group of Scans Has Landed: List the scan types the group waits for.",
                      caught.exception.errors)
        with self.assertRaises(services.RuleValidationError):
            self.save(import_group(on_failure="fail_fast"), GROUP_ALERT, name="Fail fast")

    def test_two_closers_racing_only_one_wins(self):
        self.save(import_group(), GROUP_ALERT, name="Group")
        self.land(self.asset_a)
        stale = ImportGroupCycle.objects.get()  # both closers read the cycle while it was open
        now = timezone.now()
        with patch(GROUP_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            first = import_groups.close_one(stale, CycleStatus.INCOMPLETE, now)
            second = import_groups.close_one(stale, CycleStatus.COMPLETE, now)
        self.assertEqual((True, False), (first, second))
        self.assertEqual(1, dispatch.call_count)
        self.assertEqual(CycleStatus.INCOMPLETE, ImportGroupCycle.objects.get().status)

    def test_close_queues_the_run_only_after_commit(self):
        self.save(import_group(), GROUP_ALERT, name="Group")
        self.land(self.asset_a)
        with patch(GROUP_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=False) as callbacks:
            self.assertEqual(1, import_groups.close(timezone.now() + timedelta(hours=2)))
            dispatch.assert_not_called()
        with patch(GROUP_DISPATCH) as dispatch:
            for callback in callbacks:
                callback()
        self.assertEqual(ImportGroupCycle.objects.get().id, dispatch.call_args.kwargs["event"]["cycle_id"])

    def test_a_run_delivered_before_the_close_commits_cannot_consume_the_cycle(self):
        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        self.land(self.asset_a)
        self.land(self.asset_a, self.zap)
        cycle = ImportGroupCycle.objects.get()
        early = {"type": "import_group.closed", "cycle_id": cycle.id, "status": "complete"}
        # The cycle is still open (its close has not committed): the task records nothing and runs nothing.
        self.assertIsNone(tasks.run_rule_task(rule.id, trigger="import_group", event=early))
        self.assertFalse(RuleRun.objects.filter(rule=rule).exists())
        _closed, events = self.close(timezone.now() + timedelta(minutes=5))
        run = self.run_rule(rule, event=events[0], trigger="import_group")
        self.assertEqual((2, 1), (run.stats["scanned"], RuleDelivery.objects.filter(run=run).count()))

    def test_a_refused_queue_is_redelivered_by_the_tick(self):
        rule = self.save(import_group(), GROUP_ALERT, name="Group")
        self.land(self.asset_a)
        now = timezone.now() + timedelta(hours=2)
        with patch(GROUP_DISPATCH, side_effect=RuntimeError("broker down")), \
                self.captureOnCommitCallbacks(execute=True):
            import_groups.close(now)
        cycle = ImportGroupCycle.objects.get()
        self.assertEqual(CycleStatus.INCOMPLETE, cycle.status)
        self.assertEqual((0, []), self.close(now + timedelta(minutes=5)))  # too early: its run may be on its way
        _closed, events = self.close(now + timedelta(minutes=11))
        self.assertEqual([cycle.id], [e["cycle_id"] for e in events])
        self.run_rule(rule, event=events[0], trigger="import_group")
        self.assertEqual((0, []), self.close(now + timedelta(minutes=12)))  # it ran: nothing more to deliver
