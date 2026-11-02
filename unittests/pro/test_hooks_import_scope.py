"""The import-in-progress marker: finding-save signals defer to the post-import hook while an import runs."""
from types import SimpleNamespace
from unittest.mock import patch

from dojo.importers.base_importer import BaseImporter
from dojo.pro import hooks
from dojo.pro.prioritization import signals as prio_signals
from dojo.pro.remediation import signals as rem_signals
from unittests.dojo_test_case import DojoTestCase


def _finding():
    return SimpleNamespace(pk=1, test_id=999999, _state=SimpleNamespace(fields_cache={}))


class ImportScopeMarkerTest(DojoTestCase):
    def test_marker_is_set_only_inside_the_import_scope(self):
        importer = SimpleNamespace()
        self.assertFalse(hooks.import_in_progress())
        with BaseImporter.import_lock_scope(importer):
            self.assertTrue(hooks.import_in_progress())
            with BaseImporter.import_lock_scope(importer):  # a caller's outer scope plus process_scan's own
                self.assertTrue(hooks.import_in_progress())
            self.assertTrue(hooks.import_in_progress())
        self.assertFalse(hooks.import_in_progress())

    def test_marker_is_cleared_when_the_import_raises(self):
        importer = SimpleNamespace()
        with self.assertRaises(RuntimeError), BaseImporter.import_lock_scope(importer):
            msg = "parser blew up"
            raise RuntimeError(msg)
        self.assertFalse(hooks.import_in_progress())


class FindingSaveSignalsDeferDuringImportsTest(DojoTestCase):
    def assert_scheduled(self, signal, target, *, expected):
        with patch(target) as schedule, self.captureOnCommitCallbacks(execute=True):
            signal(sender=None, instance=_finding(), created=False)
        self.assertEqual(expected, schedule.call_count)

    def test_prioritization_skips_saves_inside_an_import(self):
        target = "dojo.pro.prioritization.tasks.schedule_product_recalculation"
        with BaseImporter.import_lock_scope(SimpleNamespace()):
            self.assert_scheduled(prio_signals.finding_saved, target, expected=0)
        self.assert_scheduled(prio_signals.finding_saved, target, expected=1)

    def test_remediation_skips_saves_inside_an_import(self):
        target = "dojo.pro.remediation.tasks.schedule_product_regroup"
        with BaseImporter.import_lock_scope(SimpleNamespace()):
            self.assert_scheduled(rem_signals.finding_changed, target, expected=0)
        self.assert_scheduled(rem_signals.finding_changed, target, expected=1)


class RiskRecalculatedHookTest(DojoTestCase):
    def test_risk_hook_handler_failure_is_isolated(self):
        called = []

        def broken_handler(product_ids):
            msg = "handler blew up"
            raise RuntimeError(msg)

        def good_handler(product_ids):
            called.extend(product_ids)

        hooks.register_risk_recalculated(broken_handler)
        hooks.register_risk_recalculated(good_handler)
        try:
            with self.captureOnCommitCallbacks(execute=True):
                hooks.run_risk_recalculated([10, 20])
            self.assertEqual([10, 20], called)
        finally:
            if broken_handler in hooks._risk_recalculated_handlers:
                hooks._risk_recalculated_handlers.remove(broken_handler)
            if good_handler in hooks._risk_recalculated_handlers:
                hooks._risk_recalculated_handlers.remove(good_handler)
