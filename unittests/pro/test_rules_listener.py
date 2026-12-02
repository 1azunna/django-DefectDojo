"""G5: the Finding field-change receiver is connected only while an enabled On Finding Event rule exists."""
from types import SimpleNamespace
from unittest.mock import patch

from django.core.cache import cache
from django.db import connection
from django.db.backends.signals import connection_created
from django.db.models.signals import post_init
from django.utils import timezone
from fieldsignals import post_save_changed, pre_save_changed

from dojo.celery import app
from dojo.finding.helper import pre_save_finding_status_change
from dojo.models import Finding
from dojo.pro.rules import services, signals
from dojo.pro.rules.constants import FINDING_LISTENER_CACHE_KEY, LISTENER_CACHE_SECONDS, TRACKED_FIELDS
from dojo.pro.rules.models import PendingFindingEvent, Rule
from dojo.pro.rules.signals import on_finding_fields_changed, sync_finding_listener
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin
from unittests.pro.test_rules_fixtures import RulesWorldMixin

EVENTS_DISPATCH = "dojo.pro.rules.events.dojo_dispatch_task"
OSS_KEY = (id(pre_save_changed), id(pre_save_finding_status_change))
PRO_KEY = (id(post_save_changed), id(on_finding_fields_changed))


@app.task(name="unittests.pro.test_rules_listener.edit_severity")
def edit_severity(finding_id, severity):
    """A task that hand-edits a finding, as a worker task or an inline (eager) one would."""
    finding = Finding.objects.get(id=finding_id)
    finding.severity = severity
    finding.save()


def finding_trigger(on="any"):
    return ("trigger.finding", {"on": on, "products": [], "conditions": [], "mode": "all"})


def pro_proxies():
    return [entry[1] for entry in post_save_changed.receivers
            if getattr(entry[1], "_original_receiver", None) is on_finding_fields_changed]


def set_connected(connected):
    """Connect or disconnect the Pro receiver directly, bypassing sync_finding_listener and the Rule table."""
    if connected and not pro_proxies():
        post_save_changed.connect(on_finding_fields_changed, sender=Finding, fields=TRACKED_FIELDS,
                                  dispatch_uid=signals.FINDING_LISTENER_UID)
    elif not connected:
        # A receiver connected with a dispatch_uid is keyed by it; one connected without (an older startup connect)
        # by the proxy itself.
        post_save_changed.disconnect(sender=Finding, dispatch_uid=signals.FINDING_LISTENER_UID)
        for proxy in pro_proxies():
            post_save_changed.disconnect(proxy, sender=Finding)
        post_init.disconnect(sender=Finding, dispatch_uid=(post_save_changed, on_finding_fields_changed))


# Not PinnedRulesListenerMixin: these tests drive the listener's own re-check interval
class FindingListenerTest(PinnedMfaClockMixin, RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        super().setUp()
        # Signal state is process-wide and survives the test's rollback: restore what this test found. Cleanups run
        # before the rollback, so restoring through sync_finding_listener would still see this test's rules.
        connected_at_start = bool(pro_proxies())

        checked_at_start = (signals._listener_checked_at, getattr(signals, "_startup_checked", False),
                            getattr(signals, "_rechecks_driven", False))

        def restore():
            set_connected(connected_at_start)
            cache.delete(FINDING_LISTENER_CACHE_KEY)
            signals._listener_checked_at, signals._startup_checked, signals._rechecks_driven = checked_at_start

        self.addCleanup(restore)
        # Findings made here carry no Pro snapshot and register no on_commit flush before the test's own saves.
        set_connected(False)
        self.finding = self.make_finding(self.test_a, "High", title="Listener Finding")

    def save_rule(self, on="any"):
        return self.save(finding_trigger(on), ("finding.add_tags", {"tags": ["listener"]}), name=f"On {on}")

    def assert_disconnected(self):
        self.assertEqual([], pro_proxies())
        finding = Finding.objects.get(id=self.finding.id)
        self.assertIn(OSS_KEY, finding._fieldsignals_originals)
        self.assertNotIn(PRO_KEY, finding._fieldsignals_originals)
        # Saving runs every post_save_changed proxy: no Pro key afterwards proves the proxy is gone too
        finding.severity = "Low" if finding.severity != "Low" else "Medium"
        finding.save()
        self.assertNotIn(PRO_KEY, finding._fieldsignals_originals)

    def edit_and_capture(self, finding, **changes):
        with patch(EVENTS_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            for field, value in changes.items():
                setattr(finding, field, value)
            finding.save()
        return dispatch, list(PendingFindingEvent.objects.filter(finding_id=finding.id))

    def test_no_receiver_while_no_rule_listens(self):
        set_connected(True)
        sync_finding_listener(force=True)
        self.assert_disconnected()

    def test_saving_a_rule_connects_and_a_hand_edit_wakes_it(self):
        self.save_rule("any")
        finding = Finding.objects.get(id=self.finding.id)
        self.assertIn(PRO_KEY, finding._fieldsignals_originals)
        _dispatch, rows = self.edit_and_capture(finding, severity="Critical")
        self.assertEqual([("updated", "severity")], [(row.kind, row.changed_fields) for row in rows])

    def test_edit_of_a_null_field_is_still_noted(self):
        self.assertIsNone(self.finding.component_name)
        self.save_rule("any")
        finding = Finding.objects.get(id=self.finding.id)
        _dispatch, rows = self.edit_and_capture(finding, component_name="lib")
        self.assertEqual([("updated", "component_name")], [(row.kind, row.changed_fields) for row in rows])

    def test_instance_loaded_before_connect_emits_nothing(self):
        sync_finding_listener(force=True)
        self.assertEqual([], pro_proxies())
        finding = Finding.objects.get(id=self.finding.id)
        self.save_rule("any")
        self.assertEqual(1, len(pro_proxies()))
        dispatch, rows = self.edit_and_capture(finding, severity="Critical")
        self.assertEqual([], [(row.kind, row.changed_fields) for row in rows])
        dispatch.assert_not_called()

    def test_repeated_sync_connects_one_proxy(self):
        self.save_rule("any")
        sync_finding_listener(force=True)
        sync_finding_listener(force=True)
        self.assertEqual(1, len(pro_proxies()))

    def test_oss_status_change_still_runs_while_disconnected(self):
        closed = self.make_finding(self.test_a, "High", title="Closed Finding", active=False, is_mitigated=True,
                                   mitigated=timezone.now())
        closed.refresh_from_db()
        self.assertTrue(closed.is_mitigated)
        self.assertIsNotNone(closed.mitigated)
        sync_finding_listener(force=True)
        self.assertEqual([], pro_proxies())
        finding = Finding.objects.get(id=closed.id)
        finding.active = True
        finding.save()
        finding.refresh_from_db()
        self.assertFalse(finding.is_mitigated)
        self.assertIsNone(finding.mitigated)

    def test_disabling_or_deleting_the_last_rule_disconnects(self):
        rule = self.save_rule("any")
        self.assertEqual(1, len(pro_proxies()))
        services.set_enabled(rule, enabled=False)
        self.assert_disconnected()

        rule = self.save_rule("updated")
        self.assertEqual(1, len(pro_proxies()))
        rule.delete()
        self.assert_disconnected()

    def test_request_recheck_is_throttled(self):
        sync_finding_listener(force=True)
        cache.delete(FINDING_LISTENER_CACHE_KEY)
        # Without the throttle, the cache miss would make the handler query pro_rules_rule
        with self.assertNumQueries(0):
            signals.recheck_on_request(sender=None)

    def fresh_process_with_a_listening_rule(self):
        """A rule saved by another process before this one started: nothing here has connected or checked yet."""
        self.save_rule("any")
        set_connected(False)
        cache.delete(FINDING_LISTENER_CACHE_KEY)
        signals._listener_checked_at = None
        signals._startup_checked = False

    def test_management_command_sees_a_listening_rule(self):
        self.fresh_process_with_a_listening_rule()
        # A management command has no request and no task: its first database connection is the startup check
        connection_created.send(sender=connection.__class__, connection=connection)
        self.assertEqual(1, len(pro_proxies()))
        finding = Finding.objects.get(id=self.finding.id)
        _dispatch, rows = self.edit_and_capture(finding, severity="Critical")
        self.assertEqual([("updated", "severity")], [(row.kind, row.changed_fields) for row in rows])

    def test_eager_task_in_an_unchecked_process_sees_a_listening_rule(self):
        self.fresh_process_with_a_listening_rule()
        with patch(EVENTS_DISPATCH), self.captureOnCommitCallbacks(execute=True):
            result = edit_severity.apply(args=[self.finding.id, "Critical"])
        self.assertTrue(result.successful(), result.traceback)
        rows = PendingFindingEvent.objects.filter(finding_id=self.finding.id)
        self.assertEqual([("updated", "severity")], [(row.kind, row.changed_fields) for row in rows])

    def test_long_running_process_connects_on_a_save_after_another_process_enables_a_rule(self):
        # A management command or shell: it checked once with no enabled rule, and has no request or task since
        rule = self.save_rule("any")
        services.set_enabled(rule, enabled=False)
        self.assertEqual([], pro_proxies())
        signals._rechecks_driven = False
        # Another process enables the rule: only the database row changes, this process's sync never runs
        Rule.objects.filter(pk=rule.pk).update(enabled=True)
        finding = Finding.objects.get(id=self.finding.id)
        finding.save()
        self.assertEqual([], pro_proxies())  # within the throttle window a save runs no check
        # Past the throttle window; the 60 s cached flag has expired too
        signals._listener_checked_at -= LISTENER_CACHE_SECONDS + 1
        cache.delete(FINDING_LISTENER_CACHE_KEY)

        finding = Finding.objects.get(id=self.finding.id)
        finding.save()

        self.assertEqual(1, len(pro_proxies()))
        finding = Finding.objects.get(id=self.finding.id)
        _dispatch, rows = self.edit_and_capture(finding, severity="Critical")
        self.assertEqual([("updated", "severity")], [(row.kind, row.changed_fields) for row in rows])

    def test_save_recheck_in_a_request_driven_process_runs_no_query(self):
        sync_finding_listener(force=True)
        signals.recheck_on_request(sender=None)
        signals._listener_checked_at -= LISTENER_CACHE_SECONDS + 1
        cache.delete(FINDING_LISTENER_CACHE_KEY)
        # Requests and tasks re-check this process; its saves leave that to them
        with self.assertNumQueries(0):
            signals.recheck_on_save(sender=Finding, instance=self.finding)

    def test_eager_task_in_a_checked_process_runs_no_query(self):
        sync_finding_listener(force=True)
        cache.delete(FINDING_LISTENER_CACHE_KEY)
        with self.assertNumQueries(0):
            signals.recheck_on_task(task=SimpleNamespace(request=SimpleNamespace(is_eager=True)))
