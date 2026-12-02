"""Ingestion Health (pro_ingestion): detection per source kind, anomalies and their alerts, the import hook and the page."""
import io
import re
from datetime import timedelta
from unittest.mock import patch

import requests
from django.conf import settings
from django.contrib.auth.models import Permission
from django.core.management import call_command
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Dojo_User, Product, Test
from dojo.pro.connectors import services as connector_services
from dojo.pro.connectors.constants import OperationStatus, OperationType
from dojo.pro.connectors.fetchers.base import AuthError, FetchError, RateLimited
from dojo.pro.connectors.models import UpstreamConnector, UpstreamOperation, UpstreamOperationImport
from dojo.pro.connectors.registry import get_spec
from dojo.pro.connectors.services import last_slot
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.hooks import ImportEvent
from dojo.pro.ingestion import queries, services, signals, tasks
from dojo.pro.ingestion.constants import CONNECTOR_SLOT_GRACE, AnomalyKind, AnomalyStatus, SourceKind, SourceStatus
from dojo.pro.ingestion.models import IngestionAnomaly, IngestionApiImport, IngestionHealthSettings, IngestionSource
from dojo.pro.rules.constants import Mode, RunStatus
from dojo.pro.rules.models import Rule, RuleRun
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoAPITestCase, DojoTestCase, versioned_fixtures
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_connectors_gitlab import API as GITLAB_API
from unittests.pro.test_connectors_gitlab import LOCATION as GITLAB_LOCATION
from unittests.pro.test_connectors_gitlab import TOKEN as GITLAB_TOKEN
from unittests.pro.test_connectors_gitlab import GitLabFake
from unittests.pro.test_connectors_gitlab import load as gitlab_load
from unittests.pro.test_connectors_upstream import SSRF_CHECK, ConnectorWorldMixin
from unittests.pro.test_governance_audit import assert_denied

NOTIFY = "dojo.notifications.helper.create_notification"
DISPATCH = "dojo.pro.ingestion.signals.dojo_dispatch_task"
# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
SCAN = "IH Unit Scan"


class IngestionWorld(ConnectorWorldMixin):

    """ProWorldMixin plus a connector viewer who may see asset A only, and helpers that write run history."""

    @classmethod
    def build_ingestion_world(cls):
        cls.build_world()
        cls.viewer = Dojo_User.objects.create(username="ih-viewer")
        cls.viewer.user_permissions.add(Permission.objects.get(content_type__app_label="pro_connectors",
                                                               codename="view_upstreamconnector"))
        cls.asset_a.authorized_users.add(cls.viewer)

    @staticmethod
    def api_import(product, at, findings, scan_type=SCAN):
        return IngestionApiImport.objects.create(product=product, scan_type=scan_type, findings=findings, imported_at=at)

    def connector(self, label="IH Cobalt", age=timedelta(days=40), **extra):
        connector = self.make_connector(label=label, **extra)
        UpstreamConnector.objects.filter(id=connector.id).update(created=timezone.now() - age)
        connector.refresh_from_db()
        return connector

    @staticmethod
    def sync(connector, at, found, *, status=OperationStatus.SUCCESS, operation=OperationType.SYNC, summary=None):
        op = UpstreamOperation.objects.create(connector=connector, operation=operation, status=status,
                                              start_time=at - timedelta(minutes=1), end_time=at,
                                              summary=summary or {})
        UpstreamOperation.objects.filter(id=op.id).update(queued_at=at - timedelta(minutes=2))
        if operation == OperationType.SYNC and status == OperationStatus.SUCCESS:
            UpstreamOperationImport.objects.create(operation=op, succeeded=True, findings_new=found)
        return op

    @staticmethod
    def scheduled_rule(name="IH Nightly", *, enabled=True):
        return Rule.objects.create(name=name, enabled=enabled, mode=Mode.SIMULATE, trigger_type="trigger.schedule",
                                   schedule={"frequency": "daily", "minute": 0, "hour": 2}, graph={})

    @staticmethod
    def rule_run(rule, at):
        return RuleRun.objects.create(rule=rule, rule_name=rule.name, trigger="schedule", status=RunStatus.SUCCESS,
                                      started=at, finished=at)

    @staticmethod
    def source(**fields):
        return IngestionSource.objects.get(**fields)

    @staticmethod
    def unresolved(source):
        return {(a.kind, a.status) for a in source.anomalies.exclude(status=AnomalyStatus.RESOLVED)}


class IngestionDetectionTest(PinnedRulesListenerMixin, IngestionWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_ingestion_world()

    def setUp(self):
        super().setUp()
        self.now = timezone.now()

    def check(self, now=None):
        with patch(NOTIFY):
            return services.check_all(now or self.now)

    def stream(self, product=None, scan_type=SCAN):
        return self.source(kind=SourceKind.API_IMPORT, product=product or self.asset_a, scan_type=scan_type)

    def daily_runs(self, product, counts, *, last=timedelta(days=1)):
        """One import a day, oldest first, the newest ``last`` ago."""
        for index, findings in enumerate(counts):
            self.api_import(product, self.now - last - timedelta(days=len(counts) - 1 - index), findings)

    def test_stream_runs_merge_imports_within_15_minutes(self):
        t = self.now
        runs = services.stream_runs([(t, 3), (t + timedelta(minutes=10), 4), (t + timedelta(minutes=24), 5),
                                     (t + timedelta(minutes=40), 1)])
        self.assertEqual([(t, t + timedelta(minutes=24), 12), (t + timedelta(minutes=40), t + timedelta(minutes=40), 1)],
                         [(run.started, run.ended, run.findings) for run in runs])

    def test_api_stream_zero_result_needs_a_baseline_and_resolves(self):
        self.daily_runs(self.asset_a, [10, 0])  # one earlier run: no baseline, so no anomaly
        self.check()
        stream = self.stream()
        self.assertEqual((set(), SourceStatus.HEALTHY, None), (self.unresolved(stream), stream.status,
                                                                stream.baseline_median))
        IngestionApiImport.objects.all().delete()
        self.daily_runs(self.asset_a, [10, 12, 11, 0])
        self.check()
        stream.refresh_from_db()
        anomaly = stream.anomalies.get()
        self.assertEqual((AnomalyKind.ZERO_RESULT, AnomalyStatus.OPEN, 0, 11.0),
                         (anomaly.kind, anomaly.status, anomaly.observed_value, anomaly.baseline_value))
        self.assertEqual((SourceStatus.ZERO_RESULT, 1, 0), (stream.status, stream.open_anomalies,
                                                           stream.last_result_count))
        self.api_import(self.asset_a, self.now - timedelta(hours=2), 9)  # a settled run with findings resolves it
        self.check()
        anomaly.refresh_from_db()
        stream.refresh_from_db()
        self.assertEqual((AnomalyStatus.RESOLVED, self.now), (anomaly.status, anomaly.resolved_at))
        self.assertEqual((SourceStatus.HEALTHY, 0), (stream.status, stream.open_anomalies))

    def test_api_stream_zero_result_resolves_on_findings_after_the_baseline_aged_out(self):
        self.daily_runs(self.asset_a, [10, 12, 11, 0], last=timedelta(days=26))
        self.check(self.now - timedelta(days=25))
        stream = self.stream()
        anomaly = stream.anomalies.get()
        self.assertEqual((AnomalyKind.ZERO_RESULT, AnomalyStatus.OPEN), (anomaly.kind, anomaly.status))
        # The baseline runs leave the window; one settled run with findings, and fewer than 3 settled runs before it.
        later = self.now + timedelta(days=4)
        self.api_import(self.asset_a, later - timedelta(hours=2), 7)
        self.check(later)
        stream.refresh_from_db()
        anomaly.refresh_from_db()
        self.assertLess(stream.baseline_sample_size, 3)
        self.assertIsNone(stream.baseline_median)
        self.assertEqual((AnomalyStatus.RESOLVED, later), (anomaly.status, anomaly.resolved_at))
        # Raising still needs a baseline: a later zero run without one opens nothing.
        self.api_import(self.asset_a, later + timedelta(hours=1), 0)
        self.check(later + timedelta(hours=2))
        self.assertEqual(set(), self.unresolved(stream))

    def test_api_stream_volume_drop_threshold_and_settling(self):
        self.daily_runs(self.asset_a, [100, 100, 100, 60])  # 60% of the median: not a drop at the 50% default
        self.check()
        self.assertEqual(set(), self.unresolved(self.stream()))
        self.api_import(self.asset_a, self.now - timedelta(minutes=5), 10)  # not settled yet: not judged
        self.check()
        self.assertEqual(set(), self.unresolved(self.stream()))
        later = self.now + timedelta(minutes=20)
        self.check(later)
        anomaly = self.stream().anomalies.get()
        self.assertEqual((AnomalyKind.VOLUME_DROP, 10, 100.0), (anomaly.kind, anomaly.observed_value,
                                                                anomaly.baseline_value))
        IngestionSource.objects.filter(id=anomaly.source_id).update(volume_drop_percent=5)
        self.api_import(self.asset_a, later, 9)  # 9 of 100 reaches a 5% threshold: resolved
        self.check(later + timedelta(minutes=20))
        anomaly.refresh_from_db()
        self.assertEqual(AnomalyStatus.RESOLVED, anomaly.status)

    def test_api_stream_stale_after_missed_intervals_unless_the_gap_was_seen_before(self):
        self.daily_runs(self.asset_a, [5, 5, 5, 5, 5], last=timedelta(days=3, hours=12))
        self.check()
        stream = self.stream()
        self.assertEqual((86400, 3), (stream.expected_interval_seconds, stream.anomalies.get().observed_value))
        self.assertEqual({(AnomalyKind.STALE, AnomalyStatus.OPEN)}, self.unresolved(stream))
        self.assertEqual(stream.last_run_at + timedelta(days=1), stream.next_expected_at)
        # Another stream had a 4-day gap before: 3.5 days without an import is not stale for it.
        for days in (13.5, 12.5, 11.5, 7.5, 6.5, 5.5, 3.5):
            self.api_import(self.asset_b, self.now - timedelta(days=days), 5)
        self.check()
        self.assertEqual(set(), self.unresolved(self.stream(self.asset_b)))
        # Importing again resolves the first stream's anomaly.
        self.api_import(self.asset_a, self.now - timedelta(minutes=1), 5)
        self.check()
        self.assertEqual(set(), self.unresolved(stream))

    def test_api_stream_leaves_after_the_window_unless_an_anomaly_is_unresolved(self):
        self.daily_runs(self.asset_a, [5, 5, 5, 5], last=timedelta(days=20))
        self.daily_runs(self.asset_b, [5], last=timedelta(days=29))
        self.check()
        stale = self.stream()
        self.assertEqual({(AnomalyKind.STALE, AnomalyStatus.OPEN)}, self.unresolved(stale))
        later = self.now + timedelta(days=15)  # every import is now older than 30 days
        self.check(later)
        self.assertFalse(IngestionSource.objects.filter(product=self.asset_b).exists())
        stale.refresh_from_db()  # kept for its open anomaly, judged on its stored interval
        self.assertEqual((SourceStatus.STALE, 1), (stale.status, stale.open_anomalies))
        self.assertEqual(0, IngestionApiImport.objects.count())  # history past the window is pruned

    def test_connector_zero_result_needs_two_empty_syncs(self):
        connector = self.connector()
        for days, found in ((5, 5), (4, 7), (3, 6), (2, 0)):
            self.sync(connector, self.now - timedelta(days=days), found)
        self.check()
        source = self.source(connector=connector)
        self.assertEqual(set(), self.unresolved(source))  # one empty sync: neither a zero result nor a volume drop
        self.sync(connector, self.now - timedelta(days=1), 0)
        self.check()
        anomaly = source.anomalies.get()
        self.assertEqual((AnomalyKind.ZERO_RESULT, 0, 6.0), (anomaly.kind, anomaly.observed_value, anomaly.baseline_value))
        source.refresh_from_db()
        # The column's baseline is every earlier successful sync's median (the judged one excluded): 5, 7, 6 and 0.
        self.assertEqual((SourceStatus.ZERO_RESULT, 0, 5.5), (source.status, source.last_result_count,
                                                             source.baseline_median))
        self.sync(connector, self.now - timedelta(hours=1), 4)
        self.check()
        anomaly.refresh_from_db()
        self.assertEqual(AnomalyStatus.RESOLVED, anomaly.status)

    def test_connector_volume_drop_is_judged_an_hour_after_the_sync(self):
        connector = self.connector()
        for days in (5, 4, 3):
            self.sync(connector, self.now - timedelta(days=days), 40)
        self.sync(connector, self.now - timedelta(minutes=30), 10)
        self.check()
        source = self.source(connector=connector)
        self.assertEqual(set(), self.unresolved(source))
        self.check(self.now + timedelta(minutes=31))
        anomaly = source.anomalies.get()
        self.assertEqual((AnomalyKind.VOLUME_DROP, 10, 40.0), (anomaly.kind, anomaly.observed_value,
                                                               anomaly.baseline_value))
        self.assertEqual("Returned 10 Findings Against a Baseline of 40", services.anomaly_headline(anomaly))

    def test_connector_stale_counts_missed_sync_slots_and_unscheduled_is_never_stale(self):
        connector = self.connector()  # daily at 00:15
        self.sync(connector, self.now - timedelta(days=4), 5)
        self.check()
        source = self.source(connector=connector)
        anomaly = source.anomalies.get()
        self.assertEqual(AnomalyKind.STALE, anomaly.kind)
        self.assertGreaterEqual(anomaly.observed_value, 3)
        # Only slots whose dispatch time has passed count, and none before the connector existed.
        step = timedelta(days=1)
        latest = last_slot(self.now - CONNECTOR_SLOT_GRACE, connector.sync_time, 24)
        self.assertEqual(3, services.connector_missed_slots(connector, latest - 3 * step + timedelta(seconds=1),
                                                            self.now))
        self.assertEqual(4, services.connector_missed_slots(connector, latest - 3 * step - timedelta(seconds=1),
                                                            self.now))
        connector.created = latest - step - timedelta(seconds=1)
        self.assertEqual(2, services.connector_missed_slots(connector, latest - 9 * step, self.now))
        connector.refresh_from_db()
        UpstreamConnector.objects.filter(id=connector.id).update(enabled=False)
        self.check()
        anomaly.refresh_from_db()
        self.assertEqual(AnomalyStatus.RESOLVED, anomaly.status)  # no schedule: not expected to run
        never = self.connector(label="IH Never")
        self.check()
        never_source = self.source(connector=never)
        self.assertEqual((SourceStatus.NEVER_RAN, set()), (never_source.status, self.unresolved(never_source)))

    def test_connector_auth_failed_opens_on_a_refused_credential_and_resolves_on_success(self):
        self.assertTrue(connector_services.refused_credential(AuthError("401")))
        self.assertTrue(connector_services.refused_credential(FetchError("forbidden", status=403)))
        http_error = requests.HTTPError("403 Client Error")
        http_error.response = requests.Response()
        http_error.response.status_code = 403
        self.assertFalse(connector_services.refused_credential(RuntimeError("wrapped")))
        wrapped = RuntimeError("SonarQube API call failed")
        wrapped.__cause__ = http_error  # what ``raise ... from http_error`` sets
        self.assertTrue(connector_services.refused_credential(wrapped))
        self.assertFalse(connector_services.refused_credential(RateLimited("quota", status=403)))
        self.assertTrue(connector_services.refused_credential(FetchError("unauthorized", status=401)))

    def test_rate_limited_raised_from_a_403_is_not_a_refused_credential(self):
        # A fetcher maps a quota 403 to RateLimited with ``raise RateLimited(...) from http_error``.
        http_error = requests.HTTPError("403 Client Error")
        http_error.response = requests.Response()
        http_error.response.status_code = 403
        quota = RateLimited("quota exhausted")
        quota.__cause__ = http_error
        self.assertFalse(connector_services.refused_credential(quota))
        quota_fetch = RateLimited("quota exhausted")
        quota_fetch.__cause__ = FetchError("forbidden", status=403)
        self.assertFalse(connector_services.refused_credential(quota_fetch))
        # A wrapper whose cause is the RateLimited is no refusal either.
        wrapped = RuntimeError("sync failed")
        wrapped.__cause__ = RateLimited("quota", status=403)
        self.assertFalse(connector_services.refused_credential(wrapped))
        deeper = RuntimeError("outer")
        deeper.__cause__ = quota  # RateLimited two links down, itself raised from the 403
        self.assertFalse(connector_services.refused_credential(deeper))
        # Plain 401/403 still are.
        self.assertTrue(connector_services.refused_credential(FetchError("forbidden", status=403)))
        self.assertTrue(connector_services.refused_credential(FetchError("unauthorized", status=401)))
        self.assertTrue(connector_services.refused_credential(http_error))
        self.assertFalse(connector_services.refused_credential(FetchError("server", status=500)))

        # A real discovery the tool answers with 401 marks its operation, and the check opens Auth Failed.
        gitlab = connector_services.save_connector(get_spec("gitlab"), {
            "label": "IH GitLab", "location": GITLAB_LOCATION, "secret": GITLAB_TOKEN, "enabled": True,
            "sync_interval_hours": 24, "sync_time": timezone.localtime(self.now).time(),
            "discovery_interval_hours": 24, "discovery_time": timezone.localtime(self.now).time(), "auto_map": False,
            "exclude_archived": False}, user=self.admin)
        fake = GitLabFake([{"url": f"{GITLAB_API}/user", "status": 401, "response": gitlab_load("error_unauthorized.json")}])
        with patch(SSRF_CHECK), patch.object(requests.Session, "request", autospec=True, side_effect=fake):
            op = connector_services.request_operation(gitlab, OperationType.DISCOVER, user=self.admin)
            op = connector_services.execute_operation(op.id)
        self.assertEqual((OperationStatus.FAILED, True), (op.status, op.summary.get("auth_refused")))
        later = op.end_time + timedelta(minutes=1)
        self.check(later)
        source = self.source(connector=gitlab)
        self.assertEqual(({(AnomalyKind.AUTH_FAILED, AnomalyStatus.OPEN)}, SourceStatus.AUTH_FAILED),
                         (self.unresolved(source), IngestionSource.objects.get(id=source.id).status))
        self.sync(gitlab, later + timedelta(minutes=5), 3, operation=OperationType.DISCOVER)
        self.check(later + timedelta(minutes=10))
        self.assertEqual(set(), self.unresolved(source))

    def test_scheduled_rule_stale_and_a_disabled_rule_leaves(self):
        rule = self.scheduled_rule()
        never = self.scheduled_rule("IH Never Ran")
        self.rule_run(rule, self.now - timedelta(days=5))
        self.scheduled_rule("IH Off", enabled=False)
        self.check()
        source = self.source(rule=rule)
        anomaly = source.anomalies.get()
        self.assertEqual(AnomalyKind.STALE, anomaly.kind)
        self.assertIn(anomaly.observed_value, (4, 5))
        self.assertEqual(SourceStatus.NEVER_RAN, self.source(rule=never).status)
        self.assertFalse(IngestionSource.objects.filter(rule__name="IH Off").exists())
        self.rule_run(rule, self.now - timedelta(minutes=5))
        self.check()
        anomaly.refresh_from_db()
        self.assertEqual(AnomalyStatus.RESOLVED, anomaly.status)
        Rule.objects.filter(id=rule.id).update(enabled=False)
        self.check()
        self.assertFalse(IngestionSource.objects.filter(rule=rule).exists())

    def test_status_is_the_worst_open_anomaly_then_acknowledged(self):
        self.assertEqual(SourceStatus.AUTH_FAILED, services.source_status(
            {AnomalyKind.VOLUME_DROP, AnomalyKind.AUTH_FAILED, AnomalyKind.STALE}, 0, self.now))
        self.assertEqual(SourceStatus.STALE, services.source_status({AnomalyKind.ZERO_RESULT, AnomalyKind.STALE}, 0,
                                                                    self.now))
        self.assertEqual(SourceStatus.ZERO_RESULT, services.source_status(
            {AnomalyKind.VOLUME_DROP, AnomalyKind.ZERO_RESULT}, 1, self.now))
        self.assertEqual(SourceStatus.ACKNOWLEDGED, services.source_status(set(), 1, None))
        self.assertEqual(SourceStatus.NEVER_RAN, services.source_status(set(), 0, None))
        self.assertEqual(SourceStatus.HEALTHY, services.source_status(set(), 0, self.now))

    def test_snooze_and_alert_on_zero_off_raise_nothing_new(self):
        self.daily_runs(self.asset_a, [10, 12, 11, 30])
        self.check()
        stream = self.stream()
        IngestionSource.objects.filter(id=stream.id).update(alert_on_zero_results=False)
        self.api_import(self.asset_a, self.now - timedelta(hours=1), 0)
        self.check()
        self.assertEqual(set(), self.unresolved(stream))
        IngestionSource.objects.filter(id=stream.id).update(alert_on_zero_results=True,
                                                             snooze_until=timezone.localdate(self.now))
        self.check()
        self.assertEqual(set(), self.unresolved(stream))
        self.check(self.now + timedelta(days=1))  # the snooze ended: the same zero result opens now
        self.assertEqual({(AnomalyKind.ZERO_RESULT, AnomalyStatus.OPEN)}, self.unresolved(stream))

    def test_each_anomaly_notifies_once_scoped_to_its_asset(self):
        self.daily_runs(self.asset_a, [10, 12, 11, 0])
        rule = self.scheduled_rule()
        self.rule_run(rule, self.now - timedelta(days=5))
        with patch(NOTIFY) as notify:
            counts = services.check_all(self.now)
            services.check_all(self.now + timedelta(minutes=5))
        self.assertEqual(2, counts["alerts"])
        by_title = {call.kwargs["title"]: call.kwargs for call in notify.call_args_list}
        self.assertEqual(2, notify.call_count)
        stream_alert = by_title[f"Ingestion health: Zero Result on {self.asset_a.name} / {SCAN}"]
        self.assertEqual((self.asset_a, "other"), (stream_alert["product"], stream_alert["event"]))
        rule_alert = by_title["Ingestion health: Stale on IH Nightly"]
        self.assertNotIn("product", rule_alert)  # no asset: superusers only
        self.assertEqual(reverse("pro_ingestion_anomalies", args=[self.source(rule=rule).id]), rule_alert["url"])
        self.assertFalse(IngestionAnomaly.objects.filter(notified_at__isnull=True).exists())

    def test_concurrent_checks_notify_an_anomaly_once(self):
        self.daily_runs(self.asset_a, [10, 12, 11, 0])
        calls = []

        def notify(**kwargs):
            # A second check (another worker) runs while the first is still sending its alert.
            calls.append(kwargs["title"])
            if len(calls) == 1:
                services.check_all(self.now)

        with patch(NOTIFY, side_effect=notify), CaptureQueriesContext(connection) as ctx:
            services.check_all(self.now)
        self.assertEqual(1, len(calls))
        claims = [q["sql"] for q in ctx.captured_queries if "FOR UPDATE" in q["sql"]]
        self.assertTrue(claims)
        self.assertTrue(all("SKIP LOCKED" in sql for sql in claims), claims)

    def test_failed_alert_is_released_and_retried(self):
        self.daily_runs(self.asset_a, [10, 12, 11, 0])
        with patch(NOTIFY, side_effect=RuntimeError("smtp down")):
            services.check_all(self.now)
        self.assertIsNone(IngestionAnomaly.objects.get().notified_at)
        later = self.now + timedelta(hours=1)
        with patch(NOTIFY) as notify:
            services.check_all(later)
        self.assertEqual((1, later), (notify.call_count, IngestionAnomaly.objects.get().notified_at))

    def test_an_archived_assets_streams_are_not_judged_until_it_is_restored(self):
        from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- test-only import

        self.daily_runs(self.asset_a, [10, 12, 11, 0])
        self.check()  # the stream source exists, with its zero-result anomaly
        IngestionAnomaly.objects.all().delete()
        record = archive.archive(self.admin, "product", [self.asset_a.id], "Retired asset")
        with patch(NOTIFY) as notify:
            services.check_all(self.now + timedelta(hours=1))
        notify.assert_not_called()
        self.assertEqual((0, True), (IngestionAnomaly.objects.count(),
                                     IngestionSource.objects.filter(product=self.asset_a).exists()))
        archive.unarchive(self.admin, record.id)
        with patch(NOTIFY) as notify:
            services.check_all(self.now + timedelta(hours=2))
        self.assertEqual((1, 1), (IngestionAnomaly.objects.count(), notify.call_count))

    def test_an_open_anomaly_of_an_archived_asset_is_not_alerted(self):
        from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- test-only import

        self.daily_runs(self.asset_a, [10, 12, 11, 0])
        with patch(NOTIFY, side_effect=RuntimeError("smtp down")):
            services.check_all(self.now)  # opened, and released unnotified
        record = archive.archive(self.admin, "product", [self.asset_a.id], "Retired asset")
        with patch(NOTIFY) as notify:
            self.assertEqual(0, services.send_anomaly_alerts(self.now + timedelta(hours=1)))
        notify.assert_not_called()
        anomaly = IngestionAnomaly.objects.get()
        self.assertEqual((AnomalyStatus.OPEN, None), (anomaly.status, anomaly.notified_at))
        archive.unarchive(self.admin, record.id)
        with patch(NOTIFY) as notify:
            self.assertEqual(1, services.send_anomaly_alerts(self.now + timedelta(hours=2)))

    def test_switched_off_checks_and_records_nothing(self):
        IngestionHealthSettings.objects.create(enabled=False)
        self.daily_runs(self.asset_a, [10, 12, 11, 0])
        self.connector()
        with patch(NOTIFY) as notify:
            self.assertEqual({"disabled": 1}, dict(services.check_all(self.now)))
        self.assertEqual((0, 0, 0), (IngestionSource.objects.count(), IngestionAnomaly.objects.count(),
                                     notify.call_count))
        self.assertIsNone(tasks.record_api_import(product_id=self.asset_a.id, scan_type=SCAN, reimport=False,
                                                  findings=3, imported_at=self.now.isoformat()))
        self.assertEqual(4, IngestionApiImport.objects.count())
        self.assertEqual({}, queries.connector_anomalies([1]))

    def test_tile_shows_an_open_anomaly_before_a_worse_acknowledged_one(self):
        connector = self.connector()
        self.check()  # creates the source
        source = self.source(connector=connector)
        source.anomalies.all().delete()
        auth = IngestionAnomaly.objects.create(source=source, kind=AnomalyKind.AUTH_FAILED, detected_at=self.now,
                                               status=AnomalyStatus.ACKNOWLEDGED, reason="rotating the token")
        zero = IngestionAnomaly.objects.create(source=source, kind=AnomalyKind.ZERO_RESULT, detected_at=self.now,
                                               observed_value=0, baseline_value=6)
        self.assertEqual(zero.id, queries.connector_anomalies([connector.id])[connector.id].id)
        tile = services.tile_anomalies([connector.id])[connector.id]
        self.assertEqual(("Returned 0 Findings Against a Baseline of 6", False),
                         (tile["headline"], tile["acknowledged"]))
        # With nothing open, the worst acknowledged one shows.
        IngestionAnomaly.objects.filter(id=zero.id).update(status=AnomalyStatus.ACKNOWLEDGED, reason="known")
        self.assertEqual(auth.id, queries.connector_anomalies([connector.id])[connector.id].id)
        tile = services.tile_anomalies([connector.id])[connector.id]
        self.assertEqual(("The Tool Refused the Credential", True), (tile["headline"], tile["acknowledged"]))

    def test_check_query_count_is_bounded(self):
        def build(index):
            self.daily_runs(Product.objects.create(name=f"IH Bulk {index}", prod_type=self.prod_type,
                                                   description="x"), [5, 5, 5, 5])
            connector = self.connector(label=f"IH Bulk {index}")
            for days in (3, 2, 1):
                self.sync(connector, self.now - timedelta(days=days, hours=-1), 5)
            self.rule_run(self.scheduled_rule(f"IH Bulk {index}"), self.now - timedelta(hours=1))

        def queries_now():
            self.check()  # creates the new sources
            with patch(NOTIFY), CaptureQueriesContext(connection) as ctx:
                services.check_all(self.now)
            return len(ctx.captured_queries)

        build(0)
        small = queries_now()
        for index in range(1, 6):
            build(index)
        self.assertEqual(small, queries_now())
        self.assertEqual((6, 6, 6), tuple(IngestionSource.objects.filter(kind=kind).count() for kind in SourceKind))

    def test_beat_entry_command_and_diagnostics_event(self):
        entry = settings.CELERY_BEAT_SCHEDULE["pro-ingestion-health-check-hourly"]
        self.assertEqual("dojo.pro.ingestion.tasks.check_ingestion_health", entry["task"])
        self.connector()
        out = io.StringIO()
        with patch(NOTIFY):
            call_command("check_ingestion_health", stdout=out)
        self.assertIn("1 connectors", out.getvalue())
        event = DiagnosticEvent.objects.get(operation=tasks.OPERATION)
        self.assertEqual(("scheduling", "success", 1), (event.source, event.status, event.detail["connector"]))
        with patch(NOTIFY):
            tasks.check_ingestion_health()
        self.assertEqual(2, DiagnosticEvent.objects.filter(operation=tasks.OPERATION).count())
        IngestionHealthSettings.objects.create(enabled=False)
        out = io.StringIO()
        call_command("check_ingestion_health", stdout=out)
        self.assertIn("switched off", out.getvalue())
        self.assertEqual(2, DiagnosticEvent.objects.filter(operation=tasks.OPERATION).count())


@versioned_fixtures
class IngestionImportHookTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.login_as_admin()

    def test_api_imports_are_recorded_and_other_imports_are_not(self):
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            imported = self.import_scan_with_params("scans/zap/0_zap_sample.xml", engagement=1)
        test = Test.objects.get(id=imported["test"])
        product_id = test.engagement.product_id
        findings = test.finding_set.count()
        self.assertGreater(findings, 0)
        self.assertEqual(1, dispatch.call_count)
        (task,), kwargs = dispatch.call_args
        self.assertEqual(tasks.record_api_import, task)
        self.assertEqual((product_id, "ZAP Scan", False, findings),
                         (kwargs["product_id"], kwargs["scan_type"], kwargs["reimport"], kwargs["findings"]))
        row_id = tasks.record_api_import(**kwargs)
        self.assertEqual((product_id, "ZAP Scan", findings), IngestionApiImport.objects.filter(id=row_id).values_list(
            "product_id", "scan_type", "findings").get())

        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.reimport_scan_with_params(test.id, "unittests/scans/zap/0_zap_sample.xml")
        (task,), kwargs = dispatch.call_args
        self.assertEqual((True, findings), (kwargs["reimport"], kwargs["findings"]))  # all untouched: still submitted

        # An import outside a request (a connector's Celery sync) and one from the UI are not API streams.
        for route in ("", "import_scan_results", "re_import_scan_results"):
            event = ImportEvent(test_id=test.id, product_id=product_id, test_import_id=None, reimport=False,
                                user_id=None, new_finding_ids=(1, 2), scan_type="ZAP Scan", route=route)
            with self.subTest(route=route), patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
                signals.on_import(event)
            self.assertEqual(0, dispatch.call_count)


class IngestionViewsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, IngestionWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_ingestion_world()
        now = timezone.now()
        for product in (cls.asset_a, cls.asset_b):
            for days, findings in ((4, 10), (3, 12), (2, 11), (1, 0)):
                cls.api_import(product, now - timedelta(days=days), findings)
        cls.cobalt = cls.make_connector(label="IH Cobalt")
        cls.rule = cls.scheduled_rule()
        with patch(NOTIFY):
            services.check_all(now)
        cls.source_a = IngestionSource.objects.get(product=cls.asset_a)
        cls.source_b = IngestionSource.objects.get(product=cls.asset_b)
        cls.anomaly_a = cls.source_a.anomalies.get()
        cls.anomaly_b = cls.source_b.anomalies.get()
        cls.connector_source = IngestionSource.objects.get(connector=cls.cobalt)
        cls.connector_anomaly = IngestionAnomaly.objects.create(source=cls.connector_source, kind=AnomalyKind.STALE,
                                                                detected_at=now, observed_value=4)
        services.refresh_statuses()

    def page(self, user, **params):
        self.client.force_login(user)
        return self.client.get(reverse("pro_ingestion_health"), params)

    def ids(self, response):
        return [row["source"].id for row in response.context["rows"]]

    def test_anomaly_messages_name_each_source_kinds_runs(self):
        now = timezone.now()
        rule_source = IngestionSource.objects.get(rule=self.rule)

        def message(source, kind, observed=3, baseline=11.0):
            anomaly = IngestionAnomaly(source=source, kind=kind, detected_at=now, observed_value=observed,
                                       baseline_value=baseline)
            return services.anomaly_message(anomaly)

        for kind in (AnomalyKind.ZERO_RESULT, AnomalyKind.VOLUME_DROP, AnomalyKind.STALE):
            stream, connector = message(self.source_a, kind), message(self.connector_source, kind)
            self.assertIn("import", stream)
            self.assertNotIn("sync", stream)
            self.assertIn("sync", connector)
            self.assertNotIn("import", connector)
        self.assertIn("per import", message(self.source_a, AnomalyKind.ZERO_RESULT))
        self.assertIn("per sync", message(self.connector_source, AnomalyKind.VOLUME_DROP))
        self.assertIn("missed 3 scheduled syncs", message(self.connector_source, AnomalyKind.STALE))
        rule = message(rule_source, AnomalyKind.STALE)
        self.assertIn("missed 3 scheduled runs", rule)
        self.assertNotIn("sync", rule)
        # The stream's anomalies page renders its imports wording.
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_ingestion_anomalies", args=[self.source_a.id]))
        self.assertContains(page, "median of 11 findings per import")
        self.assertNotContains(page, "per sync")

    def test_each_row_kind_needs_its_own_permission_and_hidden_assets_never_show(self):
        admin = self.page(self.admin, page_size=100)
        self.assertEqual({self.source_a.id, self.source_b.id, self.connector_source.id,
                          IngestionSource.objects.get(rule=self.rule).id}, set(self.ids(admin)))
        viewer = self.page(self.viewer, page_size=100)
        self.assertEqual({self.source_a.id, self.connector_source.id}, set(self.ids(viewer)))  # no rule view, no asset B
        content = viewer.content.decode()
        self.assertNotIn(self.asset_b.name, content)
        self.assertNotIn(f'data-source-id="{self.source_b.id}"', content)
        self.assertNotIn("IH Nightly", content)
        self.assertEqual(2, viewer.context["pager"]["total"])
        self.assertEqual([], self.ids(self.page(self.viewer, q="Asset B")))
        # A hidden or unknown source is the same 404 for every route, and nothing is written.
        for url in (reverse("pro_ingestion_anomalies", args=[self.source_b.id]),
                    reverse("pro_ingestion_anomalies", args=[999999]),
                    reverse("pro_ingestion_acknowledge", args=[self.source_b.id, self.anomaly_b.id])):
            with self.subTest(url=url):
                self.assertEqual(404, self.client.get(url).status_code)
        response = self.client.post(reverse("pro_ingestion_acknowledge", args=[self.source_b.id, self.anomaly_b.id]),
                                    {"reason": "not mine"})
        self.assertEqual(404, response.status_code)
        # Another source's anomaly id under a visible source is not found either.
        response = self.client.post(reverse("pro_ingestion_acknowledge", args=[self.source_a.id, self.anomaly_b.id]),
                                    {"reason": "not mine"})
        self.assertEqual(404, response.status_code)
        self.anomaly_b.refresh_from_db()
        self.assertEqual((AnomalyStatus.OPEN, ""), (self.anomaly_b.status, self.anomaly_b.reason))
        # Without the connector view permission the page and every route are refused.
        self.client.force_login(self.reader)
        assert_denied(self, self.client.get(reverse("pro_ingestion_health")))
        assert_denied(self, self.client.get(reverse("pro_ingestion_anomalies", args=[self.source_a.id])))

    def test_acknowledge_needs_edit_access_and_keeps_the_first_reason(self):
        url = reverse("pro_ingestion_acknowledge", args=[self.connector_source.id, self.connector_anomaly.id])
        self.client.force_login(self.viewer)  # sees the connector row, cannot edit connectors
        anomalies = self.client.get(reverse("pro_ingestion_anomalies", args=[self.connector_source.id]))
        self.assertContains(anomalies, "Stale")
        self.assertNotContains(anomalies, url)
        assert_denied(self, self.client.get(url))
        assert_denied(self, self.client.post(url, {"reason": "expected"}))
        self.connector_anomaly.refresh_from_db()
        self.assertEqual(AnomalyStatus.OPEN, self.connector_anomaly.status)
        # The viewer can edit asset A (legacy authorized_users): its stream's anomaly is theirs to acknowledge.
        url_a = reverse("pro_ingestion_acknowledge", args=[self.source_a.id, self.anomaly_a.id])
        self.assertContains(self.client.post(url_a, {"reason": ""}), "Enter a reason.")
        response = self.client.post(url_a, {"reason": "Pipeline paused for the migration"}, HTTP_HX_REQUEST="true")
        self.assertContains(response, "Anomaly acknowledged.")
        self.anomaly_a.refresh_from_db()
        self.source_a.refresh_from_db()
        self.assertEqual((AnomalyStatus.ACKNOWLEDGED, "Pipeline paused for the migration", self.viewer.id),
                         (self.anomaly_a.status, self.anomaly_a.reason, self.anomaly_a.acknowledged_by_id))
        self.assertEqual((SourceStatus.ACKNOWLEDGED, 0, 1), (self.source_a.status, self.source_a.open_anomalies,
                                                            self.source_a.acknowledged_anomalies))
        # A second acknowledgement (a form left open) saves nothing: the first reason is kept.
        self.client.force_login(self.staff)
        response = self.client.post(url_a, {"reason": "Second reason"}, HTTP_HX_REQUEST="true")
        self.assertContains(response, "already acknowledged or resolved")
        self.anomaly_a.refresh_from_db()
        self.assertEqual(("Pipeline paused for the migration", self.viewer.id),
                         (self.anomaly_a.reason, self.anomaly_a.acknowledged_by_id))
        # Writes are POST with CSRF only.
        csrf_client = self.client_class(enforce_csrf_checks=True)
        csrf_client.force_login(self.staff)
        self.assertEqual(403, csrf_client.post(url, {"reason": "x"}).status_code)

    def test_thresholds_and_settings_are_for_superusers(self):
        thresholds = reverse("pro_ingestion_thresholds", args=[self.source_a.id])
        settings_url = reverse("pro_ingestion_settings")
        for user in (self.staff, self.viewer):
            self.client.force_login(user)
            assert_denied(self, self.client.get(thresholds))
            assert_denied(self, self.client.post(thresholds, {"volume_drop_percent": 10, "stale_after_missed_runs": 5}))
            assert_denied(self, self.client.post(settings_url, {}))
            self.assertNotContains(self.page(user), thresholds)
        self.assertTrue(IngestionHealthSettings.load().enabled)
        self.client.force_login(self.admin)
        response = self.client.post(thresholds, {"volume_drop_percent": 100, "stale_after_missed_runs": 1},
                                    HTTP_HX_REQUEST="true")
        self.assertContains(response, "Form Validation Failed")
        response = self.client.post(thresholds, {"volume_drop_percent": 25, "stale_after_missed_runs": 6,
                                                 "snooze_until": "2030-01-01", "alert_on_zero_results": ""},
                                    HTTP_HX_REQUEST="true")
        self.assertEqual((204, reverse("pro_ingestion_health")), (response.status_code, response["HX-Redirect"]))
        self.source_a.refresh_from_db()
        self.assertEqual((25, 6, "2030-01-01", False), (self.source_a.volume_drop_percent,
                                                        self.source_a.stale_after_missed_runs,
                                                        self.source_a.snooze_until.isoformat(),
                                                        self.source_a.alert_on_zero_results))
        rule_form = self.client.get(reverse("pro_ingestion_thresholds",
                                            args=[IngestionSource.objects.get(rule=self.rule).id]))
        self.assertNotContains(rule_form, "volume_drop_percent")
        self.assertContains(rule_form, "stale_after_missed_runs")
        self.assertEqual(302, self.client.post(settings_url, {}).status_code)
        self.assertFalse(IngestionHealthSettings.load().enabled)
        self.assertContains(self.page(self.viewer), "Ingestion Health is switched off")

    def test_filters_and_default_sort(self):
        rows = self.ids(self.page(self.admin, page_size=100))
        self.assertEqual(4, len(rows))
        self.assertEqual(0, IngestionSource.objects.get(id=rows[-1]).open_anomalies)  # most open anomalies first
        self.assertEqual([self.connector_source.id], self.ids(self.page(self.admin, kind=SourceKind.CONNECTOR)))
        self.assertEqual({self.source_a.id, self.source_b.id},
                         set(self.ids(self.page(self.admin, status=SourceStatus.ZERO_RESULT))))
        self.assertEqual([self.source_a.id], self.ids(self.page(self.admin, q="Asset A")))
        self.assertEqual([IngestionSource.objects.get(rule=self.rule).id],
                         self.ids(self.page(self.admin, o="status", status=SourceStatus.NEVER_RAN)))
        names = [row["source"].display_name for row in self.page(self.admin, o="source").context["rows"]]
        self.assertEqual(sorted(names), names)

    def test_page_query_count_is_bounded(self):
        def count():
            self.client.force_login(self.viewer)
            self.client.get(reverse("pro_ingestion_health"))
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse("pro_ingestion_health")).status_code)
            return len(ctx.captured_queries)

        before = count()
        now = timezone.now()
        for index in range(15):
            product = Product.objects.create(name=f"IH Page {index}", prod_type=self.prod_type, description="x")
            product.authorized_users.add(self.viewer)
            self.api_import(product, now - timedelta(days=1), 3)
            self.make_connector(label=f"IH Page {index}")
        with patch(NOTIFY):
            services.check_all(now)
        self.assertGreater(queries.visible_sources(self.viewer).count(), 30)
        self.assertEqual(before, count())

    def test_get_has_no_writes(self):
        urls = [reverse("pro_ingestion_health"), reverse("pro_ingestion_anomalies", args=[self.source_a.id]),
                reverse("pro_ingestion_acknowledge", args=[self.source_a.id, self.anomaly_a.id])]
        for user, extra in ((self.admin, [reverse("pro_ingestion_thresholds", args=[self.source_a.id]),
                                          reverse("pro_ingestion_settings")]),
                            (self.viewer, [])):
            self.client.force_login(user)
            with CaptureQueriesContext(connection) as ctx:
                for url in urls + extra:
                    self.assertEqual(200, self.client.get(url, HTTP_HX_REQUEST="true").status_code, url)
                    self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [q["sql"] for q in ctx.captured_queries if WRITE.search(q["sql"])]
            self.assertEqual([], writes, user.username)

    def test_nav_item_upstream_link_and_tile_message(self):
        def operations(user):
            nav = shell_services.build_nav(user=user)
            for section in nav["sections"]:
                for node in shell_services._walk(section["items"]):
                    if node["key"] == "operations":
                        return [(child["key"], child["href"]) for child in node["children"]]
            return []

        href = reverse("pro_ingestion_health")
        keys = [key for key, _href in operations(self.admin)]
        self.assertEqual(keys.index("operations.scan_cadence") + 1, keys.index("operations.ingestion_health"))
        self.assertIn(("operations.ingestion_health", href), operations(self.staff))
        self.assertNotIn("operations.ingestion_health", [key for key, _href in operations(self.reader)])
        self.client.force_login(self.admin)
        upstream = self.client.get(reverse("pro_connectors_upstream"))
        self.assertContains(upstream, f'href="{href}"')
        self.assertContains(upstream, "Missed 4 Scheduled Syncs")
        IngestionHealthSettings.objects.create(enabled=False)  # switched off: the tile shows its usual chips
        self.assertNotContains(self.client.get(reverse("pro_connectors_upstream")), "Missed 4 Scheduled Syncs")
