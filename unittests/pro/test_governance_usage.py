"""Governance: usage metering (hook, task, backfill), the summary contract, scoping and the Usage Log page."""
import importlib
from datetime import date, datetime, timedelta
from unittest.mock import patch

from django.apps import apps
from django.db import connection
from django.http import QueryDict
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Test_Import, Test_Import_Finding_Action
from dojo.pro.governance import services, signals
from dojo.pro.governance.models import UsageRecord
from dojo.pro.hooks import ImportEvent
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

SUMMARY_KEYS = {"last_7_days_count", "bucket", "date_after", "date_before", "dimension", "series_keys", "buckets"}
RECORD_KEYS = {"id", "event_type", "event_subtype", "timestamp", "user_id", "product_id", "count", "count_created",
               "count_closed", "count_reactivated", "count_untouched", "duration_ms", "metadata", "error_message"}


def record(test, *, when, reimport=False, created=0, closed=0, reactivated=0, untouched=0, user=None, duration=None):
    return UsageRecord.objects.create(
        event_type="reimport" if reimport else "import", event_subtype=test.scan_type, timestamp=when, user=user,
        product=test.engagement.product, test=test, count=created + closed + reactivated + untouched,
        count_created=created, count_closed=closed, count_reactivated=reactivated, count_untouched=untouched,
        duration_ms=duration, metadata={"test_id": test.id})


class UsageServiceTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        UsageRecord.objects.all().delete()

    def test_record_import_usage_is_idempotent_per_test_import(self):
        test_import = Test_Import.objects.create(test=self.test_a, type="reimport", import_settings={})
        kwargs = {"test_id": self.test_a.id, "product_id": self.asset_a.id, "test_import_id": test_import.id,
                  "reimport": True, "user_id": self.admin.id, "timestamp": timezone.now().isoformat(),
                  "duration_ms": 1234, "counts": {"created": 1, "closed": 2, "reactivated": 3, "untouched": 4}}
        first = services.record_import_usage(**kwargs)
        second = services.record_import_usage(**kwargs)
        self.assertEqual(first, second)
        usage = UsageRecord.objects.get()
        self.assertEqual(("reimport", "Pro Unit Scan", 10, 1, 2, 3, 4, 1234, self.admin.id, self.asset_a.id),
                         (usage.event_type, usage.event_subtype, usage.count, usage.count_created, usage.count_closed,
                          usage.count_reactivated, usage.count_untouched, usage.duration_ms, usage.user_id, usage.product_id))
        self.assertEqual(test_import.id, usage.metadata["test_import_id"])

    def test_import_hook_only_dispatches(self):
        event = ImportEvent(test_id=self.test_a.id, product_id=self.asset_a.id, test_import_id=None, reimport=False,
                            user_id=self.admin.id, new_finding_ids=(1, 2), untouched_finding_ids=(3,),
                            started_at=timezone.now() - timedelta(seconds=2))
        with patch("dojo.pro.governance.signals.dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            signals.on_import(event)
        self.assertEqual(0, UsageRecord.objects.count())
        kwargs = dispatch.call_args.kwargs
        self.assertEqual({"created": 2, "closed": 0, "reactivated": 0, "untouched": 1}, kwargs["counts"])
        self.assertGreaterEqual(kwargs["duration_ms"], 2000)

    def test_backfill_migration_reads_upstream_import_history(self):
        test_import = Test_Import.objects.create(test=self.test_b, type="import", import_settings={})
        finding = self.make_finding(self.test_b)
        Test_Import_Finding_Action.objects.create(test_import=test_import, finding=finding, action="N")
        backfill = importlib.import_module("dojo.pro.governance.migrations.0002_backfill_usage").backfill
        backfill(apps, None)
        usage = UsageRecord.objects.get(test_import=test_import)
        self.assertEqual(("import", 1, 1, None, True, self.asset_b.id),
                         (usage.event_type, usage.count, usage.count_created, usage.duration_ms,
                          usage.metadata["backfilled"], usage.product_id))
        backfill(apps, None)
        self.assertEqual(1, UsageRecord.objects.filter(test_import=test_import).count())

    def test_summary_contract_and_action_sums(self):
        today = timezone.localdate()
        now = timezone.now()
        record(self.test_a, when=now, created=3, closed=1)
        record(self.test_b, when=now, reimport=True, untouched=5, reactivated=2)
        record(self.test_a, when=now - timedelta(days=400), created=99)
        filters = services.parse_usage_filters(QueryDict(f"bucket=day&date_after={today}&date_before={today}"))
        summary = services.usage_summary(UsageRecord.objects.all(), filters, now=now)
        self.assertEqual(SUMMARY_KEYS, set(summary))
        self.assertEqual(["created", "closed", "reactivated", "untouched"], summary["series_keys"])
        self.assertEqual([{"bucket_start": today.isoformat(),
                           "series": {"created": 3, "closed": 1, "reactivated": 2, "untouched": 5}}], summary["buckets"])
        self.assertEqual(2, summary["last_7_days_count"])

    def test_summary_event_type_and_count_dimensions_fill_empty_buckets(self):
        now = timezone.now()
        record(self.test_a, when=now, created=3)
        record(self.test_a, when=now, created=4)
        record(self.test_b, when=now, reimport=True, untouched=5)
        after = timezone.localdate() - timedelta(weeks=3)
        by_type = services.usage_summary(UsageRecord.objects.all(), services.parse_usage_filters(
            QueryDict(f"dimension=event_type&date_after={after}")), now=now)
        self.assertEqual(["import", "reimport"], by_type["series_keys"])
        self.assertEqual(4, len(by_type["buckets"]))
        self.assertEqual({"import": 0, "reimport": 0}, by_type["buckets"][0]["series"])
        self.assertEqual({"import": 7, "reimport": 5}, by_type["buckets"][-1]["series"])
        by_count = services.usage_summary(UsageRecord.objects.all(), services.parse_usage_filters(
            QueryDict(f"dimension=event_count&date_after={after}&event_type=import")), now=now)
        self.assertEqual(["import"], by_count["series_keys"])
        self.assertEqual({"import": 2}, by_count["buckets"][-1]["series"])

    def test_bucket_dates(self):
        filters = services.UsageFilters(bucket="month", date_after=date(2026, 1, 31), date_before=date(2026, 4, 2),
                                        dimension="action", event_types=())
        self.assertEqual([date(2026, 1, 1), date(2026, 2, 1), date(2026, 3, 1), date(2026, 4, 1)],
                         services._bucket_dates(filters))
        filters.bucket = "week"
        self.assertEqual(date(2026, 1, 26), services._bucket_dates(filters)[0])

    def test_scoping(self):
        record(self.test_a, when=timezone.now(), created=1)
        record(self.test_b, when=timezone.now(), created=1)
        self.assertEqual(2, services.authorized_usage_records(self.admin).count())
        self.assertEqual({self.asset_a.id}, set(services.authorized_usage_records(self.reader).values_list("product_id", flat=True)))
        self.assertEqual(0, services.authorized_usage_records(self.outsider).count())


class UsageViewTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        UsageRecord.objects.all().delete()
        cls.usage = record(cls.test_a, when=timezone.now(), created=7, user=cls.admin, duration=812)
        cls.old = record(cls.test_b, when=timezone.make_aware(datetime(2020, 1, 1)), created=1)

    def test_page_renders_with_data(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_usage_log"))
        self.assertEqual(200, response.status_code)
        content = response.content.decode()
        for text in ("Usage Activity", "Pro Unit Scan", "Pro Asset A", "812", 'id="pro-usage-summary"', "By Event Type"):
            self.assertIn(text, content)
        self.assertNotIn("Pro Asset B", content)  # outside the default 6-week window
        self.assertEqual(1, response.context["total"])

    def test_gating(self):
        self.client.force_login(self.staff)
        self.assertEqual(200, self.client.get(reverse("pro_usage_log")).status_code)
        for user in (self.reader, self.outsider):
            self.client.force_login(user)
            for name in ("pro_usage_log", "pro_usage_log_summary", "pro_usage_log_records"):
                assert_denied(self, self.client.get(reverse(name)))

    def test_json_contracts(self):
        self.client.force_login(self.admin)
        summary = self.client.get(reverse("pro_usage_log_summary"), {"bucket": "week"}).json()
        self.assertEqual(SUMMARY_KEYS, set(summary))
        payload = self.client.get(reverse("pro_usage_log_records"), {"date_after": "2019-01-01", "limit": 1}).json()
        self.assertEqual(2, payload["count"])
        self.assertEqual(RECORD_KEYS, set(payload["results"][0]))
        self.assertEqual(self.usage.id, payload["results"][0]["id"])

    def test_get_writes_nothing_but_the_session(self):
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            self.client.get(reverse("pro_usage_log"), {"page_size": 100})
        writes = [q["sql"] for q in ctx.captured_queries
                  if q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE")) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertLess(len(ctx.captured_queries), 40)
