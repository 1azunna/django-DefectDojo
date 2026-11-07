"""Posture ledger: daily snapshot, reconstruction, and the deltas / sparklines / as-of replay it enables."""
from datetime import timedelta
from io import StringIO
from unittest.mock import patch

from django.core.cache import cache
from django.core.management import call_command
from django.utils import timezone

from dojo.pro.command_center import formula, ledger, services
from dojo.pro.command_center.models import PostureLedgerDay
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_command_center_scene import CommandCenterWorld


@patch("dojo.pro.command_center.ledger._scoring_available", new=lambda: False)
@patch("dojo.pro.command_center.services._scoring_available", new=lambda: False)
class PostureLedgerTest(CommandCenterWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_cc_world()

    def setUp(self):
        cache.clear()

    def test_snapshot_writes_one_live_row_per_asset_and_is_idempotent(self):
        self.assertEqual(ledger.snapshot(), 2)
        self.assertEqual(ledger.snapshot(), 2)
        rows = PostureLedgerDay.objects.filter(date=self.today)
        self.assertEqual(rows.count(), 2)
        self.assertFalse(rows.filter(reconstructed=True).exists())
        row_a = rows.get(product=self.asset_a)
        self.assertEqual(row_a.inputs["open_by_severity"]["Critical"], 1)
        self.assertEqual(row_a.inputs["kev_open"], 1)
        self.assertEqual(row_a.inputs["products_total"], 1)
        self.assertEqual(row_a.score, formula.score_of(row_a.inputs))
        merged = formula.merge_inputs(rows.values_list("inputs", flat=True))
        live = services.build_scene(self.admin, use_cache=False)["score"]
        self.assertEqual(formula.score_of(merged), live["value"])

    def test_reconstruct_flags_rows_and_keeps_live_rows(self):
        yesterday = self.today - timedelta(days=1)
        PostureLedgerDay.objects.create(date=yesterday, product=self.asset_a, inputs={"products_total": 1}, score=1)
        result = ledger.reconstruct(10)
        self.assertEqual(result["kept_live"], 1)
        self.assertEqual(PostureLedgerDay.objects.get(date=yesterday, product=self.asset_a).score, 1)  # untouched
        rebuilt = PostureLedgerDay.objects.filter(reconstructed=True)
        self.assertTrue(rebuilt.exists())
        self.assertFalse(rebuilt.filter(date__gte=self.today).exists())
        # Asset B's Critical was discovered yesterday and is past its SLA since three days ago.
        b_yesterday = rebuilt.get(date=yesterday, product=self.asset_b).inputs
        self.assertEqual(b_yesterday["open_by_severity"]["Critical"], 1)
        self.assertEqual(b_yesterday["sla_breached_total"], 1)
        b_before = rebuilt.filter(date=self.today - timedelta(days=2), product=self.asset_b).first()
        if b_before is not None:  # the asset existed (its test was created today, so it may not)
            self.assertEqual(b_before.inputs["open_by_severity"]["Critical"], 0)
        # Asset A's Medium was open from five days ago until it was mitigated yesterday.
        a_three = rebuilt.get(date=self.today - timedelta(days=3), product=self.asset_a).inputs
        self.assertEqual(a_three["open_by_severity"]["Medium"], 1)
        self.assertEqual(a_three["kev_open"], 1)
        # The duplicate and the false positive (closed today) are never counted as duplicates.
        self.assertEqual(a_three["open_by_severity"]["Info"], 0)
        # Re-running replaces reconstructed rows instead of duplicating them.
        count = rebuilt.count()
        ledger.reconstruct(10)
        self.assertEqual(PostureLedgerDay.objects.filter(reconstructed=True).count(), count)

    def test_backfill_command(self):
        out = StringIO()
        call_command("backfill_posture_ledger", "--days", "5", "--snapshot", stdout=out)
        self.assertIn("Reconstructed", out.getvalue())
        self.assertIn("Snapshot: 2 live rows", out.getvalue())
        self.assertTrue(PostureLedgerDay.objects.filter(date=self.today, reconstructed=False).exists())

    def test_replay_and_deltas_from_the_ledger(self):
        ledger.reconstruct(40)
        past = self.today - timedelta(days=3)
        scene = services.build_scene(self.admin, as_of=past, use_cache=False)
        self.assertEqual(scene["availability"], "ledger")
        self.assertFalse(scene["live"])
        self.assertTrue(scene["score"]["reconstructed"])
        self.assertEqual(scene["score"]["availability"], "ledger")
        rows = PostureLedgerDay.objects.filter(date=past)
        self.assertEqual(scene["score"]["value"], formula.score_of(formula.merge_inputs(r.inputs for r in rows)))
        self.assertEqual(scene["strip"]["active"]["availability"], "ledger")
        self.assertEqual(scene["brief"], [])
        live = services.build_scene(self.admin, use_cache=False)
        spark = live["strip"]["active"]["sparkline"]
        self.assertEqual(len(spark), services.SPARK_DAYS)
        self.assertEqual(spark[-1], live["strip"]["active"]["value"])
        self.assertIsNotNone(spark[-2])

    def test_reader_replay_only_sums_their_assets(self):
        ledger.reconstruct(5)
        past = self.today - timedelta(days=1)
        scene = services.build_scene(self.reader, as_of=past, use_cache=False)
        self.assertEqual(scene["score"]["inputs"]["products_total"], 1)
        self.assertEqual(scene["strip"]["active"]["value"],
                         sum(PostureLedgerDay.objects.get(date=past, product=self.asset_a).inputs["open_by_severity"].values()))

    def test_snapshot_task_records_a_diagnostic_event(self):
        from dojo.pro.command_center.tasks import snapshot_posture_ledger  # noqa: PLC0415 -- Celery app import
        from dojo.pro.diagnostics.models import DiagnosticEvent  # noqa: PLC0415

        self.assertEqual(snapshot_posture_ledger(), 2)
        self.assertEqual(PostureLedgerDay.objects.filter(date=self.today, reconstructed=False).count(), 2)
        event = DiagnosticEvent.objects.filter(operation="posture snapshot").latest("id")
        self.assertEqual(event.status, "success")
        self.assertIn("2 asset rows", event.summary)

    def test_today_is_never_reconstructed(self):
        ledger.reconstruct(3, until=timezone.localdate() - timedelta(days=1))
        self.assertFalse(PostureLedgerDay.objects.filter(date=self.today).exists())
