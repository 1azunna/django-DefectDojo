"""Dedupe Pools (pro_workflow): the FINDING_DEDUPE_* hooks, OSS parity without pools, pool semantics, the pages."""
import re
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth.models import Permission
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import connection, transaction
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.finding.deduplication import (
    dedupe_batch_of_findings,
    do_dedupe_finding_task_internal,
    do_false_positive_history_batch,
    get_finding_models_for_deduplication,
)
from dojo.models import Engagement, Finding, FindingEvent, Product, Test, Test_Type
from dojo.pro.shell import services as shell_services
from dojo.pro.workflow import dedupe, pools
from dojo.pro.workflow.models import DedupePool, DedupePoolMembership, MatchingKind, OriginalsPolicy
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_prioritization_fixtures import ProWorldMixin
from unittests.pro.test_shell_nav import _all_nodes

WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
SAME = MatchingKind.SAME_TOOL
HASH = "h" * 64
NO_HOOKS = {"FINDING_DEDUPE_BATCH_METHOD": None, "FINDING_DEDUPE_METHOD": None,
            "FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD": None}
# Not set in settings.dist.py (owner decision pending): the tests that cover it turn it on.
FP_SCOPE = {"FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD": "dojo.pro.workflow.dedupe.fp_history_scope"}
ALGORITHMS = ("hash_code", "unique_id_from_tool", "unique_id_from_tool_or_hash_code", "legacy")


class _RollbackError(Exception):
    pass


def algorithm(name):
    return override_settings(DEDUPLICATION_ALGORITHM_PER_PARSER={
        **settings.DEDUPLICATION_ALGORITHM_PER_PARSER, "Pro Unit Scan": name, "Pro Other Scan": name})


class DedupePoolWorld(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.other_type, _ = Test_Type.objects.get_or_create(name="Pro Other Scan")
        cls.asset_c = Product.objects.create(name="Pro Asset C", prod_type=cls.prod_type, description="c")
        cls.test_c = cls.make_test(cls.asset_c)

    def setUp(self):
        super().setUp()
        self.system_settings(enable_deduplication=True)
        self.system_settings(enable_product_grade=False)
        dedupe.store_state(dedupe.EMPTY_STATE)
        self.addCleanup(dedupe.store_state, dedupe.EMPTY_STATE)
        self.addCleanup(dedupe._failures.clear)
        # A run queued in a test never runs (in-memory broker), so release the pools it would hold.
        self.addCleanup(lambda: cache.delete_many([pools.run_lock_key(pk) for pk in
                                                   DedupePool.objects.values_list("pk", flat=True)]))

    # ----------------------------------------------------------------------------------------------
    # helpers
    # ----------------------------------------------------------------------------------------------

    def finding(self, test, title="Shared", *, hash_code=HASH, uid=None, **fields):
        # Static, with a path and line, so the legacy algorithm compares them too.
        fields = {"static_finding": True, "dynamic_finding": False, "file_path": "src/app.py", "line": 10, **fields}
        finding = self.make_finding(test, "High", title=title, **fields)
        Finding.objects.filter(pk=finding.pk).update(hash_code=hash_code, unique_id_from_tool=uid)
        return Finding.objects.get(pk=finding.pk)

    def pool(self, *assets, name="Pool", **fields):
        pool = DedupePool.objects.create(name=name, **fields)
        for asset in assets:
            DedupePoolMembership.objects.create(pool=pool, product=asset, kind=SAME)
        dedupe.publish_state()
        return pool

    def new_test(self, product, test_type=None, **engagement_fields):
        engagement = Engagement.objects.create(name=f"Eng {product.name} x", product=product, target_start=timezone.now(),
                                               target_end=timezone.now(), **engagement_fields)
        test_type = test_type or self.test_type
        return Test.objects.create(engagement=engagement, test_type=test_type, scan_type=test_type.name,
                                   target_start=timezone.now(), target_end=timezone.now())

    def dedupe(self, *findings):
        loaded = get_finding_models_for_deduplication([f.id for f in findings])
        dedupe_batch_of_findings(loaded)

    def original_of(self, finding):
        return Finding.objects.values_list("duplicate_finding_id", flat=True).get(pk=finding.pk)

    def client_for(self, user):
        client = Client()
        client.force_login(user)
        return client


class DedupeHookTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, DedupePoolWorld):
    def _end_state(self, run, ids, hooks):
        """Run ``run`` once under ``hooks`` in a savepoint that is rolled back; the end state and the query count."""
        captured = {}
        try:
            with transaction.atomic(), override_settings(**hooks):
                with CaptureQueriesContext(connection) as queries:
                    run()
                captured["state"] = sorted(Finding.objects.filter(id__in=ids).values_list(
                    "id", "duplicate", "duplicate_finding_id", "active", "verified", "false_p"))
                captured["queries"] = len(queries)
                raise _RollbackError
        except _RollbackError:
            pass
        return captured

    def test_unpooled_matches_oss(self):
        # A pool elsewhere (B and C) must not change anything for asset A.
        self.pool(self.asset_b, self.asset_c, name="Elsewhere")
        older = self.finding(self.test_a, "Shared", uid="u1")
        newer = self.finding(self.new_test(self.asset_a), "Shared", uid="u1")
        other = self.finding(self.test_b, "Shared", uid="u1")
        ids = [older.id, newer.id, other.id]
        dedupe._memo.update(state=dedupe.state(), at=float("inf"))  # the cached state, as a warm process has it
        self.addCleanup(dedupe._memo.update, state=None, at=0.0)
        for name in ALGORITHMS:
            with self.subTest(algorithm=name), algorithm(name):
                def batch():
                    dedupe_batch_of_findings(get_finding_models_for_deduplication([newer.id]))

                def single():
                    do_dedupe_finding_task_internal(get_finding_models_for_deduplication([newer.id])[0])

                for run in (batch, single):
                    oss, pro = self._end_state(run, ids, NO_HOOKS), self._end_state(run, ids, {})
                    self.assertEqual(oss, pro)
                    self.assertIn((newer.id, True, older.id, False, False, False), pro["state"])
        # False-positive history (it runs when deduplication is off) also behaves exactly as OSS.
        self.system_settings(enable_deduplication=False)
        Finding.objects.filter(pk=older.pk).update(false_p=True, active=False)
        with algorithm("hash_code"):
            def history():
                do_false_positive_history_batch(get_finding_models_for_deduplication([newer.id]))

            oss, pro = self._end_state(history, ids, NO_HOOKS), self._end_state(history, ids, FP_SCOPE)
            self.assertEqual(oss, pro)
            self.assertIn((newer.id, False, None, False, False, True), pro["state"])
            self.assertIn((other.id, False, None, True, True, False), pro["state"])

    def test_no_pool_hook_costs_no_query(self):
        dedupe.publish_state()
        dedupe._memo.update(state=None, at=0.0)
        with self.assertNumQueries(0):
            self.assertIsNone(dedupe.pool_scope(self.test_a))
        dedupe.store_state(dedupe.EMPTY_STATE)
        dedupe._memo.update(state=None, at=0.0)
        with self.assertNumQueries(0):  # a process whose memo expired reads the published state from the cache
            self.assertIsNone(dedupe.pool_scope(self.test_a))

    def test_pool_widens_same_tool_scope(self):
        self.pool(self.asset_a, self.asset_b)
        original = self.finding(self.test_a)
        refound = self.finding(self.test_b)
        unpooled = self.finding(self.test_c)
        with algorithm("hash_code"):
            self.dedupe(refound)
            self.dedupe(unpooled)
        self.assertEqual(original.id, self.original_of(refound))
        self.assertIsNone(self.original_of(unpooled))
        self.assertFalse(Finding.objects.get(pk=refound.pk).active)
        self.assertIn(self.test_type.id, Finding.objects.get(pk=original.pk).found_by.values_list("id", flat=True))

    def test_never_matches_another_tool_or_an_asset_outside_the_pool(self):
        self.pool(self.asset_a, self.asset_b)
        self.finding(self.test_c)  # older, same tool, but its asset is not in the pool
        original = self.finding(self.test_a)
        other_tool = self.finding(self.new_test(self.asset_b, self.other_type))
        for name in ALGORITHMS:
            with self.subTest(algorithm=name), algorithm(name):
                self.dedupe(other_tool)
                self.assertIsNone(self.original_of(other_tool))
        refound = self.finding(self.test_b)
        with algorithm("hash_code"):
            self.dedupe(refound)
        self.assertEqual(original.id, self.original_of(refound))

    def test_engagement_dedupe_not_widened(self):
        self.pool(self.asset_a, self.asset_b)
        self.finding(self.test_a)
        isolated_test = self.new_test(self.asset_b, deduplication_on_engagement=True)
        isolated = self.finding(isolated_test)
        self.assertIsNone(dedupe.pool_scope(isolated_test))
        # A candidate in an engagement that deduplicates on engagement is never pooled either.
        hidden_test = self.new_test(self.asset_a, deduplication_on_engagement=True)
        self.finding(hidden_test)
        refound = self.finding(self.test_b)
        candidates = dedupe.candidates(self.test_b, dedupe.pool_scope(self.test_b))
        self.assertFalse(candidates.filter(test=hidden_test).exists())
        with algorithm("hash_code"):
            self.dedupe(isolated)
            self.dedupe(refound)
        self.assertIsNone(self.original_of(isolated))
        self.assertNotEqual(self.original_of(refound), Finding.objects.get(test=hidden_test).id)

    def test_designated_placement(self):
        pool = self.pool(self.asset_a, self.asset_b, self.asset_c)
        oldest = self.finding(self.test_a)
        on_designated = self.finding(self.test_b)
        first, second = self.finding(self.test_c), self.finding(self.new_test(self.asset_c))
        with algorithm("hash_code"):
            self.dedupe(first)
            self.assertEqual(oldest.id, self.original_of(first))  # Oldest Finding Wins
            pools.set_placement(pool, OriginalsPolicy.DESIGNATED_THEN_OLDEST, self.asset_b.id)
            dedupe.publish_state()
            self.dedupe(second)
        self.assertEqual(on_designated.id, self.original_of(second))
        # The age check still applies: a finding on the designated asset newer than the new finding is not its original.
        late = self.finding(self.new_test(self.asset_c))
        newest_designated = self.finding(self.test_b)
        Finding.objects.filter(pk=on_designated.pk).update(duplicate=True, active=False)
        with algorithm("hash_code"):
            self.dedupe(late)
        self.assertNotEqual(newest_designated.id, self.original_of(late))
        self.assertEqual(oldest.id, self.original_of(late))

    def test_archived_findings_are_not_pool_originals(self):
        self.pool(self.asset_a, self.asset_b)
        archived = self.finding(self.test_a)
        Finding.objects.filter(pk=archived.pk).update(archived_at=timezone.now())
        refound = self.finding(self.test_b)
        same_asset = self.finding(self.new_test(self.asset_a))
        archived_test = self.new_test(self.asset_b)
        Test.objects.filter(pk=archived_test.pk).update(archived_at=timezone.now())
        under_archive = self.finding(Test.objects.get(pk=archived_test.pk))
        with algorithm("hash_code"):
            self.dedupe(refound)
            self.dedupe(same_asset)
        self.assertIsNone(self.original_of(refound))
        self.assertEqual(archived.id, self.original_of(same_asset))  # within its own asset, OSS as before
        self.assertIsNone(dedupe.pool_scope(under_archive.test))

    def test_fp_history_widened_in_pool(self):
        self.system_settings(enable_deduplication=False)
        self.system_settings(false_positive_history=True)
        self.pool(self.asset_a, self.asset_b, self.asset_c)
        outside_asset = Product.objects.create(name="Pro Asset D", prod_type=self.prod_type, description="d")
        marked = self.finding(self.test_a, false_p=True, active=False)
        pooled, outside = self.finding(self.test_b), self.finding(self.make_test(outside_asset))
        other_tool = self.finding(self.new_test(self.asset_c, self.other_type))
        with algorithm("hash_code"):
            # As shipped the scope provider is not set, so false-positive history stays OSS's (the asset only).
            self.assertIsNone(getattr(settings, "FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD", None))
            do_false_positive_history_batch(get_finding_models_for_deduplication([pooled.id]))
            self.assertFalse(Finding.objects.get(pk=pooled.pk).false_p)
            with override_settings(**FP_SCOPE):
                for finding in (pooled, outside, other_tool):
                    do_false_positive_history_batch(get_finding_models_for_deduplication([finding.id]))
        self.assertTrue(Finding.objects.get(pk=marked.pk).false_p)
        self.assertTrue(Finding.objects.get(pk=pooled.pk).false_p)
        self.assertFalse(Finding.objects.get(pk=outside.pk).false_p)
        self.assertFalse(Finding.objects.get(pk=other_tool.pk).false_p)

    def test_hook_error_falls_back_to_oss_and_logs_once(self):
        self.pool(self.asset_a, self.asset_b)
        own = self.finding(self.test_a, "secret-title")
        pooled_original = self.finding(self.test_b, "secret-title")
        same_asset = [self.finding(self.new_test(self.asset_a), "secret-title") for _ in range(2)]
        with algorithm("hash_code"), self.assertLogs("dojo.pro.workflow.dedupe", "ERROR") as logs, \
                patch("dojo.pro.workflow.dedupe.pghistory.context", side_effect=RuntimeError("secret-title")):
            for finding in same_asset:
                self.dedupe(finding)
        self.assertEqual([own.id, own.id], [self.original_of(f) for f in same_asset])  # OSS's own scope still ran
        self.assertNotEqual(pooled_original.id, self.original_of(same_asset[0]))
        self.assertEqual(1, len(logs.output))
        self.assertIn("RuntimeError", logs.output[0])
        self.assertNotIn("secret", logs.output[0])

    def test_widened_marking_is_audited(self):
        pool = self.pool(self.asset_a, self.asset_b)
        self.finding(self.test_a)
        refound = self.finding(self.test_b)
        with algorithm("hash_code"):
            self.dedupe(refound)
        event = (FindingEvent.objects.filter(pgh_obj_id=refound.id, duplicate=True).select_related("pgh_context")
                 .latest("pgh_id"))
        self.assertIsNotNone(event.pgh_context, "the widened marking was recorded without its reason")
        self.assertEqual({"source": "pro_dedupe_pool", "dedupe_pool": pool.id},
                         {key: event.pgh_context.metadata.get(key) for key in ("source", "dedupe_pool")})


class DedupePoolServicesTest(DedupePoolWorld):
    def test_one_pool_per_kind(self):
        first = pools.create_pool("First")
        second = pools.create_pool("Second")
        self.assertEqual(1, pools.add_members(first, [self.asset_a.id], SAME, self.admin))
        with self.assertRaises(ValidationError) as refused:
            pools.add_members(second, [self.asset_a.id, self.asset_b.id], SAME, self.admin)
        self.assertIn("First", " ".join(refused.exception.messages))
        self.assertFalse(second.memberships.exists())
        self.assertEqual(0, pools.add_members(first, [self.asset_a.id], SAME, self.admin))  # already a member
        with self.assertRaises(ValidationError) as cross:
            pools.add_members(second, [self.asset_a.id], MatchingKind.CROSS_TOOL, self.admin)
        self.assertEqual([pools.CROSS_TOOL_DISABLED], cross.exception.messages)
        with self.assertRaises(ValidationError):
            pools.create_pool("first")

    def test_membership_changes_publish_the_state_on_commit(self):
        pool = pools.create_pool("Published")
        with self.captureOnCommitCallbacks(execute=True):
            pools.add_members(pool, [self.asset_a.id, self.asset_b.id], SAME, self.admin)
        dedupe._memo.update(state=None, at=0.0)
        self.assertEqual((self.asset_a.id, self.asset_b.id), dedupe.state()["products"][self.asset_a.id][SAME]["members"])
        with self.captureOnCommitCallbacks(execute=True):
            pools.remove_member(pool, self.asset_b.id, SAME)
        dedupe._memo.update(state=None, at=0.0)
        self.assertEqual((self.asset_a.id,), dedupe.state()["products"][self.asset_a.id][SAME]["members"])
        self.assertIsNone(dedupe.pool_scope(self.test_a))  # alone in its pool: nothing to widen

    def test_removing_the_designated_asset_resets_placement(self):
        pool = self.pool(self.asset_a, self.asset_b)
        pools.set_placement(pool, OriginalsPolicy.DESIGNATED_THEN_OLDEST, self.asset_b.id)
        with self.assertRaises(ValidationError):
            pools.set_placement(pool, OriginalsPolicy.DESIGNATED_THEN_OLDEST, self.asset_c.id)  # not a member
        self.assertTrue(pools.remove_member(pool, self.asset_b.id, SAME))
        pool.refresh_from_db()
        self.assertEqual((OriginalsPolicy.OLDEST, None), (pool.originals_policy, pool.designated_product_id))

    def test_apply_requires_fresh_ack(self):
        pool = self.pool(self.asset_a, self.asset_b)
        original = self.finding(self.test_a)
        existing = self.finding(self.test_b)
        preview = pools.preview_apply(self.admin, pool, SAME)
        self.assertEqual(1, preview.counts["would_link_upper_bound"])
        for token in ("", "forged", preview.token.replace(":", ";", 1)):
            with self.assertRaises(pools.AckError):
                pools.apply_now(self.admin, pool, SAME, token)
        stale = preview.token
        DedupePoolMembership.objects.create(pool=pool, product=self.asset_c, kind=SAME)
        with self.assertRaises(pools.AckError):
            pools.apply_now(self.admin, pool, SAME, stale)
        fresh = pools.preview_apply(self.admin, pool, SAME).token
        queued = []
        with patch("dojo.celery_dispatch.dojo_dispatch_task", side_effect=lambda *a, **k: queued.append((a, k))), \
                self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(2, pools.apply_now(self.admin, pool, SAME, fresh))
        (task, pool_id, kind, sig), options = queued[0]
        self.assertEqual((pool.id, SAME, True), (pool_id, kind, options["force_async"]))
        self.assertIsNone(self.original_of(existing))  # nothing changed until the background run
        with algorithm("hash_code"):
            outcome = task(pool_id, kind, sig, user_id=options["user_id"])
        self.assertEqual({"examined": 2, "marked": 1, "assets": 3}, outcome)
        self.assertEqual(original.id, self.original_of(existing))
        # The run checks the acknowledgement's pool state again: a change since then makes it a no-op.
        DedupePoolMembership.objects.filter(pool=pool, product=self.asset_c).delete()
        self.assertEqual({"skipped": "stale"}, pools.rerun(pool.id, SAME, sig))

    def test_runs_are_single_flight_and_acks_single_use(self):
        pool = self.pool(self.asset_a, self.asset_b)
        self.finding(self.test_a)
        self.finding(self.test_b)
        token = pools.preview_apply(self.admin, pool, SAME).token
        queued = []
        with patch("dojo.celery_dispatch.dojo_dispatch_task", side_effect=lambda *a, **k: queued.append((a, k))), \
                self.captureOnCommitCallbacks(execute=True):
            pools.apply_now(self.admin, pool, SAME, token)
            # A double click sends the same acknowledgement again while the first run is still queued.
            with self.assertRaises(pools.RunQueuedError):
                pools.apply_now(self.admin, pool, SAME, token)
            # Reset External Links on the same pool waits for that run too.
            pools.remove_member(pool, self.asset_b.id, SAME)
            reset_token = pools.make_ack(pool, SAME, action="reset", assets=[self.asset_b.id])
            with self.assertRaises(pools.RunQueuedError):
                pools.reset_links(self.admin, pool, [self.asset_b.id], SAME, reset_token)
            DedupePoolMembership.objects.create(pool=pool, product=self.asset_b, kind=SAME)
        self.assertEqual(1, len(queued))
        (task, *args), options = queued[0]
        with algorithm("hash_code"):
            task(*args, **{k: v for k, v in options.items() if k != "force_async"})
        # The run released the pool, but its acknowledgement was used: replaying it within the hour is refused.
        with patch("dojo.celery_dispatch.dojo_dispatch_task", side_effect=lambda *a, **k: queued.append((a, k))), \
                self.captureOnCommitCallbacks(execute=True):
            with self.assertRaises(pools.AckError):
                pools.apply_now(self.admin, pool, SAME, token)
            pools.apply_now(self.admin, pool, SAME, pools.preview_apply(self.admin, pool, SAME).token)
        self.assertEqual(2, len(queued))
        # The page says a run is already queued instead of queueing another.
        page = self.client_for(self.admin).post(reverse("pro_dedupe_pool_apply", args=[pool.id]),
                                                {"kind": SAME, "acknowledgement": pools.preview_apply(
                                                    self.admin, pool, SAME).token}, follow=True)
        self.assertContains(page, "Run Already Queued: a run is already queued for this pool")
        self.assertEqual(2, len(queued))

    def test_apply_cap(self):
        pool = self.pool(self.asset_a, self.asset_b)
        for _ in range(3):
            self.finding(self.test_a)
        with patch("dojo.pro.workflow.pools.DEDUPE_APPLY_CAP", 2):
            preview = pools.preview_apply(self.admin, pool, SAME)
            self.assertFalse(preview.ok)
            self.assertEqual("", preview.token)
            self.assertEqual(3, preview.counts["in_scope"])
            self.assertIn("3 findings are in scope", preview.detail)
            token = pools.make_ack(pool, SAME, action="apply")
            with self.assertRaises(ValidationError):
                pools.apply_now(self.admin, pool, SAME, token)
            self.assertEqual({"skipped": "cap", "in_scope": 3}, pools.rerun(pool.id, SAME, pools.signature(pool, SAME)))
        self.system_settings(enable_deduplication=False)
        disabled = pools.preview_apply(self.admin, pool, SAME)
        self.assertEqual((False, True), (disabled.ok, disabled.counts["deduplication_disabled"]))

    def test_reset_external_links(self):
        pool = self.pool(self.asset_a, self.asset_b)
        original = self.finding(self.test_a)
        linked = self.finding(self.test_b)
        own_original = self.finding(self.test_b, "Own", hash_code="o" * 64)
        own_duplicate = self.finding(self.new_test(self.asset_b), "Own", hash_code="o" * 64)
        with algorithm("hash_code"):
            self.dedupe(linked)
            self.dedupe(own_duplicate)
        self.assertEqual((original.id, own_original.id), (self.original_of(linked), self.original_of(own_duplicate)))
        with self.assertRaises(ValidationError):
            pools.preview_reset(self.admin, pool, [self.asset_b.id], SAME)  # still a member
        pools.remove_member(pool, self.asset_b.id, SAME)
        self.assertEqual(original.id, self.original_of(linked))  # removing keeps existing links
        preview = pools.preview_reset(self.admin, pool, [self.asset_b.id], SAME)
        self.assertEqual(1, preview.counts["would_reset"])
        queued = []
        with patch("dojo.celery_dispatch.dojo_dispatch_task", side_effect=lambda *a, **k: queued.append((a, k))), \
                self.captureOnCommitCallbacks(execute=True):
            pools.reset_links(self.admin, pool, [self.asset_b.id], SAME, preview.token)
        (task, *args), options = queued[0]
        self.assertEqual({"reset": 1, "assets": 1}, task(*args, user_id=options["user_id"]))
        reset = Finding.objects.get(pk=linked.pk)
        self.assertEqual((False, True, None), (reset.duplicate, reset.active, reset.duplicate_finding_id))
        self.assertEqual(own_original.id, self.original_of(own_duplicate))  # a link inside the asset stays
        self.assertTrue(Finding.objects.filter(pk=original.pk).exists())


class DedupePoolPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, DedupePoolWorld):
    def test_pages_403_without_permission(self):
        pool = self.pool(self.asset_a, name="Visible Pool")
        list_url, pool_url = reverse("pro_dedupe_pools"), reverse("pro_dedupe_pool", args=[pool.id])
        self.assertEqual(302, Client().get(list_url).status_code)
        outsider = self.client_for(self.outsider)
        for url in (list_url, pool_url):
            response = outsider.get(url)
            assert_denied(self, response, url)
            self.assertNotIn(b"Visible Pool", response.content)
        staff = self.client_for(self.staff)  # may view (configuration permission), may not change anything
        self.assertEqual(200, staff.get(pool_url).status_code)
        posts = [("pro_dedupe_pool_add", []), ("pro_dedupe_pool_delete", [pool.id]),
                 ("pro_dedupe_pool_members_add", [pool.id]), ("pro_dedupe_pool_members_preview", [pool.id]),
                 ("pro_dedupe_pool_member_remove", [pool.id, self.asset_a.id]), ("pro_dedupe_pool_placement", [pool.id]),
                 ("pro_dedupe_pool_apply_preview", [pool.id]), ("pro_dedupe_pool_apply", [pool.id]),
                 ("pro_dedupe_pool_reset_preview", [pool.id]), ("pro_dedupe_pool_reset", [pool.id])]
        for name, args in posts:
            assert_denied(self, staff.post(reverse(name, args=args), {"name": "x", "product_ids": [self.asset_b.id]}),
                          name)
        self.assertEqual(1, DedupePool.objects.count())
        self.assertEqual(1, DedupePoolMembership.objects.count())
        admin = self.client_for(self.admin)
        self.assertEqual(405, admin.get(reverse("pro_dedupe_pool_delete", args=[pool.id])).status_code)
        self.assertNotIn("finding_workflow.dedupe_pools", {n["key"] for n in _all_nodes(shell_services.build_nav(
            user=self.outsider))})
        self.assertIn("finding_workflow.dedupe_pools", {n["key"] for n in _all_nodes(shell_services.build_nav(
            user=self.staff))})

    def test_members_hidden_from_unreadable_users(self):
        pool = self.pool(self.asset_a, self.asset_b, name="Mixed Pool")
        self.finding(self.test_a)
        self.finding(self.test_b)
        self.reader.user_permissions.add(Permission.objects.get(codename="view_dedupepool"))
        reader = self.client_for(self.reader)
        page = reader.get(reverse("pro_dedupe_pool", args=[pool.id]))
        self.assertEqual(200, page.status_code)
        self.assertContains(page, "Pro Asset A")
        self.assertNotContains(page, "Pro Asset B")
        self.assertContains(page, "Hidden: no access to this asset")
        self.assertNotContains(page, 'name="product_ids"')  # no edit controls
        rows = pools.members(self.reader, pool, SAME)
        self.assertEqual([(self.asset_a.id, True, "Pro Asset A"), (self.asset_b.id, False, "")],
                         [(r.product_id, r.accessible, r.name) for r in rows])
        # Previews count only findings the viewer may see.
        joining = pools.preview_assign(self.reader, pool, [self.asset_a.id], SAME)
        self.assertEqual({"examined": 1, "matching": 0}, {k: joining.counts[k] for k in ("examined", "matching")})
        self.assertEqual(1, pools.preview_assign(self.admin, pool, [self.asset_a.id], SAME).counts["matching"])

    def test_preview_is_compute_only(self):
        pool = self.pool(self.asset_a, self.asset_b)
        self.finding(self.test_a)
        self.finding(self.test_b)
        self.finding(self.test_c)
        admin = self.client_for(self.admin)
        url = reverse("pro_dedupe_pool", args=[pool.id])
        admin.get(url)
        with CaptureQueriesContext(connection) as queries:
            assign = admin.post(reverse("pro_dedupe_pool_members_preview", args=[pool.id]),
                                {"kind": SAME, "product_ids": [self.asset_c.id]})
            apply = admin.post(reverse("pro_dedupe_pool_apply_preview", args=[pool.id]), {"kind": SAME})
            reset = admin.post(reverse("pro_dedupe_pool_reset_preview", args=[pool.id]),
                               {"kind": SAME, "product_ids": [self.asset_c.id]})
        self.assertEqual([], [q["sql"] for q in queries.captured_queries if WRITE.search(q["sql"])])
        self.assertEqual([200, 200, 200], [assign.status_code, apply.status_code, reset.status_code])
        self.assertContains(assign, "<strong>1</strong> of 1 visible findings would become comparable")
        self.assertContains(apply, "<strong>1</strong> visible findings share an identity")
        self.assertContains(apply, 'name="acknowledgement"')
        self.assertContains(reset, "there is nothing to reset")
        self.assertNotContains(reset, 'name="acknowledgement"')  # nothing to reset: no acknowledgement to send
        self.assertEqual(2, DedupePoolMembership.objects.count())
        self.assertFalse(Finding.objects.filter(duplicate=True).exists())

    def test_create_add_remove_and_placement_through_the_page(self):
        admin = self.client_for(self.admin)
        response = admin.post(reverse("pro_dedupe_pool_add"), {"name": "Payments", "description": "Same code base"})
        pool = DedupePool.objects.get(name="Payments")
        self.assertRedirects(response, reverse("pro_dedupe_pool", args=[pool.id]), fetch_redirect_response=False)
        admin.post(reverse("pro_dedupe_pool_members_add", args=[pool.id]),
                   {"kind": SAME, "product_ids": [self.asset_a.id, self.asset_b.id]})
        self.assertEqual({self.asset_a.id, self.asset_b.id}, set(pools.member_ids(pool, SAME)))
        admin.post(reverse("pro_dedupe_pool_placement", args=[pool.id]),
                   {"kind": SAME, "originals_policy": OriginalsPolicy.DESIGNATED_THEN_OLDEST,
                    "designated_product": self.asset_b.id})
        pool.refresh_from_db()
        self.assertEqual(self.asset_b.id, pool.designated_product_id)
        removed = admin.post(reverse("pro_dedupe_pool_member_remove", args=[pool.id, self.asset_b.id]), {"kind": SAME})
        self.assertIn(f"left={self.asset_b.id}", removed["Location"])
        page = admin.get(removed["Location"])
        self.assertContains(page, "Links Left Behind")
        self.assertContains(page, "Pro Asset B left this pool.")
        page = admin.get(reverse("pro_dedupe_pool", args=[pool.id]) + "?kind=cross_tool")
        self.assertContains(page, pools.CROSS_TOOL_DISABLED)
        self.assertNotContains(page, "Add to Pool")
