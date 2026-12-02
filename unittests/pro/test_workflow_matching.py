"""Matching Configuration (pro_workflow): the FINDING_COMPUTE_HASH_METHOD hook, OSS parity, edits, the rehash, the page."""
import re
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.core import signing
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Engagement, Finding, Test, Test_Type
from dojo.pro.shell import services as shell_services
from dojo.pro.workflow import dedupe, matching
from dojo.pro.workflow.models import (
    DedupePool,
    DedupePoolMembership,
    MatchingKind,
    MatchingOverride,
    MatchingOverrideEvent,
    RehashRun,
    RehashStatus,
)
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_prioritization_fixtures import ProWorldMixin
from unittests.pro.test_shell_nav import _all_nodes

WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
TOOL = "Pro Unit Scan"
OTHER = "Pro Other Scan"
DEFAULT = ["title", "severity"]
# The fixture tool gets per-tool hash fields and the hash code algorithm, as a real scanner has in settings.dist.py.
TOOL_SETTINGS = {
    "HASHCODE_FIELDS_PER_SCANNER": {**settings.HASHCODE_FIELDS_PER_SCANNER, TOOL: DEFAULT},
    "DEDUPLICATION_ALGORITHM_PER_PARSER": {**settings.DEDUPLICATION_ALGORITHM_PER_PARSER, TOOL: "hash_code"},
}
NO_HOOK = {"FINDING_COMPUTE_HASH_METHOD": None}
# Parser fixtures larger than this, and more files than this per tool, are left out of the parity sweep (run time).
PARITY_MAX_BYTES = 2_000_000
PARITY_MAX_FILES = 6


def algorithm(name):
    return override_settings(DEDUPLICATION_ALGORITHM_PER_PARSER={**TOOL_SETTINGS["DEDUPLICATION_ALGORITHM_PER_PARSER"],
                                                                 TOOL: name})


def oss_hash(finding):
    with override_settings(**NO_HOOK):
        return finding.compute_hash_code()


def _parse(parser, path, test):
    """The findings a parser makes of a fixture (text first, then binary), or None when it refuses the file."""
    for mode in ("r", "rb"):
        try:
            with path.open(mode, **({"encoding": "utf-8"} if mode == "r" else {})) as handle:
                return list(parser.get_findings(handle, test) or [])
        except Exception:  # noqa: S112 -- a fixture its parser refuses (negative sample, binary) is skipped
            continue
    return None


@override_settings(**TOOL_SETTINGS)
class MatchingWorld(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.other_type, _ = Test_Type.objects.get_or_create(name=OTHER)

    def setUp(self):
        super().setUp()
        self.system_settings(enable_deduplication=True)
        self.system_settings(enable_product_grade=False)
        for module in (matching, dedupe):
            module.store_state(module.EMPTY_STATE)
            self.addCleanup(module.store_state, module.EMPTY_STATE)
            self.addCleanup(module._failures.clear)
        self.addCleanup(lambda: cache.delete_many([matching.REHASH_LOCK_KEY.format(run=pk) for pk in
                                                   RehashRun.objects.values_list("pk", flat=True)]))

    # ----------------------------------------------------------------------------------------------
    # helpers
    # ----------------------------------------------------------------------------------------------

    def finding(self, test, title="Shared", severity="High", *, store=True, **fields):
        finding = self.make_finding(test, severity, title=title, **fields)
        if store:  # the hash DefectDojo stores on import (OSS fields: no override yet)
            Finding.objects.filter(pk=finding.pk).update(hash_code=oss_hash(Finding.objects.get(pk=finding.pk)))
        return Finding.objects.get(pk=finding.pk)

    def new_test(self, product, test_type=None, **engagement_fields):
        engagement = Engagement.objects.create(name=f"Eng {product.name} x", product=product, target_start=timezone.now(),
                                               target_end=timezone.now(), **engagement_fields)
        test_type = test_type or self.test_type
        return Test.objects.create(engagement=engagement, test_type=test_type, scan_type=test_type.name,
                                   target_start=timezone.now(), target_end=timezone.now())

    def override(self, fields, tool=TOOL):
        MatchingOverride.objects.update_or_create(scan_type=tool, defaults={"hash_fields": fields})
        matching.publish_state()

    def fresh(self, finding):
        return Finding.objects.select_related("test__test_type").get(pk=finding.pk)

    def stored(self, finding):
        return Finding.objects.values_list("hash_code", flat=True).get(pk=finding.pk)

    def save_change(self, fields, *, reset=False, user=None):
        """Review then save, collecting the queued rehash task instead of sending it."""
        user = user or self.admin
        token = matching.review(user, TOOL, fields, reset=reset).token
        queued = []
        with patch("dojo.celery_dispatch.dojo_dispatch_task", side_effect=lambda *a, **k: queued.append((a, k))), \
                self.captureOnCommitCallbacks(execute=True):
            run = matching.save(user, TOOL, fields, token, reset=reset)
        return run, queued

    def run_queued(self, queued):
        """Run each queued rehash task, and the next runs it queues, until none is left."""
        outcomes = []
        while queued:
            (task, *args), options = queued.pop(0)
            self.assertTrue(options["force_async"])
            with patch("dojo.pro.workflow.tasks.dojo_dispatch_task",
                       side_effect=lambda *a, **k: queued.append((a, k))):
                outcomes.append(task(*args))
        return outcomes

    def client_for(self, user):
        client = Client()
        client.force_login(user)
        return client


class MatchingHookTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, MatchingWorld):
    def test_hash_parity_without_override(self):
        """With no override the hook's hash is byte-identical to OSS's for every tool's parser fixtures."""
        from dojo.tools.factory import PARSERS  # noqa: PLC0415 -- the parser registry imports models

        self.assertEqual("dojo.pro.workflow.matching.compute_hash_code", settings.FINDING_COMPUTE_HASH_METHOD)
        compared, covered, mismatches, without_fixture = 0, [], [], []
        engagement = self.test_a.engagement
        for scanner in sorted(settings.HASHCODE_FIELDS_PER_SCANNER):
            parser = PARSERS.get(scanner)
            folder = get_unit_tests_scans_path(type(parser).__module__.split(".")[2]) if parser else None
            files = sorted(p for p in folder.rglob("*") if p.is_file() and p.stat().st_size <= PARITY_MAX_BYTES) if (
                folder and folder.is_dir()) else []
            if not files:
                without_fixture.append(scanner)
                continue
            test_type, _ = Test_Type.objects.get_or_create(name=scanner)
            test = Test.objects.create(engagement=engagement, test_type=test_type, scan_type=scanner,
                                       target_start=timezone.now(), target_end=timezone.now())
            seen = 0
            for path in files[:PARITY_MAX_FILES]:
                for finding in _parse(parser, path, test) or []:
                    finding.test = test
                    results = []
                    for compute in (oss_hash, lambda f: f.compute_hash_code(),
                                    matching.compute_hash_code):
                        try:
                            results.append(compute(finding))
                        except Exception as error:  # OSS raising is compared too
                            results.append(type(error).__name__)
                    if len(set(results)) != 1:
                        mismatches.append((scanner, Path(path).name, results))
                    seen += 1
            if seen:
                covered.append(scanner)
                compared += seen
        print(f"\nhash parity: {compared} findings, {len(covered)} of {len(settings.HASHCODE_FIELDS_PER_SCANNER)} tools "  # noqa: T201
              f"with fixture findings, {len(without_fixture)} without fixtures: {without_fixture}")
        self.assertEqual([], mismatches[:5])
        self.assertGreater(compared, 1000)
        self.assertGreater(len(covered), 150)

    def test_override_fields_used(self):
        mine = self.finding(self.test_a, "Shared", "High")
        other_tool = self.finding(self.new_test(self.asset_a, self.other_type), "Shared", "High")
        before = self.stored(mine)
        self.override(["title"])
        refreshed = self.fresh(mine)
        self.assertEqual(refreshed.hash_fields("Shared"), refreshed.compute_hash_code())
        self.assertNotEqual(before, refreshed.compute_hash_code())
        self.assertEqual(oss_hash(self.fresh(other_tool)), self.fresh(other_tool).compute_hash_code())  # another tool
        # The tool is resolved as DefectDojo resolves its fields: the scan type when the test type name is not listed.
        by_scan_type = self.new_test(self.asset_a, self.other_type)
        Test.objects.filter(pk=by_scan_type.pk).update(scan_type=TOOL)
        finding = self.fresh(self.finding(Test.objects.get(pk=by_scan_type.pk), "Shared", "Low", store=False))
        self.assertEqual(finding.hash_fields("Shared"), finding.compute_hash_code())

    def test_configuration_read_once_per_test(self):
        self.override(["title"])
        test = Test.objects.select_related("test_type").get(pk=self.test_a.pk)
        findings = [Finding(test=test, title=f"T{n}", severity="High") for n in range(3)]
        with patch.object(matching, "state", wraps=matching.state) as spy, \
                CaptureQueriesContext(connection) as queries:
            hashes = [f.compute_hash_code() for f in findings]
        self.assertEqual(1, spy.call_count)
        self.assertEqual(0, len(queries))
        self.assertEqual([f.hash_fields(f.title) for f in findings], hashes)
        # A cold process reads the database once, then serves every test from the cache.
        cache.delete(matching.STATE_KEY)
        matching._memo.update(state=None, at=0.0)
        test = Test.objects.select_related("test_type").get(pk=self.test_a.pk)
        with CaptureQueriesContext(connection) as queries:
            for title in ("x", "y"):
                Finding(test=test, title=title, severity="Low").compute_hash_code()
            Finding(test=Test.objects.select_related("test_type").get(pk=self.test_b.pk), title="z",
                    severity="Low").compute_hash_code()
        reads = [q["sql"] for q in queries.captured_queries if "pro_workflow_matchingoverride" in q["sql"]]
        self.assertEqual(1, len(reads), reads)

    def test_hook_error_falls_back_to_oss_and_logs_once(self):
        finding = self.fresh(self.finding(self.test_a))
        expected = oss_hash(finding)

        def unreachable(*args, **kwargs):
            message = "secret-title"
            raise RuntimeError(message)

        broken = type("BrokenCache", (), {"get": staticmethod(unreachable)})
        matching._memo.update(state=None, at=0.0)
        with patch("dojo.pro.workflow.matching.cache", broken), \
                self.assertLogs("dojo.pro.workflow.matching", "ERROR") as logs:
            self.assertEqual(expected, self.fresh(finding).compute_hash_code())
            self.assertEqual(expected, self.fresh(finding).compute_hash_code())
        self.assertEqual(1, len(logs.output))
        self.assertIn("RuntimeError", logs.output[0])
        self.assertNotIn("secret", logs.output[0])
        # An error while hashing with the override's fields also gives DefectDojo's hash.
        self.override(["title", "endpoints"])
        with patch.object(Finding, "get_locations", side_effect=RuntimeError("secret-location")), \
                self.assertLogs("dojo.pro.workflow.matching", "ERROR") as logs:
            self.assertEqual(expected, self.fresh(finding).compute_hash_code())
        self.assertNotIn("secret", logs.output[0])

    def test_override_publishes_on_commit(self):
        token = matching.review(self.admin, TOOL, ["title"]).token
        with patch("dojo.celery_dispatch.dojo_dispatch_task"), self.captureOnCommitCallbacks(execute=True):
            matching.save(self.admin, TOOL, ["title"], token)
        matching._memo.update(state=None, at=0.0)
        self.assertEqual({TOOL: ["title"]}, cache.get(matching.STATE_KEY)["fields"])
        with self.captureOnCommitCallbacks(execute=True):
            MatchingOverride.objects.filter(scan_type=TOOL).delete()
        self.assertEqual({}, cache.get(matching.STATE_KEY)["fields"])


class MatchingEditTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, MatchingWorld):
    def test_cwe_only_refused(self):
        for fields in (["cwe"], ["cwe", "cwes"], ["cwes"]):
            with self.subTest(fields=fields), self.assertRaises(ValidationError) as refused:
                matching.clean_fields(TOOL, fields)
            self.assertIn("CWE fields cannot be the only criteria", " ".join(refused.exception.messages))
        self.assertEqual(["vulnerability_ids"], matching.clean_fields(TOOL, ["vulnerability_ids"]))  # alone is fine
        for fields in ([], ["not_a_field"], ["title", "reporter"], "title"):
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                matching.clean_fields(TOOL, fields)
        with override_settings(HASHCODE_ALLOWED_FIELDS=[*settings.HASHCODE_ALLOWED_FIELDS, "bogus"]), \
                self.assertRaises(ValidationError):
            matching.clean_fields(TOOL, ["title", "bogus"])  # listed by settings, but not a Finding field
        with self.assertRaises(ValidationError):
            matching.clean_fields(OTHER, ["title"])  # DefectDojo has no per-tool fields for it: not configurable
        # The order is stable: the defaults' own order, then HASHCODE_ALLOWED_FIELDS order.
        self.assertEqual(["title", "severity", "cwe", "file_path"],
                         matching.clean_fields(TOOL, ["file_path", "severity", "cwe", "title"]))
        # Through the page: refused with the reason, nothing stored.
        response = self.client_for(self.admin).post(reverse("pro_matching_review"),
                                                    {"tool": TOOL, "hash_fields": ["cwe"]})
        self.assertEqual(400, response.status_code)
        self.assertContains(response, "CWE fields cannot be the only criteria", status_code=400)
        self.assertFalse(MatchingOverride.objects.exists())

    def test_review_is_compute_only(self):
        self.finding(self.test_a, "One", "High")
        self.finding(self.test_a, "Two", "Low")
        self.finding(self.test_b, "Three", "Low")
        admin = self.client_for(self.admin)
        admin.get(reverse("pro_matching_configuration"))
        with CaptureQueriesContext(connection) as queries:
            response = admin.post(reverse("pro_matching_review"), {"tool": TOOL, "hash_fields": ["title"]})
        self.assertEqual([], [q["sql"] for q in queries.captured_queries if WRITE.search(q["sql"])])
        self.assertContains(response, "3 visible findings will be re-hashed in the background.")
        self.assertContains(response, 'name="acknowledgement"')
        self.assertFalse(MatchingOverride.objects.exists())
        self.assertFalse(RehashRun.objects.exists())
        # Counts cover only the findings the user may view (the reader sees asset A only), and only live ones.
        self.assertEqual(2, matching.review(self.reader, TOOL, ["title"]).counts["in_scope"])
        unchanged = matching.review(self.admin, TOOL, ["severity", "title"])  # DefectDojo's fields: nothing to apply
        self.assertTrue(unchanged.unchanged)
        self.assertEqual("", unchanged.token)

    def test_save_requires_ack(self):
        finding = self.finding(self.test_a)
        review = matching.review(self.admin, TOOL, ["title"])
        for token in ("", "forged", review.token.replace(":", ";", 1),
                      matching.review(self.admin, TOOL, ["title", "cwe"]).token):
            with self.subTest(token=token[:12]), self.assertRaises(matching.AckError):
                matching.save(self.admin, TOOL, ["title"], token)
        stale = review.token
        self.override(["title", "line"])  # the tool's fields changed since that review
        with self.assertRaises(matching.AckError):
            matching.save(self.admin, TOOL, ["title"], stale)
        MatchingOverride.objects.all().delete()
        matching.publish_state()
        # An acknowledgement another request already spent (a double submit) is refused.
        spent = matching.review(self.admin, TOOL, ["title"]).token
        cache.add(matching.MATCHING_ACK_USED_KEY.format(nonce=signing.loads(spent, salt=matching.MATCHING_ACK_SALT)["nonce"]),
                  value=True, timeout=60)
        with self.assertRaises(matching.AckError):
            matching.save(self.admin, TOOL, ["title"], spent)
        self.assertFalse(MatchingOverride.objects.exists())
        run, queued = self.save_change(["title"])
        self.assertEqual(["title"], MatchingOverride.objects.get(scan_type=TOOL).hash_fields)
        self.assertEqual((RehashStatus.QUEUED, ["title"]), (run.status, run.hash_fields))
        (_task, run_id, generation), options = queued[0]
        self.assertEqual((run.pk, run.generation, True), (run_id, generation, options["force_async"]))
        self.assertNotEqual(self.fresh(finding).hash_fields("Shared"), self.stored(finding))  # nothing until the run
        # The acknowledgement is spent: sending it again is refused.
        with self.assertRaises(matching.AckError):
            matching.save(self.admin, TOOL, ["title"], review.token)

    def test_save_is_superuser_only_and_audited(self):
        admin = self.client_for(self.admin)
        response = admin.post(reverse("pro_matching_review"), {"tool": TOOL, "hash_fields": ["title"]})
        token = response.context["editor"]["review"].token
        with patch("dojo.celery_dispatch.dojo_dispatch_task"), self.captureOnCommitCallbacks(execute=True):
            saved = admin.post(reverse("pro_matching_save"),
                               {"tool": TOOL, "hash_fields": ["title"], "acknowledgement": token},
                               HTTP_HX_REQUEST="true")
        self.assertEqual(reverse("pro_matching_configuration"), saved["HX-Redirect"])
        override = MatchingOverride.objects.get(scan_type=TOOL)
        event = MatchingOverrideEvent.objects.filter(pgh_obj_id=override.pk).select_related("pgh_context").latest("pgh_id")
        self.assertEqual({"source": "pro_matching_configuration", "tool": TOOL},
                         {key: event.pgh_context.metadata.get(key) for key in ("source", "tool")})
        page = admin.get(reverse("pro_matching_configuration"))
        self.assertContains(page, "Matching Configuration Updated: Pro Unit Scan now hashes on Title.")
        self.assertContains(page, "<strong>1</strong> changed from the defaults", html=False)
        self.assertContains(page, 'data-testid="matching-customized"')

    def test_unique_id_warning_counts(self):
        self.finding(self.test_a, "With", unique_id_from_tool="u-1")
        self.finding(self.test_a, "Without")
        self.finding(self.test_b, "Also Without")
        with algorithm("unique_id_from_tool"):
            review = matching.review(self.admin, TOOL, ["title"])
        self.assertEqual(2, review.counts["without_unique_id"])
        self.assertTrue(any("2 visible findings of this tool have no unique ID from the tool, so they never match"
                            in w for w in review.warnings), review.warnings)
        self.assertTrue(any("does not decide Same Tool matching" in w for w in review.warnings))
        with algorithm("unique_id_from_tool_or_hash_code"):
            review = matching.review(self.admin, TOOL, ["title"])
        self.assertTrue(any("match on these hash fields alone" in w for w in review.warnings), review.warnings)
        with algorithm("hash_code"):
            self.assertEqual(0, matching.review(self.admin, TOOL, ["title"]).counts["without_unique_id"])


class MatchingRehashTest(MatchingWorld):
    def test_rehash_recomputes_and_dedupes(self):
        original = self.finding(self.test_a, "Shared", "High")
        newer = self.finding(self.new_test(self.asset_a), "Shared", "Low")
        elsewhere = self.finding(self.test_b, "Shared", "Critical")
        archived = self.finding(self.new_test(self.asset_a), "Shared", "Medium")
        Finding.objects.filter(pk=archived.pk).update(archived_at=timezone.now())
        self.assertEqual(4, len({self.stored(f) for f in (original, newer, elsewhere, archived)}))
        run, queued = self.save_change(["title"])
        outcomes = self.run_queued(queued)
        self.assertEqual({"completed": True, "hashed": 4, "changed": 4, "marked": 1}, outcomes[-1])
        expected = self.fresh(original).hash_fields("Shared")
        self.assertEqual({expected}, {self.stored(f) for f in (original, newer, elsewhere, archived)})
        rows = {f.pk: f for f in Finding.objects.filter(pk__in=[original.pk, newer.pk, elsewhere.pk, archived.pk])}
        self.assertEqual(original.pk, rows[newer.pk].duplicate_finding_id)  # same asset: deduplicated again
        self.assertFalse(rows[elsewhere.pk].duplicate)  # another asset, no pool: never matched across assets
        self.assertFalse(rows[archived.pk].duplicate)  # archived: rehashed, not deduplicated
        run.refresh_from_db()
        self.assertEqual((RehashStatus.COMPLETED, 4, 1), (run.status, run.changed, run.marked))
        # A Same Tool pool is the only way across assets.
        pool = DedupePool.objects.create(name="Pool")
        for asset in (self.asset_a, self.asset_b):
            DedupePoolMembership.objects.create(pool=pool, product=asset, kind=MatchingKind.SAME_TOOL)
        dedupe.publish_state()
        _run, queued = self.save_change(["title", "description"])
        self.run_queued(queued)
        self.assertEqual(original.pk, Finding.objects.get(pk=elsewhere.pk).duplicate_finding_id)

    def test_revert_restores_oss_hashes(self):
        findings = [self.finding(self.test_a, "A", "High"), self.finding(self.test_b, "B", "Low", cwe=79)]
        oss = [self.stored(f) for f in findings]
        _run, queued = self.save_change(["title", "cwe"])
        self.run_queued(queued)
        self.assertNotEqual(oss, [self.stored(f) for f in findings])
        run, queued = self.save_change(None, reset=True)
        self.assertIsNone(run.hash_fields)
        self.assertFalse(MatchingOverride.objects.exists())
        self.run_queued(queued)
        self.assertEqual(oss, [self.stored(f) for f in findings])
        self.assertEqual(oss, [oss_hash(self.fresh(f)) for f in findings])

    def test_rehash_is_bounded_resumable_and_single_flight(self):
        findings = [self.finding(self.test_a, f"T{n}", "High") for n in range(3)]
        run, queued = self.save_change(["title"])
        (_task, run_id, generation), _options = queued[0]
        # Bounded: one batch of one finding per task run, then it asks to continue.
        self.assertEqual({"continue": True, "batches_done": 1}, matching.run_rehash(run_id, generation, max_chunks=1, chunk=1))
        run.refresh_from_db()
        self.assertEqual((RehashStatus.RUNNING, findings[0].pk, 1), (run.status, run.cursor, run.hashed))
        # Single flight: a task that finds the run held stops; so does one of a replaced generation.
        cache.add(matching.REHASH_LOCK_KEY.format(run=run_id), value="other", timeout=60)
        self.assertEqual({"skipped": "running"}, matching.run_rehash(run_id, generation))
        cache.delete(matching.REHASH_LOCK_KEY.format(run=run_id))
        # A failed batch is rolled back and the run stays at its last finished batch, failed with the type only.
        with patch("dojo.management.commands.dedupe.generate_hash_code", side_effect=RuntimeError("secret")), \
                self.assertLogs("dojo.pro.workflow.matching", "ERROR"):
            self.assertEqual({"failed": True, "error": "RuntimeError"}, matching.run_rehash(run_id, generation, chunk=1))
        run.refresh_from_db()
        self.assertEqual((RehashStatus.FAILED, "RuntimeError", findings[0].pk), (run.status, run.error, run.cursor))
        self.assertNotEqual(self.fresh(findings[1]).hash_fields("T1"), self.stored(findings[1]))
        self.assertTrue(matching.resumable(run))
        resumed = []
        with patch("dojo.celery_dispatch.dojo_dispatch_task", side_effect=lambda *a, **k: resumed.append((a, k))), \
                self.captureOnCommitCallbacks(execute=True):
            matching.resume(run)
        self.assertEqual({"completed": True, "hashed": 3, "changed": 3, "marked": 0}, self.run_queued(resumed)[-1])
        self.assertEqual([f.hash_fields(f.title) for f in map(self.fresh, findings)], [self.stored(f) for f in findings])
        # A newer save while a run is active restarts that run (one active run per tool); the old task stops.
        first, queued_first = self.save_change(["title", "line"])
        second, queued_second = self.save_change(["title", "file_path"])
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(first.generation + 1, second.generation)
        self.assertEqual(1, RehashRun.objects.filter(status__in=["queued", "running"]).count())
        (_task, run_id, old_generation), _options = queued_first[0]
        self.assertEqual({"skipped": "stale"}, matching.run_rehash(run_id, old_generation))
        self.run_queued(queued_second)
        self.assertEqual([f.hash_fields(f.title + "None") for f in map(self.fresh, findings)],
                         [self.stored(f) for f in findings])

    def test_rehash_progress_states(self):
        self.finding(self.test_a, "One")
        self.finding(self.test_a, "Two")
        admin = self.client_for(self.admin)
        run, queued = self.save_change(["title"])
        page = admin.get(reverse("pro_matching_configuration"))
        self.assertContains(page, "Waiting for a worker.")
        self.assertContains(page, "Queued")
        (_task, run_id, generation), _options = queued[0]
        matching.run_rehash(run_id, generation, max_chunks=1, chunk=1)
        page = admin.get(reverse("pro_matching_configuration"))
        self.assertContains(page, "1 of 1 batch")  # the estimate at queue time (one batch of 500)
        self.assertContains(page, ">Running<", html=False)
        matching.run_rehash(run_id, generation, chunk=1)
        run.refresh_from_db()
        self.assertEqual(RehashStatus.COMPLETED, run.status)
        page = admin.get(reverse("pro_matching_configuration"))
        self.assertContains(page, ">Completed<", html=False)
        self.assertContains(page, "4 of 4 batches")  # two hash batches, then two deduplication batches
        # Completed runs are listed for an hour; failed runs for seven days.
        RehashRun.objects.filter(pk=run.pk).update(finished=timezone.now() - timedelta(hours=2))
        self.assertEqual([], matching.progress_rows())
        RehashRun.objects.filter(pk=run.pk).update(status=RehashStatus.FAILED, finished=timezone.now() - timedelta(days=6))
        self.assertEqual([run.pk], [r.pk for r in matching.progress_rows()])
        self.assertContains(admin.get(reverse("pro_matching_configuration")), "Resume")
        RehashRun.objects.filter(pk=run.pk).update(finished=timezone.now() - timedelta(days=8))
        self.assertEqual([], matching.progress_rows())


class MatchingPagesTest(PinnedMfaClockMixin, MatchingWorld):
    def test_pages_403_without_permission(self):
        url, tool_url = reverse("pro_matching_configuration"), reverse("pro_matching_tool") + f"?tool={TOOL}"
        self.assertEqual(302, Client().get(url).status_code)
        outsider = self.client_for(self.outsider)
        for target in (url, tool_url):
            assert_denied(self, outsider.get(target), target)
        staff = self.client_for(self.staff)  # may view (configuration permission), may not change anything
        self.assertEqual(200, staff.get(url).status_code)
        fragment = staff.get(tool_url, HTTP_HX_REQUEST="true")
        self.assertContains(fragment, "This configuration is read-only.")
        self.assertNotContains(fragment, 'name="hash_fields"')
        run = RehashRun.objects.create(scan_type=TOOL, status=RehashStatus.FAILED, finished=timezone.now())
        for name, args in (("pro_matching_review", []), ("pro_matching_save", []),
                           ("pro_matching_rehash_resume", [run.pk])):
            assert_denied(self, staff.post(reverse(name, args=args), {"tool": TOOL, "hash_fields": ["title"]}), name)
        self.assertFalse(MatchingOverride.objects.exists())
        self.assertEqual(405, self.client_for(self.admin).get(reverse("pro_matching_save")).status_code)
        self.assertNotIn("finding_workflow.matching_configuration", {n["key"] for n in _all_nodes(
            shell_services.build_nav(user=self.outsider))})
        self.assertIn("finding_workflow.matching_configuration", {n["key"] for n in _all_nodes(
            shell_services.build_nav(user=self.staff))})

    def test_page_lists_tools_and_drawer_reviews(self):
        admin = self.client_for(self.admin)
        page = admin.get(reverse("pro_matching_configuration"))
        rows = page.context["rows"]
        self.assertEqual(len(matching.tool_names()), page.context["tool_count"])
        row = next(r for r in rows if r.name == TOOL)
        self.assertEqual(("Hash Code", 2, False), (row.algorithm_label, row.field_count, row.customized))
        self.assertContains(page, "As the Parser Groups Them")
        self.assertContains(page, "Cross-tool matching is not configured on this instance.")
        fragment = admin.get(reverse("pro_matching_tool") + f"?tool={TOOL}", HTTP_HX_REQUEST="true")
        self.assertTemplateUsed(fragment, "pro/workflow/_matching_tool.html")
        self.assertTemplateNotUsed(fragment, "pro/base_pro.html")
        self.assertContains(fragment, 'data-placeholder="Select Identifying Fields"')
        self.assertEqual(404, admin.get(reverse("pro_matching_tool") + "?tool=Not+A+Tool").status_code)
        reviewed = admin.post(reverse("pro_matching_review"), {"tool": TOOL, "hash_fields": ["title"]},
                              HTTP_HX_REQUEST="true")
        self.assertContains(reviewed, "This changes how Pro Unit Scan findings are matched from now on.")
        refused = admin.post(reverse("pro_matching_save"), {"tool": TOOL, "hash_fields": ["title"],
                                                            "acknowledgement": "forged"}, HTTP_HX_REQUEST="true")
        self.assertContains(refused, "needs the acknowledgment from its own review")  # shown in the drawer (200)
        self.assertFalse(MatchingOverride.objects.exists())
        # Without JavaScript the editor is a card on the page.
        self.assertContains(admin.get(reverse("pro_matching_configuration") + f"?tool={TOOL}"),
                            'data-testid="matching-editor-card"')
