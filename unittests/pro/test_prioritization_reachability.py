"""Reachability evidence and resolved reachability (build-order #28)."""
import json
import os
import re
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from django.db import connection
from django.template import Context, Template
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from django_filters import FilterSet
from rest_framework.test import APIClient

from dojo.authorization import authorization as oss_authorization
from dojo.authorization.roles_permissions import Permissions
from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter
from dojo.models import Development_Environment, Engagement, Finding, Product, Test
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.hooks import ImportEvent
from dojo.pro.prioritization import reachability as reach
from dojo.pro.prioritization import signals, tasks
from dojo.pro.prioritization.constants import (
    SCANNER_UNREACHABLE_CONFIDENCE,
    Reachability,
    RiskBand,
    VerdictSourceKind,
    reachability_source_staleness_days,
    reachability_staleness_days,
)
from dojo.pro.prioritization.filters import reachability_filter
from dojo.pro.prioritization.models import (
    FindingPriority,
    FindingRiskInputs,
    ProductPrioritization,
    ReachabilityVerdict,
)
from dojo.tools.factory import get_parser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

GOVULNCHECK = "Govulncheck Scanner V2"
SNYK = "Snyk Issue API Scan"
ENDOR = "Endor Labs - Connectors Import"
QWIET = "Qwiet Scan"
NETRISE = "NetRise Scan"
DEEPSOURCE = "DeepSource - Connectors Import"
SNYK_SAMPLE = "snyk_issue_api/snyk_sca_scan_api_reachability.json"
ACE = "Arbitrary Code Execution"
DOS = "Denial of Service (DoS)"
INJECTION = "Improper Control of Generation of Code ('Code Injection')"
NONE_REPORTED = "No Reachability Reported"
STATIC = Reachability.REACHABLE_STATIC
POTENTIALLY = Reachability.POTENTIALLY_REACHABLE
UNREACHABLE = Reachability.UNREACHABLE
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)


def parse(scan_type, path):
    with (get_unit_tests_scans_path("") / path).open(encoding="utf-8") as handle:
        return get_parser(scan_type).get_findings(handle, Test())


def raw_and_verdicts(scan_type, path):
    """[(title, the parser's raw value, the mapped verdict)] for a sample report."""
    return [(f.title, getattr(f, "unsaved_reachability", None),
             reach.map_scanner_value(scan_type, getattr(f, "unsaved_reachability", None)))
            for f in parse(scan_type, path)]


def verdict(source, value, *, kind=VerdictSourceKind.SCANNER, confidence=None, observed=None, pk=None):
    return ReachabilityVerdict(pk=pk, source=source, source_kind=kind, verdict=value, confidence=confidence,
                               observed_at=observed or timezone.now())


class ParserMappingTest(DojoTestCase):

    """Each listed parser sets the tool's raw value; Pro maps only explicit values."""

    def test_parser_mapping_govulncheck(self):
        rows = raw_and_verdicts(GOVULNCHECK, "govulncheck/issue_15033.json")
        self.assertEqual({"symbol", "package", "module"}, {raw for _title, raw, _verdict in rows})
        for finding in parse(GOVULNCHECK, "govulncheck/issue_15033.json"):
            # The raw value is the level the parser also prints in the description.
            self.assertIn(f"**Reachability:** {finding.unsaved_reachability} (", finding.description)
            expected = STATIC if finding.unsaved_reachability == "symbol" else POTENTIALLY
            self.assertEqual(expected, reach.map_scanner_value(GOVULNCHECK, finding.unsaved_reachability))
        self.assertEqual([("GO-2023-1840 - stdlib", "symbol", STATIC)],
                         raw_and_verdicts(GOVULNCHECK, "govulncheck/many_vulns_new_version.json"))
        # The V1 scan type is not in the table.
        self.assertIsNone(reach.map_scanner_value("Govulncheck Scanner", "symbol"))

    def test_parser_mapping_snyk_issue_api(self):
        rows = raw_and_verdicts(SNYK, "snyk_issue_api/snyk_sca_scan_api_reachability.json")
        self.assertEqual([(["reachable"], STATIC), (["package"], POTENTIALLY), (["no-path-found"], UNREACHABLE),
                          (None, None)], [(raw, v) for _t, raw, v in rows])
        self.assertEqual(["Arbitrary Code Execution", "Denial of Service (DoS)"], [t for t, _raw, _v in rows[:2]])
        self.assertEqual("No reachability reported", rows[3][0])
        self.assertEqual(STATIC, reach.map_scanner_value(SNYK, ["function"]))
        self.assertIsNone(reach.map_scanner_value(SNYK, ["not-applicable"]))
        # Several coordinates: the strongest explicit value wins.
        self.assertEqual(STATIC, reach.map_scanner_value(SNYK, ["no-path-found", "reachable", "not-applicable"]))

    def test_parser_mapping_endorlabs(self):
        self.assertEqual([
            ("FINDING_TAGS_REACHABLE_FUNCTION", STATIC),
            ("FINDING_TAGS_UNREACHABLE_DEPENDENCY", UNREACHABLE),
            ("FINDING_TAGS_POTENTIALLY_REACHABLE_FUNCTION", POTENTIALLY),
            (None, None),
        ], [(raw, v) for _t, raw, v in raw_and_verdicts(ENDOR, "endorlabs/endorlabs_many_vuln.json")])
        self.assertEqual(POTENTIALLY, reach.map_scanner_value(ENDOR, "FINDING_TAGS_REACHABLE_DEPENDENCY"))
        self.assertEqual(UNREACHABLE, reach.map_scanner_value(ENDOR, "FINDING_TAGS_UNREACHABLE_FUNCTION"))
        self.assertIsNone(reach.map_scanner_value(ENDOR, "FINDING_TAGS_POTENTIALLY_REACHABLE_DEPENDENCY"))

    def test_parser_mapping_qwiet(self):
        self.assertEqual([(True, STATIC), (True, STATIC), (False, None), (False, None), (False, None)],
                         [(raw, v) for _t, raw, v in raw_and_verdicts(QWIET, "qwiet/qwiet_many_vuln.json")])

    def test_parser_mapping_netrise(self):
        self.assertEqual([(True, STATIC), (False, None), (True, STATIC), (None, None), (None, None)],
                         [(raw, v) for _t, raw, v in raw_and_verdicts(NETRISE, "netrise/netrise_many_vuln.json")])
        self.assertIsNone(reach.map_scanner_value(NETRISE, "true"))  # only an explicit JSON true is evidence

    def test_parser_mapping_deepsource(self):
        rows = [(raw, v) for _t, raw, v in raw_and_verdicts(DEEPSOURCE, "deepsource/deepsource_many_vuln.json")]
        # Five code issues (no attribute), then four dependency vulnerabilities.
        self.assertEqual([(None, None)] * 5 + [("REACHABLE", STATIC), ("UNREACHABLE", UNREACHABLE), (None, None),
                                               (None, None)], rows)


class ResolveTest(DojoTestCase):
    def test_resolve_strongest_wins_manual_breaks_ties(self):
        now = timezone.now()
        self.assertEqual((Reachability.UNKNOWN, None, ""), reach.resolve([]))
        # Strength first: a scanner's Static beats a confident API Potentially and a manual Unreachable.
        self.assertEqual((STATIC, None, SNYK), reach.resolve([
            verdict("Runtime Agent", POTENTIALLY, kind=VerdictSourceKind.API, confidence=1.0),
            verdict(SNYK, STATIC),
            verdict("Manual", UNREACHABLE, kind=VerdictSourceKind.MANUAL, confidence=1.0),
        ]))
        # Equal strength: the manual verdict wins over a more confident or newer source.
        self.assertEqual((POTENTIALLY, 0.5, "Manual"), reach.resolve([
            verdict("Runtime Agent", POTENTIALLY, kind=VerdictSourceKind.API, confidence=1.0, observed=now),
            verdict("Manual", POTENTIALLY, kind=VerdictSourceKind.MANUAL, confidence=0.5,
                    observed=now - timedelta(days=3)),
            verdict(GOVULNCHECK, POTENTIALLY, observed=now),
        ]))
        # No manual verdict: the higher confidence, then the newest.
        self.assertEqual((UNREACHABLE, 0.9, SNYK), reach.resolve([
            verdict("Agent", UNREACHABLE, kind=VerdictSourceKind.API, confidence=0.7, observed=now),
            verdict(SNYK, UNREACHABLE, confidence=0.9, observed=now - timedelta(days=1)),
        ]))
        self.assertEqual((POTENTIALLY, 0.6, "Newer"), reach.resolve([
            verdict("Older", POTENTIALLY, kind=VerdictSourceKind.API, confidence=0.6, observed=now - timedelta(hours=1)),
            verdict("Newer", POTENTIALLY, kind=VerdictSourceKind.API, confidence=0.6, observed=now),
        ]))


class ReachabilityWorldTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.environment, _ = Development_Environment.objects.get_or_create(name="Development")

    def scanner_import(self, finding_ids, scan_type, raw_by_finding, *, test_id=None, reimport=False):
        """Run the post-import task the way the hook dispatches it."""
        return tasks.process_import(list(finding_ids), test_id=test_id or self.test_a.id, scan_type=scan_type,
                                    reimport=reimport, reachability=raw_by_finding)

    def run_import(self, importer_class, path, scan_type, **options):
        """A real import or reimport; the prioritization hook's dispatches are collected and then run."""
        path = Path(path) if Path(path).is_absolute() else get_unit_tests_scans_path("") / path
        with patch("dojo.pro.prioritization.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True), path.open(encoding="utf-8") as scan:
            result = importer_class(scan_type=scan_type, user=self.admin, lead=self.admin, environment=self.environment,
                                    minimum_severity="Info", active=True, verified=True, scan_date=None,
                                    close_old_findings=False, **options).process_scan(scan)
        self.assertTrue(dispatch.call_args_list, "the post-import hook dispatched nothing")
        self.dispatched = list(dispatch.call_args_list)
        for call in dispatch.call_args_list:
            task, *args = call.args
            self.assertIs(tasks.process_import, task)
            self.assertEqual(scan_type, call.kwargs["scan_type"])
            task(*args, **call.kwargs)
        return result[0]

    def engagement_on(self, product):
        return Engagement.objects.create(name=f"Reach {product.name}", product=product, target_start=timezone.now(),
                                         target_end=timezone.now())


class ReachabilityResolutionTest(ReachabilityWorldTest):
    maxDiff = None

    def test_manual_kept_until_stronger_scanner_verdict(self):
        finding = self.make_finding(self.test_a, "High")
        ReachabilityVerdict.objects.create(finding=finding, source="Manual", source_kind=VerdictSourceKind.MANUAL,
                                           verdict=POTENTIALLY, confidence=1.0, observed_at=timezone.now())
        reach.resolve_for([finding.id])
        self.assertEqual((POTENTIALLY, "Manual"), (finding.pro_risk_inputs.reachability,
                                                   finding.pro_risk_inputs.reachability_source))
        # A scanner verdict of the same strength does not replace it.
        self.scanner_import([finding.id], GOVULNCHECK, {finding.id: "package"})
        inputs = FindingRiskInputs.objects.get(finding=finding)
        self.assertEqual((POTENTIALLY, "Manual"), (inputs.reachability, inputs.reachability_source))
        # A stronger scanner verdict supersedes it; the manual row is kept.
        self.scanner_import([finding.id], GOVULNCHECK, {finding.id: "symbol"}, reimport=True)
        inputs.refresh_from_db()
        self.assertEqual((STATIC, GOVULNCHECK), (inputs.reachability, inputs.reachability_source))
        self.assertEqual({"Manual", GOVULNCHECK},
                         set(ReachabilityVerdict.objects.filter(finding=finding).values_list("source", flat=True)))

    def test_cluster_shares_verdicts(self):
        original = self.make_finding(self.test_a, "High", title="Original")
        duplicate = self.make_finding(self.test_a, "High", title="Duplicate")
        Finding.objects.filter(id=duplicate.id).update(duplicate=True, duplicate_finding=original, active=False)
        bystander = self.make_finding(self.test_a, "High", title="Bystander")
        ReachabilityVerdict.objects.create(finding=duplicate, source=SNYK, source_kind=VerdictSourceKind.SCANNER,
                                           verdict=STATIC, observed_at=timezone.now())
        # Resolving the original reads the duplicate's verdict, and writes both members.
        changed = reach.resolve_for([original.id])
        self.assertEqual({original.id, duplicate.id}, changed)
        self.assertEqual({original.id: STATIC, duplicate.id: STATIC},
                         dict(FindingRiskInputs.objects.values_list("finding_id", "reachability")))
        self.assertFalse(FindingRiskInputs.objects.filter(finding=bystander).exists())
        # A verdict on the original covers the duplicate too, resolved from either side.
        ReachabilityVerdict.objects.create(finding=original, source="Agent", source_kind=VerdictSourceKind.API,
                                           verdict=Reachability.REACHABLE_RUNTIME, confidence=1.0,
                                           observed_at=timezone.now())
        self.assertEqual({original.id, duplicate.id}, reach.resolve_for([duplicate.id]))
        self.assertEqual({Reachability.REACHABLE_RUNTIME},
                         set(FindingRiskInputs.objects.values_list("reachability", flat=True)))
        self.assertEqual(set(), reach.resolve_for([original.id, duplicate.id]))  # unchanged rows are not rewritten

    def test_reimport_retracts_source_verdict(self):
        engagement = self.engagement_on(self.asset_a)
        path = "snyk_issue_api/snyk_sca_scan_api_reachability.json"
        test = self.run_import(DefaultImporter, path, SNYK, engagement=engagement)
        findings = {f.title: f for f in Finding.objects.filter(test=test)}
        ace = findings["Arbitrary Code Execution"]
        dos = findings["Denial of Service (DoS)"]
        rows = dict(ReachabilityVerdict.objects.filter(source=SNYK).values_list("finding_id", "verdict"))
        self.assertEqual(3, len(rows))
        self.assertEqual((STATIC, POTENTIALLY), (rows[ace.id], rows[dos.id]))
        ReachabilityVerdict.objects.create(finding=ace, source="Manual", source_kind=VerdictSourceKind.MANUAL,
                                           verdict=UNREACHABLE, confidence=1.0, observed_at=timezone.now())

        # The same report, with Snyk no longer reporting reachability for the first issue.
        data = json.loads((get_unit_tests_scans_path("") / path).read_text(encoding="utf-8"))
        first = next(i for i in data["data"] if i["attributes"]["title"] == "Arbitrary Code Execution")
        for coordinate in first["attributes"]["coordinates"]:
            coordinate.pop("reachability", None)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump(data, handle)
        try:
            self.run_import(DefaultReImporter, handle.name, SNYK, test=test)
        finally:
            Path(handle.name).unlink()

        remaining = dict(ReachabilityVerdict.objects.filter(finding=ace).values_list("source", "verdict"))
        self.assertEqual({"Manual": UNREACHABLE}, remaining)  # the scanner row is gone, the manual one stays
        self.assertEqual(POTENTIALLY, ReachabilityVerdict.objects.get(finding=dos, source=SNYK).verdict)
        self.assertEqual(2, ReachabilityVerdict.objects.filter(source=SNYK).count())
        inputs = FindingRiskInputs.objects.get(finding=ace)
        self.assertEqual((UNREACHABLE, "Manual"), (inputs.reachability, inputs.reachability_source))

    def snyk_report(self, edits, *, ignored=()):
        """
        The Snyk reachability sample as a temp file, with {title: new reachability or None (removed)} applied and
        the ``ignored`` titles marked ignored in Snyk (imported as false positives).
        """
        data = json.loads((get_unit_tests_scans_path("") / SNYK_SAMPLE).read_text(encoding="utf-8"))
        edits = {title.lower(): value for title, value in edits.items()}
        ignored = {title.lower() for title in ignored}
        for issue in data["data"]:
            title = issue["attributes"]["title"].lower()
            if title in ignored:
                issue["attributes"]["ignored"] = True
            if title in edits:
                for coordinate in issue["attributes"]["coordinates"]:
                    coordinate.pop("reachability", None)
                    if edits[title] is not None:
                        coordinate["reachability"] = edits[title]
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")  # noqa: SIM115
        with handle:
            json.dump(data, handle)
        self.addCleanup(Path(handle.name).unlink)
        return handle.name

    def snyk_rows(self, test):
        return {f.title: ReachabilityVerdict.objects.filter(finding=f, source=SNYK).values_list("verdict", flat=True).first()
                for f in Finding.objects.filter(test=test)}

    @override_settings(IMPORT_REIMPORT_MATCH_BATCH_SIZE=1, IMPORT_REIMPORT_DEDUPE_BATCH_SIZE=1)
    def test_chunked_reimport_keeps_later_chunk_verdicts(self):
        test = self.run_import(DefaultImporter, SNYK_SAMPLE, SNYK, engagement=self.engagement_on(self.asset_a))
        self.assertEqual({ACE: STATIC, DOS: POTENTIALLY, INJECTION: UNREACHABLE, NONE_REPORTED: None},
                         self.snyk_rows(test))
        # The third issue is a false positive here and ignored in Snyk's next report: on reimport the matching status
        # makes the reimporter skip it (untouched, no post-processing), so this pass records no evidence for it.
        Finding.objects.filter(test=test, title=INJECTION).update(false_p=True, active=False, verified=False)
        # One finding per post-import task: the reimport's four findings land in four chunks. The first issue no
        # longer asserts reachability, the second changed, the third still asserts its unchanged value.
        report = self.snyk_report({ACE: None, DOS: "reachable"}, ignored={INJECTION})
        with patch.object(signals, "IMPORT_TASK_CHUNK", 1):
            self.run_import(DefaultReImporter, report, SNYK, test=test)
        self.assertEqual(4, len(self.dispatched))
        self.assertEqual({ACE: None, DOS: STATIC, INJECTION: UNREACHABLE, NONE_REPORTED: None}, self.snyk_rows(test))
        # Each task carried, for its own finding only, the value or the explicit "no reachability" marker; the
        # skipped finding's task carried nothing for it, so its verdict was neither refreshed nor retracted.
        by_finding = {f.title: f.id for f in Finding.objects.filter(test=test)}
        slices = {tuple(call.args[1]): call.kwargs["reachability"] for call in self.dispatched}
        self.assertEqual({(by_finding[ACE],): {by_finding[ACE]: None},
                          (by_finding[DOS],): {by_finding[DOS]: ["reachable"]},
                          (by_finding[INJECTION],): {},
                          (by_finding[NONE_REPORTED],): {by_finding[NONE_REPORTED]: None}}, slices)

    def test_second_pass_does_not_reuse_first_pass_evidence(self):
        test = self.run_import(DefaultImporter, SNYK_SAMPLE, SNYK, engagement=self.engagement_on(self.asset_a))
        importer = DefaultReImporter(test=test, scan_type=SNYK, user=self.admin, lead=self.admin,
                                     environment=self.environment, minimum_severity="Info", active=True,
                                     verified=True, scan_date=None, close_old_findings=False)
        for path, expected in ((get_unit_tests_scans_path("") / SNYK_SAMPLE, STATIC), (self.snyk_report({ACE: None}), None)):
            with patch("dojo.pro.prioritization.signals.dojo_dispatch_task") as dispatch, \
                    self.captureOnCommitCallbacks(execute=True), Path(path).open(encoding="utf-8") as scan:
                importer.process_scan(scan)
            for call in dispatch.call_args_list:
                task, *args = call.args
                task(*args, **call.kwargs)
            self.assertFalse(importer.__dict__.get("_pro_reachability"), "the pass's evidence must not stay on the importer")
            self.assertEqual(expected, self.snyk_rows(test)[ACE])
        self.assertEqual({DOS: POTENTIALLY, INJECTION: UNREACHABLE},
                         {k: v for k, v in self.snyk_rows(test).items() if k in {DOS, INJECTION}})

    def test_sweep_keeps_manual(self):
        now = timezone.now()
        old, fresh = self.make_finding(self.test_a, "High", title="Old"), self.make_finding(self.test_a, "High")
        rows = {
            "old_scanner": ReachabilityVerdict.objects.create(finding=old, source=SNYK, verdict=STATIC,
                                                              source_kind=VerdictSourceKind.SCANNER, observed_at=now),
            "old_api": ReachabilityVerdict.objects.create(finding=old, source="Agent", verdict=POTENTIALLY,
                                                          source_kind=VerdictSourceKind.API, confidence=1.0,
                                                          observed_at=now),
            "old_manual": ReachabilityVerdict.objects.create(finding=fresh, source="Manual", verdict=POTENTIALLY,
                                                             source_kind=VerdictSourceKind.MANUAL, confidence=1.0,
                                                             observed_at=now),
            "fresh_scanner": ReachabilityVerdict.objects.create(finding=fresh, source=GOVULNCHECK, verdict=POTENTIALLY,
                                                                source_kind=VerdictSourceKind.SCANNER, observed_at=now),
        }
        ReachabilityVerdict.objects.filter(id__in=[rows["old_scanner"].id, rows["old_api"].id,
                                                   rows["old_manual"].id]).update(updated=now - timedelta(days=31))
        reach.resolve_for([old.id, fresh.id])
        self.assertEqual(STATIC, FindingRiskInputs.objects.get(finding=old).reachability)

        with patch.dict(os.environ, {"DD_REACHABILITY_STALENESS_DAYS": "30"}):
            result = tasks.sweep_reachability()
        self.assertEqual({"swept": 1, "resolved_changed": 1}, result)
        self.assertEqual({"old_manual", "fresh_scanner"},
                         {name for name, row in rows.items() if ReachabilityVerdict.objects.filter(id=row.id).exists()})
        # The swept finding goes back to Unknown; the manual verdict still wins its tie on the other one.
        self.assertEqual(Reachability.UNKNOWN, FindingRiskInputs.objects.get(finding=old).reachability)
        self.assertEqual("Manual", FindingRiskInputs.objects.get(finding=fresh).reachability_source)
        event = DiagnosticEvent.objects.filter(provider="Reachability", operation="sweep").latest("id")
        self.assertEqual(1, event.detail["findings_swept"])

    def test_staleness_settings_read_at_call_time(self):
        now = timezone.now()
        finding = self.make_finding(self.test_a, "High")
        snyk = ReachabilityVerdict.objects.create(finding=finding, source=SNYK, verdict=STATIC, observed_at=now,
                                                  source_kind=VerdictSourceKind.SCANNER)
        go = ReachabilityVerdict.objects.create(finding=finding, source=GOVULNCHECK, verdict=STATIC, observed_at=now,
                                                source_kind=VerdictSourceKind.SCANNER)
        ReachabilityVerdict.objects.filter(id__in=[snyk.id, go.id]).update(updated=now - timedelta(days=10))
        with patch.dict(os.environ, {"DD_REACHABILITY_STALENESS_DAYS": "30",
                                     "DD_REACHABILITY_SOURCE_STALENESS_DAYS": "{not json"}):
            self.assertEqual((30, {}), (reachability_staleness_days(), reachability_source_staleness_days()))
            self.assertEqual(set(), reach.sweep_stale(now))
        with patch.dict(os.environ, {"DD_REACHABILITY_SOURCE_STALENESS_DAYS": json.dumps({SNYK: 5})}):
            self.assertEqual({SNYK: 5}, reachability_source_staleness_days())
            self.assertEqual({finding.id}, reach.sweep_stale(now))
        self.assertEqual([GOVULNCHECK], list(ReachabilityVerdict.objects.values_list("source", flat=True)))
        with patch.dict(os.environ, {"DD_REACHABILITY_STALENESS_DAYS": "7"}):
            self.assertEqual({finding.id}, reach.sweep_stale(now))
        self.assertFalse(ReachabilityVerdict.objects.exists())

    def test_post_import_handler_passes_reachability_slices(self):
        event = ImportEvent(test_id=self.test_a.id, product_id=self.asset_a.id, test_import_id=None, reimport=True,
                            user_id=self.admin.id, new_finding_ids=(5,), untouched_finding_ids=(3, 4),
                            scan_type=SNYK, reachability={3: ["reachable"], 99: ["package"]})
        with patch("dojo.pro.prioritization.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            signals.on_import(event)
        dispatch.assert_called_once()
        self.assertEqual((tasks.process_import, [3, 4, 5]), dispatch.call_args.args)
        self.assertEqual({"test_id": self.test_a.id, "scan_type": SNYK, "reimport": True,
                          "reachability": {3: ["reachable"]}}, dispatch.call_args.kwargs)
        # A scan type the table does not map carries nothing.
        with patch("dojo.pro.prioritization.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            signals.on_import(ImportEvent(test_id=self.test_a.id, product_id=self.asset_a.id, test_import_id=None,
                                          reimport=False, user_id=None, new_finding_ids=(5,), scan_type="ZAP Scan",
                                          reachability={5: "symbol"}))
        self.assertEqual({}, dispatch.call_args.kwargs)


class ReachabilityScoringTest(ReachabilityWorldTest):
    def test_import_scores_reachability_floor(self):
        product = Product.objects.create(name="Reach Asset", prod_type=self.prod_type, description="r")
        engine = self.make_engine("Reach Floor", low_risk_threshold=10.0, medium_risk_threshold=20.0,
                                  needs_action_risk_threshold=1000.0, urgent_risk_threshold=2000.0,
                                  reachable_risk_floor=RiskBand.NEEDS_ACTION)
        ProductPrioritization.objects.create(product=product, engine=engine)
        engagement = self.engagement_on(product)
        go_test = self.run_import(DefaultImporter, "govulncheck/many_vulns_new_version.json", GOVULNCHECK,
                                  engagement=engagement)
        snyk_test = self.run_import(DefaultImporter, "snyk_issue_api/snyk_sca_scan_api_reachability.json", SNYK,
                                    engagement=engagement)

        go_finding = Finding.objects.get(test=go_test)
        row = ReachabilityVerdict.objects.get(finding=go_finding)
        self.assertEqual((GOVULNCHECK, VerdictSourceKind.SCANNER, STATIC, None, go_test.id, {"value": "symbol"}),
                         (row.source, row.source_kind, row.verdict, row.confidence, row.test_id, row.detail))
        self.assertEqual(STATIC, FindingRiskInputs.objects.get(finding=go_finding).reachability)
        priority = FindingPriority.objects.get(finding=go_finding)
        self.assertEqual("reachable_static", priority.factors["reachability"]["value"])
        self.assertGreater(priority.factors["reachability"]["points"], 0)
        self.assertEqual(["reachable_floor"], [a["rule"] for a in priority.factors["adjustments"]])
        self.assertEqual(RiskBand.NEEDS_ACTION, priority.risk)

        snyk = {f.title: f for f in Finding.objects.filter(test=snyk_test)}
        mapped = dict(ReachabilityVerdict.objects.filter(finding__test=snyk_test).values_list("finding__title", "verdict"))
        self.assertEqual({"Arbitrary Code Execution": STATIC, "Denial of Service (DoS)": POTENTIALLY}, {
            k: v for k, v in mapped.items() if not k.startswith("Improper")})
        unreachable = next(f for t, f in snyk.items() if t.startswith("Improper"))
        self.assertEqual((UNREACHABLE, SCANNER_UNREACHABLE_CONFIDENCE),
                         FindingRiskInputs.objects.filter(finding=unreachable)
                         .values_list("reachability", "reachability_confidence").get())
        # Potentially Reachable earns points but no floor; no report value means no row and no points.
        potential = FindingPriority.objects.get(finding=snyk["Denial of Service (DoS)"])
        self.assertGreater(potential.factors["reachability"]["points"], 0)
        self.assertNotIn("reachable_floor", [a["rule"] for a in potential.factors["adjustments"]])
        silent = snyk["No Reachability Reported"]
        self.assertFalse(FindingRiskInputs.objects.filter(finding=silent).exists())
        self.assertEqual(("unknown", 0.0), (FindingPriority.objects.get(finding=silent).factors["reachability"]["value"],
                                            FindingPriority.objects.get(finding=silent).factors["reachability"]["points"]))

    def test_ceiling_needs_confidence_and_skips_kev(self):
        engine = self.make_engine("Ceiling", unreachable_risk_ceiling=RiskBand.LOW, unreachable_ceiling_min_confidence=0.8)
        ProductPrioritization.objects.create(product=self.asset_b, engine=engine)
        scanner = self.make_finding(self.test_b, "Critical", title="Scanner unreachable")
        weak = self.make_finding(self.test_b, "Critical", title="API unreachable, low confidence")
        kev = self.make_finding(self.test_b, "Critical", title="Unreachable but exploited", known_exploited=True)
        reach.ingest(self.test_b.id, SNYK, reach.evidence_for(SNYK, {scanner.id: ["no-path-found"],
                                                                     kev.id: ["no-path-found"]}),
                     [scanner.id, kev.id], reimport=False)
        ReachabilityVerdict.objects.create(finding=weak, source="Agent", source_kind=VerdictSourceKind.API,
                                           verdict=UNREACHABLE, confidence=0.5, observed_at=timezone.now())
        tasks.recalculate_reachability([scanner.id, weak.id, kev.id])

        capped = FindingPriority.objects.get(finding=scanner)
        self.assertEqual(RiskBand.LOW, capped.risk)
        self.assertEqual(["unreachable_ceiling"], [a["rule"] for a in capped.factors["adjustments"]])
        self.assertIn("90% confidence", capped.factors["adjustments"][0]["reason"])
        self.assertNotEqual(RiskBand.LOW, FindingPriority.objects.get(finding=weak).risk)
        exploited = FindingPriority.objects.get(finding=kev)
        self.assertNotIn("unreachable_ceiling", [a["rule"] for a in exploited.factors["adjustments"]])
        self.assertIn(exploited.risk, (RiskBand.NEEDS_ACTION, RiskBand.URGENT))


class ReachabilityApiTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ReachabilityWorldTest):
    URL = "/api/v2/reachability/verdicts/"

    def setUp(self):
        super().setUp()
        self.client = APIClient()
        self.finding_a = self.make_finding(self.test_a, "High", title="A")
        self.finding_b = self.make_finding(self.test_b, "High", title="B")

    def post(self, user, **body):
        self.client.force_authenticate(user=user)
        payload = {"finding": self.finding_a.id, "source": "Runtime Agent", "verdict": "reachable_runtime"}
        payload.update(body)
        with patch("dojo.pro.prioritization.api.views.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(self.URL, payload, format="json")
        return response, dispatch

    def test_api_post_authorization(self):
        self.assertEqual("/api/v2/reachability/verdicts/", reverse("pro_reachability_verdicts"))
        # Finding_Edit user: 201, the row, the resolution; the task resolves and rescores.
        response, dispatch = self.post(self.reader, confidence=0.75, detail={"trace": ["main", "parse"],
                                                                            "api_key": "s3cr3t"},
                                       analyzed_commit="abc123")
        self.assertEqual(201, response.status_code, response.content)
        body = response.json()
        self.assertEqual(("Runtime Agent", "api", "reachable_runtime", 0.75, "abc123", {"trace": ["main", "parse"]}),
                         (body["source"], body["source_kind"], body["verdict"], body["confidence"],
                          body["analyzed_commit"], body["detail"]))
        self.assertEqual({"verdict": "reachable_runtime", "confidence": 0.75, "source": "Runtime Agent"},
                         body["resolved"])
        self.assertFalse(FindingRiskInputs.objects.exists())  # the request itself never writes the resolution
        dispatch.assert_called_once()
        task, ids = dispatch.call_args.args
        self.assertIs(tasks.recalculate_reachability, task)
        task(ids)
        self.assertEqual(Reachability.REACHABLE_RUNTIME, self.finding_a.pro_risk_inputs.reachability)
        self.assertEqual("reachable_runtime", FindingPriority.objects.get(finding=self.finding_a)
                         .factors["reachability"]["value"])
        # The same source again updates its row.
        response, _ = self.post(self.reader, verdict="unreachable")
        self.assertEqual(201, response.status_code)
        row = ReachabilityVerdict.objects.get(finding=self.finding_a)
        self.assertEqual((UNREACHABLE, 1.0, self.reader.id), (row.verdict, row.confidence, row.created_by_id))

        # A user who may view but not edit the finding: 403. In this fork asset members may edit, so the OSS
        # permission helper is faked to refuse Finding_Edit only.
        real = oss_authorization.user_has_permission

        def view_only(user, obj, permission):
            return False if permission == Permissions.Finding_Edit else real(user, obj, permission)

        with patch("dojo.pro.prioritization.api.views.user_has_permission", side_effect=view_only):
            response, dispatch = self.post(self.reader, source="Other Agent")
        self.assertEqual(403, response.status_code)
        dispatch.assert_not_called()
        # A finding outside the user's scope: 404, as for a missing one.
        for finding_id in (self.finding_b.id, 999999):
            response, dispatch = self.post(self.reader, finding=finding_id, source="Other Agent")
            self.assertEqual(404, response.status_code)
        # Reserved or invalid values: 400.
        for body in ({"source": "Manual"}, {"source": " manual "}, {"verdict": "unknown"}, {"source": SNYK},
                     {"detail": {"blob": "x" * 5000}}, {"confidence": 1.5}):
            response, _ = self.post(self.admin, **body)
            self.assertEqual(400, response.status_code, body)
        self.assertEqual(["Runtime Agent"], list(ReachabilityVerdict.objects.values_list("source", flat=True)))
        # Anonymous: refused.
        self.client.force_authenticate(user=None)
        self.assertIn(self.client.post(self.URL, {"finding": self.finding_a.id}, format="json").status_code, (401, 403))

    def test_api_list_is_scoped(self):
        for finding in (self.finding_a, self.finding_b):
            ReachabilityVerdict.objects.create(finding=finding, source="Agent", source_kind=VerdictSourceKind.API,
                                               verdict=STATIC, confidence=1.0, observed_at=timezone.now())
        self.client.force_authenticate(user=self.reader)
        self.assertEqual([self.finding_a.id], [r["finding"] for r in self.client.get(self.URL).json()["results"]])
        self.assertEqual([], self.client.get(self.URL, {"finding": self.finding_b.id}).json()["results"])
        self.assertEqual(400, self.client.get(self.URL, {"finding": "x"}).status_code)
        self.client.force_authenticate(user=self.outsider)
        self.assertEqual(0, self.client.get(self.URL).json()["count"])
        self.client.force_authenticate(user=self.admin)
        self.assertEqual(2, self.client.get(self.URL).json()["count"])

    def test_finding_list_issues_no_reachability_queries(self):
        """The finding API carries no reachability fields (needs owner decision), so its list never reads them."""
        for i in range(6):
            finding = self.make_finding(self.test_a, "Low", title=f"Batch {i}")
            ReachabilityVerdict.objects.create(finding=finding, source=SNYK, verdict=STATIC, observed_at=timezone.now(),
                                               source_kind=VerdictSourceKind.SCANNER)
        reach.resolve_for(ReachabilityVerdict.objects.values_list("finding_id", flat=True))
        self.client.force_authenticate(user=self.admin)
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get("/api/v2/findings/?limit=5")
        self.assertEqual(200, response.status_code)
        self.assertEqual([], [q["sql"] for q in queries
                              if "findingriskinputs" in q["sql"].lower() or "reachabilityverdict" in q["sql"].lower()])
        self.assertNotIn("reachability", response.json()["results"][0])


class ReachabilityDisplayTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ReachabilityWorldTest):
    def setUp(self):
        super().setUp()
        self.finding = self.make_finding(self.test_a, "High", title="Shown")

    def render_panel(self, finding):
        request = RequestFactory().get("/")
        request.user = self.admin
        return Template("{% load pro_prioritization %}{% finding_risk_panel finding %}").render(
            Context({"finding": finding, "request": request}))

    def test_detail_card_get_has_no_writes(self):
        self.assertIn("No reachability evidence reported by scanners.", self.render_panel(self.finding))
        ReachabilityVerdict.objects.create(finding=self.finding, source=SNYK, verdict=UNREACHABLE,
                                           confidence=SCANNER_UNREACHABLE_CONFIDENCE, observed_at=timezone.now(),
                                           source_kind=VerdictSourceKind.SCANNER)
        ReachabilityVerdict.objects.create(finding=self.finding, source=GOVULNCHECK, verdict=POTENTIALLY,
                                           observed_at=timezone.now(), source_kind=VerdictSourceKind.SCANNER)
        self.client.force_login(self.admin)
        url = reverse("view_finding", args=[self.finding.id])
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        # pghistory prefixes writes with "SELECT set_config(...);", so look for the statement anywhere.
        writes = [q["sql"] for q in queries if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]
        self.assertEqual([], writes)
        self.assertFalse(FindingRiskInputs.objects.exists())
        self.assertContains(response, "Reachability Sources")
        self.assertContains(response, 'data-pro-reachability-resolved="unknown"')
        self.assertContains(response, "Resolution pending")
        self.assertContains(response, '90% <span class="text-xs text-text-muted">(default for scanner verdicts)</span>',
                            html=False)
        self.assertContains(response, 'title="The source reported no confidence"')
        self.assertNotContains(response, "data-pro-reachability-applies")

        # Once the background resolution ran, the winning source carries the check and the resolved tag shows.
        reach.resolve_for([self.finding.id])
        response = self.client.get(url)
        self.assertContains(response, f'data-pro-reachability-source="{GOVULNCHECK}" data-pro-reachability-applies')
        self.assertContains(response, 'data-pro-reachability-resolved="potentially_reachable"')
        self.assertContains(response, '<span class="dd-tag dd-tag--medium">Potentially Reachable</span>', count=2)
        self.assertNotContains(response, "Resolution pending")

    def test_detail_card_query_bound(self):
        def count(finding):
            with CaptureQueriesContext(connection) as ctx:
                self.render_panel(finding)
            return len(ctx.captured_queries)

        one = self.make_finding(self.test_a, "High", title="One source")
        ReachabilityVerdict.objects.create(finding=one, source=SNYK, verdict=STATIC, observed_at=timezone.now(),
                                           source_kind=VerdictSourceKind.SCANNER)
        many = self.make_finding(self.test_a, "High", title="Many sources")
        for i in range(3):
            duplicate = self.make_finding(self.test_a, "High", title=f"Dup {i}")
            Finding.objects.filter(id=duplicate.id).update(duplicate=True, duplicate_finding=many)
            ReachabilityVerdict.objects.create(finding=duplicate, source=f"Agent {i}", verdict=POTENTIALLY,
                                               confidence=0.5, analyzed_commit=f"c{i}", observed_at=timezone.now(),
                                               source_kind=VerdictSourceKind.API)
        for source in (SNYK, GOVULNCHECK, "Manual"):
            ReachabilityVerdict.objects.create(finding=many, source=source, verdict=STATIC, observed_at=timezone.now(),
                                               source_kind=VerdictSourceKind.MANUAL if source == "Manual"
                                               else VerdictSourceKind.SCANNER)
        reach.resolve_for([one.id, many.id])
        many.refresh_from_db()
        self.assertIn("on a duplicate of this finding", self.render_panel(many))
        self.assertEqual(count(one), count(many))


class ReachabilityFilterTest(ReachabilityWorldTest):
    def test_filter_unknown_includes_rowless(self):
        class Filter(FilterSet):
            reachability = reachability_filter()

            class Meta:
                model = Finding
                fields = []

        rowless = self.make_finding(self.test_a, "High", title="Rowless")
        unknown_row = self.make_finding(self.test_a, "High", title="Unknown row")
        static = self.make_finding(self.test_a, "High", title="Static")
        unreachable = self.make_finding(self.test_a, "High", title="Unreachable")
        FindingRiskInputs.objects.create(finding=unknown_row, reachability=Reachability.UNKNOWN)
        FindingRiskInputs.objects.create(finding=static, reachability=STATIC)
        FindingRiskInputs.objects.create(finding=unreachable, reachability=UNREACHABLE)
        base = Finding.objects.filter(test=self.test_a)

        def ids(*values):
            return set(Filter({"reachability": list(values)}, queryset=base).qs.values_list("id", flat=True))

        self.assertEqual({rowless.id, unknown_row.id}, ids("unknown"))
        self.assertEqual({rowless.id, unknown_row.id, static.id}, ids("unknown", "reachable_static"))
        self.assertEqual({unreachable.id}, ids("unreachable"))
        self.assertEqual({rowless.id, unknown_row.id, static.id, unreachable.id}, ids())
        self.assertFalse(Filter({"reachability": ["sometimes"]}, queryset=base).is_valid())


class ReachabilityListFilterTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ReachabilityWorldTest):

    """The Reachability filter wired into the OSS finding lists (FindingFilterHelper and ApiFindingFilter)."""

    API_URL = "/api/v2/findings/"

    def setUp(self):
        super().setUp()
        self.rowless = self.make_finding(self.test_a, "High", title="Rowless")
        self.by_value = {}
        for value in (Reachability.REACHABLE_RUNTIME, STATIC, POTENTIALLY, UNREACHABLE, Reachability.UNKNOWN):
            finding = self.make_finding(self.test_a, "High", title=f"A {value}")
            FindingRiskInputs.objects.create(finding=finding, reachability=value)
            self.by_value[value] = finding
        # Asset B is outside the reader's scope: one finding per value, and one without a row.
        self.other = [self.make_finding(self.test_b, "High", title="B rowless")]
        for value in Reachability.values:
            finding = self.make_finding(self.test_b, "High", title=f"B {value}")
            FindingRiskInputs.objects.create(finding=finding, reachability=value)
            self.other.append(finding)
        self.api = APIClient()

    def expected(self, *values):
        ids = {self.by_value[value].id for value in values}
        if Reachability.UNKNOWN in values:
            ids.add(self.rowless.id)
        return ids

    def ui_ids(self, user, *values):
        self.client.force_login(user)
        response = self.client.get(reverse("open_findings"), {"reachability": list(values), "page_size": 100})
        self.assertEqual(200, response.status_code)
        return {finding.id for finding in response.context["findings"]}

    def api_get(self, user, *values):
        self.api.force_authenticate(user=user)
        return self.api.get(self.API_URL, {"reachability": list(values), "limit": 100})

    def api_ids(self, user, *values):
        response = self.api_get(user, *values)
        self.assertEqual(200, response.status_code, response.content)
        return {row["id"] for row in response.json()["results"]}

    def test_finding_list_ui_filters_by_reachability(self):
        for value in Reachability.values:
            self.assertEqual(self.expected(value), self.ui_ids(self.reader, value), value)
        self.assertEqual(self.expected(Reachability.UNKNOWN, STATIC), self.ui_ids(self.reader, "unknown", STATIC))
        # Unscoped users see asset B's findings for the same value; the reader never does.
        b_ids = {finding.id for finding in self.other}
        self.assertEqual(set(), self.ui_ids(self.reader, *Reachability.values) & b_ids)
        self.assertEqual(2, len(self.ui_ids(self.admin, "unknown") & b_ids))
        self.assertEqual(set(), self.ui_ids(self.outsider, *Reachability.values))

    def test_finding_list_api_filters_by_reachability(self):
        for value in Reachability.values:
            self.assertEqual(self.expected(value), self.api_ids(self.reader, value), value)
        self.assertEqual(self.expected(Reachability.UNKNOWN, STATIC), self.api_ids(self.reader, "unknown", STATIC))
        b_ids = {finding.id for finding in self.other}
        self.assertEqual(set(), self.api_ids(self.reader, *Reachability.values) & b_ids)
        self.assertEqual(2, len(self.api_ids(self.admin, "unknown") & b_ids))
        self.assertEqual(set(), self.api_ids(self.outsider, *Reachability.values))
        self.assertEqual(400, self.api_get(self.reader, "sometimes").status_code)

    def test_finding_list_reachability_filter_query_bound(self):
        """
        The filter is a join in the list query, never a query per finding.

        The UI list issues the same number of queries however many findings match; the API list's own row
        serialization costs queries per returned row (OSS), so there only the queries that read the reachability
        table are counted, and they stay the same.
        """
        def reach_queries(queries):
            return [q["sql"] for q in queries if "findingriskinputs" in q["sql"].lower()]

        def counts():
            with CaptureQueriesContext(connection) as api:
                response = self.api_get(self.admin, STATIC, "unknown")
            self.assertEqual(200, response.status_code)
            self.client.force_login(self.admin)
            with CaptureQueriesContext(connection) as ui:
                response = self.client.get(reverse("open_findings"), {"reachability": [STATIC, "unknown"]})
            self.assertEqual(200, response.status_code)
            return len(reach_queries(api)), len(ui), len(reach_queries(ui)), response.context["findings"].paginator.count

        self.api_get(self.admin, STATIC)  # warm caches
        api_reach, ui_total, ui_reach, matched = counts()
        for i in range(6):
            finding = self.make_finding(self.test_a, "High", title=f"More {i}")
            if i % 2:
                FindingRiskInputs.objects.create(finding=finding, reachability=STATIC)
        self.assertEqual((api_reach, ui_total, ui_reach, matched + 6), counts())
        self.assertLessEqual(api_reach, 2)  # the count query and the page query
