"""EPSS / CISA KEV enrichment: parsing fixture payloads, failure semantics, projection (no network)."""
import gzip
import json
from unittest import TestCase
from unittest.mock import patch

from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.prioritization import enrichment, tasks
from dojo.pro.prioritization.constants import DEFAULT_EPSS_URL, DEFAULT_KEV_URL, RiskBand
from dojo.pro.prioritization.models import FindingEnrichmentSettings, FindingPriority
from dojo.vulnerability.models import Vulnerability
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

EPSS_CSV = (
    "#model_version:v2026.06.15,score_date:2026-10-26T12:03:22Z\n"
    "cve,epss,percentile\n"
    "CVE-2024-0001,0.94320,0.99910\n"
    "CVE-2024-0002,0.00040,0.12000\n"
    "CVE-2024-0003,not-a-number,0.5\n"
    "CVE-2024-0004,1.7,0.5\n"
)
KEV_DOC = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.10.26",
    "dateReleased": "2026-10-26T22:24:24.6101Z",
    "count": 2,
    "vulnerabilities": [
        {"cveID": "CVE-2024-0001", "dateAdded": "2024-08-27", "dueDate": "2024-09-17",
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2023-9999", "dateAdded": "2023-01-02", "dueDate": "2023-01-23",
         "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "not-a-cve"},
    ],
}


def epss_gz():
    return gzip.compress(EPSS_CSV.encode())


def kev_json():
    return json.dumps(KEV_DOC).encode()


class ParsingTest(TestCase):
    def test_epss_gzip_parses_valid_rows_only(self):
        scores, meta = enrichment.parse_epss(epss_gz(), min_rows=1)
        self.assertEqual({"CVE-2024-0001": (0.9432, 0.9991), "CVE-2024-0002": (0.0004, 0.12)}, scores)
        self.assertEqual(2, meta["rows"])
        self.assertEqual("v2026.06.15", meta["model_version"])

    def test_epss_plain_csv_and_wanted_filter(self):
        scores, _meta = enrichment.parse_epss(EPSS_CSV.encode(), min_rows=1, wanted={"CVE-2024-0002"})
        self.assertEqual(["CVE-2024-0002"], list(scores))

    def test_epss_truncated_feed_is_rejected(self):
        with self.assertRaisesRegex(enrichment.FeedError, "truncated"):
            enrichment.parse_epss(epss_gz())  # 2 rows < MIN_EPSS_ROWS

    def test_epss_bad_header_and_bad_gzip(self):
        with self.assertRaisesRegex(enrichment.FeedError, "header"):
            enrichment.parse_epss(b"id,score\nCVE-1,0.1\n", min_rows=1)
        with self.assertRaisesRegex(enrichment.FeedError, "gzip"):
            enrichment.parse_epss(b"\x1f\x8bnot really gzip", min_rows=1)

    def test_kev_parses_catalog(self):
        catalog, meta = enrichment.parse_kev(kev_json(), min_entries=1)
        self.assertEqual({"CVE-2024-0001", "CVE-2023-9999"}, set(catalog))
        self.assertTrue(catalog["CVE-2024-0001"]["ransomware"])
        self.assertFalse(catalog["CVE-2023-9999"]["ransomware"])
        self.assertEqual("2024-08-27", catalog["CVE-2024-0001"]["date_added"].isoformat())
        self.assertEqual("2026.10.26", meta["catalog_version"])

    def test_kev_rejects_garbage_and_incomplete_catalogs(self):
        with self.assertRaisesRegex(enrichment.FeedError, "JSON"):
            enrichment.parse_kev(b"<html>maintenance</html>")
        with self.assertRaisesRegex(enrichment.FeedError, "vulnerabilities"):
            enrichment.parse_kev(b'{"title": "x"}')
        with self.assertRaisesRegex(enrichment.FeedError, "incomplete"):
            enrichment.parse_kev(kev_json())  # 2 CVEs < MIN_KEV_ENTRIES

    def test_private_hosts_are_refused_before_any_request(self):
        with self.assertRaises(enrichment.FeedError):
            enrichment.download_bytes("https://127.0.0.1/feed.json")
        self.assertFalse(enrichment.probe("http://169.254.169.254/latest/meta-data")["ok"])


def fake_fetch(epss=None, kev=None):
    def fetch(url):
        if url == DEFAULT_EPSS_URL:
            if isinstance(epss, Exception):
                raise epss
            return epss
        if isinstance(kev, Exception):
            raise kev
        return kev
    return fetch


@patch.object(enrichment, "MIN_EPSS_ROWS", 1)
@patch.object(enrichment, "MIN_KEV_ENTRIES", 1)
class SyncTest(ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.listed = cls.make_finding(cls.test_a, "Low", cves=["CVE-2024-0001"])
        cls.unlisted = cls.make_finding(cls.test_a, "Medium", cves=["CVE-2024-0002"], known_exploited=True,
                                        kev_date="2020-01-01")
        cls.no_cve = cls.make_finding(cls.test_b, "High", cves=["GHSA-aaaa-bbbb-cccc"], epss_score=0.5,
                                      epss_percentile=0.9)
        FindingEnrichmentSettings.objects.filter(pk=1).update(epss_lookup_enabled=True, kev_lookup_enabled=True)

    def run_sync(self, **fetch):
        with patch.object(enrichment, "download_bytes", side_effect=fake_fetch(**fetch)):
            return tasks.sync_enrichment(trigger="ui")

    def test_full_sync_updates_registry_projects_and_rescores(self):
        outcome = self.run_sync(epss=epss_gz(), kev=kev_json())
        self.assertTrue(outcome["epss"]["ok"])
        self.assertTrue(outcome["kev"]["ok"])
        v1 = Vulnerability.objects.get(vulnerability_id="CVE-2024-0001")
        self.assertEqual((0.9432, True, True), (v1.epss_score, v1.known_exploited, v1.ransomware_used))
        self.assertEqual("2024-09-17", v1.kev_due_date.isoformat())
        self.assertIsNotNone(v1.enrichment_updated)
        v2 = Vulnerability.objects.get(vulnerability_id="CVE-2024-0002")
        self.assertIsNotNone(v2.known_exploited)  # looked up ...
        self.assertFalse(v2.known_exploited)  # ... and not listed
        self.assertIsNone(Vulnerability.objects.get(vulnerability_id="GHSA-aaaa-bbbb-cccc").known_exploited)

        self.listed.refresh_from_db()
        self.assertEqual((0.9432, True, True), (self.listed.epss_score, self.listed.known_exploited,
                                                self.listed.ransomware_used))
        self.assertEqual("2024-08-27", self.listed.kev_date.isoformat())
        self.unlisted.refresh_from_db()
        self.assertEqual((False, None), (self.unlisted.known_exploited, self.unlisted.kev_date))  # cleared by feed
        self.no_cve.refresh_from_db()
        self.assertEqual((0.5, 0.9), (self.no_cve.epss_score, self.no_cve.epss_percentile))  # no CVE: untouched

        self.assertEqual(RiskBand.NEEDS_ACTION, FindingPriority.objects.get(finding=self.listed).risk)
        config = FindingEnrichmentSettings.objects.get(pk=1)
        self.assertEqual(("success", "success"), (config.epss_last_status, config.kev_last_status))
        self.assertEqual((2, 2), (config.epss_last_records, config.kev_last_records))
        events = DiagnosticEvent.objects.filter(operation="sync").order_by("provider")
        self.assertEqual(["CISA KEV", "EPSS"], [e.provider for e in events])
        self.assertTrue(all(e.status == "success" and e.trigger == "ui" for e in events))

    def test_kev_failure_never_marks_cves_not_exploited(self):
        Vulnerability.objects.filter(vulnerability_id="CVE-2024-0002").update(known_exploited=True,
                                                                             kev_date="2020-01-01")
        outcome = self.run_sync(epss=epss_gz(), kev=enrichment.FeedError("HTTP 503"))
        self.assertTrue(outcome["epss"]["ok"])
        self.assertFalse(outcome["kev"]["ok"])
        v1 = Vulnerability.objects.get(vulnerability_id="CVE-2024-0001")
        self.assertIsNone(v1.known_exploited)  # never looked: still unknown, not False
        v2 = Vulnerability.objects.get(vulnerability_id="CVE-2024-0002")
        self.assertTrue(v2.known_exploited)  # previous value kept
        self.unlisted.refresh_from_db()
        self.assertTrue(self.unlisted.known_exploited)
        config = FindingEnrichmentSettings.objects.get(pk=1)
        self.assertEqual(("success", "failed"), (config.epss_last_status, config.kev_last_status))
        self.assertIsNone(config.kev_last_success_at)
        self.assertIn("HTTP 503", config.kev_last_detail)
        failed = DiagnosticEvent.objects.get(provider="CISA KEV", operation="sync")
        self.assertEqual(("failed", "error"), (failed.status, failed.severity))

    def test_truncated_epss_feed_changes_nothing(self):
        with patch.object(enrichment, "MIN_EPSS_ROWS", 1000):
            outcome = self.run_sync(epss=epss_gz(), kev=kev_json())
        self.assertFalse(outcome["epss"]["ok"])
        self.assertIsNone(Vulnerability.objects.get(vulnerability_id="CVE-2024-0001").epss_score)
        self.assertEqual("failed", FindingEnrichmentSettings.objects.get(pk=1).epss_last_status)

    def test_disabled_sources_skip_without_network(self):
        FindingEnrichmentSettings.objects.filter(pk=1).update(epss_lookup_enabled=False, kev_lookup_enabled=False)
        with patch.object(enrichment, "download_bytes") as download:
            self.assertEqual({"skipped": "no lookup sources configured"}, tasks.sync_enrichment())
        download.assert_not_called()

    def test_projection_ignores_never_looked_up_kev(self):
        changed = enrichment.project_to_findings([self.unlisted.id])
        self.assertEqual([], changed)  # registry has no KEV verdict yet: the finding keeps its value
        self.unlisted.refresh_from_db()
        self.assertTrue(self.unlisted.known_exploited)

    def test_default_urls(self):
        config = FindingEnrichmentSettings.load()
        self.assertEqual((DEFAULT_EPSS_URL, DEFAULT_KEV_URL), (config.epss_url, config.kev_url))
