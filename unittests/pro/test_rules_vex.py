"""OpenVEX export: statuses derived from DefectDojo status flags, PURLs only when known, no invented data."""
from dojo.models import Finding
from dojo.pro.rules import vex
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin


class OpenVexTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        make = cls.make_finding
        cls.affected = make(cls.test_a, "High", title="affected", cves=("CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"),
                            component_name="pkg:npm/lodash@4.17.20")
        cls.fixed = make(cls.test_a, "High", title="fixed", cves=("CVE-2024-0002",), component_name="openssl",
                         component_version="1.1.1")
        cls.fp = make(cls.test_a, "High", title="fp", cves=("CVE-2024-0003",))
        cls.oos = make(cls.test_a, "High", title="oos", cves=("CVE-2024-0004",))
        cls.accepted = make(cls.test_a, "High", title="accepted", cves=("CVE-2024-0005",))
        cls.unverified = make(cls.test_a, "High", title="unverified", cves=("CVE-2024-0006",))
        cls.no_id = make(cls.test_a, "High", title="no id")
        cls.dup = make(cls.test_a, "High", title="dup", cves=("CVE-2024-0007",))
        Finding.objects.filter(id=cls.fixed.id).update(active=False, is_mitigated=True)
        Finding.objects.filter(id=cls.fp.id).update(active=False, false_p=True, is_mitigated=True)
        Finding.objects.filter(id=cls.oos.id).update(active=False, out_of_scope=True)
        Finding.objects.filter(id=cls.accepted.id).update(active=False, risk_accepted=True)
        Finding.objects.filter(id=cls.unverified.id).update(verified=False)
        Finding.objects.filter(id=cls.dup.id).update(duplicate=True, active=False)

    def test_document_statements(self):
        document, counts = vex.build_document(Finding.objects.all())
        self.assertEqual("https://openvex.dev/ns/v0.2.0", document["@context"])
        self.assertTrue(document["@id"].startswith("urn:uuid:"))
        by_id = {s["vulnerability"]["name"]: s for s in document["statements"]}
        self.assertEqual("affected", by_id["CVE-2024-0001"]["status"])
        self.assertEqual(["GHSA-aaaa-bbbb-cccc"], by_id["CVE-2024-0001"]["vulnerability"]["aliases"])
        self.assertEqual("m", by_id["CVE-2024-0001"]["action_statement"])
        self.assertEqual([{"@id": "pkg:npm/lodash@4.17.20", "identifiers": {"purl": "pkg:npm/lodash@4.17.20"}}],
                         by_id["CVE-2024-0001"]["products"][0]["subcomponents"])
        self.assertEqual("fixed", by_id["CVE-2024-0002"]["status"])
        self.assertNotIn("subcomponents", by_id["CVE-2024-0002"]["products"][0])  # no PURL is invented
        self.assertEqual("Component: openssl@1.1.1", by_id["CVE-2024-0002"]["status_notes"])
        self.assertEqual("not_affected", by_id["CVE-2024-0003"]["status"])  # false positive wins over mitigated
        self.assertNotIn("justification", by_id["CVE-2024-0003"])
        self.assertIn("false positive", by_id["CVE-2024-0003"]["impact_statement"])
        self.assertEqual("not_affected", by_id["CVE-2024-0004"]["status"])
        self.assertEqual("affected", by_id["CVE-2024-0005"]["status"])
        self.assertIn("Risk accepted", by_id["CVE-2024-0005"]["action_statement"])
        self.assertEqual("under_investigation", by_id["CVE-2024-0006"]["status"])
        self.assertNotIn("CVE-2024-0007", by_id)  # duplicates carry no statement
        self.assertEqual(1, counts["skipped_no_vulnerability_id"])
        self.assertEqual(self.asset_a.name, by_id["CVE-2024-0001"]["products"][0]["name"])

    def test_preview_counts_match_the_document(self):
        _document, counts = vex.build_document(Finding.objects.all())
        preview = vex.status_counts(Finding.objects.all())
        for status in vex.STATUSES:
            with self.subTest(status=status):
                self.assertEqual(counts.get(status, 0), preview[status])
        self.assertEqual(1, preview["skipped_no_vulnerability_id"])
