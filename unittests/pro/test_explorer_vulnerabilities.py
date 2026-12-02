"""Vulnerability Explorer: grouping, include_inactive, filters, ordering, authorization scoping and pages."""
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.finding.vulnerability_id import resolve_vulnerability_id_type
from dojo.models import Finding
from dojo.pro.explorer import queries
from dojo.pro.explorer.filtering import Condition
from dojo.vulnerability.models import FindingVulnerabilityReference, Vulnerability
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

WRITE_PREFIXES = ("INSERT", "UPDATE", "DELETE")


def writes(captured):
    """Data writes in a request, ignoring the session row the breadcrumb trail lives in."""
    return [q["sql"] for q in captured.captured_queries
            if q["sql"].lstrip().upper().startswith(WRITE_PREFIXES) and "django_session" not in q["sql"]]


class ExplorerWorldMixin(ProWorldMixin):

    @classmethod
    def link(cls, finding, *ids):
        for order, vulnerability_id in enumerate(ids):
            vulnerability, _ = Vulnerability.objects.get_or_create(
                vulnerability_id=vulnerability_id,
                defaults={"vulnerability_id_type": resolve_vulnerability_id_type(vulnerability_id)})
            FindingVulnerabilityReference.objects.get_or_create(finding=finding, vulnerability=vulnerability,
                                                                defaults={"order": order})

    @classmethod
    def build_explorer_world(cls):
        cls.build_world()
        # CVE-2099-0001 on both assets (High on A, Critical on B), with a GHSA alias on A's finding.
        cls.f_a_high = cls.make_finding(cls.test_a, "High", title="A high", component_name="libfoo",
                                        component_version="1.0", cvssv3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                        cvssv3_score=9.8)
        cls.link(cls.f_a_high, "CVE-2099-0001", "GHSA-aaaa-bbbb-cccc")
        cls.f_b_critical = cls.make_finding(cls.test_b, "Critical", title="B critical")
        cls.link(cls.f_b_critical, "CVE-2099-0001")
        # CVE-2099-0002 only on an inactive (mitigated) finding of A.
        cls.f_a_closed = cls.make_finding(cls.test_a, "Low", title="A closed", active=False, is_mitigated=True)
        cls.link(cls.f_a_closed, "CVE-2099-0002")
        # CVE-2099-0003 only on B (invisible to the reader of A).
        cls.f_b_medium = cls.make_finding(cls.test_b, "Medium", title="B medium")
        cls.link(cls.f_b_medium, "CVE-2099-0003")
        Vulnerability.objects.filter(vulnerability_id="CVE-2099-0003").update(epss_score=0.5, epss_percentile=0.9,
                                                                             known_exploited=True)


def ids_of(rows):
    return [row["vulnerability_id_str"] for row in rows]


class VulnerabilityQueriesTest(ExplorerWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_explorer_world()

    def rows(self, user, **kwargs):
        rows, _order = queries.vulnerability_rows(user, **kwargs)
        return {row["vulnerability_id_str"]: row for row in rows}

    def test_groups_one_row_per_identifier_with_aggregates(self):
        rows = self.rows(self.admin)
        cve = rows["CVE-2099-0001"]
        self.assertEqual(2, cve["findings_total"])
        self.assertEqual(2, cve["findings_active"])
        self.assertEqual(2, cve["products_impacted"])
        self.assertEqual(2, cve["engagements_impacted"])
        self.assertEqual("S0", cve["severity_worst"])  # worst of High + Critical
        self.assertEqual("CVE", cve["vulnerability_id_type"])
        self.assertEqual(1, rows["GHSA-aaaa-bbbb-cccc"]["findings_total"])
        self.assertEqual("GHSA", rows["GHSA-aaaa-bbbb-cccc"]["vulnerability_id_type"])

    def test_inactive_only_identifiers_hidden_by_default(self):
        self.assertNotIn("CVE-2099-0002", self.rows(self.admin))
        row = self.rows(self.admin, include_inactive=True)["CVE-2099-0002"]
        self.assertEqual((1, 0), (row["findings_total"], row["findings_active"]))

    def test_reader_counts_only_authorized_findings(self):
        rows = self.rows(self.reader)
        self.assertEqual({"CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"}, set(rows))
        cve = rows["CVE-2099-0001"]
        self.assertEqual((1, 1, "S1"), (cve["findings_total"], cve["products_impacted"], cve["severity_worst"]))
        self.assertEqual({}, self.rows(self.outsider))

    def test_severity_filter_matches_any_finding_like_pro(self):
        rows = self.rows(self.admin, conditions=[Condition("severity", "in", ["High"])])
        self.assertIn("CVE-2099-0001", rows)  # worst is Critical but it has a High finding
        self.assertNotIn("CVE-2099-0003", rows)
        excluded = self.rows(self.admin, conditions=[Condition("severity", "not_in", ["High"])])
        self.assertEqual({"CVE-2099-0003"}, set(excluded))

    def test_type_search_number_and_bool_filters(self):
        self.assertEqual({"GHSA-aaaa-bbbb-cccc"}, set(self.rows(self.admin, conditions=[Condition("type", "is", "GHSA")])))
        self.assertEqual({"CVE-2099-0003"}, set(self.rows(self.admin, search="0003")))
        self.assertEqual({"CVE-2099-0001"},
                         set(self.rows(self.admin, conditions=[Condition("findings_total", "gte", 2.0)])))
        self.assertEqual({"CVE-2099-0003"},
                         set(self.rows(self.admin, conditions=[Condition("known_exploited", "is", value=True)])))
        self.assertEqual({"CVE-2099-0003"},
                         set(self.rows(self.admin, conditions=[Condition("epss_score", "gt", 0.1)])))

    def test_ordering_whitelist_and_nulls_last(self):
        rows, order = queries.vulnerability_rows(self.admin, order="-epss_score")
        self.assertEqual("-epss_score", order)
        self.assertEqual("CVE-2099-0003", ids_of(rows)[0])  # the only enriched ID; NULLs last
        rows, order = queries.vulnerability_rows(self.admin, order="epss_score")
        self.assertEqual("CVE-2099-0003", ids_of(rows)[0])  # NULLs last ascending too
        _rows, order = queries.vulnerability_rows(self.admin, order="-finding__reporter__password")
        self.assertEqual(queries.DEFAULT_VULNERABILITY_ORDER, order)

    def test_detail_queries(self):
        vulnerability = queries.find_vulnerability("cve-2099-0001")  # case-insensitive fallback
        findings = queries.vulnerability_findings(self.admin, vulnerability)
        summary = queries.vulnerability_summary(findings)
        self.assertEqual((2, 2, 2, "S0", 9.8), (summary["findings_total"], summary["findings_active"],
                                               summary["products_impacted"], summary["severity_worst"],
                                               summary["cvssv3_score_max"]))
        self.assertEqual(["GHSA-aaaa-bbbb-cccc"],
                         [r["vulnerability_id"] for r in queries.related_identifiers(self.admin, vulnerability, findings)])
        self.assertEqual(["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
                         [v["vector"] for v in queries.cvss_vectors(findings)["cvssv3"]])
        rows, truncated = queries.dependencies_breakdown(findings)
        self.assertFalse(truncated)
        self.assertEqual(["pkg:generic/libfoo@1.0"], [row["purl"] for row in rows])
        self.assertEqual(2, queries.products_breakdown(findings).count())

    def test_status_breakdown_counts(self):
        vulnerability = queries.find_vulnerability("CVE-2099-0002")
        summary = queries.vulnerability_summary(queries.vulnerability_findings(self.admin, vulnerability))
        self.assertEqual((0, 1), (summary["findings_active"], summary["count_mitigated"]))

    def test_advisory_urls(self):
        self.assertEqual("https://nvd.nist.gov/vuln/detail/CVE-1", queries.advisory_url("CVE-1", "CVE"))
        self.assertEqual("https://github.com/advisories/GHSA-x", queries.advisory_url("GHSA-x", "GHSA"))
        self.assertIsNone(queries.advisory_url("TEMP-1", "TEMP"))


class VulnerabilityPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ExplorerWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_explorer_world()

    def test_urls_reverse(self):
        self.assertEqual("/vulnerability-explorer", reverse("pro_vulnerability_explorer"))
        self.assertEqual("/vulnerability-explorer/CVE-2099-0001",
                         reverse("pro_vulnerability_detail", args=["CVE-2099-0001"]))

    def test_list_renders_rows_without_writes(self):
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as captured:
            response = self.client.get(reverse("pro_vulnerability_explorer"))
        self.assertEqual(200, response.status_code)
        self.assertEqual([], writes(captured))
        self.assertLess(len(captured.captured_queries), 45)
        self.assertContains(response, "CVE-2099-0001")
        self.assertContains(response, "?vulnerability_id=CVE-2099-0001")
        self.assertEqual(3, response.context["total"])  # 0001, GHSA, 0003 (0002 is inactive only)

    def test_list_filters_from_query_string(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_vulnerability_explorer"),
                                   {"type": "CVE", "include_inactive": "true", "o": "vulnerability_id"})
        self.assertEqual(["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"],
                         [row["vulnerability_id"] for row in response.context["page"]])
        # Invalid input is ignored, never trusted.
        response = self.client.get(reverse("pro_vulnerability_explorer"),
                                   {"type": "NOT-A-TYPE", "findings_total": "abc", "o": "drop table"})
        self.assertEqual(200, response.status_code)
        self.assertEqual(3, response.context["total"])

    def test_list_is_scoped_for_reader(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_vulnerability_explorer"))
        self.assertEqual(2, response.context["total"])
        self.assertNotContains(response, "CVE-2099-0003")
        self.assertNotContains(response, "Sync KEV/EPSS Data</button>\n                </form>")

    def test_detail_renders_and_hides_unauthorized_ids(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_vulnerability_detail", args=["CVE-2099-0001"]))
        self.assertEqual(200, response.status_code)
        self.assertEqual(1, response.context["summary"]["findings_total"])
        self.assertContains(response, "Open in Findings")
        self.assertContains(response, "GHSA-aaaa-bbbb-cccc")
        # Exists, but only on B: indistinguishable from an unknown ID.
        self.assertEqual(404, self.client.get(reverse("pro_vulnerability_detail", args=["CVE-2099-0003"])).status_code)
        self.assertEqual(404, self.client.get(reverse("pro_vulnerability_detail", args=["CVE-1900-0000"])).status_code)

    def test_panels(self):
        self.client.force_login(self.admin)
        for panel in ("assets", "parsers", "dependencies", "findings"):
            response = self.client.get(reverse("pro_vulnerability_panel", args=["CVE-2099-0001", panel]))
            self.assertEqual(200, response.status_code, panel)
        response = self.client.get(reverse("pro_vulnerability_panel", args=["CVE-2099-0001", "findings"]))
        self.assertContains(response, self.f_a_high.title)
        self.assertContains(response, self.f_b_critical.title)
        response = self.client.get(reverse("pro_vulnerability_panel", args=["CVE-2099-0002", "findings"]),
                                   {"status": "all"})
        self.assertContains(response, self.f_a_closed.title)
        self.assertEqual(404, self.client.get(
            reverse("pro_vulnerability_panel", args=["CVE-2099-0001", "secrets"])).status_code)
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_vulnerability_panel", args=["CVE-2099-0001", "findings"]))
        self.assertNotContains(response, self.f_b_critical.title)
        self.assertEqual(404, self.client.get(
            reverse("pro_vulnerability_panel", args=["CVE-2099-0003", "assets"])).status_code)

    def test_findings_untouched(self):
        before = list(Finding.objects.order_by("id").values_list("id", "active", "is_mitigated"))
        self.client.force_login(self.admin)
        self.client.get(reverse("pro_vulnerability_detail", args=["CVE-2099-0001"]))
        self.assertEqual(before, list(Finding.objects.order_by("id").values_list("id", "active", "is_mitigated")))
