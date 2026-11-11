"""Insights query layer: authorization scoping, filters, bucketing and the numbers each chart serves."""
from datetime import timedelta
from decimal import Decimal
from time import monotonic
from unittest.mock import patch

from django.contrib.auth.models import AnonymousUser
from django.http import QueryDict
from django.utils import timezone

from dojo.models import (
    IMPORT_CLOSED_FINDING,
    Engagement,
    Finding,
    Product,
    Product_Type,
    Risk_Acceptance,
    Test,
    Test_Import,
    Test_Import_Finding_Action,
)
from dojo.pro.insights import queries
from dojo.pro.insights.constants import bucket_for
from dojo.pro.insights.models import InsightsSettings
from dojo.pro.insights.queries import InsightFilters, InsightScope
from dojo.pro.insights.ui.forms import InsightsFilterForm
from dojo.pro.prioritization.models import FindingPriority
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


class InsightsWorldMixin(ProWorldMixin):

    """
    ProWorld (asset A readable by ``reader``, asset B) plus a second organization with asset C.

    Findings (today = T):
      A: Critical active (T-3, SLA T+10, tag "pci"), High active (T-20, SLA T-1 = past SLA),
         Medium mitigated (found T-30, fixed T-10, SLA T-5 = within SLA), Low false positive (T-5)
      B: High active (T-2, unverified), Low duplicate (T-4), Info risk accepted (T-6),
         Medium closed by reimport (found T-8, fixed T-1, no SLA)
      C: Critical active (T-200: outside a 90-day range)
    """

    def setUp(self):
        super().setUp()
        # The MFA stamp is read at sign-in and then at most once per STAMP_TTL_SECONDS (10 s) per process: a test
        # signed in for longer would make whichever request crosses the interval run one more query. The clock of
        # dojo.pro.identity.mfa is pinned, so query counts never depend on how long the test has run.
        self.enterContext(patch("dojo.pro.identity.mfa.monotonic", return_value=monotonic()))

    @classmethod
    def build_insights_world(cls):
        cls.build_world()
        cls.today = timezone.localdate()
        cls.prod_type_2 = Product_Type.objects.create(name="Insights Org 2")
        cls.asset_c = Product.objects.create(name="Insights Asset C", prod_type=cls.prod_type_2, description="c")
        cls.test_c = cls.make_test(cls.asset_c)
        t = cls.today
        cls.a_crit = cls.dated(cls.make_finding(cls.test_a, "Critical"), t - timedelta(days=3), sla=t + timedelta(days=10))
        cls.a_crit.tags.add("pci")
        cls.a_high = cls.dated(cls.make_finding(cls.test_a, "High"), t - timedelta(days=20), sla=t - timedelta(days=1))
        cls.a_med_fixed = cls.dated(cls.make_finding(cls.test_a, "Medium", active=False), t - timedelta(days=30),
                                    sla=t - timedelta(days=5), mitigated=t - timedelta(days=10))
        cls.a_low_fp = cls.dated(cls.make_finding(cls.test_a, "Low", active=False), t - timedelta(days=5), false_p=True)
        cls.b_high = cls.dated(cls.make_finding(cls.test_b, "High"), t - timedelta(days=2), verified=False)
        cls.b_low_dup = cls.dated(cls.make_finding(cls.test_b, "Low", active=False), t - timedelta(days=4), duplicate=True)
        cls.b_info_ra = cls.dated(cls.make_finding(cls.test_b, "Info", active=False), t - timedelta(days=6),
                                  risk_accepted=True)
        cls.b_med_reimport = cls.dated(cls.make_finding(cls.test_b, "Medium", active=False), t - timedelta(days=8),
                                       mitigated=t - timedelta(days=1))
        cls.c_crit_old = cls.dated(cls.make_finding(cls.test_c, "Critical"), t - timedelta(days=200))
        acceptance = Risk_Acceptance.objects.create(name="Accepted", owner=cls.admin)
        acceptance.accepted_findings.add(cls.b_info_ra)
        engagement = Engagement.objects.get(pk=cls.test_b.engagement_id)
        engagement.risk_acceptance.add(acceptance)
        Risk_Acceptance.objects.filter(pk=acceptance.pk).update(created=timezone.now() - timedelta(days=1))
        test_import = Test_Import.objects.create(test=cls.test_b, import_settings={}, type="reimport")
        Test_Import_Finding_Action.objects.create(test_import=test_import, finding=cls.b_med_reimport,
                                                  action=IMPORT_CLOSED_FINDING)
        Test.objects.filter(pk__in=[cls.test_a.pk, cls.test_b.pk]).update(target_start=timezone.now())
        Test.objects.filter(pk=cls.test_c.pk).update(target_start=timezone.now() - timedelta(days=200))
        FindingPriority.objects.all().delete()  # each test opts into scoring explicitly

    @classmethod
    def dated(cls, finding, found, *, sla=None, mitigated=None, **flags):
        values = {"date": found, "sla_expiration_date": sla, **flags}
        if mitigated is not None:
            values.update(mitigated=timezone.make_aware(timezone.datetime.combine(mitigated, timezone.datetime.min.time()))
                          + timedelta(hours=12), is_mitigated=True)
        Finding.objects.filter(pk=finding.pk).update(**values)
        finding.refresh_from_db()
        return finding

    @classmethod
    def score(cls, finding, risk, priority, risk_score):
        FindingPriority.objects.update_or_create(finding=finding, defaults={
            "priority": priority, "risk": risk, "risk_score": risk_score, "calculated_at": timezone.now()})

    def scope(self, user=None, **filters):
        return InsightScope(user=user or self.admin, filters=InsightFilters(**filters), today=self.today)


class ScopeTest(InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()

    def ids(self, scope):
        return set(scope.findings.values_list("id", flat=True))

    def test_fails_closed_without_a_user(self):
        self.assertEqual(set(), self.ids(InsightScope(user=None)))
        self.assertEqual(set(), self.ids(InsightScope(user=AnonymousUser())))
        self.assertFalse(queries.authorized_products(None).exists())
        self.assertFalse(queries.authorized_product_types(AnonymousUser()).exists())

    def test_reader_sees_only_authorized_asset(self):
        ids = self.ids(self.scope(self.reader))
        self.assertEqual({self.a_crit.id, self.a_high.id, self.a_med_fixed.id, self.a_low_fp.id}, ids)
        self.assertEqual(set(), self.ids(self.scope(self.outsider)))
        self.assertEqual([self.prod_type.id], list(queries.authorized_product_types(self.reader).values_list("id", flat=True)))

    def test_filters_narrow(self):
        self.assertNotIn(self.c_crit_old.id, self.ids(self.scope(date_range=90)))
        self.assertIn(self.c_crit_old.id, self.ids(self.scope()))
        self.assertEqual({self.c_crit_old.id}, self.ids(self.scope(product_type_ids=(self.prod_type_2.id,))))
        self.assertEqual(4, len(self.ids(self.scope(product_ids=(self.asset_b.id,)))))
        self.assertEqual({self.a_crit.id}, self.ids(self.scope(tags=("pci", "unused"))))
        # A filter outside the user's access never widens: the reader asking for asset B sees nothing.
        self.assertEqual(set(), self.ids(self.scope(self.reader, product_ids=(self.asset_b.id,))))

    def test_bucketing(self):
        self.assertEqual("day", bucket_for(7))
        self.assertEqual("day", bucket_for(30))
        self.assertEqual("week", bucket_for(90))
        self.assertEqual("month", bucket_for(180))
        self.assertEqual("week", bucket_for(365))
        self.assertEqual("year", bucket_for(None))
        rows = queries.findings_fixed(self.scope(date_range=90))
        for row in rows:
            self.assertEqual(0, timezone.datetime.fromisoformat(row["d"]).weekday())  # weeks start on Monday
        self.assertEqual(2, sum(row["t"] for row in rows))
        yearly = queries.severity_over_time(self.scope())
        self.assertTrue(all(row["d"].endswith("-01-01") for row in yearly))
        self.assertEqual(self.today.replace(month=1, day=1), self.scope().current_bucket())


class ExecutiveQueriesTest(InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()

    def test_summary_row_without_risk_scoring(self):
        summary = queries.executive_summary(self.scope(date_range=90))
        row = summary["overall_summary"][0]
        expected = {"t": 3, "v": 2, "c": 1, "h": 2, "m": 0, "l": 0, "ra": 1, "fp": 1, "ws": 1, "os": 1}
        self.assertEqual(expected, {key: row[key] for key in expected})
        for key in ("ur", "nr", "mr", "lr"):
            self.assertIsNone(row[key])  # never a default band
        self.assertEqual(1, summary["product_types_count"])
        self.assertEqual(2, summary["products_count"])
        self.assertEqual(["Pro Asset A", "Pro Asset B"], sorted(r["dp"] for r in summary["product_summary"]))
        self.assertEqual(2, summary["product_summary"][0]["t"])

    def test_summary_risk_columns_when_scored(self):
        self.score(self.a_crit, "Urgent", 400.0, 100)
        self.score(self.a_high, "Needs Action", 250.0, 60)
        row = queries.executive_summary(self.scope(date_range=90))["overall_summary"][0]
        self.assertEqual((1, 1, 0, 0), (row["ur"], row["nr"], row["mr"], row["lr"]))

    def test_status_and_sla_series(self):
        scope = self.scope(date_range=30)  # daily buckets
        status = queries.status_over_time(scope)
        self.assertEqual(3, sum(r["a"] for r in status))
        self.assertEqual(2, sum(r["m"] for r in status))
        self.assertEqual(1, sum(r["r"] for r in status))
        accepted = [r for r in status if r["r"]]
        self.assertEqual((self.today - timedelta(days=1)).isoformat(), accepted[0]["d"])  # dated by the acceptance
        sla = queries.mitigated_over_time(scope)
        self.assertEqual((1, 0, 1), (sum(r["mws"] for r in sla), sum(r["mos"] for r in sla), sum(r["mns"] for r in sla)))

    def test_remediation_time_and_age(self):
        scope = self.scope(date_range=90)
        times = sorted(r["a"] for r in queries.average_time_to_remediation(scope))
        self.assertEqual([7.0, 20.0], times)  # fixed after 20 days and after 7 days, in different weeks
        ages = {r["severity"]: r["avg"] for r in queries.active_age_by_severity(scope)}
        self.assertEqual({"Critical": 3.0, "High": 11.0}, ages)
        self.assertEqual([], queries.active_age_by_risk(scope))

    def test_tests_and_epss(self):
        scope = self.scope(date_range=90)
        self.assertEqual(2, sum(r["t"] for r in queries.tests_performed(scope)))
        self.assertEqual(2, sum(r["t"] for r in queries.products_tested(scope)))
        self.assertEqual(0, queries.latest([], scope))
        Finding.objects.filter(pk=self.a_crit.pk).update(epss_score=0.5)
        Finding.objects.filter(pk=self.a_high.pk).update(epss_score=0.1)
        rows = queries.epss_score_by_tool(scope)
        self.assertEqual([{"dtt": "Pro Unit Scan", "avg": 0.3, "t": 2}], rows)


class PriorityQueriesTest(InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()
        cls.score(cls.a_crit, "Urgent", 430.0, 98)
        cls.score(cls.a_high, "Needs Action", 250.0, 57)
        cls.score(cls.b_high, "Medium", 100.0, 23)
        Finding.objects.filter(pk=cls.a_crit.pk).update(component_name="openssl")

    def test_risk_disabled_returns_empty(self):
        FindingPriority.objects.all().delete()
        scope = self.scope(date_range=90)
        self.assertFalse(scope.risk_enabled)
        self.assertEqual({"u": None, "na": None, "m": None, "l": None, "avg": None}, queries.priority_summary(scope))
        self.assertEqual([], queries.total_by_risk_category(scope))
        self.assertEqual({"step": None, "bands": []}, queries.priority_distribution(scope))

    def test_summary_and_tables(self):
        scope = self.scope(date_range=90)
        summary = queries.priority_summary(scope)
        self.assertEqual((1, 1, 1, 0), (summary["u"], summary["na"], summary["m"], summary["l"]))
        self.assertAlmostEqual(260.0, summary["avg"])
        self.assertEqual([{"l": "Pro Asset A", "pid": self.asset_a.id, "u": 1, "na": 1}],
                         queries.products_by_risk_category(scope))
        self.assertEqual([{"l": "openssl", "u": 1, "na": 0}], queries.components_by_risk_category(scope))
        totals = {r["risk"]: r["t"] for r in queries.total_by_risk_category(scope)}
        self.assertEqual({"Urgent": 1, "Needs Action": 1, "Medium": 1, "Low": 0}, totals)
        self.assertEqual(["Urgent", "Needs Action", "Medium"], [r["r"] for r in queries.active_age_by_risk_category(scope)])
        # The reader only sees asset A.
        self.assertEqual(0, queries.priority_summary(self.scope(self.reader, date_range=90))["m"])

    def test_priority_distribution_bins_every_scored_finding(self):
        distribution = queries.priority_distribution(self.scope(date_range=90))
        self.assertEqual(12, len(distribution["bands"]))
        self.assertEqual(3, sum(b["t"] for b in distribution["bands"]))
        labels = [float(b["band"]) for b in distribution["bands"]]
        self.assertEqual(sorted(labels, reverse=True), labels)  # highest band first, as Pro draws it
        self.assertGreaterEqual(labels[0], 430.0)

    def test_average_risk_over_time(self):
        rows = queries.average_risk_over_time(self.scope(date_range=30))
        by_day = {r["d"]: r["ar"] for r in rows}
        self.assertEqual(98.0, by_day[(self.today - timedelta(days=3)).isoformat()])


class ProgramQueriesTest(InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()

    def test_noise_categories_are_disjoint(self):
        scope = self.scope(date_range=90)
        categories = {r["category"]: r["t"] for r in queries.noise_reduction_by_category(scope)}
        self.assertEqual({"Actionable Finding": 5, "Duplicate": 1, "False Positive": 1, "Reimport Automation": 1},
                         categories)
        self.assertEqual(8, sum(categories.values()))
        self.assertEqual({"efficiency_increase": 37.5}, queries.efficiency_increase(scope))
        self.assertEqual({"efficiency_increase": None}, queries.efficiency_increase(self.scope(self.outsider)))

    def test_estimates_drive_hours_and_cost(self):
        InsightsSettings(minutes_saved_per_finding=30, cost_saved_per_finding=Decimal("10.00")).save()
        scope = self.scope(date_range=90)
        self.assertEqual(1.5, sum(r["s"] for r in queries.noise_reduction_categories_over_time(scope)))
        last = queries.cumulative_cost_savings(scope)[-1]
        self.assertEqual({"dup": 10.0, "fp": 10.0, "ria": 10.0}, {k: last[k] for k in ("dup", "fp", "ria")})


class RemediationAndToolQueriesTest(InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()
        cls.asset_a.product_manager = cls.admin
        cls.asset_a.save()

    def test_remediation_summary_and_running_total(self):
        scope = self.scope(date_range=90)
        Finding.objects.filter(pk=self.a_crit.pk).update(epss_score=0.25)
        summary = queries.remediation_summary(scope)
        self.assertEqual(3, summary["open_count"])
        self.assertEqual(3, summary["open_critical_high_count"])
        self.assertEqual(1, summary["epss_score_count"])
        self.assertEqual(100.0, summary["mitigated_within_sla"])  # one mitigated finding with an SLA, in time
        self.assertEqual(3, queries.open_over_time(scope)[-1]["rt"])  # ends at today's open count

    def test_past_sla(self):
        scope = self.scope(date_range=90)
        self.assertEqual([{"dp": "Pro Asset A", "pid": self.asset_a.id, "pm": "pro-admin", "t": 1}],
                         queries.past_sla_by_product(scope))
        self.assertEqual("Pro PT", queries.past_sla_by_product_type(scope)[0]["dpt"])
        radar = queries.past_sla_by_severity_by_product(scope)[0]
        self.assertEqual((1, 1, 0), (radar["t"], radar["h"], radar["c"]))

    def test_tool_counts(self):
        scope = self.scope(date_range=90)
        self.assertEqual({"tools_in_use_count": 1}, queries.tools_in_use_count(scope))
        self.assertEqual(1, queries.false_positive_by_tool(scope)[0]["t"])
        top = queries.top_ten_tools_by_severity(scope)[0]
        self.assertEqual((8, 1, 2), (top["t"], top["c"], top["h"]))
        totals = queries.severity_by_tool_over_time_counts(scope)
        self.assertEqual(8, totals["t"])
        self.assertIsNone(totals["ur"])
        self.assertEqual(8, sum(r["t"] for r in queries.severity_by_tool_over_time(scope)))


class FilterFormTest(InsightsWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_insights_world()

    def form(self, user, query):
        return InsightsFilterForm(QueryDict(query), user=user)

    def test_valid_forms(self):
        form = self.form(self.admin, f"date_range=90&products={self.asset_b.id},{self.asset_a.id}&tags=pci,x")
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(InsightFilters(90, (), tuple(sorted((self.asset_a.id, self.asset_b.id))), ("pci", "x")), form.filters)
        repeated = self.form(self.admin, f"product_types={self.prod_type.id}&product_types={self.prod_type_2.id}")
        self.assertTrue(repeated.is_valid())
        self.assertIsNone(self.form(self.admin, "").filters.date_range)

    def test_invalid_input_is_an_error_not_a_crash(self):
        for query in ("date_range=abc", "date_range=45", "products=x", "products=999999", "tags=" + ",".join(f"t{i}" for i in range(25)),
                      "tags=" + "x" * 101):
            self.assertFalse(self.form(self.admin, query).is_valid(), query)

    def test_ids_outside_access_are_rejected(self):
        form = self.form(self.reader, f"products={self.asset_b.id}")
        self.assertFalse(form.is_valid())
        self.assertFalse(self.form(self.reader, f"product_types={self.prod_type_2.id}").is_valid())
        self.assertTrue(self.form(self.reader, f"products={self.asset_a.id}").is_valid())
        with self.assertRaises(ValueError):
            _ = form.filters
