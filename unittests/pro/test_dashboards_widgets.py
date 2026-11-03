"""Dashboard widget data: whitelisted configs, authorization scoping and value-level results."""
from datetime import timedelta

from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Product, Risk_Acceptance
from dojo.pro.dashboards import forms, widgets
from dojo.pro.dashboards.filtering import WidgetConfigError, build_q, finding_drill, model_drill
from dojo.pro.dashboards.queries import QueryContext
from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.prioritization.models import FindingPriority
from unittests.dojo_test_case import DojoTestCase, toggle_system_setting_boolean
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


def data(user, widget_type, **config):
    return widgets.widget_data({"id": "w", "type": widget_type, "config": config}, user)


class DashboardWorldMixin(ProWorldMixin):

    @classmethod
    def build_dashboard_world(cls):
        cls.build_world()
        today = timezone.localdate()
        now = timezone.now()
        mk = cls.make_finding
        # Asset A (the reader can see it)
        cls.a_crit = mk(cls.test_a, "Critical", title="A Critical")
        cls.a_high = mk(cls.test_a, "High", title="A High")
        cls.a_med_closed = mk(cls.test_a, "Medium", title="A Medium Closed", active=False, is_mitigated=True)
        cls.a_low_accepted = mk(cls.test_a, "Low", title="A Low Accepted", active=False, risk_accepted=True)
        cls.a_info_fp = mk(cls.test_a, "Info", title="A Info False Positive", active=False, false_p=True)
        # Asset B (only admins can see it)
        cls.b_crit = mk(cls.test_b, "Critical", title="B Critical")
        cls.b_high = mk(cls.test_b, "High", title="B High")
        Finding.objects.filter(pk=cls.a_med_closed.pk).update(mitigated=now - timedelta(days=2),
                                                              last_status_update=now - timedelta(days=2))
        # Pin the states (OSS save() may derive flags): exactly one closed, one accepted, one false positive.
        Finding.objects.filter(pk=cls.a_low_accepted.pk).update(last_status_update=now - timedelta(days=1),
                                                                is_mitigated=False, mitigated=None)
        Finding.objects.filter(pk=cls.a_info_fp.pk).update(is_mitigated=False, mitigated=None, risk_accepted=False)
        Finding.objects.filter(pk=cls.a_med_closed.pk).update(is_mitigated=True, risk_accepted=False, false_p=False)
        # SLA: A critical is 5 days overdue, A high is due in 3 days, B critical due in 2 days
        Finding.objects.filter(pk=cls.a_crit.pk).update(sla_expiration_date=today - timedelta(days=5),
                                                        epss_score=0.95, date=today - timedelta(days=40))
        Finding.objects.filter(pk=cls.a_high.pk).update(sla_expiration_date=today + timedelta(days=3),
                                                        epss_score=0.1)
        Finding.objects.filter(pk=cls.b_crit.pk).update(sla_expiration_date=today + timedelta(days=2))
        for finding, priority, band in ((cls.a_crit, 90.0, RiskBand.URGENT), (cls.a_high, 40.0, RiskBand.MEDIUM),
                                        (cls.b_crit, 95.0, RiskBand.URGENT)):
            FindingPriority.objects.create(finding=finding, priority=priority, risk=band, risk_score=int(priority),
                                           calculated_at=now)


class FilterWhitelistTest(DashboardWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_dashboard_world()

    def test_unknown_keys_and_orm_lookups_are_rejected(self):
        ctx = QueryContext(self.admin)
        for filters in ({"title__icontains": "x"}, {"test__engagement__product__name": "A"}, {"reporter": 1},
                        {"severity": "Critical' OR 1=1"}, {"status_any": "Deleted"}, {"risk": "Extreme"},
                        {"date_past_days": "soon"}):
            with self.subTest(filters=filters), self.assertRaises(WidgetConfigError):
                build_q("finding", filters, ctx)
        with self.assertRaises(WidgetConfigError):
            build_q("product", {"name": "A"}, ctx)
        with self.assertRaises(WidgetConfigError):
            build_q("finding", ["severity"], ctx)

    def test_unknown_model_and_widget_type_are_rejected(self):
        with self.assertRaises(WidgetConfigError):
            data(self.admin, "count", model="dojo_user")
        with self.assertRaises(WidgetConfigError):
            data(self.admin, "graph", group_by="reporter__password")
        with self.assertRaises(WidgetConfigError):
            widgets.widget_data({"type": "shell"}, self.admin)
        with self.assertRaises(WidgetConfigError):
            widgets.widget_data({"type": "section_break", "config": {}}, self.admin)

    def test_numbers_are_clamped(self):
        self.assertEqual(50, widgets._limit({"limit": 10_000}))
        self.assertEqual(1, widgets._limit({"limit": -5}))
        self.assertEqual(365, widgets._window({"window_days": 99_999}))
        rows = data(self.admin, "top_n", mode="records", model="finding", metric="priority", limit=10_000)["rows"]
        self.assertLessEqual(len(rows), 50)

    def test_status_filters_follow_oss_states(self):
        ctx = QueryContext(self.admin)
        mine = Finding.objects.filter(test__in=[self.test_a, self.test_b])

        def titles(**filters):
            return set(mine.filter(build_q("finding", filters, ctx)).values_list("title", flat=True))

        self.assertEqual({"A Critical", "A High", "B Critical", "B High"}, titles(status_any="Active"))
        self.assertEqual({"A Medium Closed"}, titles(status_any="Closed"))
        self.assertEqual({"A Low Accepted"}, titles(status_any="Risk Accepted"))
        self.assertEqual({"A Info False Positive"}, titles(status_any="False Positive"))
        self.assertEqual({"A Medium Closed", "A Low Accepted"}, titles(status_any="Closed,Risk Accepted"))
        self.assertEqual({"A Critical"}, titles(sla_days_remaining_less_than_equal_to=0))
        self.assertEqual({"A Critical", "B Critical"}, titles(risk="Urgent"))


class CountAndScopingTest(DashboardWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_dashboard_world()

    def count(self, user, **config):
        return data(user, "count", **config)["count"]

    def test_counts_are_scoped_to_the_viewer(self):
        active_critical = {"model": "finding", "filters": {"severity": "Critical", "status_any": "Active"}}
        self.assertGreaterEqual(self.count(self.admin, **active_critical), 2)
        self.assertEqual(1, self.count(self.reader, **active_critical))
        self.assertEqual(0, self.count(self.outsider, **active_critical))
        self.assertEqual(1, self.count(self.reader, model="product"))
        self.assertEqual(0, self.count(self.outsider, model="product"))
        self.assertEqual(1, self.count(self.reader, model="engagement"))
        self.assertEqual(1, self.count(self.reader, model="test"))

    def test_count_windows_and_drills(self):
        closed = data(self.reader, "count", model="finding",
                      filters={"status_any": "Closed", "last_status_update_past_days": 7})
        self.assertEqual(1, closed["count"])
        self.assertEqual(reverse("closed_findings") + "?last_status_update=2", closed["drill"])
        due = data(self.reader, "count", model="finding",
                   filters={"status_any": "Active", "sla_days_remaining_less_than_equal_to": 7})
        self.assertEqual(2, due["count"])  # overdue critical + high due in 3 days
        self.assertIsNone(due["drill"])  # the OSS list has no "due within N days" filter: no wrong link
        self.assertEqual(reverse("open_findings") + "?severity=Critical",
                         finding_drill({"severity": "Critical", "status_any": "Active"}))
        self.assertIsNone(finding_drill({"date_past_days": 12}))
        self.assertEqual(reverse("all_engagements"), model_drill("engagement", {"status": "Completed,Blocked,Not Started,"
                                                                              "In Progress,On Hold,Scheduled,Cancelled,"
                                                                              "Waiting for Resource"}))

    def test_grade_widgets_are_unavailable_when_grading_is_off(self):
        result = data(self.admin, "count", model="product", filters={"grade": "A,B,C"})
        self.assertEqual("unavailable", result["availability"])
        self.assertNotIn("count", result)
        self.assertIn("grading", result["reason"])

    @toggle_system_setting_boolean("enable_product_grade", True)  # noqa: FBT003 -- OSS helper signature
    def test_grades_use_oss_thresholds_and_skip_ungraded_assets(self):
        Product.objects.filter(pk=self.asset_a.pk).update(prod_numeric_grade=95)
        Product.objects.filter(pk=self.asset_b.pk).update(prod_numeric_grade=40)
        ungraded = Product.objects.create(name="Pro Asset C", prod_type=self.prod_type, description="c")
        Product.objects.filter(pk=ungraded.pk).update(prod_numeric_grade=None)
        self.assertEqual(1, data(self.admin, "count", model="product", filters={"grade": "A,B,C"})["count"])
        self.assertEqual(1, data(self.admin, "count", model="product", filters={"grade": "D,F"})["count"])
        self.assertEqual(0, data(self.reader, "count", model="product", filters={"grade": "D,F"})["count"])
        top = data(self.admin, "top_n", mode="records", model="product", metric="numeric_grade", sort="desc")
        names = [r["label"] for r in top["rows"]]
        self.assertEqual(["Pro Asset A", "Pro Asset B"], names[:2])
        self.assertNotIn(ungraded.name, names)
        self.assertEqual(["A", "F"], [r["grade"] for r in top["rows"][:2]])
        bottom = data(self.admin, "top_n", mode="records", model="product", metric="numeric_grade", sort="asc")
        self.assertEqual("Pro Asset B", bottom["rows"][0]["label"])


class ChartWidgetsTest(DashboardWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_dashboard_world()

    def test_aggregate_by_severity_for_reader(self):
        result = data(self.reader, "graph", model="finding", group_by="severity", chart_type="pie",
                      filters={"status_any": "Active"})
        self.assertEqual({"Critical": 1, "High": 1}, dict(zip(result["labels"], result["series"][0]["data"], strict=True)))
        self.assertEqual("Severity", result["group_by_label"])
        self.assertEqual(reverse("open_findings") + "?severity=Critical", result["drills"][result["labels"].index("Critical")])

    def test_aggregate_by_month_fills_the_window(self):
        result = data(self.admin, "graph", model="finding", group_by="date", time_bucket="month", chart_type="bar",
                      filters={"date_past_days": 180})
        self.assertEqual("Discovered Date", result["group_by_label"])
        self.assertTrue(all(label.endswith("-01") for label in result["labels"]))
        self.assertGreaterEqual(len(result["labels"]), 6)
        self.assertEqual(Finding.objects.count(), sum(result["series"][0]["data"]))

    def test_top_records_by_priority_respect_scope(self):
        result = data(self.reader, "top_n", mode="records", model="finding", metric="priority", sort="desc")
        self.assertEqual(["A Critical", "A High"], [r["label"] for r in result["rows"]])
        result = data(self.admin, "top_n", mode="records", model="finding", metric="priority", sort="desc")
        self.assertEqual("B Critical", result["rows"][0]["label"])

    def test_top_aggregate_share(self):
        result = data(self.admin, "top_n", mode="aggregate", model="finding", group_by="product",
                      filters={"status_any": "Active"})
        rows = {r["label"]: r for r in result["rows"]}
        self.assertEqual(2, rows["Pro Asset A"]["value"])
        self.assertAlmostEqual(0.5, rows["Pro Asset A"]["pct"])

    def test_risk_matrix_cells(self):
        result = data(self.reader, "risk_matrix", filters={"active": "true"})
        cells = {(row["label"], c["severity"]): c["count"] for row in result["rows"] for c in row["cells"]}
        self.assertEqual(1, cells["0.8-1.0", "Critical"])
        self.assertEqual(1, cells["0.0-0.2", "High"])
        self.assertEqual(0, result["no_epss"])
        top_critical = next(c for c in result["rows"][0]["cells"] if c["severity"] == "Critical")
        self.assertEqual("danger", top_critical["tone"])
        self.assertIn("epss_score_range_min=80", top_critical["url"])

    def test_priority_histogram_counts_every_scored_finding(self):
        result = data(self.admin, "priority_histogram", filters={"active": "true"}, bin_count=4)
        self.assertEqual(3, result["total"])
        self.assertEqual(3, sum(b["count"] for b in result["bins"]))
        self.assertEqual(4, len(result["bins"]))

    def test_risk_widgets_are_unavailable_without_scores(self):
        FindingPriority.objects.all().delete()
        self.assertEqual("unavailable", data(self.admin, "priority_histogram")["availability"])
        self.assertEqual("unavailable", data(self.admin, "graph", group_by="risk", chart_type="pie")["availability"])

    def test_sla_burndown(self):
        result = data(self.reader, "sla_burndown", days_threshold=7, include_overdue=True, limit=10)
        self.assertEqual({"total": 2, "overdue": 1, "due_soon": 1}, result["summary"])
        self.assertEqual(["A Critical", "A High"], [r["title"] for r in result["rows"]])
        self.assertEqual(-5, result["rows"][0]["sla_days_remaining"])
        self.assertTrue(result["rows"][0]["is_overdue"])
        result = data(self.reader, "sla_burndown", days_threshold=7, include_overdue=False)
        self.assertEqual(["A High"], [r["title"] for r in result["rows"]])

    def test_aging_buckets(self):
        result = data(self.reader, "aging", filters={"active": "true"}, boundaries=[30, 90], date_field="date")
        self.assertEqual(["<30 days", "30-90 days", "90+ days"], result["labels"])
        critical = next(s for s in result["series"] if s["name"] == "Critical")
        self.assertEqual([0, 1, 0], critical["data"])
        self.assertEqual(2, result["total"])
        self.assertEqual(1, result["critical_total"])

    def test_gauge_and_coverage(self):
        gauge = data(self.reader, "gauge", model="finding", filters={"active": "true"},
                     pass_filters={"sla_days_remaining_greater_than_equal_to": 0}, thresholds={"ok": 90, "warning": 75})
        self.assertEqual((1, 2, 50.0, "danger"), (gauge["numerator"], gauge["denominator"], gauge["value"], gauge["tone"]))
        empty = data(self.outsider, "gauge", model="finding")
        self.assertIsNone(empty["value"])
        coverage = data(self.reader, "scan_coverage", windows=[30, 90])
        self.assertEqual([(30, 1, 1), (90, 1, 1)], [(r["days"], r["scanned"], r["total"]) for r in coverage["rows"]])

    def test_velocity_mttr_and_heatmap(self):
        velocity = data(self.reader, "velocity", window_days=30)
        self.assertEqual(5, velocity["created_total"])
        self.assertEqual(1, velocity["closed_total"])
        self.assertEqual(4, velocity["net"])
        mttr = data(self.reader, "mttr_mttd", window_days=30)
        self.assertEqual(1, mttr["mttr"]["count"])
        self.assertIsNotNone(mttr["mttr"]["days"])
        heat = data(self.reader, "heatmap", filters={"is_mitigated": "true"}, date_field="mitigated", window_days=365)
        self.assertEqual(1, heat["total"])
        self.assertEqual(1, heat["peak"]["count"])

    def test_rate_chart_by_test_type(self):
        result = data(self.reader, "rate_chart", pass_filters={"false_p": "true"}, min_denominator=1)
        self.assertEqual(1, len(result["rows"]))
        self.assertEqual((1, 5), (result["rows"][0]["numerator"], result["rows"][0]["denominator"]))
        self.assertEqual([], data(self.reader, "rate_chart", pass_filters={"false_p": "true"}, min_denominator=6)["rows"])

    def test_an4_settings_dialog_fields_and_handlers(self):
        # 1. forms.py contains pass_filters for gauge and rate_chart
        self.assertIn("pass_filters", [f["key"] for f in forms.FIELDS["gauge"]])
        self.assertIn("pass_filters", [f["key"] for f in forms.FIELDS["rate_chart"]])

        # 2. priority_histogram respects bins
        hist = data(self.admin, "priority_histogram", filters={"active": "true"}, bins=5)
        self.assertEqual(5, len(hist["bins"]))

        # 3. velocity respects bucket
        velocity = data(self.reader, "velocity", window_days=30, bucket="month")
        self.assertEqual("month", velocity["time_bucket"])
        self.assertEqual("month", velocity["bucket"])

        # 4. mttr_mttd respects bucket and metric
        mttr_only = data(self.reader, "mttr_mttd", window_days=30, bucket="week", metric="mttr")
        self.assertEqual("week", mttr_only["time_bucket"])
        self.assertEqual("mttr", mttr_only["metric"])

        # 5. gauge respects top-level max, warning, ok
        gauge = data(self.reader, "gauge", model="finding", filters={"active": "true"},
                     pass_filters={"sla_days_remaining_greater_than_equal_to": 0},
                     ok=90, warning=75, max=100)
        self.assertEqual({"ok": 90, "warning": 75}, gauge["thresholds"])
        self.assertNotIn("max", gauge)
        self.assertEqual("danger", gauge["tone"])

        # 6. sla_burndown respects window_days
        sla = data(self.reader, "sla_burndown", window_days=7, include_overdue=True)
        self.assertEqual(7, sla["days_threshold"])
        self.assertEqual(7, sla["window_days"])
        self.assertEqual(2, sla["summary"]["total"])

        # 7. aging respects window_days
        aging_all = data(self.reader, "aging", filters={"active": "true"}, date_field="date", window_days=365)
        self.assertEqual(2, aging_all["total"])
        aging_30 = data(self.reader, "aging", filters={"active": "true"}, date_field="date", window_days=30)
        self.assertEqual(1, aging_30["total"])

        # 8. validate_config validates empty top_n config and aligned keys
        widgets.validate_config("top_n", {})
        widgets.validate_config("priority_histogram", {"bins": 5})
        widgets.validate_config("gauge", {"ok": 80, "warning": 50, "max": 100, "pass_filters": {"active": "true"}})
        widgets.validate_config("velocity", {"bucket": "week", "window_days": 30})
        widgets.validate_config("mttr_mttd", {"bucket": "month", "metric": "mttr", "window_days": 90})
        widgets.validate_config("aging", {"window_days": 30})
        widgets.validate_config("sla_burndown", {"window_days": 14})

    def test_recent_activity_and_my_work_are_scoped(self):
        recent = data(self.reader, "recent_activity", model="finding", limit=50)
        self.assertTrue(all(i["title"].startswith("A ") for i in recent["items"]))
        Finding.objects.filter(pk=self.b_high.pk).update(under_review=True)
        Finding.objects.filter(pk=self.a_high.pk).update(under_review=True, review_requested_by=self.reader)
        self.b_high.reviewers.add(self.reader)  # reviewer of a finding the reader cannot see
        self.a_crit.reviewers.add(self.reader)
        Finding.objects.filter(pk=self.a_crit.pk).update(under_review=True)
        work = data(self.reader, "my_work", buckets=["pending_reviews", "requested_reviews", "assigned_to_me"])["buckets"]
        self.assertEqual(["A Critical"], [i["title"] for i in work["pending_reviews"]["items"]])
        self.assertEqual(1, work["pending_reviews"]["total"])
        self.assertEqual(["A High"], [i["title"] for i in work["requested_reviews"]["items"]])
        self.assertEqual("unavailable", work["assigned_to_me"]["availability"])
        self.assertIsNone(work["assigned_to_me"]["total"])

    def test_my_risk_acceptances(self):
        ra = Risk_Acceptance.objects.create(name="Accepted A", owner=self.reader,
                                            expiration_date=timezone.now() + timedelta(days=10))
        self.test_a.engagement.risk_acceptance.add(ra)
        work = data(self.reader, "my_work", buckets=["my_risk_acceptances"])["buckets"]["my_risk_acceptances"]
        self.assertEqual(["Accepted A"], [i["title"] for i in work["items"]])
        self.assertIn(work["items"][0]["expires_in_days"], (9, 10))
        self.assertEqual(0, data(self.outsider, "my_work", buckets=["my_risk_acceptances"])["buckets"]
                         ["my_risk_acceptances"]["total"])

    def test_measure_unique_cwes(self):
        Finding.objects.filter(pk=self.a_crit.pk).update(cwe=79)
        Finding.objects.filter(pk=self.a_high.pk).update(cwe=79)
        rows_res = data(self.reader, "count", model="finding", filters={"active": "true"})
        self.assertEqual(2, rows_res["count"])
        cwe_res = data(self.reader, "count", model="finding", measure="unique_cwes", filters={"active": "true"})
        self.assertEqual(1, cwe_res["count"])
        Finding.objects.filter(pk=self.a_high.pk).update(cwe=89)
        cwe_res2 = data(self.reader, "count", model="finding", measure="unique_cwes", filters={"active": "true"})
        self.assertEqual(2, cwe_res2["count"])

    def test_an4_gauge_ignores_a_stored_max(self):
        self.assertNotIn("max", [f["key"] for f in forms.FIELDS["gauge"]])
        cfg = {"model": "finding", "filters": {"active": "true"}, "ok": 90, "warning": 75,
               "pass_filters": {"sla_days_remaining_greater_than_equal_to": 0}}
        ctx = QueryContext(self.reader)
        self.assertEqual(widgets.gauge_data(cfg, ctx), widgets.gauge_data({**cfg, "max": 500}, ctx))
        # A stored max, whatever its value, is ignored rather than refused
        widgets.validate_config("gauge", {"model": "finding", "max": "abc"})
        self.assertNotIn("max", widgets.gauge_data({**cfg, "max": "abc"}, ctx))

    def test_an12_graph_unique_cwes_ignores_cwe_0(self):
        # The world has no active Medium finding: this group holds exactly CWEs 0, 79 and 79
        for cwe in (0, 79, 79):
            self.make_finding(self.test_a, "Medium", title=f"AN12 CWE {cwe}", cwe=cwe)
        result = data(self.admin, "graph", model="finding", group_by="severity", measure="unique_cwes",
                      filters={"active": "true"})
        by_severity = dict(zip(result["labels"], result["series"][0]["data"], strict=True))
        self.assertEqual(1, by_severity["Medium"])

    def test_measure_unique_vulnerability_ids(self):
        from dojo.vulnerability.models import FindingVulnerabilityReference, Vulnerability  # noqa: PLC0415
        FindingVulnerabilityReference.objects.filter(finding__in=[self.a_crit, self.a_high]).delete()
        v1, _ = Vulnerability.objects.get_or_create(vulnerability_id="CVE-2024-0001")
        v2, _ = Vulnerability.objects.get_or_create(vulnerability_id="CVE-2024-0002")
        FindingVulnerabilityReference.objects.create(finding=self.a_crit, vulnerability=v1, order=0)
        FindingVulnerabilityReference.objects.create(finding=self.a_high, vulnerability=v1, order=0)
        vuln_res = data(self.reader, "count", model="finding", measure="unique_vulnerability_ids", filters={"active": "true"})
        self.assertEqual(1, vuln_res["count"])
        FindingVulnerabilityReference.objects.create(finding=self.a_high, vulnerability=v2, order=1)
        vuln_res2 = data(self.reader, "count", model="finding", measure="unique_vulnerability_ids", filters={"active": "true"})
        self.assertEqual(2, vuln_res2["count"])
        chart_res = data(self.reader, "graph", model="finding", group_by="severity", measure="unique_vulnerability_ids", filters={"active": "true"})
        self.assertEqual("unique_vulnerability_ids", chart_res["measure"])
        sev_data = dict(zip(chart_res["labels"], chart_res["series"][0]["data"], strict=False))
        self.assertEqual(1, sev_data.get("Critical"))
        self.assertEqual(2, sev_data.get("High"))
