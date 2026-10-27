"""Posture formula v1: pure functions, checked against the numbers Pro's demo publishes."""
from django.test import SimpleTestCase

from dojo.pro.command_center import formula

# Pro demo receipt (3.4.201-Pro): score 378, levers +109 / +78 / +11.
PRO_DEMO = {
    "open_by_severity": {"Critical": 559, "High": 756, "Medium": 185, "Low": 499, "Info": 57},
    "sla_breached_total": 1093, "sla_tracked_open": 2007, "kev_open": 0, "epss_hist": {},
    "prioritized_open": 1693, "actionable_open": 2066, "products_total": 22, "products_assessed": 14,
    "scanned_90d": 14, "mitigated_in_window": 7, "mttr_seconds_sum_window": 684780,
    "rule_actions_window": 0, "manual_closures_window": 7,
}


def demo(**changes):
    inputs = formula.merge_inputs([PRO_DEMO])
    inputs["rule_actions_window"] = PRO_DEMO["rule_actions_window"]
    inputs.update(changes)
    return inputs


class PostureFormulaTest(SimpleTestCase):

    def test_reproduces_pro_demo_score_and_components(self):
        posture = formula.compute(demo())
        self.assertEqual(posture["score"], 378)
        self.assertEqual(posture["band"], "at_risk")
        points = {c["key"]: c["points"] for c in posture["components"]}
        self.assertEqual(points, {"severity_burden": 9.9, "sla_posture": 91.1, "coverage_confidence": 127.3,
                                  "exploit_pressure": 150.0, "automation_health": 0.0})
        values = {c["key"]: c["value"] for c in posture["components"]}
        self.assertEqual(values["severity_burden"], 0.0331)
        self.assertEqual(values["sla_posture"], 0.4554)
        self.assertEqual(values["coverage_confidence"], 0.6364)
        basis = {c["key"]: c["basis"] for c in posture["components"]}
        self.assertEqual(basis["exploit_pressure"], "no_epss_data")
        self.assertEqual(basis["automation_health"], "normal")
        self.assertEqual(posture["most_lost"], {"key": "severity_burden", "label": "Open severity burden",
                                                "weight": 300, "lost": 290})

    def test_reproduces_pro_demo_levers(self):
        levers = formula.compute(demo())["levers"]
        self.assertEqual([(lv["key"], lv["count"], lv["delta"], lv["projected_score"]) for lv in levers], [
            ("clear_sla_breaches", 1093, 109, 487),
            ("scan_never_scanned", 8, 78, 456),
            ("fix_criticals", 559, 11, 389),
        ])
        self.assertEqual(formula.lever_text(levers[0]), "Clear the 1,093 SLA breaches")
        self.assertEqual(formula.lever_text(levers[0], thousands=False), "Clear the 1093 SLA breaches")
        self.assertEqual(formula.lever_text(levers[1], assets="assets"), "Scan the 8 never-scanned assets")

    def test_component_levers_point_at_their_best_lever(self):
        components = {c["key"]: c for c in formula.compute(demo())["components"]}
        self.assertEqual(components["sla_posture"]["lever"]["key"], "clear_sla_breaches")
        self.assertEqual(components["coverage_confidence"]["lever"]["delta"], 78)
        self.assertIsNone(components["automation_health"]["lever"])

    def test_bands(self):
        self.assertEqual(formula.band_for(800).key, "strong")
        self.assertEqual(formula.band_for(799).key, "needs_attention")
        self.assertEqual(formula.band_for(600).key, "needs_attention")
        self.assertEqual(formula.band_for(599).key, "at_risk")
        self.assertEqual(formula.band_for(0).key, "at_risk")

    def test_neutral_values(self):
        inputs = demo(sla_tracked_open=0, sla_breached_total=0, rule_actions_window=0, manual_closures_window=0)
        components = {c["key"]: c for c in formula.compute(inputs)["components"]}
        self.assertEqual(components["sla_posture"]["value"], formula.SLA_NEUTRAL_VALUE)
        self.assertEqual(components["sla_posture"]["basis"], "untracked")
        self.assertEqual(components["automation_health"]["value"], formula.AUTOMATION_NEUTRAL_VALUE)
        self.assertEqual(components["automation_health"]["basis"], "idle")

    def test_no_rules_ledger_uses_the_neutral_value_not_zero(self):
        components = {c["key"]: c for c in formula.compute(demo(rule_actions_window=None))["components"]}
        self.assertEqual(components["automation_health"]["points"], 75.0)
        self.assertEqual(components["automation_health"]["basis"], "no_rules_ledger")

    def test_automation_ratio(self):
        value, basis = formula.component_value("automation_health", {"rule_actions_window": 3, "manual_closures_window": 1})
        self.assertEqual((value, basis), (0.75, "normal"))

    def test_kev_half_life(self):
        value, _ = formula.component_value("exploit_pressure", {"kev_open": 4, "epss_hist": {}})
        self.assertAlmostEqual(value, 0.5)
        value, _ = formula.component_value("exploit_pressure", {"kev_open": 8, "epss_hist": {}})
        self.assertAlmostEqual(value, 0.25)

    def test_epss_p90_sharpens_exploit_pressure(self):
        # 10 findings: nine at 0.01-0.02, one at 0.95 -> the 9th of 10 ranks in bucket 1 (upper edge 0.02)
        hist = {"1": 9, "95": 1}
        self.assertEqual(formula.epss_p90(hist), 0.02)
        hist = {"1": 5, "95": 5}
        self.assertEqual(formula.epss_p90(hist), 0.96)
        value, basis = formula.component_value("exploit_pressure", {"kev_open": 0, "epss_hist": hist})
        self.assertEqual(basis, "normal")
        self.assertAlmostEqual(value, 1 - 0.5 * 0.96)
        self.assertIsNone(formula.epss_p90({}))
        self.assertEqual(formula.epss_bin(1.0), 99)
        self.assertEqual(formula.epss_bin(0.0), 0)
        self.assertEqual(formula.epss_bin(0.4567), 45)

    def test_merge_inputs_is_additive(self):
        a = formula.empty_inputs()
        a.update({"open_by_severity": {**a["open_by_severity"], "High": 2}, "products_total": 1, "epss_hist": {"3": 1}})
        b = formula.empty_inputs()
        b.update({"open_by_severity": {**b["open_by_severity"], "High": 1, "Low": 4}, "products_total": 1,
                  "epss_hist": {"3": 2, "7": 1}, "rule_actions_window": 5})
        merged = formula.merge_inputs([a, b])
        self.assertEqual(merged["open_by_severity"]["High"], 3)
        self.assertEqual(merged["open_by_severity"]["Low"], 4)
        self.assertEqual(merged["products_total"], 2)
        self.assertEqual(merged["epss_hist"], {"3": 3, "7": 1})
        self.assertEqual(merged["rule_actions_window"], 5)
        self.assertIsNone(formula.merge_inputs([a])["rule_actions_window"])

    def test_burden_density_uses_assessed_assets(self):
        self.assertAlmostEqual(formula.burden_density(PRO_DEMO), 10239 / 14)
        self.assertEqual(formula.burden_density({"open_by_severity": {}, "products_assessed": 0}), 0.0)

    def test_perfect_scope_scores_1000_with_no_levers(self):
        inputs = formula.empty_inputs()
        inputs.update({"products_total": 3, "products_assessed": 3, "scanned_90d": 3, "sla_tracked_open": 5,
                       "rule_actions_window": 4, "manual_closures_window": 0})
        posture = formula.compute(inputs)
        self.assertEqual(posture["score"], 1000)
        self.assertEqual(posture["band"], "strong")
        self.assertEqual(posture["levers"], [])

    def test_formula_document_shape(self):
        doc = formula.formula_document()
        self.assertEqual(doc["version"], 1)
        self.assertEqual(doc["scale"]["max"], 1000)
        self.assertEqual([b["key"] for b in doc["scale"]["bands"]], ["strong", "needs_attention", "at_risk"])
        self.assertEqual(doc["constants"]["severity_weights"], {"Critical": 10, "High": 5, "Medium": 2, "Low": 1, "Info": 0})
        self.assertEqual(doc["constants"]["burden_half_density"], 25)
        self.assertEqual([c["weight"] for c in doc["components"]], [300, 200, 200, 150, 150])
        self.assertEqual(sum(c.weight for c in formula.COMPONENTS), formula.SCALE_MAX)

    def test_display_inputs_replaces_histogram_with_percentile(self):
        shown = formula.display_inputs(demo(epss_hist={"10": 4}))
        self.assertNotIn("epss_hist", shown)
        self.assertEqual(shown["epss_p90_open"], 0.11)
