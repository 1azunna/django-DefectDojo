"""Pure tests of the scoring formula, bands, floors and ceilings (no database)."""
import math
from datetime import date
from types import SimpleNamespace
from unittest import TestCase

from dojo.pro.prioritization import services
from dojo.pro.prioritization.constants import SCALAR_FIELDS, Reachability, RiskBand
from dojo.pro.prioritization.services import AssetInputs, FindingInputs, compute_priority


def make_engine(**overrides):
    values = dict.fromkeys(SCALAR_FIELDS, 1.0)
    values.update(
        low_risk_threshold=44.0, medium_risk_threshold=206.8, needs_action_risk_threshold=290.4,
        urgent_risk_threshold=440.0, actively_exploited_risk_floor=RiskBand.NEEDS_ACTION,
        reachable_risk_floor=None, unreachable_risk_ceiling=None, unreachable_ceiling_min_confidence=0.8,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


NO_ASSET = AssetInputs()
MID_ASSET = AssetInputs(business_criticality="high", internet_accessible=True)  # factor 1 + .375 + .5


class SeverityTermTest(TestCase):
    def test_severity_base_alone(self):
        for severity, expected in (("Critical", 35.0), ("High", 25.0), ("Medium", 15.0), ("Low", 5.0), ("Info", 0.0)):
            with self.subTest(severity=severity):
                result = compute_priority(FindingInputs(severity=severity), NO_ASSET, make_engine())
                self.assertEqual(expected, result.priority)
                self.assertEqual(expected, result.factors["severity"]["points"])

    def test_severity_scalar_scales_base(self):
        result = compute_priority(FindingInputs(severity="Critical"), NO_ASSET, make_engine(finding_severity_scalar=2.0))
        self.assertEqual(70.0, result.priority)

    def test_unknown_severity_is_scored_as_info(self):
        result = compute_priority(FindingInputs(severity="Bogus"), NO_ASSET, make_engine())
        self.assertEqual(0.0, result.priority)
        self.assertEqual(RiskBand.LOW, result.risk)


class ExploitabilityTermTest(TestCase):
    def test_epss_uses_square_root_and_severity_weight(self):
        result = compute_priority(FindingInputs(severity="High", epss_score=0.25), NO_ASSET, make_engine())
        # 25 + 15 * W(High)=4 * sqrt(.25)=.5 -> 25 + 30
        self.assertEqual(55.0, result.priority)
        self.assertEqual("epss", result.factors["exploitability"]["source"])

    def test_kev_counts_as_maximum_evidence(self):
        engine = make_engine(actively_exploited_risk_floor=None)
        result = compute_priority(FindingInputs(severity="Critical", epss_score=0.01, known_exploited=True), NO_ASSET, engine)
        self.assertEqual(35.0 + 75.0, result.priority)
        self.assertEqual("kev", result.factors["exploitability"]["source"])

    def test_missing_epss_adds_nothing(self):
        result = compute_priority(FindingInputs(severity="Critical", epss_score=None), NO_ASSET, make_engine())
        self.assertEqual(0.0, result.factors["exploitability"]["points"])
        self.assertEqual("none", result.factors["exploitability"]["source"])

    def test_zero_scalar_excludes_term(self):
        result = compute_priority(FindingInputs(severity="Critical", epss_score=0.81), NO_ASSET,
                                  make_engine(finding_external_score_scalar=0.0))
        self.assertEqual(35.0, result.priority)


class EndpointTermTest(TestCase):
    def test_linear_per_endpoint_until_cap(self):
        engine = make_engine()
        p1 = compute_priority(FindingInputs(severity="Low", endpoint_count=1), NO_ASSET, engine)
        p2 = compute_priority(FindingInputs(severity="Low", endpoint_count=2), NO_ASSET, engine)
        self.assertAlmostEqual(10 / 24, p2.factors["endpoints"]["points"] - p1.factors["endpoints"]["points"], places=3)
        self.assertEqual(5.83, p2.priority)
        capped = compute_priority(FindingInputs(severity="Low", endpoint_count=500), NO_ASSET, engine).priority
        self.assertEqual(15.0, capped)


class ReachabilityTermTest(TestCase):
    def test_runtime_reachability_adds_weighted_points(self):
        result = compute_priority(FindingInputs(severity="Critical", reachability=Reachability.REACHABLE_RUNTIME),
                                  NO_ASSET, make_engine())
        self.assertEqual(35.0 + 40.0, result.priority)

    def test_unknown_reachability_adds_nothing(self):
        result = compute_priority(FindingInputs(severity="Critical"), NO_ASSET, make_engine())
        self.assertEqual(0.0, result.factors["reachability"]["points"])


class AssetFactorTest(TestCase):
    def test_unset_asset_attributes_add_nothing(self):
        factor, terms = services.asset_factor(NO_ASSET, make_engine())
        self.assertEqual(1.0, factor)
        self.assertIsNone(terms["business_criticality"]["evidence"])

    def test_asset_context_multiplies_the_sum(self):
        result = compute_priority(FindingInputs(severity="Critical"), MID_ASSET, make_engine())
        self.assertEqual(round(35.0 * 1.875, 2), result.priority)
        self.assertEqual(1.875, result.factors["asset"]["factor"])

    def test_log_ratios(self):
        self.assertAlmostEqual(math.log10(5001) / 7, services.user_records_ratio(5000))
        self.assertEqual(1.0, services.revenue_ratio(10**12))
        self.assertIsNone(services.revenue_ratio(None))

    def test_zero_asset_scalar_excludes_attribute(self):
        engine = make_engine(product_internet_accessible_scalar=0.0)
        factor, _terms = services.asset_factor(AssetInputs(internet_accessible=True), engine)
        self.assertEqual(1.0, factor)


class BandsAndScoreTest(TestCase):
    def test_threshold_belongs_to_band_below(self):
        thresholds = [44.0, 206.8, 290.4, 440.0]
        self.assertEqual(RiskBand.LOW, services.band_for(44.0, thresholds))
        self.assertEqual(RiskBand.MEDIUM, services.band_for(44.01, thresholds))
        self.assertEqual(RiskBand.NEEDS_ACTION, services.band_for(290.4, thresholds))
        self.assertEqual(RiskBand.URGENT, services.band_for(290.41, thresholds))
        self.assertEqual(RiskBand.URGENT, services.band_for(9999, thresholds))

    def test_risk_score_is_percent_of_urgent_capped(self):
        self.assertEqual(66, services.risk_score_for(760.32, 1151.99))
        self.assertEqual(17, services.risk_score_for(195.72, 1151.99))
        self.assertEqual(5, services.risk_score_for(61.77, 1151.99))
        self.assertEqual(100, services.risk_score_for(5000, 1151.99))
        self.assertEqual(0, services.risk_score_for(0, 1151.99))

    def test_bands_from_pro_default_thresholds(self):
        self.assertEqual([10, 47, 66, 100], services.risk_bands([115.19, 541.44, 760.32, 1151.99]))

    def test_normalization_table_and_recommended_thresholds(self):
        table = services.normalization_table(make_engine())
        self.assertEqual({"min_priority": 35.0, "mid_priority": 182.81, "max_priority": 440.0}, table["critical"])
        self.assertEqual(0.0, table["info"]["min_priority"])
        self.assertEqual({"low_risk_threshold": 44.0, "medium_risk_threshold": 206.8,
                          "needs_action_risk_threshold": 290.4, "urgent_risk_threshold": 440.0},
                         table["risk_thresholds"])

    def test_recommendation_follows_multipliers(self):
        doubled = services.normalization_table(make_engine(finding_external_score_scalar=2.0))
        self.assertGreater(doubled["critical"]["max_priority"], 440.0)
        self.assertEqual(round(doubled["critical"]["max_priority"] * 0.47, 2),
                         doubled["risk_thresholds"]["medium_risk_threshold"])


class FloorsAndCeilingsTest(TestCase):
    def test_actively_exploited_floor_raises_to_band_threshold(self):
        finding = FindingInputs(severity="Low", known_exploited=True, kev_date=date(2024, 8, 27))
        result = compute_priority(finding, NO_ASSET, make_engine())
        self.assertEqual(290.4, result.priority)
        self.assertEqual(RiskBand.NEEDS_ACTION, result.risk)
        self.assertEqual(66, result.risk_score)
        adjustment = result.factors["adjustments"][0]
        self.assertEqual("actively_exploited_floor", adjustment["rule"])
        self.assertIn("2024-08-27", adjustment["reason"])

    def test_floor_never_lowers(self):
        engine = make_engine(actively_exploited_risk_floor=RiskBand.LOW)
        result = compute_priority(FindingInputs(severity="Critical", known_exploited=True), MID_ASSET, engine)
        self.assertGreater(result.priority, 44.0)
        self.assertEqual([], result.factors["adjustments"])

    def test_no_floor_configured(self):
        engine = make_engine(actively_exploited_risk_floor=None)
        result = compute_priority(FindingInputs(severity="Low", known_exploited=True), NO_ASSET, engine)
        self.assertEqual(5.0 + 30.0, result.priority)
        self.assertEqual(RiskBand.LOW, result.risk)

    def test_urgent_floor(self):
        engine = make_engine(actively_exploited_risk_floor=RiskBand.URGENT)
        result = compute_priority(FindingInputs(severity="Info", known_exploited=True), NO_ASSET, engine)
        self.assertEqual((440.0, RiskBand.URGENT, 100), (result.priority, result.risk, result.risk_score))

    def test_reachable_floor_only_for_confirmed_reachability(self):
        engine = make_engine(reachable_risk_floor=RiskBand.NEEDS_ACTION)
        confirmed = compute_priority(FindingInputs(severity="Low", reachability=Reachability.REACHABLE_STATIC),
                                     NO_ASSET, engine)
        self.assertEqual(RiskBand.NEEDS_ACTION, confirmed.risk)
        potential = compute_priority(FindingInputs(severity="Low", reachability=Reachability.POTENTIALLY_REACHABLE),
                                     NO_ASSET, engine)
        self.assertEqual(RiskBand.LOW, potential.risk)

    def test_unreachable_ceiling_needs_confidence(self):
        engine = make_engine(unreachable_risk_ceiling=RiskBand.LOW, finding_severity_scalar=2.0)
        finding = FindingInputs(severity="Critical", reachability=Reachability.UNREACHABLE, reachability_confidence=0.9)
        capped = compute_priority(finding, MID_ASSET, engine)
        self.assertEqual((44.0, RiskBand.LOW), (capped.priority, capped.risk))
        unsure = FindingInputs(severity="Critical", reachability=Reachability.UNREACHABLE, reachability_confidence=0.5)
        self.assertEqual(RiskBand.MEDIUM, compute_priority(unsure, MID_ASSET, engine).risk)

    def test_unreachable_ceiling_never_caps_actively_exploited(self):
        engine = make_engine(unreachable_risk_ceiling=RiskBand.LOW)
        finding = FindingInputs(severity="Critical", known_exploited=True, reachability=Reachability.UNREACHABLE,
                                reachability_confidence=1.0)
        result = compute_priority(finding, NO_ASSET, engine)
        self.assertEqual(RiskBand.NEEDS_ACTION, result.risk)
        self.assertEqual(["actively_exploited_floor"], [a["rule"] for a in result.factors["adjustments"]])


class FactorsTest(TestCase):
    def test_factors_explain_every_term_and_sum(self):
        finding = FindingInputs(severity="High", epss_score=0.36, endpoint_count=6)
        asset = AssetInputs(business_criticality="very high", user_records=10**7, revenue=10**9,
                            external_audience=True, internet_accessible=True)
        result = compute_priority(finding, asset, make_engine())
        f = result.factors
        total = (f["severity"]["points"] + f["exploitability"]["points"] + f["endpoints"]["points"]
                 + f["reachability"]["points"])
        self.assertAlmostEqual(f["base_points"], total, places=3)
        self.assertEqual(2.75, f["asset"]["factor"])
        self.assertAlmostEqual(result.priority, round(total * 2.75, 2), places=2)
        self.assertEqual([10, 47, 66, 100], f["bands"])
