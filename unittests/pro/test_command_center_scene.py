"""Command Center scene: contract keys, numbers on fixture data, authorization scoping, views, no writes on GET."""
import json
from datetime import timedelta
from unittest.mock import patch

from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding
from dojo.pro.command_center import automation, queries, services
from dojo.pro.command_center.models import PostureLedgerDay
from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.prioritization.models import FindingPriority
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

SCENE_KEYS = {"contract_version", "as_of", "availability", "live", "window_days", "window", "scope", "generated_at",
              "labels", "features", "brief", "sources", "flow", "automation", "score", "outcomes", "families", "strip"}
METRIC_KEYS = {"value", "availability", "delta", "delta_pct", "drill"}


class CommandCenterWorld(ProWorldMixin):

    """
    Asset A (reader may view): 1 Critical past SLA, 1 High open discovered 40 days ago, 1 Medium resolved
    yesterday, 1 Low known exploited, 1 Info duplicate, 1 High false positive.
    Asset B: 1 Critical past SLA, 1 High under review.
    """

    @classmethod
    def build_cc_world(cls):
        cls.build_world()
        today = timezone.localdate()
        cls.today = today
        cls.now = timezone.now()
        make = cls.make_finding
        cls.f_crit_a = make(cls.test_a, "Critical", title="crit a")
        cls.f_high_old = make(cls.test_a, "High", title="high old")
        cls.f_med_fixed = make(cls.test_a, "Medium", title="medium fixed", active=False)
        cls.f_low_kev = make(cls.test_a, "Low", title="low kev")
        cls.f_info_dup = make(cls.test_a, "Info", title="info dup", active=False)
        cls.f_high_fp = make(cls.test_a, "High", title="high fp", active=False)
        cls.f_crit_b = make(cls.test_b, "Critical", title="crit b")
        cls.f_high_review = make(cls.test_b, "High", title="high review")
        upd = Finding.objects.filter
        upd(id=cls.f_crit_a.id).update(date=today - timedelta(days=2), sla_expiration_date=today - timedelta(days=1))
        upd(id=cls.f_high_old.id).update(date=today - timedelta(days=40), sla_expiration_date=today + timedelta(days=10))
        cls.mitigated_at = cls.now - timedelta(days=1)
        upd(id=cls.f_med_fixed.id).update(date=today - timedelta(days=5), is_mitigated=True, mitigated=cls.mitigated_at,
                                         sla_expiration_date=None)
        upd(id=cls.f_low_kev.id).update(date=today - timedelta(days=3), known_exploited=True,
                                       kev_date=today - timedelta(days=100), sla_expiration_date=None)
        upd(id=cls.f_info_dup.id).update(date=today - timedelta(days=1), duplicate=True, sla_expiration_date=None)
        upd(id=cls.f_high_fp.id).update(date=today - timedelta(days=1), false_p=True, sla_expiration_date=None)
        upd(id=cls.f_crit_b.id).update(date=today - timedelta(days=1), sla_expiration_date=today - timedelta(days=3))
        upd(id=cls.f_high_review.id).update(date=today - timedelta(days=1), under_review=True, sla_expiration_date=None)


@patch("dojo.pro.command_center.services._scoring_available", new=lambda: False)
class SceneNumbersTest(CommandCenterWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_cc_world()

    def setUp(self):
        cache.clear()

    def scene(self, user, **kwargs):
        return services.build_scene(user, use_cache=False, **kwargs)

    def test_contract_keys(self):
        scene = self.scene(self.admin)
        self.assertEqual(set(scene), SCENE_KEYS)
        self.assertEqual(scene["contract_version"], 1)
        self.assertEqual(scene["availability"], "live")
        self.assertTrue(scene["live"])
        self.assertEqual(scene["window_days"], 30)
        self.assertEqual(scene["window"], {"start": (self.today - timedelta(days=29)).isoformat(), "end": self.today.isoformat()})
        self.assertEqual(set(scene["flow"]), {"ingested", "unique", "actionable", "stages", "gaps"})
        self.assertEqual(set(scene["flow"]["gaps"]), {"matched_existing", "rules_removed", "manual_triage"})
        self.assertEqual(set(scene["outcomes"]), {"needs_attention", "in_progress", "mitigated_with_controls", "resolved", "accepted_risk"})
        self.assertEqual(set(scene["strip"]), {"vulnerable_assets", "active", "mttr", "auto_handled", "scanned_30d"})
        for envelope in [scene["flow"]["ingested"], scene["flow"]["unique"], scene["flow"]["actionable"], scene["score"],
                         *scene["outcomes"].values(), *scene["strip"].values()]:
            self.assertTrue(set(envelope).issuperset(METRIC_KEYS), envelope)
        self.assertEqual({c["key"] for c in scene["score"]["components"]},
                         {"severity_burden", "sla_posture", "coverage_confidence", "exploit_pressure", "automation_health"})
        json.dumps(scene)  # serialisable

    @patch.object(automation, "_providers", [])  # the no-rules-ledger path
    def test_flow_numbers(self):
        flow = self.scene(self.admin)["flow"]
        self.assertEqual(flow["ingested"]["value"], 7)  # the High discovered 40 days ago is outside the window
        self.assertEqual(flow["unique"]["value"], 6)
        self.assertEqual({k: v["value"] for k, v in flow["unique"]["by_severity"].items()},
                         {"Critical": 2, "High": 2, "Medium": 1, "Low": 1, "Info": 0})
        self.assertEqual(flow["stages"]["after_triage"], 5)
        actionable = flow["actionable"]
        self.assertEqual(actionable["method"], "fallback")
        self.assertEqual(actionable["by_risk"]["Urgent"]["value"], 3)  # two Criticals past SLA + the KEV
        self.assertEqual(actionable["by_risk"]["Needs Action"]["value"], 1)
        self.assertEqual(actionable["value"], 4)
        self.assertIsNone(actionable["drill"])
        self.assertIn("Risk scoring is not configured", actionable["definition"])
        self.assertEqual(flow["gaps"]["rules_removed"]["availability"], "unavailable")
        self.assertIsNone(flow["gaps"]["rules_removed"]["value"])
        self.assertEqual(flow["gaps"]["manual_triage"]["availability"], "unavailable")

    def test_outcomes_and_families(self):
        scene = self.scene(self.admin)
        outcomes = scene["outcomes"]
        self.assertEqual(outcomes["needs_attention"]["value"], 2)
        self.assertEqual(outcomes["needs_attention"]["parts"]["known_exploited"]["value"], 1)
        self.assertEqual(outcomes["in_progress"]["value"], 1)
        self.assertEqual(outcomes["in_progress"]["parts"]["claimed"]["availability"], "unavailable")
        self.assertEqual(outcomes["in_progress"]["parts"]["ticketed"]["availability"], "unavailable")  # Jira is off
        self.assertEqual(outcomes["resolved"]["value"], 1)
        self.assertEqual(outcomes["accepted_risk"]["value"], 0)
        self.assertEqual(outcomes["mitigated_with_controls"]["value"], 0)
        self.assertEqual(scene["families"]["active"]["by_severity"]["Critical"]["value"], 2)
        self.assertEqual(scene["families"]["mitigated"]["by_severity"]["Medium"]["value"], 1)
        drill = outcomes["needs_attention"]["drill"]
        self.assertEqual(drill["label"], "Critical and High findings past SLA")
        self.assertTrue(drill["url"].startswith(reverse("open_findings") + "?"))
        self.assertIn("outside_of_sla=1", drill["url"])
        self.assertIn("severity=Critical", drill["url"])

    @patch.object(automation, "_providers", [])  # the no-rules-ledger path
    def test_strip_numbers(self):
        strip = self.scene(self.admin)["strip"]
        self.assertEqual((strip["vulnerable_assets"]["value"], strip["vulnerable_assets"]["total"]), (2, 2))
        self.assertEqual(strip["vulnerable_assets"]["never_scanned"]["value"], 0)
        self.assertEqual(strip["active"]["value"], 5)
        self.assertEqual({k: v["value"] for k, v in strip["active"]["by_severity"].items()},
                         {"Critical": 2, "High": 2, "Medium": 0, "Low": 1, "Info": 0})
        self.assertEqual(strip["scanned_30d"]["value"], 2)
        expected = (self.mitigated_at - queries.day_start(self.today - timedelta(days=5))).total_seconds() / 86400
        self.assertEqual(strip["mttr"]["value"], round(expected, 1))
        self.assertEqual(strip["mttr"]["resolved"], 1)
        self.assertEqual(strip["mttr"]["by_severity"]["Medium"], round(expected, 1))
        self.assertIsNone(strip["mttr"]["by_severity"]["Critical"])
        self.assertEqual(strip["auto_handled"]["availability"], "unavailable")
        self.assertEqual(strip["auto_handled"]["manual_closures"], 1)

    def test_sources(self):
        sources = self.scene(self.admin)["sources"]
        self.assertEqual(len(sources), 1)
        source = sources[0]
        self.assertEqual(source["label"], "Pro Unit Scan")
        self.assertEqual(source["volume"], 7)
        self.assertEqual(source["share"], 1.0)
        self.assertEqual(source["records"], 0)
        self.assertEqual(source["state"], "silent")  # no import was ever recorded for it
        self.assertIsNone(source["errors"])
        self.assertIn(f"test__test_type={self.test_type.id}", source["drill"]["url"])

    def test_score_and_brief(self):
        scene = self.scene(self.admin)
        score = scene["score"]
        self.assertEqual(score["availability"], "live")
        self.assertGreaterEqual(score["value"], 0)
        self.assertLessEqual(score["value"], 1000)
        self.assertEqual(score["inputs"]["kev_open"], 1)
        self.assertEqual(score["inputs"]["sla_breached_total"], 2)
        self.assertEqual(score["inputs"]["products_total"], 2)
        self.assertIsNone(score["delta_30d"])  # no ledger yet
        self.assertEqual(score["drill"]["kind"], "posture_why")
        brief = scene["brief"]
        self.assertEqual(len(brief), 2)
        self.assertEqual(brief[0]["text"], "2 Critical or High findings are past their SLA, with 5 actionable findings open overall.")
        self.assertEqual(brief[0]["cites"], ["past_sla_critical_high", "actionable_open"])
        self.assertIn("to raise the score most (at least +", brief[1]["text"])

    def test_window_seven_days_excludes_older_findings(self):
        scene = self.scene(self.admin, window_days=7)
        self.assertEqual(scene["window_days"], 7)
        self.assertEqual(scene["flow"]["ingested"]["value"], 7)
        scene = self.scene(self.admin, window_days=999)  # not allowed: default window
        self.assertEqual(scene["window_days"], 30)

    def test_reader_sees_only_their_asset(self):
        scene = self.scene(self.reader)
        self.assertEqual(scene["flow"]["ingested"]["value"], 5)
        self.assertEqual(scene["outcomes"]["needs_attention"]["value"], 1)
        self.assertEqual(scene["outcomes"]["in_progress"]["value"], 0)
        self.assertEqual(scene["strip"]["active"]["value"], 3)
        self.assertEqual((scene["strip"]["vulnerable_assets"]["value"], scene["strip"]["vulnerable_assets"]["total"]), (1, 1))
        self.assertEqual(scene["score"]["inputs"]["products_total"], 1)

    def test_outsider_sees_zeros_and_no_score(self):
        scene = self.scene(self.outsider)
        self.assertEqual(scene["flow"]["ingested"]["value"], 0)
        self.assertEqual(scene["outcomes"]["needs_attention"]["value"], 0)
        self.assertEqual(scene["strip"]["active"]["value"], 0)
        self.assertEqual(scene["strip"]["vulnerable_assets"]["total"], 0)
        self.assertEqual(scene["sources"], [])
        self.assertIsNone(scene["score"]["value"])
        self.assertEqual(scene["score"]["availability"], "unavailable")

    def test_past_day_without_ledger_is_unavailable(self):
        scene = self.scene(self.admin, as_of=self.today - timedelta(days=10))
        self.assertFalse(scene["live"])
        self.assertEqual(scene["availability"], "unavailable")
        self.assertEqual(scene["brief"], [])
        self.assertIsNone(scene["score"]["value"])
        self.assertEqual(scene["outcomes"]["needs_attention"]["availability"], "unavailable")
        self.assertEqual(scene["outcomes"]["resolved"]["availability"], "live")
        self.assertEqual(scene["strip"]["active"]["availability"], "unavailable")

    def test_risk_engine_bands_when_scored(self):
        for finding, band in ((self.f_crit_a, RiskBand.URGENT), (self.f_high_review, RiskBand.NEEDS_ACTION),
                              (self.f_low_kev, RiskBand.LOW)):
            FindingPriority.objects.update_or_create(finding=finding, defaults={
                "priority": 50.0, "risk": band, "risk_score": 50, "calculated_at": self.now})
        with patch("dojo.pro.command_center.services._scoring_available", return_value=True):
            actionable = self.scene(self.admin)["flow"]["actionable"]
        self.assertEqual(actionable["method"], "risk_engine")
        self.assertEqual(actionable["by_risk"]["Urgent"]["value"], 1)
        self.assertEqual(actionable["by_risk"]["Needs Action"]["value"], 1)
        self.assertIn("risk=Urgent", actionable["drill"]["url"])


@patch("dojo.pro.command_center.services._scoring_available", new=lambda: False)
class CommandCenterViewsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, CommandCenterWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_cc_world()

    def setUp(self):
        cache.clear()

    def test_home_renders_with_data(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_home"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'id="cc-scene"')
        self.assertContains(response, "Command Center numbers as a table")
        self.assertContains(response, "2 Critical or High findings are past their SLA")
        self.assertContains(response, "Present on TV")
        self.assertEqual(response.context["scene"]["strip"]["active"]["value"], 5)

    def test_ui_alias_redirects_home(self):
        self.client.force_login(self.admin)
        response = self.client.get("/ui/?window=7")
        self.assertRedirects(response, reverse("pro_home") + "?window=7", fetch_redirect_response=False)

    def test_scene_json_is_scoped(self):
        self.client.force_login(self.reader)
        data = self.client.get(reverse("pro_home_scene"), {"window": 30}).json()
        self.assertEqual(data["strip"]["active"]["value"], 3)
        self.client.force_login(self.outsider)
        data = self.client.get(reverse("pro_home_scene")).json()
        self.assertEqual(data["strip"]["active"]["value"], 0)

    def test_requires_login(self):
        response = self.client.get(reverse("pro_home_scene"))
        self.assertEqual(response.status_code, 302)

    def test_get_only(self):
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(reverse("pro_home_scene")).status_code, 405)
        self.assertEqual(self.client.post(reverse("pro_home")).status_code, 405)

    def test_get_has_no_writes(self):
        self.client.force_login(self.admin)
        urls = [reverse("pro_home"), reverse("pro_home_scene"), reverse("pro_home_why"), reverse("pro_kiosk"),
                reverse("pro_home_drill", args=["vulnerable"]), reverse("pro_home_drill", args=["receipts"]),
                reverse("pro_home_formula")]
        before = PostureLedgerDay.objects.count()
        for url in urls:
            with CaptureQueriesContext(connection) as ctx:
                resp = self.client.get(url)
                self.assertIn(resp.status_code, {200, 302}, url)
            writes = [q["sql"] for q in ctx.captured_queries
                      if q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))
                      and "django_session" not in q["sql"] and "dojo_user" not in q["sql"].split("SET")[0]]
            self.assertEqual(writes, [], url)
        self.assertEqual(PostureLedgerDay.objects.count(), before)

    def test_scene_query_budget(self):
        services.build_scene(self.admin, use_cache=False)  # warm lazy imports and the URLconf
        with CaptureQueriesContext(connection) as ctx:
            services.build_scene(self.admin, use_cache=False)
        # 13 scene queries + 2 for the rules automation ledger (current and previous window)
        self.assertLessEqual(len(ctx.captured_queries), 16, [q["sql"][:120] for q in ctx.captured_queries])
        with CaptureQueriesContext(connection) as ctx:
            services.build_scene(self.admin)
            services.build_scene(self.admin)  # second call is served from the 60 s cache
        cached_run = len(ctx.captured_queries)
        self.assertLessEqual(cached_run, 16 + 3)

    @patch.object(automation, "_providers", [])  # the no-rules-ledger path
    def test_why_drawer(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_home_why"))
        self.assertContains(response, "Open severity burden")
        self.assertContains(response, "Top Improvement Levers")
        self.assertContains(response, "No Rules Ledger")
        self.assertContains(response, "Raw Inputs (the Receipt)")
        self.assertContains(response, reverse("pro_home_formula"))

    def test_drill_drawers_are_scoped(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_home_drill", args=["vulnerable"]))
        self.assertContains(response, "Pro Asset A")
        self.assertNotContains(response, "Pro Asset B")
        self.assertEqual(self.client.get(reverse("pro_home_drill", args=["nope"])).status_code, 404)

    def test_formula_endpoint(self):
        self.client.force_login(self.reader)
        data = self.client.get(reverse("pro_home_formula")).json()
        self.assertEqual(data["version"], 1)
        self.assertEqual(len(data["components"]), 5)

    def test_kiosk(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_kiosk"), {"rotate": 45, "refresh": 60, "theme": "light"})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.url.startswith(reverse("pro_dashboard_kiosk")))
        self.assertIn("scene=command-center", response.url)
        self.assertIn("rotate=45", response.url)
        self.assertIn("refresh=60", response.url)
        self.assertIn("theme=light", response.url)
        response = self.client.get(reverse("pro_kiosk"), {"refresh": "1", "theme": "<x>"})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.url.startswith(reverse("pro_dashboard_kiosk")))
        self.assertIn("scene=command-center", response.url)


class SceneAutomationLedgerTest(CommandCenterWorld, DojoTestCase):

    """With the rules app installed, automation is read from its ledger instead of being unavailable."""

    @classmethod
    def setUpTestData(cls):
        cls.build_cc_world()

    def setUp(self):
        super().setUp()
        cache.clear()

    def test_rules_ledger_makes_automation_live(self):
        self.assertTrue(automation.available())
        scene = services.build_scene(self.admin, use_cache=False)
        self.assertEqual(scene["flow"]["gaps"]["rules_removed"]["availability"], "live")
        self.assertEqual(scene["flow"]["gaps"]["rules_removed"]["value"], 0)
        self.assertEqual(scene["strip"]["auto_handled"]["availability"], "live")
