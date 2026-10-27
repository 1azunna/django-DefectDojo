"""Remediation grouping rules and SLA windows: pure functions, no database."""
import datetime
from types import SimpleNamespace
from unittest import TestCase

from dojo.pro.remediation import grouping, queries
from dojo.pro.remediation.constants import ActionType, Confidence, Rule, ScopeType, SlaState, SourceCategory


def facts(**fields):
    base = {"id": 1, "product_id": 7, "product_name": "Checkout API", "title": "Some finding", "severity": "High"}
    base.update(fields)
    return grouping.FindingFacts(**base)


class SourceCategoryTest(TestCase):
    def test_scanner_names_map_to_pro_categories(self):
        cases = {
            "Snyk Scan": SourceCategory.SCA, "Dependency Track Finding Packaging Format (FPF) Export": SourceCategory.SCA,
            "GitLab Container Scan": SourceCategory.SCA, "Trivy Scan": SourceCategory.CONTAINER,
            "Semgrep JSON Report": SourceCategory.SAST, "Checkmarx One Scan": SourceCategory.SAST,
            "ZAP Scan": SourceCategory.DAST, "Burp Scan": SourceCategory.DAST, "Acunetix Scan": SourceCategory.DAST,
            "Qualys Scan": SourceCategory.INFRASTRUCTURE, "Tenable Scan": SourceCategory.INFRASTRUCTURE,
            "Prowler Scan": SourceCategory.CLOUD, "Generic Findings Import": SourceCategory.OTHER,
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(expected, grouping.source_category(name))

    def test_unknown_scanners_fall_back_to_static_and_dynamic_flags(self):
        self.assertEqual(SourceCategory.SAST, grouping.source_category("Homegrown", static_tool=True))
        self.assertEqual(SourceCategory.DAST, grouping.source_category("Homegrown", dynamic_tool=True))


class RuleTest(TestCase):
    def test_component_rule_is_exact_upgrade_per_asset(self):
        cls = grouping.classify(facts(test_type="Snyk Scan", component_name="postcss", component_version="7.0.21",
                                      file_path="a > b > postcss", cwe=400))
        self.assertEqual((Rule.COMPONENT, Confidence.EXACT, ActionType.UPGRADE, ScopeType.ASSET),
                         (cls.rule, cls.confidence, cls.action_type, cls.scope_type))
        self.assertEqual("Upgrade postcss to a fixed version", cls.title)
        self.assertEqual("component:postcss", cls.subject)
        self.assertEqual("The findings share the component postcss on Checkout API.", cls.rationale_text)
        other_asset = grouping.classify(facts(product_id=8, test_type="Snyk Scan", component_name="postcss"))
        self.assertNotEqual(cls.grouping_key, other_asset.grouping_key)
        self.assertEqual(cls.subject, other_asset.subject)  # same campaign across assets

    def test_title_patch_rule_on_infrastructure_hosts(self):
        cls = grouping.classify(facts(test_type="Tenable Scan", title="Amazon Linux 2 : Mariadb (ALAS-2023-2057)",
                                      hosts=[("tcp", "ip-10-0-0-1.internal", None)]))
        self.assertEqual((Rule.TITLE_PATCH, Confidence.EXACT, ActionType.PATCH, ScopeType.HOST),
                         (cls.rule, cls.confidence, cls.action_type, cls.scope_type))
        self.assertEqual("Apply ALAS-2023-2057", cls.title)
        self.assertEqual("ip-10-0-0-1.internal", cls.scope_label)
        self.assertEqual("patch:alas-2023-2057", cls.subject)
        self.assertIn("vendor update ALAS-2023-2057 on ip-10-0-0-1.internal", cls.rationale_text)

    def test_title_upgrade_rule_is_heuristic(self):
        cls = grouping.classify(facts(test_type="Tenable Scan", title="PHP 7.3.x < 7.3.24 Multiple Vulnerabilities",
                                      hosts=[("", "testphp.vulnweb.com", None)]))
        self.assertEqual((Rule.TITLE_UPGRADE, Confidence.HEURISTIC, ActionType.UPGRADE),
                         (cls.rule, cls.confidence, cls.action_type))
        self.assertEqual("Upgrade PHP to 7.3.24", cls.title)
        self.assertEqual("upgrade:php:7.3.24", cls.subject)

    def test_code_cwe_rule_groups_a_file_and_weakness(self):
        first = grouping.classify(facts(test_type="Semgrep JSON Report", title="md5 used", file_path="tools/parser.py",
                                        line=10, cwe=327))
        second = grouping.classify(facts(test_type="Semgrep JSON Report", title="sha1 used",
                                         file_path="tools/parser.py", line=99, cwe=327))
        self.assertEqual((Rule.CODE_CWE, Confidence.EXACT, ActionType.CODE_CHANGE, ScopeType.CODE),
                         (first.rule, first.confidence, first.action_type, first.scope_type))
        self.assertEqual(first.grouping_key, second.grouping_key)
        self.assertEqual(("Checkout API", "tools/parser.py"), (first.scope_label, first.scope_detail))
        self.assertEqual("cwe:327", first.subject)

    def test_code_title_rule_without_cwe_keeps_the_line(self):
        cls = grouping.classify(facts(test_type="Semgrep JSON Report", title="useless-eqeq", file_path="views.py",
                                      line=2047, cwe=0))
        self.assertEqual((Rule.CODE_TITLE, Confidence.HEURISTIC), (cls.rule, cls.confidence))
        self.assertEqual("views.py:2047", cls.scope_detail)

    def test_site_rules_for_dast(self):
        hosts = [("http", "bwa", 80), ("http", "bwa", 80)]
        with_cwe = grouping.classify(facts(test_type="ZAP Scan", title="X-Frame-Options Header Not Set", cwe=16, hosts=hosts))
        self.assertEqual((Rule.SITE_CWE, ActionType.CODE_CHANGE, ScopeType.SITE), (with_cwe.rule, with_cwe.action_type, with_cwe.scope_type))
        self.assertEqual(("bwa", "http://bwa"), (with_cwe.scope_label, with_cwe.scope_detail))
        without = grouping.classify(facts(test_type="Burp Scan", title="Cross-Site Scripting (Reflected)", cwe=0,
                                          hosts=[("https", "shop.example", 8443)]))
        self.assertEqual((Rule.SITE_TITLE, ActionType.CONFIGURATION), (without.rule, without.action_type))
        self.assertEqual("https://shop.example:8443", without.scope_detail)
        self.assertEqual("The findings report the same issue on shop.example.", without.rationale_text)

    def test_infrastructure_without_advisory_is_site_title_on_the_host(self):
        cls = grouping.classify(facts(test_type="Qualys Scan", title="QID-6 | DNS Host Name",
                                      hosts=[("", "demo13.example", None)]))
        self.assertEqual((Rule.SITE_TITLE, ScopeType.HOST, ""), (cls.rule, cls.scope_type, cls.scope_detail))

    def test_title_fallback(self):
        cls = grouping.classify(facts(test_type="ZAP Scan", title="  Modern   Web Application "))
        self.assertEqual((Rule.TITLE, ActionType.OTHER, ScopeType.ASSET, Confidence.HEURISTIC),
                         (cls.rule, cls.action_type, cls.scope_type, cls.confidence))
        self.assertEqual("Fix: Modern Web Application", cls.title)
        self.assertEqual("title:modern web application", cls.subject)


class UpgradeTargetTest(TestCase):
    def test_fix_candidates_from_fix_version_or_remediation_text(self):
        self.assertEqual(["2.0.1"], grouping.fix_candidates("2.0.1", "", "lib"))
        text = "## Remediation\nUpgrade `ansi-regex` to version 4.1.1, 5.0.1, 6.0.1 or higher."
        self.assertEqual(["4.1.1", "5.0.1", "6.0.1"], grouping.fix_candidates("", text, "ansi-regex"))
        self.assertEqual([], grouping.fix_candidates("", text, "postcss"))  # text about another component

    def test_target_needs_a_fix_for_every_finding(self):
        target, alternatives, major = grouping.upgrade_target([("4.1.0", ["4.1.1", "5.0.1"]), ("4.0.0", ["4.0.2"])])
        self.assertEqual(("4.1.1", False), (target, major))
        self.assertEqual(["4.0.2", "4.1.1"], [a["version"] for a in alternatives])
        unknown, _alts, _major = grouping.upgrade_target([("4.1.0", ["4.1.1"]), ("1.0", [])])
        self.assertEqual("", unknown)

    def test_major_upgrade(self):
        target, _alts, major = grouping.upgrade_target([("1.9.0", ["2.0.0"])])
        self.assertEqual(("2.0.0", True), (target, major))

    def test_short_title(self):
        self.assertEqual("CWE-79", grouping.short_title("CWE-79"))
        long = grouping.short_title("QID-36087 | Read Soon Late Whose.: Robert De Niro")
        self.assertEqual(40, len(long))
        self.assertTrue(long.endswith("…"))


class SlaStateTest(TestCase):
    config = SimpleNamespace(at_risk_days=3, due_soon_days=14)
    today = datetime.date(2026, 10, 27)

    def state(self, days):
        due = None if days is None else self.today + datetime.timedelta(days=days)
        return queries.sla_state_of(due, self.today, self.config)

    def test_boundaries(self):
        self.assertEqual(SlaState.OVERDUE, self.state(-1))
        self.assertEqual(SlaState.AT_RISK, self.state(0))
        self.assertEqual(SlaState.AT_RISK, self.state(3))
        self.assertEqual(SlaState.DUE_SOON, self.state(4))
        self.assertEqual(SlaState.DUE_SOON, self.state(14))
        self.assertEqual(SlaState.ON_TRACK, self.state(15))
        self.assertEqual(SlaState.NO_DUE_DATE, self.state(None))

    def test_sort_versions(self):
        self.assertEqual(["1.2.0", "1.10.0", "2.28-10"], grouping.sort_versions(["1.10.0", "2.28-10", "1.2.0", "", "1.2.0"]))
