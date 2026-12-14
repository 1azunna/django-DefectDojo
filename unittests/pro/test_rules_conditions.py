"""Triage Engine conditions: SQL pushdown agrees with Python evaluation, regex guards, templates."""
from datetime import date, timedelta

from django.utils import timezone

from dojo.models import Finding
from dojo.pro.prioritization.models import FindingPriority
from dojo.pro.rules import conditions
from dojo.pro.rules.conditions import ConditionError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_rules_fixtures import RulesWorldMixin, cond


def matrix(today):
    """
    The condition rows, built from the class's reference date (see PushdownEquivalenceTest.setUpTestData): never from
    an import-time date, so a run that crosses midnight between import, fixtures and evaluation compares like with like.
    """
    return [
        cond("finding.title", "eq", "sql injection in login"),
        cond("finding.title", "neq", "SQL Injection in login"),
        cond("finding.title", "contains", "inject"),
        cond("finding.title", "not_contains", "inject"),
        cond("finding.title", "startswith", "sql"),
        cond("finding.title", "endswith", "LOGIN"),
        cond("finding.title", "in", "SQL Injection in login, Old TLS"),
        cond("finding.title", "not_in", ["old tls"]),
        cond("finding.file_path", "exists"),
        cond("finding.file_path", "not_exists"),
        cond("finding.file_path", "eq", "tests/test_app.py"),
        cond("finding.file_path", "neq", "tests/test_app.py"),
        cond("finding.file_path", "contains", "test"),
        cond("finding.file_path", "not_contains", "test"),
        cond("finding.severity", "eq", "critical"),
        cond("finding.severity", "neq", "Critical"),
        cond("finding.severity", "in", ["Critical", "High"]),
        cond("finding.severity", "not_in", ["Critical", "High"]),
        cond("finding.cvssv3_score", "gt", 7),
        cond("finding.cvssv3_score", "gte", 9.8),
        cond("finding.cvssv3_score", "lt", 5),
        cond("finding.cvssv3_score", "lte", 5.3),
        cond("finding.cvssv3_score", "eq", 9.8),
        cond("finding.cvssv3_score", "neq", 9.8),
        cond("finding.cvssv3_score", "in", "9.8, 5.3"),
        cond("finding.cvssv3_score", "not_in", "9.8"),
        cond("finding.cvssv3_score", "exists"),
        cond("finding.cvssv3_score", "not_exists"),
        cond("finding.cwe", "eq", 89),
        cond("finding.known_exploited", "eq", value=True),
        cond("finding.known_exploited", "neq", "true"),
        cond("finding.fix_available", "eq", value=True),
        cond("finding.fix_available", "neq", value=True),
        cond("finding.active", "eq", "false"),
        cond("finding.date", "older_than_days", 30),
        cond("finding.date", "within_last_days", 7),
        cond("finding.date", "eq", (today - timedelta(days=60)).isoformat()),
        cond("finding.date", "gt", (today - timedelta(days=10)).isoformat()),
        cond("finding.sla_expiration_date", "within_next_days", 10),
        cond("finding.sla_expiration_date", "more_than_days_ahead", 10),
        cond("finding.sla_expiration_date", "older_than_days", 0),
        cond("finding.sla_expiration_date", "not_exists"),
        cond("finding.mitigated", "within_last_days", 3),
        cond("finding.mitigated", "older_than_days", 3),
        cond("finding.mitigated", "eq", today.isoformat()),
        cond("finding.tags", "has", "PCI"),
        cond("finding.tags", "not_has", "pci"),
        cond("finding.tags", "contains", "ext"),
        cond("finding.tags", "not_contains", "ext"),
        cond("finding.tags", "exists"),
        cond("finding.tags", "not_exists"),
        cond("finding.vulnerability_ids", "has", "cve-2024-0001"),
        cond("finding.vulnerability_ids", "not_has", "CVE-2024-0001"),
        cond("finding.vulnerability_ids", "contains", "2024"),
        cond("finding.vulnerability_ids", "exists"),
        cond("finding.vulnerability_ids", "not_exists"),
        cond("finding.risk", "eq", "Urgent"),
        cond("finding.risk", "neq", "Urgent"),
        cond("finding.risk", "not_exists"),
        cond("finding.priority", "gte", 50),
        cond("product.name", "eq", "pro asset a"),
        cond("product.business_criticality", "eq", "very high"),
        cond("product.internet_accessible", "eq", value=True),
        cond("product.tags", "has", "prod"),
        cond("product.tags", "not_exists"),
        cond("product_type.name", "eq", "Pro PT"),
        cond("test.scan_type", "eq", "Pro Unit Scan"),
        cond("engagement.name", "contains", "asset b"),
    ]


class PushdownEquivalenceTest(RulesWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        # One reference instant for the fixtures, the matrix and every evaluation of them.
        cls.now = timezone.now()
        today = timezone.localdate(cls.now)
        cls.matrix = matrix(today)
        cls.build_world()
        cls.asset_a.tags.add("prod")
        a = cls.make_finding(cls.test_a, "Critical", title="SQL Injection in login", cvssv3_score=9.8, cwe=89,
                             file_path="tests/test_app.py", known_exploited=True, fix_available=True,
                             cves=("CVE-2024-0001", "GHSA-xxxx-yyyy"))
        a.tags.add("pci", "external")
        b = cls.make_finding(cls.test_b, "High", title="Old TLS", cvssv3_score=5.3, file_path=None,
                             fix_available=False)
        c = cls.make_finding(cls.test_b, "Low", title="Banner", file_path="", active=False)
        Finding.objects.filter(id=b.id).update(date=today - timedelta(days=60),
                                               sla_expiration_date=today + timedelta(days=5))
        Finding.objects.filter(id=a.id).update(date=today, sla_expiration_date=today + timedelta(days=40),
                                               mitigated=cls.now - timedelta(days=1))
        Finding.objects.filter(id=c.id).update(date=today, sla_expiration_date=today - timedelta(days=2),
                                               mitigated=cls.now - timedelta(days=10))
        FindingPriority.objects.create(finding=a, priority=80.0, risk="Urgent", risk_score=80, calculated_at=timezone.now())
        FindingPriority.objects.create(finding=b, priority=20.0, risk="Low", risk_score=20, calculated_at=timezone.now())
        cls.ids = [a.id, b.id, c.id]

    def _python(self, row, now):
        from dojo.pro.rules.engine import load_findings  # noqa: PLC0415

        return {f.id for f in load_findings(self.ids) if conditions.evaluate(row, f, now)}

    def _sql(self, row, now):
        q = conditions.condition_q(row, now)
        return set(Finding.objects.filter(id__in=self.ids).filter(q).values_list("id", flat=True).distinct())

    def test_every_operator_agrees(self):
        now = self.now
        for raw in self.matrix:
            with self.subTest(row=raw):
                row = conditions.normalize(raw)
                self.assertEqual(self._python(row, now), self._sql(row, now))

    def test_matrix_is_meaningful(self):
        """Guard against a vacuous pass: most rows match some but not all findings."""
        now = self.now
        partial = sum(1 for raw in self.matrix if 0 < len(self._sql(conditions.normalize(raw), now)) < len(self.ids))
        self.assertGreater(partial, len(self.matrix) * 0.6)

    def test_mode_any_with_pattern_falls_back_to_python(self):
        rows = [conditions.normalize(cond("finding.severity", "eq", "Low")),
                conditions.normalize(cond("finding.title", "matches", "^sql"))]
        q, python_rows = conditions.conditions_q(rows, "any", timezone.now())
        self.assertIsNone(q)
        self.assertEqual(rows, python_rows)
        q, python_rows = conditions.conditions_q(rows, "all", timezone.now())
        self.assertIsNotNone(q)
        self.assertEqual([rows[1]], python_rows)

    def test_pattern_evaluates_in_python(self):
        row = conditions.normalize(cond("finding.title", "matches", r"^sql\s+inj"))
        self.assertIsNone(conditions.condition_q(row, timezone.now()))
        self.assertEqual({self.ids[0]}, self._python(row, timezone.now()))

    def test_changed_fields_condition_compiles_to_none_and_evaluates_in_python(self):
        row = conditions.normalize(cond("ctx.changed_fields", "has", "severity"))
        self.assertIsNone(conditions.condition_q(row, timezone.now()))
        _q, python_rows = conditions.conditions_q([row], "all", timezone.now())
        self.assertEqual(python_rows, [row])
        finding = Finding.objects.get(id=self.ids[0])
        self.assertTrue(conditions.matches([row], "all", finding, timezone.now(), ctx={"changed_fields": ["severity", "description"]}))
        self.assertFalse(conditions.matches([row], "all", finding, timezone.now(), ctx={"changed_fields": ["status"]}))


class RegexGuardTest(DojoTestCase):
    def test_rejects_catastrophic_patterns(self):
        for pattern in ("(a+)+$", "(.*)*x", r"(\w+){2,}", "((ab)*)+", r"(a|aa)+\1"):
            with self.subTest(pattern=pattern), self.assertRaises(ConditionError):
                conditions.check_regex(pattern)

    def test_rejects_invalid_and_long_patterns(self):
        with self.assertRaises(ConditionError):
            conditions.check_regex("(unclosed")
        with self.assertRaises(ConditionError):
            conditions.check_regex("a" * 201)

    def test_accepts_plain_patterns(self):
        self.assertTrue(conditions.check_regex(r"^tests?/.*\.py$").search("tests/a.py"))

    def test_normalize_validates_on_save(self):
        with self.assertRaises(ConditionError):
            conditions.normalize(cond("finding.title", "matches", "(x+)+"))
        with self.assertRaises(ConditionError):
            conditions.normalize(cond("finding.title", "gt", "a"))  # operator does not apply to text
        with self.assertRaises(ConditionError):
            conditions.normalize(cond("finding.nope", "eq", "a"))
        with self.assertRaises(ConditionError):
            conditions.normalize(cond("finding.date", "eq", "yesterday"))
        self.assertEqual(date(2024, 1, 2), conditions.normalize(cond("finding.date", "eq", "2024-01-02"))["value"])


class TemplateTest(DojoTestCase):
    def test_only_whitelisted_tokens_are_substituted(self):
        values = conditions.token_values(None, {"rule_name": "R", "count": 3})
        text = "{{ ctx.count }} in {{ctx.rule_name}}; {{ ctx.rule_name.__class__ }} {rule_name.__class__} {{ settings.SECRET_KEY }}"
        rendered = conditions.render_template(text, values)
        self.assertTrue(rendered.startswith("3 in R; "))
        self.assertIn("{{ ctx.rule_name.__class__ }}", rendered)
        self.assertIn("{rule_name.__class__}", rendered)
        self.assertIn("{{ settings.SECRET_KEY }}", rendered)

    def test_check_template_flags_unknown_and_per_item_tokens(self):
        with self.assertRaises(ConditionError):
            conditions.check_template("{{ settings.secret_key }}")
        with self.assertRaises(ConditionError):
            conditions.check_template("{{ finding.title }}", allow_finding=False)
        conditions.check_template("{{ ctx.count }} {{ finding.title }}")
