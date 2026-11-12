"""Command palette quick search: authorization scoping, Pro contract keys, limits, query budget."""
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils.timezone import now

from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro.shell.queries import quick_search
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.pro.query_counts import PinnedMfaClockMixin

MARKER = "Zqshellmarker"


@versioned_fixtures
class ShellQuickSearchTests(PinnedMfaClockMixin, DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.reader = Dojo_User.objects.create_user(username="shell_search_reader", password="not-a-real-secret")  # noqa: S106
        cls.outsider = Dojo_User.objects.create_user(username="shell_search_outsider", password="not-a-real-secret")  # noqa: S106
        org = Product_Type.objects.create(name=f"{MARKER} Org")
        test_type, _ = Test_Type.objects.get_or_create(name="Shell Search Scan")
        cls.product_a = Product.objects.create(name=f"{MARKER} Asset A", description="a", prod_type=org)
        cls.product_b = Product.objects.create(name=f"{MARKER} Asset B", description="b", prod_type=org)
        cls.product_a.authorized_users.add(cls.reader)
        cls.findings = {}
        for product in (cls.product_a, cls.product_b):
            engagement = Engagement.objects.create(name=f"{MARKER} Eng {product.id}", product=product,
                                                   target_start=now(), target_end=now())
            test = Test.objects.create(engagement=engagement, test_type=test_type, title=f"{MARKER} Test {product.id}",
                                       target_start=now(), target_end=now())
            for i, severity in enumerate(("Critical", "Low", "High", "Medium", "Info", "High")):
                cls.findings.setdefault(product.id, []).append(Finding.objects.create(
                    test=test, title=f"{MARKER} SQL Injection {product.id}-{i}", severity=severity,
                    numerical_severity=Finding.get_numerical_severity(severity), reporter=cls.admin,
                    active=True, verified=False,
                ))

    def _get(self, user, **params):
        self.client.force_login(user)
        return self.client.get(reverse("pro_shell_search"), {"q": MARKER, **params})

    def test_contract_keys(self):
        data = self._get(self.admin).json()
        self.assertEqual({"count", "results", "meta", "prefetch"}, set(data))
        self.assertEqual({"by_type", "truncated"}, set(data["meta"]))
        self.assertEqual({}, data["prefetch"])
        self.assertTrue(data["results"])
        for row in data["results"]:
            self.assertEqual({"type", "id", "title", "subtitle", "severity", "tags", "meta", "updated", "rank", "url"}, set(row))
            self.assertIn(row["type"], {"finding", "asset", "organization", "engagement", "test"})
            self.assertTrue(row["url"].startswith("/"))
        finding_rows = [r for r in data["results"] if r["type"] == "finding"]
        self.assertTrue(all(r["severity"] for r in finding_rows))
        self.assertIn(" \u203a ", finding_rows[0]["subtitle"])

    def test_counts_and_truncation(self):
        data = self._get(self.admin).json()
        self.assertEqual(12, data["meta"]["by_type"]["finding"])
        self.assertEqual(2, data["meta"]["by_type"]["asset"])
        self.assertEqual(1, data["meta"]["by_type"]["organization"])
        self.assertEqual(sum(data["meta"]["by_type"].values()), data["count"])
        self.assertLessEqual(len(data["results"]), 12)
        self.assertTrue(data["meta"]["truncated"])
        self.assertLessEqual(len([r for r in data["results"] if r["type"] == "finding"]), 4)

    def test_results_are_scoped_to_authorized_products(self):
        data = self._get(self.reader).json()
        allowed_findings = {f.id for f in self.findings[self.product_a.id]}
        finding_ids = {r["id"] for r in data["results"] if r["type"] == "finding"}
        self.assertTrue(finding_ids)
        self.assertLessEqual(finding_ids, allowed_findings)
        self.assertEqual(6, data["meta"]["by_type"]["finding"])
        self.assertEqual([self.product_a.id], [r["id"] for r in data["results"] if r["type"] == "asset"])
        self.assertEqual(1, data["meta"]["by_type"]["engagement"])
        self.assertEqual(1, data["meta"]["by_type"]["test"])
        typed = self._get(self.reader, type="finding", per_type=20, limit=50).json()
        self.assertEqual(allowed_findings, {r["id"] for r in typed["results"]})

    def test_user_without_access_finds_nothing(self):
        data = self._get(self.outsider).json()
        self.assertEqual(0, data["count"])
        self.assertEqual([], data["results"])

    def test_type_filter_and_limits(self):
        data = self._get(self.admin, type="asset").json()
        self.assertEqual({"asset"}, {r["type"] for r in data["results"]})
        self.assertEqual(["asset"], list(data["meta"]["by_type"]))
        data = self._get(self.admin, type="finding", per_type=999, limit=999).json()
        self.assertEqual(12, len(data["results"]))
        data = self._get(self.admin, per_type=1, limit=3).json()
        self.assertEqual(3, len(data["results"]))

    def test_exact_title_ranks_first(self):
        target = self.findings[self.product_a.id][3]
        self.client.force_login(self.admin)
        data = self.client.get(reverse("pro_shell_search"), {"q": target.title, "type": "finding"}).json()
        self.assertEqual(target.id, data["results"][0]["id"])
        self.assertEqual(1.0, data["results"][0]["rank"])

    def test_bad_input_is_rejected(self):
        self.client.force_login(self.admin)
        url = reverse("pro_shell_search")
        self.assertEqual(400, self.client.get(url, {"q": "a"}).status_code)
        self.assertEqual(400, self.client.get(url, {"q": "x" * 201}).status_code)
        self.assertEqual(400, self.client.get(url, {"q": MARKER, "type": "user"}).status_code)
        self.assertEqual(405, self.client.post(url, {"q": MARKER}).status_code)

    def test_anonymous_is_redirected(self):
        self.client.logout()
        response = self.client.get(reverse("pro_shell_search"), {"q": MARKER})
        self.assertEqual(302, response.status_code)

    def test_query_budget(self):
        # One SELECT per type, a tag prefetch for the four tagged types, and a COUNT for full pages.
        with CaptureQueriesContext(connection) as ctx:
            quick_search(self.admin, MARKER, limit=12, per_type=4)
        self.assertLessEqual(len(ctx.captured_queries), 15)
