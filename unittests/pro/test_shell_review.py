"""Adversarial review of the shell cluster: nav links per role, quick-search input edges, hook isolation, risk filter."""
from types import SimpleNamespace

from django.db import connection, transaction
from django.urls import reverse
from django.utils.timezone import now

from dojo.models import BannerConf, Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro import hooks
from dojo.pro.shell import services
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin


@versioned_fixtures
class ShellNavLinksOpenForEveryRoleTests(PinnedRulesListenerMixin, PinnedMfaClockMixin, DojoTestCase):

    """Every link the rail shows a user must open for that user: no 403, no 404, no 500, no bounce to login."""

    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.get(username="admin")
        cls.reader = Dojo_User.objects.create_user(username="shell_review_reader", password="not-a-real-secret")  # noqa: S106
        cls.staff = Dojo_User.objects.create_user(username="shell_review_staff", password="not-a-real-secret", is_staff=True)  # noqa: S106
        prod_type = Product_Type.objects.create(name="Shell Review PT")
        cls.product = Product.objects.create(name="Shell Review Product", description="x", prod_type=prod_type)
        cls.product.authorized_users.add(cls.reader)
        # Created by a data migration on real installs; the Login Banner page 404s without it.
        BannerConf.objects.get_or_create(id=1)

    def _broken_links(self, user):
        self.client.force_login(user)
        login = reverse("login")
        broken = []
        for _section, node in services.iter_leaves(services.build_nav(user=user)):
            response = self.client.get(node["href"])
            location = response.get("Location", "") if response.status_code in {301, 302} else ""
            if response.status_code >= 400 or location.startswith(login):
                broken.append((node["key"], node["href"], response.status_code, location))
        return broken

    def test_shell_state_query_budget(self):
        from django.test import RequestFactory  # noqa: PLC0415 -- test-only import
        from django.test.utils import CaptureQueriesContext  # noqa: PLC0415 -- test-only import
        from django.urls import resolve  # noqa: PLC0415 -- test-only import

        from dojo.pro.shell.templatetags.pro_shell import shell_state  # noqa: PLC0415 -- test-only import
        for user in (self.reader, self.staff, self.admin):
            request = RequestFactory().get(reverse("open_findings"))
            request.user = Dojo_User.objects.get(pk=user.pk)
            request.session = {}
            request.resolver_match = resolve(reverse("open_findings"))
            with CaptureQueriesContext(connection) as ctx:
                shell_state({"request": request})
            with self.subTest(user=user.username):
                self.assertLessEqual(len(ctx.captured_queries), 6, [q["sql"][:120] for q in ctx.captured_queries])

    def test_plain_user_links(self):
        self.assertEqual([], self._broken_links(self.reader))

    def test_staff_links(self):
        self.assertEqual([], self._broken_links(self.staff))

    def test_superuser_links(self):
        self.assertEqual([], self._broken_links(self.admin))


@versioned_fixtures
class ShellQuickSearchInputEdgesTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(Dojo_User.objects.get(username="admin"))

    def test_non_ascii_digits_are_not_a_server_error(self):
        # "²".isdigit() is True but int("²") raises: the id match must not 500.
        for q in ("²²", "①②", "99999999999999999999"):
            with self.subTest(q=q):
                response = self.client.get(reverse("pro_shell_search"), {"q": q})
                self.assertEqual(200, response.status_code)
                self.assertEqual([], response.json()["results"])

    def test_numeric_query_still_finds_by_id(self):
        finding = Finding.objects.filter(id__gte=10).order_by("id").first()
        response = self.client.get(reverse("pro_shell_search"), {"q": str(finding.id), "type": "finding"})
        self.assertEqual(200, response.status_code)
        self.assertIn(finding.id, [r["id"] for r in response.json()["results"]])


@versioned_fixtures
class ShellQuickSearchResultsOpenTests(DojoTestCase):

    """Every quick-search result a user gets must open for that user, and nothing from another asset leaks."""

    fixtures = ["dojo_testdata.json"]
    MARKER = "Zqreviewmark"

    @classmethod
    def setUpTestData(cls):
        cls.reader = Dojo_User.objects.create_user(username="shell_review_search_reader", password="not-a-real-secret")  # noqa: S106
        admin = Dojo_User.objects.get(username="admin")
        test_type, _ = Test_Type.objects.get_or_create(name="Shell Review Scan")
        cls.mine, cls.theirs = [], []
        for owned in (True, False):
            org = Product_Type.objects.create(name=f"{cls.MARKER} Org {owned}")
            product = Product.objects.create(name=f"{cls.MARKER} Asset {owned}", description="x", prod_type=org)
            if owned:
                product.authorized_users.add(cls.reader)
            engagement = Engagement.objects.create(name=f"{cls.MARKER} Eng {owned}", product=product,
                                                   target_start=now(), target_end=now())
            test = Test.objects.create(engagement=engagement, test_type=test_type, title=f"{cls.MARKER} Test {owned}",
                                       target_start=now(), target_end=now())
            finding = Finding.objects.create(test=test, title=f"{cls.MARKER} Finding {owned}", severity="High",
                                             numerical_severity="S1", reporter=admin, active=True, verified=False)
            (cls.mine if owned else cls.theirs).extend([
                reverse("view_product_type", args=[org.id]), reverse("view_product", args=[product.id]),
                reverse("view_engagement", args=[engagement.id]), reverse("view_test", args=[test.id]),
                reverse("view_finding", args=[finding.id]),
            ])

    def test_reader_results_open_and_never_leak(self):
        self.client.force_login(self.reader)
        data = self.client.get(reverse("pro_shell_search"), {"q": self.MARKER, "per_type": 20, "limit": 50}).json()
        urls = [row["url"] for row in data["results"]]
        self.assertFalse(set(urls) & set(self.theirs), urls)
        self.assertEqual(len(urls), data["count"])
        for url in urls:
            with self.subTest(url=url):
                self.assertEqual(200, self.client.get(url).status_code)
        for url in self.mine[1:]:  # the organization page follows OSS product-type rules
            self.assertIn(url, urls)


@versioned_fixtures
class PostImportHookIsolationTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self._saved = list(hooks._post_import_handlers)
        hooks._post_import_handlers.clear()
        self.addCleanup(self._restore)

    def _restore(self):
        hooks._post_import_handlers[:] = self._saved

    def _importer(self):
        return SimpleNamespace(test=Test.objects.select_related("engagement").first(), user=None, now=now())

    def test_handler_with_a_database_error_does_not_break_the_import(self):
        calls = []

        def broken(event):
            with connection.cursor() as cursor:
                cursor.execute("SELECT * FROM pro_shell_table_that_does_not_exist")

        def healthy(event):
            calls.append(Test.objects.filter(id=event.test_id).count())

        hooks.register_post_import(broken)
        hooks.register_post_import(healthy)
        importer = self._importer()
        with self.assertLogs("dojo.pro.hooks", level="ERROR"), self.captureOnCommitCallbacks(execute=True):
            hooks.run_post_import(importer, new_finding_ids=[1, 2])
        # The next handler and the rest of the import (more queries on the same connection) still work.
        self.assertEqual([1], calls)
        self.assertTrue(Test.objects.filter(id=importer.test.id).exists())

    def test_handler_exception_is_swallowed(self):
        def boom(event):
            msg = "handler bug"
            raise RuntimeError(msg)

        hooks.register_post_import(boom)
        with self.assertLogs("dojo.pro.hooks", level="ERROR"), self.captureOnCommitCallbacks(execute=True):
            hooks.run_post_import(self._importer(), new_finding_ids=[])

    def test_handlers_wait_for_the_import_to_commit(self):
        events = []
        hooks.register_post_import(events.append)
        importer = self._importer()
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            hooks.run_post_import(importer, new_finding_ids=[3], reimport=True)
        self.assertEqual([], events, "handlers must not run inside the import's transaction")
        for callback in callbacks:
            callback()
        self.assertEqual(1, len(events))
        self.assertEqual((importer.test.id, importer.test.engagement.product_id, (3,), True),
                         (events[0].test_id, events[0].product_id, events[0].new_finding_ids, events[0].reimport))

    def test_rolled_back_import_fires_no_handlers(self):
        events = []
        hooks.register_post_import(events.append)
        with self.captureOnCommitCallbacks(execute=True):
            try:
                with transaction.atomic():
                    hooks.run_post_import(self._importer(), new_finding_ids=[3])
                    msg = "import failed after the hook"
                    raise RuntimeError(msg)
            except RuntimeError:
                pass
        self.assertEqual([], events)

    def test_bad_importer_never_raises(self):
        hooks.register_post_import(lambda _event: None)
        with self.assertLogs("dojo.pro.hooks", level="ERROR"):
            hooks.run_post_import(SimpleNamespace(test=None), new_finding_ids=[1])


@versioned_fixtures
class FindingRiskFilterTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- test-only import
        admin = Dojo_User.objects.get(username="admin")
        org = Product_Type.objects.create(name="Risk Filter Org")
        product = Product.objects.create(name="Risk Filter Asset", description="x", prod_type=org)
        engagement = Engagement.objects.create(name="Risk Filter Eng", product=product, target_start=now(), target_end=now())
        test_type, _ = Test_Type.objects.get_or_create(name="Risk Filter Scan")
        test = Test.objects.create(engagement=engagement, test_type=test_type, target_start=now(), target_end=now())
        cls.findings = []
        for i, (risk, priority) in enumerate((("Urgent", 90.0), ("Low", 10.0), ("Low", 20.0), (None, None))):
            finding = Finding.objects.create(test=test, title=f"Riskfilter {i}", severity="High", numerical_severity="S1",
                                             reporter=admin, active=True, verified=False)
            if risk:
                FindingPriority.objects.update_or_create(finding=finding, defaults={"risk": risk, "priority": priority, "risk_score": int(priority), "calculated_at": now()})
            cls.findings.append(finding)
        cls.admin = admin

    def setUp(self):
        self.client.force_login(self.admin)

    def test_api_risk_filter_has_no_duplicates(self):
        response = self.client.get(reverse("finding-list"), {"risk": ["Low", "Urgent"], "title": "Riskfilter", "limit": 50})
        self.assertEqual(200, response.status_code, response.content[:500])
        ids = [row["id"] for row in response.json()["results"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual({f.id for f in self.findings[:3]}, set(ids))
        self.assertEqual(3, response.json()["count"])

    def test_ui_priority_ordering_puts_unscored_last_both_ways(self):
        for order in ("priority", "-priority"):
            with self.subTest(order=order):
                response = self.client.get(reverse("all_findings"), {"title": "Riskfilter", "o": order})
                self.assertEqual(200, response.status_code)
                titles = [f.title for f in response.context["findings"]]
                self.assertEqual("Riskfilter 3", titles[-1])

    def test_ui_risk_filter_combines_with_other_filters(self):
        response = self.client.get(reverse("all_findings"), {"risk": "Low", "title": "Riskfilter", "o": "-priority"})
        self.assertEqual(200, response.status_code)
        self.assertEqual(["Riskfilter 2", "Riskfilter 1"], [f.title for f in response.context["findings"]])


@versioned_fixtures
class ShellToastKeepsOssAlertContractTests(DojoTestCase):

    """Messages keep OSS's alert-<level> class (the selenium helpers and other consumers select on it)."""

    fixtures = ["dojo_testdata.json"]

    @staticmethod
    def _alert_texts(response, css_class):
        from lxml import html  # noqa: PLC0415 -- test-only import
        tree = html.fromstring(response.content)
        xpath = f"//*[contains(concat(' ', normalize-space(@class), ' '), ' {css_class} ')]"
        return [" ".join(node.text_content().split()) for node in tree.xpath(xpath)]

    def test_success_message_is_an_alert_success(self):
        self.client.force_login(Dojo_User.objects.get(username="admin"))
        response = self.client.post(reverse("pro_settings_appearance"), {"theme": "light"}, follow=True)
        self.assertTrue(any("Theme preference saved." in t for t in self._alert_texts(response, "alert-success")))

    def test_message_on_a_signed_out_page_is_an_alert_success(self):
        self.client.force_login(Dojo_User.objects.get(username="admin"))
        response = self.client.post(reverse("logout"), follow=True)
        self.assertTrue(any("logged out" in t for t in self._alert_texts(response, "alert-success")))

    def test_alert_class_per_severity(self):
        from dojo.pro.shell.templatetags.pro_shell import toast_alert_class  # noqa: PLC0415 -- test-only import
        self.assertEqual(
            ["alert-success", "alert-info", "alert-warning", "alert-danger"],
            [toast_alert_class(s) for s in ("success", "info", "warn", "error")],
        )


@versioned_fixtures
class FindingListRiskColumnQueryBudgetTests(PinnedRulesListenerMixin, PinnedMfaClockMixin, DojoTestCase):

    """The Risk column on OSS finding tables costs a constant number of queries, not one per row."""

    fixtures = ["dojo_testdata.json"]

    @classmethod
    def setUpTestData(cls):
        from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- test-only import
        cls.admin = Dojo_User.objects.get(username="admin")
        org = Product_Type.objects.create(name="Risk Budget Org")
        product = Product.objects.create(name="Risk Budget Asset", description="x", prod_type=org)
        engagement = Engagement.objects.create(name="Risk Budget Eng", product=product, target_start=now(), target_end=now())
        test_type, _ = Test_Type.objects.get_or_create(name="Risk Budget Scan")
        cls.test = Test.objects.create(engagement=engagement, test_type=test_type, target_start=now(), target_end=now())
        for i in range(24):
            finding = Finding.objects.create(test=cls.test, title=f"Riskbudget {i:02d}", severity="High", numerical_severity="S1",
                                             reporter=cls.admin, active=True, verified=False)
            FindingPriority.objects.update_or_create(finding=finding, defaults={
                "risk": "Low", "priority": float(i), "risk_score": i, "calculated_at": now()})

    def _count(self, url, params):
        from django.test.utils import CaptureQueriesContext  # noqa: PLC0415 -- test-only import
        self.client.force_login(self.admin)
        self.client.get(url, params)  # warm caches (system settings, labels)
        with CaptureQueriesContext(connection) as ctx:
            response = self.client.get(url, params)
        self.assertEqual(200, response.status_code)
        return len(ctx.captured_queries)

    def test_finding_list_risk_column_is_not_per_row(self):
        url = reverse("all_findings")
        small = self._count(url, {"title": "Riskbudget", "page_size": 6, "o": "-priority"})
        large = self._count(url, {"title": "Riskbudget", "page_size": 24, "o": "-priority"})
        self.assertEqual(small, large)

    def test_view_test_risk_column_is_not_per_row(self):
        url = reverse("view_test", args=[self.test.id])
        small = self._count(url, {"page_size": 6})
        large = self._count(url, {"page_size": 24})
        self.assertEqual(small, large)
