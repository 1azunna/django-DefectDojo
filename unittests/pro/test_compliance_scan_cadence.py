"""Scan Cadence (pro_compliance): classification, evaluation, alerts, the post-import hook, attestations and the page."""
import csv
import io
import re
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from django.conf import settings
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from openpyxl import load_workbook

from dojo.models import Dojo_User, Engagement, Product, Product_Type, Regulation, Test, Test_Type
from dojo.pro import hooks
from dojo.pro.compliance import queries, services, signals, tasks
from dojo.pro.compliance.constants import CadenceStatus, Scope
from dojo.pro.compliance.models import ScanCadencePolicy, ScanCadenceStatus
from dojo.pro.compliance.ui import views
from dojo.pro.compliance.ui.forms import ScanCadencePolicyForm
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.hooks import ImportEvent
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied

NOTIFY = "dojo.notifications.helper.create_notification"
# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)


class ScanCadenceWorld:

    """A superuser, a staff maintainer, a reader of one asset, and three assets in two organizations."""

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="sc-admin", is_superuser=True, is_staff=True)
        cls.maintainer = Dojo_User.objects.create(username="sc-maintainer", is_staff=True)
        cls.reader = Dojo_User.objects.create(username="sc-reader")
        cls.scan_type, _ = Test_Type.objects.get_or_create(name="SC Unit Scan")
        cls.pentest, _ = Test_Type.objects.get_or_create(name="SC Pen Test")
        cls.org = Product_Type.objects.create(name="SC Org")
        cls.hidden_org = Product_Type.objects.create(name="SC Hidden Org")
        cls.regulation = Regulation.objects.create(name="SC Regulation", acronym="SCR", category="security",
                                                   jurisdiction="EU", description="d")
        cls.asset_a = Product.objects.create(name="SC Asset A", prod_type=cls.org, description="a",
                                             business_criticality="very high")
        cls.asset_b = Product.objects.create(name="SC Hidden Asset B", prod_type=cls.hidden_org, description="b",
                                             business_criticality="low")
        cls.asset_c = Product.objects.create(name="SC Asset C", prod_type=cls.org, description="c",
                                             business_criticality="high")
        cls.asset_a.regulations.add(cls.regulation)
        cls.asset_a.authorized_users.add(cls.reader)

    @classmethod
    def scan(cls, product, when, test_type=None):
        engagement = Engagement.objects.create(name=f"SC {product.name}", product=product, target_start=when.date(),
                                               target_end=when.date())
        test_type = test_type or cls.scan_type
        return Test.objects.create(engagement=engagement, test_type=test_type, scan_type=test_type.name,
                                   target_start=when, target_end=when)

    @staticmethod
    def policy(**fields):
        values = {"name": "SC Weekly", "scope_type": Scope.ALL, "interval_days": 7, "grace_days": 2}
        values.update(fields)
        return ScanCadencePolicy.objects.create(**values)

    @staticmethod
    def status_of(policy, product):
        return ScanCadenceStatus.objects.filter(policy=policy, product=product).first()


class ScanCadenceEvaluationTest(PinnedRulesListenerMixin, ScanCadenceWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_classify_boundaries(self):
        now = datetime(2026, 6, 15, 12, tzinfo=UTC)
        interval, grace = 7, 3
        end_of_interval = now - timedelta(days=interval)
        end_of_grace = now - timedelta(days=interval + grace)
        self.assertEqual(CadenceStatus.COMPLIANT, services.classify(end_of_interval, interval, grace, now))
        self.assertEqual(CadenceStatus.DUE, services.classify(end_of_interval - timedelta(seconds=1), interval, grace, now))
        self.assertEqual(CadenceStatus.DUE, services.classify(end_of_grace, interval, grace, now))
        self.assertEqual(CadenceStatus.OVERDUE, services.classify(end_of_grace - timedelta(seconds=1), interval, grace,
                                                                  now))
        self.assertEqual(CadenceStatus.NEVER_SCANNED, services.classify(None, interval, grace, now))
        # No grace: the day after the interval is already overdue.
        self.assertEqual(CadenceStatus.OVERDUE, services.classify(end_of_interval - timedelta(seconds=1), interval, 0,
                                                                  now))

    def test_future_tests_do_not_count(self):
        now = timezone.now()
        self.scan(self.asset_a, now - timedelta(days=20))
        self.scan(self.asset_a, now + timedelta(days=5))  # scheduled, not yet run
        self.scan(self.asset_c, now + timedelta(days=1))  # its only test is in the future
        policy = self.policy()
        services.evaluate_policy(policy, now)
        row_a = self.status_of(policy, self.asset_a)
        self.assertEqual((CadenceStatus.OVERDUE, now - timedelta(days=20)), (row_a.status, row_a.last_test_at))
        self.assertEqual(CadenceStatus.NEVER_SCANNED, self.status_of(policy, self.asset_c).status)

    def test_scope_selectors_and_constraint(self):
        def scope_ids(**fields):
            return set(queries.products_in_scope(self.policy(**fields)).values_list("id", flat=True))

        everything = set(Product.objects.values_list("id", flat=True))
        self.assertEqual(everything, scope_ids())
        self.assertEqual({self.asset_a.id, self.asset_c.id}, scope_ids(scope_type=Scope.ORGANIZATION,
                                                                      product_type=self.org))
        self.assertEqual({self.asset_a.id}, scope_ids(scope_type=Scope.REGULATION, regulation=self.regulation))
        self.assertEqual({self.asset_b.id}, scope_ids(scope_type=Scope.CRITICALITY, business_criticality="low"))
        self.assertEqual({self.asset_c.id}, scope_ids(scope_type=Scope.ASSET, product=self.asset_c))
        # Exactly one selector: a missing selector or a second one is refused by the database.
        for fields in ({"scope_type": Scope.ASSET}, {"scope_type": Scope.ALL, "product": self.asset_a},
                       {"scope_type": Scope.ORGANIZATION, "product_type": self.org, "regulation": self.regulation},
                       {"scope_type": Scope.CRITICALITY}):
            with self.subTest(fields=fields), self.assertRaises(IntegrityError), transaction.atomic():
                self.policy(**fields)
        # The form clears the selectors of other scopes and requires the chosen one.
        form = ScanCadencePolicyForm({"name": "SC Form", "scope_type": Scope.ALL, "product": self.asset_a.id,
                                      "interval_days": 7, "grace_days": 0}, user=self.admin)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertIsNone(form.save().product_id)
        form = ScanCadencePolicyForm({"name": "SC Form 2", "scope_type": Scope.ASSET, "interval_days": 7,
                                      "grace_days": 0}, user=self.admin)
        self.assertFalse(form.is_valid())
        self.assertIn("product", form.errors)

    def test_critical_functions_fallback_uses_high_and_very_high(self):
        policy = self.policy(critical_functions_only=True)
        self.assertEqual({self.asset_a.id, self.asset_c.id},
                         set(queries.products_in_scope(policy).values_list("id", flat=True)))
        narrowed = self.policy(scope_type=Scope.ORGANIZATION, product_type=self.org, critical_functions_only=True)
        self.asset_c.business_criticality = "medium"
        self.asset_c.save()
        self.assertEqual({self.asset_a.id}, set(queries.products_in_scope(narrowed).values_list("id", flat=True)))

    def test_required_test_types_filter_qualifying_scans(self):
        now = timezone.now()
        self.scan(self.asset_a, now - timedelta(days=1), test_type=self.scan_type)
        self.scan(self.asset_a, now - timedelta(days=100), test_type=self.pentest)
        policy = self.policy(scope_type=Scope.ASSET, product=self.asset_a, interval_days=30, grace_days=0)
        policy.required_test_types.add(self.pentest)
        services.evaluate_policy(policy, now)
        row = self.status_of(policy, self.asset_a)
        self.assertEqual((CadenceStatus.OVERDUE, self.pentest.id), (row.status, row.last_test_type_id))

    def test_first_overdue_alerts_once_and_new_scan_clears(self):
        now = timezone.now()
        self.scan(self.asset_a, now - timedelta(days=30))
        policy = self.policy(scope_type=Scope.ORGANIZATION, product_type=self.org)  # asset C: never scanned
        with patch(NOTIFY) as notify:
            services.evaluate_policy(policy, now)
            services.evaluate_policy(policy, now + timedelta(hours=1))
        self.assertEqual(1, notify.call_count)
        kwargs = notify.call_args.kwargs
        self.assertEqual(("other", self.asset_a), (kwargs["event"], kwargs["product"]))
        self.assertIn(f"asset={self.asset_a.id}", kwargs["url"])
        row = self.status_of(policy, self.asset_a)
        self.assertEqual((CadenceStatus.OVERDUE, now, now), (row.status, row.overdue_since, row.alerted_at))
        self.assertEqual(CadenceStatus.NEVER_SCANNED, self.status_of(policy, self.asset_c).status)
        # A new qualifying test clears the episode ...
        test = self.scan(self.asset_a, now)
        services.evaluate_policy(policy, now + timedelta(hours=2))
        row.refresh_from_db()
        self.assertEqual((CadenceStatus.COMPLIANT, None, None), (row.status, row.overdue_since, row.alerted_at))
        # ... so the next overdue transition alerts again.
        Test.objects.filter(id=test.id).update(target_start=now - timedelta(days=40))
        later = now + timedelta(hours=3)
        with patch(NOTIFY) as notify:
            services.evaluate_policy(policy, later)
        self.assertEqual(1, notify.call_count)
        row.refresh_from_db()
        self.assertEqual((later, later), (row.overdue_since, row.alerted_at))

    def test_an_archived_assets_rows_are_left_as_they_were_and_not_alerted(self):
        from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- test-only import

        now = timezone.now()
        self.scan(self.asset_a, now - timedelta(days=30))
        policy = self.policy(scope_type=Scope.ASSET, product=self.asset_a, notify=False)
        services.evaluate_policy(policy, now)
        before = ScanCadenceStatus.objects.filter(policy=policy).values().get()
        ScanCadencePolicy.objects.filter(id=policy.id).update(notify=True)
        policy.refresh_from_db()
        record = archive.archive(self.admin, "product", [self.asset_a.id], "Retired asset")
        with patch(NOTIFY) as notify:
            services.evaluate_policy(policy, now + timedelta(hours=1))
        notify.assert_not_called()
        self.assertEqual(before, ScanCadenceStatus.objects.filter(policy=policy).values().get())
        archive.unarchive(self.admin, record.id)
        with patch(NOTIFY) as notify:
            services.evaluate_policy(policy, now + timedelta(hours=2))
        self.assertEqual(1, notify.call_count)

    def test_notify_off_sends_no_alert(self):
        now = timezone.now()
        self.scan(self.asset_a, now - timedelta(days=30))
        policy = self.policy(scope_type=Scope.ASSET, product=self.asset_a, notify=False)
        with patch(NOTIFY) as notify:
            services.evaluate_policy(policy, now)
        notify.assert_not_called()
        self.assertEqual(CadenceStatus.OVERDUE, self.status_of(policy, self.asset_a).status)

    def test_concurrent_evaluations_alert_an_overdue_row_once(self):
        now = timezone.now()
        self.scan(self.asset_a, now - timedelta(days=30))
        policy = self.policy(scope_type=Scope.ASSET, product=self.asset_a)
        calls = []

        def notify(**kwargs):
            # A second evaluation (another worker) runs while the first is still dispatching its alert.
            calls.append(kwargs["product"])
            if len(calls) == 1:
                services.evaluate_policy(policy, now)

        with patch(NOTIFY, side_effect=notify), CaptureQueriesContext(connection) as ctx:
            services.evaluate_policy(policy, now)
            services.send_overdue_alerts(policy, ScanCadenceStatus.objects.filter(policy=policy), now)
        self.assertEqual([self.asset_a], calls)
        self.assertEqual(now, self.status_of(policy, self.asset_a).alerted_at)
        claims = [q["sql"] for q in ctx.captured_queries if "FOR UPDATE" in q["sql"]]
        self.assertTrue(claims)
        self.assertTrue(all("SKIP LOCKED" in sql for sql in claims), claims)

    def test_failed_alert_is_released_and_retried(self):
        now = timezone.now()
        self.scan(self.asset_a, now - timedelta(days=30))
        policy = self.policy(scope_type=Scope.ASSET, product=self.asset_a)
        with patch(NOTIFY, side_effect=RuntimeError("smtp down")):
            services.evaluate_policy(policy, now)
        self.assertIsNone(self.status_of(policy, self.asset_a).alerted_at)
        later = now + timedelta(hours=1)
        with patch(NOTIFY) as notify:
            services.evaluate_policy(policy, later)
        self.assertEqual(1, notify.call_count)
        self.assertEqual(later, self.status_of(policy, self.asset_a).alerted_at)

    def test_disabled_policy_and_out_of_scope_rows_are_removed(self):
        now = timezone.now()
        policy = self.policy(scope_type=Scope.ORGANIZATION, product_type=self.org)
        services.evaluate_all(now)
        self.assertEqual({self.asset_a.id, self.asset_c.id},
                         set(ScanCadenceStatus.objects.filter(policy=policy).values_list("product_id", flat=True)))
        self.asset_c.prod_type = self.hidden_org
        self.asset_c.save()
        services.evaluate_all(now)
        self.assertEqual([self.asset_a.id], list(ScanCadenceStatus.objects.filter(policy=policy)
                                                 .values_list("product_id", flat=True)))
        policy.enabled = False
        policy.save()
        counts = services.evaluate_all(now)
        self.assertFalse(ScanCadenceStatus.objects.filter(policy=policy).exists())
        self.assertEqual((0, 1), (counts["policies"], counts["removed"]))

    def test_post_import_reevaluates_the_product(self):
        self.assertIn(signals.on_import, hooks._post_import_handlers)
        now = timezone.now()
        policy = self.policy()
        services.evaluate_all(now - timedelta(days=1))
        self.assertEqual(CadenceStatus.NEVER_SCANNED, self.status_of(policy, self.asset_a).status)
        test = self.scan(self.asset_a, now - timedelta(minutes=5))
        event = ImportEvent(test_id=test.id, product_id=self.asset_a.id, test_import_id=None, reimport=False,
                            user_id=self.admin.id)
        with patch("dojo.pro.compliance.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            signals.on_import(event)
        self.assertEqual(1, dispatch.call_count)
        task, kwargs = dispatch.call_args.args[0], dispatch.call_args.kwargs
        self.assertEqual((tasks.evaluate_scan_cadence_for_product, {"product_id": self.asset_a.id}), (task, kwargs))
        self.assertEqual(CadenceStatus.NEVER_SCANNED, self.status_of(policy, self.asset_a).status)  # only dispatched
        task(**kwargs)
        self.assertEqual(CadenceStatus.COMPLIANT, self.status_of(policy, self.asset_a).status)
        self.assertEqual(CadenceStatus.NEVER_SCANNED, self.status_of(policy, self.asset_c).status)
        self.assertEqual(1, DiagnosticEvent.objects.filter(operation=tasks.OPERATION, detail__scope="asset").count())

    def test_post_import_without_enabled_policy_records_nothing(self):
        self.policy(enabled=False)
        self.assertIsNone(tasks.evaluate_scan_cadence_for_product(product_id=self.asset_a.id))
        self.assertFalse(DiagnosticEvent.objects.filter(operation=tasks.OPERATION).exists())
        self.assertFalse(ScanCadenceStatus.objects.exists())

    def test_evaluate_query_count_is_bounded(self):
        now = timezone.now()

        def queries_for(organization):
            policy = self.policy(scope_type=Scope.ORGANIZATION, product_type=organization, notify=False)
            policy.required_test_types.add(self.scan_type)
            counts = []
            for when in (now, now + timedelta(hours=1)):  # the first run creates the rows, the second re-evaluates them
                with CaptureQueriesContext(connection) as ctx:
                    services.evaluate_policy(policy, when)
                counts.append(len(ctx.captured_queries))
            return counts

        small = Product_Type.objects.create(name="SC Small Org")
        self.scan(Product.objects.create(name="SC Small 0", prod_type=small, description="x"), now - timedelta(days=1))
        large = Product_Type.objects.create(name="SC Large Org")
        for index in range(30):
            product = Product.objects.create(name=f"SC Large {index}", prod_type=large, description="x")
            if index % 2:
                self.scan(product, now - timedelta(days=1 + index))
        self.assertEqual(queries_for(small), queries_for(large))
        self.assertEqual(30, ScanCadenceStatus.objects.filter(policy__product_type=large).count())

    def test_beat_entry_command_and_diagnostics_event(self):
        entry = settings.CELERY_BEAT_SCHEDULE["pro-scan-cadence-evaluate-hourly"]
        self.assertEqual("dojo.pro.compliance.tasks.evaluate_scan_cadence", entry["task"])
        self.policy()
        out = io.StringIO()
        call_command("evaluate_scan_cadence", stdout=out)
        self.assertIn("1 policies", out.getvalue())
        event = DiagnosticEvent.objects.get(operation=tasks.OPERATION)
        self.assertEqual(("scheduling", "success", Product.objects.count()),
                         (event.source, event.status, event.detail["assets"]))
        tasks.evaluate_scan_cadence()
        self.assertEqual(2, DiagnosticEvent.objects.filter(operation=tasks.OPERATION).count())


class ScanCadenceAttestationTest(ScanCadenceWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def rows(self, user, policy, start, end, fmt="csv"):
        content = services.build_attestation(user, policy, start, end, fmt)
        if fmt == "csv":
            return list(csv.reader(io.StringIO(content.decode("utf-8"))))
        sheet = load_workbook(io.BytesIO(content)).active
        return [list(row) for row in sheet.iter_rows(values_only=True)]

    @staticmethod
    def table(rows):
        start = next(index for index, row in enumerate(rows) if row and row[0] == "Policy" and len(row) > 3)
        return rows[start + 1:]

    def test_attestation_rows_scoped_and_include_never_scanned(self):
        today = services.utc_today()
        self.scan(self.asset_a, timezone.now() - timedelta(days=2))
        self.scan(self.asset_b, timezone.now() - timedelta(days=2))
        policy = self.policy()
        reader_rows = self.table(self.rows(self.reader, policy, today - timedelta(days=9), today))
        self.assertEqual([self.asset_a.name], [row[2] for row in reader_rows])
        admin_rows = self.table(self.rows(self.admin, policy, today - timedelta(days=9), today))
        by_name = {row[2]: row for row in admin_rows}
        self.assertEqual({self.asset_a.name, self.asset_b.name, self.asset_c.name}, set(by_name))
        never = by_name[self.asset_c.name]
        self.assertEqual(("0", "", "", "Never Scanned"), (never[5], never[6], never[7], never[10]))
        self.assertEqual(("1", "Compliant"), (by_name[self.asset_a.name][5], by_name[self.asset_a.name][10]))

    def test_attestation_longest_gap_includes_window_boundaries(self):
        today = services.utc_today()
        start, end = today - timedelta(days=19), today - timedelta(days=10)  # ten whole days in the past
        midnight = datetime.combine(start, datetime.min.time(), tzinfo=UTC)
        self.scan(self.asset_a, midnight - timedelta(days=3))  # before the window: not counted
        self.scan(self.asset_a, midnight + timedelta(days=2))
        self.scan(self.asset_a, midnight + timedelta(days=5))
        policy = self.policy(scope_type=Scope.ASSET, product=self.asset_a, interval_days=4)
        row = self.table(self.rows(self.admin, policy, start, end))[0]
        # Gaps: window start -> day 2 (2), day 2 -> day 5 (3), day 5 -> window end (5).
        self.assertEqual(("2", "5.0", "Yes"), (row[5], row[8], row[9]))
        policy.interval_days = 5
        policy.save()
        self.assertEqual("No", self.table(self.rows(self.admin, policy, start, end))[0][9])
        empty = self.policy(scope_type=Scope.ASSET, product=self.asset_c)
        self.assertEqual("10.0", self.table(self.rows(self.admin, empty, start, end))[0][8])

    def test_attestation_rejects_future_dates(self):
        today = services.utc_today()
        policy = self.policy()
        for start, end in ((today, today + timedelta(days=1)), (today + timedelta(days=1), today + timedelta(days=2)),
                           (today, today - timedelta(days=1))):
            with self.subTest(start=start, end=end), self.assertRaises(services.ValidationError):
                services.build_attestation(self.admin, policy, start, end, "csv")
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_scan_cadence_attestation"), {
            "policy": policy.id, "start": today.isoformat(), "end": (today + timedelta(days=1)).isoformat(),
            "format": "csv"})
        self.assertNotIn("Content-Disposition", response)
        self.assertContains(response, "Future dates are rejected")

    def test_attestation_cells_are_text(self):
        self.asset_c.name = '=HYPERLINK("http://example.com","x")'
        self.asset_c.save()
        policy = self.policy(scope_type=Scope.ASSET, product=self.asset_c)
        today = services.utc_today()
        csv_row = self.table(self.rows(self.admin, policy, today, today))[0]
        self.assertEqual("'" + self.asset_c.name, csv_row[2])
        workbook = load_workbook(io.BytesIO(services.build_attestation(self.admin, policy, today, today, "xlsx")))
        cells = [cell for row in workbook.active.iter_rows() for cell in row if cell.value == self.asset_c.name]
        self.assertEqual(["s"], [cell.data_type for cell in cells])

    def test_attestation_download_for_hidden_policy_is_refused_without_naming_it(self):
        hidden = self.policy(name="SC Hidden Asset Policy", scope_type=Scope.ASSET, product=self.asset_b)
        today = services.utc_today()
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_scan_cadence_attestation"), {
            "policy": hidden.id, "start": today.isoformat(), "end": today.isoformat(), "format": "xlsx"})
        self.assertNotIn("Content-Disposition", response)
        self.assertContains(response, "Choose a policy.")
        self.assertNotContains(response, hidden.name)
        self.assertNotContains(response, self.asset_b.name)
        visible = self.policy(name="SC Visible")
        response = self.client.get(reverse("pro_scan_cadence_attestation"), {
            "policy": visible.id, "start": today.isoformat(), "end": today.isoformat(), "format": "xlsx"})
        self.assertEqual(200, response.status_code)
        self.assertIn(f'filename="scan-cadence-sc-visible-{today:%Y-%m-%d}-{today:%Y-%m-%d}.xlsx"',
                      response["Content-Disposition"])


class ScanCadenceViewsTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ScanCadenceWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        now = timezone.now()
        cls.scan(cls.asset_a, now - timedelta(days=1))
        cls.scan(cls.asset_b, now - timedelta(days=60))
        cls.everything = cls.policy(name="SC Everything")
        cls.hidden_policy = cls.policy(name="SC Secret Policy", scope_type=Scope.ASSET, product=cls.asset_b)
        cls.hidden_org_policy = cls.policy(name="SC Secret Org Policy", scope_type=Scope.ORGANIZATION,
                                           product_type=cls.hidden_org)
        with patch(NOTIFY):
            services.evaluate_all(now)

    def page(self, user, **params):
        self.client.force_login(user)
        return self.client.get(reverse("pro_scan_cadence"), params)

    def test_superuser_and_one_asset_reader_see_their_assets(self):
        response = self.page(self.admin)
        self.assertEqual(200, response.status_code)
        for name in (self.asset_a.name, self.asset_b.name, self.hidden_policy.name, self.hidden_org_policy.name):
            self.assertContains(response, name)
        response = self.page(self.reader)
        self.assertEqual(200, response.status_code)
        self.assertEqual([self.asset_a.id], [item["row"].product_id for item in response.context["status_rows"]])
        self.assertEqual(1, response.context["status_pager"]["total"])
        self.assertEqual([(self.asset_a.id, self.asset_a.name)], response.context["options"]["assets"])
        self.assertEqual([(self.org.id, self.org.name)], response.context["options"]["organizations"])
        self.assertEqual([self.everything.id], [item["policy"].id for item in response.context["policy_rows"]])
        # Nothing about the hidden asset, its organization or the policies that name them.
        for name in (self.asset_b.name, self.hidden_org.name, self.hidden_policy.name, self.hidden_org_policy.name):
            self.assertNotContains(response, name)
        # Filtering on a hidden asset or policy id shows nothing, as for an id that does not exist.
        for params in ({"asset": self.asset_b.id}, {"policy": self.hidden_policy.id}):
            response = self.page(self.reader, **params)
            self.assertEqual([], response.context["status_rows"])
            self.assertNotContains(response, self.asset_b.name)

    def test_status_filters_and_sort(self):
        response = self.page(self.admin, status=CadenceStatus.OVERDUE)
        self.assertEqual({(self.everything.id, self.asset_b.id), (self.hidden_policy.id, self.asset_b.id),
                          (self.hidden_org_policy.id, self.asset_b.id)},
                         {(item["row"].policy_id, item["row"].product_id) for item in response.context["status_rows"]})
        response = self.page(self.admin, policy=self.everything.id, o="status")
        self.assertEqual([CadenceStatus.OVERDUE, CadenceStatus.NEVER_SCANNED, CadenceStatus.COMPLIANT],
                         [item["row"].status for item in response.context["status_rows"]])
        response = self.page(self.admin, regulation=self.regulation.id)
        self.assertEqual({self.asset_a.id}, {item["row"].product_id for item in response.context["status_rows"]})

    def test_page_query_count_is_bounded(self):
        def count():
            self.client.force_login(self.admin)
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse("pro_scan_cadence"), {"page_size": 100}).status_code)
            return len(ctx.captured_queries)

        before = count()
        organization = Product_Type.objects.create(name="SC Many")
        now = timezone.now()
        for index in range(20):
            self.scan(Product.objects.create(name=f"SC Many {index}", prod_type=organization, description="x"),
                      now - timedelta(days=index))
        for index in range(5):
            self.policy(name=f"SC Extra {index}", scope_type=Scope.ORGANIZATION, product_type=organization).\
                required_test_types.add(self.scan_type)
        with patch(NOTIFY):
            services.evaluate_all(now)
        self.assertEqual(before, count())

    def test_get_has_no_writes(self):
        today = services.utc_today()
        for user in (self.admin, self.reader):
            self.client.force_login(user)
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse("pro_scan_cadence")).status_code)
                self.assertEqual(200, self.client.get(reverse("pro_scan_cadence_attestation"), {
                    "policy": self.everything.id, "start": (today - timedelta(days=30)).isoformat(),
                    "end": today.isoformat(), "format": "csv"}).status_code)
                self.assertContains(self.client.get(reverse("pro_scan_cadence_attestation"), {
                    "policy": self.everything.id, "start": today.isoformat(), "end": "not-a-date",
                    "format": "csv"}), "Enter a valid end date.")
            writes = [q["sql"] for q in ctx.captured_queries if WRITE.search(q["sql"])]
            self.assertEqual([], writes, user.username)

    def test_reader_cannot_write_policies(self):
        self.client.force_login(self.reader)
        add = reverse("pro_scan_cadence_policy_add")
        edit = reverse("pro_scan_cadence_policy_edit", args=[self.everything.id])
        delete = reverse("pro_scan_cadence_policy_delete", args=[self.everything.id])
        assert_denied(self, self.client.get(add))
        assert_denied(self, self.client.get(edit))
        assert_denied(self, self.client.post(add, {"name": "SC Reader", "scope_type": Scope.ALL, "interval_days": 7,
                                                   "grace_days": 0}))
        assert_denied(self, self.client.post(edit, {"name": "SC Renamed", "scope_type": Scope.ALL,
                                                    "interval_days": 1, "grace_days": 0}))
        assert_denied(self, self.client.post(delete))
        self.assertFalse(ScanCadencePolicy.objects.filter(name__in=("SC Reader", "SC Renamed")).exists())
        self.assertTrue(ScanCadencePolicy.objects.filter(id=self.everything.id, name="SC Everything").exists())
        self.assertNotContains(self.page(self.reader), add)
        # Delete is POST only, and every write needs the CSRF token.
        self.client.force_login(self.admin)
        self.assertEqual(405, self.client.get(delete).status_code)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.admin)
        self.assertEqual(403, strict.post(delete).status_code)
        self.assertEqual(403, strict.post(add, {"name": "SC No Token", "scope_type": Scope.ALL, "interval_days": 7,
                                                "grace_days": 0}).status_code)
        self.assertTrue(ScanCadencePolicy.objects.filter(id=self.everything.id).exists())
        self.assertFalse(ScanCadencePolicy.objects.filter(name="SC No Token").exists())
        self.assertEqual(404, self.client.post(reverse("pro_scan_cadence_policy_delete", args=[999999])).status_code)

    def test_maintainer_creates_edits_and_deletes_a_policy(self):
        self.client.force_login(self.maintainer)
        self.assertEqual(200, self.client.get(reverse("pro_scan_cadence_policy_add"), HTTP_HX_REQUEST="true").status_code)
        with patch("dojo.pro.compliance.signals.dojo_dispatch_task") as dispatch, \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_scan_cadence_policy_add"), {
                "name": "SC New", "scope_type": Scope.ASSET, "product": self.asset_c.id, "regulation": self.regulation.id,
                "interval_days": 3, "grace_days": 1, "required_test_types": [self.pentest.id], "notify": "on",
                "enabled": "on"}, HTTP_HX_REQUEST="true")
        self.assertEqual((204, reverse("pro_scan_cadence")), (response.status_code, response["HX-Redirect"]))
        policy = ScanCadencePolicy.objects.get(name="SC New")
        self.assertEqual((self.asset_c.id, None, self.maintainer.id, [self.pentest.id]),
                         (policy.product_id, policy.regulation_id, policy.created_by_id,
                          list(policy.required_test_types.values_list("id", flat=True))))
        task, kwargs = dispatch.call_args.args[0], dispatch.call_args.kwargs
        self.assertEqual((tasks.evaluate_scan_cadence_policy, {"policy_id": policy.id}), (task, kwargs))
        task(**kwargs)
        self.assertEqual(CadenceStatus.NEVER_SCANNED, self.status_of(policy, self.asset_c).status)
        # An invalid post re-renders the dialog with the error (200, so htmx swaps it).
        response = self.client.post(reverse("pro_scan_cadence_policy_edit", args=[policy.id]), {
            "name": "SC New", "scope_type": Scope.ORGANIZATION, "interval_days": 3, "grace_days": 1},
            HTTP_HX_REQUEST="true")
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "Choose a value for this scope.")
        response = self.client.post(reverse("pro_scan_cadence_policy_delete", args=[policy.id]))
        self.assertRedirects(response, reverse("pro_scan_cadence"), fetch_redirect_response=False)
        self.assertFalse(ScanCadenceStatus.objects.filter(policy_id=policy.id).exists())

    def test_policy_form_offers_the_selected_organization_past_the_cap(self):
        edit = reverse("pro_scan_cadence_policy_edit", args=[self.hidden_org_policy.id])
        self.client.force_login(self.admin)
        with patch("dojo.pro.compliance.ui.views.MAX_FORM_OPTIONS", 0):
            response = self.client.get(edit, HTTP_HX_REQUEST="true")
        self.assertEqual([(self.hidden_org.id, self.hidden_org.name)], response.context["organization_options"])
        self.assertContains(response, f'<option value="{self.hidden_org.id}" selected>{self.hidden_org.name}</option>',
                            html=True)
        # The fallback looks in the user's organizations: one the user may not see is never offered.
        member = Dojo_User.objects.create(username="sc-org-reader")
        self.org.authorized_users.add(member)
        organizations = queries.viewable_product_types(member)
        with patch("dojo.pro.compliance.ui.views.MAX_FORM_OPTIONS", 0):
            self.assertEqual([], views._capped_options(organizations, str(self.hidden_org.id)))
            self.assertEqual([(self.org.id, self.org.name)], views._capped_options(organizations, str(self.org.id)))

    def test_nav_item_after_usage_logs_for_every_user(self):
        def operations(user):
            nav = shell_services.build_nav(user=user)
            for section in nav["sections"]:
                for node in shell_services._walk(section["items"]):
                    if node["key"] == "operations":
                        return [(child["key"], child["href"]) for child in node["children"]]
            return []

        href = reverse("pro_scan_cadence")
        admin_items = operations(self.admin)
        keys = [key for key, _href in admin_items]
        self.assertEqual(keys.index("operations.usage_logs") + 1, keys.index("operations.scan_cadence"))
        self.assertIn(("operations.scan_cadence", href), admin_items)
        self.assertIn(("operations.scan_cadence", href), operations(self.reader))
