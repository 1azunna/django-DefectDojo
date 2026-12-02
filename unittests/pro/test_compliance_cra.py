"""CRA Article 14 Reports (pro_compliance, PRO-FEATURE-MAP 6.2): deadlines, marks, suggestions, pages, alerts."""
import re
from datetime import UTC, date, datetime, timedelta
from unittest.mock import patch
from zoneinfo import ZoneInfo

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro.compliance import cra, regulatory
from dojo.pro.compliance.constants import CraProductClass, CraReportKind, CraStage, CraStageStatus
from dojo.pro.compliance.models import ComplianceSettings, CraDeadlineAlert, CraReport, CraSuggestionDismissal
from dojo.pro.compliance.tasks import send_cra_deadline_alerts
from dojo.pro.shell import services as shell_services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_governance_audit import assert_denied

# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
T0 = datetime(2026, 10, 1, 9, 30, tzinfo=UTC)
EW, NOTIF, FINAL = CraStage.EARLY_WARNING, CraStage.NOTIFICATION, CraStage.FINAL_REPORT


def enable(*, on=True):
    ComplianceSettings.objects.update_or_create(pk=1, defaults={"regulatory_profiles_enabled": on})


def nav_keys(user):
    return {node["key"] for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}


class CraWorld:

    """
    Superuser, an OSS authorized user of asset A (edit), an outsider; asset A in CRA scope, asset B (hidden from the
    member) in scope, asset C out of scope. Each asset has one test; findings are made per test.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="cra-admin", is_superuser=True, is_staff=True)
        cls.member = Dojo_User.objects.create(username="cra-member")
        cls.outsider = Dojo_User.objects.create(username="cra-outsider")
        cls.org = Product_Type.objects.create(name="CRA Org")
        cls.asset_a = Product.objects.create(name="CRA Asset A", prod_type=cls.org, description="a")
        cls.asset_b = Product.objects.create(name="CRA Hidden Asset B", prod_type=cls.org, description="b")
        cls.asset_c = Product.objects.create(name="CRA Out Of Scope C", prod_type=cls.org, description="c")
        cls.asset_a.authorized_users.add(cls.member)
        test_type, _ = Test_Type.objects.get_or_create(name="CRA Scan")
        cls.tests = {}
        for product in (cls.asset_a, cls.asset_b, cls.asset_c):
            engagement = Engagement.objects.create(name=f"{product.name} E", product=product, target_start=T0,
                                                   target_end=T0)
            cls.tests[product.id] = Test.objects.create(engagement=engagement, test_type=test_type, target_start=T0,
                                                        target_end=T0)
        regulatory.save_profile(cls.asset_a, {"cra_product_class": CraProductClass.DEFAULT}, cls.admin)
        regulatory.save_profile(cls.asset_b, {"cra_product_class": CraProductClass.CRITICAL}, cls.admin)
        regulatory.save_profile(cls.asset_c, {"cra_product_class": CraProductClass.NOT_APPLICABLE}, cls.admin)

    @classmethod
    def finding(cls, product, title="F", *, kev=True, active=True, kev_date=None):
        return Finding.objects.create(title=title, test=cls.tests[product.id], severity="Critical", reporter=cls.admin,
                                      active=active, verified=False, known_exploited=kev, kev_date=kev_date)

    @classmethod
    def report(cls, product=None, kind=CraReportKind.VULNERABILITY, aware_at=T0, **values):
        values.setdefault("owner", cls.admin)
        return CraReport.objects.create(product=product or cls.asset_a, kind=kind, title=values.pop("title", "R"),
                                        aware_at=aware_at, **values)


class CraDeadlineTest(CraWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_deadlines_per_kind(self):
        vuln = self.report(corrective_measure_at=T0 + timedelta(days=3))
        due = cra.deadlines(vuln, ZoneInfo("UTC"))
        self.assertEqual({EW: T0 + timedelta(hours=24), NOTIF: T0 + timedelta(hours=72),
                          FINAL: T0 + timedelta(days=17)}, due)
        incident = self.report(kind=CraReportKind.INCIDENT, early_warning_submitted_at=T0 + timedelta(hours=5),
                               notification_submitted_at=datetime(2026, 1, 31, 12, 0, tzinfo=UTC),
                               aware_at=datetime(2026, 1, 30, 12, 0, tzinfo=UTC))
        due = cra.deadlines(incident, ZoneInfo("UTC"))
        self.assertEqual(datetime(2026, 1, 31, 12, 0, tzinfo=UTC), due[EW])
        self.assertEqual(datetime(2026, 2, 2, 12, 0, tzinfo=UTC), due[NOTIF])
        # One month after 31 January is the last day of February, at the same time.
        self.assertEqual(datetime(2026, 2, 28, 12, 0, tzinfo=UTC), due[FINAL])

    def test_hour_periods_are_elapsed_time_and_day_periods_follow_the_calendar_across_dst(self):
        brussels = ZoneInfo("Europe/Brussels")
        # 2026-03-29 02:00 CET -> 03:00 CEST. Aware the evening before the change.
        aware = datetime(2026, 3, 28, 20, 0, tzinfo=brussels)
        report = self.report(aware_at=aware, corrective_measure_at=datetime(2026, 3, 20, 12, 0, tzinfo=brussels))
        due = cra.deadlines(report, brussels)
        self.assertEqual(timedelta(hours=24), due[EW] - aware)
        self.assertEqual(timedelta(hours=72), due[NOTIF] - aware)
        self.assertEqual("2026-03-29 21:00", f"{due[EW].astimezone(brussels):%Y-%m-%d %H:%M}")
        # 14 calendar days later at 12:00 local wall time: 335 hours elapsed, because the clock moved forward.
        self.assertEqual("2026-04-03 12:00", f"{due[FINAL].astimezone(brussels):%Y-%m-%d %H:%M}")
        self.assertEqual(timedelta(hours=335), due[FINAL] - report.corrective_measure_at)
        # The same report computed in UTC: 336 hours. The instance time zone decides day periods only.
        self.assertEqual(timedelta(hours=336), cra.deadlines(report, ZoneInfo("UTC"))[FINAL]
                         - report.corrective_measure_at)
        # Without a time zone argument, settings.TIME_ZONE applies.
        self.assertEqual(cra.deadlines(report, ZoneInfo(settings.TIME_ZONE)), cra.deadlines(report))

    def test_stage_status_boundary_minutes(self):
        report = self.report()
        due = T0 + timedelta(hours=24)

        def status(now):
            return cra.stages(report, now, ZoneInfo("UTC"))[0].status

        self.assertEqual(CraStageStatus.DUE, status(due - timedelta(hours=12, minutes=1)))
        self.assertEqual(CraStageStatus.DUE_SOON, status(due - timedelta(hours=12)))
        self.assertEqual(CraStageStatus.DUE_SOON, status(due))  # on time until the deadline itself
        self.assertEqual(CraStageStatus.OVERDUE, status(due + timedelta(minutes=1)))
        report.early_warning_submitted_at = due + timedelta(minutes=1)
        stage = cra.stages(report, due + timedelta(hours=1), ZoneInfo("UTC"))[0]
        self.assertEqual((CraStageStatus.SUBMITTED, True), (stage.status, stage.late))
        report.early_warning_submitted_at = due
        self.assertFalse(cra.stages(report, due, ZoneInfo("UTC"))[0].late)
        self.assertEqual(T0 + timedelta(hours=72), cra.next_deadline(report, due, ZoneInfo("UTC")))

    def test_final_report_waits_for_measure(self):
        vuln = self.report(early_warning_submitted_at=T0, notification_submitted_at=T0 + timedelta(hours=1))
        now = T0 + timedelta(days=60)
        final = cra.stages(vuln, now)[2]
        self.assertEqual((None, CraStageStatus.NOT_YET_DUE), (final.due, final.status))
        self.assertIsNone(cra.next_deadline(vuln, now))
        with self.assertRaisesMessage(ValidationError, "corrective or mitigating measure"):
            cra.mark_submitted(vuln, FINAL, self.member, now=now)
        incident = self.report(kind=CraReportKind.INCIDENT, early_warning_submitted_at=T0)
        self.assertEqual(CraStageStatus.NOT_YET_DUE, cra.stages(incident, now)[2].status)
        cra.mark_submitted(incident, NOTIF, self.member, at=T0 + timedelta(hours=50), now=now)
        incident.refresh_from_db()
        self.assertEqual(T0 + timedelta(hours=50) + timedelta(days=31),
                         cra.deadlines(incident, ZoneInfo("UTC"))[FINAL])

    def test_marks_go_in_order_and_once(self):
        report = self.report(corrective_measure_at=T0 + timedelta(days=1))
        now = T0 + timedelta(days=2)
        for stage in (NOTIF, FINAL):
            with self.subTest(stage=stage), self.assertRaisesMessage(ValidationError, "submitted first"):
                cra.mark_submitted(report, stage, self.member, now=now)
        with self.assertRaisesMessage(ValidationError, "future"):
            cra.mark_submitted(report, EW, self.member, at=now + timedelta(minutes=1), now=now)
        with self.assertRaisesMessage(ValidationError, "before the time of awareness"):
            cra.mark_submitted(report, EW, self.member, at=T0 - timedelta(minutes=1), now=now)
        cra.mark_submitted(report, EW, self.member, at=T0 + timedelta(hours=3), now=now)
        with self.assertRaisesMessage(ValidationError, "already marked"):
            cra.mark_submitted(report, EW, self.member, now=now)
        with self.assertRaisesMessage(ValidationError, "before the early warning"):
            cra.mark_submitted(report, NOTIF, self.member, at=T0 + timedelta(hours=2), now=now)
        cra.mark_submitted(report, NOTIF, self.member, now=now)
        cra.mark_submitted(report, FINAL, self.member, now=now)
        report.refresh_from_db()
        self.assertEqual((T0 + timedelta(hours=3), now, now, self.member.id),
                         (report.early_warning_submitted_at, report.notification_submitted_at,
                          report.final_report_submitted_at, report.updated_by_id))
        self.assertEqual([CraStageStatus.SUBMITTED] * 3, [s.status for s in cra.stages(report, now)])

    def test_report_times_are_checked(self):
        cases = [
            ({"aware_at": timezone.now() + timedelta(hours=1)}, "aware_at"),
            ({"kind": CraReportKind.INCIDENT, "corrective_measure_at": T0}, "corrective_measure_at"),
            ({"early_warning_submitted_at": T0 - timedelta(hours=1)}, "aware_at"),
        ]
        for values, field in cases:
            with self.subTest(field=field):
                with self.assertRaises(ValidationError) as caught:
                    cra.check_times(CraReport(product=self.asset_a, title="x", aware_at=values.pop("aware_at", T0),
                                              **values))
                self.assertIn(field, caught.exception.message_dict)


class CraSuggestionTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, CraWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def ids(self, user):
        return {finding.id for finding in cra.suggestions(user)[0]}

    def test_suggestions_only_for_kev_on_in_scope_assets(self):
        kev_a = self.finding(self.asset_a, "KEV on A")
        self.finding(self.asset_a, "Not KEV", kev=False)
        self.finding(self.asset_a, "Closed KEV", active=False)
        kev_b = self.finding(self.asset_b, "KEV on hidden B")
        self.finding(self.asset_c, "KEV out of scope")
        linked = self.finding(self.asset_a, "Already linked")
        self.report().findings.add(linked)
        dismissed = self.finding(self.asset_a, "Dismissed")
        cra.dismiss_suggestion(self.member, dismissed)
        self.assertEqual({kev_a.id, kev_b.id}, self.ids(self.admin))
        self.assertEqual({kev_a.id}, self.ids(self.member))
        self.assertEqual(set(), self.ids(self.outsider))
        # The profile decides scope: Not Applicable takes the asset out.
        regulatory.save_profile(self.asset_a, {"cra_product_class": CraProductClass.NOT_APPLICABLE}, self.admin)
        self.assertEqual(set(), self.ids(self.member))

    def test_suggestion_never_creates_a_report_by_itself(self):
        finding = self.finding(self.asset_a, "KEV on A")
        enable()
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_cra_reports"))
        self.assertContains(page, "KEV on A")
        self.assertFalse(CraReport.objects.exists())
        send_cra_deadline_alerts()
        self.assertFalse(CraReport.objects.exists())
        # Started only on the editor's POST: linked, owned by them, aware now (editable).
        before = timezone.now()
        response = self.client.post(reverse("pro_cra_suggestion_start", args=[finding.id]))
        report = CraReport.objects.get()
        self.assertRedirects(response, reverse("pro_cra_report", args=[report.id]))
        self.assertEqual((self.asset_a.id, CraReportKind.VULNERABILITY, "KEV on A", self.member.id, [finding.id]),
                         (report.product_id, report.kind, report.title, report.owner_id,
                          list(report.findings.values_list("id", flat=True))))
        self.assertGreaterEqual(report.aware_at, before)
        self.assertEqual(set(), self.ids(self.member))
        # Started twice: the finding is no longer a suggestion (404), nothing new is written.
        self.assertEqual(404, self.client.post(reverse("pro_cra_suggestion_start", args=[finding.id])).status_code)
        self.assertEqual(1, CraReport.objects.count())

    def test_dismiss_and_start_need_edit_on_a_visible_suggestion(self):
        enable()
        on_a = self.finding(self.asset_a, "KEV on A")
        on_b = self.finding(self.asset_b, "KEV on hidden B")
        self.client.force_login(self.member)
        for name in ("pro_cra_suggestion_start", "pro_cra_suggestion_dismiss"):
            with self.subTest(name=name):
                self.assertEqual(404, self.client.post(reverse(name, args=[on_b.id])).status_code)
                self.assertEqual(405, self.client.get(reverse(name, args=[on_a.id])).status_code)
        self.assertRedirects(self.client.post(reverse("pro_cra_suggestion_dismiss", args=[on_a.id])),
                             reverse("pro_cra_reports"))
        self.assertEqual([(on_a.id, self.member.id)],
                         list(CraSuggestionDismissal.objects.values_list("finding_id", "dismissed_by_id")))
        self.assertFalse(CraReport.objects.exists())

    def test_query_count_is_bounded(self):
        enable()
        self.client.force_login(self.member)
        url = reverse("pro_cra_reports")
        self.finding(self.asset_a, "Exploit 0")
        self.report(title="Report 0")
        self.client.get(url)  # warm per-process caches
        with CaptureQueriesContext(connection) as one:
            self.assertContains(self.client.get(url), "Exploit 0")
        for index in range(1, 60):
            self.finding(self.asset_a, f"Exploit {index}", kev_date=date(2026, 1, 1) + timedelta(days=index))
            self.report(title=f"Report {index}", owner=self.member if index % 2 else self.admin)
        with CaptureQueriesContext(connection) as many:
            response = self.client.get(url)
        self.assertEqual(len(one.captured_queries), len(many.captured_queries),
                         [q["sql"][:120] for q in many.captured_queries])
        self.assertEqual(60, response.context["suggestion_total"])
        self.assertEqual(50, len(response.context["suggestions"]))
        self.assertEqual("Exploit 59", response.context["suggestions"][0]["finding"].title)
        self.assertEqual(25, len(response.context["rows"]))


class CraPagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, CraWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_off_hides_the_nav_and_every_page_is_404(self):
        report = self.report()
        finding = self.finding(self.asset_a)
        self.client.force_login(self.admin)
        self.assertNotIn("cra_reports", nav_keys(self.admin))
        gets = [reverse("pro_cra_reports"), reverse("pro_cra_report_add"), reverse("pro_cra_report", args=[report.id]),
                reverse("pro_cra_report_edit", args=[report.id])]
        posts = [reverse("pro_cra_report_add"), reverse("pro_cra_report_edit", args=[report.id]),
                 reverse("pro_cra_report_mark", args=[report.id, EW]),
                 reverse("pro_cra_report_delete", args=[report.id]),
                 reverse("pro_cra_suggestion_start", args=[finding.id]),
                 reverse("pro_cra_suggestion_dismiss", args=[finding.id])]
        for url in gets:
            with self.subTest(get=url):
                self.assertEqual(404, self.client.get(url).status_code)
        for url in posts:
            with self.subTest(post=url):
                self.assertEqual(404, self.client.post(url, {"title": "x"}).status_code)
        report.refresh_from_db()
        self.assertEqual((1, None, "R"), (CraReport.objects.count(), report.early_warning_submitted_at, report.title))
        self.assertFalse(CraSuggestionDismissal.objects.exists())
        enable()
        self.assertIn("cra_reports", nav_keys(self.admin))
        self.assertIn("cra_reports", nav_keys(self.outsider))  # scoped list: anyone signed in may open it
        self.assertEqual(200, self.client.get(reverse("pro_cra_reports")).status_code)

    def test_reports_scoped_to_authorized_assets(self):
        enable()
        on_a = self.report(title="Report on A")
        on_b = self.report(self.asset_b, title="Report on hidden B")
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_cra_reports"))
        self.assertEqual([on_a.id], [row["report"].id for row in page.context["rows"]])
        self.assertNotContains(page, "Report on hidden B")
        self.assertEqual(200, self.client.get(reverse("pro_cra_report", args=[on_a.id])).status_code)
        for url in (reverse("pro_cra_report", args=[on_b.id]), reverse("pro_cra_report_edit", args=[on_b.id])):
            self.assertEqual(404, self.client.get(url).status_code)
        for url in (reverse("pro_cra_report_mark", args=[on_b.id, EW]), reverse("pro_cra_report_delete", args=[on_b.id]),
                    reverse("pro_cra_report_edit", args=[on_b.id])):
            self.assertEqual(404, self.client.post(url, {"title": "x"}).status_code)
        # A new report cannot be put on a hidden asset (the choice is refused without naming it).
        response = self.client.post(reverse("pro_cra_report_add"), {
            "product": self.asset_b.id, "kind": CraReportKind.VULNERABILITY, "title": "Sneaky",
            "aware_at": "2026-10-01T09:30"})
        self.assertEqual(200, response.status_code)
        self.assertIn("product", response.context["form"].errors)
        self.assertNotContains(response, "CRA Hidden Asset B")
        self.client.force_login(self.outsider)
        self.assertEqual([], list(self.client.get(reverse("pro_cra_reports")).context["rows"]))
        assert_denied(self, self.client.get(reverse("pro_cra_report_add")))
        self.assertEqual(404, self.client.get(reverse("pro_cra_report", args=[on_a.id])).status_code)
        on_b.refresh_from_db()
        self.assertEqual(("Report on hidden B", None), (on_b.title, on_b.early_warning_submitted_at))

    def test_create_edit_mark_and_delete(self):
        enable()
        self.client.force_login(self.member)
        response = self.client.post(reverse("pro_cra_report_add"), {
            "product": self.asset_a.id, "kind": CraReportKind.VULNERABILITY, "title": "Exploited RCE",
            "aware_at": "2026-10-01T09:30", "notes": "n"})
        report = CraReport.objects.get()
        self.assertRedirects(response, reverse("pro_cra_report", args=[report.id]))
        self.assertEqual((T0, self.member.id, self.member.id), (report.aware_at, report.owner_id, report.created_by_id))
        page = self.client.get(reverse("pro_cra_report", args=[report.id]))
        self.assertContains(page, 'data-pro-cra-mark="early_warning"')
        self.assertContains(page, "2026-10-02 09:30")  # the early warning deadline, from cra.deadlines
        # Out of order through the view: refused with a message, nothing recorded.
        self.client.post(reverse("pro_cra_report_mark", args=[report.id, NOTIF]), {})
        report.refresh_from_db()
        self.assertIsNone(report.notification_submitted_at)
        self.assertEqual(404, self.client.post(reverse("pro_cra_report_mark", args=[report.id, "bogus"])).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_cra_report_mark", args=[report.id, EW])).status_code)
        self.assertRedirects(self.client.post(reverse("pro_cra_report_mark", args=[report.id, EW]),
                                              {"submitted_at": "2026-10-01T20:00"}),
                             reverse("pro_cra_report", args=[report.id]))
        report.refresh_from_db()
        self.assertEqual(datetime(2026, 10, 1, 20, 0, tzinfo=UTC), report.early_warning_submitted_at)
        # Edit: the asset and kind cannot change; awareness after a recorded submission is refused.
        edit = reverse("pro_cra_report_edit", args=[report.id])
        refused = self.client.post(edit, {"title": "T", "aware_at": "2026-10-01T21:00", "owner": self.member.id})
        self.assertIn("aware_at", refused.context["form"].errors)
        saved = self.client.post(edit, {"title": "Renamed", "aware_at": "2026-10-01T09:30", "owner": self.admin.id,
                                        "corrective_measure_at": "2026-10-05T08:00", "product": self.asset_b.id,
                                        "kind": CraReportKind.INCIDENT})
        self.assertRedirects(saved, reverse("pro_cra_report", args=[report.id]))
        report.refresh_from_db()
        self.assertEqual(("Renamed", self.asset_a.id, CraReportKind.VULNERABILITY, self.admin.id,
                          datetime(2026, 10, 5, 8, 0, tzinfo=UTC)),
                         (report.title, report.product_id, report.kind, report.owner_id, report.corrective_measure_at))
        self.assertEqual(405, self.client.get(reverse("pro_cra_report_delete", args=[report.id])).status_code)
        self.assertRedirects(self.client.post(reverse("pro_cra_report_delete", args=[report.id])),
                             reverse("pro_cra_reports"))
        self.assertFalse(CraReport.objects.exists())

    def test_linked_findings_never_show_hidden_findings_and_edits_keep_them(self):
        enable()
        visible = self.finding(self.asset_a, "Visible Linked Finding")
        hidden = self.finding(self.asset_b, "Hidden Linked Finding")
        report = self.report()
        report.findings.add(visible, hidden)  # e.g. linked by an administrator
        self.client.force_login(self.member)
        page = self.client.get(reverse("pro_cra_report", args=[report.id]))
        self.assertContains(page, "Visible Linked Finding")
        self.assertNotContains(page, "Hidden Linked Finding")
        form_page = self.client.get(reverse("pro_cra_report_edit", args=[report.id]))
        self.assertNotContains(form_page, "Hidden Linked Finding")
        other = self.finding(self.asset_a, "Other Visible Finding")
        self.assertRedirects(self.client.post(reverse("pro_cra_report_edit", args=[report.id]), {
            "title": "R", "aware_at": "2026-10-01T09:30", "findings": [other.id]}),
            reverse("pro_cra_report", args=[report.id]))
        self.assertEqual({hidden.id, other.id}, set(report.findings.values_list("id", flat=True)))
        # A hidden finding cannot be linked by posting its id.
        refused = self.client.post(reverse("pro_cra_report_edit", args=[report.id]), {
            "title": "R", "aware_at": "2026-10-01T09:30", "findings": [other.id, hidden.id]})
        self.assertIn("findings", refused.context["form"].errors)
        self.assertNotContains(refused, "Hidden Linked Finding")

    def test_get_has_no_writes(self):
        enable()
        report = self.report()
        self.finding(self.asset_a, "KEV on A")
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.member)
        for url in (reverse("pro_cra_report_mark", args=[report.id, EW]), reverse("pro_cra_report_delete", args=[report.id]),
                    reverse("pro_cra_report_add")):
            self.assertEqual(403, strict.post(url, {"title": "x"}).status_code)
        report.refresh_from_db()
        self.assertIsNone(report.early_warning_submitted_at)
        self.assertEqual(1, CraReport.objects.count())
        for user in (self.admin, self.member):
            self.client.force_login(user)
            with CaptureQueriesContext(connection) as ctx:
                for url in (reverse("pro_cra_reports"), reverse("pro_cra_report", args=[report.id]),
                            reverse("pro_cra_report_edit", args=[report.id]), reverse("pro_cra_report_add")):
                    self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [q["sql"][:120] for q in ctx.captured_queries
                      if WRITE.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, user.username)


class CraAlertTest(PinnedRulesListenerMixin, CraWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def sent(self, now):
        with patch("dojo.notifications.helper.create_notification") as notify:
            counts = cra.send_deadline_alerts(now)
        return counts, [(call.kwargs["title"], call.kwargs["product"].id) for call in notify.call_args_list]

    def test_alerts_once_per_stage_twelve_hours_before(self):
        report = self.report(title="RCE")
        now = T0 + timedelta(hours=11, minutes=59)  # early warning due in 12h01m
        self.assertEqual(({"sent": 0, "failed": 0}, []), self.sent(now))  # off
        enable()
        self.assertEqual(({"sent": 0, "failed": 0}, []), self.sent(now))
        now = T0 + timedelta(hours=12)
        self.assertEqual(({"sent": 1, "failed": 0}, [("CRA Early Warning due soon: RCE", self.asset_a.id)]),
                         self.sent(now))
        self.assertEqual(({"sent": 0, "failed": 0}, []), self.sent(now + timedelta(hours=1)))  # once per stage
        now = T0 + timedelta(hours=61)
        self.assertEqual(["CRA Notification due soon: RCE"], [title for title, _ in self.sent(now)[1]])
        report.early_warning_submitted_at = T0 + timedelta(hours=1)
        report.save()
        # A submitted stage and a final report without a corrective measure alert nothing.
        self.assertEqual([], self.sent(T0 + timedelta(days=90))[1])
        self.assertEqual({(report.id, EW), (report.id, NOTIF)},
                         set(CraDeadlineAlert.objects.values_list("report_id", "stage")))

    def test_overdue_stage_alerts_once_and_failures_retry(self):
        enable()
        self.report(title="Late", kind=CraReportKind.INCIDENT, early_warning_submitted_at=T0,
                    notification_submitted_at=T0 + timedelta(hours=10))
        now = T0 + timedelta(days=40)
        with patch("dojo.notifications.helper.create_notification", side_effect=RuntimeError("smtp")):
            self.assertEqual({"sent": 0, "failed": 1}, cra.send_deadline_alerts(now))
        self.assertFalse(CraDeadlineAlert.objects.exists())
        self.assertEqual(["CRA Final Report overdue: Late"], [title for title, _ in self.sent(now)[1]])
        self.assertEqual([], self.sent(now)[1])

    def test_alert_query_count_is_bounded(self):
        """Finding the due stages is a fixed number of queries; each alert sent then costs its own claim row."""
        now = T0 + timedelta(hours=13)
        self.report(title="R0")

        def candidates():
            with CaptureQueriesContext(connection) as ctx:
                found = [(report.product.name, stage) for _due, report, stage in cra._alert_candidates(now)]
            return found, len(ctx.captured_queries)

        found, one = candidates()
        self.assertEqual([("CRA Asset A", EW)], found)
        for index in range(20):
            self.report(self.asset_b if index % 2 else self.asset_a, title=f"R{index + 1}")
        found, many = candidates()
        self.assertEqual(21, len(found))
        self.assertEqual(one, many)

    def test_beat_entry(self):
        entry = settings.CELERY_BEAT_SCHEDULE["pro-cra-deadline-alerts-hourly"]
        self.assertEqual("dojo.pro.compliance.tasks.send_cra_deadline_alerts", entry["task"])
        enable()
        self.report(title="Beat")
        with patch("dojo.notifications.helper.create_notification"):
            self.assertEqual({"sent": 2, "failed": 0}, send_cra_deadline_alerts())


@override_settings(PRO_RBAC_ENABLED=True)
class CraUnderRbacTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    """With RBAC on: Readers and Writers of the asset read reports, a Maintainer records marks, an outsider gets 404."""

    @classmethod
    def setUpTestData(cls):
        cls.build_world("crarbac")
        enable()
        regulatory.save_profile(cls.a1, {"cra_product_class": CraProductClass.DEFAULT}, cls.admin)

    def test_reader_and_writer_read_maintainer_marks_outsider_is_404(self):
        report = CraReport.objects.create(product=self.a1, title="RBAC report", aware_at=T0, owner=self.admin)
        page = reverse("pro_cra_report", args=[report.id])
        mark = reverse("pro_cra_report_mark", args=[report.id, EW])
        for user in (self.direct["Reader"], self.direct["Writer"]):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.get(page)
                self.assertEqual(200, response.status_code)
                self.assertFalse(response.context["editable"])
                self.assertNotContains(response, "data-pro-cra-mark")
                assert_denied(self, self.client.post(mark, {}))
                assert_denied(self, self.client.get(reverse("pro_cra_report_edit", args=[report.id])))
        report.refresh_from_db()
        self.assertIsNone(report.early_warning_submitted_at)
        maintainer = self.direct["Maintainer"]
        self.client.force_login(maintainer)
        self.assertContains(self.client.get(page), 'data-pro-cra-mark="early_warning"')
        self.assertRedirects(self.client.post(mark, {}), page)
        report.refresh_from_db()
        self.assertEqual(maintainer.id, report.updated_by_id)
        self.assertIsNotNone(report.early_warning_submitted_at)
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(page).status_code)
        self.assertEqual([], list(self.client.get(reverse("pro_cra_reports")).context["rows"]))
