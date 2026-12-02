"""Report Schedules (P2 2.5): cron cadence, the beat tick, run-as-owner generation, email delivery and the pages."""
import re
import smtplib
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from django.core import mail as django_mail
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.caching import reset_l1_cache
from dojo.models import Product_Type, System_Settings
from dojo.pro.reporting import schedules, services, tasks
from dojo.pro.reporting.constants import Delivery, OutputFormat, ReportStatus, RunStatus, Variable
from dojo.pro.reporting.models import GeneratedReport, ReportSchedule, ReportScheduleRun
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_email import LOCMEM, SMTP, email_url, pro_backend
from unittests.pro.test_reporting_fixtures import ReportingWorldMixin, TempMediaMixin

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)
DISPATCH = "dojo.pro.reporting.tasks.dojo_dispatch_task"
LAZY_DISPATCH = "dojo.celery_dispatch.dojo_dispatch_task"


class FlakySMTP:

    """smtplib.SMTP at the transport boundary: sendmail raises the queued errors in turn, then accepts."""

    sendmail_errors = []
    quit_error = None
    accepted = []
    refuse = {}

    def __init__(self, host="", port=0, **kwargs):
        pass

    def sendmail(self, from_addr, to_addrs, msg, *args, **kwargs):
        if FlakySMTP.sendmail_errors:
            raise FlakySMTP.sendmail_errors.pop(0)
        refused = {a: FlakySMTP.refuse[a] for a in to_addrs if a in FlakySMTP.refuse}
        if refused and len(refused) == len(to_addrs):
            raise smtplib.SMTPRecipientsRefused(refused)  # as smtplib does when it refuses every recipient
        FlakySMTP.accepted.append(sorted(set(to_addrs) - set(refused)))
        return refused

    def quit(self):
        if FlakySMTP.quit_error is not None:
            raise FlakySMTP.quit_error

    def close(self):
        pass


@contextmanager
def flaky_smtp(sendmail_errors=(), quit_error=None, refuse=None):
    FlakySMTP.sendmail_errors, FlakySMTP.quit_error, FlakySMTP.accepted = list(sendmail_errors), quit_error, []
    FlakySMTP.refuse = dict(refuse or {})
    with email_url(None), pro_backend(SMTP, EMAIL_HOST="mail.rs.example", EMAIL_PORT=1025, EMAIL_USE_TLS=False,
                                      EMAIL_USE_SSL=False, EMAIL_HOST_USER="", EMAIL_HOST_PASSWORD=""), \
            patch("smtplib.SMTP", FlakySMTP):
        yield FlakySMTP


class ScheduleWorldMixin(PinnedMfaClockMixin, ReportingWorldMixin, TempMediaMixin):

    @classmethod
    def setUpTestData(cls):
        cls.build_reporting_world()
        for user, address in ((cls.admin, "rs-admin@example.com"), (cls.reader, "RS-Reader@example.com"),
                              (cls.outsider, "rs-outsider@example.com")):
            user.email = address
            user.save()
        System_Settings.objects.update(enable_mail_notifications=True, email_from="dojo@rs.example",
                                       team_name="RS Team")
        cls.global_table = cls.block("All open findings", "tabular",
                                     {"model": "finding", "fields": ["id", "title", "severity"],
                                      "ordering": "severity", "direction": "asc"},
                                     filters=[{"field": "active", "op": "is_true", "value": ""}], header="Open")
        cls.global_template = cls.make_template("Global Template", [cls.global_table])
        cls.org_table = cls.block("Organization findings", "tabular",
                                  {"model": "finding", "fields": ["id", "title"], "ordering": "id", "direction": "asc"},
                                  variables=["organization"], header="Organization")
        cls.org_template = cls.make_template("Organization Template", [cls.org_table])
        cls.empty_org = Product_Type.objects.create(name="RS Empty Org")

    def setUp(self):
        super().setUp()
        cache.clear()
        reset_l1_cache()
        self.enterContext(email_url(None))
        self.enterContext(pro_backend(LOCMEM))

    def schedule(self, owner, *, template=None, asset=None, organization=None, recipients=(), expression="0 6 * * *",
                 tz="UTC", file_format=OutputFormat.CSV, due=True):
        template = template or self.global_template
        if organization:
            scope = services.resolve_scope(owner, Variable.ORGANIZATION, organization.id)
        else:
            scope = services.resolve_scope(owner, Variable.ASSET, asset.id) if asset else services.Scope()
        schedule = schedules.save_schedule(
            editor=owner, template=template, scope=scope, name="", file_format=file_format,
            trigger_expression=expression, tz_name=tz, recipients=list(recipients), enabled=True)
        if due:
            self.make_due(schedule)
        return schedule

    @staticmethod
    def make_due(schedule):
        ReportSchedule.objects.filter(pk=schedule.pk).update(next_run=timezone.now() - timedelta(minutes=1))

    def tick(self):
        """Run the beat tick; then run every task it dispatched, as the worker would."""
        with patch(DISPATCH) as dispatch:
            tasks.schedule_tick()
        calls = dispatch.call_args_list
        for call in calls:
            self.assertEqual({"force_async": True}, call.kwargs)
            self.assertIs(tasks.run_schedule_task, call.args[0])
        for call in calls:
            call.args[0](*call.args[1:])
        return [call.args[1] for call in calls]

    @staticmethod
    def content(report):
        with report.file.open("rb") as handle:
            return handle.read().decode()


class CadenceTest(DojoTestCase):

    def test_cron_rejects_stepped_minutes(self):
        for expression in ("*/15 * * * *", "0,30 * * * *", "0-5 * * * *", "* * * * *", "60 * * * *"):
            with self.subTest(expression=expression), self.assertRaisesMessage(
                    ValidationError, "The minute must be one number from 0 to 59"):
                schedules.parse_cron(expression)
        for expression in ("0 6 * *", "0 25 * * *", "0 6 32 * *", "0 6 * * funday"):
            with self.subTest(expression=expression), self.assertRaises(ValidationError):
                schedules.parse_cron(expression)
        self.assertEqual(15, schedules.parse_cron("15 * * * *").minute)

    def test_next_run_examples(self):
        after = datetime(2026, 3, 28, 12, 0, tzinfo=UTC)  # a Saturday
        self.assertEqual(datetime(2026, 3, 29, 6, 0, tzinfo=UTC), schedules.next_run("0 6 * * *", "UTC", after))
        self.assertEqual(datetime(2026, 3, 30, 9, 0, tzinfo=UTC), schedules.next_run("0 9 * * 1", "UTC", after))
        self.assertEqual(datetime(2028, 2, 29, 6, 0, tzinfo=UTC), schedules.next_run("0 6 29 2 *", "UTC", after))
        self.assertEqual(datetime(2026, 3, 28, 12, 15, tzinfo=UTC), schedules.next_run("15 * * * *", "UTC", after))
        self.assertIsNone(schedules.next_run("0 6 31 2 *", "UTC", after))
        # Both day fields restricted: either one matches (cron), so Monday the 30th comes before the 1st
        self.assertEqual(datetime(2026, 3, 30, 6, 0, tzinfo=UTC), schedules.next_run("0 6 1 * 1", "UTC", after))

    def test_next_run_in_time_zone_skips_the_gap_and_runs_a_repeated_time_once(self):
        # Europe/London springs forward on 29 March 2026: 01:30 does not exist that day
        after = datetime(2026, 3, 28, 12, 0, tzinfo=UTC)
        self.assertEqual(datetime(2026, 3, 30, 0, 30, tzinfo=UTC),
                         schedules.next_run("30 1 * * *", "Europe/London", after))
        self.assertEqual(datetime(2026, 3, 29, 5, 0, tzinfo=UTC),
                         schedules.next_run("0 7 * * *", "Europe/Berlin", after))
        # Falling back on 25 October 2026, 01:30 happens twice; the schedule runs at the first one only
        first = schedules.next_run("30 1 * * *", "Europe/London", datetime(2026, 10, 24, 12, 0, tzinfo=UTC))
        self.assertEqual(datetime(2026, 10, 25, 0, 30, tzinfo=UTC), first)
        self.assertEqual(datetime(2026, 10, 26, 1, 30, tzinfo=UTC),
                         schedules.next_run("30 1 * * *", "Europe/London", first))
        with self.assertRaisesMessage(ValidationError, "Choose a time zone from the list."):
            schedules.next_run("0 6 * * *", "Mars/Olympus", after)

    def test_readable_and_cadence_builder_round_trip(self):
        self.assertEqual("Every Monday at 06:05 (UTC)", schedules.readable("5 6 * * 1", "UTC"))
        self.assertEqual("Every hour at minute 15 (Asia/Tokyo)", schedules.readable("15 * * * *", "Asia/Tokyo"))
        self.assertEqual("Cron 0 6 * * 1-5 (UTC)", schedules.readable("0  6 * * 1-5", "UTC"))
        for cadence, values in (("hourly", {"minute": 7}), ("daily", {"minute": 0, "hour": 6}),
                                ("weekly", {"minute": 30, "hour": 8, "weekday": 0}),
                                ("monthly", {"minute": 0, "hour": 23, "day": 28})):
            expression = schedules.build_expression(cadence, **values)
            self.assertEqual({"cadence": cadence, **values}, schedules.cadence_parts(expression))
        self.assertEqual({"cadence": "custom", "expression": "0 6 * * 1-5"}, schedules.cadence_parts("0 6 * * 1-5"))


class ScheduleRunTest(ScheduleWorldMixin, DojoTestCase):

    def test_tick_generates_as_creator(self):
        schedule = self.schedule(self.reader)
        run_ids = self.tick()
        run = ReportScheduleRun.objects.get(pk=run_ids[0])
        self.assertEqual((RunStatus.GENERATED, 1), (run.status, run.attempts))
        report = run.report
        self.assertEqual((self.reader, ReportStatus.COMPLETED), (report.requested_by, report.status))
        text = self.content(report)
        self.assertIn("A Critical", text)
        self.assertNotIn("B Secret", text)  # the owner's data only
        self.assertIn(report, services.visible_reports(self.reader))
        schedule.refresh_from_db()
        self.assertGreater(schedule.next_run, timezone.now())

    def test_tick_books_slot_once(self):
        self.schedule(self.reader)
        self.assertEqual(1, len(self.tick()))
        self.assertEqual([], self.tick())
        self.assertEqual(1, ReportScheduleRun.objects.count())
        self.assertEqual(1, GeneratedReport.objects.count())

    def test_tick_skips_creator_without_access(self):
        scoped = self.schedule(self.reader, template=self.template, asset=self.asset_a)
        self.asset_a.authorized_users.remove(self.reader)
        self.tick()
        run = scoped.runs.get()
        self.assertEqual(RunStatus.FAILED, run.status)
        self.assertEqual("Not generated: the schedule's owner can no longer view the object this report is about.",
                         run.error_message)
        self.assertEqual(0, GeneratedReport.objects.count())

    def test_tick_fails_when_owner_deactivated_and_generates_nothing(self):
        schedule = self.schedule(self.reader)
        self.reader.is_active = False
        self.reader.save()
        self.tick()
        run = schedule.runs.get()
        self.assertEqual(RunStatus.FAILED, run.status)
        self.assertIn("the schedule's owner is inactive or no longer exists", run.error_message)
        self.assertIsNone(run.report)
        self.assertEqual(0, GeneratedReport.objects.count())

    def test_run_emails_recipients_with_the_file_attached(self):
        schedule = self.schedule(self.reader, template=self.template, asset=self.asset_a,
                                 recipients=["rs-reader@EXAMPLE.com"])
        self.tick()
        run = schedule.runs.get()
        self.assertEqual((RunStatus.SENT, Delivery.ATTACHED), (run.status, run.delivery))
        self.assertEqual(1, len(django_mail.outbox))
        message = django_mail.outbox[0]
        self.assertEqual(([], ["rs-reader@EXAMPLE.com"]), (message.to, message.bcc))
        self.assertEqual("RS Team: scheduled report Unit Template", message.subject)
        self.assertEqual(1, len(message.attachments))
        name, content, mimetype = message.attachments[0]
        self.assertEqual((services.file_name(run.report), "text/csv; charset=utf-8"), (name, mimetype))
        self.assertIn("A Critical", content)

    @override_settings(PRO_REPORTING_ATTACHMENT_MAX_BYTES=10)
    def test_file_over_the_attachment_limit_is_linked(self):
        schedule = self.schedule(self.reader, recipients=["rs-reader@example.com"])
        self.tick()
        run = schedule.runs.get()
        self.assertEqual((RunStatus.SENT, Delivery.LINKED), (run.status, run.delivery))
        message = django_mail.outbox[0]
        self.assertEqual([], message.attachments)
        self.assertIn(reverse("pro_reporting_schedule_run_download", args=[run.id]), message.body)
        self.assertIn("more than the 0.0 MB attachment limit, so it is not attached", message.body)

    def test_one_refused_recipient_stops_the_whole_send(self):
        # The superuser's report covers asset B, which the reader cannot see
        schedule = self.schedule(self.admin, recipients=["rs-admin@example.com", "rs-reader@example.com"])
        self.tick()
        run = schedule.runs.get()
        self.assertEqual(RunStatus.FAILED, run.status)
        self.assertEqual([], django_mail.outbox)
        self.assertEqual(ReportStatus.COMPLETED, run.report.status)
        self.assertIn("and rs-reader@example.com is not one. Nothing was sent to anyone.", run.error_message)

    def test_organization_report_requires_recipients_to_view_the_organization_even_without_assets(self):
        hidden = self.schedule(self.admin, template=self.org_template, organization=self.empty_org,
                               recipients=["rs-reader@example.com"])
        outside = self.schedule(self.admin, template=self.org_template, organization=self.empty_org,
                                recipients=["nobody@elsewhere.example"])
        self.tick()
        runs = {s.pk: s.runs.get() for s in (hidden, outside)}
        self.assertEqual({RunStatus.FAILED}, {run.status for run in runs.values()})
        self.assertEqual(runs[hidden.pk].error_message.replace("rs-reader@example.com", "X"),
                         runs[outside.pk].error_message.replace("nobody@elsewhere.example", "X"))
        self.assertIn("is not one. Nothing was sent to anyone.", runs[hidden.pk].error_message)
        self.assertEqual([], django_mail.outbox)
        coverage = runs[hidden.pk].coverage
        self.assertEqual(([], [self.empty_org.id]), (coverage["assets"], coverage["organizations"]))
        older = {**coverage, "organizations": []}  # a snapshot recorded before the organization was listed
        self.assertFalse(schedules.can_see_coverage(self.reader, older))
        self.empty_org.authorized_users.add(self.reader)
        self.assertTrue(schedules.can_see_coverage(self.reader, coverage))
        self.assertTrue(schedules.can_see_coverage(self.reader, older))

    def test_organization_report_fails_when_the_owner_cannot_view_the_organization(self):
        self.empty_org.authorized_users.add(self.reader)
        schedule = self.schedule(self.reader, template=self.org_template, organization=self.empty_org)
        self.empty_org.authorized_users.remove(self.reader)
        self.tick()
        run = schedule.runs.get()
        self.assertEqual(RunStatus.FAILED, run.status)
        self.assertEqual("Not generated: the schedule's owner can no longer view the object this report is about.",
                         run.error_message)
        self.assertEqual(0, GeneratedReport.objects.count())

    def test_refusal_reads_the_same_for_an_outside_address_and_a_user_without_access(self):
        without_access = self.schedule(self.admin, recipients=["rs-reader@example.com"])
        deactivated = self.schedule(self.admin, recipients=["rs-outsider@example.com"])
        outside = self.schedule(self.admin, recipients=["nobody@elsewhere.example"])
        self.outsider.is_active = False
        self.outsider.save()
        self.tick()
        messages = {s.runs.get().error_message.replace(s.recipients[0], "X") for s in (without_access, deactivated,
                                                                                      outside)}
        self.assertEqual(1, len(messages), messages)
        self.assertEqual([], django_mail.outbox)

    def test_send_failure_retries_without_regenerating_or_double_sending(self):
        schedule = self.schedule(self.reader, recipients=["rs-reader@example.com"])
        with flaky_smtp(sendmail_errors=[smtplib.SMTPServerDisconnected("gone")]) as smtp:
            self.tick()
            run = schedule.runs.get()
            self.assertEqual((RunStatus.RETRYING, 1, []), (run.status, run.attempts, smtp.accepted))
            self.assertIn("Attempt 1 was not sent: SMTPServerDisconnected: gone", run.error_message)
            self.assertEqual([], self.tick())  # the retry is not due yet
            ReportScheduleRun.objects.filter(pk=run.pk).update(retry_at=timezone.now() - timedelta(seconds=1))
            self.assertEqual([run.id], self.tick())
            self.assertEqual([], self.tick())
        run.refresh_from_db()
        self.assertEqual((RunStatus.SENT, 2), (run.status, run.attempts))
        self.assertEqual([["rs-reader@example.com"]], smtp.accepted)
        self.assertEqual(1, GeneratedReport.objects.count())

    def test_send_gives_up_after_three_attempts(self):
        schedule = self.schedule(self.reader, recipients=["rs-reader@example.com"])
        with flaky_smtp(sendmail_errors=[smtplib.SMTPServerDisconnected("gone")] * 3) as smtp:
            self.tick()
            run = schedule.runs.get()
            for _attempt in range(2):
                ReportScheduleRun.objects.filter(pk=run.pk).update(retry_at=timezone.now() - timedelta(seconds=1))
                self.tick()
        run.refresh_from_db()
        self.assertEqual((RunStatus.FAILED, 3, []), (run.status, run.attempts, smtp.accepted))
        self.assertTrue(run.error_message.startswith("Not sent after 3 attempts: SMTPServerDisconnected"))
        self.assertEqual([], self.tick())

    def test_failure_after_the_server_accepted_is_not_resent(self):
        schedule = self.schedule(self.reader, recipients=["rs-reader@example.com"])
        with flaky_smtp(quit_error=smtplib.SMTPResponseException(421, b"closing")) as smtp:
            self.tick()
            self.assertEqual([], self.tick())
        run = schedule.runs.get()
        self.assertEqual((RunStatus.SENT, 1), (run.status, run.attempts))
        self.assertEqual([["rs-reader@example.com"]], smtp.accepted)

    def test_server_refusing_some_recipients_marks_the_run_partly_sent_and_never_resends(self):
        partly = self.schedule(self.reader, recipients=["rs-reader@example.com", "rs-admin@example.com"])
        everyone = self.schedule(self.reader, recipients=["rs-admin@example.com"])
        with flaky_smtp(refuse={"rs-admin@example.com": (550, b"5.1.1  mailbox unavailable")}) as smtp:
            self.tick()
            self.assertEqual([], self.tick())
        run = partly.runs.get()
        self.assertEqual((RunStatus.PARTLY_SENT, ["rs-admin@example.com"], 1),
                         (run.status, run.refused_recipients, run.attempts))
        self.assertEqual("Partly sent: the mail server refused 1 of 2 recipients: rs-admin@example.com (550 5.1.1 "
                         "mailbox unavailable). The others were sent the email. It is not sent again, so nobody gets "
                         "it twice.", run.error_message)
        self.assertIsNotNone(run.sent_at)
        self.assertEqual([["rs-reader@example.com"]], smtp.accepted)  # once, and only to the accepted recipient
        # Every recipient refused: nobody has the email, so it is a failed send, retried as any other
        refused = everyone.runs.get()
        self.assertEqual((RunStatus.RETRYING, []), (refused.status, refused.refused_recipients))
        self.assertIn("Attempt 1 was not sent: SMTPRecipientsRefused", refused.error_message)

    def test_run_left_sending_by_a_stopped_worker_is_failed_not_resent(self):
        schedule = self.schedule(self.reader, recipients=["rs-reader@example.com"], due=False)
        run = ReportScheduleRun.objects.create(schedule=schedule, slot=timezone.now(), status=RunStatus.SENDING,
                                               attempts=1, recipients=["rs-reader@example.com"],
                                               claimed_at=timezone.now() - timedelta(hours=1))
        self.assertEqual([], self.tick())
        run.refresh_from_db()
        self.assertEqual(RunStatus.FAILED, run.status)
        self.assertIn("The email is not sent again", run.error_message)
        self.assertEqual([], django_mail.outbox)

    def test_lost_dispatch_is_dispatched_again_and_runs_once(self):
        schedule = self.schedule(self.reader)
        with patch(DISPATCH):
            tasks.schedule_tick()  # the dispatch is lost
        run = schedule.runs.get()
        ReportScheduleRun.objects.filter(pk=run.pk).update(dispatched_at=timezone.now() - timedelta(minutes=11))
        self.assertEqual([run.id], self.tick())
        self.assertIsNone(schedules.execute_run(run.id))  # a duplicate delivery of the task does nothing
        self.assertEqual(1, GeneratedReport.objects.count())

    def test_run_now_is_refused_while_a_run_is_unfinished(self):
        schedule = self.schedule(self.reader, due=False)
        with patch(LAZY_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            run = schedules.run_now(schedule)
        self.assertEqual([((tasks.run_schedule_task, run.id), {"force_async": True})],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])
        with self.assertRaisesMessage(ValidationError, "A run of this schedule is still in progress."):
            schedules.run_now(schedule)
        tasks.run_schedule_task(run.id)
        self.assertEqual(RunStatus.GENERATED, ReportScheduleRun.objects.get(pk=run.pk).status)

    def test_paused_schedule_is_not_claimed(self):
        schedule = self.schedule(self.reader)
        schedules.set_enabled(schedule, enabled=False)
        self.assertEqual((False, None), (schedule.enabled, schedule.next_run))
        self.assertEqual([], self.tick())


class ScheduleViewsTest(PinnedRulesListenerMixin, ScheduleWorldMixin, DojoTestCase):

    def form_data(self, **values):
        return {"template": self.global_template.id, "name": "Weekly", "file_format": "csv", "cadence": "weekly",
                "minute": "30", "hour": "8", "weekday": "1", "day": "1", "expression": "", "timezone": "Europe/Paris",
                "recipients": "", "enabled": "on", **values}

    def test_create_schedule_runs_as_its_creator(self):
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_reporting_schedule_add"),
                                    self.form_data(recipients="rs-READER@example.com"))
        self.assertRedirects(response, reverse("pro_reporting_schedules"), fetch_redirect_response=False)
        schedule = ReportSchedule.objects.get()
        self.assertEqual((self.reader, "30 8 * * 1", "Europe/Paris", ["rs-READER@example.com"]),
                         (schedule.created_by, schedule.trigger_expression, schedule.timezone, schedule.recipients))
        self.assertEqual(schedules.next_run("30 8 * * 1", "Europe/Paris", schedule.updated), schedule.next_run)

    def test_save_refuses_recipients_the_editor_cannot_see_in_the_same_words(self):
        self.client.force_login(self.reader)  # no auth.view_user: may name only their own address
        errors = []
        for address in ("rs-admin@example.com", "ghost@example.com"):
            response = self.client.post(reverse("pro_reporting_schedule_add"), self.form_data(recipients=address))
            self.assertEqual(200, response.status_code)
            errors.append(response.context["form"].errors["recipients"][0].replace(address, "X"))
        self.assertEqual(errors[0], errors[1])
        self.assertIn("is not the email address of an active user you can see", errors[0])
        self.assertFalse(ReportSchedule.objects.exists())

    def test_recipients_accept_display_names_and_store_the_bare_address(self):
        self.client.force_login(self.reader)
        add = reverse("pro_reporting_schedule_add")
        response = self.client.post(add, self.form_data(
            recipients='"Reader, Pro" <RS-reader@example.com>\nPro Reader <rs-reader@EXAMPLE.com>'))
        self.assertRedirects(response, reverse("pro_reporting_schedules"), fetch_redirect_response=False)
        self.assertEqual(["RS-reader@example.com"], ReportSchedule.objects.get().recipients)
        # The DefectDojo-user rule still applies, to the bare address
        errors = self.client.post(add, self.form_data(recipients="Admin <rs-admin@example.com>")).context["form"].errors
        self.assertEqual([("Scheduled report emails go only to DefectDojo users, and rs-admin@example.com is not the "
                           "email address of an active user you can see.")], errors["recipients"])
        errors = self.client.post(add, self.form_data(recipients="Pro Reader <broken")).context["form"].errors
        self.assertEqual(["Not an email address: Pro Reader <broken"], errors["recipients"])
        self.assertEqual(1, ReportSchedule.objects.count())

    def test_cadence_builder_rejects_a_stepped_custom_minute(self):
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_reporting_schedule_add"),
                                    self.form_data(cadence="custom", expression="*/15 * * * *"))
        self.assertIn("The minute must be one number", response.context["form"].errors["expression"][0])
        self.assertFalse(ReportSchedule.objects.exists())

    def test_scope_choice_hides_objects_the_editor_cannot_view(self):
        self.client.force_login(self.reader)
        url = reverse("pro_reporting_schedule_add") + f"?template={self.template.id}"
        choices = dict(self.client.get(url).context["form"].fields["scope_id"].choices)
        self.assertIn(self.asset_a.id, choices)
        self.assertNotIn(self.asset_b.id, choices)
        errors = []
        for scope_id in (self.asset_b.id, 999999):
            response = self.client.post(reverse("pro_reporting_schedule_add"),
                                        self.form_data(template=self.template.id, scope_id=scope_id))
            errors.append(response.context["form"].errors["scope_id"][0].replace(str(scope_id), "X"))
        self.assertEqual(errors[0], errors[1])
        self.assertFalse(ReportSchedule.objects.exists())

    def test_list_shows_only_schedules_the_viewer_may_see(self):
        own = self.schedule(self.reader, due=False)
        other = self.schedule(self.admin, due=False)
        self.client.force_login(self.reader)
        ids = [row["schedule"].id for row in self.client.get(reverse("pro_reporting_schedules")).context["rows"]]
        self.assertEqual([own.id], ids)
        self.client.force_login(self.admin)
        ids = [row["schedule"].id for row in self.client.get(reverse("pro_reporting_schedules")).context["rows"]]
        self.assertEqual([other.id, own.id], ids)

    def test_schedule_edit_denied_to_other_users(self):
        # Another user's schedule answers exactly as a missing one does (404), so ids reveal nothing
        other = self.schedule(self.admin, due=False)
        self.client.force_login(self.reader)
        for name in ("pro_reporting_schedule_edit", "pro_reporting_schedule_delete", "pro_reporting_schedule_toggle",
                     "pro_reporting_schedule_run_now", "pro_reporting_schedule_runs"):
            for schedule_id in (other.id, 999999):
                with self.subTest(view=name, id=schedule_id):
                    url = reverse(name, args=[schedule_id])
                    response = self.client.post(url, self.form_data()) if name != "pro_reporting_schedule_runs" \
                        else self.client.get(url)
                    self.assertEqual(404, response.status_code)
        self.assertEqual(1, ReportSchedule.objects.filter(pk=other.pk, enabled=True, name="").count())
        self.assertFalse(ReportScheduleRun.objects.exists())

    def test_owner_pauses_runs_now_and_deletes(self):
        schedule = self.schedule(self.reader, due=False)
        self.client.force_login(self.reader)
        self.client.post(reverse("pro_reporting_schedule_toggle", args=[schedule.id]))
        schedule.refresh_from_db()
        self.assertFalse(schedule.enabled)
        with patch(LAZY_DISPATCH), self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_reporting_schedule_run_now", args=[schedule.id]))
        self.assertEqual(1, schedule.runs.count())
        report = GeneratedReport.objects.create(name="kept", file_format="csv", requested_by=self.reader)
        schedule.runs.update(report=report)
        self.client.post(reverse("pro_reporting_schedule_delete", args=[schedule.id]))
        self.assertFalse(ReportSchedule.objects.exists())
        self.assertTrue(GeneratedReport.objects.filter(pk=report.pk).exists())  # reports are kept

    def test_schedules_list_get_has_no_writes(self):
        schedule = self.schedule(self.reader)
        self.tick()
        for user in (self.admin, self.reader):
            self.client.force_login(user)
            with CaptureQueriesContext(connection) as ctx:
                for url in (reverse("pro_reporting_schedules"), reverse("pro_reporting_schedule_runs",
                                                                        args=[schedule.id]),
                            reverse("pro_reporting_schedule_add") + f"?template={self.template.id}",
                            reverse("pro_reporting_schedule_edit", args=[schedule.id])):
                    self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, user.username)

    def test_list_query_count_is_constant(self):
        self.client.force_login(self.admin)
        self.schedule(self.reader, recipients=["rs-reader@example.com"], due=False)

        def count():
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse("pro_reporting_schedules")).status_code)
            return len(ctx.captured_queries)

        one = count()
        for _index in range(6):
            schedule = self.schedule(self.reader, template=self.template, asset=self.asset_a, due=False)
            ReportScheduleRun.objects.create(schedule=schedule, slot=timezone.now(), status=RunStatus.FAILED,
                                             error_message="x")
        self.assertEqual(one, count())

    def test_run_download_rechecks_the_recipient(self):
        schedule = self.schedule(self.admin, template=self.template, asset=self.asset_a,
                                 recipients=["rs-reader@example.com"])
        self.tick()
        run = schedule.runs.get()
        self.assertEqual(RunStatus.SENT, run.status)
        url = reverse("pro_reporting_schedule_run_download", args=[run.id])

        def status(user):
            self.client.force_login(user)
            response = self.client.get(url)
            if response.status_code == 200:  # read the file to its end, as the test client closes a stream
                self.assertIn(b"A Critical", b"".join(response.streaming_content))
            return response.status_code

        self.assertEqual(200, status(self.reader))
        self.assertEqual(404, status(self.outsider))
        self.asset_a.authorized_users.remove(self.reader)
        self.assertEqual(404, status(self.reader))
        self.assertEqual(200, status(self.admin))
