"""
Report Schedules (P2 2.5): a report template generated on a cron cadence as its owner, and emailed to DefectDojo users.

Cadence. ``trigger_expression`` is a five-field cron expression (minute hour day-of-month month day-of-week), the form
Pro's ``report_schedules`` API takes. Pro evaluates it in UTC; here it is evaluated in the schedule's time zone, UTC
by default. The minute must be one number, so a schedule runs at most once an hour (Pro's minimum interval). A local
time skipped by a daylight-saving change does not run that day; a repeated one runs once.

Runs. The beat tick (``tasks.schedule_tick``) claims due schedules with SELECT ... FOR UPDATE SKIP LOCKED, books each
one's next run, and creates one ReportScheduleRun per slot ((schedule, slot) is unique). It only dispatches
``tasks.run_schedule_task``. Slots missed while beat was down are not caught up: the next tick runs the schedule once.
A run:

1. is claimed under a row lock from Pending, so a duplicate dispatch does nothing;
2. generates as the schedule's owner (``created_by``) with the owner's permissions now. An inactive or deleted owner,
   or one who can no longer view the report's object, fails the run, and nothing is generated;
3. emails the file to the recipients: attached up to ``attachment_max_bytes()``, else as a link to the run's download
   page, which re-checks the signed-in recipient. With no recipients the run only generates, as Pro's schedules do.

Recipients (the Triage Engine rule, dojo/pro/rules/recipients.py). Addresses match active users' emails ignoring case.
When the schedule is saved, every address must belong to an active user the editor can see
(``recipients.unknown_addresses``). When a run sends, every recipient must be an active user who can see every asset
and finding the report covers, and every organization it shows that holds none of those assets. One refusal stops the
whole email and the run records why, in the same words for an outside address and for a user without access. Every
send attempt re-checks. Recipients are sent the message as Bcc, so no recipient learns another's address.

Retries. Only a send that raised before the server accepted the message is retried (twice, 5 and 30 minutes later),
including a send whose every recipient the server refused. The run is marked Sent as soon as the server accepts the
message, before the connection closes, and a run a stopped worker left in Sending is failed, never resent: no recipient
gets a run's email twice. When the server accepts the message for some recipients and refuses others, the run is
Partly Sent: it names the refused recipients and the server's reply, and it is not resent.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from celery.schedules import ParseException, crontab
from crum import impersonate
from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.mail import EmailMessage, get_connection
from django.db import transaction
from django.db.models import OuterRef, Q, Subquery
from django.db.models.functions import Lower
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import live
from dojo.pro.rbac import ownership
from dojo.pro.reporting import services
from dojo.pro.reporting.constants import (
    CRON_SEARCH_DAYS,
    DEFAULT_ATTACHMENT_MAX_BYTES,
    FORMAT_FILE,
    LOST_DISPATCH_MINUTES,
    MAX_RUN_ATTEMPTS,
    RETRY_DELAYS_MINUTES,
    RUN_PRUNE_BATCH,
    RUN_RETENTION_DAYS,
    STALLED_RUN_MINUTES,
    UNFINISHED_RUN_STATUSES,
    WEEKDAYS,
    Cadence,
    Delivery,
    ReportStatus,
    RunStatus,
    RunTrigger,
    Variable,
)
from dojo.pro.reporting.models import ReportSchedule, ReportScheduleRun

logger = logging.getLogger(__name__)

# How each scope narrows assets and findings
ASSET_SCOPE = {Variable.ORGANIZATION: "prod_type_id", Variable.ASSET: "id", Variable.ENGAGEMENT: "engagement__id",
               Variable.TEST: "engagement__test__id"}
FINDING_SCOPE = {Variable.ORGANIZATION: "test__engagement__product__prod_type_id",
                 Variable.ASSET: "test__engagement__product_id", Variable.ENGAGEMENT: "test__engagement_id",
                 Variable.TEST: "test_id"}
UTC_NAME = "UTC"


class RunFailedError(Exception):

    """The run cannot succeed as configured: it is failed with this message and not retried."""


class SendNotAcceptedError(Exception):

    """The email was not accepted (connection, timeout, server error): the send may be retried."""


# ---- cadence ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Cron:
    minute: int
    hours: tuple
    days: frozenset
    months: frozenset
    weekdays: frozenset  # 0 is Sunday
    any_day: bool
    any_weekday: bool

    def day_matches(self, day):
        weekday = (day.weekday() + 1) % 7
        if self.any_day or self.any_weekday:  # cron: when both are restricted, either may match
            return day.day in self.days and weekday in self.weekdays
        return day.day in self.days or weekday in self.weekdays


def parse_cron(expression):
    """The parsed five-field expression; ValidationError when it is not one, or its minute is not a single number."""
    fields = str(expression or "").split()
    if len(fields) != 5:
        raise ValidationError(_("Enter five cron fields: minute, hour, day of month, month and day of week."))
    minute, hour, day, month, weekday = fields
    if not minute.isdigit() or int(minute) > 59:
        raise ValidationError(_("The minute must be one number from 0 to 59: a schedule runs at most once an hour."))
    try:
        spec = crontab(minute=minute, hour=hour, day_of_month=day, month_of_year=month, day_of_week=weekday)
    except (ValueError, TypeError, ParseException) as exc:
        raise ValidationError(_("This is not a valid cron expression: %(error)s") % {"error": exc}) from None
    return Cron(minute=int(minute), hours=tuple(sorted(spec.hour)), days=frozenset(spec.day_of_month),
                months=frozenset(spec.month_of_year), weekdays=frozenset(spec.day_of_week), any_day=day == "*",
                any_weekday=weekday == "*")


def zone(name):
    try:
        return ZoneInfo(str(name or UTC_NAME))
    except (ZoneInfoNotFoundError, ValueError):
        raise ValidationError(_("Choose a time zone from the list.")) from None


def timezone_choices():
    return [(UTC_NAME, UTC_NAME)] + [(name, name) for name in sorted(available_timezones()) if name != UTC_NAME]


def next_run(expression, tz_name, after):
    """The first run of ``expression`` in ``tz_name`` strictly after ``after``, in UTC; None when it never runs."""
    spec = parse_cron(expression)
    tz = zone(tz_name)
    day = after.astimezone(tz).date()
    for _offset in range(CRON_SEARCH_DAYS):
        if day.month in spec.months and spec.day_matches(day):
            for hour in spec.hours:
                local = datetime.combine(day, time(hour, spec.minute))
                candidate = local.replace(tzinfo=tz)
                if candidate.astimezone(UTC).astimezone(tz).replace(tzinfo=None) != local:
                    continue  # skipped by a daylight-saving change
                if candidate > after:
                    return candidate.astimezone(UTC)
        day += timedelta(days=1)
    return None


def cadence_parts(expression):
    """The cadence builder's fields for ``expression``: a named cadence when it is one, else Custom."""
    fields = str(expression or "").split()
    numbers = len(fields) == 5 and all(f.isdigit() or f == "*" for f in fields)
    if numbers:
        minute, hour, day, month, weekday = fields
        if minute.isdigit() and month == "*":
            if (hour, day, weekday) == ("*", "*", "*"):
                return {"cadence": Cadence.HOURLY, "minute": int(minute)}
            if hour.isdigit() and (day, weekday) == ("*", "*"):
                return {"cadence": Cadence.DAILY, "minute": int(minute), "hour": int(hour)}
            if hour.isdigit() and day == "*" and weekday.isdigit():
                return {"cadence": Cadence.WEEKLY, "minute": int(minute), "hour": int(hour), "weekday": int(weekday)}
            if hour.isdigit() and day.isdigit() and weekday == "*":
                return {"cadence": Cadence.MONTHLY, "minute": int(minute), "hour": int(hour), "day": int(day)}
    return {"cadence": Cadence.CUSTOM, "expression": " ".join(fields)}


def build_expression(cadence, *, minute=0, hour=0, weekday=1, day=1, expression=""):
    if cadence == Cadence.HOURLY:
        return f"{minute} * * * *"
    if cadence == Cadence.DAILY:
        return f"{minute} {hour} * * *"
    if cadence == Cadence.WEEKLY:
        return f"{minute} {hour} * * {weekday}"
    if cadence == Cadence.MONTHLY:
        return f"{minute} {hour} {day} * *"
    return " ".join(str(expression or "").split())


def readable(expression, tz_name):
    """'Every day at 06:00 (UTC)', 'Every Monday at 06:00 (Europe/London)', ...; else the expression and zone."""
    parts = cadence_parts(expression)
    cadence = parts["cadence"]
    at = f"{parts.get('hour', 0):02d}:{parts.get('minute', 0):02d}"
    if cadence == Cadence.HOURLY:
        text = _("Every hour at minute %(minute)s") % {"minute": parts["minute"]}
    elif cadence == Cadence.DAILY:
        text = _("Every day at %(at)s") % {"at": at}
    elif cadence == Cadence.WEEKLY and parts["weekday"] in dict(WEEKDAYS):
        text = _("Every %(day)s at %(at)s") % {"day": dict(WEEKDAYS)[parts["weekday"]], "at": at}
    elif cadence == Cadence.MONTHLY:
        text = _("On day %(day)s of every month at %(at)s") % {"day": parts["day"], "at": at}
    else:
        text = _("Cron %(expression)s") % {"expression": " ".join(str(expression or "").split())}
    return f"{text} ({tz_name or UTC_NAME})"


# ---- recipients and coverage -------------------------------------------------------------------------------------

def address_key(address):
    return str(address or "").strip().lower()


def unknown_recipients(addresses, editor):
    """Addresses that are not the email of an active user ``editor`` can see (the Triage Engine save rule)."""
    from dojo.pro.rules import recipients  # noqa: PLC0415 -- lazy import, avoids loading the rules app with reporting
    return recipients.unknown_addresses(addresses, editor)


def coverage(owner, scope_type, scope_id):
    """
    What a report generated now as ``owner`` for the scope can show: the asset ids, and the organizations that hold
    none of those assets (an asset's organization comes with the asset, as everywhere in DefectDojo). A report about
    an organization always lists that organization, so its recipients must be able to view it even when it has no
    assets. The findings are those of the assets in the scope, so they are derived, not listed.
    """
    from dojo.models import Product  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import
    from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415 -- lazy import

    with impersonate(owner):
        assets = live(get_authorized_products(Permissions.Product_View, user=owner)).order_by()
        organizations = live(get_authorized_product_types(Permissions.Product_Type_View)).order_by()
        if scope_type:
            assets = assets.filter(**{ASSET_SCOPE[scope_type]: scope_id})
            organizations = organizations.filter(id__in=live(Product.objects.all()).filter(
                **{ASSET_SCOPE[scope_type]: scope_id}).values("prod_type_id"))
        asset_ids = sorted(set(assets.values_list("id", flat=True)))
        with_assets = set(live(Product.objects.filter(id__in=asset_ids)).values_list("prod_type_id", flat=True))
        snapshot = {"assets": asset_ids,
                    "organizations": sorted(set(organizations.values_list("id", flat=True)) - with_assets),
                    "scope_type": scope_type or "", "scope_id": scope_id}
    snapshot["organizations"] = sorted(required_organizations(snapshot))
    return snapshot


def required_organizations(snapshot):
    """The organizations a coverage ``snapshot`` requires: those it lists, and the one an organization report is about."""
    organizations = {int(i) for i in snapshot.get("organizations") or []}
    if snapshot.get("scope_type") == Variable.ORGANIZATION and snapshot.get("scope_id") is not None:
        organizations.add(int(snapshot["scope_id"]))
    return organizations


def _covered_findings(snapshot):
    from dojo.models import Finding  # noqa: PLC0415 -- lazy import, avoids circular dependency
    findings = live(Finding.objects.filter(test__engagement__product_id__in=snapshot.get("assets") or []))
    if snapshot.get("scope_type"):
        findings = findings.filter(**{FINDING_SCOPE[snapshot["scope_type"]]: snapshot.get("scope_id")})
    return findings


def can_see_coverage(user, snapshot, covered_findings=None):
    """Whether ``user`` can see every asset, organization and finding of the coverage ``snapshot``."""
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415 -- lazy import
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import
    from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415 -- lazy import

    if user is None or not user.is_active:
        return False
    assets = snapshot.get("assets") or []
    organizations = required_organizations(snapshot)  # also older snapshots that lack the scoped organization
    with impersonate(user):
        if live(get_authorized_products(Permissions.Product_View, user=user)).filter(id__in=assets).count() != len(assets):
            return False
        if live(get_authorized_product_types(Permissions.Product_Type_View)).filter(
                id__in=organizations).count() != len(organizations):
            return False
        findings = _covered_findings(snapshot)
        total = findings.count() if covered_findings is None else covered_findings
        visible = live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(
            id__in=findings.values("id")).count()
        return visible == total


def _active_users(addresses):
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, avoids circular dependency
    keys = {address_key(a) for a in addresses if "@" in str(a)}
    found = {}
    if keys:
        users = (Dojo_User.objects.filter(is_active=True).annotate(email_key=Lower("email"))
                 .filter(email_key__in=keys).order_by("id"))
        for user in users:
            found.setdefault(user.email_key, []).append(user)
    return found


def refused_recipients(addresses, snapshot):
    """The ``addresses`` with no active user who can see everything the coverage ``snapshot`` lists."""
    covered = _covered_findings(snapshot).count()
    allowed = {key for key, users in _active_users(addresses).items()
               if any(can_see_coverage(user, snapshot, covered) for user in users)}
    return [a for a in addresses if address_key(a) not in allowed]


def is_recipient(user, run):
    return bool(user.email) and address_key(user.email) in {address_key(a) for a in run.recipients or []}


def attachment_max_bytes():
    return int(getattr(settings, "PRO_REPORTING_ATTACHMENT_MAX_BYTES", DEFAULT_ATTACHMENT_MAX_BYTES))


# ---- who sees what -----------------------------------------------------------------------------------------------

def visible_schedules(user):
    """
    Schedules ``user`` may see and manage: their own; superusers see all (Pro: the creator, or report deleters). With
    RBAC mode on, a schedule transferred to a group is its Owners' and Maintainers' instead of its owner's, and one
    given to the instance is superusers' (``ownership.visible_q``).
    """
    last_run = ReportScheduleRun.objects.filter(schedule=OuterRef("pk")).order_by("-id")
    qs = ReportSchedule.objects.select_related("template", "created_by").annotate(
        last_run_status=Subquery(last_run.values("status")[:1]),
        last_run_error=Subquery(last_run.values("error_message")[:1]))
    return qs if user.is_superuser else qs.filter(ownership.visible_q("schedule", user))


def runs_as(schedule, editor):
    """
    Who a schedule saved by ``editor`` runs as: a new one, or one transferred to a group or the instance (it has no
    owner of its own to run as), as ``editor``; any other keeps its owner.
    """
    if schedule is None or ownership.is_transferred("schedule", schedule):
        return editor
    return schedule.created_by


def can_download_run(user, run):
    """Superusers, the report's requester, and a recipient of a sent run who can still see everything it covered."""
    report = run.report
    if report is None or report.status != ReportStatus.COMPLETED or not report.file or not user.is_active:
        return False
    if user.is_superuser or report.requested_by_id == user.id:
        try:
            services.report_scope(report, user)
        except PermissionDenied:
            return False
        return True
    return (run.status in {RunStatus.SENT, RunStatus.PARTLY_SENT} and is_recipient(user, run)
            and can_see_coverage(user, run.coverage or {}))


# ---- saving ------------------------------------------------------------------------------------------------------

def save_schedule(*, editor, schedule=None, template, scope, name, file_format, trigger_expression, tz_name,
                  recipients, enabled):
    """
    Create or update a schedule (values already validated). A new schedule is owned by, and runs as, ``editor``; so
    does a transferred one once saved (``runs_as``).
    """
    run_as = runs_as(schedule, editor)
    schedule = schedule or ReportSchedule()
    schedule.created_by = run_as
    schedule.template = template
    schedule.name = (name or "").strip()[:255]
    schedule.file_format = file_format
    schedule.scope_type = scope.variable or ""
    schedule.scope_id = scope.value(scope.variable) if scope.variable else None
    schedule.scope_label = scope.label[:400]
    schedule.trigger_expression = trigger_expression
    schedule.timezone = tz_name
    schedule.recipients = list(recipients)
    schedule.enabled = enabled
    schedule.next_run = next_run(trigger_expression, tz_name, timezone.now()) if enabled else None
    schedule.save()
    return schedule


def set_enabled(schedule, *, enabled):
    """Pause (no next run) or resume (the next slot from now; missed slots are not caught up)."""
    schedule.enabled = enabled
    schedule.next_run = next_run(schedule.trigger_expression, schedule.timezone, timezone.now()) if enabled else None
    schedule.save(update_fields=["enabled", "next_run", "updated"])


def run_now(schedule):
    """Queue one run now. ValidationError while another run of the schedule is unfinished."""
    now = timezone.now()
    with transaction.atomic():
        ReportSchedule.objects.select_for_update().filter(pk=schedule.pk).first()  # one Run Now at a time
        if schedule.runs.filter(status__in=UNFINISHED_RUN_STATUSES).exists():
            raise ValidationError(_("A run of this schedule is still in progress."))
        run = ReportScheduleRun.objects.create(schedule=schedule, trigger=RunTrigger.MANUAL, slot=now,
                                               recipients=list(schedule.recipients or []), dispatched_at=now)
    transaction.on_commit(lambda: _dispatch(run.id))
    return run


def _dispatch(run_id):
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.reporting.tasks import run_schedule_task  # noqa: PLC0415 -- lazy import, avoids circular dependency
    dojo_dispatch_task(run_schedule_task, run_id, force_async=True)


# ---- the beat tick -----------------------------------------------------------------------------------------------

def claim_due_schedules(now, limit):
    """
    Book the next run of up to ``limit`` due schedules and create one run per slot; returns the new runs' ids.

    Concurrent ticks lock rows with ``skip_locked``, so a second tick passes over schedules another one is claiming,
    and once that commits their next run is in the future.
    """
    run_ids = []
    with transaction.atomic():
        due = list(ReportSchedule.objects.filter(enabled=True, next_run__lte=now)
                   .select_for_update(skip_locked=True).order_by("next_run", "id")[:limit])
        for schedule in due:
            slot = schedule.next_run
            try:
                schedule.next_run = next_run(schedule.trigger_expression, schedule.timezone, now)
            except ValidationError:
                schedule.next_run = None
            schedule.last_run = now
            schedule.save(update_fields=["next_run", "last_run"])
            run, created = ReportScheduleRun.objects.get_or_create(
                schedule=schedule, slot=slot,
                defaults={"recipients": list(schedule.recipients or []), "dispatched_at": now})
            if created:
                run_ids.append(run.id)
    return run_ids


def claim_retries(now, limit):
    """Runs whose retry is due, or whose dispatch was lost (Pending too long): set Pending again, and return them."""
    with transaction.atomic():
        ids = list(ReportScheduleRun.objects.filter(
            Q(status=RunStatus.RETRYING, retry_at__lte=now)
            | Q(status=RunStatus.PENDING, dispatched_at__lte=now - timedelta(minutes=LOST_DISPATCH_MINUTES)))
            .select_for_update(skip_locked=True).order_by("id").values_list("id", flat=True)[:limit])
        ReportScheduleRun.objects.filter(id__in=ids).update(status=RunStatus.PENDING, retry_at=None, dispatched_at=now)
    return ids


def fail_stalled_runs(now):
    """Fail runs a stopped worker left Generating or Sending. A Sending run is never resent: it may have gone out."""
    cutoff = now - timedelta(minutes=STALLED_RUN_MINUTES)
    stalled = ReportScheduleRun.objects.filter(claimed_at__lt=cutoff)
    failed = stalled.filter(status=RunStatus.GENERATING).update(
        status=RunStatus.FAILED, finished_at=now,
        error_message=_("Generation did not finish: the worker stopped. The next scheduled run tries again."))
    failed += stalled.filter(status=RunStatus.SENDING).update(
        status=RunStatus.FAILED, finished_at=now,
        error_message=_("Delivery state unknown: the worker stopped while sending. The email is not sent again, so "
                        "no recipient gets it twice."))
    return failed


def prune_runs(now):
    """Delete up to one batch of runs that finished more than RUN_RETENTION_DAYS ago (their reports are kept)."""
    ids = list(ReportScheduleRun.objects.filter(finished_at__lt=now - timedelta(days=RUN_RETENTION_DAYS))
               .order_by("id").values_list("id", flat=True)[:RUN_PRUNE_BATCH])
    return ReportScheduleRun.objects.filter(id__in=ids).delete()[0] if ids else 0


# ---- one run -----------------------------------------------------------------------------------------------------

def execute_run(run_id):
    """Generate and deliver one claimed run (called by the Celery task). Returns the run's status, or None."""
    with transaction.atomic():
        run = ReportScheduleRun.objects.select_for_update().filter(pk=run_id, status=RunStatus.PENDING).first()
        if run is None:
            return None
        run.status = RunStatus.GENERATING if run.report_id is None else RunStatus.SENDING
        run.attempts += 1
        run.claimed_at = timezone.now()
        run.save(update_fields=["status", "attempts", "claimed_at"])
    run = ReportScheduleRun.objects.select_related("schedule__template__theme", "schedule__created_by",
                                                   "report").get(pk=run.pk)
    try:
        if run.status == RunStatus.GENERATING:
            _generate(run)
        _deliver(run)
    except RunFailedError as exc:
        _fail(run, str(exc))
    except SendNotAcceptedError as exc:
        _retry_or_fail(run, str(exc))
    except Exception as exc:
        logger.exception("Report schedule run %s failed", run.pk)
        _fail(run, _("The run failed: %(error)s") % {"error": exc.__class__.__name__})
    _record(run)
    return run.status


def _generate(run):
    from dojo.pro.diagnostics.constants import Trigger  # noqa: PLC0415 -- lazy import, avoids circular dependency

    schedule = run.schedule
    owner = schedule.created_by
    if owner is None or not owner.is_active:
        raise RunFailedError(_("Not generated: the schedule's owner is inactive or no longer exists, and a schedule "
                               "runs only as its owner."))
    try:
        scope = services.resolve_scope(owner, schedule.scope_type, schedule.scope_id)
    except services.ScopeArchivedError as exc:
        raise RunFailedError(str(exc)) from None
    except PermissionDenied:
        raise RunFailedError(_("Not generated: the schedule's owner can no longer view the object this report is "
                               "about.")) from None
    run.coverage = coverage(owner, scope.variable, scope.value(scope.variable) if scope.variable else None)
    run.report = services.new_report(template=schedule.template, user=owner, file_format=schedule.file_format,
                                     scope=scope, name=schedule.display_name)
    run.save(update_fields=["coverage", "report"])
    report = services.run_report(run.report.id, trigger=Trigger.SCHEDULED)
    run.report = report
    if report.status != ReportStatus.COMPLETED:
        raise RunFailedError(_("The report failed: %(error)s") % {"error": report.error_message[:1000]})
    run.status = RunStatus.SENDING
    run.save(update_fields=["status"])


def _deliver(run):
    from dojo.models import System_Settings  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.governance.mail import failure_reason  # noqa: PLC0415 -- lazy import
    from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout  # noqa: PLC0415 -- lazy import

    addresses = list(run.recipients or [])
    if not addresses:
        _finish(run, RunStatus.GENERATED)
        return
    system_settings = System_Settings.objects.get()
    if not system_settings.enable_mail_notifications:
        raise RunFailedError(_("Not sent: email notifications are switched off for this instance (System "
                               "Settings)."))
    report = run.report
    if report is None or report.status != ReportStatus.COMPLETED or not report.file:
        raise RunFailedError(_("Not sent: the generated report no longer exists."))
    try:
        with statement_timeout():
            refused = refused_recipients(addresses, run.coverage or {})
    except ReadTimeoutError:
        raise SendNotAcceptedError(_("The recipient check took too long.")) from None
    if refused:
        # The same words for an outside address and for a user who cannot see everything: nothing was sent to anyone.
        raise RunFailedError(_("Not sent: scheduled report emails go only to active DefectDojo users who can see "
                               "everything the report covers, and %(a)s is not one. Nothing was sent to anyone.")
                             % {"a": ", ".join(refused)})
    message, delivery = _message(run, report, system_settings)
    refused_by_server = {}
    connection = get_connection()
    try:
        connection.open()
        _record_refusals(connection, refused_by_server)
        sent = connection.send_messages([message])
    except Exception as exc:  # every recipient refused (SMTPRecipientsRefused) included: nobody has it, so retry
        raise SendNotAcceptedError(failure_reason(exc)) from exc
    if not sent:
        raise SendNotAcceptedError(_("The mail server did not accept the message."))
    run.delivery = delivery
    # Recorded before the connection closes: nothing after this resends
    if refused_by_server:
        _finish_partly_sent(run, refused_by_server)
    else:
        _finish(run, RunStatus.SENT)
    try:
        connection.close()
    except Exception:
        logger.warning("Closing the mail connection after report schedule run %s failed", run.pk)


def _record_refusals(connection, refused):
    """
    Collect the recipients the SMTP server refuses while accepting the message for others. Django's SMTP backend drops
    smtplib's ``sendmail`` result ({address: (code, reply)}), so the open connection's ``sendmail`` is wrapped to keep
    it. A backend without an smtplib connection (console, locmem, file) reports no refusals.
    """
    smtp = getattr(connection, "connection", None)
    send = getattr(smtp, "sendmail", None)
    if send is None:
        return

    def sendmail(*args, **kwargs):
        result = send(*args, **kwargs)
        refused.update(result or {})
        return result

    smtp.sendmail = sendmail


def _finish_partly_sent(run, refused_by_server):
    """
    Partly Sent: the server accepted the message for some recipients and refused the others. The run is never resent
    (the accepted recipients already have it); it names each refused recipient with the server's reply. Only the
    schedule's owner and superusers see a run, and these are the schedule's own recipients.
    """
    replies = {address_key(address): reply for address, reply in refused_by_server.items()}
    refused = [a for a in run.recipients if address_key(a) in replies] or sorted(refused_by_server)
    details = []
    for address in refused:
        code, text = (*tuple(replies.get(address_key(address)) or ()), None, b"")[:2]
        text = " ".join((text.decode(errors="replace") if isinstance(text, bytes) else str(text or "")).split())[:200]
        details.append(f"{address} ({' '.join(str(part) for part in (code, text) if part)})")
    run.refused_recipients = refused
    _finish(run, RunStatus.PARTLY_SENT, _(
        "Partly sent: the mail server refused %(n)s of %(total)s recipients: %(refused)s. The others were sent the "
        "email. It is not sent again, so nobody gets it twice.") % {
        "n": len(refused), "total": len(run.recipients), "refused": "; ".join(details)})


def _message(run, report, system_settings):
    team = system_settings.team_name or "DefectDojo"
    schedule = run.schedule
    lines = [
        _('%(name)s (%(format)s) was generated at %(at)s UTC, as %(owner)s, by the report schedule "%(schedule)s".')
        % {"name": report.name, "format": report.get_file_format_display(),
           "at": f"{report.completed_at.astimezone(UTC):%Y-%m-%d %H:%M}", "owner": report.requested_by.username,
           "schedule": schedule.display_name},
    ]
    if report.scope_label:
        lines.append(_("Report about: %(scope)s") % {"scope": report.scope_label})
    size = report.file_size or 0
    attach = size <= attachment_max_bytes()
    if attach:
        lines.append(_("The report is attached."))
    else:
        url = settings.SITE_URL.rstrip("/") + reverse("pro_reporting_schedule_run_download", args=[run.id])
        lines.append(_("The report is %(size)s MB, more than the %(limit)s MB attachment limit, so it is not attached. "
                       "Sign in to DefectDojo to download it: %(url)s")
                     % {"size": f"{size / 1048576:.1f}", "limit": f"{attachment_max_bytes() / 1048576:.1f}",
                        "url": url})
    lines.append(_("You receive this email because the schedule lists your address."))
    message = EmailMessage(
        subject=_("%(team)s: scheduled report %(name)s") % {"team": team, "name": report.name},
        body="\n\n".join(str(line) for line in lines), from_email=system_settings.email_from,
        bcc=list(run.recipients), headers={"From": f"{system_settings.email_from}"})
    if attach:
        with report.file.open("rb") as handle:
            message.attach(services.file_name(report), handle.read(), FORMAT_FILE[report.file_format][1])
    return message, Delivery.ATTACHED if attach else Delivery.LINKED


def _finish(run, status, error=""):
    now = timezone.now()
    run.status = status
    run.error_message = error[:services.MAX_ERROR_LENGTH]
    run.finished_at = now
    run.retry_at = None
    if status in {RunStatus.SENT, RunStatus.PARTLY_SENT}:
        run.sent_at = now
    run.save(update_fields=["status", "error_message", "finished_at", "retry_at", "sent_at", "delivery",
                            "refused_recipients"])


def _fail(run, message):
    _finish(run, RunStatus.FAILED, message)


def _retry_or_fail(run, reason):
    if run.attempts >= MAX_RUN_ATTEMPTS:
        _fail(run, _("Not sent after %(n)s attempts: %(reason)s") % {"n": run.attempts, "reason": reason})
        return
    delay = RETRY_DELAYS_MINUTES[min(run.attempts, len(RETRY_DELAYS_MINUTES)) - 1]
    run.status = RunStatus.RETRYING
    run.retry_at = timezone.now() + timedelta(minutes=delay)
    run.error_message = (_("Attempt %(n)s was not sent: %(reason)s. Retrying in %(delay)s minutes.")
                         % {"n": run.attempts, "reason": reason, "delay": delay})[:services.MAX_ERROR_LENGTH]
    run.save(update_fields=["status", "retry_at", "error_message"])


def _record(run):
    from dojo.pro.diagnostics.constants import Source, Status, Trigger  # noqa: PLC0415 -- lazy import
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- lazy import

    status = {RunStatus.SENT: Status.SUCCESS, RunStatus.GENERATED: Status.SUCCESS, RunStatus.FAILED: Status.FAILED,
              RunStatus.RETRYING: Status.FAILED, RunStatus.PARTLY_SENT: Status.FAILED}.get(run.status)
    if status is None:
        return
    schedule = run.schedule
    record_event(
        source=Source.SYSTEM, operation="scheduled report", provider="Reporting", status=status,
        summary=_("Scheduled report %(name)s: %(status)s") % {"name": schedule.display_name,
                                                              "status": run.get_status_display()},
        trigger=Trigger.SCHEDULED if run.trigger == RunTrigger.SCHEDULED else Trigger.UI, actor=schedule.created_by,
        related_object=schedule, detail_message=run.error_message,
        product=schedule.scope_id if schedule.scope_type == Variable.ASSET else None,
        detail={"schedule_id": schedule.id, "run_id": run.id, "report_id": run.report_id, "attempts": run.attempts,
                "recipients": len(run.recipients or []), "delivery": run.delivery})
