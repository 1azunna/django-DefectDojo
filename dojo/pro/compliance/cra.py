"""
CRA Article 14 Reports (PRO-FEATURE-MAP 6.2): the statutory deadlines of each report, the marks people record when
they have submitted one, early-warning suggestions and the deadline alerts.

Deadlines follow Article 14 of Regulation (EU) 2024/2847:

* actively exploited vulnerability (14(2)): early warning within 24 hours of becoming aware, vulnerability
  notification within 72 hours of becoming aware, final report within 14 days after a corrective or mitigating
  measure is available;
* severe incident (14(4)): early warning within 24 hours, incident notification within 72 hours, final report within
  one month after the incident notification was submitted.

Hour periods are exact elapsed time. Day and month periods are counted on the calendar of the instance time zone
(``settings.TIME_ZONE``): the deadline is the same wall-clock time that many days or months later (a month that has
no such day ends on its last day), so a daylight-saving change moves it by an hour of elapsed time but never by a day.
The deadline shown is that instant, never the end of that day, so it is never later than the statutory one.

Everything here follows the Regulatory Profile switch (``queries.profiles_enabled``): while it is off the pages are a
404 and no alert is sent. Reports are read where their asset can be viewed and written where it can be edited
(``regulatory.can_edit``). DefectDojo submits nothing to ENISA or a CSIRT: a mark records that a person did.
"""
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from dateutil.relativedelta import relativedelta
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import F, Q
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Product
from dojo.pro.archived import live
from dojo.pro.compliance import queries
from dojo.pro.compliance.constants import (
    CRA_DUE_SOON_HOURS,
    CRA_EARLY_WARNING_HOURS,
    CRA_INCIDENT_FINAL_MONTHS,
    CRA_NOTIFICATION_HOURS,
    CRA_STAGE_BEFORE,
    CRA_STAGE_TAG,
    CRA_TITLE_LENGTH,
    CRA_VULNERABILITY_FINAL_DAYS,
    MAX_CRA_ALERTS_PER_RUN,
    MAX_CRA_SUGGESTIONS,
    CraProductClass,
    CraReportKind,
    CraStage,
    CraStageStatus,
)
from dojo.pro.compliance.models import CraDeadlineAlert, CraReport, CraSuggestionDismissal, RegulatoryProfile
from dojo.product.queries import get_authorized_products

logger = logging.getLogger(__name__)

STAGES = (CraStage.EARLY_WARNING, CraStage.NOTIFICATION, CraStage.FINAL_REPORT)
DUE_SOON = timedelta(hours=CRA_DUE_SOON_HOURS)


def _calendar(start, tz, *, days=0, months=0):
    """``start`` moved by whole days or months on the wall clock of ``tz``, as a UTC instant."""
    local = start.astimezone(tz)
    return (local + relativedelta(days=days, months=months)).astimezone(UTC)


def deadlines(report, tz=None):
    """
    The due instant (UTC) of each stage, or None while it cannot be computed yet: the final report of a vulnerability
    waits for a corrective or mitigating measure, that of a severe incident for the incident notification.
    """
    tz = tz or timezone.get_default_timezone()
    aware = report.aware_at.astimezone(UTC)  # hour periods are elapsed time, never wall-clock arithmetic
    if report.kind == CraReportKind.INCIDENT:
        start = report.notification_submitted_at
        final = _calendar(start, tz, months=CRA_INCIDENT_FINAL_MONTHS) if start else None
    else:
        start = report.corrective_measure_at
        final = _calendar(start, tz, days=CRA_VULNERABILITY_FINAL_DAYS) if start else None
    return {
        CraStage.EARLY_WARNING: aware + timedelta(hours=CRA_EARLY_WARNING_HOURS),
        CraStage.NOTIFICATION: aware + timedelta(hours=CRA_NOTIFICATION_HOURS),
        CraStage.FINAL_REPORT: final,
    }


def stage_status(due, submitted_at, now):
    """Submitted once marked; Not Yet Due without a deadline; Overdue after it; Due Soon within 12 hours of it."""
    if submitted_at is not None:
        return CraStageStatus.SUBMITTED
    if due is None:
        return CraStageStatus.NOT_YET_DUE
    if now > due:
        return CraStageStatus.OVERDUE
    if due - now <= DUE_SOON:
        return CraStageStatus.DUE_SOON
    return CraStageStatus.DUE


@dataclass(frozen=True)
class Stage:
    stage: str
    label: str
    due: datetime | None
    submitted_at: datetime | None
    status: str
    now: datetime

    @property
    def tag(self):
        return CRA_STAGE_TAG[self.status]

    @property
    def status_label(self):
        return CraStageStatus(self.status).label

    @property
    def late(self):
        """Marked submitted after its deadline."""
        return self.submitted_at is not None and self.due is not None and self.submitted_at > self.due

    @property
    def time_left(self):
        return self.due - self.now if self.due is not None and self.submitted_at is None else None


def stages(report, now=None, tz=None):
    """The three stages of ``report`` in order, each with its deadline and status at ``now``."""
    now = now or timezone.now()
    due = deadlines(report, tz)
    return [Stage(stage=stage, label=CraStage(stage).label, due=due[stage], submitted_at=report.submitted_at(stage),
                  status=stage_status(due[stage], report.submitted_at(stage), now), now=now)
            for stage in STAGES]


def next_deadline(report, now=None, tz=None):
    """The earliest deadline among the stages not yet submitted, or None."""
    pending = [s.due for s in stages(report, now, tz) if s.submitted_at is None and s.due is not None]
    return min(pending, default=None)


def final_report_waits_for(report):
    if report.kind == CraReportKind.INCIDENT:
        return _("Due one month after the incident notification is submitted.")
    return _("Due 14 days after a corrective or mitigating measure is available.")


# Reads ---------------------------------------------------------------------------------------------------------------

def visible_reports(user):
    """The reports of the live assets ``user`` may view."""
    return CraReport.objects.filter(product__in=queries.viewable_products(user).order_by().values("id"))


def visible_report_or_none(user, report_id):
    return visible_reports(user).select_related("product", "owner").filter(id=report_id).first()


def editable_products(user):
    """The live assets on which ``user`` may record reports (Product_Edit)."""
    if not (user and user.is_authenticated):
        return Product.objects.none()
    return live(get_authorized_products(Permissions.Product_Edit, user))


def visible_findings(user, product):
    """The findings of ``product`` that ``user`` may view."""
    return get_authorized_findings(Permissions.Finding_View, user).filter(test__engagement__product=product)


def linked_findings(user, report):
    """The report's linked findings that ``user`` may view (never the others)."""
    return (get_authorized_findings(Permissions.Finding_View, user).filter(pro_cra_reports=report)
            .select_related("test__engagement__product").order_by("id"))


def in_scope_product_ids():
    """Assets whose Regulatory Profile puts them in CRA scope (an id subquery)."""
    return (RegulatoryProfile.objects.exclude(cra_product_class=CraProductClass.NOT_APPLICABLE)
            .order_by().values("product_id"))


def suggestion_findings(user):
    """
    Open known-exploited (KEV) findings that ``user`` may view, on live in-scope assets they may view, which no report
    links yet and nobody dismissed. Unordered and unsliced: callers bound it.
    """
    return (get_authorized_findings(Permissions.Finding_View, user)
            .filter(active=True, known_exploited=True,
                    test__engagement__product__in=queries.viewable_products(user).order_by().values("id"))
            .filter(test__engagement__product__in=in_scope_product_ids())
            .filter(pro_cra_reports__isnull=True, pro_cra_dismissal__isnull=True))


def suggestions(user, limit=MAX_CRA_SUGGESTIONS):
    """``(rows, total)``: at most ``limit`` suggestions, newest KEV entries first, in two queries whatever their number."""
    findings = suggestion_findings(user)
    rows = list(findings.select_related("test__engagement__product").order_by(F("kev_date").desc(nulls_last=True), "-id")[:limit])
    total = findings.order_by().count()
    return rows, total


# Writes --------------------------------------------------------------------------------------------------------------

def _check_marked_at(report, stage, at, now):
    if at > now:
        raise ValidationError(_("The submission time cannot be in the future."))
    if at < report.aware_at:
        raise ValidationError(_("The submission time cannot be before the time of awareness."))
    before = CRA_STAGE_BEFORE.get(stage)
    if before and report.submitted_at(before) and at < report.submitted_at(before):
        raise ValidationError(_("The submission time cannot be before the %(stage)s was submitted.")
                              % {"stage": CraStage(before).label.lower()})


def mark_submitted(report, stage, user, at=None, now=None):
    """
    Record that ``user`` says the ``stage`` report was submitted at ``at`` (default now). Stages are marked in order:
    a stage already marked, or one whose previous stage is not, is refused, and so is the final report of a
    vulnerability before a corrective measure is recorded. The caller checks edit permission.
    """
    if stage not in STAGES:
        raise ValidationError(_("Unknown report stage."))
    now = now or timezone.now()
    at = at or now
    with transaction.atomic():
        report = CraReport.objects.select_for_update().get(pk=report.pk)
        if report.submitted_at(stage) is not None:
            raise ValidationError(_("The %(stage)s is already marked submitted.") % {"stage": CraStage(stage).label.lower()})
        before = CRA_STAGE_BEFORE.get(stage)
        if before and report.submitted_at(before) is None:
            raise ValidationError(_("Mark the %(stage)s submitted first.") % {"stage": CraStage(before).label.lower()})
        if (stage == CraStage.FINAL_REPORT and report.kind == CraReportKind.VULNERABILITY
                and report.corrective_measure_at is None):
            raise ValidationError(_("Record when a corrective or mitigating measure became available first."))
        _check_marked_at(report, stage, at, now)
        setattr(report, f"{stage}_submitted_at", at)
        report.updated_by = user
        report.save()
    return report


def check_times(report, now=None):
    """The record's own times are consistent: awareness not in the future and never after a recorded submission."""
    now = now or timezone.now()
    errors = {}
    if report.aware_at and report.aware_at > now:
        errors["aware_at"] = _("The time of awareness cannot be in the future.")
    elif report.aware_at:
        submitted = [report.submitted_at(stage) for stage in STAGES if report.submitted_at(stage)]
        if submitted and min(submitted) < report.aware_at:
            errors["aware_at"] = _("The time of awareness cannot be after a recorded submission.")
    if report.corrective_measure_at and report.corrective_measure_at > now:
        errors["corrective_measure_at"] = _("The measure cannot be available in the future.")
    if report.kind == CraReportKind.INCIDENT and report.corrective_measure_at:
        errors["corrective_measure_at"] = _("Only vulnerability reports record a corrective measure.")
    if report.final_report_submitted_at and report.kind == CraReportKind.VULNERABILITY and not report.corrective_measure_at:
        errors["corrective_measure_at"] = _("The final report was marked submitted: the measure time is required.")
    if errors:
        raise ValidationError(errors)


def save_report(report, values, user, *, findings=None, visible=None):
    """
    Create or update ``report`` from validated form ``values``. ``findings`` replaces the links ``user`` can see; links
    to findings ``user`` cannot see (``visible``, the ids they can) are kept untouched. The caller checks edit.
    """
    with transaction.atomic():
        for name, value in values.items():
            setattr(report, name, value)
        if report.pk is None:
            report.created_by = user
            report.owner = report.owner or user
        report.updated_by = user
        check_times(report)
        report.full_clean(exclude=["findings"])
        report.save()
        if findings is not None:
            kept = set(report.findings.exclude(id__in=visible or []).values_list("id", flat=True))
            report.findings.set(kept | {finding.id for finding in findings})
    return report


def start_report(user, finding, now=None):
    """
    Open a vulnerability report from a suggested finding, linked to it, with ``user`` as owner and now as the time of
    awareness (editable afterwards). Only on the person's request; a suggestion never starts one by itself.
    """
    now = now or timezone.now()
    product = finding.test.engagement.product
    if finding.pro_cra_reports.exists():
        raise ValidationError(_("This finding is already linked to a report."))
    report = CraReport(product=product, kind=CraReportKind.VULNERABILITY, title=finding.title[:CRA_TITLE_LENGTH],
                       aware_at=now, owner=user)
    return save_report(report, {}, user, findings=[finding], visible=[finding.id])


def dismiss_suggestion(user, finding):
    CraSuggestionDismissal.objects.get_or_create(finding=finding, defaults={"dismissed_by": user})


# Alerts --------------------------------------------------------------------------------------------------------------

def _alert_candidates(now):
    """Reports with a stage due within 12 hours or overdue, not submitted and not alerted yet, as (report, stage)."""
    soon = now + DUE_SOON
    open_reports = (CraReport.objects.filter(product__in=live(Product.objects.all()).values("id"))
                    .select_related("product").order_by("id"))
    # Coarse SQL bounds (a day of slack for calendar periods); the exact deadline is checked below.
    early = open_reports.filter(early_warning_submitted_at__isnull=True,
                                aware_at__lte=soon - timedelta(hours=CRA_EARLY_WARNING_HOURS))
    notification = open_reports.filter(notification_submitted_at__isnull=True,
                                       aware_at__lte=soon - timedelta(hours=CRA_NOTIFICATION_HOURS))
    final = open_reports.filter(final_report_submitted_at__isnull=True).filter(
        Q(kind=CraReportKind.VULNERABILITY,
                  corrective_measure_at__lte=soon - timedelta(days=CRA_VULNERABILITY_FINAL_DAYS - 1))
        | Q(kind=CraReportKind.INCIDENT, notification_submitted_at__lte=soon - timedelta(days=27)))
    found = []
    for stage, rows in ((CraStage.EARLY_WARNING, early), (CraStage.NOTIFICATION, notification),
                        (CraStage.FINAL_REPORT, final)):
        for report in rows.exclude(alerts__stage=stage)[:MAX_CRA_ALERTS_PER_RUN]:
            due = deadlines(report)[stage]
            if due is not None and due <= soon:
                found.append((due, report, stage))
    found.sort(key=lambda item: (item[0], item[1].id))
    return found[:MAX_CRA_ALERTS_PER_RUN]


def send_deadline_alerts(now=None):
    """
    One alert per report and stage when its deadline is 12 hours away or has passed and it is not marked submitted
    (``CraDeadlineAlert`` makes it once). Nothing while regulatory profiles are off. Returns the counts.
    """
    from dojo.notifications.helper import create_notification  # noqa: PLC0415 -- heavy import, only here

    now = now or timezone.now()
    counts = {"sent": 0, "failed": 0}
    if not queries.profiles_enabled():
        return counts
    for due, report, stage in _alert_candidates(now):
        alert, created = CraDeadlineAlert.objects.get_or_create(report=report, stage=stage,
                                                                defaults={"alerted_at": now})
        if not created:
            continue
        values = {"stage": CraStage(stage).label, "title": report.title, "asset": report.product.name,
                  "due": f"{due.astimezone(UTC):%Y-%m-%d %H:%M}"}
        if due < now:
            title = _("CRA %(stage)s overdue: %(title)s") % values
            description = _("The %(stage)s for “%(title)s” on %(asset)s was due by %(due)s (UTC) and is not marked "
                            "submitted in DefectDojo.") % values
        else:
            title = _("CRA %(stage)s due soon: %(title)s") % values
            description = _("The %(stage)s for “%(title)s” on %(asset)s is due by %(due)s (UTC).") % values
        description += " " + _("DefectDojo does not submit reports; record the submission on the report once it is "
                               "made.")
        try:
            create_notification(event="other", title=title, description=description,
                                url=reverse("pro_cra_report", args=[report.id]), product=report.product)
        except Exception:
            logger.exception("CRA deadline alert for report %s, stage %s could not be sent", report.id, stage)
            alert.delete()  # released, so the next run retries it
            counts["failed"] += 1
            continue
        counts["sent"] += 1
    return counts
