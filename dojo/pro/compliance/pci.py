"""
PCI DSS records and evidence (PRO-FEATURE-MAP 6.4): Targeted Risk Analyses (Requirement 12.3.1), the quarterly scan
evidence of an in-scope asset (Requirements 11.3.1, 11.3.2 and 6.3.3) and its workbook.

Everything here follows the PCI DSS switch (``queries.pci_enabled``): while it is off the pages are a 404. The evidence
is read for one asset the viewer may see, from the OSS rows the viewer may see: imports (``Test_Import``) of live Tests,
findings from ``get_authorized_findings(Finding_View)``, and the ASV scans people recorded. Each read is a fixed number
of queries, whatever the number of findings, tests or imports. Nothing here assesses compliance: a status says what
the recorded evidence shows for one check and one quarter.

Dates: quarters are whole calendar days in ``settings.TIME_ZONE``, from midnight to midnight; month periods (the
12-month review, the one-month critical window) are calendar months, and a month without that day ends on its last day.
"""
import io
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from crum import impersonate
from dateutil.relativedelta import relativedelta
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Count, DateField, Exists, F, Func, OuterRef, Q
from django.db.models.functions import TruncDate
from django.utils import timezone
from django.utils.text import slugify
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Test_Import
from dojo.pro.archived import live
from dojo.pro.compliance import queries, regulatory
from dojo.pro.compliance.constants import (
    EVIDENCE_STATUS_TAG,
    MAX_PCI_PAGE_ROWS,
    MAX_PCI_ROWS,
    PCI_CRITICAL_PATCH_MONTHS,
    PCI_HIGH_SEVERITIES,
    PCI_QUARTER_MONTHS,
    PCI_TRA_REVIEW_MONTHS,
    PCI_YEARS_OFFERED,
    TRA_STATUS_TAG,
    EvidenceStatus,
    TraStatus,
)
from dojo.pro.compliance.models import PciAsvScan, TargetedRiskAnalysis
from dojo.test.queries import get_authorized_tests

TRA_CONTENT_FIELDS = ("requirement", "title", "assets_and_threats", "likelihood_and_impact", "decision")
TRA_FIELDS = (*TRA_CONTENT_FIELDS, "owner", "retired")
ASV_FIELDS = ("completed_on", "vendor", "passing", "reference", "notes")
# Findings that count: not false positives, out of scope or duplicates. A risk acceptance does not resolve one.
COUNTED = ~Q(false_p=True) & ~Q(out_of_scope=True) & ~Q(duplicate=True)


def local_tz():
    return ZoneInfo(settings.TIME_ZONE)


def local_today(now=None, tz=None):
    return (now or timezone.now()).astimezone(tz or local_tz()).date()


def _midnight(day, tz):
    return datetime.combine(day, time.min, tzinfo=tz)


# ---------------------------------------------------------------------------
# Targeted Risk Analyses
# ---------------------------------------------------------------------------

def can_manage(user) -> bool:
    """Analyses are instance-wide: superusers and holders of the global Product_Edit permission write and approve."""
    return queries.can_manage(user)


def review_due(tra, tz=None):
    """The day the analysis must be reviewed by: 12 calendar months after the approval day (None while a draft)."""
    if tra.approved_at is None:
        return None
    return tra.approved_at.astimezone(tz or local_tz()).date() + relativedelta(months=PCI_TRA_REVIEW_MONTHS)


def tra_status(tra, now=None, tz=None):
    """Retired, Draft (never approved, or edited since), Review Overdue (after the due day) or Approved."""
    if tra.retired:
        return TraStatus.RETIRED
    due = review_due(tra, tz)
    if due is None:
        return TraStatus.DRAFT
    if local_today(now, tz) > due:
        return TraStatus.REVIEW_OVERDUE
    return TraStatus.APPROVED


def tra_row(tra, now=None):
    status = tra_status(tra, now)
    return {"tra": tra, "status": status, "status_label": TraStatus(status).label, "tag": TRA_STATUS_TAG[status],
            "review_due": review_due(tra)}


def save_tra(tra, values, user):
    """
    Create or update an analysis from validated ``values`` (TRA_FIELDS). Changing what the analysis says after it was
    approved makes it a draft again: it needs a new approval (12.3.1, updated analyses when needed).
    """
    with transaction.atomic():
        if tra.pk:
            tra = TargetedRiskAnalysis.objects.select_for_update().get(pk=tra.pk)
        changed = any(name in values and getattr(tra, name) != values[name] for name in TRA_CONTENT_FIELDS)
        for name in TRA_FIELDS:
            if name in values:
                setattr(tra, name, values[name])
        if tra.pk and changed:
            tra.approved_at, tra.approved_by = None, None
        if not tra.pk:
            tra.created_by = user
        tra.updated_by = user
        tra.full_clean()
        tra.save()
    return tra


def approve_tra(tra, user, now=None):
    """Approve the analysis, or record its periodic review: the 12-month clock restarts. Refused when retired."""
    with transaction.atomic():
        tra = TargetedRiskAnalysis.objects.select_for_update().get(pk=tra.pk)
        if tra.retired:
            raise ValidationError(_("A retired analysis cannot be approved."))
        tra.approved_at, tra.approved_by, tra.updated_by = now or timezone.now(), user, user
        tra.save()
    return tra


# ---------------------------------------------------------------------------
# Assessment years and quarters
# ---------------------------------------------------------------------------

def year_start(anchor, year):
    """The first day of assessment year ``year``: the anchor's month and day in that year (clamped to the month)."""
    return date(year, anchor.month, 1) + relativedelta(day=anchor.day)


def effective_anchor(profile, today):
    """The first day of the assessment year containing ``today`` (January 1 when the profile has no anchor)."""
    anchor = profile.pci_assessment_anchor or date(today.year, 1, 1)
    return year_start(anchor, current_year(anchor, today))


def current_year(anchor, today):
    """The assessment year (named by the calendar year it starts in) that contains ``today``."""
    year = today.year
    return year if year_start(anchor, year) <= today else year - 1


def years_offered(anchor, today):
    current = current_year(anchor, today)
    return [current - offset for offset in range(PCI_YEARS_OFFERED)]


@dataclass
class Quarter:
    index: int
    start: date
    end: date  # inclusive
    start_at: datetime  # local midnight at the start
    end_at: datetime  # local midnight after the last day (exclusive)
    state: str  # past, current or future
    days_remaining: int = 0

    @property
    def label(self):
        return f"Q{self.index}"


def quarters(anchor, year, now=None, tz=None):
    """The four quarters of assessment year ``year``: each three calendar months from the anchor's day."""
    tz = tz or local_tz()
    now = now or timezone.now()
    first = date(year, anchor.month, 1)
    starts = [first + relativedelta(months=PCI_QUARTER_MONTHS * i, day=anchor.day) for i in range(5)]
    result = []
    for index in range(4):
        start, after = starts[index], starts[index + 1]
        start_at, end_at = _midnight(start, tz), _midnight(after, tz)
        if now >= end_at:
            state = "past"
        elif now < start_at:
            state = "future"
        else:
            state = "current"
        remaining = (after - local_today(now, tz)).days if state == "current" else 0
        result.append(Quarter(index + 1, start, after - timedelta(days=1), start_at, end_at, state, remaining))
    return result


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

def in_scope_products(user):
    """The live assets ``user`` may view whose profile puts them in PCI DSS scope."""
    return queries.viewable_products(user).filter(id__in=regulatory.pci_scope_product_ids())


def visible_findings(user, product):
    return get_authorized_findings(Permissions.Finding_View, user).filter(test__engagement__product=product)


def visible_imports(user, product):
    """Imports and reimports into the live Tests of ``product`` that ``user`` may view."""
    with impersonate(user):
        tests = live(get_authorized_tests(Permissions.Test_View)).filter(engagement__product=product)
    return Test_Import.objects.filter(test__in=tests.order_by().values("id"))


class AddMonths(Func):

    """``date + n months`` in PostgreSQL (a month without that day ends on its last day, as relativedelta does)."""

    output_field = DateField()

    def __init__(self, expression, months, **extra):
        super().__init__(expression, template=f"(%(expressions)s + interval '{int(months)} month')::date", **extra)


@dataclass
class Check:
    key: str
    label: str
    requirement: str
    cells: list = field(default_factory=list)


def _cell(status, summary):
    return {"status": status, "label": EvidenceStatus(status).label, "tag": EVIDENCE_STATUS_TAG[status],
            "summary": summary}


def _not_yet():
    return _cell(EvidenceStatus.NOT_YET, _("This quarter has not started."))


def _open_at(cutoff, tz):
    """Counted Critical/High findings found by ``cutoff``'s day and not mitigated before ``cutoff``."""
    return (COUNTED & Q(severity__in=PCI_HIGH_SEVERITIES, date__lte=(cutoff - timedelta(microseconds=1)).astimezone(tz).date())
            & (Q(mitigated__isnull=True) | Q(mitigated__gte=cutoff)))


def _resolved_in(start_at, cutoff):
    return COUNTED & Q(severity__in=PCI_HIGH_SEVERITIES, mitigated__gte=start_at, mitigated__lt=cutoff)


def _critical_found_in(quarter):
    return COUNTED & Q(severity="Critical", date__gte=quarter.start, date__lte=quarter.end)


def _with_rescan_flag(findings, imports, tz):
    """Annotates ``rescanned``: an import into the asset on or after the day the finding was mitigated."""
    later = (imports.annotate(day=TruncDate("created", tzinfo=tz))
             .filter(day__gte=OuterRef("mitigated_day")).order_by().values("id"))
    return findings.annotate(mitigated_day=TruncDate("mitigated", tzinfo=tz), rescanned=Exists(later))


def _with_patch_clock(findings, tz):
    """Annotates ``due`` (found + one month) and ``fixed_day`` (the local day it was mitigated)."""
    return findings.annotate(due=AddMonths(F("date"), PCI_CRITICAL_PATCH_MONTHS),
                             fixed_day=TruncDate("mitigated", tzinfo=tz))


def _counts(user, product, quarter_list, now, tz):
    """Every quarter's numbers in four aggregate queries (imports, findings, ASV scans), whatever the row counts."""
    imports = visible_imports(user, product)
    findings = visible_findings(user, product)
    today = local_today(now, tz)
    aggregates = {}
    for q in quarter_list:
        if q.state == "future":
            continue
        cutoff = min(q.end_at, now)
        n = q.index
        aggregates[f"open_{n}"] = Count("id", filter=_open_at(cutoff, tz))
        aggregates[f"resolved_{n}"] = Count("id", filter=_resolved_in(q.start_at, cutoff))
        aggregates[f"unconfirmed_{n}"] = Count("id", filter=_resolved_in(q.start_at, cutoff) & Q(rescanned=False))
        found = _critical_found_in(q)
        aggregates[f"crit_{n}"] = Count("id", filter=found)
        aggregates[f"crit_late_{n}"] = Count("id", filter=found & (Q(fixed_day__gt=F("due"))
                                                                    | Q(mitigated__isnull=True, due__lt=today)))
        aggregates[f"crit_pending_{n}"] = Count("id", filter=found & Q(mitigated__isnull=True, due__gte=today))
    finding_counts = {}
    if aggregates:
        annotated = _with_patch_clock(_with_rescan_flag(findings, imports, tz), tz)
        finding_counts = annotated.order_by().aggregate(**aggregates)
    import_counts = imports.order_by().aggregate(**{
        f"imports_{q.index}": Count("id", filter=Q(created__gte=q.start_at, created__lt=q.end_at))
        for q in quarter_list}) if quarter_list else {}
    asv = PciAsvScan.objects.filter(product=product).order_by().aggregate(**{
        key: Count("id", filter=Q(completed_on__gte=q.start, completed_on__lte=q.end, **extra))
        for q in quarter_list for key, extra in ((f"asv_{q.index}", {}), (f"asv_pass_{q.index}", {"passing": True}))})
    return {**finding_counts, **import_counts, **asv}


def _internal_cell(q, n):
    if n:
        return _cell(EvidenceStatus.SATISFIED, _("%(count)s import(s) of scan results in the quarter.") % {"count": n})
    if q.state == "current":
        return _cell(EvidenceStatus.IN_PROGRESS, _("No scan imported yet; %(days)s day(s) left.") % {"days": q.days_remaining})
    return _cell(EvidenceStatus.NOT_SATISFIED, _("No scan imported in the quarter."))


def _open_cell(q, n):
    if not n:
        return _cell(EvidenceStatus.SATISFIED, _("No high or critical finding open at the end of the quarter.")
                     if q.state == "past" else _("No high or critical finding open now."))
    if q.state == "current":
        return _cell(EvidenceStatus.ATTENTION, _("%(count)s high or critical finding(s) open now: resolve them and "
                                                 "rescan before the quarter ends.") % {"count": n})
    return _cell(EvidenceStatus.NOT_SATISFIED, _("%(count)s high or critical finding(s) were still open at the end of "
                                                 "the quarter: a rescan after fixing them is needed.") % {"count": n})


def _rescan_cell(resolved, unconfirmed):
    if not resolved:
        return _cell(EvidenceStatus.NOT_APPLICABLE, _("No high or critical finding was resolved in the quarter."))
    if unconfirmed:
        return _cell(EvidenceStatus.ATTENTION, _("%(count)s of %(total)s resolved high or critical finding(s) have no "
                                                 "scan imported on or after the day they were resolved.")
                     % {"count": unconfirmed, "total": resolved})
    return _cell(EvidenceStatus.SATISFIED, _("Every one of the %(total)s resolved high or critical finding(s) was "
                                             "followed by a scan import.") % {"total": resolved})


def _asv_cell(q, total, passing):
    if passing:
        return _cell(EvidenceStatus.SATISFIED, _("%(count)s passing ASV scan(s) recorded.") % {"count": passing})
    if total:
        status = EvidenceStatus.ATTENTION if q.state == "current" else EvidenceStatus.NOT_SATISFIED
        return _cell(status, _("%(count)s ASV scan(s) recorded, none recorded as passing.") % {"count": total})
    if q.state == "current":
        return _cell(EvidenceStatus.IN_PROGRESS, _("No ASV scan recorded yet; %(days)s day(s) left.")
                     % {"days": q.days_remaining})
    return _cell(EvidenceStatus.NOT_SATISFIED, _("No ASV scan recorded in the quarter."))


def _critical_cell(total, late, pending):
    if not total:
        return _cell(EvidenceStatus.NOT_APPLICABLE, _("No critical finding was found in the quarter."))
    if late:
        return _cell(EvidenceStatus.NOT_SATISFIED, _("%(late)s of %(total)s critical finding(s) were not resolved within "
                                                     "one month of being found.") % {"late": late, "total": total})
    if pending:
        return _cell(EvidenceStatus.IN_PROGRESS, _("%(pending)s of %(total)s critical finding(s) are open and still "
                                                   "within their month.") % {"pending": pending, "total": total})
    return _cell(EvidenceStatus.SATISFIED, _("All %(total)s critical finding(s) were resolved within one month.")
                 % {"total": total})


CHECKS = (
    ("internal_scan", _("Internal scan imported"), "11.3.1"),
    ("high_critical_open", _("High and critical resolved by quarter end"), "11.3.1"),
    ("rescan_after_fix", _("Scan after each fix"), "11.3.1"),
    ("asv_scan", _("Passing ASV scan recorded"), "11.3.2"),
    ("critical_one_month", _("Critical resolved within one month"), "6.3.3"),
)


def quarterly_evidence(user, product, year, now=None, tz=None):
    """
    The evidence table of ``product`` for assessment ``year``: its anchor, quarters and one Check per row with a cell
    per quarter. The caller has checked that ``user`` may view the asset and that it is in scope.
    """
    tz = tz or local_tz()
    now = now or timezone.now()
    profile = regulatory.profile_of(product)
    today = local_today(now, tz)
    anchor = profile.pci_assessment_anchor or date(today.year, 1, 1)
    quarter_list = quarters(anchor, year, now, tz)
    counts = _counts(user, product, quarter_list, now, tz)
    checks = [Check(key, str(label), requirement) for key, label, requirement in CHECKS]
    by_key = {check.key: check for check in checks}
    for q in quarter_list:
        n = q.index
        if q.state == "future":
            for check in checks:
                check.cells.append(_not_yet())
            continue
        by_key["internal_scan"].cells.append(_internal_cell(q, counts[f"imports_{n}"]))
        by_key["high_critical_open"].cells.append(_open_cell(q, counts[f"open_{n}"]))
        by_key["rescan_after_fix"].cells.append(_rescan_cell(counts[f"resolved_{n}"], counts[f"unconfirmed_{n}"]))
        by_key["asv_scan"].cells.append(_asv_cell(q, counts[f"asv_{n}"], counts[f"asv_pass_{n}"]))
        by_key["critical_one_month"].cells.append(
            _critical_cell(counts[f"crit_{n}"], counts[f"crit_late_{n}"], counts[f"crit_pending_{n}"]))
    return {"year": year, "anchor": year_start(anchor, year), "quarters": quarter_list, "checks": checks,
            "profile": profile}


def critical_clock(user, product, now=None, tz=None, limit=MAX_PCI_PAGE_ROWS):
    """
    The asset's open critical findings the user may see, oldest due first, each with its 6.3.3 due day (found + one
    month) and the days left (negative when overdue). Returns (rows, total).
    """
    tz = tz or local_tz()
    today = local_today(now, tz)
    findings = (visible_findings(user, product).filter(COUNTED, severity="Critical", mitigated__isnull=True)
                .annotate(due=AddMonths(F("date"), PCI_CRITICAL_PATCH_MONTHS)))
    total = findings.count()
    rows = [{"finding": finding, "due": finding.due, "days_left": (finding.due - today).days,
             "days_overdue": (today - finding.due).days}
            for finding in findings.order_by("due", "id").only("id", "title", "date", "severity")[:limit]]
    return rows, total


# ---------------------------------------------------------------------------
# ASV scans
# ---------------------------------------------------------------------------

def asv_scans(product):
    return PciAsvScan.objects.filter(product=product).select_related("created_by").order_by("-completed_on", "-id")


def save_asv_scan(scan, values, user):
    """Create or update an ASV scan record from validated ``values`` (ASV_FIELDS). The caller checks asset edit."""
    with transaction.atomic():
        for name in ASV_FIELDS:
            if name in values:
                setattr(scan, name, values[name])
        if not scan.pk:
            scan.created_by = user
        scan.updated_by = user
        scan.full_clean()
        scan.save()
    return scan


# ---------------------------------------------------------------------------
# Workbook
# ---------------------------------------------------------------------------

def _iso(value):
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if value else ""


def workbook_filename(product, year):
    return f"pci-scan-evidence-{slugify(product.name)[:60] or product.id}-{year}.xlsx"


def workbook_sheets(user, product, year, now=None, tz=None):
    """
    The workbook as {sheet title: rows}: Summary, Quarterly, Internal Scans, Open High and Critical, ASV Scans and
    Critical Clock. Every finding and import comes from the requester's own authorized querysets; each list holds at
    most MAX_PCI_ROWS rows and says so when it is cut.
    """
    tz = tz or local_tz()
    now = now or timezone.now()
    evidence = quarterly_evidence(user, product, year, now, tz)
    profile, quarter_list = evidence["profile"], evidence["quarters"]
    window_start, window_end = quarter_list[0].start_at, quarter_list[-1].end_at
    confirmed = profile.pci_scope_confirmed_at
    summary = [
        (_("PCI DSS Scan Evidence Workbook"),),
        (_("Asset"), product.name),
        (_("Asset ID"), product.id),
        (_("PCI DSS Scope"), profile.get_pci_scope_display()),
        (_("Component Kind"), profile.get_pci_component_kind_display()),
        (_("Public-Facing Web Application"), _("Yes") if profile.effective_public_facing_web_app else _("No")),
        (_("Scope Confirmed At (UTC)"), _iso(confirmed) if confirmed else _("Not confirmed")),
        (_("Assessment Year"), year),
        (_("Year Starts"), evidence["anchor"].isoformat()),
        (_("Time Zone"), str(tz)),
        (_("Generated At (UTC)"), _iso(now)),
        (_("Requested By"), user.get_full_name() or user.username, user.username),
        (_("What This Is"), _("Evidence recorded in DefectDojo for an assessor: imports of scan results, findings and "
                              "the ASV scans people recorded, per quarter. It is not a PCI DSS assessment, a Report on "
                              "Compliance or an ASV attestation.")),
        (_("Limits"), _("Imports cannot be told apart as internal or external scans, so every import counts as an "
                        "internal scan. High and critical are DefectDojo severities, standing in for your own risk "
                        "ranking. The one-month window for critical findings starts when DefectDojo first found the "
                        "finding, not when the vendor released the patch. Only rows you can see are included.")),
    ]
    quarterly = [(_("Check"), _("Requirement"), *(
        f"{q.label} ({q.start.isoformat()} to {q.end.isoformat()})" for q in quarter_list))]
    quarterly.extend((check.label, check.requirement, *(f"{cell['label']}: {cell['summary']}" for cell in check.cells))
                     for check in evidence["checks"])
    imports = (visible_imports(user, product).filter(created__gte=window_start, created__lt=window_end)
               .select_related("test__test_type", "test__engagement").order_by("created", "id"))
    scans = [(_("Imported At (UTC)"), _("Import Type"), _("Test ID"), _("Test"), _("Test Type"), _("Engagement"))]
    scans += [(_iso(row.created), row.type, row.test_id, str(row.test), row.test.test_type.name,
               row.test.engagement.name) for row in imports[:MAX_PCI_ROWS]]
    findings = visible_findings(user, product).select_related("test")
    open_rows = [(_("Quarter"), _("Finding ID"), _("Title"), _("Severity"), _("Found"), _("Mitigated At (UTC)"))]
    for q in quarter_list:
        if q.state == "future":
            continue
        open_rows.extend((q.label, finding.id, finding.title, finding.severity, finding.date.isoformat(),
                          _iso(finding.mitigated))
                         for finding in findings.filter(_open_at(min(q.end_at, now), tz)).order_by("date", "id")[
                             :MAX_PCI_ROWS])
    asv = [(_("Completed On"), _("Approved Scanning Vendor"), _("Passing"), _("Report Reference"), _("Notes"),
            _("Recorded By"))]
    asv += [(scan.completed_on.isoformat(), scan.vendor, _("Yes") if scan.passing else _("No"), scan.reference,
             scan.notes, scan.created_by.username if scan.created_by else "")
            for scan in asv_scans(product).filter(completed_on__gte=quarter_list[0].start,
                                                  completed_on__lte=quarter_list[-1].end)[:MAX_PCI_ROWS]]
    clock_rows, clock_total = critical_clock(user, product, now, tz, limit=MAX_PCI_ROWS)
    clock = [(_("Finding ID"), _("Title"), _("Found"), _("Due (One Month)"), _("Days Left"))]
    clock += [(row["finding"].id, row["finding"].title, row["finding"].date.isoformat(), row["due"].isoformat(),
               row["days_left"]) for row in clock_rows]
    if clock_total > len(clock_rows):
        clock.append((_("Only the first %(shown)s of %(total)s rows are listed.") % {"shown": len(clock_rows),
                                                                                      "total": clock_total},))
    return {"Summary": summary, "Quarterly": quarterly, "Internal Scans": scans, "Open High and Critical": open_rows,
            "ASV Scans": asv, "Critical Clock": clock}


def build_workbook(user, product, year, now=None) -> bytes:
    """The evidence workbook (xlsx), every text cell stored as text. Built on demand; writes nothing."""
    from openpyxl import Workbook  # noqa: PLC0415 -- heavy import, only here
    from openpyxl.styles import Font  # noqa: PLC0415

    from dojo.utils_spreadsheet import store_cells_as_text  # noqa: PLC0415

    workbook = Workbook()
    workbook.remove(workbook.active)
    for title, rows in workbook_sheets(user, product, year, now).items():
        sheet = workbook.create_sheet(title)
        for row in rows:
            sheet.append([value if isinstance(value, int | float) else str(value) for value in row])
        for cell in sheet[1]:
            cell.font = Font(bold=True)
    store_cells_as_text(workbook)
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def profile_facts(profile, today):
    """What the evidence page header shows about the asset's scope."""
    return {"profile": profile, "anchor": effective_anchor(profile, today),
            "confirmation_due": regulatory.scope_confirmation_due(profile)}
