"""
Federal Compliance (PRO-FEATURE-MAP 6.8 part A): FedRAMP POA&M items of each tracked asset, item details, the monthly
ConMon workbook as dated snapshots, and an OSCAL POA&M export.

The feature is in effect while a superuser has turned it on (``federal_enabled``); it does not read the Regulatory
Profile. One asset is one system boundary: its FedRAMP profile (``FedrampProfile``) holds the provider's names and the
POA&M ID prefix, and Track POA&M lists it.

POA&M items are computed on read, one per finding, from the viewer's live findings of the asset
(``get_authorized_findings``), never from findings the viewer cannot see. A finding is an item when it is not a
duplicate and its severity maps to a FedRAMP risk rating (``FEDRAMP_RISK_BY_SEVERITY``): Closed when mitigated and
not a false positive; Open when not closed and active, a false positive or risk accepted. The Scheduled Completion
Date is the template's: the finding date plus ``FEDRAMP_REMEDIATION_DAYS`` of its rating, and an open item is overdue
from the day after it. Controls is RA-5 for a finding from an imported scan report (``SCAN_CONTROLS``, part B).
Deviation requests are read from OSS records and stay Pending, because DefectDojo records the provider's decision, not
the agency's approval. Every read is a fixed number of queries and at most ``MAX_POAM_ITEMS`` items per list.

Nothing here decides FedRAMP authorization, an ATO, compliance or readiness: it prepares POA&M and ConMon material
from DefectDojo's records for the provider's own submission.
"""
import hashlib
import io
import ipaddress
import json
import uuid
from datetime import UTC, date, datetime, timedelta
from functools import reduce
from operator import or_

from django.db import transaction
from django.db.models import Count, Q, Subquery
from django.db.models.expressions import OuterRef
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.location.feature import locations_enabled
from dojo.pro.archived import live
from dojo.pro.compliance import queries
from dojo.pro.compliance.constants import (
    EXCEL_CELL_LIMIT,
    FEDRAMP_REMEDIATION_DAYS,
    FEDRAMP_RISK_BY_SEVERITY,
    MAX_FEDRAMP_INVENTORY_ROWS,
    MAX_FEDRAMP_SEARCH_RESULTS,
    MAX_POAM_ASSET_IDS,
    MAX_POAM_ITEMS,
    MAX_POAM_SNAPSHOTS_LISTED,
    ScanItemPolicy,
)
from dojo.pro.compliance.models import ComplianceSettings, FedrampProfile, PoamItemDetail, PoamSnapshot

NOTICE = gettext_lazy("DefectDojo prepares this POA&M and ConMon material from its own records for the cloud service "
                      "provider's submission. It does not decide FedRAMP authorization, an ATO or compliance. "
                      "Deviation requests read Pending because DefectDojo does not record the agency's approval.")
TEMPLATE_VERSION = "FedRAMP POA&M Template 3.0 (2025-11-17)"
INVENTORY_TEMPLATE_VERSION = "FedRAMP Integrated Inventory Workbook Template 3.1 (2024-12-06)"
OSCAL_VERSION = "1.1.3"
OSCAL_NS = "https://www.defectdojo.org/ns/oscal"
IMPORT_SSP_PLACEHOLDER = "#system-security-plan"
FEDRAMP_SYSTEM_ID_TYPE = "https://fedramp.gov"
UUID_NAMESPACE = uuid.UUID("4f0c2a8e-1b7d-5c3e-9a61-7e2d4b9f0c15")  # fixed: same records, same UUIDs

OPEN = "open"
OVERDUE = "overdue"
CLOSED = "closed"
STATUSES = (OPEN, OVERDUE, CLOSED)
PENDING = "Pending"
YES = "Yes"
NO = "No"
POAM_SEVERITIES = tuple(FEDRAMP_RISK_BY_SEVERITY)

# The template's columns: the Open tab's B-AB, and the Closed and Configuration Findings tabs' A-AA.
OPEN_COLUMNS = (
    "POAM ID", "Controls", "Weakness Name", "Weakness Description", "Weakness Detector Source",
    "Weakness Source Identifier", "Asset Identifier", "Point of Contact", "Resources Required", "Remediation Plan",
    "Original Detection Date", "Scheduled Completion Date", "Status Date", "Vendor Dependency",
    "Last Vendor Check-in Date", "Vendor Dependent Product Name", "Original Risk Rating", "Adjusted Risk Rating",
    "Risk Adjustment", "False Positive", "Operational Requirement", "Deviation Rationale", "Supporting Documents",
    "Comments", "Binding Operational Directive 22-01 tracking", "Binding Operational Directive 22-01 Due Date", "CVE",
)
CLOSED_COLUMNS = tuple("Overall Remediation Plan" if name == "Remediation Plan" else name for name in OPEN_COLUMNS)
# Columns DefectDojo has no data for: left blank in every row.
BLANK_COLUMNS = ("Adjusted Risk Rating", "Supporting Documents", "Binding Operational Directive 22-01 Due Date")
# The Controls of an item whose finding came from an imported scan report (its test has a scan type): the template's
# example names RA-5 and the ConMon Playbook places the scanning requirements in it. A finding entered by hand gets
# none, because DefectDojo cannot tell which control it concerns (part B, platform-settings.md).
SCAN_CONTROLS = ("RA-5",)
INVENTORY_COLUMNS = (
    "UNIQUE ASSET IDENTIFIER", "IPv4 or IPv6 Address", "Virtual", "Public", "DNS Name or URL", "NetBIOS Name",
    "MAC Address", "Authenticated Scan", "Baseline Configuration Name", "OS Name and Version", "Location",
    "Asset Type", "Hardware Make/Model", "In Latest Scan", "Software/ Database Vendor",
    "Software/ Database Name & Version", "Patch Level", "Diagram Label", "Comments", "Serial #/Asset Tag#",
    "VLAN/Network ID", "System Administrator/ Owner", "Application Administrator/ Owner", "Function", "End-of-Life",
)

CLOSED_Q = Q(is_mitigated=True, false_p=False)
OPEN_Q = ~CLOSED_Q & (Q(active=True) | Q(false_p=True) | Q(risk_accepted=True))


class EmptyPoamError(Exception):

    """OSCAL needs at least one poam-item."""


def federal_enabled(settings=None) -> bool:
    return (settings or ComplianceSettings.load()).federal_compliance_enabled


# Rules -----------------------------------------------------------------------------------------------------------------

def fedramp_risk(severity):
    """The FedRAMP risk rating of a DefectDojo severity, or None (Info is not a POA&M item)."""
    return FEDRAMP_RISK_BY_SEVERITY.get(severity)


def scheduled_completion(detected: date, risk) -> date:
    """The template's Scheduled Completion Date: the Original Detection Date plus the rating's calendar days."""
    return detected + timedelta(days=FEDRAMP_REMEDIATION_DAYS[risk])


def is_overdue(status, scheduled: date, today: date) -> bool:
    """An open item is overdue from the day after its Scheduled Completion Date; a closed one never is."""
    return status == OPEN and today > scheduled


def overdue_q(today, prefix=""):
    """``is_overdue`` as a query: open, and the finding date is before today minus the rating's days."""
    by_risk = [Q(**{f"{prefix}severity__in": [s for s, r in FEDRAMP_RISK_BY_SEVERITY.items() if r == risk],
                    f"{prefix}date__lt": today - timedelta(days=days)})
               for risk, days in FEDRAMP_REMEDIATION_DAYS.items()]
    return OPEN_Q & reduce(or_, by_risk)


def poam_id(profile, finding_id):
    return f"{profile.poam_prefix}-{finding_id}"


# Profiles and assets ---------------------------------------------------------------------------------------------------

def profile_of(product):
    """The asset's saved FedRAMP profile, or an unsaved one holding the defaults (a GET never creates one)."""
    return FedrampProfile.objects.filter(product=product).first() or FedrampProfile(product=product)


def tracked(profile) -> bool:
    return bool(profile.pk and profile.enabled)


def save_profile(product, values, user):
    """Create or update the asset's FedRAMP profile from validated form values. The caller checks edit."""
    with transaction.atomic():
        profile = (FedrampProfile.objects.select_for_update().filter(product=product).first()
                   or FedrampProfile(product=product))
        for name, value in values.items():
            setattr(profile, name, value)
        profile.updated_by = user
        profile.full_clean()
        profile.save()
    return profile


def tracked_ids():
    return FedrampProfile.objects.filter(enabled=True).order_by().values("product_id")


def asset_rows(user):
    """The viewable live tracked assets with their profile and latest snapshot time, by name (the page slices it)."""
    latest = (PoamSnapshot.objects.filter(product=OuterRef("pk")).order_by("-generated_at", "-id")
              .values("generated_at")[:1])
    return (queries.viewable_products(user).filter(id__in=tracked_ids())
            .select_related("pro_fedramp_profile", "prod_type").annotate(latest_snapshot=Subquery(latest))
            .order_by("name", "id"))


def untracked_matches(user, text):
    """Viewable live assets not yet tracked whose name contains ``text`` (at most MAX_FEDRAMP_SEARCH_RESULTS)."""
    text = (text or "").strip()
    if not text:
        return []
    return list(queries.viewable_products(user).exclude(id__in=tracked_ids()).filter(name__icontains=text)
                .select_related("prod_type").order_by("name", "id")[:MAX_FEDRAMP_SEARCH_RESULTS])


# Findings and items ----------------------------------------------------------------------------------------------------

def _visible(user):
    return live(get_authorized_findings(Permissions.Finding_View, user)).filter(duplicate=False,
                                                                                 severity__in=POAM_SEVERITIES)


def poam_findings(user, product):
    """The viewer's findings of ``product`` that can be POA&M items (open or closed), not yet split by status."""
    return _visible(user).filter(test__engagement__product=product).filter(OPEN_Q | CLOSED_Q)


def findings_for(user, product, status, today):
    """The findings behind one list: open (oldest first), overdue, or closed (latest closure first)."""
    findings = poam_findings(user, product).select_related("test__test_type", "pro_poam_detail")
    if status == CLOSED:
        return findings.filter(CLOSED_Q).order_by("-mitigated", "-id")
    if status == OVERDUE:
        return findings.filter(overdue_q(today)).order_by("date", "id")
    return findings.filter(OPEN_Q).order_by("date", "id")


def counts(user, product_ids, today, period=None):
    """{product id: {"open", "overdue", "closed"[, "completed"]}} for the viewer's findings; one query."""
    measures = {"open": Count("id", filter=OPEN_Q), "overdue": Count("id", filter=overdue_q(today)),
                "closed": Count("id", filter=CLOSED_Q)}
    if period is not None:
        start, end = period, _next_month(period)
        measures["completed"] = Count("id", filter=CLOSED_Q & Q(mitigated__date__gte=start, mitigated__date__lt=end))
    rows = (_visible(user).filter(test__engagement__product__in=product_ids).order_by()
            .values("test__engagement__product_id").annotate(**measures))
    return {row.pop("test__engagement__product_id"): row for row in rows}


def _next_month(day):
    return (day.replace(day=28) + timedelta(days=4)).replace(day=1)


def _endpoint_text(protocol, host, port, path):
    text = f"{protocol}://{host}" if protocol else host
    if port:
        text += f":{port}"
    if path:
        text += path if path.startswith("/") else f"/{path}"
    return text


def _asset_identifiers(finding_ids):
    """Finding id -> its locations (or endpoints without Locations), in a stable order; one query."""
    found = {}
    if not finding_ids:
        return found
    if locations_enabled():
        from dojo.location.models import LocationFindingReference  # noqa: PLC0415 -- app registry

        rows = (LocationFindingReference.objects.filter(finding_id__in=finding_ids).order_by()
                .values_list("finding_id", "location__location_value"))
    else:
        from dojo.models import Endpoint_Status  # noqa: PLC0415 -- app registry

        rows = ((finding_id, _endpoint_text(*parts)) for finding_id, *parts in
                Endpoint_Status.objects.filter(finding_id__in=finding_ids).order_by()
                .values_list("finding_id", "endpoint__protocol", "endpoint__host", "endpoint__port", "endpoint__path"))
    for finding_id, value in rows:
        if value:
            found.setdefault(finding_id, set()).add(value)
    return {finding_id: sorted(values) for finding_id, values in found.items()}


def _cves(finding_ids):
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415 -- app registry

    found = {}
    if finding_ids:
        rows = (FindingVulnerabilityReference.objects
                .filter(finding_id__in=finding_ids, vulnerability__vulnerability_id__istartswith="CVE-")
                .order_by("finding_id", "order").values_list("finding_id", "vulnerability__vulnerability_id"))
        for finding_id, cve in rows:
            found.setdefault(finding_id, [])
            if cve not in found[finding_id]:
                found[finding_id].append(cve)
    return found


def _acceptances(finding_ids):
    """Finding id -> [(name, decision details)] of the risk acceptances that hold it; one query."""
    from dojo.models import Risk_Acceptance  # noqa: PLC0415 -- app registry

    found = {}
    if finding_ids:
        rows = (Risk_Acceptance.accepted_findings.through.objects.filter(finding_id__in=finding_ids)
                .order_by("risk_acceptance__created", "risk_acceptance_id")
                .values_list("finding_id", "risk_acceptance__name", "risk_acceptance__decision_details"))
        for finding_id, name, details in rows:
            found.setdefault(finding_id, []).append((name, details or ""))
    return found


def _iso(value):
    return value.isoformat() if value else None


def _clip(text):
    return (text or "")[:EXCEL_CELL_LIMIT]


def items(findings, product, profile, today):
    """
    The POA&M items of ``findings`` (an evaluated list, loaded with ``findings_for``): plain values, as frozen into
    snapshots. Three queries, whatever the number of findings.
    """
    ids = [finding.id for finding in findings]
    accepted_ids = [finding.id for finding in findings if finding.risk_accepted]
    asset_ids, cves, acceptances = _asset_identifiers(ids), _cves(ids), _acceptances(accepted_ids)
    rows = []
    for finding in findings:
        try:
            detail = finding.pro_poam_detail
        except PoamItemDetail.DoesNotExist:
            detail = None
        risk = fedramp_risk(finding.severity)
        status = CLOSED if finding.is_mitigated and not finding.false_p else OPEN
        scheduled = scheduled_completion(finding.date, risk)
        closed = timezone.localdate(finding.mitigated) if status == CLOSED and finding.mitigated else None
        changes = [finding.date]
        if finding.last_status_update:
            changes.append(timezone.localdate(finding.last_status_update))
        if detail is not None:
            changes.append(timezone.localdate(detail.updated))
        held = acceptances.get(finding.id, []) if status == OPEN else []
        operational = PENDING if held else NO
        false_positive = PENDING if status == OPEN and finding.false_p else NO
        rationale = "\n".join(f"{_('Risk acceptance')} {name}: {details}".rstrip(": ") if details else
                              f"{_('Risk acceptance')} {name}" for name, details in held)
        comments = [detail.comments] if detail is not None and detail.comments else []
        if finding.severity == "Critical":
            comments.append(_("DefectDojo severity: Critical."))
        cve_list = cves.get(finding.id) or ([finding.cve] if (finding.cve or "").upper().startswith("CVE-") else [])
        identifiers = asset_ids.get(finding.id, [])
        rows.append({
            "finding_id": finding.id,
            "poam_id": poam_id(profile, finding.id),
            "controls": list(SCAN_CONTROLS) if finding.test.scan_type else [],
            "status": status,
            "overdue": is_overdue(status, scheduled, today),
            "weakness_name": finding.title,
            "weakness_description": _clip(finding.description),
            "detector_source": finding.test.test_type.name,
            "source_identifier": finding.vuln_id_from_tool or "",
            "asset_identifiers": identifiers[:MAX_POAM_ASSET_IDS] or [product.name],
            "asset_identifiers_truncated": len(identifiers) > MAX_POAM_ASSET_IDS,
            "point_of_contact": (detail.point_of_contact if detail is not None else "") or profile.default_poc,
            "resources_required": _clip(detail.resources_required if detail is not None else ""),
            "remediation_plan": _clip(detail.remediation_plan if detail is not None else ""),
            "detected": _iso(finding.date),
            "scheduled": _iso(scheduled),
            "status_date": _iso(closed or max(changes)),
            "closed": _iso(closed),
            "vendor_dependency": bool(detail is not None and detail.vendor_dependency),
            "last_vendor_checkin": _iso(detail.last_vendor_checkin if detail is not None else None),
            "vendor_product_name": detail.vendor_product_name if detail is not None else "",
            "severity": finding.severity,
            "original_risk": risk,
            "risk_adjustment": NO,
            "false_positive": false_positive,
            "operational_requirement": operational,
            "deviation_rationale": _clip(rationale),
            "comments": _clip("\n".join(comments)),
            "bod_tracking": YES if finding.known_exploited else "",
            "cves": cve_list,
            "oscal_status": CLOSED if status == CLOSED else ("deviation-requested" if PENDING in {
                operational, false_positive} else OPEN),
        })
    return rows


def item_or_none(user, product, profile, finding_id, today):
    """One finding's item, if the viewer may see the finding, it is on the asset and it is a POA&M item."""
    finding = (poam_findings(user, product).select_related("test__test_type", "pro_poam_detail")
               .filter(id=finding_id).first())
    if finding is None:
        return None, None
    return finding, items([finding], product, profile, today)[0]


def detail_of(finding):
    return PoamItemDetail.objects.filter(finding=finding).first() or PoamItemDetail(finding=finding)


def save_detail(finding, values, user):
    """Create or update the finding's item details from validated form values. The caller checks edit."""
    with transaction.atomic():
        detail = (PoamItemDetail.objects.select_for_update().filter(finding=finding).first()
                  or PoamItemDetail(finding=finding))
        for name, value in values.items():
            setattr(detail, name, value)
        if not detail.vendor_dependency:
            detail.vendor_product_name, detail.last_vendor_checkin = "", None
        detail.updated_by = user
        detail.full_clean()
        detail.save()
    return detail


# Inventory -------------------------------------------------------------------------------------------------------------

def _ip(host):
    try:
        return str(ipaddress.ip_address((host or "").strip("[]")))
    except ValueError:
        return ""


def inventory(product, limit=MAX_FEDRAMP_INVENTORY_ROWS):
    """
    The asset's locations (or endpoints without Locations) as inventory rows {identifier, ip, dns_or_url}, sorted;
    at most ``limit``, then "truncated". One query. The caller has checked that the viewer may view the asset.
    """
    if locations_enabled():
        from dojo.location.models import LocationProductReference  # noqa: PLC0415 -- app registry

        found = list(LocationProductReference.objects.filter(product=product).order_by("location__location_value")
                     .values_list("location__location_value", "location__location_type", "location__url__host")
                     .distinct()[:limit + 1])
        rows = [{"identifier": value, "ip": _ip(host),
                 "dns_or_url": value if kind == "url" and not _ip(host) else ""} for value, kind, host in found]
    else:
        from dojo.models import Endpoint  # noqa: PLC0415 -- app registry

        found = list(Endpoint.objects.filter(product=product).order_by("host", "port", "path", "id")
                     .values_list("protocol", "host", "port", "path")[:limit + 1])
        rows = [{"identifier": _endpoint_text(*parts), "ip": _ip(parts[1]),
                 "dns_or_url": "" if _ip(parts[1]) else _endpoint_text(*parts)} for parts in found]
    return {"rows": rows[:limit], "truncated": len(rows) > limit}


# Deliverables ----------------------------------------------------------------------------------------------------------

def _stamp(now):
    return now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def poam_data(user, product, profile, now, period=None):
    """
    Everything a deliverable holds, as plain values: the profile header, the Open items (all of them, or only the
    overdue ones under the past-due policy), the Closed items, the inventory and the counts. Ten queries.
    """
    today = timezone.localdate(now)
    period = period or today.replace(day=1)
    policy = OVERDUE if profile.scan_item_policy == ScanItemPolicy.PAST_DUE_ONLY else OPEN
    open_rows = list(findings_for(user, product, policy, today)[:MAX_POAM_ITEMS + 1])
    closed_rows = list(findings_for(user, product, CLOSED, today)[:MAX_POAM_ITEMS + 1])
    listed = items(open_rows[:MAX_POAM_ITEMS] + closed_rows[:MAX_POAM_ITEMS], product, profile, today)
    measured = counts(user, [product.id], today, period).get(product.id, {"open": 0, "overdue": 0, "closed": 0,
                                                                           "completed": 0})
    return {
        "period": period.strftime("%Y-%m"),
        "generated_at": _stamp(now),
        "generated_by": getattr(user, "username", ""),
        "notice": str(NOTICE),
        "template_version": TEMPLATE_VERSION,
        "inventory_template_version": INVENTORY_TEMPLATE_VERSION,
        "oscal_version": OSCAL_VERSION,
        "profile": {
            "asset_id": product.id, "asset_name": product.name, "csp_name": profile.csp_name,
            "system_name": profile.system_name, "system_id": profile.system_id,
            "impact_level": profile.get_impact_level_display() if profile.impact_level else "",
            "poam_prefix": profile.poam_prefix, "scan_item_policy": profile.scan_item_policy,
            "default_poc": profile.default_poc, "oscal_ssp_href": profile.oscal_ssp_href,
        },
        "open": [row for row in listed if row["status"] == OPEN],
        "closed": [row for row in listed if row["status"] == CLOSED],
        "open_truncated": len(open_rows) > MAX_POAM_ITEMS,
        "closed_truncated": len(closed_rows) > MAX_POAM_ITEMS,
        "inventory": inventory(product),
        "metrics": {"open": measured["open"], "late": measured["overdue"], "completed": measured["completed"]},
    }


def generate_snapshot(user, product, profile, period, now=None):
    """Freeze the asset's POA&M for the ConMon month starting ``period`` now. The caller checks edit."""
    now = now or timezone.now()
    return PoamSnapshot.objects.create(product=product, period=period, generated_at=now, generated_by=user,
                                       data=poam_data(user, product, profile, now, period))


def snapshots(product, limit=MAX_POAM_SNAPSHOTS_LISTED):
    return list(PoamSnapshot.objects.filter(product=product).select_related("generated_by")
                .order_by("-generated_at", "-id")[:limit])


def visible_snapshot_or_none(user, snapshot_id):
    """The snapshot, if ``user`` may view its asset now."""
    return (PoamSnapshot.objects.select_related("product", "generated_by")
            .filter(id=snapshot_id, product__in=queries.viewable_products(user).order_by().values("id")).first())


def _date(value):
    return date.fromisoformat(value) if value else ""


def _item_cells(row):
    return [row["poam_id"], ", ".join(row.get("controls", [])), row["weakness_name"], row["weakness_description"],
            row["detector_source"], row["source_identifier"], "\n".join(row["asset_identifiers"]), row["point_of_contact"],
            row["resources_required"], row["remediation_plan"], _date(row["detected"]), _date(row["scheduled"]),
            _date(row["status_date"]), YES if row["vendor_dependency"] else NO, _date(row["last_vendor_checkin"]),
            row["vendor_product_name"], row["original_risk"], "", row["risk_adjustment"], row["false_positive"],
            row["operational_requirement"], row["deviation_rationale"], "", row["comments"], row["bod_tracking"], "",
            "\n".join(row["cves"])]


def workbook_sheets(data):
    """{sheet title: (header row index, rows)} following the POA&M template's tabs, then Inventory and Notes."""
    profile = data["profile"]
    generated = data["generated_at"][:10]
    open_rows = [["", "Plan of Action and Milestones (POA&M)"],
                 ["", "Cloud Service Provider", "Cloud Service Offering", "Impact Level", "POA&M Date"],
                 ["", profile["csp_name"], profile["system_name"] or profile["asset_name"], profile["impact_level"],
                  date.fromisoformat(generated)],
                 [],
                 ["", *OPEN_COLUMNS]]
    open_rows += [["", *_item_cells(row)] for row in data["open"]]
    closed_rows = [[], list(CLOSED_COLUMNS)] + [_item_cells(row) for row in data["closed"]]
    inventory_rows = [[], ["", *INVENTORY_COLUMNS]]
    for row in data["inventory"]["rows"]:
        cells = [""] * len(INVENTORY_COLUMNS)
        cells[0], cells[1], cells[4] = row["identifier"], row["ip"], row["dns_or_url"]
        cells[18] = _("Recorded in DefectDojo on %(asset)s.") % {"asset": profile["asset_name"]}
        inventory_rows.append(["", *cells])
    notes = [["Name", "Value"],
             ["Asset", profile["asset_name"]], ["Period", data["period"]],
             ["Generated At (UTC)", data["generated_at"]], ["Generated By", data["generated_by"]],
             ["Notice", data["notice"]], ["Template", data["template_version"]],
             ["Inventory Template", data["inventory_template_version"]],
             ["Scan Item Policy", profile["scan_item_policy"]],
             ["Open Items", data["metrics"]["open"]], ["Late Items", data["metrics"]["late"]],
             ["Completed in Period", data["metrics"]["completed"]],
             ["Open Items Truncated", str(data["open_truncated"]).lower()],
             ["Closed Items Truncated", str(data["closed_truncated"]).lower()],
             ["Inventory Truncated", str(data["inventory"]["truncated"]).lower()],
             ["Columns Left Blank", ", ".join(BLANK_COLUMNS)],
             ["Controls", _("RA-5 for an item whose finding came from an imported scan report; blank for a finding "
                            "entered by hand, whose control DefectDojo cannot tell, and in snapshots generated before "
                            "the column was filled.")],
             ["Configuration Findings", _("DefectDojo does not classify configuration findings; the tab holds the "
                                          "headers only.")],
             ["Deviation Requests", _("False Positive and Operational Requirement read Pending for a finding marked "
                                      "false positive or risk accepted in DefectDojo; agency approval is not "
                                      "recorded.")]]
    return {"Open POA&M Items": (5, open_rows), "Closed POA&M Items": (2, closed_rows),
            "Configuration Findings": (2, [[], list(CLOSED_COLUMNS)]), "Inventory": (2, inventory_rows),
            "Notes": (1, notes)}


def build_workbook(data) -> bytes:
    """The ConMon workbook (xlsx) of a snapshot's data, every text cell stored as text. Built on demand."""
    from openpyxl import Workbook  # noqa: PLC0415 -- heavy import, only here
    from openpyxl.styles import Font  # noqa: PLC0415

    from dojo.utils_spreadsheet import store_cells_as_text  # noqa: PLC0415

    workbook = Workbook()
    workbook.remove(workbook.active)
    for title, (header, rows) in workbook_sheets(data).items():
        sheet = workbook.create_sheet(title)
        for row in rows:
            sheet.append([value if isinstance(value, int | float | date) and not isinstance(value, bool)
                          else str(value) for value in row])
        for cell in sheet[header]:
            cell.font = Font(bold=True)
        for column in sheet.iter_cols(min_row=header + 1):
            for cell in column:
                if isinstance(cell.value, date):
                    cell.number_format = "yyyy-mm-dd"
    store_cells_as_text(workbook)
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def snapshot_filename(snapshot, extension):
    return f"poam-{snapshot.product_id}-{snapshot.period:%Y-%m}-{snapshot.generated_at.astimezone(UTC):%Y%m%d-%H%M%S}.{extension}"


# OSCAL -----------------------------------------------------------------------------------------------------------------

def _uuid(*parts):
    return str(uuid.uuid5(UUID_NAMESPACE, ":".join(str(part) for part in parts)))


def _line(text):
    """OSCAL props, titles and similar one-line values: whitespace collapsed, never empty (None then)."""
    return " ".join(str(text or "").split()) or None


def _props(*pairs):
    return [{"name": name, "ns": OSCAL_NS, "value": value} for name, value in
            ((name, _line(value)) for name, value in pairs) if value]


def _midnight(value):
    return f"{value}T00:00:00Z"


def oscal_document(data):
    """
    ``data`` (``poam_data`` or a snapshot's) as an OSCAL 1.1.3 POA&M (a dict): metadata, import-ssp (the profile's
    reference or the placeholder), system-id when recorded, one observation, risk and poam-item per item. Same data,
    same document. EmptyPoamError when there is no item.
    """
    profile = data["profile"]
    asset = profile["asset_id"]
    rows = data["open"] + data["closed"]
    if not rows:
        raise EmptyPoamError
    observations, risks, poam_items = [], [], []
    for row in rows:
        observation = _uuid(asset, "observation", row["finding_id"])
        risk = _uuid(asset, "risk", row["finding_id"])
        title = _line(row["weakness_name"]) or row["poam_id"]
        description = row["weakness_description"].strip() or title
        observations.append({
            "uuid": observation, "title": title, "description": description, "methods": ["TEST"],
            "types": ["finding"],
            "props": _props(("detector-source", row["detector_source"]),
                            ("source-identifier", row["source_identifier"]),
                            *(("asset-identifier", value) for value in row["asset_identifiers"]),
                            *(("cve", value) for value in row["cves"])),
            "collected": _midnight(row["detected"]),
        })
        entry = {
            "uuid": risk, "title": title, "description": description,
            "statement": row["remediation_plan"].strip() or _("No remediation plan recorded in DefectDojo."),
            "props": _props(("original-risk-rating", row["original_risk"]), ("severity", row["severity"]),
                            ("risk-adjustment", row["risk_adjustment"]), ("false-positive", row["false_positive"]),
                            ("operational-requirement", row["operational_requirement"]),
                            ("deviation-rationale", row["deviation_rationale"]),
                            ("vendor-dependency", YES if row["vendor_dependency"] else NO),
                            ("vendor-product-name", row["vendor_product_name"]),
                            ("point-of-contact", row["point_of_contact"]),
                            ("known-exploited", row["bod_tracking"]),
                            ("overdue", "true" if row["overdue"] else "false")),
            "status": row["oscal_status"],
            "deadline": _midnight(row["scheduled"]),
            "related-observations": [{"observation-uuid": observation}],
        }
        if row["remediation_plan"].strip():
            entry["remediations"] = [{"uuid": _uuid(asset, "remediation", row["finding_id"]), "lifecycle": "planned",
                                      "title": _("Remediation plan"), "description": row["remediation_plan"].strip()}]
        if row["closed"]:
            entry["risk-log"] = {"entries": [{"uuid": _uuid(asset, "closure", row["finding_id"]), "title": _("Closed"),
                                              "start": _midnight(row["closed"]), "status-change": CLOSED}]}
        risks.append(entry)
        poam_items.append({
            "uuid": _uuid(asset, "poam-item", row["finding_id"]), "title": title, "description": description,
            "props": _props(("poam-id", row["poam_id"])),
            "related-observations": [{"observation-uuid": observation}], "related-risks": [{"risk-uuid": risk}],
        })
    metadata = {"title": _("Plan of Action and Milestones: %(system)s")
                % {"system": _line(profile["system_name"]) or _line(profile["asset_name"])},
                "last-modified": data["generated_at"], "version": data["generated_at"],
                "oscal-version": OSCAL_VERSION,
                "props": _props(("period", data["period"]), ("impact-level", profile["impact_level"])),
                "remarks": data["notice"]}
    if profile["csp_name"]:
        metadata["parties"] = [{"uuid": _uuid(asset, "party", "csp"), "type": "organization",
                                "name": profile["csp_name"]}]
    if not metadata["props"]:
        del metadata["props"]
    import_ssp = {"href": profile["oscal_ssp_href"] or IMPORT_SSP_PLACEHOLDER}
    if not profile["oscal_ssp_href"]:
        import_ssp["remarks"] = _("Placeholder: no OSCAL SSP reference is recorded on the asset's FedRAMP profile.")
    body = {"metadata": metadata, "import-ssp": import_ssp}
    if profile["system_id"]:
        body["system-id"] = {"identifier-type": FEDRAMP_SYSTEM_ID_TYPE, "id": profile["system_id"]}
    body.update({"observations": observations, "risks": risks, "poam-items": poam_items})
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()
    return {"plan-of-action-and-milestones": {"uuid": _uuid(asset, "document", digest), **body}}


def oscal_bytes(document) -> bytes:
    return json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")


def parse_stamp(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
