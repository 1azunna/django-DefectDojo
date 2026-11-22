"""
EU Evidence Packs (PRO-FEATURE-MAP 6.5): each CRA-scope or DORA-relevant asset's evidence against the catalogs of
dojo.pro.compliance.eu_catalogs, assessor overrides, and dated packs.

The feature is in effect while a superuser has turned on both EU Evidence Packs and Regulatory Profiles
(``packs_enabled``): every catalog reads the Regulatory Profile and the CRA Article 14 reports, which exist only while
profiles are on. Otherwise the pages are a 404.

Catalogs apply from the profile: CRA to an asset whose CRA Product Class is not Not Applicable, DORA to an asset that
supports a critical or important function. Evidence is read for one asset the viewer may view, from what the viewer
may see (``get_authorized_findings``, ``get_authorized_tests``, the Scan Cadence statuses of visible policies), in a
fixed number of queries whatever the number of findings, tests, reports or overrides. Overrides and packs are written
by people who may edit the asset. Nothing here assesses compliance: a status says what DefectDojo's records show for
one control, for an assessor to judge.

The same engine evaluates the certification catalogs of Certification Catalogs (dojo.pro.compliance.certification),
the FDA section 524B catalog of the FDA Cyber Device Pack (dojo.pro.compliance.fda) and the CMMC Level 2 catalog of
Federal Compliance (dojo.pro.compliance.cmmc): a catalog's ``group`` picks its notice, its workbook title and its pack
file name, each feature's pages read only its own packs, a catalog's ``extra_facts`` adds the facts only its rules
read, and its ``score`` (CMMC only) is frozen into the evidence and its packs.
"""
import io
from datetime import UTC

from crum import impersonate
from dateutil.relativedelta import relativedelta
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Count, Max, OuterRef, Q, Subquery
from django.utils import timezone
from django.utils.text import slugify
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.pro.archived import live
from dojo.pro.compliance import cra, eu_catalogs, queries, regulatory
from dojo.pro.compliance.constants import (
    CMMC_CONMON_DAYS,
    EU_STATUS_TAG,
    EU_WEEKLY_SCAN_DAYS,
    EU_YEARLY_TEST_MONTHS,
    MAX_EU_PACKS_LISTED,
    MAX_EU_REPORTS,
    CadenceStatus,
    CmmcCatalog,
    CraProductClass,
    CraReportKind,
    CraStageStatus,
    EuCatalog,
    EuOverrideStatus,
    EuStatus,
    FdaCatalog,
)
from dojo.pro.compliance.models import (
    ComplianceSettings,
    CraReport,
    EuEvidenceOverride,
    EuEvidencePack,
    RegulatoryProfile,
)
from dojo.test.queries import get_authorized_tests

NOTICE = _("This pack collects evidence recorded in DefectDojo for an assessor. Statuses say what the records show; "
           "they do not decide whether the regulation applies or whether its obligations are met.")
CERT_NOTICE = _("This pack collects evidence recorded in DefectDojo against the catalog's control identifiers, for an "
                "assessor. Statuses say what the records show; they do not decide whether a control operates as "
                "intended, which is for the auditor to judge.")
FDA_NOTICE = _("This pack collects evidence recorded in DefectDojo for the manufacturer's submission team or an assessor. "
               "Statuses say what the records show; they do not decide whether the device is a cyber device, whether a "
               "premarket submission is complete, or whether FD&C Act section 524B is met.")
CMMC_NOTICE = _("This pack collects evidence recorded in DefectDojo against the NIST SP 800-171 Rev. 2 requirement "
                 "identifiers that CMMC Level 2 assesses, for the assessor. Statuses say what the records show and the "
                 "score is an estimate; neither decides a CMMC assessment, status or certification.")
NOTICES = {"eu": NOTICE, "cert": CERT_NOTICE, "fda": FDA_NOTICE, "cmmc": CMMC_NOTICE}
PACK_TITLES = {"eu": gettext_lazy("EU Evidence Pack"), "cert": gettext_lazy("Control Evidence Pack"),
               "fda": gettext_lazy("FDA Cyber Device Evidence Pack"), "cmmc": gettext_lazy("CMMC Level 2 Evidence Pack")}
PACK_FILE_PREFIXES = {"eu": "eu-evidence", "cert": "control-evidence", "fda": "fda-evidence", "cmmc": "cmmc-evidence"}
EU_KEYS = tuple(EuCatalog.values)
FDA_KEYS = tuple(FdaCatalog.values)
CMMC_KEYS = tuple(CmmcCatalog.values)
OVERRIDE_FIELDS = ("status", "justification", "reference")
CADENCE_FACTS = {"met": CadenceStatus.COMPLIANT, "due": CadenceStatus.DUE, "overdue": CadenceStatus.OVERDUE,
                 "never_scanned": CadenceStatus.NEVER_SCANNED}


def packs_enabled(settings=None) -> bool:
    """EU Evidence Packs is in effect: its own switch and Regulatory Profiles are both on."""
    settings = settings or ComplianceSettings.load()
    return settings.regulatory_profiles_enabled and settings.eu_evidence_packs_enabled


# Applicability ---------------------------------------------------------------------------------------------------------

def catalogs_for(profile):
    """The catalog keys that apply to the asset of ``profile``, in a fixed order (CRA, then DORA)."""
    keys = []
    if profile.cra_product_class != CraProductClass.NOT_APPLICABLE:
        keys.append(EuCatalog.CRA)
    if profile.supports_critical_or_important_function:
        keys.append(EuCatalog.DORA)
    return keys


def eligible_product_ids():
    """Assets at least one catalog applies to (an id subquery)."""
    return (RegulatoryProfile.objects.filter(~Q(cra_product_class=CraProductClass.NOT_APPLICABLE)
                                             | Q(supports_critical_or_important_function=True))
            .order_by().values("product_id"))


def eligible_products(user):
    """The live assets ``user`` may view that a catalog applies to."""
    return queries.viewable_products(user).filter(id__in=eligible_product_ids())


def asset_rows(user):
    """The eligible assets with their profile and latest pack time, by name (unsliced; the page slices it)."""
    latest = (EuEvidencePack.objects.filter(product=OuterRef("pk"), catalog__in=EU_KEYS).order_by("-generated_at", "-id")
              .values("generated_at")[:1])
    return (eligible_products(user).select_related("pro_regulatory_profile", "prod_type")
            .annotate(latest_pack=Subquery(latest)).order_by("name", "id"))


# Facts -----------------------------------------------------------------------------------------------------------------

def _visible_tests(user, product):
    with impersonate(user):
        return live(get_authorized_tests(Permissions.Test_View)).filter(engagement__product=product)


def _report_counts(product, now):
    """Per kind: reports, those with a stage overdue now, those with a stage marked submitted after its deadline."""
    counts = {kind: {"total": 0, "overdue": 0, "late": 0} for kind in CraReportKind.values}
    for report in CraReport.objects.filter(product=product).order_by("-aware_at", "-id")[:MAX_EU_REPORTS]:
        stages = cra.stages(report, now)
        row = counts[report.kind]
        row["total"] += 1
        row["overdue"] += any(stage.status == CraStageStatus.OVERDUE for stage in stages)
        row["late"] += any(stage.late for stage in stages)
    return counts


def facts(user, product, profile, now=None):
    """
    What the rules read about ``product``, as plain values (they are frozen into packs): one aggregate per source.
    The caller has checked that ``user`` may view the asset.
    """
    now = now or timezone.now()
    today = timezone.localdate(now)
    findings = get_authorized_findings(Permissions.Finding_View, user).filter(test__engagement__product=product)
    # Aliases differ from the Finding fields they count (Django refuses an aggregate named like a field).
    counted = findings.order_by().aggregate(
        n_active=Count("id", filter=Q(active=True)),
        n_known_exploited_open=Count("id", filter=Q(active=True, known_exploited=True)),
        n_sla_breached=Count("id", filter=Q(active=True, sla_expiration_date__lt=today)),
        n_risk_accepted=Count("id", filter=Q(risk_accepted=True)),
        n_components=Count("component_name", distinct=True, filter=~Q(component_name="")),
    )
    finding_counts = {name.removeprefix("n_"): value for name, value in counted.items()}
    test_counts = _visible_tests(user, product).filter(target_start__lte=now).order_by().aggregate(
        tests=Count("id"), last_test_at=Max("target_start"))
    cadence = dict(queries.visible_statuses(user).filter(product=product).order_by().values("status")
                   .annotate(n=Count("id")).values_list("status", "n"))
    suggestions = cra.suggestion_findings(user).filter(test__engagement__product=product).order_by().count()
    sla = product.sla_configuration
    last = test_counts["last_test_at"]
    return {
        **finding_counts,
        "tests": test_counts["tests"],
        "last_test_at": last.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if last else None,
        "last_test_days": (now - last).days if last else None,
        "last_test_within_year": bool(last and last >= now - relativedelta(months=EU_YEARLY_TEST_MONTHS)),
        # Keyed by what each status means for the asset; a pack never names a status "compliant".
        "cadence": {key: cadence.get(status, 0) for key, status in CADENCE_FACTS.items()},
        "cra_suggestions": suggestions,
        "cra_reports": _report_counts(product, now),
        "cvd_policy_url": profile.cvd_policy_url,
        "security_contact": profile.security_contact,
        "support_period_end": profile.support_period_end.isoformat() if profile.support_period_end else None,
        "support_period_ended": bool(profile.support_period_end and profile.support_period_end < today),
        "business_criticality": product.business_criticality or "",
        "sla_configuration": sla.name if sla else None,
        "sla_enforces_critical_and_high": bool(sla and sla.enforce_critical and sla.enforce_high),
    }


# Rules -----------------------------------------------------------------------------------------------------------------

def _present(summary):
    return EuStatus.EVIDENCE_PRESENT, summary


def _gap(summary):
    return EuStatus.GAP, summary


def _no_scan():
    return _gap(_("No scan results are recorded for this asset."))


def _known_exploited_open(f):
    if not f["tests"]:
        return _no_scan()
    if f["known_exploited_open"]:
        return _gap(_("%(count)s active finding(s) are known to be exploited (KEV).") % {"count": f["known_exploited_open"]})
    return _present(_("No active finding is known to be exploited, across %(tests)s test(s).") % {"tests": f["tests"]})


def _scanned(f):
    if not f["tests"]:
        return _no_scan()
    return _present(_("%(tests)s test(s) recorded, the latest on %(last)s; findings name %(components)s "
                      "component(s).") % {"tests": f["tests"], "last": (f["last_test_at"] or "")[:10],
                                         "components": f["components"]})


def _sla_breaches(f):
    if not f["tests"]:
        return _no_scan()
    accepted = _(" %(count)s finding(s) are risk accepted.") % {"count": f["risk_accepted"]} if f["risk_accepted"] else ""
    if f["sla_breached"]:
        return _gap(_("%(count)s of %(active)s active finding(s) are past their SLA date.")
                    % {"count": f["sla_breached"], "active": f["active"]} + accepted)
    return _present(_("None of %(active)s active finding(s) is past its SLA date.") % {"active": f["active"]}
                    + accepted)


def _cadence(f):
    cadence = f["cadence"]
    if not sum(cadence.values()):
        return _gap(_("No Scan Cadence policy covers this asset."))
    late = cadence["overdue"] + cadence["never_scanned"]
    if late:
        return _gap(_("%(late)s Scan Cadence status(es) are overdue or never scanned.") % {"late": late})
    return _present(_("Every Scan Cadence policy covering this asset is met or due (%(count)s).")
                    % {"count": sum(cadence.values())})


def _cvd_policy(f):
    if f["cvd_policy_url"]:
        return _present(_("Disclosure policy recorded: %(url)s") % {"url": f["cvd_policy_url"]})
    return _gap(_("No disclosure policy URL on the Regulatory Profile."))


def _security_contact(f):
    if f["security_contact"]:
        return _present(_("Security contact recorded: %(contact)s") % {"contact": f["security_contact"]})
    return _gap(_("No security contact on the Regulatory Profile."))


def _disclosure(f):
    recorded = [value for value in (f["cvd_policy_url"], f["security_contact"]) if value]
    if recorded:
        return _present(_("Recorded on the Regulatory Profile: %(values)s") % {"values": ", ".join(recorded)})
    return _gap(_("No disclosure policy URL or security contact on the Regulatory Profile."))


def _support_period(f):
    if not f["support_period_end"]:
        return _gap(_("No support period end on the Regulatory Profile."))
    if f["support_period_ended"]:
        return _present(_("Support period recorded; it ended on %(end)s.") % {"end": f["support_period_end"]})
    return _present(_("Support period recorded until %(end)s.") % {"end": f["support_period_end"]})


def _reports(f, kind, suggestions):
    row = f["cra_reports"][kind]
    problems = []
    if suggestions:
        problems.append(_("%(count)s open known-exploited finding(s) have no report and were not dismissed")
                        % {"count": suggestions})
    if row["overdue"]:
        problems.append(_("%(count)s report(s) have an overdue stage") % {"count": row["overdue"]})
    if row["late"]:
        problems.append(_("%(count)s report(s) have a stage marked submitted after its deadline") % {"count": row["late"]})
    if problems:
        return _gap("; ".join(problems) + ".")
    if row["total"]:
        return _present(_("%(count)s report(s), every stage due so far marked submitted on time.") % {"count": row["total"]})
    return EuStatus.NOT_APPLICABLE, _("No report of this kind is recorded for this asset.")


def _cra_vulnerability_reports(f):
    return _reports(f, CraReportKind.VULNERABILITY, f["cra_suggestions"])


def _cra_incident_reports(f):
    return _reports(f, CraReportKind.INCIDENT, 0)


def _asset_identified(f):
    if f["business_criticality"]:
        return _present(_("Business criticality recorded: %(value)s; the profile records a critical or important "
                          "function.") % {"value": f["business_criticality"]})
    return _gap(_("The asset has no business criticality."))


def _criticality_recorded(f):
    if f["business_criticality"]:
        return _present(_("Business criticality recorded: %(value)s.") % {"value": f["business_criticality"]})
    return _gap(_("The asset has no business criticality."))


def _documented_exceptions(f):
    if f["risk_accepted"]:
        return _present(_("%(count)s finding(s) are risk accepted, so the exception is on record.")
                        % {"count": f["risk_accepted"]})
    return EuStatus.NOT_APPLICABLE, _("No finding is risk accepted.")


def _patch_policy(f):
    if f["sla_enforces_critical_and_high"]:
        return _present(_("SLA configuration %(name)s enforces remediation days for critical and high findings.")
                        % {"name": f["sla_configuration"]})
    return _gap(_("The asset's SLA configuration does not enforce remediation days for both critical and high "
                  "findings."))


def _weekly_scan(f):
    if f["last_test_days"] is None:
        return _no_scan()
    if f["last_test_days"] < EU_WEEKLY_SCAN_DAYS:
        return _present(_("Latest test %(days)s day(s) ago.") % {"days": f["last_test_days"]})
    return _gap(_("Latest test %(days)s day(s) ago; none in the last %(limit)s days.")
                % {"days": f["last_test_days"], "limit": EU_WEEKLY_SCAN_DAYS})


def _yearly_test(f):
    if f["last_test_days"] is None:
        return _no_scan()
    if f["last_test_within_year"]:
        return _present(_("Latest test %(days)s day(s) ago, within the last 12 months.") % {"days": f["last_test_days"]})
    return _gap(_("No test in the last 12 months; the latest was %(days)s day(s) ago.") % {"days": f["last_test_days"]})


# FDA Cyber Device Pack rules: they read the facts of dojo.pro.compliance.fda.extra_facts, which only the FDA catalog
# adds, so no other catalog names them.

def _patch_cycle(f):
    if not f["patch_cycle_days"]:
        return _gap(_("No routine update interval on the Regulatory Profile."))
    if not f["patch_cycle_rationale"]:
        return _gap(_("Routine update interval of %(days)s day(s) recorded, with no rationale.")
                    % {"days": f["patch_cycle_days"]})
    return _present(_("Routine update interval of %(days)s day(s) recorded, with its rationale.")
                    % {"days": f["patch_cycle_days"]})


def _critical_out_of_cycle(f):
    if not f["tests"]:
        return _no_scan()
    if f["critical_sla_breached"]:
        return _gap(_("%(count)s of %(active)s active critical finding(s) are past their SLA date.")
                    % {"count": f["critical_sla_breached"], "active": f["critical_active"]})
    return _present(_("None of %(active)s active critical finding(s) is past its SLA date.")
                    % {"active": f["critical_active"]})


def _no_components():
    return _gap(_("No component is recorded for this device: no visible finding names one and no dependency record "
                  "is tied to it."))


def _truncated(inventory):
    return (_(" Only the first %(count)s components are read.") % {"count": inventory["components"]}
            if inventory["truncated"] else "")


def _component_inventory(f):
    inventory = f["inventory"]
    if not inventory["components"]:
        return _no_components()
    return _present(_("%(count)s component(s) recorded: %(findings)s named by findings, %(records)s from dependency "
                      "records.") % {"count": inventory["components"], "findings": inventory["from_findings"],
                                     "records": inventory["from_records"]} + _truncated(inventory))


def _sbom_elements(f):
    inventory = f["inventory"]
    if not inventory["components"]:
        return _no_components()
    no_supplier = inventory["components"] - inventory["with_supplier"]
    no_version = inventory["components"] - inventory["with_version"]
    if no_supplier or no_version:
        return _gap(_("Of %(count)s component(s), %(supplier)s have no supplier and %(version)s have no version.")
                    % {"count": inventory["components"], "supplier": no_supplier, "version": no_version})
    return _present(_("Every one of %(count)s component(s) has a supplier, a version and a package URL.")
                    % {"count": inventory["components"]})


def _component_support(f):
    inventory = f["inventory"]
    if not inventory["components"]:
        return _no_components()
    no_level = inventory["components"] - inventory["with_support_level"]
    summary = _(" %(count)s record an end-of-support date.") % {"count": inventory["with_end_of_support"]}
    if no_level:
        return _gap(_("%(missing)s of %(count)s component(s) have no support level recorded.")
                    % {"missing": no_level, "count": inventory["components"]} + summary)
    return _present(_("Every one of %(count)s component(s) has a support level recorded.")
                    % {"count": inventory["components"]} + summary)


def _component_vulnerabilities(f):
    inventory = f["inventory"]
    if not inventory["components"]:
        return _no_components()
    return _present(_("%(vulnerable)s of %(count)s component(s) are named by an active finding, %(kev)s by a "
                      "known-exploited one; the inventory and its export list them per component.")
                    % {"vulnerable": inventory["with_active_findings"], "count": inventory["components"],
                       "kev": inventory["with_known_exploited"]})


def _lifecycle_metrics(f):
    if not f["tests"]:
        return _no_scan()
    metrics = f["lifecycle"]
    days = (_(" A mitigated finding took %(days)s day(s) on average from its date to mitigation.")
            % {"days": metrics["mean_days_to_mitigate"]} if metrics["mean_days_to_mitigate"] is not None else "")
    return _present(_("%(mitigated)s of %(total)s finding(s) are mitigated.") % {"mitigated": metrics["mitigated"],
                                                                                 "total": metrics["findings"]}
                    + days + _(" The time for an update to reach devices in the field is not recorded in DefectDojo."))


# CMMC Level 2 rules: they read the facts of dojo.pro.compliance.cmmc.extra_facts (Federal Compliance part A's POA&M
# items and ConMon snapshots), which only the CMMC catalog adds, so no other catalog names them.

def _untracked():
    return _gap(_("POA&M tracking is off for this asset in Federal Compliance."))


def _poam_plans(f):
    poam = f["poam"]
    if not poam["tracked"]:
        return _untracked()
    if not poam["open"]:
        return _present(_("POA&M tracking is on and no POA&M item is open."))
    problems = []
    if poam["without_plan"]:
        problems.append(_("%(missing)s of %(open)s open POA&M item(s) have no remediation plan recorded")
                        % {"missing": poam["without_plan"], "open": poam["open"]})
    if poam["overdue"]:
        problems.append(_("%(count)s are past their scheduled completion date") % {"count": poam["overdue"]})
    if problems:
        return _gap("; ".join(problems) + ".")
    return _present(_("Every one of %(open)s open POA&M item(s) has a remediation plan recorded, and none is overdue.")
                    % {"open": poam["open"]})


def _conmon_snapshot(f):
    if not f["poam"]["tracked"]:
        return _untracked()
    conmon = f["conmon"]
    if conmon["days_since"] is None:
        return _gap(_("No ConMon snapshot has been generated for this asset."))
    if conmon["days_since"] > CMMC_CONMON_DAYS:
        return _gap(_("The latest ConMon snapshot was generated %(days)s day(s) ago; none in the last %(limit)s days.")
                    % {"days": conmon["days_since"], "limit": CMMC_CONMON_DAYS})
    return _present(_("The latest ConMon snapshot was generated %(days)s day(s) ago, for %(period)s.")
                    % {"days": conmon["days_since"], "period": conmon["latest_period"]})


RULES = {
    "known_exploited_open": _known_exploited_open,
    "scanned": _scanned,
    "sla_breaches": _sla_breaches,
    "cadence": _cadence,
    "cvd_policy": _cvd_policy,
    "security_contact": _security_contact,
    "disclosure": _disclosure,
    "support_period": _support_period,
    "cra_vulnerability_reports": _cra_vulnerability_reports,
    "cra_incident_reports": _cra_incident_reports,
    "asset_identified": _asset_identified,
    "patch_policy": _patch_policy,
    "weekly_scan": _weekly_scan,
    "yearly_test": _yearly_test,
    "criticality_recorded": _criticality_recorded,
    "documented_exceptions": _documented_exceptions,
    "patch_cycle": _patch_cycle,
    "critical_out_of_cycle": _critical_out_of_cycle,
    "component_inventory": _component_inventory,
    "sbom_elements": _sbom_elements,
    "component_support": _component_support,
    "component_vulnerabilities": _component_vulnerabilities,
    "lifecycle_metrics": _lifecycle_metrics,
    "poam_plans": _poam_plans,
    "conmon_snapshot": _conmon_snapshot,
}


def combine(results):
    """
    One (status, summary) from several rules' results: Gap when any is a gap, Evidence Present when any is present and
    none is a gap, Not Applicable otherwise; the distinct summaries joined in rule order (rules that read the same
    missing record say so once).
    """
    found = {status for status, _summary in results}
    status = next((s for s in (EuStatus.GAP, EuStatus.EVIDENCE_PRESENT) if s in found), EuStatus.NOT_APPLICABLE)
    return status, " ".join(dict.fromkeys(str(summary) for _status, summary in results))


def automatic(control, f, evaluated=None):
    """
    (status, summary) of ``control`` from the facts; Manual when it has no rule. ``evaluated`` ({rule: result}) reuses
    results already computed from the same facts. A control with one rule (every CRA and DORA control) gets that rule's
    result unchanged.
    """
    if control.manual:
        return EuStatus.MANUAL, _("No DefectDojo record shows this; an assessor reviews it.")
    evaluated = evaluated if evaluated is not None else {}
    results = [evaluated[rule] if rule in evaluated else RULES[rule](f) for rule in control.rules]
    return results[0] if len(results) == 1 else combine(results)


# Evidence --------------------------------------------------------------------------------------------------------------

def _override_dict(override):
    if override is None:
        return None
    by = override.updated_by or override.created_by
    return {"status": override.status, "label": str(EuOverrideStatus(override.status).label),
            "justification": override.justification, "reference": override.reference,
            "catalog_version": override.catalog_version,
            "by": by.username if by else "", "at": override.updated.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}


def evidence(user, product, catalog, now=None):
    """
    ``product``'s evidence against ``catalog`` as plain data: the catalog, its facts, and one row per control with the
    automatic status, the override (or None) and the assessor status (the override's, else the automatic one), plus
    counts. The caller has checked view permission and that the catalog applies.
    """
    now = now or timezone.now()
    profile = regulatory.profile_of(product)
    f = facts(user, product, profile, now)
    if catalog.extra_facts:
        f = {**f, **catalog.extra_facts(user, product, profile, now)}
    overrides = {row.control_id: row for row in EuEvidenceOverride.objects.filter(product=product, catalog=catalog.key)
                 .select_related("created_by", "updated_by")}
    controls = []
    counts = {"automatic": dict.fromkeys(EuStatus.values, 0), "assessor": dict.fromkeys(EuStatus.values, 0),
              "overridden": 0}
    for control in catalog.controls:
        status, summary = automatic(control, f)
        override = _override_dict(overrides.get(control.id))
        assessor = override["status"] if override else status
        counts["automatic"][status] += 1
        counts["assessor"][assessor] += 1
        counts["overridden"] += override is not None
        controls.append({"id": control.id, "family": str(control.family), "reference": str(control.reference),
                         "summary": str(control.summary), "rule": control.rule,
                         "automatic": {"status": status, "label": str(EuStatus(status).label), "summary": str(summary)},
                         "override": override, "assessor_status": assessor,
                         "assessor_label": str(EuStatus(assessor).label)})
    data = {"catalog": catalog.key, "catalog_name": str(catalog.name), "regulation": str(catalog.regulation),
            "catalog_version": catalog.version, "source_url": catalog.source_url,
            "asset": {"id": product.id, "name": product.name}, "facts": f, "controls": controls, "counts": counts,
            "notice": str(NOTICES[catalog.group])}
    if catalog.score:
        data["score"] = catalog.score(data)
    return data


def with_tags(data):
    """The evidence or pack data with tag classes and family groups for the templates (never stored)."""
    families = {}
    for control in data["controls"]:
        row = {**control, "automatic_tag": EU_STATUS_TAG[control["automatic"]["status"]],
               "assessor_tag": EU_STATUS_TAG[control["assessor_status"]],
               "override_tag": EU_STATUS_TAG[control["override"]["status"]] if control["override"] else ""}
        families.setdefault(row["family"], []).append(row)
    counts = [{"status": status, "label": EuStatus(status).label, "tag": EU_STATUS_TAG[status],
               "automatic": data["counts"]["automatic"][status], "assessor": data["counts"]["assessor"][status]}
              for status in EuStatus.values]
    return {**data, "families": list(families.items()), "count_rows": counts}


# Overrides -------------------------------------------------------------------------------------------------------------

def save_override(product, catalog, control, values, user):
    """Create or update the override of ``control`` from validated ``values`` (OVERRIDE_FIELDS). The caller checks edit."""
    with transaction.atomic():
        override = (EuEvidenceOverride.objects.select_for_update()
                    .filter(product=product, catalog=catalog.key, control_id=control.id).first()
                    or EuEvidenceOverride(product=product, catalog=catalog.key, control_id=control.id, created_by=user))
        for name in OVERRIDE_FIELDS:
            if name in values:
                setattr(override, name, values[name])
        override.catalog_version = catalog.version
        override.updated_by = user
        override.full_clean()
        override.save()
    return override


def clear_override(product, catalog, control):
    """Remove the override (pghistory keeps the deleted row in the Audit Log). The caller checks edit."""
    EuEvidenceOverride.objects.filter(product=product, catalog=catalog.key, control_id=control.id).delete()


# Packs -----------------------------------------------------------------------------------------------------------------

def generate_pack(user, product, catalog, now=None):
    """Freeze ``product``'s evidence against ``catalog`` now into a new pack. The caller checks edit."""
    now = now or timezone.now()
    data = evidence(user, product, catalog, now)
    data["generated_at"] = now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    data["generated_by"] = user.username
    return EuEvidencePack.objects.create(product=product, catalog=catalog.key, catalog_version=catalog.version,
                                         generated_at=now, generated_by=user, data=data)


def packs(product, catalog_key, limit=MAX_EU_PACKS_LISTED):
    return list(EuEvidencePack.objects.filter(product=product, catalog=catalog_key).select_related("generated_by")
                .defer("data").order_by("-generated_at", "-id")[:limit])


def visible_pack_or_none(user, pack_id, keys=EU_KEYS):
    """The pack, if it is of one of the catalogs ``keys`` (EU by default) and ``user`` may view its asset now."""
    return (EuEvidencePack.objects.select_related("product", "generated_by")
            .filter(id=pack_id, catalog__in=keys,
                    product__in=queries.viewable_products(user).order_by().values("id")).first())


def group_of(catalog_key):
    if catalog_key in EU_KEYS:
        return "eu"
    if catalog_key in CMMC_KEYS:
        return "cmmc"
    return "fda" if catalog_key in FDA_KEYS else "cert"


def pack_filename(pack):
    name = slugify(pack.product.name)[:60] or pack.product_id
    return f"{PACK_FILE_PREFIXES[group_of(pack.catalog)]}-{pack.catalog}-{name}-{pack.generated_at.astimezone(UTC):%Y%m%d-%H%M%S}.xlsx"


def _flatten(values, prefix=""):
    """[(dotted name, value)] for nested fact dictionaries, in key order."""
    rows = []
    for name, value in values.items():
        if isinstance(value, dict):
            rows.extend(_flatten(value, f"{prefix}{name}."))
        else:
            rows.append((f"{prefix}{name}", "" if value is None else value))
    return rows


def workbook_sheets(pack):
    """The pack as {sheet title: rows}: Summary, Controls and Facts, all from the frozen JSON (bounded by the catalog)."""
    data = pack.data
    counts = data["counts"]
    summary = [
        (PACK_TITLES[group_of(pack.catalog)],),
        (_("Catalog"), data["catalog_name"]),
        (_("Regulation"), data["regulation"]),
        (_("Catalog Version"), data["catalog_version"]),
        (_("Source"), data["source_url"]),
        (_("Asset"), data["asset"]["name"]),
        (_("Asset ID"), data["asset"]["id"]),
        (_("Generated At (UTC)"), data["generated_at"]),
        (_("Generated By"), data["generated_by"]),
        (_("Controls"), len(data["controls"])),
        (_("Overridden by an Assessor"), counts["overridden"]),
        *((_("Automatic: %(status)s") % {"status": EuStatus(status).label}, counts["automatic"][status])
          for status in EuStatus.values),
        *((_("Assessor: %(status)s") % {"status": EuStatus(status).label}, counts["assessor"][status])
          for status in EuStatus.values),
        (_("What This Is"), data["notice"]),
    ]
    controls = [(_("Control"), _("Family"), _("Reference"), _("Summary"), _("Automatic Status"), _("Automatic Evidence"),
                 _("Override Status"), _("Justification"), _("Reference (Override)"), _("Overridden By"),
                 _("Overridden At (UTC)"), _("Assessor Status"))]
    for row in data["controls"]:
        override = row["override"] or {}
        controls.append((row["id"], row["family"], row["reference"], row["summary"], row["automatic"]["label"],
                         row["automatic"]["summary"], override.get("label", ""), override.get("justification", ""),
                         override.get("reference", ""), override.get("by", ""), override.get("at", ""),
                         row["assessor_label"]))
    fact_rows = [(_("Fact"), _("Value"))]
    fact_rows.extend(_flatten(data["facts"]))
    sheets = {"Summary": summary, "Controls": controls, "Facts": fact_rows}
    if "score" in data:
        sheets["Score"] = _score_rows(data["score"])
    return sheets


def _score_rows(score):
    """A catalog score (the CMMC estimate) as Measure/Value rows, then each requirement's points and result."""
    measures = {name: ", ".join(value) if isinstance(value, list) else value
                for name, value in _flatten({key: value for key, value in score.items() if key != "rows"})}
    rows = [(_("Measure"), _("Value")), *measures.items(), (), (_("Requirement"), _("Points"), _("Result"))]
    rows.extend((row["id"], row["points"], row["result"]) for row in score["rows"])
    return rows


def build_workbook(pack) -> bytes:
    """The pack's workbook (xlsx), every text cell stored as text. Built on demand; writes nothing."""
    from openpyxl import Workbook  # noqa: PLC0415 -- heavy import, only here
    from openpyxl.styles import Font  # noqa: PLC0415

    from dojo.utils_spreadsheet import store_cells_as_text  # noqa: PLC0415

    workbook = Workbook()
    workbook.remove(workbook.active)
    for title, rows in workbook_sheets(pack).items():
        sheet = workbook.create_sheet(title)
        for row in rows:
            sheet.append([value if isinstance(value, int | float) and not isinstance(value, bool) else str(value)
                          for value in row])
        for cell in sheet[1]:
            cell.font = Font(bold=True)
    store_cells_as_text(workbook)
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def check_catalog(catalog_key, profile):
    """The catalog, if it exists and applies to the profile's asset; ValidationError otherwise."""
    catalog = eu_catalogs.get(catalog_key)
    if catalog is None or catalog.key not in catalogs_for(profile):
        raise ValidationError(_("This catalog does not apply to the asset."))
    return catalog
