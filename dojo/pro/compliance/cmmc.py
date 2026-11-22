"""
Federal Compliance part B (PRO-FEATURE-MAP 6.8): each asset's evidence against the CMMC Level 2 catalog of
dojo.pro.compliance.cmmc_catalog (the 110 NIST SP 800-171 Rev. 2 requirements) with an estimated score, and its
NIST SP 800-53 Rev. 5 coverage.

Both are part of Federal Compliance (``fedramp.federal_enabled``) and need no Regulatory Profile; they apply to every
live asset the viewer may view, tracked for POA&M or not. Evidence, overrides and packs are the shared engine's
(dojo.pro.compliance.eu). The CMMC rules ``poam_plans`` and ``conmon_snapshot`` read the facts ``extra_facts`` adds:
the asset's POA&M items as the viewer sees them and its latest ConMon snapshot (part A).

The score follows the CMMC Scoring Methodology (32 CFR 170.24) on DefectDojo's evidence: a requirement is Met, Not
Met or N/A from its assessor override, else from its automatic status, and Not Assessed when neither answers it (a
Manual requirement without an override, or an automatic Not Applicable: only an assessor makes a requirement N/A).
The estimate subtracts the points of every Not Met and every Not Assessed requirement from 110, so nothing unanswered
counts as Met; ``upper`` is the score if every Not Assessed requirement turned out Met. No partial credit is applied.
The 32 CFR 170.21(a)(2) POA&M conditions are evaluated on the estimate.

Coverage lists the 800-53 controls of ``cmmc_catalog.COVERAGE`` with the evidence rules that answer each (evaluated
once from one set of facts), the CMMC requirements NIST's Appendix D maps to it and the controls of the other catalogs
in effect for the asset that read the same rules, each with its assessor status. Every read is a fixed number of
queries. Nothing here decides a CMMC assessment, status or certification, an SPRS score or 800-53 compliance: it
shows the evidence DefectDojo records against the requirement identifiers, for the assessor.
"""
from datetime import UTC

from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext_lazy

from dojo.pro.compliance import certification, eu, fedramp, regulatory
from dojo.pro.compliance.constants import (
    CMMC_CONDITIONAL_RATIO,
    CMMC_MAXIMUM_SCORE,
    EU_STATUS_TAG,
    CmmcCatalog,
    EuStatus,
)
from dojo.pro.compliance.models import ComplianceSettings, EuEvidenceOverride, PoamSnapshot

CMMC = "cmmc"
CMMC_KEYS = tuple(CmmcCatalog.values)
MET = "met"
NOT_MET = "not_met"
NOT_APPLICABLE = "not_applicable"
NOT_ASSESSED = "not_assessed"
RESULTS = (MET, NOT_MET, NOT_APPLICABLE, NOT_ASSESSED)
RESULT_LABELS = {MET: gettext_lazy("Met"), NOT_MET: gettext_lazy("Not Met"), NOT_APPLICABLE: gettext_lazy("N/A"),
                 NOT_ASSESSED: gettext_lazy("Not Assessed")}
RESULT_TAGS = {MET: "dd-tag--ok", NOT_MET: "dd-tag--danger", NOT_APPLICABLE: "dd-tag--neutral",
               NOT_ASSESSED: "dd-tag--info"}
SCORE_NOTICE = gettext_lazy(
    "This score is an estimate from DefectDojo evidence and assessor overrides, not an official SPRS score. It follows "
    "the point values of 32 CFR 170.24, counts a requirement nobody has answered as Not Assessed and subtracts its "
    "points, and applies no partial credit. It is not sent anywhere and does not decide a CMMC assessment, status or "
    "certification.")
COVERAGE_NOTICE = gettext_lazy(
    "Each row is a NIST SP 800-53 control that vulnerability management records can speak to, with the DefectDojo "
    "evidence that answers it. CMMC requirements are linked by NIST SP 800-171 Appendix D; the other catalogs' controls "
    "are linked because they read the same evidence, not by an official crosswalk. It shows evidence for an assessor and "
    "does not decide whether a control is implemented.")


def federal_enabled(settings=None) -> bool:
    return fedramp.federal_enabled(settings)


# Facts -----------------------------------------------------------------------------------------------------------------

def extra_facts(user, product, profile, now=None):
    """
    The facts only the CMMC catalog's rules read (``Catalog.extra_facts``): whether the asset is tracked for POA&M,
    its open, overdue and plan-less open items as the viewer sees them, and its latest ConMon snapshot. ``profile`` (the
    Regulatory Profile) is not read. Plain values: they are frozen into packs. At most four queries.
    """
    now = now or timezone.now()
    today = timezone.localdate(now)
    poam = {"tracked": False, "open": 0, "overdue": 0, "without_plan": 0}
    conmon = {"latest_generated_at": None, "latest_period": None, "days_since": None}
    if fedramp.tracked(fedramp.profile_of(product)):
        measured = fedramp.counts(user, [product.id], today).get(product.id, {"open": 0, "overdue": 0})
        without_plan = (fedramp.poam_findings(user, product).filter(fedramp.OPEN_Q)
                        .filter(Q(pro_poam_detail__isnull=True) | Q(pro_poam_detail__remediation_plan=""))
                        .order_by().count())
        poam = {"tracked": True, "open": measured["open"], "overdue": measured["overdue"], "without_plan": without_plan}
        latest = (PoamSnapshot.objects.filter(product=product).order_by("-generated_at", "-id")
                  .values_list("generated_at", "period").first())
        if latest is not None:
            generated_at, period = latest
            conmon = {"latest_generated_at": generated_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "latest_period": period.strftime("%Y-%m"), "days_since": (now - generated_at).days}
    return {"poam": poam, "conmon": conmon}


# Score -----------------------------------------------------------------------------------------------------------------

def result_of(row):
    """A requirement's result from an evidence row: its override if set, else its automatic status (see the module)."""
    override = row.get("override")
    status = override["status"] if override else row["automatic"]["status"]
    if status == EuStatus.EVIDENCE_PRESENT:
        return MET
    if status == EuStatus.GAP:
        return NOT_MET
    return NOT_APPLICABLE if override and status == EuStatus.NOT_APPLICABLE else NOT_ASSESSED


def score(data):
    """
    The estimated score of CMMC evidence ``data`` (live or a pack's) as plain values: the maximum, the estimate, the
    upper end, the result counts, the points subtracted per result, whether the system security plan is not Met, the
    32 CFR 170.21(a)(2) POA&M conditions on the estimate, the notice and one row per requirement (points and result).
    """
    from dojo.pro.compliance import cmmc_catalog  # noqa: PLC0415 -- lazy import, cmmc_catalog imports this module

    rows = []
    results = dict.fromkeys(RESULTS, 0)
    points = {NOT_MET: 0, NOT_ASSESSED: 0}
    over_one_point, never_on_poam = [], []
    for row in data["controls"]:
        result, value = result_of(row), cmmc_catalog.points(row["id"])
        rows.append({"id": row["id"], "points": value, "result": result})
        results[result] += 1
        if result in points:
            points[result] += value
            if value > 1:
                over_one_point.append(row["id"])
            if row["id"] in cmmc_catalog.NOT_ON_POAM:
                never_on_poam.append(row["id"])
    estimate = CMMC_MAXIMUM_SCORE - points[NOT_MET] - points[NOT_ASSESSED]
    ratio_holds = estimate / CMMC_MAXIMUM_SCORE >= CMMC_CONDITIONAL_RATIO
    return {
        "maximum": CMMC_MAXIMUM_SCORE,
        "estimate": estimate,
        "upper": CMMC_MAXIMUM_SCORE - points[NOT_MET],
        "results": results,
        "points": points,
        "ssp_not_met": any(row["id"] == cmmc_catalog.SYSTEM_SECURITY_PLAN and row["result"] in points for row in rows),
        "poam": {"ratio_holds": ratio_holds, "over_one_point": over_one_point, "never_on_poam": never_on_poam,
                 "holds": ratio_holds and not over_one_point and not never_on_poam},
        "notice": str(SCORE_NOTICE),
        "rows": rows,
    }


def with_results(data):
    """The evidence or pack data with each requirement's points and result for the templates (never stored)."""
    by_id = {row["id"]: row for row in data["score"]["rows"]}
    controls = [{**row, "points": by_id[row["id"]]["points"], "result": by_id[row["id"]]["result"],
                 "result_label": str(RESULT_LABELS[by_id[row["id"]]["result"]]),
                 "result_tag": RESULT_TAGS[by_id[row["id"]]["result"]]} for row in data["controls"]]
    counts = [{"result": result, "label": RESULT_LABELS[result], "tag": RESULT_TAGS[result],
               "count": data["score"]["results"][result]} for result in RESULTS]
    return {**data, "controls": controls, "result_rows": counts}


# Coverage --------------------------------------------------------------------------------------------------------------

def coverage_catalogs(profile, settings=None):
    """
    The catalogs Coverage reads for the asset of ``profile`` (its Regulatory Profile, saved or not): CMMC, then CRA and
    DORA while EU Evidence Packs is in effect and the profile puts the asset in their scope, ISO 27001, SOC 2 and NIS2
    while Certification Catalogs is in effect, and FDA section 524B while the FDA Cyber Device Pack is in effect and the
    profile marks the asset a cyber device.
    """
    from dojo.pro.compliance import cmmc_catalog, eu_catalogs, fda_catalog  # noqa: PLC0415 -- cmmc_catalog imports this module

    settings = settings or ComplianceSettings.load()
    eu_keys = eu.catalogs_for(profile) if eu.packs_enabled(settings) else []
    cert = certification.catalogs() if certification.catalogs_enabled(settings) else []
    fda = [fda_catalog.FDA524B] if regulatory.fda_fields_enabled(settings) and profile.is_cyber_device else []
    return [cmmc_catalog.CMMC_L2, *(eu_catalogs.get(key) for key in eu_keys), *cert, *fda]


def _status_dict(status, summary=None):
    found = {"status": status, "label": str(EuStatus(status).label), "tag": EU_STATUS_TAG[status]}
    if summary is not None:
        found["summary"] = str(summary)
    return found


def coverage(user, product, now=None):
    """
    ``product``'s NIST SP 800-53 coverage as plain data: one row per ``cmmc_catalog.COVERAGE`` control with its rules'
    results, a combined status (Manual without a rule), its CMMC requirements and the other catalogs' controls that
    read the same rules, each with its assessor status. The caller has checked that ``user`` may view the asset.
    """
    from dojo.pro.compliance import cmmc_catalog  # noqa: PLC0415 -- lazy import, cmmc_catalog imports this module

    now = now or timezone.now()
    profile = regulatory.profile_of(product)
    read = coverage_catalogs(profile)
    f = eu.facts(user, product, profile, now)
    for catalog in read:
        if catalog.extra_facts:
            f = {**f, **catalog.extra_facts(user, product, profile, now)}
    overrides = {(catalog, control_id): status for catalog, control_id, status in
                 EuEvidenceOverride.objects.filter(product=product, catalog__in=[c.key for c in read])
                 .order_by().values_list("catalog", "control_id", "status")}
    evaluated = {}

    def result(rule):
        if rule not in evaluated:
            evaluated[rule] = eu.RULES[rule](f)
        return evaluated[rule]

    def assessor(catalog, control):
        for rule in control.rules:
            result(rule)
        return overrides.get((catalog.key, control.id)) or eu.automatic(control, f, evaluated)[0]

    cmmc_l2, others = read[0], read[1:]
    rows = []
    for control in cmmc_catalog.COVERAGE:
        results = [result(rule) for rule in control.rules]
        status = eu.combine(results)[0] if results else EuStatus.MANUAL
        rows.append({
            "id": control.id, "family": str(control.family), "name": str(control.name), "summary": str(control.summary),
            **_status_dict(status),
            "rules": [{"rule": rule, "title": str(certification.RULE_TITLES[rule]),
                       **_status_dict(rule_status, summary)}
                      for rule, (rule_status, summary) in zip(control.rules, results, strict=True)],
            "cmmc": [{"id": requirement.id, "summary": str(requirement.summary),
                      "points": cmmc_catalog.points(requirement.id), **_status_dict(assessor(cmmc_l2, requirement))}
                     for requirement in (cmmc_l2.control(rid) for rid in control.cmmc)],
            "others": [{"catalog": catalog.key, "catalog_name": str(catalog.name), "id": other.id,
                        "reference": str(other.reference), **_status_dict(assessor(catalog, other))}
                       for catalog in others for other in catalog.controls if set(other.rules) & set(control.rules)],
        })
    return {"rows": rows, "catalogs": [{"key": c.key, "name": str(c.name)} for c in read], "facts": f,
            "version": cmmc_catalog.SP80053_VERSION, "source_url": cmmc_catalog.SP80053_URL,
            "notice": str(COVERAGE_NOTICE)}
