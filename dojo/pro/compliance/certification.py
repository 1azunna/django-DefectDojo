"""
Certification Catalogs (PRO-FEATURE-MAP 6.6): each asset's evidence against the ISO/IEC 27001 Annex A, SOC 2 and NIS2
catalogs of dojo.pro.compliance.cert_catalogs, the Shared Evidence view, assessor overrides and dated packs.

The feature is in effect while a superuser has turned on both Certification Catalogs and Regulatory Profiles
(``catalogs_enabled``): the disclosure rules read the Regulatory Profile, and Shared Evidence lists the CRA and DORA
controls the profile puts the asset in scope of. Otherwise the pages are a 404.

Evidence, overrides and packs are the EU Evidence Packs engine's (dojo.pro.compliance.eu), so a rule reads the same
facts and gives the same result in every catalog. Shared Evidence evaluates each rule once for an asset and lists the
controls it answers across the catalogs that apply. Every catalog here applies to every asset the viewer may view:
DefectDojo holds no record of an organisation's certification or NIS2 status. Nothing here certifies or attests: a
status says what DefectDojo's records show for a control identifier, for an assessor to judge.
"""
from django.core.exceptions import ValidationError
from django.db.models import OuterRef, Subquery
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.pro.compliance import cert_catalogs, eu, eu_catalogs, fda_catalog, fedramp, queries, regulatory
from dojo.pro.compliance.constants import EU_STATUS_TAG, CertCatalog, EuOverrideStatus, EuStatus
from dojo.pro.compliance.models import ComplianceSettings, EuEvidenceOverride, EuEvidencePack

CERT_KEYS = tuple(CertCatalog.values)
SHARED_NOTICE = gettext_lazy("Each row is one piece of evidence DefectDojo records for this asset, evaluated once, with "
                             "the control identifiers it answers in each catalog. It shows evidence for an assessor; "
                             "it does not decide whether any control operates as intended.")
# What each evidence rule shows, as a Shared Evidence row title (our own wording; one per dojo.pro.compliance.eu.RULES).
RULE_TITLES = {
    "known_exploited_open": gettext_lazy("No open known-exploited finding"),
    "scanned": gettext_lazy("Scans and the components they name"),
    "sla_breaches": gettext_lazy("Remediation within SLA"),
    "cadence": gettext_lazy("Scan Cadence policies met"),
    "cvd_policy": gettext_lazy("Disclosure policy recorded"),
    "security_contact": gettext_lazy("Security contact recorded"),
    "disclosure": gettext_lazy("Disclosure policy or security contact recorded"),
    "support_period": gettext_lazy("Support period recorded"),
    "cra_vulnerability_reports": gettext_lazy("CRA vulnerability reports on time"),
    "cra_incident_reports": gettext_lazy("CRA incident reports on time"),
    "asset_identified": gettext_lazy("Critical or important function identified"),
    "patch_policy": gettext_lazy("SLA enforces critical and high remediation"),
    "weekly_scan": gettext_lazy("Tested in the last 7 days"),
    "yearly_test": gettext_lazy("Tested in the last 12 months"),
    "criticality_recorded": gettext_lazy("Business criticality recorded"),
    "documented_exceptions": gettext_lazy("Risk acceptances on record"),
    "patch_cycle": gettext_lazy("Routine update interval and its rationale recorded"),
    "critical_out_of_cycle": gettext_lazy("Critical findings fixed within SLA"),
    "component_inventory": gettext_lazy("Component inventory recorded"),
    "sbom_elements": gettext_lazy("Supplier and version recorded for every component"),
    "component_support": gettext_lazy("Support level recorded for every component"),
    "component_vulnerabilities": gettext_lazy("Findings listed per component"),
    "lifecycle_metrics": gettext_lazy("Remediation metrics from findings"),
    "poam_plans": gettext_lazy("POA&M items have plans and are on schedule"),
    "conmon_snapshot": gettext_lazy("ConMon snapshot in the last 31 days"),
}


def catalogs_enabled(settings=None) -> bool:
    """Certification Catalogs is in effect: its own switch and Regulatory Profiles are both on."""
    settings = settings or ComplianceSettings.load()
    return settings.regulatory_profiles_enabled and settings.certification_catalogs_enabled


def catalogs():
    """The certification catalogs, in a fixed order (ISO 27001, SOC 2, NIS2); each applies to every asset."""
    return [cert_catalogs.get(key) for key in CERT_KEYS]


def check_catalog(catalog_key):
    """The certification catalog, if it exists; ValidationError otherwise."""
    catalog = cert_catalogs.get(catalog_key)
    if catalog is None:
        raise ValidationError(_("This catalog does not exist."))
    return catalog


def asset_rows(user):
    """The live assets ``user`` may view with their latest certification pack time, by name (the page slices it)."""
    latest = (EuEvidencePack.objects.filter(product=OuterRef("pk"), catalog__in=CERT_KEYS)
              .order_by("-generated_at", "-id").values("generated_at")[:1])
    return (queries.viewable_products(user).select_related("prod_type").annotate(latest_pack=Subquery(latest))
            .order_by("name", "id"))


def shared_catalogs(profile, settings=None):
    """
    The catalogs Shared Evidence reads for the asset of ``profile``: CRA and DORA while EU Evidence Packs is in effect
    and the profile puts the asset in their scope, then ISO 27001, SOC 2 and NIS2, then FDA section 524B while the FDA
    Cyber Device Pack is in effect and the profile marks the asset a cyber device, then CMMC Level 2 while Federal
    Compliance is on.
    """
    from dojo.pro.compliance import cmmc_catalog  # noqa: PLC0415 -- lazy import, cmmc_catalog imports cmmc, which imports this module

    settings = settings or ComplianceSettings.load()
    eu_keys = eu.catalogs_for(profile) if eu.packs_enabled(settings) else []
    fda = [fda_catalog.FDA524B] if regulatory.fda_fields_enabled(settings) and profile.is_cyber_device else []
    cmmc = [cmmc_catalog.CMMC_L2] if fedramp.federal_enabled(settings) else []
    return [eu_catalogs.get(key) for key in eu_keys] + catalogs() + fda + cmmc


def shared_evidence(user, product, now=None):
    """
    ``product``'s Shared Evidence as plain data: one row per evidence rule that a control of an applicable catalog
    reads, with the rule's single result from one set of facts and every control it answers (catalog, id, reference,
    and the assessor override if one is set), plus the catalogs read. Controls without a rule are counted, not listed.
    The caller has checked that ``user`` may view the asset. A fixed number of queries whatever the records.
    """
    now = now or timezone.now()
    profile = regulatory.profile_of(product)
    read = shared_catalogs(profile)
    f = eu.facts(user, product, profile, now)
    for catalog in read:
        if catalog.extra_facts:
            f = {**f, **catalog.extra_facts(user, product, profile, now)}
    overrides = {(row.catalog, row.control_id): row
                 for row in EuEvidenceOverride.objects.filter(product=product, catalog__in=[c.key for c in read])}
    evaluated = {}
    rows = {}
    manual = dict.fromkeys((catalog.key for catalog in read), 0)
    for catalog in read:
        for control in catalog.controls:
            if control.manual:
                manual[catalog.key] += 1
                continue
            for rule in control.rules:
                if rule not in evaluated:
                    evaluated[rule] = eu.RULES[rule](f)
                    status, summary = evaluated[rule]
                    rows[rule] = {"rule": rule, "title": str(RULE_TITLES[rule]), "status": status,
                                  "label": str(EuStatus(status).label), "tag": EU_STATUS_TAG[status],
                                  "summary": str(summary), "controls": []}
                override = overrides.get((catalog.key, control.id))
                rows[rule]["controls"].append({
                    "catalog": catalog.key, "catalog_name": str(catalog.name), "group": catalog.group,
                    "id": control.id, "reference": str(control.reference), "summary": str(control.summary),
                    "override": ({"status": override.status, "label": str(EuOverrideStatus(override.status).label),
                                  "tag": EU_STATUS_TAG[override.status]} if override else None),
                })
    ordered = [rows[rule] for rule in eu.RULES if rule in rows]
    answered = {(c["catalog"], c["id"]) for row in ordered for c in row["controls"]}
    return {"rows": ordered, "catalogs": [{"key": c.key, "name": str(c.name), "group": c.group} for c in read],
            "facts": f, "answered": len(answered), "manual": sum(manual.values()), "manual_by_catalog": manual,
            "notice": str(SHARED_NOTICE)}


def shared_evidence_for(data, catalog_key):
    """
    The Shared Evidence page's view of ``data`` (from shared_evidence): its rows and counts for one read catalog, or
    for every catalog read when ``catalog_key`` is not one of them (``selected`` is then empty). Each count describes
    the rows shown, so a filtered page never reports the totals of the catalogs it hides.
    """
    catalog = next((c for c in data["catalogs"] if c["key"] == catalog_key), None)
    if catalog is None:
        return {"selected": "", "catalog": None, "rows": data["rows"], "answered": data["answered"],
                "manual": data["manual"], "catalogs": len(data["catalogs"])}
    rows = [{**row, "controls": [c for c in row["controls"] if c["catalog"] == catalog_key]} for row in data["rows"]]
    rows = [row for row in rows if row["controls"]]
    answered = {c["id"] for row in rows for c in row["controls"]}
    return {"selected": catalog_key, "catalog": catalog, "rows": rows, "answered": len(answered),
            "manual": data["manual_by_catalog"][catalog_key], "catalogs": 1}
