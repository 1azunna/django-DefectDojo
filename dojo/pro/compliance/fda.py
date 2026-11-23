"""
FDA Cyber Device Pack (PRO-FEATURE-MAP 6.7): each cyber device's evidence against the FD&C Act section 524B catalog of
dojo.pro.compliance.fda_catalog, its component inventory and a CycloneDX export of it, assessor overrides and dated
packs.

The feature is in effect while a superuser has turned on both the FDA Cyber Device Pack and Regulatory Profiles
(``fda_enabled``): the catalog applies to an asset whose Regulatory Profile marks it a cyber device, and its rules
read the profile. Otherwise the pages and the export are a 404 and the profile's FDA fields are hidden.

The component inventory is built from what the viewer may see, because Package Analysis (7.8) is not built: the
component name and version of the viewer's live findings on the asset (``get_authorized_findings``), and the Attack
Surface Dependency records of the asset's Organization tied to the asset or to one of those findings (their supplier,
author and support fields entered by hand or read from an imported SBOM, P7 7.7, with each field's source). One row per
package URL; a finding's component (``pkg:generic/<name>@<version>``) joins the one tied record of the same name and
version when there is exactly one. A row's finding counts are the larger of what its findings and its record's
finding ties show, never their sum, so no finding is counted twice. Everything is read in a fixed number of queries
and at most ``MAX_INVENTORY_COMPONENTS`` rows per source.

Evidence, overrides and packs are the shared engine's (dojo.pro.compliance.eu). Nothing here decides FDA clearance,
approval, compliance or submission readiness: it collects what DefectDojo records, for the manufacturer's submission
team or an assessor.
"""
import hashlib
import json
import uuid
from datetime import UTC

from django.core.exceptions import ValidationError
from django.db.models import Avg, Count, DateField, DurationField, ExpressionWrapper, F, OuterRef, Q, Subquery
from django.db.models.functions import Cast
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo import __version__ as dojo_version
from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.pro.archived import live
from dojo.pro.attack_surface.constants import SUPPORT_LEVEL_LABELS
from dojo.pro.attack_surface.models import Dependency, DependencyFinding, metadata_sources
from dojo.pro.attack_surface.purl import component_purl, finding_component_name, purl
from dojo.pro.compliance import queries, regulatory
from dojo.pro.compliance.constants import MAX_INVENTORY_COMPONENTS, FdaCatalog
from dojo.pro.compliance.models import ComplianceSettings, EuEvidencePack, RegulatoryProfile

FDA_KEYS = tuple(FdaCatalog.values)
SOURCE_FINDINGS = "findings"
SOURCE_RECORD = "dependency_record"
SPEC_VERSION = "1.6"
SERIAL_NAMESPACE = uuid.UUID("8b5c3f8e-6c1d-4f1e-9a57-2d0f6b3c9e41")  # fixed: same content, same serialNumber
PROPERTY_PREFIX = "defectdojo:"


def fda_enabled(settings=None) -> bool:
    """The FDA Cyber Device Pack is in effect: its own switch and Regulatory Profiles are both on."""
    return regulatory.fda_fields_enabled(settings or ComplianceSettings.load())


def cyber_device_ids():
    """Assets whose profile marks them a cyber device (an id subquery)."""
    return RegulatoryProfile.objects.filter(is_cyber_device=True).order_by().values("product_id")


def asset_rows(user):
    """The viewable live cyber devices with their profile and latest FDA pack time, by name (the page slices it)."""
    latest = (EuEvidencePack.objects.filter(product=OuterRef("pk"), catalog__in=FDA_KEYS)
              .order_by("-generated_at", "-id").values("generated_at")[:1])
    return (queries.viewable_products(user).filter(id__in=cyber_device_ids())
            .select_related("pro_regulatory_profile", "prod_type").annotate(latest_pack=Subquery(latest))
            .order_by("name", "id"))


def applies(profile) -> bool:
    return bool(profile.is_cyber_device)


# Inventory -------------------------------------------------------------------------------------------------------------

def _visible_findings(user, product):
    return live(get_authorized_findings(Permissions.Finding_View, user)).filter(test__engagement__product=product)


def _row(identity, name, group):
    return {"purl": purl(*identity), "type": identity[0], "group": group, "name": name, "version": identity[3],
            "supplier": "", "supplier_url": "", "author": "", "support_level": "", "support_level_label": "",
            "end_of_support": None, "metadata_source": {}, "sbom_recorded_at": None, "sources": [],
            "total_findings": 0, "active_findings": 0, "known_exploited": 0}


def _counts_into(row, counts):
    """Keep the larger of each finding count: one finding may be both tied to a record and name its component."""
    for name in ("total_findings", "active_findings", "known_exploited"):
        row[name] = max(row[name], counts[name])


def inventory(user, product, limit=MAX_INVENTORY_COMPONENTS):
    """
    ``product``'s component inventory as the viewer sees it: {"components": [rows sorted by name, version and pURL],
    "truncated": bool}. The caller has checked that ``user`` may view the asset. Four queries.
    """
    findings = _visible_findings(user, product)

    def counted(prefix=""):
        return {"total_findings": Count(f"{prefix}id", distinct=True),
                "active_findings": Count(f"{prefix}id", distinct=True, filter=Q(**{f"{prefix}active": True})),
                "known_exploited": Count(f"{prefix}id", distinct=True,
                                         filter=Q(**{f"{prefix}active": True, f"{prefix}known_exploited": True}))}

    named = list(findings.exclude(component_name__isnull=True).exclude(component_name="").order_by()
                 .values("component_name", "component_version").annotate(**counted())
                 .order_by("component_name", "component_version")[:limit + 1])
    records = list(Dependency.objects.filter(organization_id=product.prod_type_id)
                   .filter(Q(asset_ties__product=product) | Q(finding_ties__finding__in=findings.values("id")))
                   .distinct().order_by("name", "version", "id")[:limit + 1])
    truncated = len(named) > limit or len(records) > limit
    named, records = named[:limit], records[:limit]
    ties = {row.pop("dependency_id"): row for row in
            DependencyFinding.objects.filter(dependency__in=[record.id for record in records],
                                             finding__in=findings.values("id"))
            .order_by().values("dependency_id").annotate(**counted("finding__"))}
    rows = {}
    by_name = {}
    for record in records:
        row = rows.get(record.purl)
        if row is None:
            row = rows[record.purl] = _row(record.identity, record.name, record.namespace)
        row.update(supplier=record.supplier_name, supplier_url=record.supplier_url, author=record.author,
                   support_level=record.support_level,
                   support_level_label=str(SUPPORT_LEVEL_LABELS.get(record.support_level, "")),
                   end_of_support=record.end_of_support_date.isoformat() if record.end_of_support_date else None,
                   metadata_source=metadata_sources(record),
                   sbom_recorded_at=record.sbom_recorded_at.isoformat() if record.sbom_recorded_at else None)
        if SOURCE_RECORD not in row["sources"]:
            row["sources"].append(SOURCE_RECORD)
        _counts_into(row, ties.get(record.id, {"total_findings": 0, "active_findings": 0, "known_exploited": 0}))
        key = (finding_component_name(record.purl_type, record.namespace, record.name), record.version)
        by_name.setdefault(key, set()).add(record.purl)
    for entry in named:
        name, version = entry["component_name"], entry["component_version"] or ""
        generic = component_purl(name, version)
        matches = by_name.get((name, version), set())
        target = generic if generic in rows else (next(iter(matches)) if len(matches) == 1 else generic)
        row = rows.get(target)
        if row is None:
            row = rows[target] = _row(("generic", "", name, version, "", ""), name, "")
        if SOURCE_FINDINGS not in row["sources"]:
            row["sources"].append(SOURCE_FINDINGS)
        _counts_into(row, entry)
    components = sorted(rows.values(), key=lambda row: (row["name"].lower(), row["version"], row["purl"]))[:limit]
    for row in components:
        row["known_vulnerable"] = row["active_findings"] > 0
    return {"components": components, "truncated": truncated}


def inventory_counts(data):
    """The inventory's counts, as frozen into packs and read by the rules."""
    components = data["components"]
    return {
        "components": len(components),
        "from_findings": sum(SOURCE_FINDINGS in row["sources"] for row in components),
        "from_records": sum(SOURCE_RECORD in row["sources"] for row in components),
        "with_supplier": sum(bool(row["supplier"]) for row in components),
        "with_version": sum(bool(row["version"]) for row in components),
        "with_support_level": sum(bool(row["support_level"]) for row in components),
        "with_end_of_support": sum(bool(row["end_of_support"]) for row in components),
        "with_active_findings": sum(row["known_vulnerable"] for row in components),
        "with_known_exploited": sum(row["known_exploited"] > 0 for row in components),
        "truncated": data["truncated"],
    }


# Facts -----------------------------------------------------------------------------------------------------------------

def _lifecycle(findings, today):
    counted = findings.order_by().aggregate(
        n_findings=Count("id"),
        n_mitigated=Count("id", filter=Q(is_mitigated=True)),
        n_critical_active=Count("id", filter=Q(active=True, severity="Critical")),
        n_critical_sla_breached=Count("id", filter=Q(active=True, severity="Critical", sla_expiration_date__lt=today)),
        mean_to_mitigate=Avg(ExpressionWrapper(Cast("mitigated", DateField()) - F("date"), output_field=DurationField()),
                             filter=Q(is_mitigated=True, mitigated__isnull=False)),
    )
    mean = counted["mean_to_mitigate"]
    return counted, (round(mean.total_seconds() / 86400, 1) if mean is not None else None)


def extra_facts(user, product, profile, now=None):
    """
    The facts only the FDA catalog's rules read (``Catalog.extra_facts``): the profile's FDA fields, critical findings
    past their SLA date, lifecycle metrics and the inventory counts. Plain values: they are frozen into packs.
    """
    now = now or timezone.now()
    counted, mean = _lifecycle(get_authorized_findings(Permissions.Finding_View, user)
                               .filter(test__engagement__product=product), timezone.localdate(now))
    return {
        "is_cyber_device": profile.is_cyber_device,
        "device_identifier": profile.device_identifier,
        "submission_stage": profile.submission_stage,
        "patch_cycle_days": profile.patch_cycle_days,
        "patch_cycle_rationale": profile.patch_cycle_rationale,
        "critical_active": counted["n_critical_active"],
        "critical_sla_breached": counted["n_critical_sla_breached"],
        "lifecycle": {"findings": counted["n_findings"], "mitigated": counted["n_mitigated"],
                      "mean_days_to_mitigate": mean},
        "inventory": inventory_counts(inventory(user, product)),
    }


# CycloneDX export ------------------------------------------------------------------------------------------------------

def _property(name, value):
    return {"name": PROPERTY_PREFIX + name, "value": str(value)}


def _component(row):
    component = {"type": "library", "bom-ref": row["purl"], "name": row["name"]}
    if row["group"]:
        component["group"] = row["group"]
    if row["version"]:
        component["version"] = row["version"]
    if row["supplier"] or row["supplier_url"]:
        component["supplier"] = {key: value for key, value in (("name", row["supplier"]),
                                                               ("url", [row["supplier_url"]] if row["supplier_url"]
                                                                else None)) if value}
    if row.get("author"):
        component["authors"] = [{"name": row["author"]}]
    component["purl"] = row["purl"]
    properties = [_property("source", ",".join(row["sources"]))]
    if row["support_level"]:
        properties.append(_property("support_level", row["support_level"]))
    if row["end_of_support"]:
        properties.append(_property("end_of_support", row["end_of_support"]))
    if row.get("metadata_source"):
        properties.append(_property("metadata_source", ",".join(f"{name}={source}" for name, source
                                                                in sorted(row["metadata_source"].items()))))
    properties += [_property("active_findings", row["active_findings"]),
                   _property("known_exploited_findings", row["known_exploited"]),
                   _property("known_vulnerable", str(row["known_vulnerable"]).lower())]
    component["properties"] = properties
    return component


def sbom(product, profile, data, now):
    """
    The inventory ``data`` as a CycloneDX 1.6 BOM (a dict): the asset as a ``device``, one ``library`` per row with its
    pURL as ``bom-ref``, and a dependency entry from the device to every component. The same inventory and time give
    the same document; ``serialNumber`` is derived from the content.
    """
    device_ref = f"defectdojo-asset-{product.id}"
    components = [_component(row) for row in data["components"]]
    device = {"type": "device", "bom-ref": device_ref, "name": product.name}
    if profile.device_identifier:
        device["properties"] = [_property("device_identifier", profile.device_identifier)]
    metadata = {
        "timestamp": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": {"components": [{"type": "application", "name": "DefectDojo", "version": dojo_version}]},
        "component": device,
        "properties": [_property("inventory_truncated", str(data["truncated"]).lower())],
    }
    body = {"metadata": metadata, "components": components,
            "dependencies": [{"ref": device_ref, "dependsOn": [component["bom-ref"] for component in components]}]}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()
    return {"bomFormat": "CycloneDX", "specVersion": SPEC_VERSION,
            "serialNumber": f"urn:uuid:{uuid.uuid5(SERIAL_NAMESPACE, digest)}", "version": 1, **body}


def sbom_bytes(document) -> bytes:
    return json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")


def check_catalog(catalog_key, profile):
    """The FDA catalog, if it exists and the profile marks the asset a cyber device; ValidationError otherwise."""
    from dojo.pro.compliance import fda_catalog  # noqa: PLC0415 -- lazy import, fda_catalog imports this module

    catalog = fda_catalog.get(catalog_key)
    if catalog is None or not applies(profile):
        raise ValidationError(_("This catalog does not apply to the asset."))
    return catalog
