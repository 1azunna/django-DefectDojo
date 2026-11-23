"""
Supply Chain Security findings through the OSS importer path (spec: ai-sensei.md "Supply Chain Security", Findings).

Per asset, one Critical finding per component a malicious-package record names, written as a JSON report and imported
by ``import_scan`` (first time) or ``reimport_scan`` with ``close_old_findings=True`` into one "Supply Chain Security"
test of the asset's "Supply Chain Security" engagement. The importers match on ``unique_id_from_tool`` (BaseImporter's
``determine_deduplication_algorithm`` seam, "Overridden in Pro"), so a changed record updates the same finding and no
OSS setting changes.
"""
import json
from datetime import timedelta

import crum
from django.core.files.base import ContentFile
from django.db import connection, transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.importers.services import import_scan, reimport_scan
from dojo.models import Dojo_User, Engagement, Finding, Product, Test
from dojo.pro.archived import live
from dojo.pro.attack_surface.purl import purl
from dojo.pro.connectors.importers import ConnectorImporter, ConnectorReImporter
from dojo.pro.supply_chain.constants import (
    ENGAGEMENT_NAME,
    FINDING_SEVERITY,
    OSV_RECORD_URL,
    PURL_TYPES,
    SCAN_TYPE,
)
from dojo.pro.supply_chain.matching import components_of, find_matches, normalize

DEDUPLICATION = "unique_id_from_tool"
DETAILS_EXCERPT = 1500


class SupplyChainImporter(ConnectorImporter):
    def determine_deduplication_algorithm(self):
        return DEDUPLICATION


class SupplyChainReImporter(ConnectorReImporter):
    def determine_deduplication_algorithm(self):
        return DEDUPLICATION


def component_purl(component):
    """The Package URL of a component (Maven ``group:artifact`` as namespace and name; npm scope as namespace)."""
    purl_type = PURL_TYPES[component.ecosystem]
    name = component.name
    if component.ecosystem == "Maven" and ":" in name:
        namespace, name = name.split(":", 1)
        return purl(purl_type, namespace, name, component.version)
    return purl(purl_type, "", name, component.version)


def unique_id(component):
    return f"supply-chain:malicious:{component.ecosystem}:{normalize(component.ecosystem, component.name)}@{component.version}"


def report_rows(matches):
    """The report: one row per matched component, in Package URL order."""
    rows = []
    for component, records in sorted(matches.items(), key=lambda item: component_purl(item[0])):
        package_url = component_purl(component)
        ids = [record.osv_id for record in records]
        aliases = sorted({alias for record in records for alias in record.aliases or ()} - set(ids))
        lines = [_("The component %(purl)s is named by %(count)s OSSF malicious-package record(s). Treat the package "
                   "as malicious: anything that installed it may be compromised.")
                 % {"purl": package_url, "count": len(records)}]
        for record in records:
            lines.append(f"{record.osv_id}: {record.summary}".strip())
            if record.details:
                lines.append(record.details[:DETAILS_EXCERPT])
            lines.append(OSV_RECORD_URL + record.osv_id)
        if aliases:
            lines.append(_("Aliases: %(aliases)s") % {"aliases": ", ".join(aliases)})
        rows.append({
            "title": str(_("Malicious Package: %(purl)s") % {"purl": package_url})[:511],
            "description": "\n\n".join(map(str, lines)),
            "mitigation": str(_("Remove the package, rotate any credentials the environments that installed it could "
                                "reach, and rebuild from a clean state.")),
            "references": "\n".join(OSV_RECORD_URL + osv_id for osv_id in ids),
            "component_name": component.name[:500],
            "component_version": component.version[:100],
            "vulnerability_ids": ids + aliases,
            "unique_id_from_tool": unique_id(component)[:500],
        })
    return rows


class SupplyChainParser:

    """Reads the report this module writes (a JSON list of finding fields) into unsaved findings."""

    def get_scan_types(self):
        return [SCAN_TYPE]

    def get_label_for_scan_types(self, scan_type):
        return SCAN_TYPE

    def get_description_for_scan_types(self, scan_type):
        return str(_("Components an OSSF malicious-package record names."))

    def get_findings(self, scan_file, test):
        content = scan_file.read()
        findings = []
        for row in json.loads(content.decode("utf-8") if isinstance(content, bytes) else content):
            finding = Finding(test=test, title=row["title"], severity=FINDING_SEVERITY, description=row["description"],
                              mitigation=row["mitigation"], references=row["references"],
                              component_name=row["component_name"], component_version=row["component_version"],
                              unique_id_from_tool=row["unique_id_from_tool"], static_finding=True,
                              dynamic_finding=False)
            finding.unsaved_vulnerability_ids = row["vulnerability_ids"]
            findings.append(finding)
        return findings


def supply_chain_engagement(product, user, *, create):
    """The asset's Supply Chain Security engagement (the oldest of that name), created on first need."""
    engagement = Engagement.objects.filter(product=product, name=ENGAGEMENT_NAME).order_by("id").first()
    if engagement is not None or not create:
        return engagement
    today = timezone.now().date()
    return Engagement.objects.create(
        name=ENGAGEMENT_NAME, product=product, engagement_type="CI/CD", status="In Progress", active=True,
        lead=user, target_start=today, target_end=today + timedelta(days=365),
        description=str(_("Findings raised by Supply Chain Security for components a malicious-package record names.")))


def sync_findings(product, rows, user):
    """Import (first time) or reimport (with close-old) the asset's report; None when there is nothing to do."""
    engagement = supply_chain_engagement(product, user, create=bool(rows))
    test = None if engagement is None else (
        Test.objects.filter(engagement=engagement, test_type__name=SCAN_TYPE).order_by("id").first())
    if test is None and not rows:
        return None
    report = ContentFile(json.dumps(rows).encode("utf-8"), name="supply-chain.json")
    options = {"user": user, "scan_file": report, "scan_type": SCAN_TYPE, "parser": SupplyChainParser(),
               "minimum_severity": "Info", "environment": "Development", "auto_create_context": True}
    with crum.impersonate(user):
        if test is not None:
            return reimport_scan(test=test, close_old_findings=True, reimporter_class=SupplyChainReImporter, **options)
        return import_scan(engagement=engagement, test_title=SCAN_TYPE, active=True, verified=False,
                           importer_class=SupplyChainImporter, **options)


def _lock_asset(product_id):
    """
    A transaction lock per asset: two evaluations of one asset run one after the other, so the first-time
    get-or-create of its engagement and test makes one of each (the asset row itself is not locked).
    """
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", [f"pro_supply_chain:asset:{product_id}"])


def evaluate_asset(product, user):
    """Match the asset's components and raise or close its Supply Chain Security findings."""
    with transaction.atomic():
        _lock_asset(product.id)
        components, _not_checked = components_of(product.id)
        return sync_findings(product, report_rows(find_matches(components)), user)


def assets_to_evaluate(product_ids=None):
    """Ids of the assets to evaluate: the given ones, or every live asset with a component or a Supply Chain test."""
    from dojo.pro.attack_surface.models import DependencyAsset  # noqa: PLC0415 -- app registry

    products = live(Product.objects.all())
    if product_ids is not None:
        return list(products.filter(id__in=product_ids).order_by("id").values_list("id", flat=True))
    with_components = (live(Finding.objects.filter(active=True)).exclude(component_name__isnull=True)
                       .exclude(component_name="").exclude(test__test_type__name=SCAN_TYPE)
                       .values("test__engagement__product_id"))
    return list(products.filter(Q(id__in=with_components) | Q(id__in=DependencyAsset.objects.values("product_id"))
                                | Q(id__in=Test.objects.filter(test_type__name=SCAN_TYPE)
                                    .values("engagement__product_id")))
                .order_by("id").values_list("id", flat=True))


def run_user(user_id):
    """The user the findings are attributed to: ``user_id`` when active, else the active superuser with the lowest id."""
    users = Dojo_User.objects.filter(is_active=True)
    if user_id is not None:
        found = users.filter(id=user_id).first()
        if found is not None:
            return found
    return users.filter(is_superuser=True).order_by("id").first()
