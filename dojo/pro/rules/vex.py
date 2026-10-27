"""
OpenVEX export (https://openvex.dev, spec v0.2.0) of the findings a user is authorized to view.

Statuses come from DefectDojo's own status flags, never from heuristics:

=====================================  =====================  ==============================================
Finding                                 VEX status             statement detail
=====================================  =====================  ==============================================
false positive                          not_affected           impact_statement: marked a false positive
out of scope                            not_affected           impact_statement: marked out of scope
mitigated (is_mitigated)                fixed
risk accepted                           affected               action_statement: risk accepted, no fix planned
active, under review / not verified     under_investigation
active, verified                        affected               action_statement: the finding's mitigation
other inactive                          under_investigation
=====================================  =====================  ==============================================

No ``justification`` is emitted: DefectDojo does not record which of the OpenVEX justifications applies, so
``not_affected`` statements carry an ``impact_statement`` instead (the spec allows either). Duplicates are
left out (their original carries the statement). A statement needs a vulnerability id, so findings without
one are counted and skipped. Products are the DefectDojo asset (its URL as ``@id``); the affected component
is a subcomponent identified by its package URL when the scanner reported one (a ``component_name`` that is a
``pkg:`` PURL). Otherwise no identifier is invented: the component's name and version go in status_notes.
"""
from __future__ import annotations

import uuid
from collections import Counter

from django.conf import settings
from django.urls import reverse
from django.utils import timezone

from dojo.models import System_Settings

CONTEXT = "https://openvex.dev/ns/v0.2.0"
STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
MAX_STATEMENTS = 50_000


def vex_status(finding):
    if finding.false_p:
        return "not_affected", {"impact_statement": "Marked as a false positive in DefectDojo."}
    if finding.out_of_scope:
        return "not_affected", {"impact_statement": "Marked as out of scope in DefectDojo."}
    if finding.is_mitigated:
        return "fixed", {}
    if finding.risk_accepted:
        return "affected", {"action_statement": "Risk accepted in DefectDojo; no remediation is planned."}
    if finding.active and finding.verified and not finding.under_review:
        mitigation = (finding.mitigation or "").strip()
        return "affected", {"action_statement": mitigation[:2000] if mitigation else
                            "Remediation is tracked in DefectDojo; no mitigation has been recorded."}
    return "under_investigation", {}


def _site(path):
    return settings.SITE_URL.rstrip("/") + path


def _component(finding):
    """({"@id": purl} | None, status note) for the finding's component."""
    name = (finding.component_name or "").strip()
    if not name:
        return None, ""
    if name.startswith("pkg:"):
        return {"@id": name, "identifiers": {"purl": name}}, ""
    version = (finding.component_version or "").strip()
    return None, f"Component: {name}@{version}" if version else f"Component: {name}"


def export_queryset(findings):
    return (findings.filter(duplicate=False)
            .select_related("test__engagement__product")
            .prefetch_related("vulnerability_references__vulnerability")
            .order_by("id"))


def build_document(findings, *, author=None):
    """Return (document, counts) for an already-authorized Finding queryset."""
    system_settings = System_Settings.objects.get()
    author = author or (system_settings.team_name or "DefectDojo")
    counts = Counter()
    statements = []
    for finding in export_queryset(findings).iterator(chunk_size=2000):
        ids = finding.vulnerability_ids
        if not ids:
            counts["skipped_no_vulnerability_id"] += 1
            continue
        if len(statements) >= MAX_STATEMENTS:
            counts["skipped_limit"] += 1
            continue
        status, detail = vex_status(finding)
        counts[status] += 1
        product = finding.test.engagement.product
        product_entry = {"@id": _site(reverse("view_product", args=(product.id,))), "name": product.name}
        sub, note = _component(finding)
        if sub:
            product_entry["subcomponents"] = [sub]
        if note:
            detail = {**detail, "status_notes": note}
        statement = {
            "vulnerability": {"name": ids[0], **({"aliases": ids[1:]} if len(ids) > 1 else {})},
            "products": [product_entry],
            "status": status,
            "timestamp": (finding.last_status_update or timezone.now()).isoformat(),
            **detail,
        }
        statements.append(statement)
    document = {
        "@context": CONTEXT,
        "@id": f"urn:uuid:{uuid.uuid4()}",
        "author": author,
        "role": "Document Creator",
        "timestamp": timezone.now().isoformat(),
        "version": 1,
        "tooling": "DefectDojo",
        "statements": statements,
    }
    return document, counts


def status_counts(findings):
    """VEX status counts for the export preview (one grouped query, no rows loaded)."""
    from django.db.models import Count, Q  # noqa: PLC0415

    has_id = (Q(cve__isnull=False) & ~Q(cve="")) | Q(vulnerability_references__isnull=False)
    base = findings.filter(duplicate=False)
    with_id = base.filter(id__in=base.filter(has_id).values("id"))
    agg = with_id.aggregate(
        not_affected=Count("id", filter=Q(false_p=True) | Q(out_of_scope=True)),
        fixed=Count("id", filter=Q(false_p=False, out_of_scope=False, is_mitigated=True)),
        accepted=Count("id", filter=Q(false_p=False, out_of_scope=False, is_mitigated=False, risk_accepted=True)),
        verified=Count("id", filter=Q(false_p=False, out_of_scope=False, is_mitigated=False, risk_accepted=False,
                                      active=True, verified=True, under_review=False)),
        total=Count("id"),
    )
    affected = agg["accepted"] + agg["verified"]
    under = agg["total"] - agg["not_affected"] - agg["fixed"] - affected
    return {"not_affected": agg["not_affected"], "affected": affected, "fixed": agg["fixed"],
            "under_investigation": under, "total": agg["total"],
            "skipped_no_vulnerability_id": base.count() - agg["total"]}
