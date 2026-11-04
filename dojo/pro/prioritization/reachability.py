"""
Reachability evidence and resolved reachability.

Sources compete for each finding:

* **Scanner**: a parser sets ``finding.unsaved_reachability`` to the tool's raw value (one ``# Pro:`` line per
  parser, no mapping there). The importers hand it to ``dojo.pro.hooks.record_parser_extras``, the post-import
  event carries it, and ``tasks.process_import`` calls ``ingest``. ``SCAN_TYPE_MAPPERS`` turns the raw value into a
  verdict, keyed by scan type, which is also the verdict's source name. Only explicit values map: a false or
  missing value gives no verdict, and absence is never Unreachable.
* **API**: ``POST /api/v2/reachability/verdicts/`` (``api/views.py``).
* **Manual**: a person's verdict (``source="Manual"``), never swept or retracted.

``resolve`` picks the winner: the strongest verdict, then a manual verdict, then the higher confidence, then the
newest. Verdicts apply across the deduplication cluster (an original and the findings marked its duplicates).
``resolve_for`` writes the result to ``FindingRiskInputs``, which the engine scores. Only Celery tasks call the
functions that write.
"""
from __future__ import annotations

import json
import logging
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from dojo.pro.prioritization.constants import (
    MANUAL_SOURCE,
    REACHABILITY_DETAIL_MAX_BYTES,
    SCANNER_UNREACHABLE_CONFIDENCE,
    Reachability,
    VerdictSourceKind,
    reachability_source_staleness_days,
    reachability_staleness_days,
)

logger = logging.getLogger(__name__)

STRENGTH = {
    Reachability.REACHABLE_RUNTIME: 4,
    Reachability.REACHABLE_STATIC: 3,
    Reachability.POTENTIALLY_REACHABLE: 2,
    Reachability.UNREACHABLE: 1,
}
RESOLVE_CHUNK_SIZE = 1000


# --------------------------------------------------------------------------------------------------
# Parser mapping: raw scanner value -> verdict (the spec's table; anything not listed gives no verdict)
# --------------------------------------------------------------------------------------------------

def _strongest(verdicts):
    verdicts = [v for v in verdicts if v]
    return max(verdicts, key=STRENGTH.__getitem__) if verdicts else None


def _govulncheck(raw):
    return {
        "symbol": Reachability.REACHABLE_STATIC,
        "package": Reachability.POTENTIALLY_REACHABLE,
        "module": Reachability.POTENTIALLY_REACHABLE,
    }.get(str(raw).strip().lower())


SNYK_VALUES = {
    "reachable": Reachability.REACHABLE_STATIC,
    "function": Reachability.REACHABLE_STATIC,
    "package": Reachability.POTENTIALLY_REACHABLE,
    "no-path-found": Reachability.UNREACHABLE,
}


def _snyk(raw):
    # Snyk reports one value per coordinate: the strongest explicit one wins ("not-applicable" maps to nothing).
    values = raw if isinstance(raw, (list, tuple)) else [raw]
    return _strongest(SNYK_VALUES.get(str(value).strip().lower()) for value in values)


ENDOR_TAGS = {
    "FINDING_TAGS_REACHABLE_FUNCTION": Reachability.REACHABLE_STATIC,
    "FINDING_TAGS_POTENTIALLY_REACHABLE_FUNCTION": Reachability.POTENTIALLY_REACHABLE,
    "FINDING_TAGS_REACHABLE_DEPENDENCY": Reachability.POTENTIALLY_REACHABLE,
    "FINDING_TAGS_UNREACHABLE_FUNCTION": Reachability.UNREACHABLE,
    "FINDING_TAGS_UNREACHABLE_DEPENDENCY": Reachability.UNREACHABLE,
}


def _endor(raw):
    return ENDOR_TAGS.get(str(raw).strip())


def _explicit_true(raw):
    # Qwiet's is_reachable(row) and NetRise's isReachable: only an explicit true is evidence.
    return Reachability.REACHABLE_STATIC if raw is True else None


DEEPSOURCE_VALUES = {
    "reachable": Reachability.REACHABLE_STATIC,
    "unreachable": Reachability.UNREACHABLE,
    "not_reachable": Reachability.UNREACHABLE,
}


def _deepsource(raw):
    return DEEPSOURCE_VALUES.get(str(raw).strip().lower())


SCAN_TYPE_MAPPERS = {
    "Govulncheck Scanner V2": _govulncheck,
    "Snyk Issue API Scan": _snyk,
    "Endor Labs - Connectors Import": _endor,
    "Qwiet Scan": _explicit_true,
    "NetRise Scan": _explicit_true,
    "DeepSource - Connectors Import": _deepsource,
}


def is_scanner_source(source: str) -> bool:
    return source in SCAN_TYPE_MAPPERS


def map_scanner_value(scan_type: str, raw) -> str | None:
    """The verdict for one parser's raw value, or None (unknown scan type, missing or non-explicit value)."""
    mapper = SCAN_TYPE_MAPPERS.get(scan_type)
    if mapper is None or raw is None or raw is False:
        return None
    try:
        return mapper(raw)
    except Exception:
        logger.exception("Reachability value for %s could not be mapped", scan_type)
        return None


def scanner_confidence(verdict: str) -> float | None:
    """Scanners publish no confidence: None for a positive verdict, the fork's default for Unreachable."""
    return SCANNER_UNREACHABLE_CONFIDENCE if verdict == Reachability.UNREACHABLE else None


def clean_detail(detail) -> dict:
    """Redact credential-looking content and cap the stored JSON at 4 KB (oversized detail is replaced)."""
    from dojo.pro.diagnostics.services import redact  # noqa: PLC0415 -- app registry

    clean, _applied = redact(detail if isinstance(detail, dict) else {"value": detail})
    if len(json.dumps(clean, default=str)) > REACHABILITY_DETAIL_MAX_BYTES:
        return {"truncated": True}
    return clean


# --------------------------------------------------------------------------------------------------
# Resolution (pure)
# --------------------------------------------------------------------------------------------------

def _rank(verdict):
    confidence = verdict.confidence if verdict.confidence is not None else -1.0
    return (STRENGTH.get(verdict.verdict, 0), verdict.source_kind == VerdictSourceKind.MANUAL, confidence,
            verdict.observed_at, verdict.pk or 0)


def winner(verdicts):
    """The verdict that applies, or None. Strongest wins; ties go to manual, then confidence, then the newest."""
    verdicts = [v for v in verdicts if v.verdict in STRENGTH]
    return max(verdicts, key=_rank) if verdicts else None


def resolve(verdicts) -> tuple[str, float | None, str]:
    """(verdict, confidence, source) of the winner, or (Unknown, None, "") when nothing applies."""
    best = winner(verdicts)
    if best is None:
        return Reachability.UNKNOWN, None, ""
    return best.verdict, best.confidence, best.source


# --------------------------------------------------------------------------------------------------
# Writes (Celery tasks only)
# --------------------------------------------------------------------------------------------------

def _clusters(finding_ids):
    """For each given finding, every member of its dedupe cluster: {member_id: root_id} and {root_id: [members]}."""
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    roots = {}
    for fid, original in Finding.objects.filter(id__in=finding_ids).values_list("id", "duplicate_finding_id"):
        roots[fid] = original or fid
    root_ids = set(roots.values())
    members: dict[int, list[int]] = {root: [] for root in root_ids}
    rows = Finding.objects.filter(Q(id__in=root_ids) | Q(duplicate_finding_id__in=root_ids)).values_list(
        "id", "duplicate_finding_id")
    for fid, original in rows:
        root = fid if fid in root_ids else original
        if fid not in members[root]:
            members[root].append(fid)
    root_of = {fid: root for root, ids in members.items() for fid in ids}
    return root_of, members


def resolve_for(finding_ids) -> set[int]:
    """
    Resolve the clusters of these findings and upsert ``FindingRiskInputs`` for every member.

    A finding with no verdict in its cluster gets no row (Unknown); a row that goes back to Unknown is updated
    so the scored input changes. Returns the ids whose resolved values changed (callers rescore them).
    """
    from dojo.pro.prioritization.models import FindingRiskInputs, ReachabilityVerdict  # noqa: PLC0415

    ids = sorted({int(i) for i in finding_ids})
    changed: set[int] = set()
    for start in range(0, len(ids), RESOLVE_CHUNK_SIZE):
        root_of, members = _clusters(ids[start:start + RESOLVE_CHUNK_SIZE])
        if not root_of:
            continue
        by_root: dict[int, list] = {root: [] for root in members}
        for verdict in ReachabilityVerdict.objects.filter(finding_id__in=root_of):
            by_root[root_of[verdict.finding_id]].append(verdict)
        existing = {row.finding_id: row for row in FindingRiskInputs.objects.filter(finding_id__in=root_of)}
        upserts = []
        for root, member_ids in members.items():
            verdict, confidence, source = resolve(by_root[root])
            for fid in member_ids:
                current = existing.get(fid)
                if current is None and verdict == Reachability.UNKNOWN:
                    continue
                if current is not None and (current.reachability, current.reachability_confidence,
                                            current.reachability_source) == (verdict, confidence, source):
                    continue
                changed.add(fid)
                upserts.append(FindingRiskInputs(finding_id=fid, reachability=verdict,
                                                 reachability_confidence=confidence, reachability_source=source))
        if upserts:
            FindingRiskInputs.objects.bulk_create(
                upserts, batch_size=500, update_conflicts=True, unique_fields=["finding"],
                update_fields=["reachability", "reachability_confidence", "reachability_source", "updated"],
            )
    return changed


def evidence_for(scan_type: str, raw_by_finding: dict) -> dict[int, dict]:
    """Map a slice of an import's raw values to scanner evidence {finding_id: {verdict, confidence, detail}}."""
    evidence = {}
    for fid, raw in (raw_by_finding or {}).items():
        verdict = map_scanner_value(scan_type, raw)
        if verdict is None:
            continue
        evidence[int(fid)] = {"verdict": verdict, "confidence": scanner_confidence(verdict),
                              "detail": clean_detail({"value": raw})}
    return evidence


def ingest(test_id, source: str, evidence: dict[int, dict], asserted_ids, *, reimport: bool, now=None) -> set[int]:
    """
    Store one import's scanner verdicts for the findings it reported (``asserted_ids``: the findings the pass
    recorded a value or an explicit "no reachability" for, never merely the findings it touched).

    Upserts a row per finding with evidence. On reimport, deletes this source's rows from this test for reported
    findings that carry no evidence now. Returns the finding ids whose verdict rows changed or were checked.
    """
    from dojo.pro.prioritization.models import ReachabilityVerdict  # noqa: PLC0415 -- app registry

    if not is_scanner_source(source):
        return set()
    now = now or timezone.now()
    asserted = {int(i) for i in asserted_ids}
    rows = [
        ReachabilityVerdict(finding_id=fid, source=source, source_kind=VerdictSourceKind.SCANNER, test_id=test_id,
                            verdict=item["verdict"], confidence=item["confidence"], detail=item["detail"],
                            observed_at=now)
        for fid, item in evidence.items() if fid in asserted
    ]
    touched = {row.finding_id for row in rows}
    with transaction.atomic():
        if rows:
            ReachabilityVerdict.objects.bulk_create(
                rows, batch_size=500, update_conflicts=True, unique_fields=["finding", "source"],
                update_fields=["source_kind", "test", "verdict", "confidence", "detail", "observed_at", "updated"],
            )
        if reimport and test_id:
            silent = asserted - touched
            stale = ReachabilityVerdict.objects.filter(source=source, source_kind=VerdictSourceKind.SCANNER,
                                                       test_id=test_id, finding_id__in=silent)
            retracted = set(stale.values_list("finding_id", flat=True))
            if retracted:
                stale.delete()
                touched |= retracted
    return touched


def sweep_stale(now=None) -> set[int]:
    """Delete scanner and API verdicts not re-asserted within the configured window. Manual rows are kept."""
    from dojo.pro.prioritization.models import ReachabilityVerdict  # noqa: PLC0415 -- app registry

    now = now or timezone.now()
    overrides = reachability_source_staleness_days()
    stale = Q(updated__lt=now - timedelta(days=reachability_staleness_days())) & ~Q(source__in=list(overrides))
    for source, days in overrides.items():
        stale |= Q(source=source, updated__lt=now - timedelta(days=days))
    queryset = ReachabilityVerdict.objects.exclude(source_kind=VerdictSourceKind.MANUAL).filter(stale)
    with transaction.atomic():
        finding_ids = set(queryset.values_list("finding_id", flat=True))
        if finding_ids:
            queryset.delete()
    return finding_ids


def is_manual_source(source: str) -> bool:
    return source.strip().lower() == MANUAL_SOURCE.lower()


# --------------------------------------------------------------------------------------------------
# Reads (pages and the API: never write)
# --------------------------------------------------------------------------------------------------

def cluster_verdicts_query(finding):
    """One query: every verdict in the finding's dedupe cluster."""
    from dojo.pro.prioritization.models import ReachabilityVerdict  # noqa: PLC0415 -- app registry

    root = finding.duplicate_finding_id or finding.id
    return (ReachabilityVerdict.objects
            .filter(Q(finding_id=root) | Q(finding__duplicate_finding_id=root))
            .order_by("-observed_at", "-id"))
