"""
Threat-intel enrichment: FIRST EPSS and CISA KEV onto the upstream vulnerability registry.

Layering (upstream's own contract, see dojo/vulnerability/models.py):

* ``Vulnerability`` is the per-id cache. Its EPSS/KEV columns are written only here; NULL means "never
  looked" and is never confused with False ("looked, no signal"). ``enrichment_updated`` is stamped only
  for rows a *successful* source evaluated.
* ``Finding.epss_score / epss_percentile / known_exploited / ransomware_used / kev_date`` are the
  worst-value projection over the finding's **CVE** references (``project_to_findings``). Findings that
  reference no CVE keep whatever their scanner or a user set.
* A failed download or a feed that does not parse changes nothing: the KEV flags of the registry are
  never set to False because a fetch failed.

Outbound HTTP goes through ``dojo.utils_ssrf.make_ssrf_safe_session`` with timeouts and byte caps, and
runs only in Celery (``tasks.sync_enrichment``) or an explicit admin "Test Configuration" action.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import math
from dataclasses import dataclass, field
from datetime import date

from django.contrib.postgres.aggregates import BoolOr
from django.db import transaction
from django.db.models import Count, Max, Min, Q
from django.utils import timezone

from dojo.utils_ssrf import SSRFError, make_ssrf_safe_session, validate_url_for_ssrf

logger = logging.getLogger(__name__)

CVE_REGEX = r"^CVE-[0-9]{4}-[0-9]{4,}$"
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 120
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024          # compressed / raw body cap
MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024     # gzip-bomb guard
MIN_EPSS_ROWS = 50_000                          # the daily file has ~300k rows; fewer means a truncated feed
MIN_KEV_ENTRIES = 500                           # the catalog has ~1.5k entries
UPDATE_BATCH = 1000


class FeedError(Exception):

    """A feed could not be downloaded or did not parse. Nothing was written."""


@dataclass
class SourceResult:
    source: str
    ok: bool = False
    records: int = 0
    vulnerabilities_updated: int = 0
    findings_updated: int = 0
    detail: str = ""
    changed_vulnerability_ids: set[int] = field(default_factory=set)


# --------------------------------------------------------------------------------------------------
# Download
# --------------------------------------------------------------------------------------------------

class _CappedReader(io.RawIOBase):
    def __init__(self, raw, limit, label):
        self._raw = raw
        self._limit = limit
        self._label = label
        self._read = 0

    def readable(self):
        return True

    def readinto(self, buffer):
        chunk = self._raw.read(len(buffer))
        if not chunk:
            return 0
        self._read += len(chunk)
        if self._read > self._limit:
            msg = f"{self._label} exceeds {self._limit // (1024 * 1024)} MB"
            raise FeedError(msg)
        buffer[:len(chunk)] = chunk
        return len(chunk)


def _get(url, *, stream=True, method="GET"):
    try:
        validate_url_for_ssrf(url)
        session = make_ssrf_safe_session()
        response = session.request(method, url, timeout=(CONNECT_TIMEOUT, READ_TIMEOUT), stream=stream,
                                   allow_redirects=True)
    except SSRFError as exc:
        raise FeedError(str(exc)) from exc
    except Exception as exc:  # requests raises a family of errors; all mean "not fetched"
        msg = f"{type(exc).__name__}: {exc}"
        raise FeedError(msg) from exc
    if response.status_code != 200:
        response.close()
        msg = f"HTTP {response.status_code}"
        raise FeedError(msg)
    return response


def download_bytes(url) -> bytes:
    response = _get(url)
    try:
        # Undo any Content-Encoding (the CSV.gz file itself stays gzip; parse_epss handles it). The cap
        # counts decoded bytes, so a compressed transfer cannot inflate past it.
        response.raw.decode_content = True
        reader = _CappedReader(response.raw, MAX_DOWNLOAD_BYTES, "download")
        return io.BufferedReader(reader).read()
    finally:
        response.close()


def probe(url) -> dict:
    """Admin "Test Configuration": HEAD the feed (10 s connect timeout). Returns {ok, status, bytes, detail}."""
    try:
        response = _get(url, stream=True, method="HEAD")
    except FeedError as exc:
        return {"ok": False, "status": None, "bytes": None, "detail": str(exc)}
    size = response.headers.get("Content-Length")
    response.close()
    return {"ok": True, "status": response.status_code, "bytes": int(size) if size and size.isdigit() else None,
            "detail": ""}


# --------------------------------------------------------------------------------------------------
# Parsing (pure; tested with fixture payloads)
# --------------------------------------------------------------------------------------------------

def parse_epss(payload: bytes, *, min_rows=None, wanted: set[str] | None = None) -> tuple[dict, dict]:
    """
    Parse FIRST's ``epss_scores-current.csv.gz`` (gzip or plain CSV).

    Returns ({CVE_UPPER: (score, percentile)}, meta). Only CVEs in ``wanted`` are kept when given, but every
    row is validated and counted, and a feed with fewer than ``min_rows`` rows is rejected as truncated.
    """
    min_rows = MIN_EPSS_ROWS if min_rows is None else min_rows
    raw = payload
    if payload[:2] == b"\x1f\x8b":
        try:
            raw = gzip.GzipFile(fileobj=io.BytesIO(payload)).read(MAX_DECOMPRESSED_BYTES + 1)
        except (OSError, EOFError) as exc:
            msg = f"EPSS feed is not valid gzip: {exc}"
            raise FeedError(msg) from exc
        if len(raw) > MAX_DECOMPRESSED_BYTES:
            msg = "EPSS feed decompresses beyond the size limit"
            raise FeedError(msg)
    text = io.StringIO(raw.decode("utf-8", errors="replace"))
    meta = {}
    first = text.readline()
    if first.startswith("#"):
        for part in first.lstrip("#").strip().split(","):
            key, _sep, value = part.partition(":")
            meta[key.strip()] = value.strip()
    else:
        text.seek(0)
    reader = csv.reader(text)
    header = [h.strip().lower() for h in next(reader, [])]
    if header[:3] != ["cve", "epss", "percentile"]:
        msg = f"Unexpected EPSS header: {header[:3]}"
        raise FeedError(msg)
    scores = {}
    rows = 0
    for record in reader:
        if len(record) < 3:
            continue
        try:
            score = float(record[1])
            percentile = float(record[2])
        except ValueError:
            continue
        if not (0.0 <= score <= 1.0 and 0.0 <= percentile <= 1.0) or math.isnan(score) or math.isnan(percentile):
            continue
        rows += 1
        cve = record[0].strip().upper()
        if wanted is None or cve in wanted:
            scores[cve] = (score, percentile)
    if rows < min_rows:
        msg = f"EPSS feed has {rows} rows (expected at least {min_rows}); treating it as truncated"
        raise FeedError(msg)
    meta["rows"] = rows
    return scores, meta


def _parse_date(value):
    try:
        return date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


def parse_kev(payload: bytes, *, min_entries=None) -> tuple[dict, dict]:
    """
    Parse CISA's ``known_exploited_vulnerabilities.json``.

    Returns ({CVE_UPPER: {"date_added", "due_date", "ransomware"}}, meta). Raises FeedError for anything
    that is not a plausible complete catalog, so a bad payload can never mark CVEs "not exploited".
    """
    min_entries = MIN_KEV_ENTRIES if min_entries is None else min_entries
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"KEV feed is not valid JSON: {exc}"
        raise FeedError(msg) from exc
    entries = document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        msg = "KEV feed has no 'vulnerabilities' list"
        raise FeedError(msg)
    catalog = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cve = str(entry.get("cveID") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        catalog[cve] = {
            "date_added": _parse_date(entry.get("dateAdded")),
            "due_date": _parse_date(entry.get("dueDate")),
            "ransomware": str(entry.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
        }
    if len(catalog) < min_entries:
        msg = f"KEV feed lists {len(catalog)} CVEs (expected at least {min_entries}); treating it as incomplete"
        raise FeedError(msg)
    meta = {"catalog_version": document.get("catalogVersion"), "date_released": document.get("dateReleased"),
            "entries": len(catalog)}
    return catalog, meta


# --------------------------------------------------------------------------------------------------
# Registry updates
# --------------------------------------------------------------------------------------------------

def cve_registry() -> dict[str, list[int]]:
    """{CVE_UPPER: [Vulnerability pk, ...]} for every CVE-shaped id in the registry."""
    from dojo.vulnerability.models import Vulnerability  # noqa: PLC0415 -- app registry

    registry: dict[str, list[int]] = {}
    for pk, vid in (Vulnerability.objects.filter(vulnerability_id__iregex=CVE_REGEX)
                    .values_list("id", "vulnerability_id").iterator(chunk_size=5000)):
        registry.setdefault(vid.upper(), []).append(pk)
    return registry


def _apply(registry, new_values_for, fields, now, on_batch=None) -> set[int]:
    """
    Write ``fields`` for every registry row and stamp enrichment_updated, one transaction per batch.

    ``on_batch(changed_pks)`` runs inside that batch's transaction (the sync task projects the batch onto
    findings and rescores them there). A failure part-way therefore never commits registry rows whose
    change was not projected: the failed batch rolls back, and the next sync sees it as changed again.
    Returns the changed pks.
    """
    from dojo.vulnerability.models import Vulnerability  # noqa: PLC0415 -- app registry

    pks = [pk for ids in registry.values() for pk in ids]
    upper_of = {pk: cve for cve, ids in registry.items() for pk in ids}
    changed: set[int] = set()
    for start in range(0, len(pks), UPDATE_BATCH):
        chunk = pks[start:start + UPDATE_BATCH]
        with transaction.atomic():
            rows = list(Vulnerability.objects.filter(id__in=chunk).only("id", *fields))
            to_update = []
            unchanged = []
            for vuln in rows:
                values = new_values_for(upper_of[vuln.id])
                if any(getattr(vuln, f) != v for f, v in values.items()):
                    for f, v in values.items():
                        setattr(vuln, f, v)
                    vuln.enrichment_updated = now
                    to_update.append(vuln)
                else:
                    unchanged.append(vuln.id)
            if to_update:
                Vulnerability.objects.bulk_update(to_update, [*fields, "enrichment_updated"],
                                                  batch_size=UPDATE_BATCH)
            if unchanged:
                Vulnerability.objects.filter(id__in=unchanged).update(enrichment_updated=now)
            batch_changed = {vuln.id for vuln in to_update}
            if on_batch is not None and batch_changed:
                on_batch(batch_changed)
        changed |= batch_changed
    return changed


def apply_epss(scores: dict, registry: dict, now=None, on_batch=None) -> set[int]:
    now = now or timezone.now()

    def values(cve):
        score, percentile = scores.get(cve, (None, None))
        return {"epss_score": score, "epss_percentile": percentile}

    return _apply(registry, values, ["epss_score", "epss_percentile"], now, on_batch)


def apply_kev(catalog: dict, registry: dict, now=None, on_batch=None) -> set[int]:
    now = now or timezone.now()

    def values(cve):
        entry = catalog.get(cve)
        if entry is None:
            return {"known_exploited": False, "ransomware_used": False, "kev_date": None, "kev_due_date": None}
        return {"known_exploited": True, "ransomware_used": entry["ransomware"], "kev_date": entry["date_added"],
                "kev_due_date": entry["due_date"]}

    return _apply(registry, values, ["known_exploited", "ransomware_used", "kev_date", "kev_due_date"], now,
                  on_batch)


# --------------------------------------------------------------------------------------------------
# Projection onto findings (set-based per chunk; no network)
# --------------------------------------------------------------------------------------------------

def findings_referencing(vulnerability_ids) -> list[int]:
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415 -- app registry

    ids = list(vulnerability_ids)
    found: set[int] = set()
    for start in range(0, len(ids), UPDATE_BATCH):
        found.update(FindingVulnerabilityReference.objects
                     .filter(vulnerability_id__in=ids[start:start + UPDATE_BATCH])
                     .values_list("finding_id", flat=True))
    return sorted(found)


def project_to_findings(finding_ids, *, epss=True, kev=True) -> list[int]:
    """
    Copy registry EPSS/KEV onto findings as the worst value over their CVE references.

    EPSS: set to the highest feed score of the finding's CVEs; left alone when none of them has a score.
    KEV: set when the KEV lookup lists one of the finding's CVEs; cleared only when it has evaluated *every*
    one of them (an unlooked CVE may be the one the scanner flagged); otherwise left alone.
    Returns the ids of findings whose columns changed.
    """
    from dojo.models import Finding  # noqa: PLC0415 -- app registry
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415 -- app registry

    ids = sorted({int(i) for i in finding_ids})
    changed: list[int] = []
    fields = ([*(["epss_score", "epss_percentile"] if epss else []),
               *(["known_exploited", "ransomware_used", "kev_date"] if kev else [])])
    if not fields:
        return changed
    listed = Q(vulnerability__known_exploited=True)
    for start in range(0, len(ids), UPDATE_BATCH):
        chunk = ids[start:start + UPDATE_BATCH]
        aggregates = {
            row["finding_id"]: row for row in (
                FindingVulnerabilityReference.objects
                .filter(finding_id__in=chunk, vulnerability__vulnerability_id__iregex=CVE_REGEX)
                .values("finding_id")
                .annotate(
                    epss=Max("vulnerability__epss_score"),
                    pct=Max("vulnerability__epss_percentile"),
                    kev=BoolOr("vulnerability__known_exploited"),
                    ransomware=BoolOr("vulnerability__ransomware_used", filter=listed),
                    kev_date_min=Min("vulnerability__kev_date", filter=listed),
                    kev_unknown=Count("id", filter=Q(vulnerability__known_exploited__isnull=True)),
                )
            )
        }
        if not aggregates:
            continue
        to_update = []
        for finding in Finding.objects.filter(id__in=list(aggregates)).only("id", *fields):
            agg = aggregates[finding.id]
            new = {}
            if epss and agg["epss"] is not None:
                new["epss_score"] = agg["epss"]
                new["epss_percentile"] = agg["pct"]
            if kev and (agg["kev"] or (agg["kev"] is not None and not agg["kev_unknown"])):
                new["known_exploited"] = bool(agg["kev"])
                new["ransomware_used"] = bool(agg["kev"] and agg["ransomware"])
                new["kev_date"] = agg["kev_date_min"] if agg["kev"] else None
            if any(getattr(finding, f) != v for f, v in new.items()):
                for f, v in new.items():
                    setattr(finding, f, v)
                to_update.append(finding)
        if to_update:
            Finding.objects.bulk_update(to_update, fields, batch_size=500)
            changed.extend(f.id for f in to_update)
    return changed


# --------------------------------------------------------------------------------------------------
# One source end to end (called by tasks.sync_enrichment)
# --------------------------------------------------------------------------------------------------

def sync_epss(url, *, registry=None, fetch=None, on_batch=None) -> SourceResult:
    result = SourceResult(source="epss")
    registry = cve_registry() if registry is None else registry
    payload = (fetch or download_bytes)(url)
    scores, meta = parse_epss(payload, wanted=set(registry))
    result.records = meta["rows"]
    result.changed_vulnerability_ids = apply_epss(scores, registry, on_batch=on_batch)
    result.vulnerabilities_updated = len(result.changed_vulnerability_ids)
    result.ok = True
    result.detail = f"model {meta.get('model_version', '?')}, scores dated {meta.get('score_date', '?')[:10]}"
    return result


def sync_kev(url, *, registry=None, fetch=None, on_batch=None) -> SourceResult:
    result = SourceResult(source="kev")
    registry = cve_registry() if registry is None else registry
    payload = (fetch or download_bytes)(url)
    catalog, meta = parse_kev(payload)
    result.records = meta["entries"]
    result.changed_vulnerability_ids = apply_kev(catalog, registry, on_batch=on_batch)
    result.vulnerabilities_updated = len(result.changed_vulnerability_ids)
    result.ok = True
    result.detail = f"catalog {meta.get('catalog_version') or '?'}"
    return result
