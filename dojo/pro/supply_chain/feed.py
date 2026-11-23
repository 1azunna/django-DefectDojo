"""
The OSSF malicious-packages feed (spec: ai-sensei.md "Supply Chain Security", Sync).

Per ecosystem, OSV's archive of every record (``<OSV_BASE_URL>/<ecosystem>/all.zip``) is downloaded through
``dojo.utils_ssrf`` (Celery only, never from a request) with ``If-None-Match``/``If-Modified-Since``, streamed to a
temporary file under a byte cap, and read member by member: only the ``MAL-`` records (OSSF malicious-packages) are
parsed, each under its own cap. A gzip of a JSON document, or a JSON document (one OSV record or a list), is read too.
The snapshot then replaces the ecosystem's rows in one transaction: withdrawn and vanished records are deleted,
changed ones updated, new ones created. Any failure writes nothing and is stored on the ecosystem's state.
"""
import gzip
import hashlib
import io
import json
import logging
import tempfile
import time
import zipfile
from datetime import datetime

from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dojo.pro.diagnostics.constants import Source, Status
from dojo.pro.diagnostics.services import record_event
from dojo.pro.supply_chain.constants import (
    APPLY_BATCH,
    CONNECT_TIMEOUT,
    DETAILS_LENGTH,
    MALICIOUS_PREFIX,
    MAX_ALIASES,
    MAX_DECOMPRESSED_BYTES,
    MAX_DOWNLOAD_BYTES,
    MAX_MEMBER_BYTES,
    MAX_RANGES,
    MAX_RECORDS,
    MAX_VERSIONS,
    NAME_LENGTH,
    OSV_BASE_URL,
    OSV_ID_LENGTH,
    PURL_TYPES,
    READ_TIMEOUT,
    SUMMARY_LENGTH,
    SYNC_DEADLINE_SECONDS,
)
from dojo.pro.supply_chain.matching import normalize
from dojo.utils_ssrf import SSRFError, make_ssrf_safe_session, validate_url_for_ssrf

logger = logging.getLogger(__name__)

CHUNK = 1024 * 1024
STORED_FIELDS = ("package_name", "purl_type", "affected_versions", "affected_ranges", "all_versions", "summary",
                 "details", "aliases", "published", "modified")


class FeedError(Exception):

    """The feed of one ecosystem could not be downloaded or read. Nothing was written."""


def archive_url(ecosystem):
    return f"{OSV_BASE_URL}/{ecosystem}/all.zip"


def _check_deadline(deadline):
    if deadline is not None and time.time() > deadline:
        msg = "the sync ran out of time"
        raise FeedError(msg)


# --------------------------------------------------------------------------------------------------
# Download
# --------------------------------------------------------------------------------------------------

def download(url, *, etag="", last_modified="", deadline=None):
    """
    (None, headers) when the server answers 304, else (temporary file positioned at 0, headers). The body is
    streamed under MAX_DOWNLOAD_BYTES (decoded bytes, so a compressed transfer cannot inflate past it).
    """
    headers = {}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    try:
        validate_url_for_ssrf(url)
        response = make_ssrf_safe_session().request("GET", url, headers=headers, stream=True,
                                                    timeout=(CONNECT_TIMEOUT, READ_TIMEOUT), allow_redirects=False)
    except SSRFError as exc:
        raise FeedError(str(exc)) from exc
    except Exception as exc:  # requests raises a family of errors; all mean "not fetched"
        msg = f"{type(exc).__name__}: {exc}"
        raise FeedError(msg) from exc
    try:
        if response.status_code == 304:
            return None, response.headers
        if response.status_code != 200:
            msg = f"HTTP {response.status_code}"
            raise FeedError(msg)
        spool = tempfile.TemporaryFile()  # noqa: SIM115 -- returned to the caller, which closes it
        size = 0
        try:
            for chunk in response.iter_content(CHUNK):
                size += len(chunk)
                if size > MAX_DOWNLOAD_BYTES:
                    msg = f"the download exceeds {MAX_DOWNLOAD_BYTES} bytes"
                    raise FeedError(msg)
                _check_deadline(deadline)
                spool.write(chunk)
        except FeedError:
            spool.close()
            raise
        except Exception as exc:
            spool.close()
            msg = f"{type(exc).__name__}: {exc}"
            raise FeedError(msg) from exc
        spool.seek(0)
        return spool, response.headers
    finally:
        response.close()


# --------------------------------------------------------------------------------------------------
# Parse (pure: file in, rows out)
# --------------------------------------------------------------------------------------------------

def _when(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = parse_datetime(value)
    except ValueError:
        return None
    if parsed is not None and timezone.is_naive(parsed):
        parsed = timezone.make_aware(parsed, timezone.utc)
    return parsed


def _strings(values, limit, length):
    return [value[:length] for value in values if isinstance(value, str)][:limit] if isinstance(values, list) else []


def rows_of(record, ecosystem):
    """
    The rows of one OSV record for ``ecosystem``: [] for a record that is not a malicious-package record or names no
    package of the ecosystem, None for a withdrawn one; ValueError for a record without an id.
    """
    if not isinstance(record, dict) or not isinstance(record.get("id"), str) or not record["id"]:
        msg = "an OSV record without an id"
        raise ValueError(msg)
    osv_id = record["id"]
    if not osv_id.startswith(MALICIOUS_PREFIX) or len(osv_id) > OSV_ID_LENGTH:
        return []
    if record.get("withdrawn"):
        return None
    merged = {}
    for affected in record.get("affected") or ():
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != ecosystem:
            continue
        name = package.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > NAME_LENGTH:
            continue
        versions = _strings(affected.get("versions"), MAX_VERSIONS, 255)
        ranges = [{"type": entry.get("type"), "events": entry.get("events")}
                  for entry in (affected.get("ranges") or []) if isinstance(entry, dict)
                  and isinstance(entry.get("events"), list)][:MAX_RANGES]
        everything = (not versions and not ranges) or any(
            entry["type"] in {"SEMVER", "ECOSYSTEM"} and entry["events"] == [{"introduced": "0"}] for entry in ranges)
        key = normalize(ecosystem, name)
        row = merged.get(key)
        if row is None:
            merged[key] = {
                "osv_id": osv_id, "ecosystem": ecosystem, "purl_type": PURL_TYPES.get(ecosystem, ""),
                "package_name": name.strip(), "normalized_name": key, "affected_versions": versions,
                "affected_ranges": ranges, "all_versions": everything,
                "summary": str(record.get("summary") or "")[:SUMMARY_LENGTH],
                "details": str(record.get("details") or "").strip()[:DETAILS_LENGTH],
                "aliases": _strings(record.get("aliases"), MAX_ALIASES, OSV_ID_LENGTH),
                "published": _when(record.get("published")), "modified": _when(record.get("modified")),
            }
        else:
            row["affected_versions"] = (row["affected_versions"] + versions)[:MAX_VERSIONS]
            row["affected_ranges"] = (row["affected_ranges"] + ranges)[:MAX_RANGES]
            row["all_versions"] = row["all_versions"] or everything
    return list(merged.values())


class Snapshot:

    """What one archive says about one ecosystem: its rows by (OSV id, normalized name)."""

    def __init__(self, ecosystem):
        self.ecosystem = ecosystem
        self.rows = {}
        self.records = 0
        self.skipped = 0
        self.decompressed = 0

    def add(self, record):
        try:
            rows = rows_of(record, self.ecosystem)
        except ValueError:
            self.skipped += 1
            return
        if not rows:
            return
        self.records += 1
        if self.records > MAX_RECORDS:
            msg = f"the archive holds more than {MAX_RECORDS} records"
            raise FeedError(msg)
        for row in rows:
            self.rows[row["osv_id"], row["normalized_name"]] = row


def _read_zip(spool, snapshot, deadline):
    try:
        archive = zipfile.ZipFile(spool)
    except zipfile.BadZipFile as exc:
        msg = f"the archive is not a valid zip file: {exc}"
        raise FeedError(msg) from exc
    with archive:
        for info in archive.infolist():
            name = info.filename.rsplit("/", 1)[-1]
            if info.is_dir() or not (name.startswith(MALICIOUS_PREFIX) and name.endswith(".json")):
                continue
            _check_deadline(deadline)
            if info.file_size > MAX_MEMBER_BYTES:
                msg = f"the record {name} exceeds {MAX_MEMBER_BYTES} bytes"
                raise FeedError(msg)
            try:
                with archive.open(info) as member:
                    data = member.read(MAX_MEMBER_BYTES + 1)
            except (zipfile.BadZipFile, OSError, EOFError) as exc:
                msg = f"the archive is not a valid zip file: {exc}"
                raise FeedError(msg) from exc
            if len(data) > MAX_MEMBER_BYTES:
                msg = f"the record {name} exceeds {MAX_MEMBER_BYTES} bytes"
                raise FeedError(msg)
            snapshot.decompressed += len(data)
            if snapshot.decompressed > MAX_DECOMPRESSED_BYTES:
                msg = f"the records decompress beyond {MAX_DECOMPRESSED_BYTES} bytes"
                raise FeedError(msg)
            try:
                record = json.loads(data)
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):  # RecursionError: nested too deeply
                snapshot.skipped += 1
                continue
            snapshot.add(record)


def _read_document(data, snapshot):
    try:
        document = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:  # RecursionError: nested too deeply
        msg = f"the document is not valid JSON: {exc}"
        raise FeedError(msg) from exc
    for record in document if isinstance(document, list) else [document]:
        snapshot.add(record)


def parse(spool, ecosystem, *, deadline=None):
    """The Snapshot of a downloaded file (zip, gzip of a JSON document, or a JSON document)."""
    snapshot = Snapshot(ecosystem)
    head = spool.read(4)
    spool.seek(0)
    if head.startswith(b"PK"):
        _read_zip(spool, snapshot, deadline)
    elif head.startswith(b"\x1f\x8b"):
        try:
            data = gzip.GzipFile(fileobj=spool).read(MAX_DECOMPRESSED_BYTES + 1)
        except (OSError, EOFError) as exc:
            msg = f"the gzip file is not valid: {exc}"
            raise FeedError(msg) from exc
        if len(data) > MAX_DECOMPRESSED_BYTES:
            msg = f"the gzip file decompresses beyond {MAX_DECOMPRESSED_BYTES} bytes"
            raise FeedError(msg)
        _read_document(data, snapshot)
    elif head.lstrip()[:1] in {b"{", b"["}:
        _read_document(spool.read(), snapshot)
    else:
        msg = "unknown file format (expected a zip archive, a gzip file or a JSON document)"
        raise FeedError(msg)
    return snapshot


# --------------------------------------------------------------------------------------------------
# Apply (one transaction per ecosystem)
# --------------------------------------------------------------------------------------------------

def _comparable(value):
    return value.isoformat() if isinstance(value, datetime) else value


def content_hash(values):
    """sha256 over a row's stored fields: what ``apply`` compares instead of loading each existing row's content."""
    text = json.dumps([_comparable(values[field]) for field in STORED_FIELDS], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _existing(ecosystem):
    """(id, osv id, normalized name, content hash) of the ecosystem's rows, locked, APPLY_BATCH rows per query."""
    from dojo.pro.supply_chain.models import MaliciousPackage  # noqa: PLC0415 -- app registry

    last = 0
    while True:
        chunk = list(MaliciousPackage.objects.filter(ecosystem=ecosystem, id__gt=last).order_by("id")
                     .select_for_update().values_list("id", "osv_id", "normalized_name", "content_hash")[:APPLY_BATCH])
        yield from chunk
        if len(chunk) < APPLY_BATCH:
            return
        last = chunk[-1][0]


def apply(snapshot):
    """
    Make the ecosystem's rows equal the snapshot. Returns {created, updated, deleted, records}. Existing rows are read
    as their key and content hash only, APPLY_BATCH at a time; a row stored before the hash existed is compared field
    by field once and given its hash.
    """
    from dojo.pro.supply_chain.models import MaliciousPackage  # noqa: PLC0415 -- app registry

    hashes = {key: content_hash(values) for key, values in snapshot.rows.items()}
    with transaction.atomic():
        seen, stale, legacy, update = set(), [], {}, []
        for row_id, osv_id, normalized_name, stored_hash in _existing(snapshot.ecosystem):
            key = (osv_id, normalized_name)
            if key not in snapshot.rows:
                stale.append(row_id)
                continue
            seen.add(key)
            if not stored_hash:
                legacy[row_id] = key
            elif stored_hash != hashes[key]:
                update.append(MaliciousPackage(id=row_id, **snapshot.rows[key], content_hash=hashes[key]))
        if not snapshot.rows and stale:
            msg = "the archive holds no MAL- record for this ecosystem; treating it as truncated"
            raise FeedError(msg)
        rehash = []
        ids = list(legacy)
        for start in range(0, len(ids), APPLY_BATCH):
            for row in MaliciousPackage.objects.filter(id__in=ids[start:start + APPLY_BATCH]).only("id", *STORED_FIELDS):
                key = legacy[row.id]
                values = snapshot.rows[key]
                target = rehash
                if any(_comparable(getattr(row, field)) != _comparable(values[field]) for field in STORED_FIELDS):
                    for field in STORED_FIELDS:
                        setattr(row, field, values[field])
                    target = update
                row.content_hash = hashes[key]
                target.append(row)
        create = [MaliciousPackage(**values, content_hash=hashes[key])
                  for key, values in snapshot.rows.items() if key not in seen]
        for start in range(0, len(stale), APPLY_BATCH):
            MaliciousPackage.objects.filter(id__in=stale[start:start + APPLY_BATCH]).delete()
        MaliciousPackage.objects.bulk_create(create, batch_size=APPLY_BATCH)
        MaliciousPackage.objects.bulk_update(update, [*STORED_FIELDS, "content_hash"], batch_size=APPLY_BATCH)
        MaliciousPackage.objects.bulk_update(rehash, ["content_hash"], batch_size=APPLY_BATCH)
    return {"created": len(create), "updated": len(update), "deleted": len(stale), "records": len(snapshot.rows)}


# --------------------------------------------------------------------------------------------------
# Sync
# --------------------------------------------------------------------------------------------------

def sync_ecosystem(ecosystem, *, deadline=None):
    """Download, read and apply one ecosystem; the outcome is stored on its MalwareFeedState and returned."""
    from dojo.pro.supply_chain.models import MalwareFeedState  # noqa: PLC0415 -- app registry

    state, _created = MalwareFeedState.objects.get_or_create(ecosystem=ecosystem)
    now = timezone.now()
    result = {"ecosystem": ecosystem, "ok": False, "not_modified": False, "created": 0, "updated": 0, "deleted": 0,
              "skipped": 0, "error": ""}
    spool = None
    try:
        _check_deadline(deadline)
        spool, headers = download(archive_url(ecosystem), etag=state.etag, last_modified=state.last_modified,
                                  deadline=deadline)
        if spool is None:
            MalwareFeedState.objects.filter(id=state.id).update(last_attempt_at=now, last_synced_at=now, last_error="")
            result.update(ok=True, not_modified=True)
            return result
        size = spool.seek(0, io.SEEK_END)
        spool.seek(0)
        snapshot = parse(spool, ecosystem, deadline=deadline)
        counts = apply(snapshot)
    except FeedError as exc:
        error = str(exc)[:2000]
        MalwareFeedState.objects.filter(id=state.id).update(last_attempt_at=now, last_error=error)
        record_event(source=Source.SYSTEM, provider="OSSF malicious packages", operation="supply_chain_sync",
                     status=Status.FAILED, summary=f"Supply chain feed {ecosystem}: {error}"[:500],
                     detail={"ecosystem": ecosystem})
        logger.warning("Supply chain feed %s failed: %s", ecosystem, error)
        result["error"] = error
        return result
    finally:
        if spool is not None:
            spool.close()
    MalwareFeedState.objects.filter(id=state.id).update(
        last_attempt_at=now, last_synced_at=now, last_error="", etag=(headers.get("ETag") or "")[:255],
        last_modified=(headers.get("Last-Modified") or "")[:64], record_count=counts["records"], bytes=size,
        skipped=snapshot.skipped)
    result.update(ok=True, skipped=snapshot.skipped, **{key: counts[key] for key in ("created", "updated", "deleted")})
    return result


def sync(ecosystems):
    """Sync each ecosystem on its own (one failing never stops the next), within one overall deadline."""
    deadline = time.time() + SYNC_DEADLINE_SECONDS
    return {ecosystem: sync_ecosystem(ecosystem, deadline=deadline) for ecosystem in ecosystems}
