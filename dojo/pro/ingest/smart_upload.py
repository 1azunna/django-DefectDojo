"""
Smart Upload and Unassigned Findings (connectors-import.md "Smart Upload and Unassigned Findings", P9 9.1): business
logic only, no request, form or serializer here.

An upload stores the file and queues ``tasks.run_smart_upload``. The task parses it with the OSS parser of the scan
type (or an active Universal Parser definition), splits each finding by the host of its locations or endpoints (the
name the parser chose, else the IP address; lower-cased, no trailing dot), and routes each part to every asset with an
explicit ``HostAssignment`` for that host. Routing re-checks the uploader's import permission and the archive state per
asset and imports through the OSS importer facade (``import_scan`` / ``reimport_scan`` with the parsed findings passed
in) into the asset's "Smart Upload" engagement and the test named for the scan type. Everything a target refused, and
everything no assignment matched, is kept as an ``UnassignedFinding`` row (never an OSS Finding row) until it is
assigned, disregarded, or purged after ``UNASSIGNED_RETENTION_DAYS`` (owner decision 2026-11-29).

Existing asset endpoints and locations are not assignments: only the rows assigning creates route (the spec's
proposal and Pro's behaviour; the owner question stays open).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import PurePath
from urllib.parse import urlsplit
from uuid import uuid4

import pghistory
from crum import impersonate
from django.core.files.base import ContentFile
from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy as _lazy

from dojo.authorization.authorization import user_has_configuration_permission, user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.importers.auto_create_context import AutoCreateContextManager
from dojo.importers.services import ImportResult, import_scan, reimport_scan
from dojo.jira import services as jira_services
from dojo.location.feature import locations_enabled
from dojo.models import Endpoint, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro.archived import is_live
from dojo.pro.diagnostics.constants import Source, Status
from dojo.pro.diagnostics.services import record_event
from dojo.pro.ingest import services as ingest_services
from dojo.pro.ingest.constants import (
    HOST_RULE_PERMISSION,
    MAX_DB_ID,
    MAX_HOST_CHARS,
    MAX_SELECTED,
    SMART_UPLOAD_ENGAGEMENT,
    SMART_UPLOAD_PERMISSION,
    SMART_UPLOAD_SCAN_TYPES,
    UNASSIGNED_CHANGE_PERMISSION,
    UNASSIGNED_DELETE_PERMISSION,
    UNASSIGNED_RETENTION_DAYS,  # noqa: F401 -- re-exported: the retention the purge task applies
)
from dojo.pro.ingest.constants import MAX_UPLOAD_FINDINGS as _MAX_UPLOAD_FINDINGS
from dojo.pro.ingest.constants import MAX_UPLOAD_PAYLOAD_BYTES as _MAX_UPLOAD_PAYLOAD_BYTES
from dojo.pro.ingest.importers import IngestImporter, IngestReImporter
from dojo.pro.ingest.models import HostAssignment, SmartUpload, UnassignedFinding
from dojo.pro.ingest.parsing import IngestFileError, MappedParser
from dojo.tools.factory import get_parser
from dojo.tools.locations import LocationData
from dojo.utils import get_last_object_or_none, get_system_setting

logger = logging.getLogger(__name__)

MAX_UPLOAD_FINDINGS = _MAX_UPLOAD_FINDINGS
MAX_UPLOAD_PAYLOAD_BYTES = _MAX_UPLOAD_PAYLOAD_BYTES
OSS_SCAN_TYPES = frozenset(name for name, _label in SMART_UPLOAD_SCAN_TYPES)
DENIED_TARGET = _lazy("Choose an asset you can import findings into.")
DENIED_ORGANIZATION = _lazy("Choose an organization you can add assets to.")
ARCHIVED_TARGET = _lazy("This asset is archived. Restore it to assign findings to it.")
# Parser attributes the importer never sees: named in the upload's event instead of being dropped silently
EXTRAS = ("unsaved_files", "unsaved_request", "unsaved_response", "unsaved_req_resp")
ENDPOINT_FIELDS = ("protocol", "userinfo", "host", "port", "path", "query", "fragment")
SKIPPED_FIELDS = frozenset(("hash_code",))
OPTION_TEXT = ("version", "branch_tag", "commit_hash", "build_id", "group_by")
NUL = "\x00"
NMAP_HOST_BLOCK = "### Host\n\n"
NMAP_VULN_SEPARATOR = "\n-----\n\n"


class SmartUploadError(Exception):

    """The request cannot be carried out; the message is safe to show to the user."""


class SmartUploadDeniedError(SmartUploadError):

    """The user may not use Smart Upload or the Unassigned Findings actions."""


class AssignDeniedError(SmartUploadError):

    """The chosen asset or organization is missing or the user may not import into it (one answer for both)."""


@dataclass
class Item:
    host: str
    payload: dict


@dataclass
class AssignResult:
    assigned: int
    product: Product
    rules_created: int = 0
    rules_refused: int = 0


def visible_unassigned(user):
    """The unassigned rows ``user`` may see and act on: their own uploads'; a superuser triages everyone's."""
    queryset = UnassignedFinding.objects.all()
    if getattr(user, "is_superuser", False):
        return queryset
    if getattr(user, "pk", None) is None:
        return queryset.none()  # never the rows whose uploader was deleted (uploaded_by NULL)
    return queryset.filter(upload__uploaded_by_id=user.pk)


# ---------------------------------------------------------------------------------------------------------------- scan types


def scan_type_choices() -> list[tuple[str, str]]:
    """Pro's fixed list (its labels) followed by the active Universal Parser definitions."""
    choices = [(name, str(label)) for name, label in SMART_UPLOAD_SCAN_TYPES]
    choices += [(parser.scan_type, parser.scan_type) for parser in ingest_services.importable_parsers().only("label")]
    return choices


def _parser_for(scan_type):
    """The parser of an accepted scan type; refuses any other (an OSS type outside the list, an inactive definition)."""
    if scan_type in OSS_SCAN_TYPES:
        parser = get_parser(scan_type)
        # A parser that returns several tests would need a test per part; Smart Upload routes one test per scan type
        if hasattr(parser, "get_tests"):
            raise SmartUploadError(_("Smart Upload cannot read %(scan_type)s reports.") % {"scan_type": scan_type})
        return parser
    definition = ingest_services.parser_for_scan_type(scan_type)
    if definition is None:
        raise SmartUploadError(_("Choose one of the listed scan types."))
    return MappedParser(ingest_services.spec_for(definition), max_bytes=ingest_services.import_limit())


# ---------------------------------------------------------------------------------------------------------------- upload


def _read_capped(scan_file) -> bytes:
    limit = ingest_services.import_limit()
    too_big = SmartUploadError(_("The scan file is larger than %(size)s MB.") % {"size": limit // (1024 * 1024)})
    if (getattr(scan_file, "size", None) or 0) > limit:
        raise too_big
    data = ingest_services.read_upload(scan_file, limit)
    if len(data) > limit:
        raise too_big
    if not data:
        raise SmartUploadError(_("The scan file is empty."))
    if b"\x00" in data:
        raise SmartUploadError(_("The scan file contains NUL bytes. Smart Upload reads text reports (XML, CSV or "
                                 "JSON) only."))
    return data


def _file_name(scan_file) -> str:
    name = PurePath(str(getattr(scan_file, "name", "") or "").replace("\\", "/")).name.strip()
    name = "".join(ch for ch in name if ch.isprintable())[:255]
    return name or "scan"


def clean_options(options: dict) -> dict:
    """The upload's import options as JSON (Pro's form fields). Raises SmartUploadError for a NUL character."""
    texts = [str(tag) for tag in options.get("tags") or []] + [str(options.get(key) or "") for key in OPTION_TEXT]
    if any(NUL in text for text in [*texts, str(options.get("minimum_severity") or "")]):
        raise SmartUploadError(_("The import options contain a NUL character."))
    scan_date = options.get("scan_date")
    tags = []
    for tag in options.get("tags") or []:
        text = str(tag).strip()[:100]
        if text and text not in tags:
            tags.append(text)
    minimum = options.get("minimum_severity")
    cleaned = {
        "scan_date": scan_date.isoformat() if isinstance(scan_date, date) else None,
        "tags": tags[:50],
        "minimum_severity": minimum if minimum in Finding.SEVERITIES else "Info",
        "active": None if options.get("active") is None else bool(options.get("active")),
        "verified": None if options.get("verified") is None else bool(options.get("verified")),
        "close_old_findings": bool(options.get("close_old_findings")),
    }
    for key in OPTION_TEXT:
        cleaned[key] = str(options.get(key) or "").strip()[:100]
    return cleaned


def start_smart_upload(*, user, scan_file, scan_type: str, options: dict) -> SmartUpload:
    """Check, store and queue an upload. Raises SmartUploadError (nothing stored, nothing queued)."""
    from dojo.pro.ingest import tasks  # noqa: PLC0415 -- lazy import, tasks imports this module

    if not user_has_configuration_permission(user, SMART_UPLOAD_PERMISSION):
        raise SmartUploadDeniedError(_("You are not authorized to use Smart Upload."))
    _parser_for(scan_type)
    cleaned = clean_options(options or {})
    data = _read_capped(scan_file)
    upload = SmartUpload(uploaded_by=user, scan_type=scan_type, file_name=_file_name(scan_file), options=cleaned)
    # A random name: the user's file name is kept as text only (the Tenable parser reads its extension)
    upload.scan_file.save(f"{uuid4().hex}.scan", ContentFile(data), save=False)
    try:
        upload.save()
    except Exception:
        upload.scan_file.delete(save=False)
        raise
    transaction.on_commit(lambda: dojo_dispatch_task(tasks.run_smart_upload, upload.id, force_async=True))
    return upload


# ---------------------------------------------------------------------------------------------------------------- serialisation


def _model_fields() -> dict:
    return {field.name: field for field in Finding._meta.concrete_fields
            if not field.is_relation and not field.primary_key and field.name not in SKIPPED_FIELDS
            and not getattr(field, "auto_now", False) and not getattr(field, "auto_now_add", False)}


def _no_nul(value, dropped: set):
    """``value`` with NUL characters removed from every string in it (PostgreSQL text and jsonb refuse them)."""
    if isinstance(value, str):
        if NUL in value:
            dropped.add("nul_characters")
            return value.replace(NUL, "")
        return value
    if isinstance(value, list):
        return [_no_nul(item, dropped) for item in value]
    if isinstance(value, dict):
        return {_no_nul(str(key), dropped): _no_nul(item, dropped) for key, item in value.items()}
    return value


def _jsonable(value):
    """(ok, value as JSON). Dates as ISO text, decimals as text; anything else JSON cannot hold is refused."""
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return True, value
    if isinstance(value, float):
        return math.isfinite(value), value
    if isinstance(value, (date, datetime)):
        return True, value.isoformat()
    if isinstance(value, Decimal):
        return value.is_finite(), str(value)
    try:
        json.dumps(value)
    except (TypeError, ValueError):
        return False, None
    return True, value


def _strings(values) -> list:
    if not values:
        return []
    if isinstance(values, str):
        values = [values]
    try:
        return [str(value) for value in values if value is not None and str(value)]
    except TypeError:
        return []


def serialize(finding, dropped: set) -> dict:
    """An unsaved parser Finding as JSON: its model fields, tags, vulnerability ids, CWEs, locations and endpoints."""
    fields = {}
    for name, field in _model_fields().items():
        value = getattr(finding, field.attname, None)
        if value is None:
            continue
        ok, value = _jsonable(value)
        if ok:
            fields[name] = value
        else:
            dropped.add(name)
    cwes = []
    for cwe in getattr(finding, "unsaved_cwes", None) or []:
        try:
            cwes.append(int(cwe))
        except (TypeError, ValueError):
            dropped.add("unsaved_cwes")
    locations = []
    for location in getattr(finding, "unsaved_locations", None) or []:
        ok, data = _jsonable(location.data) if isinstance(location, LocationData) else (False, None)
        if ok:
            locations.append({"type": location.type, "data": data})
        else:
            dropped.add("unsaved_locations")
    endpoints = []
    for endpoint in getattr(finding, "unsaved_endpoints", None) or []:
        if isinstance(endpoint, Endpoint):
            endpoints.append({name: getattr(endpoint, name, None) for name in ENDPOINT_FIELDS})
        else:
            dropped.add("unsaved_endpoints")
    for extra in EXTRAS:
        if getattr(finding, extra, None):
            dropped.add(extra)
    return _no_nul({"fields": fields, "tags": _strings(getattr(finding, "unsaved_tags", None)),
                    "vulnerability_ids": _strings(getattr(finding, "unsaved_vulnerability_ids", None)), "cwes": cwes,
                    "locations": locations, "endpoints": endpoints}, dropped)


def _endpoint_from_location(data: dict) -> Endpoint:
    if data.get("host"):
        return Endpoint(protocol=data.get("protocol") or None, userinfo=data.get("user_info") or None,
                        host=data.get("host"), port=data.get("port"), path=data.get("path") or None,
                        query=data.get("query") or None, fragment=data.get("fragment") or None)
    url = str(data.get("url") or "")
    return Endpoint.from_uri(url if "://" in url else f"//{url}")


def _location_from_endpoint(data: dict) -> LocationData:
    return LocationData.url(host=data.get("host") or "", port=data.get("port"), protocol=data.get("protocol") or "",
                            path=data.get("path") or "", query=data.get("query") or "",
                            fragment=data.get("fragment") or "", user_info=data.get("userinfo") or "")


def build_finding(payload: dict) -> Finding:
    """A fresh unsaved Finding from a payload (one per target asset, so the importer never shares objects)."""
    model_fields = _model_fields()
    values = {}
    for name, stored in (payload.get("fields") or {}).items():
        field = model_fields.get(name)
        if field is None:
            continue
        kind, value = field.get_internal_type(), stored
        try:
            if kind == "DateTimeField" and isinstance(stored, str):
                value = parse_datetime(stored)
            elif kind == "DateField" and isinstance(stored, str):
                value = parse_date(stored[:10])
            elif kind == "DecimalField" and isinstance(stored, str):
                value = Decimal(stored)
        except (ValueError, InvalidOperation):
            continue
        values[field.attname] = value
    finding = Finding(**values)
    finding.unsaved_tags = list(payload.get("tags") or []) or None
    finding.unsaved_vulnerability_ids = list(payload.get("vulnerability_ids") or []) or None
    finding.unsaved_cwes = list(payload.get("cwes") or []) or None
    locations, endpoints = payload.get("locations") or [], payload.get("endpoints") or []
    # Either list follows the Locations switch as it is now, whichever way the upload stored it
    if locations_enabled():
        finding.unsaved_locations = [LocationData(type=loc["type"], data=loc["data"]) for loc in locations]
        finding.unsaved_locations += [_location_from_endpoint(ep) for ep in endpoints if ep.get("host")]
    else:
        converted = []
        for loc in locations:
            if loc.get("type") == "url":
                try:
                    converted.append(_endpoint_from_location(loc.get("data") or {}))
                except Exception:  # noqa: S112 -- an unparsable URL is skipped, like the OSS parsers do
                    continue
        finding.unsaved_endpoints = [Endpoint(**{k: ep.get(k) for k in ENDPOINT_FIELDS}) for ep in endpoints]
        finding.unsaved_endpoints += converted
    return finding


# ---------------------------------------------------------------------------------------------------------------- hosts


def _idna(name: str) -> str:
    try:
        import idna  # noqa: PLC0415 -- optional: UTS #46 when the package is installed
    except ImportError:  # pragma: no cover -- the image ships idna; encodings.idna (IDNA 2003) otherwise
        return name.encode("idna").decode("ascii")
    return idna.encode(name, uts46=True).decode("ascii")


def normalize_host(host) -> str:
    """
    One spelling per host: IPv4 and IPv6 literals in their compressed form (brackets and zone dropped), names
    lower-cased, without a trailing dot and IDNA-encoded to ASCII. Whitespace, control characters or a name IDNA
    refuses give "" (no routing).
    """
    text = str(host or "").strip()
    if not text or any(ch.isspace() or not ch.isprintable() for ch in text):
        return ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return ipaddress.ip_address(text.split("%", 1)[0]).compressed[:MAX_HOST_CHARS]
    except ValueError:
        pass
    text = text.rstrip(".")
    if not text:
        return ""
    try:
        text = _idna(text.lower())
    except (UnicodeError, ValueError):
        return ""
    return text.lower()[:MAX_HOST_CHARS]


def _url_host(url: str) -> str:
    """The host of a URL; a bare IPv6 literal (``http://2001:db8::1/x``, which urlsplit reads as 2001) included."""
    rest = url.split("://", 1)[1] if "://" in url else url.lstrip("/")
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].rsplit("@", 1)[-1]
    try:
        return ipaddress.ip_address(authority.strip("[]").split("%", 1)[0]).compressed
    except ValueError:
        pass
    try:
        return urlsplit(url if "://" in url else f"//{url.lstrip('/')}").hostname or ""
    except ValueError:
        return ""


def _location_host(location: dict) -> str:
    if location.get("type") != "url":
        return ""
    data = location.get("data") or {}
    host = data.get("host")
    if not host and data.get("url"):
        host = _url_host(str(data["url"]))
    return normalize_host(host)


def _entries(payload: dict) -> list[tuple[str, dict, str]]:
    """(list name, entry, host) for every location and endpoint, in the parser's order."""
    entries = [("locations", entry, _location_host(entry)) for entry in payload["locations"]]
    entries += [("endpoints", entry, normalize_host(entry.get("host"))) for entry in payload["endpoints"]]
    return entries


def _nmap_parts(payload: dict, entries) -> list[str] | None:
    """
    The Nmap parser appends one description block per location, in location order: "### Host" blocks for an open
    port (each naming its host), parts joined by "-----" for a vulners result. None when the text and the locations
    do not line up one to one, so nothing is attributed by guesswork.
    """
    if payload["locations"] and payload["endpoints"]:
        return None
    description = str(payload["fields"].get("description") or "")
    if description.startswith(NMAP_HOST_BLOCK):
        parts = [NMAP_HOST_BLOCK + part for part in description.split(NMAP_HOST_BLOCK)[1:]]
        if len(parts) != len(entries):
            return None
        for part, (_kind, entry, _host) in zip(parts, entries, strict=True):
            raw = (entry.get("data") or {}).get("host") if "data" in entry else entry.get("host")
            raw = str(raw or "").lower()
            if not raw or raw not in part.lower():
                return None
        return parts
    if description.startswith("### Vulnerability"):
        parts = description.split(NMAP_VULN_SEPARATOR)
        return parts if len(parts) == len(entries) else None
    return None


# Scan types whose merged multi-host findings can be split back per host (their text is per location, in order).
# Every other parser appends host output to one text (Tenable plugin output, Nexpose and OpenVAS v2 merges, a
# Universal Parser record naming several hosts): such a finding is kept whole and unassigned, never copied.
SPLITTERS = {"Nmap Scan": _nmap_parts}


def _too_many() -> SmartUploadError:
    return SmartUploadError(_("The scan file holds more than %(count)s findings.") % {"count": MAX_UPLOAD_FINDINGS})


def _too_large() -> SmartUploadError:
    return SmartUploadError(_("The parsed findings are too large to store (more than %(size)s MB).")
                            % {"size": max(1, MAX_UPLOAD_PAYLOAD_BYTES // (1024 * 1024))})


def split_by_host(payload: dict, scan_type: str = "", *, max_items: int | None = None,
                  max_bytes: int | None = None) -> tuple[list[Item], bool, int]:
    """
    One item per host the finding was found on, each with that host's locations and, for a splittable scan type,
    only that host's text. Returns (items, unsplit, JSON size of the items): a multi-host finding that cannot be split
    safely is one item with host "" (it routes nowhere) and unsplit True.

    Linear in the locations (one grouping pass). ``max_items`` and ``max_bytes`` are what the upload has left: more
    hosts than ``max_items`` raise before any copy is built, and the copies stop as soon as they pass ``max_bytes``.
    """
    entries = _entries(payload)
    by_host: dict[str, list[int]] = defaultdict(list)
    for index, (_kind, _entry, host) in enumerate(entries):
        if host:
            by_host[host].append(index)
    splitter = SPLITTERS.get(scan_type)
    parts = None
    if len(by_host) > 1 and splitter and all(host for _kind, _entry, host in entries):
        parts = splitter(payload, entries)
    if parts is None:
        if len(by_host) > 1:
            unsplit, item = True, Item("", payload)
        else:
            unsplit, item = False, Item(next(iter(by_host), ""), payload)
        if max_items is not None and max_items < 1:
            raise _too_many()
        size = len(json.dumps(payload, default=str))
        if max_bytes is not None and size > max_bytes:
            raise _too_large()
        return [item], unsplit, size
    if max_items is not None and len(by_host) > max_items:
        raise _too_many()
    joiner = "" if parts[0].startswith(NMAP_HOST_BLOCK) else NMAP_VULN_SEPARATOR
    items, size = [], 0
    for host, mine in by_host.items():
        copy = {**payload, "fields": dict(payload["fields"])}
        copy["locations"] = [entries[i][1] for i in mine if entries[i][0] == "locations"]
        copy["endpoints"] = [entries[i][1] for i in mine if entries[i][0] == "endpoints"]
        copy["fields"]["description"] = joiner.join(parts[i] for i in mine)
        if "nb_occurences" in copy["fields"]:
            copy["fields"]["nb_occurences"] = len(mine)
        size += len(json.dumps(copy, default=str))
        if max_bytes is not None and size > max_bytes:
            raise _too_large()
        items.append(Item(host, copy))
    return items, False, size


def fingerprint(scan_type: str, item: Item, uploader_id) -> str:
    """Per uploader: another user's upload of the same scan never takes over, moves or re-dates these rows."""
    fields = {key: value for key, value in item.payload["fields"].items() if key != "date"}  # the date moves daily
    canonical = json.dumps([uploader_id, scan_type, item.host, {**item.payload, "fields": fields}], sort_keys=True,
                           default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


# ---------------------------------------------------------------------------------------------------------------- the task


class PreParsed:

    """A parser that returns findings parsed already; any other attribute is the scan type's own parser's."""

    def __init__(self, base, findings):
        self.base = base
        self.findings = findings

    def get_findings(self, scan_file, test):
        return self.findings

    def __getattr__(self, name):
        return getattr(self.base, name)


def _meets(severity, minimum: str) -> bool:
    return Finding.SEVERITIES.get(str(severity), Finding.SEVERITIES["Info"]) <= Finding.SEVERITIES[minimum]


def _parse(upload: SmartUpload, dropped: set, stats: dict) -> list[Item]:
    limit = ingest_services.import_limit()
    with upload.scan_file.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit or b"\x00" in data:
        raise SmartUploadError(_("The scan file is larger than the import limit or not a text report."))
    parser = _parser_for(upload.scan_type)
    scan = ContentFile(data, name=upload.file_name)
    unreadable = _("The scan file could not be read as %(scan_type)s.") % {"scan_type": upload.scan_type}
    try:
        test = Test(title=upload.scan_type, scan_type=upload.scan_type, test_type=Test_Type(name=upload.scan_type))
        findings = list(parser.get_findings(scan, test) or [])
    except IngestFileError as exc:
        raise SmartUploadError(str(exc)) from exc
    except Exception as exc:
        logger.warning("Smart Upload %s: the %s parser failed: %s", upload.pk, upload.scan_type, type(exc).__name__)
        raise SmartUploadError(unreadable) from exc
    if len(findings) > MAX_UPLOAD_FINDINGS:
        raise _too_many()
    minimum = upload.options.get("minimum_severity") or "Info"
    items, size = [], 0
    for finding in findings:
        if not _meets(finding.severity, minimum):
            continue
        # Each split gets what the upload has left, so a merged finding cannot build copies past either limit
        parts, unsplit, part_size = split_by_host(serialize(finding, dropped), upload.scan_type,
                                                  max_items=MAX_UPLOAD_FINDINGS - len(items),
                                                  max_bytes=MAX_UPLOAD_PAYLOAD_BYTES - size)
        stats["unsplit"] += int(unsplit)
        items.extend(parts)
        size += part_size
    return items


def _assignments(hosts: set[str]) -> dict[str, set[int]]:
    targets: dict[str, set[int]] = defaultdict(set)
    ordered = sorted(hosts)
    for start in range(0, len(ordered), 1000):
        for host, product_id in HostAssignment.objects.filter(host__in=ordered[start:start + 1000]).values_list(
                "host", "product_id"):
            targets[host].add(product_id)
    return targets


def _store_unassigned(upload: SmartUpload, items: list[Item]) -> None:
    rows, seen = [], set()
    for item in items:
        key = fingerprint(upload.scan_type, item, upload.uploaded_by_id)
        if key in seen:
            continue
        seen.add(key)
        fields = item.payload["fields"]
        severity = str(fields.get("severity") or "Info")
        rows.append(UnassignedFinding(
            upload=upload, scan_type=upload.scan_type, host=item.host, title=str(fields.get("title") or "")[:511],
            severity=severity[:20], severity_order=Finding.SEVERITIES.get(severity, Finding.SEVERITIES["Info"]),
            payload=item.payload, fingerprint=key))
    # A finding seen again belongs to the newest upload and its retention starts over. Its own savepoint: a refused
    # insert fails the upload instead of leaving the caller's transaction unusable
    with transaction.atomic():
        UnassignedFinding.objects.bulk_create(rows, batch_size=1000, update_conflicts=True,
                                              unique_fields=["fingerprint"], update_fields=["upload", "created"])


def _distribute(upload: SmartUpload, items: list[Item], user) -> tuple[int, int, int]:
    """Route every item an assignment matches; store the rest. Returns (routed copies, unassigned, refused targets)."""
    targets = _assignments({item.host for item in items if item.host})
    by_product: dict[int, list[int]] = defaultdict(list)
    for index, item in enumerate(items):
        for product_id in targets.get(item.host, ()):
            by_product[product_id].append(index)
    products = Product.objects.select_related("prod_type").in_bulk(list(by_product))
    imported, refused_targets, routed = set(), 0, 0
    for product_id in sorted(by_product):
        indexes = by_product[product_id]
        product = products.get(product_id)
        try:
            if product is None:
                raise AssignDeniedError(DENIED_TARGET)
            with transaction.atomic():
                route([items[i].payload for i in indexes], product, scan_type=upload.scan_type,
                      options=upload.options, user=user)
        except SmartUploadError:
            refused_targets += 1
        except Exception:
            logger.exception("Smart Upload %s: routing to asset %s failed", upload.pk, product_id)
            refused_targets += 1
        else:
            routed += len(indexes)
            imported.update(indexes)
    # Kept only when no asset took it: a copy refused by an asset the uploader cannot see, next to a copy imported
    # elsewhere, would tell the uploader that a hidden rule exists
    leftover = [item for index, item in enumerate(items) if index not in imported]
    _store_unassigned(upload, leftover)
    return routed, len(leftover), refused_targets


def run_smart_upload(upload_id: int) -> SmartUpload | None:
    """Parse, route and store one queued upload (the Celery task's body). A second delivery does nothing."""
    with transaction.atomic():
        upload = SmartUpload.objects.select_for_update().filter(pk=upload_id).first()
        if upload is None or upload.status != SmartUpload.Status.QUEUED:
            return upload
        upload.status = SmartUpload.Status.RUNNING
        upload.save(update_fields=["status"])
    started, dropped, refused_targets, stats = timezone.now(), set(), 0, {"unsplit": 0}
    user = upload.uploaded_by
    try:
        if user is None or not user.is_active or not user_has_configuration_permission(user,
                                                                                         SMART_UPLOAD_PERMISSION):
            raise SmartUploadError(_("The uploader may no longer use Smart Upload."))
        with impersonate(user):
            items = _parse(upload, dropped, stats)
            upload.parsed = len(items)
            upload.routed, upload.unassigned, refused_targets = _distribute(upload, items, user)
        upload.status = SmartUpload.Status.DONE
    except SmartUploadError as exc:
        upload.status, upload.error = SmartUpload.Status.FAILED, str(exc)
    except Exception:
        logger.exception("Smart Upload %s failed", upload.pk)
        upload.status, upload.error = SmartUpload.Status.FAILED, _("The upload failed. The server log has the details.")
    finally:
        upload.scan_file.delete(save=False)
        upload.finished = timezone.now()
        upload.save(update_fields=["status", "error", "parsed", "routed", "unassigned", "scan_file", "finished"])
    done = upload.status == SmartUpload.Status.DONE
    summary = (f"Smart Upload of {upload.file_name} ({upload.scan_type}): {upload.routed} routed, "
               f"{upload.unassigned} unassigned" if done else
               f"Smart Upload of {upload.file_name} ({upload.scan_type}) failed: {upload.error}")
    record_event(source=Source.IMPORT, operation="smart_upload", status=Status.SUCCESS if done else Status.FAILED,
                 summary=summary, actor=upload.uploaded_by_id, related_object=upload, started_at=started,
                 detail={"upload_id": upload.id, "scan_type": upload.scan_type, "parsed": upload.parsed,
                         "routed": upload.routed, "unassigned": upload.unassigned,
                         "refused_targets": refused_targets, "unsplit": stats["unsplit"], "dropped": sorted(dropped)})
    return upload


# ---------------------------------------------------------------------------------------------------------------- routing


def route(payloads: list[dict], product: Product, *, scan_type: str, options: dict, user,
          close_old_findings: bool | None = None) -> ImportResult:
    """
    Import findings into ``product``'s "Smart Upload" engagement: reimport into the test named for the scan type, or
    import a new one. Raises AssignDeniedError without the import permission and SmartUploadError for an archived
    target or a scan type no longer accepted, before anything is written.
    """
    if not user_has_permission(user, product, Permissions.Import_Scan_Result):
        raise AssignDeniedError(DENIED_TARGET)
    if not is_live(product):
        raise SmartUploadError(ARCHIVED_TARGET)
    with transaction.atomic():
        # One upload or assign at a time per asset finds or makes its Smart Upload engagement and test
        list(Product.objects.select_for_update().filter(pk=product.pk).values_list("pk", flat=True))
        return _route_locked(payloads, product, scan_type=scan_type, options=options, user=user,
                             close_old_findings=close_old_findings)


def _route_locked(payloads, product, *, scan_type, options, user, close_old_findings) -> ImportResult:
    parser = _parser_for(scan_type)
    engagement = get_last_object_or_none(Engagement, product=product, name=SMART_UPLOAD_ENGAGEMENT)
    if engagement is None:
        engagement = AutoCreateContextManager().get_or_create_engagement(
            engagement_name=SMART_UPLOAD_ENGAGEMENT, product_name=product.name,
            product_type_name=product.prod_type.name, auto_create_context=True)
    if not is_live(engagement):
        raise SmartUploadError(_("The asset's Smart Upload engagement is archived."))
    test = get_last_object_or_none(Test, engagement=engagement, title=scan_type, scan_type=scan_type)
    if test is not None and not is_live(test):
        raise SmartUploadError(_("The asset's %(scan_type)s test is archived.") % {"scan_type": scan_type})
    push_to_jira = bool(get_system_setting("enable_jira") and jira_services.get_project(engagement)
                        and jira_services.is_push_all_issues(engagement))
    scan_date = parse_date(options["scan_date"]) if options.get("scan_date") else None
    import_options = {
        "user": user, "scan_file": None, "scan_type": scan_type, "environment": "Development",
        "auto_create_context": True, "parser": PreParsed(parser, [build_finding(p) for p in payloads]),
        "minimum_severity": options.get("minimum_severity") or "Info", "active": options.get("active"),
        "verified": options.get("verified"), "scan_date": scan_date, "version": options.get("version") or None,
        "tags": options.get("tags") or None, "group_by": options.get("group_by") or None, "push_to_jira": push_to_jira,
    }
    import_options.update({key: options[key] for key in ("branch_tag", "commit_hash", "build_id") if options.get(key)})
    pghistory.context(source="import", scan_type=scan_type)
    if test is not None:
        close_old = bool(options.get("close_old_findings")) if close_old_findings is None else close_old_findings
        return reimport_scan(test=test, reimporter_class=IngestReImporter, close_old_findings=close_old,
                             **import_options)
    return import_scan(engagement=engagement, importer_class=IngestImporter, test_title=scan_type,
                       close_old_findings=False, **import_options)


# ---------------------------------------------------------------------------------------------------------------- actions


def _ids(ids) -> list[int]:
    selected = []
    for value in ids or []:
        try:
            number = int(value)
        except (TypeError, ValueError):
            continue
        if 0 < number <= MAX_DB_ID and number not in selected:
            selected.append(number)
        if len(selected) >= MAX_SELECTED:
            break
    return selected


def _pk(value) -> int | None:
    value = getattr(value, "pk", value)
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 0 < number <= MAX_DB_ID else None


def _existing_asset(product, user) -> Product:
    target = Product.objects.select_related("prod_type").filter(pk=_pk(product)).first()
    # A missing asset and one the user cannot import into get the same answer; archived only once authorized
    if target is None or not user_has_permission(user, target, Permissions.Import_Scan_Result):
        raise AssignDeniedError(DENIED_TARGET)
    if not is_live(target):
        raise SmartUploadError(ARCHIVED_TARGET)
    return target


def _new_asset(name, organization, user) -> Product:
    org = Product_Type.objects.filter(pk=_pk(organization)).first()
    if org is None or not user_has_permission(user, org, Permissions.Product_Type_Add_Product):
        raise AssignDeniedError(DENIED_ORGANIZATION)
    if not is_live(org):
        raise SmartUploadError(_("This organization is archived. Restore it to add assets to it."))
    name = str(name or "").strip()
    if any(not ch.isprintable() for ch in name):
        raise SmartUploadError(_("The asset name contains a control or NUL character."))
    if not name or len(name) > 255:
        raise SmartUploadError(_("Enter an asset name of at most 255 characters."))
    taken = SmartUploadError(_("An asset with this name already exists."))
    if Product.objects.filter(name=name).exists():
        raise taken
    try:
        with transaction.atomic():
            target = Product.objects.create(name=name, prod_type=org, description=name)
    except IntegrityError as exc:
        raise taken from exc
    if not user_has_permission(user, target, Permissions.Import_Scan_Result):
        raise AssignDeniedError(DENIED_TARGET)
    return target


def _record_rules(rows, target: Product, user) -> tuple[int, int]:
    """
    Record the selected hosts as rules of ``target``: needs pro_ingest.add_hostassignment and Product_Edit on it.
    A host another asset already holds is bound again only when the user may edit that asset too, so nobody can
    pull a host away from (or duplicate it next to) an asset they cannot manage. Returns (created, refused).
    """
    hosts = sorted({row.host for row in rows if row.host})
    if not hosts:
        return 0, 0
    if not (user_has_configuration_permission(user, HOST_RULE_PERMISSION)
            and user_has_permission(user, target, Permissions.Product_Edit)):
        return 0, len(hosts)
    held = HostAssignment.objects.filter(host__in=hosts).exclude(product=target).select_related("product")
    blocked = {rule.host for rule in held if not user_has_permission(user, rule.product, Permissions.Product_Edit)}
    existing = set(HostAssignment.objects.filter(host__in=hosts, product=target).values_list("host", flat=True))
    new = [host for host in hosts if host not in blocked and host not in existing]
    HostAssignment.objects.bulk_create([HostAssignment(host=host, product=target, created_by=user) for host in new],
                                       ignore_conflicts=True)
    return len(new), len(blocked)


def assign(ids, *, user, product=None, new_asset_name=None, organization=None) -> AssignResult:
    """
    Import the selected unassigned findings (the user's own; a superuser's any) into an asset (an existing one, or a
    new one in ``organization``), record their hosts as rules where the user may (``_record_rules``) and delete the
    rows; all or nothing. Rows of other users count as missing. Raises SmartUploadError.

    Close Old Findings never applies here: a selection is not a whole scan.
    """
    if not user_has_configuration_permission(user, UNASSIGNED_CHANGE_PERMISSION):
        raise SmartUploadDeniedError(_("You are not authorized to assign unassigned findings."))
    selected = _ids(ids)
    with transaction.atomic():
        # Locked: a second assign or a disregard of the same rows waits, then finds them gone
        rows = list(visible_unassigned(user).select_for_update(of=("self",)).filter(pk__in=selected)
                    .select_related("upload").order_by("id"))
        if not rows:
            raise SmartUploadError(_("Select at least one unassigned finding."))
        if new_asset_name is not None:
            target = _new_asset(new_asset_name, organization, user)
        else:
            target = _existing_asset(product, user)
        created, refused = _record_rules(rows, target, user)
        groups: dict[tuple[str, int], list[UnassignedFinding]] = defaultdict(list)
        for row in rows:
            groups[row.scan_type, row.upload_id].append(row)
        for key in sorted(groups):
            group = groups[key]  # each row's own upload options
            route([row.payload for row in group], target, scan_type=key[0], options=group[0].upload.options,
                  user=user, close_old_findings=False)
        UnassignedFinding.objects.filter(pk__in=[row.pk for row in rows]).delete()
    return AssignResult(assigned=len(rows), product=target, rules_created=created, rules_refused=refused)


def disregard(ids, *, user) -> int:
    """Delete the selected rows; uploading the same scan again brings them back (Pro)."""
    if not user_has_configuration_permission(user, UNASSIGNED_DELETE_PERMISSION):
        raise SmartUploadDeniedError(_("You are not authorized to disregard unassigned findings."))
    return visible_unassigned(user).filter(pk__in=_ids(ids)).delete()[0]
