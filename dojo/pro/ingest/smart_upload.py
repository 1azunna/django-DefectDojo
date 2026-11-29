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
    MAX_HOST_CHARS,
    MAX_SELECTED,
    SMART_UPLOAD_ENGAGEMENT,
    SMART_UPLOAD_PERMISSION,
    SMART_UPLOAD_SCAN_TYPES,
    UNASSIGNED_DELETE_PERMISSION,
    UNASSIGNED_RETENTION_DAYS,  # noqa: F401 -- re-exported: the retention the purge task applies
    UNASSIGNED_VIEW_PERMISSION,
)
from dojo.pro.ingest.constants import MAX_UPLOAD_FINDINGS as _MAX_UPLOAD_FINDINGS
from dojo.pro.ingest.importers import IngestImporter, IngestReImporter
from dojo.pro.ingest.models import HostAssignment, SmartUpload, UnassignedFinding
from dojo.pro.ingest.parsing import IngestFileError, MappedParser
from dojo.tools.factory import get_parser
from dojo.tools.locations import LocationData
from dojo.utils import get_last_object_or_none, get_system_setting

logger = logging.getLogger(__name__)

MAX_UPLOAD_FINDINGS = _MAX_UPLOAD_FINDINGS
OSS_SCAN_TYPES = frozenset(name for name, _label in SMART_UPLOAD_SCAN_TYPES)
DENIED_TARGET = _lazy("Choose an asset you can import findings into.")
DENIED_ORGANIZATION = _lazy("Choose an organization you can add assets to.")
ARCHIVED_TARGET = _lazy("This asset is archived. Restore it to assign findings to it.")
# Parser attributes the importer never sees: named in the upload's event instead of being dropped silently
EXTRAS = ("unsaved_files", "unsaved_request", "unsaved_response", "unsaved_req_resp")
ENDPOINT_FIELDS = ("protocol", "userinfo", "host", "port", "path", "query", "fragment")
SKIPPED_FIELDS = frozenset(("hash_code",))
OPTION_TEXT = ("version", "branch_tag", "commit_hash", "build_id", "group_by")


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


# ---------------------------------------------------------------------------------------------------------------- scan types


def scan_type_choices() -> list[tuple[str, str]]:
    """Pro's fixed list (its labels) followed by the active Universal Parser definitions."""
    choices = [(name, str(label)) for name, label in SMART_UPLOAD_SCAN_TYPES]
    choices += [(parser.scan_type, parser.scan_type) for parser in ingest_services.importable_parsers().only("label")]
    return choices


def _parser_for(scan_type):
    """The parser of an accepted scan type; refuses any other (an OSS type outside the list, an inactive definition)."""
    if scan_type in OSS_SCAN_TYPES:
        return get_parser(scan_type)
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
    """The upload's import options as JSON (Pro's form fields)."""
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
    data = _read_capped(scan_file)
    upload = SmartUpload(uploaded_by=user, scan_type=scan_type, file_name=_file_name(scan_file),
                         options=clean_options(options or {}))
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
    return {"fields": fields, "tags": _strings(getattr(finding, "unsaved_tags", None)),
            "vulnerability_ids": _strings(getattr(finding, "unsaved_vulnerability_ids", None)), "cwes": cwes,
            "locations": locations, "endpoints": endpoints}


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


def normalize_host(host) -> str:
    text = str(host or "").strip().lower().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text[:MAX_HOST_CHARS]


def _location_host(location: dict) -> str:
    if location.get("type") != "url":
        return ""
    data = location.get("data") or {}
    host = data.get("host")
    if not host and data.get("url"):
        url = str(data["url"])
        try:
            host = urlsplit(url if "://" in url else f"//{url}").hostname
        except ValueError:
            host = ""
    return normalize_host(host)


def split_by_host(payload: dict) -> list[Item]:
    """One item per host the finding was found on; parts with no host go with every copy (or alone, host "")."""
    by_host: dict[str, dict] = {}
    hostless = {"locations": [], "endpoints": []}
    for kind, entries, host_of in (("locations", payload["locations"], _location_host),
                                   ("endpoints", payload["endpoints"], lambda ep: normalize_host(ep.get("host")))):
        for entry in entries:
            host = host_of(entry)
            if host:
                by_host.setdefault(host, {"locations": [], "endpoints": []})[kind].append(entry)
            else:
                hostless[kind].append(entry)
    if len(by_host) <= 1:
        return [Item(next(iter(by_host), ""), payload)]
    items = []
    for host, parts in by_host.items():
        copy = dict(payload)
        copy["locations"] = parts["locations"] + hostless["locations"]
        copy["endpoints"] = parts["endpoints"] + hostless["endpoints"]
        items.append(Item(host, copy))
    return items


def fingerprint(scan_type: str, item: Item) -> str:
    fields = {key: value for key, value in item.payload["fields"].items() if key != "date"}  # the date moves daily
    canonical = json.dumps([scan_type, item.host, {**item.payload, "fields": fields}], sort_keys=True, default=str)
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


def _parse(upload: SmartUpload, dropped: set) -> list[Item]:
    limit = ingest_services.import_limit()
    with upload.scan_file.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit or b"\x00" in data:
        raise SmartUploadError(_("The scan file is larger than the import limit or not a text report."))
    parser = _parser_for(upload.scan_type)
    scan = ContentFile(data, name=upload.file_name)
    unreadable = _("The scan file could not be read as %(scan_type)s.") % {"scan_type": upload.scan_type}
    try:
        if hasattr(parser, "get_tests"):
            findings = [finding for test in parser.get_tests(upload.scan_type, scan) or []
                        for finding in (test.findings or [])]
        else:
            test = Test(title=upload.scan_type, scan_type=upload.scan_type,
                        test_type=Test_Type(name=upload.scan_type))
            findings = list(parser.get_findings(scan, test) or [])
    except IngestFileError as exc:
        raise SmartUploadError(str(exc)) from exc
    except Exception as exc:
        logger.warning("Smart Upload %s: the %s parser failed: %s", upload.pk, upload.scan_type, type(exc).__name__)
        raise SmartUploadError(unreadable) from exc
    if len(findings) > MAX_UPLOAD_FINDINGS:
        raise SmartUploadError(_("The scan file holds more than %(count)s findings.") % {"count": MAX_UPLOAD_FINDINGS})
    minimum = upload.options.get("minimum_severity") or "Info"
    items = []
    for finding in findings:
        if _meets(finding.severity, minimum):
            items.extend(split_by_host(serialize(finding, dropped)))
    if len(items) > MAX_UPLOAD_FINDINGS:
        raise SmartUploadError(_("The scan file holds more than %(count)s findings.") % {"count": MAX_UPLOAD_FINDINGS})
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
        key = fingerprint(upload.scan_type, item)
        if key in seen:
            continue
        seen.add(key)
        fields = item.payload["fields"]
        severity = str(fields.get("severity") or "Info")
        rows.append(UnassignedFinding(
            upload=upload, scan_type=upload.scan_type, host=item.host, title=str(fields.get("title") or "")[:511],
            severity=severity[:20], severity_order=Finding.SEVERITIES.get(severity, Finding.SEVERITIES["Info"]),
            payload=item.payload, fingerprint=key))
    # A finding seen again belongs to the newest upload and its retention starts over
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
    refused_items, refused_targets, routed = set(), 0, 0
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
            refused_items.update(indexes)
            refused_targets += 1
        except Exception:
            logger.exception("Smart Upload %s: routing to asset %s failed", upload.pk, product_id)
            refused_items.update(indexes)
            refused_targets += 1
        else:
            routed += len(indexes)
    leftover = [item for index, item in enumerate(items) if index in refused_items or not targets.get(item.host)]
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
    started, dropped, refused_targets = timezone.now(), set(), 0
    user = upload.uploaded_by
    try:
        if user is None or not user.is_active or not user_has_configuration_permission(user,
                                                                                         SMART_UPLOAD_PERMISSION):
            raise SmartUploadError(_("The uploader may no longer use Smart Upload."))
        with impersonate(user):
            items = _parse(upload, dropped)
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
                         "refused_targets": refused_targets, "dropped": sorted(dropped)})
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
        if number > 0 and number not in selected:
            selected.append(number)
        if len(selected) >= MAX_SELECTED:
            break
    return selected


def _pk(value) -> int | None:
    value = getattr(value, "pk", value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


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


def assign(ids, *, user, product=None, new_asset_name=None, organization=None) -> AssignResult:
    """
    Import the selected unassigned findings into an asset (an existing one, or a new one in ``organization``), record
    their hosts as assignments of that asset and delete the rows; all or nothing. Raises SmartUploadError.

    Close Old Findings never applies here: a selection is not a whole scan.
    """
    if not user_has_configuration_permission(user, UNASSIGNED_VIEW_PERMISSION):
        raise SmartUploadDeniedError(_("You are not authorized to assign unassigned findings."))
    rows = list(UnassignedFinding.objects.filter(pk__in=_ids(ids)).select_related("upload").order_by("id"))
    if not rows:
        raise SmartUploadError(_("Select at least one unassigned finding."))
    with transaction.atomic():
        if new_asset_name is not None:
            target = _new_asset(new_asset_name, organization, user)
        else:
            target = _existing_asset(product, user)
        HostAssignment.objects.bulk_create(
            [HostAssignment(host=host, product=target, created_by=user) for host in sorted({r.host for r in rows if r.host})],
            ignore_conflicts=True)
        groups: dict[tuple[str, int], list[UnassignedFinding]] = defaultdict(list)
        for row in rows:
            groups[row.scan_type, row.upload_id].append(row)
        for key in sorted(groups):
            group = groups[key]
            route([row.payload for row in group], target, scan_type=key[0], options=group[0].upload.options,
                  user=user, close_old_findings=False)
        UnassignedFinding.objects.filter(pk__in=[row.pk for row in rows]).delete()
    return AssignResult(assigned=len(rows), product=target)


def disregard(ids, *, user) -> int:
    """Delete the selected rows; uploading the same scan again brings them back (Pro)."""
    if not user_has_configuration_permission(user, UNASSIGNED_DELETE_PERMISSION):
        raise SmartUploadDeniedError(_("You are not authorized to disregard unassigned findings."))
    return UnassignedFinding.objects.filter(pk__in=_ids(ids)).delete()[0]
