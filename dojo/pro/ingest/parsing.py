"""
Universal Parser mapping engine (connectors-import.md "Universal Parser").

A parser definition maps fields of a CSV, JSON or XML report onto finding fields. Everything here is data-only:
a query path is a plain walk over dictionary keys (``a.b``, ``tags[]`` for the elements of a list, ``@id`` for an
XML attribute), never an expression, template or attribute lookup. Untrusted files are parsed from memory with hard
limits: file size, JSON and XML nesting depth, XML element count, CSV columns and field size, record count, values
per path and characters per value. XML goes through defusedxml with DTDs forbidden, so external entities and entity
expansion are refused before anything is resolved. No function here touches the database or the network.
"""
from __future__ import annotations

import csv
import io
import json
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import date, datetime
from itertools import islice
from xml.etree import ElementTree as ET

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeElementTree
from django.utils.dateparse import parse_date, parse_datetime
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.pro.ingest.constants import (
    FILE_TYPES,
    LABEL_MAX_LENGTH,
    MAX_CSV_CELLS,
    MAX_CSV_COLUMNS,
    MAX_CSV_FIELD_CHARS,
    MAX_CSV_HEADER_CHARS,
    MAX_CWE,
    MAX_FIELDS,
    MAX_JSON_DEPTH,
    MAX_LIST_ITEMS,
    MAX_MAPPINGS,
    MAX_PATH_CHARS,
    MAX_PATH_SEGMENTS,
    MAX_RECORDS,
    MAX_SAMPLE_BYTES,
    MAX_SPLIT_CHARS,
    MAX_TEXT_CHARS,
    MAX_VALUES_PER_PATH,
    MAX_XML_ATTRIBUTES,
    MAX_XML_DEPTH,
    MAX_XML_ELEMENTS,
    SCAN_TYPE_PREFIX,
    UNAVAILABLE_REASON,
)

__all__ = [
    "MAX_RECORDS",
    "MAX_TEXT_CHARS",
    "SUPPORTED_FIELDS",
    "DefinitionError",
    "IngestFileError",
    "MappedParser",
    "Mapping",
    "ParserSpec",
    "inspect",
]

SEVERITIES = {name.lower(): name for name in ("Critical", "High", "Medium", "Low", "Info")}
TRUE_WORDS = frozenset(("true", "yes", "y", "1", "on", "t"))
FALSE_WORDS = frozenset(("false", "no", "n", "0", "off", "f"))
LABEL_RE = re.compile(r"^[A-Za-z0-9 _.()\-]+$")
SEGMENT_RE = re.compile(r"^(?P<key>@?[^.\[\]]+)(?P<many>\[\])?$")
INT_RE = re.compile(r"\d+")
# Token scanners (one character class, no nested repetition: linear). Tags split on a literal comma.
TOKEN_RE = re.compile(r"[^\s,;]+")
# The bytes the JSON depth scan looks at: quotes, backslashes and brackets.
JSON_SPECIAL_RE = re.compile(rb'["\\\[\]{}]')
XML_CHUNK = 1024
REACHABILITY = frozenset(("reachable_runtime", "reachable_static", "potentially_reachable", "unreachable"))


class IngestFileError(ValueError):

    """The uploaded file cannot be read; the message is safe to show to the user."""


class DefinitionError(ValueError):

    """A parser definition is invalid; ``errors`` maps a field name (or "mappings", "label", ...) to messages."""

    def __init__(self, errors: dict[str, list[str]]):
        self.errors = errors
        first = next(iter(errors.values()))[0] if errors else _("The parser definition is invalid.")
        super().__init__(first)


@dataclass(frozen=True)
class FieldSpec:
    name: str
    label: str
    type: str  # string | severity | datetime | cwe | cwe_list | cvssv3 | cvssv4 | int | bool | float | string_list
    help_text: str
    required: bool = False
    multi: bool = False
    supported: tuple[str, ...] = ("string",)
    kwargs: dict = field(default_factory=dict)
    available: bool = True
    reason: str = ""

    def as_contract(self) -> dict:
        """Pro's ``universal_parser/supported_fields`` entry, plus this build's availability."""
        return {"type": self.type, "required": self.required, "multi": self.multi, "target": self.name,
                "label": str(self.label), "help_text": str(self.help_text), "supported": list(self.supported),
                "kwargs": dict(self.kwargs), "selection_type": "|".join(sorted(self.supported)),
                "available": self.available, "reason": str(self.reason)}


_TEXT = ("bool", "int", "float", "string", "string_list")
_BOOL = ("string", "bool", "int")


def _fields() -> dict[str, FieldSpec]:
    rows = (
        FieldSpec("title", gettext_lazy("Title"), "string", gettext_lazy("A short description of the flaw."), required=True),
        FieldSpec("severity", gettext_lazy("Severity"), "severity", gettext_lazy("The severity level of this flaw (Critical, High, Medium, "
                  "Low, Info). Defaults to 'Info' if unknown."), required=True),
        FieldSpec("description", gettext_lazy("Description"), "string", gettext_lazy("Longer more descriptive information about the flaw."),
                  required=True, multi=True, supported=_TEXT),
        FieldSpec("date", gettext_lazy("Date"), "datetime", gettext_lazy("The date the flaw was discovered."), kwargs={"force_date": True}),
        FieldSpec("unsaved_fix_available_date", gettext_lazy("Fix Available Date"), "datetime",
                  gettext_lazy("The date a fixed version of the affected component was released."), kwargs={"force_date": True},
                  available=False, reason=UNAVAILABLE_REASON),
        FieldSpec("cwe", gettext_lazy("CWE"), "cwe", gettext_lazy("The CWE number associated with this flaw."),
                  supported=("int", "string", "string_list")),
        FieldSpec("unsaved_cwes", gettext_lazy("CWEs"), "cwe_list", gettext_lazy("One or more CWE identifiers associated with this flaw. "
                  "Stored in addition to the primary CWE field, so a finding can carry multiple weaknesses."),
                  supported=("int", "string", "string_list")),
        FieldSpec("cvssv3", gettext_lazy("CVSS v3 Vector"), "cvssv3", gettext_lazy("Common Vulnerability Scoring System version 3 (CVSSv3) "
                  "vector associated with this flaw.")),
        FieldSpec("cvssv4", gettext_lazy("CVSS v4 Vector"), "cvssv4", gettext_lazy("Common Vulnerability Scoring System version 4 (CVSSv4) "
                  "vector associated with this flaw.")),
        FieldSpec("mitigation", gettext_lazy("Mitigation"), "string", gettext_lazy("Text describing how to best fix the flaw."), multi=True,
                  supported=_TEXT),
        FieldSpec("impact", gettext_lazy("Impact"), "string", gettext_lazy("Text describing the impact this flaw has on systems, products, "
                  "enterprise, etc."), multi=True, supported=_TEXT),
        FieldSpec("references", gettext_lazy("References"), "string", gettext_lazy("The external documentation available for this flaw."),
                  multi=True, supported=_TEXT),
        FieldSpec("severity_justification", gettext_lazy("Severity Justification"), "string", gettext_lazy("Text describing why a certain "
                  "severity was associated with this flaw."), multi=True, supported=_TEXT),
        FieldSpec("steps_to_reproduce", gettext_lazy("Steps to Reproduce"), "string", gettext_lazy("Text describing the steps that must be "
                  "followed in order to reproduce the flaw / bug."), multi=True, supported=_TEXT),
        FieldSpec("component_name", gettext_lazy("Component Name"), "string", gettext_lazy("Name of the affected component (library name, "
                  "part of a system, ...).")),
        FieldSpec("component_version", gettext_lazy("Component Version"), "string", gettext_lazy("Version of the affected component.")),
        FieldSpec("file_path", gettext_lazy("File Path"), "string", gettext_lazy("Identified file(s) containing the flaw.")),
        FieldSpec("line", gettext_lazy("Line Number"), "int", gettext_lazy("Source line number of the attack vector."),
                  supported=("int", "string"), kwargs={"default_value": None}),
        FieldSpec("active", gettext_lazy("Active"), "bool", gettext_lazy("Denotes if this flaw is active or not."), supported=_BOOL,
                  kwargs={"default_value": True}),
        FieldSpec("verified", gettext_lazy("Verified"), "bool", gettext_lazy("Denotes if this flaw has been manually verified by the "
                  "tester."), supported=_BOOL, kwargs={"default_value": False}),
        FieldSpec("false_p", gettext_lazy("False Positive"), "bool", gettext_lazy("Denotes if this flaw has been deemed a false positive by "
                  "the tester."), supported=_BOOL, kwargs={"default_value": False}),
        FieldSpec("duplicate", gettext_lazy("Duplicate"), "bool", gettext_lazy("Denotes if this flaw is a duplicate of other flaws "
                  "reported."), supported=_BOOL, kwargs={"default_value": False}),
        FieldSpec("epss_score", gettext_lazy("EPSS Score"), "float", gettext_lazy("EPSS score for the CVE. Describes how likely it is the "
                  "vulnerability will be exploited in the next 30 days. Values must be between 0.0 and 1.0"),
                  supported=("string", "int", "float"), kwargs={"min_value": 0.0, "max_value": 1.0}),
        FieldSpec("epss_percentile", gettext_lazy("EPSS Percentile"), "float", gettext_lazy("EPSS percentile for the CVE. Describes how many "
                  "CVEs are scored at or below this one. Values must be between 0.0 and 1.0"),
                  supported=("string", "int", "float"), kwargs={"min_value": 0.0, "max_value": 1.0}),
        FieldSpec("unique_id_from_tool", gettext_lazy("Unique ID From Tool"), "string", gettext_lazy("Vulnerability technical id from the "
                  "source tool. Allows to track unique vulnerabilities.")),
        FieldSpec("vuln_id_from_tool", gettext_lazy("Vuln ID from Tool"), "string", gettext_lazy("Non-unique technical id from the source "
                  "tool associated with the vulnerability type.")),
        FieldSpec("unsaved_tags", gettext_lazy("Tags"), "string_list", gettext_lazy("String tags that help describe this finding."),
                  supported=("string", "string_list")),
        FieldSpec("unsaved_endpoints", gettext_lazy("Endpoints"), "string_list", gettext_lazy("The hosts/URLs within the product that are "
                  "susceptible to this flaw."), supported=("string", "string_list")),
        FieldSpec("unsaved_vulnerability_ids", gettext_lazy("Vulnerability IDs"), "string_list", gettext_lazy("One or more vulnerability "
                  "advisory identifiers associated with this finding (most commonly, CVEs)"),
                  supported=("string", "string_list"), kwargs={"csv_max_length": 25}),
        FieldSpec("unsaved_reachability", gettext_lazy("Reachability"), "string", gettext_lazy("The tool's reachability verdict for this "
                  "flaw. Accepted values: reachable_runtime, reachable_static, potentially_reachable, unreachable. "
                  "Unrecognized values are ignored (the finding's reachability stays unknown).")),
        FieldSpec("unsaved_exposure", gettext_lazy("Asset exposure"), "string", gettext_lazy("The tool's verdict on whether the ASSET this "
                  "flaw lives on can be reached from outside. Accepted values: exposed_public, exposed_limited, "
                  "reachable_private."), available=False, reason=UNAVAILABLE_REASON),
    )
    return {row.name: row for row in rows}


SUPPORTED_FIELDS: dict[str, FieldSpec] = _fields()
IDENTITY_FIELDS = ("title", "severity", "description", "unique_id_from_tool", "cwe", "line", "file_path")


def supported_fields_contract() -> dict:
    return {name: spec.as_contract() for name, spec in SUPPORTED_FIELDS.items()}


# ---------------------------------------------------------------- paths


@dataclass(frozen=True)
class Segment:
    key: str
    many: bool


def parse_path(path: str, *, file_type: str) -> tuple[Segment, ...]:
    """A query path as segments; raises ValueError with a user-facing message."""
    path = (path or "").strip()
    if not path:
        raise ValueError(_("A field path is required."))
    if "\x00" in path:
        raise ValueError(_("A field path cannot contain NUL characters."))
    if len(path) > MAX_PATH_CHARS:
        raise ValueError(_("A field path has more than %(max)s characters.") % {"max": MAX_PATH_CHARS})
    if file_type == "CSV":
        return (Segment(path, many=False),)  # a CSV path is a column header, dots and all
    parts = path.split(".")
    if len(parts) > MAX_PATH_SEGMENTS:
        raise ValueError(_("A field path has more than %(max)s parts.") % {"max": MAX_PATH_SEGMENTS})
    segments = []
    for part in parts:
        match = SEGMENT_RE.match(part)
        if not match:
            raise ValueError(_("The field path %(path)s is not valid.") % {"path": path})
        segments.append(Segment(match["key"], many=bool(match["many"])))
    return tuple(segments)


def walk(node, segments: tuple[Segment, ...], limit: int | None = None) -> list:
    """
    The values at ``segments`` under ``node``: dictionary keys only, ``[]`` takes a list's elements. At most
    ``limit`` values (MAX_VALUES_PER_PATH for a mapping; records_of asks for MAX_RECORDS + 1 and refuses more).
    """
    limit = MAX_VALUES_PER_PATH if limit is None else limit
    current = [node]
    for segment in segments:
        found = []
        for item in current:
            if not isinstance(item, dict) or segment.key not in item:
                continue
            value = item[segment.key]
            if segment.many and isinstance(value, list):
                found.extend(value)
            elif value is not None:
                found.append(value)
            if len(found) >= limit:
                break
        current = found[:limit]
    return current


# ---------------------------------------------------------------- definitions


@dataclass(frozen=True)
class Mapping:
    defectdojo_field: str
    query_path: str
    scan_file_field: str
    segments: tuple[Segment, ...] = field(compare=False, repr=False, default=())

    def as_dict(self) -> dict:
        return {"defectdojo_field": self.defectdojo_field, "query_path": self.query_path,
                "scan_file_field": self.scan_file_field}


def _clean_label(label, errors) -> str:
    label = (label or "").strip() if isinstance(label, str) else ""
    if not label:
        errors.setdefault("label", []).append(_("Parser Name is required."))
    elif len(label) > LABEL_MAX_LENGTH:
        errors.setdefault("label", []).append(
            _("Parser Name has more than %(max)s characters.") % {"max": LABEL_MAX_LENGTH})
    elif not LABEL_RE.match(label):
        errors.setdefault("label", []).append(
            _("Parser Name may contain letters, digits, spaces and the characters _ . ( ) - only."))
    return label


def clean_mappings(raw, file_type: str, errors: dict) -> tuple[Mapping, ...]:
    """Validate mapping rows (dicts with defectdojo_field, query_path, scan_file_field) into Mapping objects."""
    if not isinstance(raw, list | tuple):
        errors.setdefault("mappings", []).append(_("Mappings must be a list."))
        return ()
    if len(raw) > MAX_MAPPINGS:
        errors.setdefault("mappings", []).append(_("A parser has at most %(max)s mappings.") % {"max": MAX_MAPPINGS})
        return ()
    mappings, seen, inputs = [], set(), {}
    for row in raw:
        if not isinstance(row, dict):
            errors.setdefault("mappings", []).append(_("Each mapping must be an object."))
            continue
        name = row.get("defectdojo_field")
        path = row.get("query_path")
        if not isinstance(name, str) or name not in SUPPORTED_FIELDS:
            errors.setdefault("mappings", []).append(_("Unknown DefectDojo field: %(name)s.") % {"name": str(name)[:100]})
            continue
        spec = SUPPORTED_FIELDS[name]
        if not spec.available:
            errors.setdefault(name, []).append(spec.reason)
            continue
        if not isinstance(path, str):
            errors.setdefault(name, []).append(_("A field path is required."))
            continue
        try:
            segments = parse_path(path, file_type=file_type)
        except ValueError as exc:
            errors.setdefault(name, []).append(str(exc))
            continue
        path = path.strip()
        if (name, path) in seen:
            errors.setdefault(name, []).append(_("The input %(path)s is mapped twice.") % {"path": path})
            continue
        seen.add((name, path))
        inputs[name] = inputs.get(name, 0) + 1
        if inputs[name] > 1 and not spec.multi:
            errors.setdefault(name, []).append(_("%(label)s accepts one input.") % {"label": spec.label})
            continue
        label = row.get("scan_file_field")
        if isinstance(label, str) and "\x00" in label:
            errors.setdefault(name, []).append(_("A scan file field name cannot contain NUL characters."))
            continue
        label = label.strip()[:255] if isinstance(label, str) and label.strip() else segments[-1].key[:255]
        mappings.append(Mapping(name, path, label, segments))
    for name, spec in SUPPORTED_FIELDS.items():
        if spec.required and name not in inputs:
            errors.setdefault(name, []).append(_("%(label)s needs at least one input.") % {"label": spec.label})
    return tuple(mappings)


@dataclass(frozen=True)
class ParserSpec:
    label: str
    file_type: str
    records_path: str
    mappings: tuple[Mapping, ...]
    static_tool: bool = False
    dynamic_tool: bool = False
    soc: bool = False
    records_segments: tuple[Segment, ...] = field(compare=False, repr=False, default=())

    @property
    def scan_type(self) -> str:
        return f"{SCAN_TYPE_PREFIX}{self.label}"

    @property
    def matches_on_unique_id(self) -> bool:
        return any(m.defectdojo_field == "unique_id_from_tool" for m in self.mappings)

    @classmethod
    def build(cls, *, label, file_type, records_path="", mappings=(), static_tool=False, dynamic_tool=False,
              soc=False, check_label=True) -> ParserSpec:
        errors: dict[str, list[str]] = {}
        label = _clean_label(label, errors) if check_label else label
        if file_type not in FILE_TYPES:
            errors.setdefault("file_type", []).append(_("File Type must be CSV, JSON or XML."))
            raise DefinitionError(errors)
        records_path = (records_path or "").strip() if isinstance(records_path, str) else ""
        records_segments: tuple[Segment, ...] = ()
        if records_path:
            if file_type == "CSV":
                errors.setdefault("records_path", []).append(_("A CSV file has no records path."))
            else:
                try:
                    records_segments = parse_path(records_path, file_type=file_type)
                except ValueError as exc:
                    errors.setdefault("records_path", []).append(str(exc))
        cleaned = clean_mappings(list(mappings or ()), file_type, errors)
        if errors:
            raise DefinitionError(errors)
        return cls(label=label, file_type=file_type, records_path=records_path, mappings=cleaned,
                   static_tool=bool(static_tool), dynamic_tool=bool(dynamic_tool), soc=bool(soc),
                   records_segments=records_segments)


# ---------------------------------------------------------------- reading files


def _text(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IngestFileError(_("The file is not UTF-8 text.")) from exc


def _too_many() -> IngestFileError:
    return IngestFileError(_("The file has more than %(max)s findings.") % {"max": MAX_RECORDS})


def read_csv(data: bytes, columns=None) -> tuple[list[str], list[dict]]:
    """
    The header and the rows. With ``columns`` (the mapped headers), each row keeps only those columns. Limits:
    columns per row, characters per header name and per field, total cells read, records.
    """
    text = _text(data)
    if "\x00" in text:
        raise IngestFileError(_("The file contains NUL characters and is not a CSV file."))
    reader = csv.reader(io.StringIO(text, newline=""), dialect="excel", strict=True)
    del text
    too_wide = IngestFileError(_("The CSV file has more than %(max)s columns.") % {"max": MAX_CSV_COLUMNS})
    try:
        header = next(reader, None)
        if not header or not any(name.strip() for name in header):
            raise IngestFileError(_("The CSV file has no header row."))
        if len(header) > MAX_CSV_COLUMNS:
            raise too_wide
        if any(len(name) > MAX_CSV_HEADER_CHARS for name in header):
            raise IngestFileError(_("A CSV column name has more than %(max)s characters.") % {"max": MAX_CSV_HEADER_CHARS})
        header = [name.strip() for name in header]
        if len(set(header)) != len(header):
            raise IngestFileError(_("The CSV file repeats a column name."))
        wanted = [(index, name) for index, name in enumerate(header) if columns is None or name in columns]
        rows, cells = [], len(header)
        for values in reader:
            if len(values) > MAX_CSV_COLUMNS:
                raise too_wide
            cells += len(values)
            if cells > MAX_CSV_CELLS:
                raise IngestFileError(_("The CSV file has more than %(max)s cells.") % {"max": MAX_CSV_CELLS})
            if not any(values):
                continue
            if any(len(value) > MAX_CSV_FIELD_CHARS for value in values):
                raise IngestFileError(_("A CSV field has more than %(max)s characters.") % {"max": MAX_CSV_FIELD_CHARS})
            if len(rows) >= MAX_RECORDS:
                raise _too_many()
            rows.append({name: values[index] for index, name in wanted if index < len(values)})
    except csv.Error as exc:
        raise IngestFileError(_("The CSV file cannot be read: %(error)s") % {"error": str(exc)[:200]}) from exc
    return header, rows


def _json_depth_ok(data: bytes) -> None:
    """Refuse nesting deeper than MAX_JSON_DEPTH before json.loads: one linear pass that skips string contents."""
    depth, in_string, skip = 0, False, -1
    for match in JSON_SPECIAL_RE.finditer(data):
        position = match.start()
        if position == skip:
            continue  # the character after a backslash
        byte = data[position]
        if in_string:
            if byte == 0x5C:  # backslash
                skip = position + 1
            elif byte == 0x22:  # closing quote
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in {0x5B, 0x7B}:  # [ {
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise IngestFileError(_("The file is nested more than %(max)s levels deep.") % {"max": MAX_JSON_DEPTH})
        elif byte in {0x5D, 0x7D}:  # ] }
            depth -= 1


def read_json(data: bytes):
    _json_depth_ok(data)
    try:
        return json.loads(_text(data))
    except (ValueError, RecursionError) as exc:  # JSONDecodeError is a ValueError, as is an over-long integer
        raise IngestFileError(_("The file is not valid JSON.")) from exc


def _local(tag) -> str:
    tag = tag if isinstance(tag, str) else ""
    return tag.rsplit("}", 1)[-1]


def _xml_events(pull, data: bytes):
    """Feed the parser XML_CHUNK bytes at a time and yield its events, so limits apply before the rest is parsed."""
    for offset in range(0, len(data), XML_CHUNK):
        pull.feed(data[offset:offset + XML_CHUNK])
        yield from pull.read_events()
    pull.close()
    yield from pull.read_events()


def read_xml(data: bytes):
    """
    The document as nested dictionaries: ``@attr`` keys, child tags as keys (lists when repeated), ``#text``.

    Parsed incrementally (defusedxml's parser behind an XMLPullParser fed in chunks; DTDs, entities and external references forbidden): depth, element
    count and attributes per element are checked as each element starts, before the rest of the file is read, and
    each finished element is cleared, so no full tree is kept.
    """
    invalid = _("The file is not valid XML, or uses a DTD or entities, which are refused.")
    stack: list[tuple[dict, set]] = []
    root_value = None
    count = 0
    try:
        pull = ET.XMLPullParser(events=("start", "end"), _parser=SafeElementTree.DefusedXMLParser(
            target=ET.TreeBuilder(), forbid_dtd=True, forbid_entities=True, forbid_external=True))
        for event, element in _xml_events(pull, data):
            if event == "start":
                count += 1
                if count > MAX_XML_ELEMENTS:
                    raise IngestFileError(_("The XML file has more than %(max)s elements.") % {"max": MAX_XML_ELEMENTS})
                if len(stack) >= MAX_XML_DEPTH:
                    raise IngestFileError(_("The file is nested more than %(max)s levels deep.") % {"max": MAX_XML_DEPTH})
                if len(element.attrib) > MAX_XML_ATTRIBUTES:
                    raise IngestFileError(_("An XML element has more than %(max)s attributes.") % {"max": MAX_XML_ATTRIBUTES})
                stack.append(({f"@{_local(name)}": value for name, value in element.attrib.items()}, set()))
                continue
            node, _repeated = stack.pop()
            text = (element.text or "").strip()
            key = _local(element.tag)
            element.clear()
            value = node or text
            if node and text:
                node["#text"] = text
            if not stack:
                root_value = value
                continue
            parent, parent_repeated = stack[-1]
            if key not in parent:
                parent[key] = value
            elif key in parent_repeated:
                parent[key].append(value)
            else:
                parent[key] = [parent[key], value]
                parent_repeated.add(key)
    except (DefusedXmlException, SafeElementTree.ParseError, ValueError) as exc:
        if isinstance(exc, IngestFileError):
            raise
        raise IngestFileError(invalid) from exc
    if root_value is None:
        raise IngestFileError(invalid)
    return root_value


def load(data: bytes, file_type: str, *, max_bytes: int, columns=None):
    """The parsed document (CSV: the rows, only ``columns`` when given) after the size check."""
    if len(data) > max_bytes:
        if max_bytes == MAX_SAMPLE_BYTES:
            raise IngestFileError(_("The sample file is larger than 2 MB."))
        raise IngestFileError(_("The file is larger than %(max)s MB.") % {"max": max_bytes // (1024 * 1024)})
    if file_type == "CSV":
        return read_csv(data, columns)[1]
    if file_type == "JSON":
        return read_json(data)
    if file_type == "XML":
        return read_xml(data)
    raise IngestFileError(_("File Type must be CSV, JSON or XML."))


def records_of(document, file_type: str, records_segments: tuple[Segment, ...]) -> list[dict]:
    if file_type == "CSV":
        return document
    values = walk(document, records_segments, limit=MAX_RECORDS + 1) if records_segments else [document]
    records = []
    for value in values:
        items = value if isinstance(value, list) else [value]
        for item in items:
            if isinstance(item, dict):
                if len(records) >= MAX_RECORDS:
                    raise _too_many()
                records.append(item)  # without a records path: a top-level array, or the document as one record
    return records


# ---------------------------------------------------------------- inspection


def _blank(value) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _kind(value) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    return "string"


def _collect(record, prefix: str, depth: int, fields: dict) -> None:
    if depth > MAX_PATH_SEGMENTS:
        return
    for key, value in record.items():
        if not isinstance(key, str) or "." in key or "[" in key or "]" in key:
            continue  # not addressable by a path
        path = f"{prefix}{key}"
        if isinstance(value, dict):
            _collect(value, f"{path}.", depth + 1, fields)
        elif isinstance(value, list):
            objects = [item for item in value[:MAX_LIST_ITEMS] if isinstance(item, dict)]
            if objects:
                for item in objects:
                    _collect(item, f"{path}[].", depth + 1, fields)
            else:
                _note(fields, f"{path}[]", "string_list", [item for item in value[:3] if not _blank(item)])
        else:
            _note(fields, path, _kind(value), [] if _blank(value) else [value])


def _note(fields: dict, path: str, kind: str, samples: list) -> None:
    entry = fields.get(path)
    if entry is None:
        if len(fields) >= MAX_FIELDS:
            return
        entry = fields[path] = {"path": path, "type": kind, "samples": []}
    elif kind not in entry["type"].split("|"):
        entry["type"] = f"{entry['type']}|{kind}"
    for sample in samples:
        text = str(sample)[:200]
        if len(entry["samples"]) < 3 and text not in entry["samples"]:
            entry["samples"].append(text)


def _find_records(document, file_type: str) -> tuple[str, list[dict]]:
    """The largest list of objects reachable through dictionary keys (breadth first), and its path."""
    if isinstance(document, list):
        return "", [item for item in document if isinstance(item, dict)][:MAX_RECORDS]
    best_path, best = "", [document] if isinstance(document, dict) else []
    queue = deque([("", document, 0)])
    while queue:
        prefix, node, depth = queue.popleft()
        if not isinstance(node, dict) or depth >= MAX_PATH_SEGMENTS:
            continue
        for key, value in node.items():
            if not isinstance(key, str) or "." in key or "[" in key or "]" in key:
                continue
            path = f"{prefix}{key}"
            if isinstance(value, list):
                objects = [item for item in value if isinstance(item, dict)]
                if len(objects) > len(best) or (not best_path and objects):
                    best_path, best = (f"{path}[]" if file_type == "XML" else path), objects
            elif isinstance(value, dict):
                queue.append((f"{path}.", value, depth + 1))
    return best_path, best[:MAX_RECORDS]


def inspect(data: bytes, file_type: str) -> dict:
    """The fields a sample offers: ``{file_type, records_path, records, fields: [{path, type, samples}]}``."""
    if file_type not in FILE_TYPES:
        raise IngestFileError(_("File Type must be CSV, JSON or XML."))
    if len(data) > MAX_SAMPLE_BYTES:
        raise IngestFileError(_("The sample file is larger than 2 MB."))
    fields: dict[str, dict] = {}
    if file_type == "CSV":
        header, rows = read_csv(data)
        for name in header:
            fields[name] = {"path": name, "type": "string", "samples": []}
        for row in rows:
            for name in header:
                value = row.get(name)
                if value:
                    _note(fields, name, "string", [value])
        return {"file_type": file_type, "records_path": "", "records": len(rows), "fields": list(fields.values())}
    document = read_json(data) if file_type == "JSON" else read_xml(data)
    records_path, records = _find_records(document, file_type)
    for record in records[:200]:
        _collect(record, "", 0, fields)
    return {"file_type": file_type, "records_path": records_path, "records": len(records),
            "fields": list(fields.values())}


# ---------------------------------------------------------------- mapping


def _scalar_text(value) -> str:
    if isinstance(value, dict | list):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)[:MAX_TEXT_CHARS]
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)[:MAX_TEXT_CHARS]


def _clean(text: str, limit: int) -> str:
    return text.replace("\x00", "").strip()[:limit]


def _flat(values: list) -> list:
    flat = []
    for value in values:
        if isinstance(value, list):
            flat.extend(item for item in value[:MAX_LIST_ITEMS] if item is not None)
        elif value is not None:
            flat.append(value)
    return flat[:MAX_VALUES_PER_PATH]


def _as_text(values: list, limit: int) -> str:
    items = [_clean(_scalar_text(v), limit) for v in _flat(values)]
    items = [item for item in items if item]
    if len(items) > 1:
        return _clean("\n".join(f"- {item}" for item in items), limit)
    return items[0] if items else ""


def _first(values: list):
    flat = _flat(values)
    return flat[0] if flat else None


def _int(value) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if 0 <= value < 2**31 else None
    if isinstance(value, float):
        return int(value) if value.is_integer() and 0 <= value < 2**31 else None
    match = INT_RE.search(str(value)[:100])
    if not match:
        return None
    number = int(match.group()[:10])
    return number if number < 2**31 else None


def _bool(value) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return bool(value)
    text = str(value).strip().lower()
    if text in TRUE_WORDS:
        return True
    if text in FALSE_WORDS:
        return False
    return None


def _float(value, spec: FieldSpec) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(str(value).strip()[:50]) if not isinstance(value, int | float) else float(value)
    except ValueError:
        return None
    low, high = spec.kwargs.get("min_value"), spec.kwargs.get("max_value")
    if number != number or (low is not None and number < low) or (high is not None and number > high):  # noqa: PLR0124 -- NaN check
        return None
    return number


def _date(value) -> date | None:
    text = str(value).strip()[:64]
    if not text:
        return None
    try:
        parsed = parse_datetime(text)
        if parsed is not None:
            return parsed.date()
        parsed_date = parse_date(text[:10])
    except ValueError:
        return None
    return parsed_date


def _strings(values: list, mode: str, limit: int, max_items: int) -> list[str]:
    """
    Distinct strings from values: "tokens" splits on whitespace, commas and semicolons, "commas" on a literal comma.
    Each value is scanned up to MAX_SPLIT_CHARS characters and splitting stops after ``max_items`` parts per value.
    """
    out = []
    for value in _flat(values):
        text = _scalar_text(value)[:MAX_SPLIT_CHARS]
        if mode == "tokens":
            parts = (match.group() for match in islice(TOKEN_RE.finditer(text), max_items * 2))
        else:
            parts = islice(text.split(",", max_items * 2), max_items * 2)
        for raw in parts:
            part = _clean(raw, limit)
            if part and part not in out:
                out.append(part)
                if len(out) >= max_items:
                    return out
    return out


def _max_length(name: str, default: int = MAX_TEXT_CHARS) -> int:
    from dojo.models import Finding  # noqa: PLC0415 -- lazy import, keeps this module importable without the app registry

    try:
        return Finding._meta.get_field(name).max_length or default
    except Exception:
        return default


def _cvss(value, version: int) -> str | None:
    from dojo.utils import parse_cvss_data  # noqa: PLC0415 -- lazy import, avoids circular dependency

    text = _clean(_scalar_text(value), 300) if value is not None else ""
    if not text:
        return None
    try:
        data = parse_cvss_data(text)
    except Exception:
        return None
    if data.get("major_version") != version:
        return None
    return data.get(f"cvssv{version}")


@dataclass
class MappedRecord:

    """The finding values one record produced, keyed by DefectDojo field."""

    values: dict


class MappedParser:

    """
    A DefectDojo parser over one Universal Parser definition, passed to the importer facade by Pro code only.

    It is never registered in ``dojo.tools.factory`` (owner decision 2026-11-29). ``prepare(data)`` parses a file
    once so a broken file fails before the importer creates a test; ``get_findings`` then returns those findings.
    """

    def __init__(self, spec: ParserSpec, *, max_bytes: int | None = None):
        self.spec = spec
        self.max_bytes = max_bytes or MAX_SAMPLE_BYTES
        self._prepared: list | None = None

    @property
    def matches_on_unique_id(self) -> bool:
        return self.spec.matches_on_unique_id

    # The OSS parser interface
    def get_scan_types(self):
        return [self.spec.scan_type]

    def get_label_for_scan_types(self, scan_type):
        return scan_type

    def get_description_for_scan_types(self, scan_type):
        return _("Findings mapped from a %(type)s report by the Universal Parser %(label)s.") % {
            "type": self.spec.file_type, "label": self.spec.label}

    def requires_file(self, scan_type):
        return True

    def get_findings(self, scan_file, test):
        findings = self._prepared
        if findings is None:
            findings = self.parse_bytes(_read(scan_file, self.max_bytes))
        for finding in findings:
            finding.test = test
        return findings

    # Pro entry points
    def prepare(self, data: bytes) -> list:
        self._prepared = self.parse_bytes(data)
        return self._prepared

    def parse_bytes(self, data: bytes) -> list:
        return self.findings_for(self.map_bytes(data))

    def read_records(self, data: bytes) -> list[dict]:
        """The records of a file; a CSV row keeps only the columns this definition maps."""
        columns = {m.query_path for m in self.spec.mappings} if self.spec.file_type == "CSV" else None
        document = load(data, self.spec.file_type, max_bytes=self.max_bytes, columns=columns)
        return records_of(document, self.spec.file_type, self.spec.records_segments)

    def map_bytes(self, data: bytes) -> list[dict]:
        return [self.map_record(record) for record in self.read_records(data)]

    def findings_for(self, mapped: list[dict]) -> list:
        """Unsaved findings for already-mapped records (the preview builds them for the records it shows only)."""
        return [self._finding(values) for values in mapped]

    def map_record(self, record: dict) -> dict:
        inputs: dict[str, list[tuple[str, list]]] = {}
        for mapping in self.spec.mappings:
            inputs.setdefault(mapping.defectdojo_field, []).append(
                (mapping.scan_file_field, walk(record, mapping.segments)))
        values = {}
        for name, found in inputs.items():
            value = self._convert(SUPPORTED_FIELDS[name], found)
            if value is not None or name == "unsaved_reachability":  # mapped: None means "reported, unknown"
                values[name] = value
        return values

    def _convert(self, spec: FieldSpec, found: list[tuple[str, list]]):
        name = spec.name
        values = [value for _label, vals in found for value in vals]
        if spec.type == "severity":
            first = _first(values)
            return SEVERITIES.get(str(first).strip().lower(), "Info") if first is not None else "Info"
        if spec.type == "string" and spec.multi:
            limit = MAX_TEXT_CHARS
            if len(found) > 1:
                sections = [f"### {label}\n\n{_as_text(vals, limit)}" for label, vals in found if _as_text(vals, limit)]
                return _clean("\n\n".join(sections), limit)
            return _as_text(values, limit)
        if spec.type == "string":
            limit = _max_length(name) if name != "unsaved_reachability" else 64
            first = _first(values)
            text = _clean(_scalar_text(first), limit) if first is not None else ""
            if name == "unsaved_reachability":
                return text.lower() if text.lower() in REACHABILITY else None
            return text
        if spec.type == "datetime":
            first = _first(values)
            return _date(first) if first is not None else None
        if spec.type == "cwe":
            return next((n for n in (_int(v) for v in _flat(values)) if n), None)
        if spec.type == "cwe_list":
            return [f"CWE-{n}" for n in dict.fromkeys(_int(v) for v in _strings(values, "tokens", 20, 50))
                    if n and n <= MAX_CWE]
        if spec.type in {"cvssv3", "cvssv4"}:
            return _cvss(_first(values), int(spec.type[-1]))
        if spec.type == "int":
            first = _first(values)
            return _int(first) if first is not None else None
        if spec.type == "bool":
            first = _first(values)
            return _bool(first) if first is not None else None
        if spec.type == "float":
            first = _first(values)
            return _float(first, spec) if first is not None else None
        if name == "unsaved_vulnerability_ids":
            return _strings(values, "tokens", 50, spec.kwargs.get("csv_max_length", 25))
        if name == "unsaved_tags":
            return _strings(values, "commas", 100, 50)
        if name == "unsaved_endpoints":
            return _strings(values, "tokens", 2000, 100)
        return None

    def _finding(self, values: dict):
        from dojo.models import Endpoint, Finding  # noqa: PLC0415 -- lazy import, avoids circular dependency

        title = values.get("title") or _("Untitled finding")
        finding = Finding(title=title[:511], severity=values.get("severity", "Info"),
                          description=values.get("description") or _("No description given."),
                          static_finding=self.spec.static_tool, dynamic_finding=self.spec.dynamic_tool)
        for name, value in values.items():
            if name in {"title", "severity", "description"}:
                continue
            if name == "unsaved_endpoints":
                self._locations(finding, value, Endpoint)
            elif name == "cvssv3":
                finding.cvssv3 = value
            elif name == "cvssv4":
                finding.cvssv4 = value
            else:
                setattr(finding, name, value)
        return finding

    @staticmethod
    def _locations(finding, urls: list[str], endpoint_class) -> None:
        from dojo.location.feature import locations_enabled  # noqa: PLC0415 -- lazy import, avoids circular dependency
        from dojo.tools.locations import LocationData  # noqa: PLC0415 -- lazy import, avoids circular dependency

        if locations_enabled():
            finding.unsaved_locations = [LocationData.url(url=url) for url in urls]
            return
        endpoints = []
        for url in urls:
            try:
                endpoints.append(endpoint_class.from_uri(url if "://" in url else f"//{url}"))
            except Exception:  # noqa: S112 -- an unparsable host is skipped, like the OSS parsers do
                continue
        finding.unsaved_endpoints = endpoints


def _read(scan_file, max_bytes: int) -> bytes:
    if hasattr(scan_file, "seek"):
        scan_file.seek(0)
    data = scan_file.read(max_bytes + 1)
    if hasattr(scan_file, "seek"):
        scan_file.seek(0)
    if isinstance(data, str):
        data = data.encode()
    return data


def finding_preview(finding) -> dict:
    """A finding as JSON for the wizard's Import Preview (the page renders every value with textContent)."""
    fields = {}
    for name, spec in SUPPORTED_FIELDS.items():
        if not spec.available:
            continue
        value = getattr(finding, name, None)
        if name == "unsaved_endpoints":
            locations = getattr(finding, "unsaved_locations", None)
            if locations:
                value = [(location.data or {}).get("url") or str(location) for location in locations]
            else:
                value = [str(endpoint) for endpoint in value or []]
        if value in (None, "", []):
            continue
        if isinstance(value, date | datetime):
            value = value.isoformat()
        elif isinstance(value, list):
            value = [str(item) for item in value]
        elif not isinstance(value, bool | int | float):
            value = str(value)
        fields[name] = value
    return {"title": finding.title, "severity": finding.severity, "fields": fields}
