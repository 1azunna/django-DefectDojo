"""
Component support metadata read from an SBOM (P7 7.7; remediation-explorer.md "Component Support Metadata from SBOMs").

Pure: report bytes in, one entry per component out. Read per format, and nothing else:

CycloneDX 1.4, 1.5, 1.6 (JSON and XML; nested ``components`` to MAX_DEPTH, the metadata component left out):
  identity      ``purl``; else ``pkg:generic/<group>/<name>@<version>``
  supplier      ``supplier.name`` (OrganizationalEntity, 1.2+); else ``manufacturer.name`` (1.6); else ``publisher``
  supplier URL  the first http(s) ``supplier.url[]``, else ``manufacturer.url[]``
  author        ``authors[].name`` (1.6, joined with ", "); else ``author`` (1.0+, deprecated in 1.6)
  support level property ``defectdojo:support_level`` (a Support Level key)
  end of support property ``defectdojo:end_of_support``; else ``defectdojo:end_of_life`` (ISO dates)
  CycloneDX 1.4-1.6 have no native field for the last two (``metadata.lifecycles`` is the SBOM's own phase); the
  property names are the ones the FDA export writes, so a DefectDojo export reads back unchanged.
SPDX 2.3 (JSON and tag-value; 2.2 has no validUntilDate):
  identity      ``externalRefs`` PACKAGE-MANAGER purl; else ``pkg:generic/<name>@<versionInfo>``
  supplier      ``supplier`` / PackageSupplier (section 7.5, "Organization: <name> (<email>)"; NOASSERTION is none)
  author        ``originator`` / PackageOriginator (section 7.6)
  end of support ``validUntilDate`` / ValidUntilDate (section 7.27)
Licences are not read (7.6 Q4 is open). XML is parsed with defusedxml (DTDs and entities refused); a JSON document
nested past the interpreter's limit is refused; a report over MAX_SBOM_BYTES is refused; at most MAX_SBOM_COMPONENTS
components are read. Any refusal is an SbomError, and nothing is recorded.
"""
import base64
import binascii
import datetime
import json
import re
import zlib
from xml.etree.ElementTree import ParseError

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeElementTree
from django.core.exceptions import ValidationError
from django.core.validators import URLValidator
from packageurl import PackageURL

from dojo.pro.attack_surface.constants import SUPPORT_LEVEL_LABELS
from dojo.pro.attack_surface.purl import GENERIC

MAX_SBOM_BYTES = 10 * 1024 * 1024
MAX_SBOM_COMPONENTS = 10_000
MAX_DEPTH = 10
CYCLONEDX, SPDX = "CycloneDX Scan", "SPDX Scan"
SCAN_TYPES = (CYCLONEDX, SPDX)
FIELDS = ("supplier_name", "supplier_url", "author", "support_level", "end_of_support_date")
# Column lengths of the Dependency record (models: NAME_LENGTH, VERSION_LENGTH, PART_LENGTH, supplier and author).
LIMITS = {"name": 500, "version": 255, "part": 255, "text": 255, "url": 1024}
PROPERTY_PREFIX = "defectdojo:"
CYCLONEDX_NAMESPACE = "{http://cyclonedx.org/schema/bom/1."
NO_VALUE = {"NOASSERTION", "NONE"}
SPDX_PARTY = re.compile(r"^\s*(?:Organization|Person|Tool)\s*:\s*", re.IGNORECASE)
TRAILING_EMAIL = re.compile(r"\s*\([^()]*\)\s*$")
_url_validator = URLValidator(schemes=["http", "https"])


class SbomError(Exception):

    """The report cannot be read safely; nothing is recorded from it."""


def decode_payload(payload):
    """The report bytes of a task payload (zlib, base64), refusing anything over MAX_SBOM_BYTES."""
    try:
        raw = base64.b64decode(payload, validate=True)
        inflater = zlib.decompressobj()
        data = inflater.decompress(raw, MAX_SBOM_BYTES + 1)
    except (binascii.Error, ValueError, TypeError, zlib.error) as exc:
        msg = f"the payload is not a compressed report: {exc}"
        raise SbomError(msg) from exc
    if len(data) > MAX_SBOM_BYTES or inflater.unconsumed_tail:
        msg = f"the report exceeds {MAX_SBOM_BYTES} bytes"
        raise SbomError(msg)
    return data


def parse(data, scan_type, name=""):
    """[{"identity": six pURL parts, supplier_name, supplier_url, author, support_level, end_of_support_date}, ...]."""
    if len(data) > MAX_SBOM_BYTES:
        msg = f"the report exceeds {MAX_SBOM_BYTES} bytes"
        raise SbomError(msg)
    text = data.decode("utf-8-sig", errors="replace") if isinstance(data, bytes) else str(data)
    head = text.lstrip()[:1]
    if scan_type == CYCLONEDX:
        components = _cyclonedx_xml(text) if head == "<" else _cyclonedx_json(text)
    elif scan_type == SPDX:
        components = _spdx_json(text) if head in {"{", "["} else _spdx_tag_value(text)
    else:
        msg = f"{scan_type!r} is not an SBOM scan type"
        raise SbomError(msg)
    found = {}
    for count, (identity, values) in enumerate(components, start=1):
        if count > MAX_SBOM_COMPONENTS:
            break
        if identity is None:
            continue
        entry = found.setdefault(identity, {"identity": identity, **dict.fromkeys(FIELDS, "")})
        for key in FIELDS:
            if values.get(key) and not entry[key]:
                entry[key] = values[key]
    entries = []
    for entry in found.values():
        entry["end_of_support_date"] = entry["end_of_support_date"] or None
        if any(entry[key] for key in FIELDS):
            entries.append(entry)
    return entries


# Values ----------------------------------------------------------------------------------------------------------------

def _text(value, limit=LIMITS["text"]):
    if not isinstance(value, str):
        return ""
    value = " ".join(value.split())
    return "" if value.upper() in NO_VALUE else value[:limit]


def _url(values):
    for raw in values:
        value = _text(raw, LIMITS["url"])
        try:
            _url_validator(value)
        except ValidationError:
            continue
        return value
    return ""


def _date(value):
    value = _text(value)
    try:
        return datetime.date.fromisoformat(value[:10])
    except ValueError:
        return None


def _level(value):
    value = _text(value).lower()
    return value if value in SUPPORT_LEVEL_LABELS else ""


def _identity(purl_text, name, version, group=""):
    """Six pURL parts from a Package URL, else ``generic`` from the name; None when the parts do not fit."""
    purl_text = _text(purl_text, 2048)
    if purl_text:
        try:
            parsed = PackageURL.from_string(purl_text)
        except ValueError:
            parsed = None
        if parsed is not None:
            qualifiers = parsed.qualifiers or {}
            if isinstance(qualifiers, dict):
                qualifiers = "&".join(f"{key}={qualifiers[key]}" for key in sorted(qualifiers))
            identity = (parsed.type.lower(), parsed.namespace or "", parsed.name, parsed.version or "",
                        qualifiers or "", parsed.subpath or "")
            return identity if _fits(identity) else None
    name = _text(name, LIMITS["name"] + 1)
    if not name:
        return None
    identity = (GENERIC, _text(group, LIMITS["part"] + 1), name, _text(version, LIMITS["version"] + 1), "", "")
    return identity if _fits(identity) else None


def _fits(identity):
    limits = (LIMITS["part"], LIMITS["part"], LIMITS["name"], LIMITS["version"], LIMITS["part"], LIMITS["part"])
    return all(isinstance(part, str) and len(part) <= limit and "\x00" not in part
               for part, limit in zip(identity, limits, strict=True)) and bool(identity[2])


def _support(properties):
    """Support level and end of support from ``{name: value}`` properties (first value per name)."""
    end = _date(properties.get(PROPERTY_PREFIX + "end_of_support")) or _date(properties.get(PROPERTY_PREFIX + "end_of_life"))
    return {"support_level": _level(properties.get(PROPERTY_PREFIX + "support_level")), "end_of_support_date": end}


def _first_properties(pairs):
    properties = {}
    for name, value in pairs:
        if isinstance(name, str) and name not in properties:
            properties[name] = value
    return properties


# CycloneDX -------------------------------------------------------------------------------------------------------------

def _load_json(text):
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:  # RecursionError: nested past the interpreter's limit
        msg = f"the report is not valid JSON: {type(exc).__name__}"
        raise SbomError(msg) from exc


def _cyclonedx_json(text):
    document = _load_json(text)
    if not isinstance(document, dict) or not isinstance(document.get("components", []), list):
        msg = "the report is not a CycloneDX JSON document"
        raise SbomError(msg)
    return list(_walk_json(document.get("components") or [], 1))


def _walk_json(components, depth):
    for component in components:
        if not isinstance(component, dict):
            continue
        yield _component_json(component)
        children = component.get("components")
        if depth < MAX_DEPTH and isinstance(children, list):
            yield from _walk_json(children, depth + 1)


def _entity(value):
    return value if isinstance(value, dict) else {}


def _urls(entity):
    urls = entity.get("url")
    return urls if isinstance(urls, list) else [urls]


def _component_json(component):
    supplier, manufacturer = _entity(component.get("supplier")), _entity(component.get("manufacturer"))
    authors = [_text(_entity(author).get("name")) for author in component.get("authors") or []
               if isinstance(component.get("authors"), list)]
    properties = _first_properties((_entity(p).get("name"), _entity(p).get("value"))
                                   for p in component.get("properties") or [] if isinstance(component.get("properties"), list))
    values = {
        "supplier_name": (_text(supplier.get("name")) or _text(manufacturer.get("name"))
                          or _text(component.get("publisher"))),
        "supplier_url": _url(_urls(supplier)) or _url(_urls(manufacturer)),
        "author": _text(", ".join(name for name in authors if name)) or _text(component.get("author")),
        **_support(properties),
    }
    identity = _identity(component.get("purl"), component.get("name"), component.get("version"),
                         component.get("group") or "")
    return identity, values


def _cyclonedx_xml(text):
    try:
        root = SafeElementTree.fromstring(text.encode("utf-8"), forbid_dtd=True)
    except (ParseError, DefusedXmlException, ValueError) as exc:
        msg = f"the report is not a safe XML document: {type(exc).__name__}"
        raise SbomError(msg) from exc
    if not root.tag.startswith(CYCLONEDX_NAMESPACE) or not root.tag.endswith("}bom"):
        msg = "the report is not a CycloneDX XML document"
        raise SbomError(msg)
    namespace = root.tag[:-len("bom")]
    container = root.find(f"{namespace}components")
    return [] if container is None else list(_walk_xml(container, namespace, 1))


def _walk_xml(container, ns, depth):
    for component in container.findall(f"{ns}component"):
        yield _component_xml(component, ns)
        children = component.find(f"{ns}components")
        if depth < MAX_DEPTH and children is not None:
            yield from _walk_xml(children, ns, depth + 1)


def _component_xml(component, ns):
    def entity(tag):
        node = component.find(f"{ns}{tag}")
        if node is None:
            return "", []
        return _text(node.findtext(f"{ns}name")), [url.text for url in node.findall(f"{ns}url")]

    supplier_name, supplier_urls = entity("supplier")
    maker_name, maker_urls = entity("manufacturer")
    authors = [_text(author.findtext(f"{ns}name")) for author in component.findall(f"{ns}authors/{ns}author")]
    properties = _first_properties((prop.get("name"), prop.text)
                                   for prop in component.findall(f"{ns}properties/{ns}property"))
    values = {
        "supplier_name": supplier_name or maker_name or _text(component.findtext(f"{ns}publisher")),
        "supplier_url": _url(supplier_urls) or _url(maker_urls),
        "author": _text(", ".join(name for name in authors if name)) or _text(component.findtext(f"{ns}author")),
        **_support(properties),
    }
    identity = _identity(component.findtext(f"{ns}purl"), component.findtext(f"{ns}name"),
                         component.findtext(f"{ns}version"), component.findtext(f"{ns}group") or "")
    return identity, values


# SPDX ------------------------------------------------------------------------------------------------------------------

def _party(value):
    """The name of an SPDX supplier or originator ("Organization: <name> (<email>)"), "" for NOASSERTION."""
    value = _text(value, 2048)
    return _text(TRAILING_EMAIL.sub("", SPDX_PARTY.sub("", value)))


def _spdx_package(package):
    purls = [ref.get("referenceLocator") for ref in package.get("externalRefs") or []
             if isinstance(ref, dict) and str(ref.get("referenceCategory", "")).upper().replace("_", "-")
             == "PACKAGE-MANAGER" and ref.get("referenceType") == "purl"]
    values = {"supplier_name": _party(package.get("supplier")), "supplier_url": "",
              "author": _party(package.get("originator")), "support_level": "",
              "end_of_support_date": _date(package.get("validUntilDate"))}
    return _identity(purls[0] if purls else "", package.get("name"), package.get("versionInfo")), values


def _spdx_json(text):
    document = _load_json(text)
    if not isinstance(document, dict) or not isinstance(document.get("packages", []), list):
        msg = "the report is not an SPDX JSON document"
        raise SbomError(msg)
    return [_spdx_package(package) for package in document.get("packages") or [] if isinstance(package, dict)]


TAG_VALUE_KEYS = {"PackageVersion": "versionInfo", "PackageSupplier": "supplier", "PackageOriginator": "originator",
                  "ValidUntilDate": "validUntilDate"}


def _spdx_tag_value(text):
    packages, current = [], None
    for raw in text.splitlines():
        tag, separator, value = raw.strip().partition(":")
        if not separator or tag.startswith("#"):
            continue
        tag, value = tag.strip(), value.strip()
        if tag == "PackageName":
            current = {"name": value, "externalRefs": []}
            packages.append(current)
            if len(packages) > MAX_SBOM_COMPONENTS:
                break
        elif current is None:
            continue
        elif tag in TAG_VALUE_KEYS:
            current[TAG_VALUE_KEYS[tag]] = value
        elif tag == "ExternalRef":
            parts = value.split(None, 2)
            if len(parts) == 3:
                current["externalRefs"].append({"referenceCategory": parts[0], "referenceType": parts[1],
                                                "referenceLocator": parts[2]})
    return [_spdx_package(package) for package in packages]
