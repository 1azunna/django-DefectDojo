"""
Backstage Software Catalog asset fetcher.

Components become ASSET records keyed by ``metadata.uid``. Systems become organizations only when the connector's
"Create organizations from Backstage systems" option is on; otherwise the system is a ``backstage:system:<name>`` tag
and the framework puts new assets in the connector's Organization for New Assets. The owning team is a
``backstage:owner:<name>`` tag, and a user owner's profile email is offered as a member email (the framework adds
an existing user only). No finding is ever produced.
"""
from __future__ import annotations

import json
import time
from itertools import product as cartesian

from django.utils.translation import gettext as _

from dojo.pro.connectors.constants import ATTRIBUTE_VALUE_MAX, RecordKind
from dojo.pro.connectors.fetchers.base import CheckResult, Fetcher, FetchError, get_json
from dojo.pro.connectors.registry import DiscoveredRecord

DEFAULT_PAGE_SIZE = 250
MAX_PAGES = 100
BY_REFS_CHUNK = 100
UNCATEGORIZED_ORGANIZATION = "Backstage / Uncategorized"
ORPHAN_ANNOTATION = "backstage.io/orphan"
# The ANNOTATIONS attribute is bounded so the record's attributes stay well inside ATTRIBUTES_MAX_BYTES
ANNOTATIONS_MAX_BYTES = 8192
ANNOTATION_VALUE_MAX = 500
LIFECYCLES = {"experimental": "construction", "production": "production", "deprecated": "retirement"}


def split_list(value) -> list[str]:
    items = value if isinstance(value, (list, tuple)) else str(value or "").split(",")
    return [s.strip() for s in items if str(s).strip()]


def parse_annotation_mappings(value) -> dict[str, str]:
    """The Annotation Mappings option (a JSON object as stored by the form); invalid input maps nothing."""
    if isinstance(value, dict):
        data = value
    else:
        try:
            data = json.loads(value) if value else {}
        except (TypeError, ValueError):
            return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}


def annotation_attribute_keys(options: dict) -> tuple[str, ...]:
    """dynamic_attribute_keys: the record attributes Annotation Mappings add."""
    return tuple(v for v in parse_annotation_mappings((options or {}).get("annotation_mappings")).values()
                 if v != "tag")


def parse_ref(ref: str, default_kind: str, default_namespace: str) -> tuple[str, str, str]:
    """(kind, namespace, name) of a Backstage entity reference such as ``group:default/team-a`` or ``team-a``."""
    text = str(ref or "").strip()
    kind, sep, rest = text.partition(":")
    if not sep:
        kind, rest = default_kind, text
    namespace, sep, name = rest.partition("/")
    if not sep:
        namespace, name = default_namespace, rest
    return kind.lower(), (namespace or default_namespace).lower(), name


def ref_string(kind: str, namespace: str, name: str) -> str:
    return f"{kind}:{namespace}/{name}".lower()


def bounded_annotations(annotations: dict) -> dict:
    """
    Annotations with values cut to ANNOTATION_VALUE_MAX, shortest first, dropping the rest past
    ANNOTATIONS_MAX_BYTES (marked ``_truncated``); the record itself is always kept.
    """
    texts = {str(k): (v if isinstance(v, str) else json.dumps(v))[:ANNOTATION_VALUE_MAX]
             for k, v in (annotations or {}).items()}
    kept: dict = {}
    size = 2
    for key, text in sorted(texts.items(), key=lambda kv: (len(kv[0]) + len(kv[1]), kv[0])):
        entry = len(json.dumps({key: text})) - 1
        if size + entry > ANNOTATIONS_MAX_BYTES:
            kept["_truncated"] = True
            break
        kept[key] = text
        size += entry
    return kept


class BackstageFetcher(Fetcher):

    def __init__(self, ctx):
        super().__init__(ctx)
        opts = ctx.options or {}
        ctx.session.verify = opts.get("tls_verify", True) is not False
        self.catalog_url = f"{ctx.location.rstrip('/')}/api/catalog"
        self.headers = {"Authorization": f"Bearer {ctx.secret}", "Accept": "application/json"}
        self.create_organizations = bool(opts.get("create_organizations"))
        self.uncategorized = (str(opts.get("uncategorized_organization") or "").strip()
                              or UNCATEGORIZED_ORGANIZATION)
        self.mappings = parse_annotation_mappings(opts.get("annotation_mappings"))
        try:
            page_size = int(opts.get("page_size") or DEFAULT_PAGE_SIZE)
        except (TypeError, ValueError):
            page_size = DEFAULT_PAGE_SIZE
        self.page_size = min(max(page_size, 1), 500)

    def _filters(self) -> list[str]:
        namespaces = split_list((self.ctx.options or {}).get("namespaces")) or [None]
        types = split_list((self.ctx.options or {}).get("component_types")) or [None]
        filters = []
        for namespace, component_type in cartesian(namespaces, types):
            parts = ["kind=component"]
            if namespace:
                parts.append(f"metadata.namespace={namespace}")
            if component_type:
                parts.append(f"spec.type={component_type}")
            filters.append(",".join(parts))
        return filters

    def check(self) -> CheckResult:
        data = get_json(self.ctx, f"{self.catalog_url}/entities/by-query",
                        params={"filter": "kind=component", "limit": 1}, headers=self.headers)
        return CheckResult(visible=int(data.get("totalItems") or 0) if isinstance(data, dict) else 0)

    def _components(self):
        url = f"{self.catalog_url}/entities/by-query"
        # Several filter parameters are OR'ed by the catalog; a cursor carries the query, so it replaces them
        params: dict = {"filter": self._filters(), "limit": self.page_size}
        for _page in range(MAX_PAGES):
            if time.monotonic() > self.ctx.deadline:
                msg = _("The run used its time budget before discovery finished.")
                raise FetchError(msg)
            data = get_json(self.ctx, url, params=params, headers=self.headers)
            if not isinstance(data, dict):
                msg = _("The Backstage catalog returned an unexpected response.")
                raise FetchError(msg)
            yield from (item for item in data.get("items") or [] if isinstance(item, dict))
            cursor = (data.get("pageInfo") or {}).get("nextCursor")
            if not cursor:
                return
            params = {"cursor": cursor, "limit": self.page_size}
        msg = _("Pagination exceeded maximum pages (%(max)s).") % {"max": MAX_PAGES}
        raise FetchError(msg)

    def _by_refs(self, refs: list[str]) -> dict[str, dict]:
        found: dict[str, dict] = {}
        for start in range(0, len(refs), BY_REFS_CHUNK):
            chunk = refs[start:start + BY_REFS_CHUNK]
            data = get_json(self.ctx, f"{self.catalog_url}/entities/by-refs", method="POST",
                            json_body={"entityRefs": chunk}, headers=self.headers)
            items = data.get("items") if isinstance(data, dict) else None
            found.update({ref: entity for ref, entity in zip(chunk, items or [], strict=False)
                          if isinstance(entity, dict)})
        return found

    @staticmethod
    def _owner_ref(entity: dict, namespace: str) -> str:
        for relation in entity.get("relations") or []:
            if isinstance(relation, dict) and relation.get("type") == "ownedBy" and relation.get("targetRef"):
                return ref_string(*parse_ref(relation["targetRef"], "group", namespace))
        owner = (entity.get("spec") or {}).get("owner")
        return ref_string(*parse_ref(owner, "group", namespace)) if owner else ""

    def discover(self) -> list[DiscoveredRecord]:
        components = []
        for entity in self._components():
            metadata = entity.get("metadata") or {}
            if not metadata.get("uid") or not metadata.get("name"):
                continue
            annotations = metadata.get("annotations") or {}
            if str(annotations.get(ORPHAN_ANNOTATION, "")).lower() == "true":
                continue  # left out, so the framework marks its record MISSING
            components.append(entity)

        related: set[str] = set()
        for entity in components:
            metadata, spec = entity.get("metadata") or {}, entity.get("spec") or {}
            namespace = str(metadata.get("namespace") or "default").lower()
            if spec.get("system"):
                related.add(ref_string(*parse_ref(spec["system"], "system", namespace)))
            if owner := self._owner_ref(entity, namespace):
                related.add(owner)
        entities = self._by_refs(sorted(related)) if related else {}
        return [self._record(entity, entities) for entity in components]

    def _record(self, entity: dict, entities: dict[str, dict]) -> DiscoveredRecord:
        metadata, spec = entity.get("metadata") or {}, entity.get("spec") or {}
        namespace = str(metadata.get("namespace") or "default").lower()
        name = str(metadata["name"])
        title = str(metadata.get("title") or "").strip() or name
        entity_ref = ref_string("component", namespace, name)
        component_type = str(spec.get("type") or "")
        lifecycle = str(spec.get("lifecycle") or "")
        annotations = metadata.get("annotations") or {}

        system_name = system_title = domain = ""
        if spec.get("system"):
            _kind, system_namespace, system_name = parse_ref(spec["system"], "system", namespace)
            system = entities.get(ref_string("system", system_namespace, system_name)) or {}
            system_title = str((system.get("metadata") or {}).get("title") or "").strip() or system_name
            domain = str((system.get("spec") or {}).get("domain") or "")

        owner_ref = self._owner_ref(entity, namespace)
        owner_name = owner_email = ""
        if owner_ref:
            owner_kind, _namespace, owner_name = parse_ref(owner_ref, "group", namespace)
            if owner_kind == "user":
                profile = ((entities.get(owner_ref) or {}).get("spec") or {}).get("profile") or {}
                owner_email = str(profile.get("email") or "").strip()

        tags = [f"backstage:{t}" for t in metadata.get("tags") or [] if isinstance(t, str) and t.strip()]
        if component_type:
            tags.append(f"backstage:type:{component_type}")
        if lifecycle:
            tags.append(f"backstage:lifecycle:{lifecycle}")
        tags.append(f"backstage:namespace:{namespace}")
        if system_name:
            tags.append(f"backstage:system:{system_name}")
        if domain:
            tags.append(f"backstage:domain:{domain}")
        if owner_name:
            tags.append(f"backstage:owner:{owner_name}")

        attributes = {
            "ENTITY_UID": str(metadata["uid"]),
            "ENTITY_REF": entity_ref,
            "NAMESPACE": namespace,
            "NAME": name,
            "TITLE": title,
            "DESCRIPTION": str(metadata.get("description") or "")[:ATTRIBUTE_VALUE_MAX],
            "TYPE": component_type,
            "LIFECYCLE": lifecycle,
            "OWNER": owner_ref,
            "SYSTEM": system_name,
            "DOMAIN": domain,
            "TAGS": ",".join(t for t in metadata.get("tags") or [] if isinstance(t, str))[:ATTRIBUTE_VALUE_MAX],
            "LINKS": ",".join(str(link.get("url")) for link in metadata.get("links") or []
                              if isinstance(link, dict) and link.get("url"))[:ATTRIBUTE_VALUE_MAX],
            "OWNER_EMAIL": owner_email,
            "ANNOTATIONS": bounded_annotations(annotations),
        }
        for key, target in self.mappings.items():
            value = annotations.get(key)
            if value is None or not str(value).strip():
                continue
            if target == "tag":
                tags.append(f"backstage:{key}:{value}")
            else:
                attributes[target] = str(value)[:ATTRIBUTE_VALUE_MAX]

        # Option off: no name, so the framework uses the connector's Organization for New Assets
        organization_name = (system_title or self.uncategorized) if self.create_organizations else ""

        return DiscoveredRecord(
            vendor_id=str(metadata["uid"]),
            vendor_name=title,
            kind=RecordKind.ASSET,
            attributes=attributes,
            asset_name=title,
            fallback_asset_name=entity_ref,
            description=str(metadata.get("description") or ""),
            organization_name=organization_name,
            tags=tuple(tags),
            lifecycle=LIFECYCLES.get(lifecycle.lower(), ""),
            member_emails=(owner_email,) if owner_email else (),
        )
