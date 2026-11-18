"""
Authorized quick search for the command palette (Search mode).

Every queryset starts from the OSS ``get_authorized_*`` helpers, so whichever
authorization backend is installed decides what a user can find. The response
follows Pro's quick-search contract:

    {count, results: [{type, id, title, subtitle, severity, tags, meta, updated, rank, url}],
     meta: {by_type, truncated}, prefetch: {}}

Query budget: per searched type one SELECT, one tag prefetch where the type has
tags, and one COUNT only when the page of results is full. Locations run under the
attack surface pages' statement timeout: a search that runs past it contributes no
rows and is named in ``meta.timed_out``.
"""
from __future__ import annotations

import logging

from crum import get_current_user, impersonate
from django.db.models import Case, FloatField, Q, Value, When
from django.urls import reverse

from dojo.pro.archived import live
from dojo.pro.shell.constants import SEARCH_TYPES

logger = logging.getLogger(__name__)
_SEPARATOR = " \u203a "  # single right-pointing angle quotation mark, as Pro
_MAX_ID = 2**31 - 1  # Finding.id is a 32-bit AutoField


def _as_id(q: str) -> int | None:
    """``q`` as a row id, or None. ASCII digits only: "²".isdigit() is True but int("²") raises."""
    if not (q.isascii() and q.isdigit()):
        return None
    value = int(q)
    return value if 0 < value <= _MAX_ID else None


def _rank_annotation(field: str, q: str, *, match_id: int | None = None):
    whens = [
        When(**{f"{field}__iexact": q}, then=Value(1.0)),
        When(**{f"{field}__istartswith": q}, then=Value(0.8)),
    ]
    if match_id is not None:
        whens.insert(0, When(id=match_id, then=Value(1.0)))
    return Case(*whens, default=Value(0.5), output_field=FloatField())


def _iso(value):
    return value.isoformat() if value else None


def _tags(obj) -> list[str]:
    return [tag.name for tag in obj.tags.all()]


def _page(qs, per_type: int):
    rows = list(qs[:per_type])
    count = len(rows) if len(rows) < per_type else qs.count()
    return rows, count


def _search_findings(q: str, per_type: int):
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415 -- lazy import, avoids circular dependency
    match = Q(title__icontains=q) | Q(cve__iexact=q) | Q(vuln_id_from_tool__iexact=q)
    finding_id = _as_id(q)
    if finding_id is not None:
        match |= Q(id=finding_id)
    qs = (
        live(get_authorized_findings(Permissions.Finding_View))
        .filter(match)
        .annotate(dd_rank=_rank_annotation("title", q, match_id=finding_id))
        .select_related("test__engagement__product", "test__test_type")
        .prefetch_related("tags")
        .order_by("-dd_rank", "numerical_severity", "-id")
    )
    rows, count = _page(qs, per_type)
    results = []
    for f in rows:
        engagement = f.test.engagement
        product = engagement.product
        results.append({
            "type": "finding",
            "id": f.id,
            "title": f.title,
            "subtitle": _SEPARATOR.join(str(x) for x in (product.name, engagement.name or "", str(f.test)) if x),
            "severity": f.severity,
            "tags": _tags(f),
            "meta": {"product_id": product.id},
            "updated": _iso(f.last_status_update or f.updated or f.created),
            "rank": f.dd_rank,
            "url": reverse("view_finding", args=[f.id]),
        })
    return results, count


def _search_assets(q: str, per_type: int):
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import, avoids circular dependency
    qs = (
        live(get_authorized_products(Permissions.Product_View))
        .filter(name__icontains=q)
        .annotate(dd_rank=_rank_annotation("name", q))
        .select_related("prod_type")
        .prefetch_related("tags")
        .order_by("-dd_rank", "name")
    )
    rows, count = _page(qs, per_type)
    return [{
        "type": "asset",
        "id": p.id,
        "title": p.name,
        "subtitle": p.prod_type.name if p.prod_type_id else "",
        "severity": None,
        "tags": _tags(p),
        "meta": {"product_id": p.id, "organization_id": p.prod_type_id},
        "updated": _iso(p.updated or p.created),
        "rank": p.dd_rank,
        "url": reverse("view_product", args=[p.id]),
    } for p in rows], count


def _search_organizations(q: str, per_type: int):
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415 -- lazy import, avoids circular dependency
    qs = (
        live(get_authorized_product_types(Permissions.Product_Type_View))
        .filter(name__icontains=q)
        .annotate(dd_rank=_rank_annotation("name", q))
        .order_by("-dd_rank", "name")
    )
    rows, count = _page(qs, per_type)
    return [{
        "type": "organization",
        "id": pt.id,
        "title": pt.name,
        "subtitle": "",
        "severity": None,
        "tags": [],
        "meta": {"organization_id": pt.id},
        "updated": _iso(pt.updated or pt.created),
        "rank": pt.dd_rank,
        "url": reverse("view_product_type", args=[pt.id]),
    } for pt in rows], count


def _search_engagements(q: str, per_type: int):
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.engagement.queries import get_authorized_engagements  # noqa: PLC0415 -- lazy import, avoids circular dependency
    qs = (
        live(get_authorized_engagements(Permissions.Engagement_View))
        .filter(name__icontains=q)
        .annotate(dd_rank=_rank_annotation("name", q))
        .select_related("product")
        .prefetch_related("tags")
        .order_by("-dd_rank", "-target_start", "-id")
    )
    rows, count = _page(qs, per_type)
    return [{
        "type": "engagement",
        "id": e.id,
        "title": e.name or str(e),
        "subtitle": e.product.name,
        "severity": None,
        "tags": _tags(e),
        "meta": {"product_id": e.product_id},
        "updated": _iso(e.updated or e.created),
        "rank": e.dd_rank,
        "url": reverse("view_engagement", args=[e.id]),
    } for e in rows], count


def _search_tests(q: str, per_type: int):
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.test.queries import get_authorized_tests  # noqa: PLC0415 -- lazy import, avoids circular dependency
    qs = (
        live(get_authorized_tests(Permissions.Test_View))
        .filter(Q(title__icontains=q) | Q(test_type__name__icontains=q))
        .annotate(dd_rank=_rank_annotation("title", q))
        .select_related("engagement__product", "test_type")
        .prefetch_related("tags")
        .order_by("-dd_rank", "-target_start", "-id")
    )
    rows, count = _page(qs, per_type)
    return [{
        "type": "test",
        "id": t.id,
        "title": t.title or t.test_type.name,
        "subtitle": _SEPARATOR.join(x for x in (t.engagement.product.name, t.engagement.name or "") if x),
        "severity": None,
        "tags": _tags(t),
        "meta": {"product_id": t.engagement.product_id, "engagement_id": t.engagement_id},
        "updated": _iso(t.updated or t.created),
        "rank": t.dd_rank,
        "url": reverse("view_test", args=[t.id]),
    } for t in rows], count


def _search_locations(q: str, per_type: int):
    from dojo.pro.attack_surface.constants import LOCATION_TYPE_LABELS  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.attack_surface.queries import statement_timeout, visible_locations  # noqa: PLC0415 -- lazy import, avoids circular dependency
    qs = (
        visible_locations(get_current_user())
        .filter(location_value__icontains=q)
        .annotate(dd_rank=_rank_annotation("location_value", q))
        .order_by("-dd_rank", "location_value", "id")
    )
    with statement_timeout():
        rows, count = _page(qs, per_type)
    return [{
        "type": "location",
        "id": loc.id,
        "title": loc.location_value,
        "subtitle": str(LOCATION_TYPE_LABELS.get(loc.location_type, loc.location_type)),
        "severity": None,
        "tags": [],
        "meta": {},
        "updated": _iso(loc.updated or loc.created),
        "rank": loc.dd_rank,
        "url": reverse("pro_location", args=[loc.id]),
    } for loc in rows], count


_SEARCHERS = {
    "finding": _search_findings,
    "asset": _search_assets,
    "organization": _search_organizations,
    "engagement": _search_engagements,
    "test": _search_tests,
    "location": _search_locations,
}


def search_types() -> tuple[str, ...]:
    """The searchable types: Locations only while the feature is on (its pages 404 otherwise)."""
    from dojo.location.feature import locations_enabled  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return SEARCH_TYPES if locations_enabled() else tuple(kind for kind in SEARCH_TYPES if kind != "location")


def quick_search(user, q: str, *, types=SEARCH_TYPES, limit: int, per_type: int) -> dict:
    """Search the types in ``types`` for ``q`` as ``user``; returns Pro's quick-search contract."""
    from dojo.pro.attack_surface.queries import ReadTimeoutError  # noqa: PLC0415 -- lazy import, avoids circular dependency
    results: list[dict] = []
    by_type: dict[str, int] = {}
    timed_out: list[str] = []
    # The get_authorized_* helpers read the current user from crum; pin it to ``user``.
    with impersonate(user):
        for kind in search_types():
            if kind not in types:
                continue
            try:
                rows, count = _SEARCHERS[kind](q, per_type)
            except ReadTimeoutError:
                logger.info("shell search: %s search ran past the statement timeout", kind)
                timed_out.append(kind)
                continue
            by_type[kind] = count
            results.extend(rows)
    results.sort(key=lambda r: -r["rank"])  # stable: keeps type order within a rank
    total = sum(by_type.values())
    page = results[:limit]
    return {
        "count": total,
        "results": page,
        "meta": {"by_type": by_type, "truncated": total > len(page), "timed_out": timed_out},
        "prefetch": {},
    }
