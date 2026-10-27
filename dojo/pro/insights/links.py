"""
Drill-down links from Insights into the OSS finding lists.

The links carry the page's scope in the finding list's own filter names (``after`` for the date range,
``test__engagement__product__prod_type`` / ``test__engagement__product`` / ``tags``), so the list shows
the same findings the number counted. A link is only offered where an OSS filter can express the count.
"""
from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING
from urllib.parse import urlencode

from django.urls import reverse

if TYPE_CHECKING:
    from dojo.pro.insights.queries import InsightScope

LIST_VIEWS = {"open": "open_findings", "closed": "closed_findings", "all": "all_findings", "accepted": "accepted_findings",
              "verified": "verified_findings"}
# Summary-table columns the OSS finding lists can reproduce exactly: key -> (list, extra filters).
SUMMARY_LINKS = {
    "t": ("open", {}),
    "v": ("verified", {}),
    "c": ("open", {"severity": "Critical"}),
    "h": ("open", {"severity": "High"}),
    "m": ("open", {"severity": "Medium"}),
    "l": ("open", {"severity": "Low"}),
    "ur": ("open", {"risk": "Urgent"}),
    "nr": ("open", {"risk": "Needs Action"}),
    "mr": ("open", {"risk": "Medium"}),
    "lr": ("open", {"risk": "Low"}),
    "ra": ("accepted", {}),
    "os": ("open", {"outside_of_sla": 1}),
}
PRODUCT_TYPE_PARAM = "test__engagement__product__prod_type"
PRODUCT_PARAM = "test__engagement__product"


def scope_params(scope: InsightScope) -> dict[str, list]:
    params: dict[str, list] = {}
    if scope.start_date:
        # The finding list's "after" is strictly greater than: the day before keeps the start day.
        params["after"] = [(scope.start_date - timedelta(days=1)).isoformat()]
    if scope.filters.product_type_ids:
        params[PRODUCT_TYPE_PARAM] = list(scope.filters.product_type_ids)
    if scope.filters.product_ids:
        params[PRODUCT_PARAM] = list(scope.filters.product_ids)
    if scope.filters.tags:
        params["tags"] = list(scope.filters.tags)
    return params


def findings_url(scope: InsightScope, view: str = "open", **extra) -> str:
    """A finding-list URL for ``scope`` narrowed by ``extra`` (a value replaces the scope's value)."""
    params = scope_params(scope)
    for key, value in extra.items():
        if value is None:
            params.pop(key, None)
        else:
            params[key] = list(value) if isinstance(value, (list, tuple)) else [value]
    query = urlencode([(key, item) for key, values in params.items() for item in values])
    url = reverse(LIST_VIEWS[view])
    return f"{url}?{query}" if query else url


def summary_links(scope: InsightScope, row: dict, **narrow) -> dict[str, str]:
    """Links for the non-zero cells of an Executive summary row (``narrow`` = the row's organization/asset)."""
    return {key: findings_url(scope, view, **extra, **narrow)
            for key, (view, extra) in SUMMARY_LINKS.items() if row.get(key)}


def decorate(page: str, chart: str, data, scope: InsightScope):
    """Add ``*_href`` drill-down links to the rows of the charts that have one."""
    if page == "priority" and chart == "products_by_risk_category":
        for row in data:
            row["href"] = reverse("view_product", args=[row["pid"]])
            row["u_href"] = findings_url(scope, risk="Urgent", **{PRODUCT_PARAM: row["pid"]})
            row["na_href"] = findings_url(scope, risk="Needs Action", **{PRODUCT_PARAM: row["pid"]})
    elif page == "priority" and chart == "components_by_risk_category":
        for row in data:
            row["u_href"] = findings_url(scope, risk="Urgent", component_name=row["l"])
            row["na_href"] = findings_url(scope, risk="Needs Action", component_name=row["l"])
    elif page == "remediation" and chart in {"past_sla_by_product", "past_sla_by_product_type",
                                             "past_sla_by_severity_by_product"}:
        for row in data:
            row["href"] = findings_url(scope, outside_of_sla=1, **{PRODUCT_PARAM: row["pid"]})
    return data
