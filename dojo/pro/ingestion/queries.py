"""
Ingestion Health reads. Every function that answers a person starts from what ``user`` may see (Pro's docs: opening
the page needs Connector View; scheduled rules are listed for users with Rule View; API import streams for users who
can see their asset):

* connector rows need the connector view permission (``pro_connectors.view_upstreamconnector``), as the Upstream page;
* scheduled rule rows need the rule view permission (``pro_rules.view_rule``), as the Rules list;
* API import stream rows need the asset in ``get_authorized_products(Product_View, user)``.

A source's anomalies are read only through a source the user may see. The check's own reads (``services``) see
everything: they are never shown to anyone. Every read here is a fixed number of queries. Nothing here writes.
"""
from django.contrib.auth.models import AnonymousUser
from django.core.exceptions import PermissionDenied
from django.db.models import Case, CharField, F, IntegerField, Q, Value, When
from django.db.models.functions import Concat

from dojo.authorization.authorization import user_has_configuration_permission, user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import live
from dojo.pro.connectors.constants import CHANGE_PERMISSION as CONNECTOR_CHANGE
from dojo.pro.connectors.constants import VIEW_PERMISSION as CONNECTOR_VIEW
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout  # noqa: F401 -- the shared read bound
from dojo.pro.ingestion.constants import (
    ANOMALY_HISTORY_LIMIT,
    ANOMALY_ORDER,
    STATUS_ORDER,
    AnomalyStatus,
    SourceKind,
    SourceStatus,
)
from dojo.pro.ingestion.models import IngestionAnomaly, IngestionHealthSettings, IngestionSource
from dojo.product.models import Product
from dojo.product.queries import get_authorized_products

RULE_VIEW = "pro_rules.view_rule"
RULE_CHANGE = "pro_rules.change_rule"


def _signed_in(user):
    return user is not None and not isinstance(user, AnonymousUser) and getattr(user, "is_authenticated", False)


def can_open(user) -> bool:
    """Pro: the page needs Connector View (here the connector view configuration permission, as on Upstream)."""
    return _signed_in(user) and user_has_configuration_permission(user, CONNECTOR_VIEW)


def can_manage(user) -> bool:
    """Thresholds and the on/off switch: superusers only (the fork's replacement for Pro's feature flag)."""
    return _signed_in(user) and user.is_superuser


def viewable_products(user):
    if not _signed_in(user):
        return Product.objects.none()
    return live(get_authorized_products(Permissions.Product_View, user))


def visible_sources(user):
    """The sources ``user`` may see, each kind behind its own permission. None for a user who cannot open the page."""
    if not can_open(user):
        return IngestionSource.objects.none()
    visible = Q(kind=SourceKind.CONNECTOR)
    if user_has_configuration_permission(user, RULE_VIEW):
        visible |= Q(kind=SourceKind.SCHEDULED_RULE)
    visible |= Q(kind=SourceKind.API_IMPORT, product__in=viewable_products(user).order_by().values("id"))
    return IngestionSource.objects.filter(visible)


def can_edit(user, source) -> bool:
    """Pro: acknowledging needs edit access to the connector, the rule or the asset."""
    if not can_open(user):
        return False
    if source.kind == SourceKind.CONNECTOR:
        return user_has_configuration_permission(user, CONNECTOR_CHANGE)
    if source.kind == SourceKind.SCHEDULED_RULE:
        from dojo.pro.rules.services import check_control_permission  # noqa: PLC0415 -- lazy import, app registry

        if not user_has_configuration_permission(user, RULE_CHANGE):
            return False
        try:
            check_control_permission(user, source.rule)
        except PermissionDenied:
            return False
        return True
    return user_has_permission(user, source.product, Permissions.Product_Edit)


def with_names(sources):
    """Annotate ``display_name``: the connector's label, the rule's name, or "Asset / Scan Type"."""
    return sources.annotate(display_name=Case(
        When(kind=SourceKind.CONNECTOR, then=F("connector__label")),
        When(kind=SourceKind.SCHEDULED_RULE, then=F("rule__name")),
        default=Concat(F("product__name"), Value(" / "), F("scan_type")),
        output_field=CharField()))


def status_rank():
    """Worst first: Auth Failed, Stale, Zero Result, Volume Drop, Acknowledged, Never Ran, Healthy."""
    return Case(*(When(status=status, then=Value(rank)) for rank, status in enumerate(STATUS_ORDER)),
                default=Value(len(STATUS_ORDER)), output_field=IntegerField())


SORTS = {
    "source": ("display_name", "id"),
    "kind": ("kind", "display_name", "id"),
    "status": ("rank", "display_name", "id"),
    "scan_type": ("scan_type", "display_name", "id"),
    "last_run": ("last_run_at", "display_name", "id"),
    "last_result": ("last_result_count", "display_name", "id"),
    "baseline": ("baseline_median", "display_name", "id"),
    "next_expected": ("next_expected_at", "display_name", "id"),
    "open_anomalies": ("open_anomalies", "display_name", "id"),
}
# Pro's default order: the sources needing attention first.
DEFAULT_ORDER = "-open_anomalies"


def filter_sources(sources, *, search="", kind="", status=""):
    if search:
        sources = sources.filter(display_name__icontains=search)
    if kind in SourceKind.values:
        sources = sources.filter(kind=kind)
    if status in SourceStatus.values:
        sources = sources.filter(status=status)
    return sources


def order_sources(sources, order):
    """Apply the ``o`` sort (``-`` for descending); unknown keys fall back to the default. Returns (rows, order)."""
    key = (order or "").lstrip("-")
    if key not in SORTS:
        order, key = DEFAULT_ORDER, DEFAULT_ORDER.lstrip("-")
    fields = SORTS[key]
    descending = order.startswith("-")
    first = fields[0]
    if first == "rank":
        sources = sources.annotate(rank=status_rank())
    lead = F(first).desc(nulls_last=True) if descending else F(first).asc(nulls_first=True)
    if key == "open_anomalies":  # Pro's default: most open anomalies, then the worst status
        sources = sources.annotate(rank=status_rank())
        return sources.order_by(lead, "rank", "display_name", "id"), order
    return sources.order_by(lead, *fields[1:]), order


def connector_anomalies(connector_ids) -> dict:
    """
    {connector id: its worst unresolved anomaly} for the Upstream tiles (Pro's tile message), in one query; empty while
    the check is switched off, so the tiles show their Zero Results chip as before. Same precedence as the source's
    status: the worst open anomaly, else the worst acknowledged one, so an acknowledged one never hides an open one.
    """
    if not connector_ids or not IngestionHealthSettings.load().enabled:
        return {}
    rank = {kind: index for index, kind in enumerate(ANOMALY_ORDER)}

    def precedence(anomaly):
        return anomaly.status != AnomalyStatus.OPEN, rank[anomaly.kind]

    worst = {}
    for anomaly in (IngestionAnomaly.objects.filter(source__kind=SourceKind.CONNECTOR,
                                                    source__connector_id__in=connector_ids)
                    .exclude(status=AnomalyStatus.RESOLVED).select_related("source", "acknowledged_by")):
        current = worst.get(anomaly.source.connector_id)
        if current is None or precedence(anomaly) < precedence(current):
            worst[anomaly.source.connector_id] = anomaly
    return worst


def source_anomalies(source):
    """The source's anomalies, newest first (at most ANOMALY_HISTORY_LIMIT)."""
    return list(IngestionAnomaly.objects.filter(source=source).select_related("source", "acknowledged_by")
                .order_by("-detected_at", "-id")[:ANOMALY_HISTORY_LIMIT])


def unresolved(anomalies):
    return [anomaly for anomaly in anomalies if anomaly.status != AnomalyStatus.RESOLVED]


def editable_ids(user, sources) -> set:
    """
    The ids among ``sources`` (rows ``user`` may already see) that ``user`` may acknowledge, as ``can_edit`` decides:
    one permission check for every connector row, one query for every API import stream's asset, and the rule check
    for each scheduled-rule row (rule rows are few: one per enabled scheduled rule).
    """
    sources = list(sources)
    if not sources or not can_open(user):
        return set()
    connectors_ok = (any(source.kind == SourceKind.CONNECTOR for source in sources)
                     and user_has_configuration_permission(user, CONNECTOR_CHANGE))
    stream_products = {source.product_id for source in sources if source.kind == SourceKind.API_IMPORT}
    editable_products = set(live(get_authorized_products(Permissions.Product_Edit, user))
                            .filter(id__in=stream_products).values_list("id", flat=True)) if stream_products else set()
    editable = set()
    for source in sources:
        if source.kind == SourceKind.CONNECTOR:
            allowed = connectors_ok
        elif source.kind == SourceKind.API_IMPORT:
            allowed = source.product_id in editable_products
        else:
            allowed = can_edit(user, source)
        if allowed:
            editable.add(source.id)
    return editable
