"""Authorization-scoped reads of diagnostic events."""
from datetime import timedelta

from django.db.models import Count, Q
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import live
from dojo.pro.diagnostics.constants import (
    FAILURE_STATUSES,
    NEVER_COMPLETED_AFTER_MINUTES,
    UNFINISHED_STATUSES,
    Source,
    Status,
)
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.product.queries import get_authorized_products

TABS = ("errors", "successes", "never", "all")


def can_view_instance_events(user) -> bool:
    """Instance-wide events (no asset) and technical detail: superusers only."""
    return bool(user and user.is_authenticated and user.is_superuser)


def get_authorized_events(user):
    events = DiagnosticEvent.objects.all()
    if can_view_instance_events(user):
        return events
    return events.filter(product__in=live(get_authorized_products(Permissions.Product_View, user)))


def never_completed_q(now=None):
    now = now or timezone.now()
    return Q(status__in=UNFINISHED_STATUSES, created_at__lt=now - timedelta(minutes=NEVER_COMPLETED_AFTER_MINUTES))


def tab_q(tab, now=None):
    if tab == "errors":
        return Q(status__in=FAILURE_STATUSES)
    if tab == "successes":
        return Q(status=Status.SUCCESS)
    if tab == "never":
        return never_completed_q(now)
    return Q()


def in_window(events, window_days, now=None):
    now = now or timezone.now()
    return events.filter(created_at__gte=now - timedelta(days=window_days))


def summarize(events, now=None) -> dict:
    """KPI cards and source chips for an already windowed, authorized queryset (2 queries)."""
    totals = events.aggregate(
        total=Count("id"),
        failures=Count("id", filter=Q(status__in=FAILURE_STATUSES)),
        never_completed=Count("id", filter=never_completed_q(now)),
        sources=Count("source", distinct=True),
    )
    labels = dict(Source.choices)
    by_source = [
        {"source": row["source"], "label": labels.get(row["source"], row["source"]), "count": row["n"]}
        for row in events.values("source").annotate(n=Count("id")).order_by("-n", "source")
    ]
    return {**totals, "by_source": by_source}
