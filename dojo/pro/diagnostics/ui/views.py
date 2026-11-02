"""Diagnostics page: every integration attempt in one place, scoped to what the user may see."""
import json

from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import render
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET

from dojo.pro.diagnostics.constants import DEFAULT_WINDOW_DAYS, WINDOW_DAYS, Source
from dojo.pro.diagnostics.queries import (
    TABS,
    can_view_instance_events,
    get_authorized_events,
    in_window,
    summarize,
    tab_q,
)
from dojo.utils import add_breadcrumb

PAGE_SIZES = (10, 25, 50, 100)
TAB_LABELS = {"errors": _("Errors"), "successes": _("Successes"), "never": _("Never Completed"), "all": _("All Events")}
WINDOW_LABELS = {1: _("24 Hours"), 7: _("7 Days"), 30: _("30 Days"), 90: _("90 Days")}


def _int(value, default, allowed):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return value if value in allowed else default


@require_GET
def diagnostics_list(request):
    window = _int(request.GET.get("window"), DEFAULT_WINDOW_DAYS, WINDOW_DAYS)
    tab = request.GET.get("view") if request.GET.get("view") in TABS else "errors"
    query = (request.GET.get("q") or "").strip()[:200]
    source = request.GET.get("source") if request.GET.get("source") in Source.values else ""
    page_size = _int(request.GET.get("page_size"), 10, PAGE_SIZES)
    now = timezone.now()
    technical = can_view_instance_events(request.user)

    windowed = in_window(get_authorized_events(request.user), window, now)
    summary = summarize(windowed, now)
    events = windowed.filter(tab_q(tab, now))
    if source:
        events = events.filter(source=source)
    if query:
        match = Q(summary__icontains=query) | Q(provider__icontains=query) | Q(operation__icontains=query)
        if technical:  # the message is technical detail: searching it would reveal it to other users
            match |= Q(detail_message__icontains=query)
        events = events.filter(match)
    events = events.select_related("actor", "product").order_by("-created_at", "-id")
    page = Paginator(events, page_size).get_page(request.GET.get("page"))
    for event in page:
        event.detail_pretty = json.dumps(event.detail, indent=2, sort_keys=True, default=str) if technical else None

    add_breadcrumb(title=_("Diagnostics"), top_level=True, request=request)
    return render(request, "pro/diagnostics/diagnostics.html", {
        "page": page, "total": page.paginator.count, "summary": summary, "window": window, "tab": tab,
        "query": query, "source": source, "page_size": page_size, "page_sizes": PAGE_SIZES,
        "windows": [(days, WINDOW_LABELS[days]) for days in WINDOW_DAYS],
        "tabs": [(key, TAB_LABELS[key]) for key in TABS],
        "can_view_technical_detail": technical,
        "is_instance_viewer": technical,
    })
