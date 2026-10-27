"""Dashboards (Pro dashboard-v2): layout pages, the widget data endpoint, layout management and the TV kiosk."""
import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from dojo.pro.dashboards import services
from dojo.pro.dashboards.constants import STATIC_WIDGET_TYPES, WIDGET_TYPES
from dojo.pro.dashboards.filtering import WidgetConfigError
from dojo.pro.dashboards.widgets import widget_data

# Pro's order of the Shared Templates groups.
CATEGORY_ORDER = ("Command Center", "Overview", "Triage", "Operations", "Tooling", "Personal")
KIOSK_MAX_LAYOUTS = 10
KIOSK_ROTATE = (0, 15, 30, 60, 120, 300)
KIOSK_REFRESH = (0, 60, 300, 900, 3600)


def _wants_json(request):
    return request.headers.get("x-requested-with") == "XMLHttpRequest" or "application/json" in request.headers.get(
        "accept", "")


def _visible_or_404(request, layout_id):
    layout = services.get_visible_layout(request.user, layout_id)
    if layout is None:
        raise Http404(_("Layout not found."))
    return layout


def _owned_or_403(request, layout_id):
    layout = _visible_or_404(request, layout_id)
    if not layout.can_manage(request.user):
        raise PermissionDenied
    return layout


def _catalog_groups():
    groups = {}
    for layout in services.catalog_layouts():
        groups.setdefault(layout.category or _("Other"), []).append(layout)
    rank = {name: index for index, name in enumerate(CATEGORY_ORDER)}
    return sorted(groups.items(), key=lambda item: (rank.get(item[0], len(rank)), item[0]))


def _render_layout(request, layout):
    user = request.user
    preference = services.preference_for(user)
    payload = services.layout_payload(layout, user, preference) if layout else None
    own = list(services.own_layouts(user))
    shared = list(services.shared_layouts(user))
    widget_types = {key: {"label": str(label), "icon": icon} for key, (label, icon) in WIDGET_TYPES.items()}
    config = {
        "dataUrl": reverse("pro_dashboard_widget_data", args=[layout.pk, "WIDGET"]) if layout else None,
        "saveUrl": reverse("pro_dashboard_save", args=[layout.pk]) if layout else None,
        "kioskUrl": reverse("pro_dashboard_kiosk"),
        "widgetTypes": widget_types,
        "staticTypes": sorted(STATIC_WIDGET_TYPES),
        "palette": _palette(),
        "startEditing": request.GET.get("edit") == "1" and layout is not None and layout.can_manage(user),
    }
    return render(request, "pro/dashboards/dashboard.html", {
        "layout": layout,
        "layout_json": payload,
        "page_config": config,
        "own_layouts": own,
        "shared_layouts": shared,
        "catalog_groups": _catalog_groups(),
        "default_id": preference.default_layout_id if preference else None,
        "is_superuser": user.is_superuser,
    })


def _palette():
    """Widgets offered in edit mode: every widget of the catalog templates, by template."""
    out = []
    for layout in services.catalog_layouts():
        for widget in layout.widgets or []:
            position = (layout.layout or {}).get(widget.get("id"), {})
            out.append({"template": layout.name, "type": widget.get("type"), "title": widget.get("title"),
                        "config": widget.get("config") or {},
                        "size": {k: position.get(k) for k in ("w", "h", "min_w", "min_h", "max_w", "max_h")}})
    return out


@login_required
@require_GET
def dashboards(request):
    """Dashboards landing page: the viewer's default layout (never creates one on GET)."""
    return _render_layout(request, services.resolve_default(request.user))


@login_required
@require_GET
def dashboard(request, layout_id):
    return _render_layout(request, _visible_or_404(request, layout_id))


@login_required
@require_GET
@never_cache
def widget_data_view(request, layout_id, widget_id):
    """One widget's data, computed for the viewer from the stored widget config (GET, read-only)."""
    layout = _visible_or_404(request, layout_id)
    widget = next((w for w in layout.widgets or [] if isinstance(w, dict) and w.get("id") == widget_id), None)
    if widget is None:
        raise Http404(_("Widget not found."))
    try:
        data = widget_data(widget, request.user)
    except WidgetConfigError as error:
        return JsonResponse({"error": str(error)}, status=400)
    return JsonResponse(data)


def _done(request, message, url, level=messages.SUCCESS, status=200):
    if _wants_json(request):
        ok = level != messages.ERROR
        return JsonResponse({"ok": ok, "message": message, "redirect": url}, status=status if ok else 400)
    messages.add_message(request, level, message)
    return redirect(url)


@login_required
@require_POST
def layout_create(request):
    try:
        layout = services.create_layout(request.user, request.POST.get("name"))
    except services.LayoutError as error:
        return _done(request, str(error), reverse("pro_dashboards"), messages.ERROR)
    return _done(request, _("Layout “%(name)s” created. Add widgets in edit mode.") % {"name": layout.name},
                 reverse("pro_dashboard", args=[layout.pk]) + "?edit=1")


@login_required
@require_POST
def layout_action(request, layout_id, action):
    user = request.user
    back = reverse("pro_dashboard", args=[layout_id])
    try:
        if action in {"use", "duplicate"}:
            source = _visible_or_404(request, layout_id)
            layout = services.clone_layout(user, source)
            message = (_("“%(name)s” added to your layouts.") if action == "use" else _("Duplicated as “%(name)s”.")) % {
                "name": layout.name}
            return _done(request, message, reverse("pro_dashboard", args=[layout.pk]))
        if action == "default":
            layout = _visible_or_404(request, layout_id)
            services.set_default(user, layout)
            return _done(request, _("“%(name)s” is now your default layout.") % {"name": layout.name}, back)
        if action == "global-default":
            if not user.is_superuser:
                raise PermissionDenied
            layout = _visible_or_404(request, layout_id)
            services.set_global_default(layout)
            return _done(request, _("“%(name)s” is now the global default layout.") % {"name": layout.name}, back)
        layout = _owned_or_403(request, layout_id)
        if action == "rename":
            services.rename_layout(layout, request.POST.get("name"))
            return _done(request, _("Layout renamed to “%(name)s”.") % {"name": layout.name}, back)
        if action in {"share", "unshare"}:
            services.set_shared(layout, action == "share")
            message = _("“%(name)s” is shared with everyone.") if action == "share" else _("“%(name)s” is private again.")
            return _done(request, message % {"name": layout.name}, back)
        if action == "delete":
            name = layout.name
            services.delete_layout(layout)
            return _done(request, _("Layout “%(name)s” deleted.") % {"name": name}, reverse("pro_dashboards"))
    except services.LayoutError as error:
        return _done(request, str(error), back, messages.ERROR)
    raise Http404


def _reject_constant(name):
    raise ValueError(name)


@login_required
@require_POST
def layout_save(request, layout_id):
    """Edit mode: save widgets and positions (JSON body). Owner only."""
    layout = _owned_or_403(request, layout_id)
    try:
        # NaN / Infinity are not JSON and the database refuses them: a 400, not a 500 on save.
        body = json.loads(request.body or b"{}", parse_constant=_reject_constant)
    except ValueError:
        return JsonResponse({"ok": False, "message": _("The layout is malformed.")}, status=400)
    if not isinstance(body, dict):
        return JsonResponse({"ok": False, "message": _("The layout is malformed.")}, status=400)
    try:
        services.save_layout(layout, body.get("widgets"), body.get("layout"), body.get("updated"))
    except services.LayoutError as error:
        return JsonResponse({"ok": False, "message": str(error)}, status=409 if "elsewhere" in str(error) else 400)
    return JsonResponse({"ok": True, "message": _("Layout saved."), "updated": layout.updated.isoformat(),
                         "layout": services.layout_payload(layout, request.user, services.preference_for(request.user))})


def _choice(value, allowed, default):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return value if value in allowed else default


@login_required
@require_GET
def kiosk(request):
    """Present on TV: layouts full screen, no navigation, rotating and refreshing on a timer."""
    ids = [int(part) for part in (request.GET.get("layouts") or "").split(",")[:KIOSK_MAX_LAYOUTS]
           if part.strip().isdigit()]
    layouts = []
    for layout_id in ids:
        layout = services.get_visible_layout(request.user, layout_id)
        if layout is not None:
            layouts.append(layout)
    if not layouts:
        default = services.resolve_default(request.user)
        layouts = [default] if default else []
    theme = request.GET.get("theme") if request.GET.get("theme") in {"dark", "light"} else ""
    preference = services.preference_for(request.user)
    return render(request, "pro/dashboards/kiosk.html", {
        "layouts": layouts,
        "kiosk_json": {
            "layouts": [services.layout_payload(layout, request.user, preference) for layout in layouts],
            "dataUrls": {layout.pk: reverse("pro_dashboard_widget_data", args=[layout.pk, "WIDGET"]) for layout in layouts},
            "rotate": _choice(request.GET.get("rotate"), KIOSK_ROTATE, 30),
            "refresh": _choice(request.GET.get("refresh"), KIOSK_REFRESH, 300),
            "widgetTypes": {key: {"label": str(label), "icon": icon} for key, (label, icon) in WIDGET_TYPES.items()},
            "staticTypes": sorted(STATIC_WIDGET_TYPES),
        },
        "theme": theme,
    })
