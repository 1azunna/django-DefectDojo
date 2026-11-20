"""Dashboards (Pro dashboard-v2): layout pages, the widget data endpoint, layout management and the TV kiosk."""
import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from dojo.pro.archived import live
from dojo.pro.dashboards import forms, services, widgets
from dojo.pro.dashboards.constants import STATIC_WIDGET_TYPES, WIDGET_TYPES
from dojo.pro.dashboards.filtering import WidgetConfigError

# Pro's order of the Shared Templates groups.
CATEGORY_ORDER = ("Command Center", "Overview", "Triage", "Operations", "Tooling", "Personal")
KIOSK_MAX_LAYOUTS = 10
KIOSK_ROTATE = (0, 20, 30, 45, 120)
KIOSK_REFRESH = (60, 300, 900)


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


def _check_customization(request):
    """Layout customization restricted to administrators (P5 5.1): every layout change is refused with the reason."""
    if services.customization_locked(request.user):
        from dojo.pro.shell.defaults import RESTRICTED_MESSAGE  # noqa: PLC0415 -- lazy import, avoids circular dependency
        if _wants_json(request):
            return JsonResponse({"ok": False, "message": str(RESTRICTED_MESSAGE)}, status=403)
        messages.add_message(request, messages.ERROR, str(RESTRICTED_MESSAGE), extra_tags="alert-danger")
        return render(request, "403.html", {}, status=403)
    return None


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
        "previewUrl": reverse("pro_dashboard_widget_preview", args=[layout.pk]) if layout else None,
        "kioskUrl": reverse("pro_dashboard_kiosk"),
        "widgetTypes": widget_types,
        "widgetSchemas": forms.get_widget_schemas(),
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
        "customization_locked": services.customization_locked(user),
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
        data = widgets.widget_data(widget, request.user)
    except WidgetConfigError as error:
        return JsonResponse({"error": str(error)}, status=400)
    return JsonResponse(data)


@login_required
@require_POST
def widget_preview(request, layout_id):
    """Computes widget data for an unsaved widget config (POST, read-only preview). Owner only."""
    layout = _visible_or_404(request, layout_id)
    if not layout.can_manage(request.user):
        return JsonResponse({"error": _("Only the owner can preview widgets on this layout.")}, status=403)
    try:
        body = json.loads(request.body or b"{}", parse_constant=_reject_constant)
    except ValueError:
        return JsonResponse({"error": _("The payload is malformed.")}, status=400)
    if not isinstance(body, dict):
        return JsonResponse({"error": _("The payload is malformed.")}, status=400)
    widget_type = body.get("type")
    config = body.get("config") or {}
    try:
        # the same type, size and settings checks as a layout save
        services.clean_widget_config(widget_type, config)
    except services.LayoutError as error:
        return JsonResponse({"error": str(error)}, status=400)
    try:
        data = widgets.widget_data({"type": widget_type, "config": config}, request.user)
    except (WidgetConfigError, ValueError) as error:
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
    if (refused := _check_customization(request)) is not None:
        return refused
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
    if action != "global-default" and (refused := _check_customization(request)) is not None:
        return refused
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
    if (refused := _check_customization(request)) is not None:
        return refused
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
    """The unified TV wall: Command Center scene and layouts in one rotation."""
    rotate = _choice(request.GET.get("rotate"), KIOSK_ROTATE, 30)
    refresh = _choice(request.GET.get("refresh"), KIOSK_REFRESH, 300)
    theme = request.GET.get("theme") if request.GET.get("theme") in {"dark", "light"} else "dark"

    include_scene = request.GET.get("scene") == "command-center"
    ids = [int(part) for part in (request.GET.get("layouts") or "").split(",")[:KIOSK_MAX_LAYOUTS]
           if part.strip().isdigit()]
    layouts = []
    for layout_id in ids:
        layout = services.get_visible_layout(request.user, layout_id)
        if layout is not None:
            layouts.append(layout)

    # with neither scene nor layouts, show the scene
    if not include_scene and not layouts:
        include_scene = True

    slides = []
    today = timezone.localdate()
    scene_context = None
    if include_scene:
        from dojo.pro.command_center import services as cc_services  # noqa: PLC0415
        scene = cc_services.build_scene(request.user, cc_services.DEFAULT_WINDOW, today)
        scene_context = cc_services.scene_page_context(request, scene, cc_services.DEFAULT_WINDOW, today, today)
        # The wall is a kiosk (no drills, doors or history) and wall.js owns its refresh. In place: the slide and the
        # rendered cc-config share this dict, and scene_page_context returns a fresh one per call, so Home is untouched.
        scene_context["config"].update({"kiosk": True, "wallManaged": True})
        slides.append({
            "kind": "scene",
            "id": "scene-command-center",
            "title": "Command Center",
            "context": scene_context,
            "scene": scene,
            "config": scene_context["config"],
        })

    preference = services.preference_for(request.user)
    slides.extend({
        "kind": "layout",
        "id": f"layout-{layout.pk}",
        "layoutId": layout.pk,
        "title": layout.name,
        "layout": layout,
        "payload": services.layout_payload(layout, request.user, preference),
        "dataUrl": reverse("pro_dashboard_widget_data", args=[layout.pk, "WIDGET"]),
    } for layout in layouts)

    kiosk_json = {
        "slides": [
            {
                "kind": s["kind"],
                "id": s["id"],
                "title": s["title"],
                **({"layoutId": s["layout"].pk} if s["kind"] == "layout" else {}),
            }
            for s in slides
        ],
        "layouts": {str(s["layout"].pk): s["payload"] for s in slides if s["kind"] == "layout"},
        "dataUrls": {str(s["layout"].pk): s["dataUrl"] for s in slides if s["kind"] == "layout"},
        "rotate": rotate,
        "refresh": refresh,
        "theme": theme,
        "pulseUrl": reverse("pro_dashboard_kiosk_pulse"),
        "sceneUrl": reverse("pro_home_scene") if include_scene else "",
        "widgetTypes": {key: {"label": str(label), "icon": icon} for key, (label, icon) in WIDGET_TYPES.items()},
        "staticTypes": sorted(STATIC_WIDGET_TYPES),
        # One clock: wall.js shows this server time as "updated" until its first refresh
        "generatedAt": (scene_context["generated"] if scene_context else timezone.now()).isoformat(),
    }

    return render(request, "pro/dashboards/kiosk.html", {
        "slides": slides,
        "layouts": layouts,
        "scene_context": scene_context,
        "scene": scene_context["scene"] if scene_context else None,
        "config": scene_context["config"] if scene_context else {},
        "generated": scene_context["generated"] if scene_context else timezone.now(),
        "kiosk_json": kiosk_json,
        "theme": theme,
        "rotate": rotate,
        "refresh": refresh,
        "now": timezone.now(),
    })


@login_required
@require_GET
def kiosk_pulse(request):
    """Critical finding pulse: returns the latest active Critical finding ID (cached 30s per user)."""
    from django.core.cache import cache  # noqa: PLC0415

    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415

    cache_key = f"dd_pro_kiosk_pulse_{request.user.id}"
    data = cache.get(cache_key)
    if data is None:
        latest = (
            live(get_authorized_findings(Permissions.Finding_View, user=request.user))
            .filter(active=True, severity="Critical")
            .order_by("-id")
            .values_list("id", flat=True)
            .first()
        )
        data = {
            "latest_critical_id": latest,
            "generated_at": timezone.now().isoformat(),
        }
        cache.set(cache_key, data, 30)
    return JsonResponse(data)
