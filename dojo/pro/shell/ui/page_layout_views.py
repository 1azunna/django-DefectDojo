"""
Customizable page layouts (P5 5.5 part 2): the JSON endpoints behind the "Page Layout" button. Thin views over
``dojo.pro.shell.page_layouts``; GET never writes, POST bodies are JSON (CSRF-protected by the middleware).
"""
import json

from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import Http404, JsonResponse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods, require_POST

from dojo.pro.shell import group_sharing, page_layouts
from dojo.pro.shell.constants import MAX_PAGE_LAYOUT_BODY

UPDATE_FIELDS = frozenset({"name", "shared", "widgets", "layout", "hidden", "visible", "groups", "owner_group"})
CONTENT_FIELDS = ("widgets", "layout", "hidden")


def _page_or_404(page):
    if page_layouts.page_spec(page) is None:
        raise Http404
    return page


def _body(request):
    """The JSON object posted, or a 400/413 response."""
    try:
        length = int(request.headers.get("content-length") or 0)
    except ValueError:
        length = 0
    if length > MAX_PAGE_LAYOUT_BODY or len(request.body) > MAX_PAGE_LAYOUT_BODY:
        return None, JsonResponse({"error": _("Request too large.")}, status=413)
    try:
        data = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return None, JsonResponse({"error": _("Send a JSON object.")}, status=400)
    if not isinstance(data, dict):
        return None, JsonResponse({"error": _("Send a JSON object.")}, status=400)
    return data, None


def _refused(error: page_layouts.PageLayoutError):
    return JsonResponse({"error": str(error)}, status=error.status)


def _default(user, page):
    layout, source = page_layouts.resolve_default(user, page)
    return {"id": layout.pk if layout else None, "source": source}


@login_required
@require_http_methods(["GET", "POST"])
def page_layout_list(request, page):
    """GET: ``{mine, shared, default, can_share, restricted}``. POST ``{name, start, shared}``: create a layout."""
    page = _page_or_404(page)
    user = request.user
    if request.method == "GET":
        data = page_layouts.listing(user, page)
        default = _default(user, page)
        return JsonResponse({key: [page_layouts.item(layout, user, default["id"]) for layout in layouts]
                             for key, layouts in data.items()}
                            | {"default": default, "can_share": page_layouts.can_share(user),
                               "restricted": page_layouts.defaults.is_restricted(user)})
    data, refused = _body(request)
    if refused is not None:
        return refused
    if set(data) - {"name", "start", "shared"}:
        return JsonResponse({"error": _("Unknown fields.")}, status=400)
    try:
        layout = page_layouts.create_layout(user, page, name=data.get("name"),
                                            start=data.get("start", page_layouts.START_DEFAULT),
                                            shared=data.get("shared", False))
    except page_layouts.PageLayoutError as e:
        return _refused(e)
    return JsonResponse(page_layouts.item(layout, user), status=201)


def _layout_or_404(request, page, layout_id, *, manage):
    """
    The layout, or 404. Someone else's personal layout answers like a missing one. ``manage``: superusers may
    change any layout, and the caller's own are found even while restricted, so the refusal says why. Otherwise
    (clone) only a layout the caller may use.
    """
    from dojo.pro.shell.models import PageLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    user = request.user
    if not manage:
        layout = page_layouts.usable_layout(user, page, layout_id)
    else:
        layouts = PageLayout.objects.filter(page_key=page, pk=layout_id)
        layout = (layouts if user.is_superuser else layouts.filter(
            Q(shared=True) | Q(owner=user) | group_sharing.group_q(PageLayout, user))).first()
    if layout is None:
        raise Http404
    return layout


@login_required
@require_POST
def page_layout_detail(request, page, layout_id):
    """POST ``{op: "delete"}`` deletes; any of ``{name, shared}`` or all of ``{widgets, layout, hidden}`` updates."""
    page = _page_or_404(page)
    layout = _layout_or_404(request, page, layout_id, manage=True)
    data, refused = _body(request)
    if refused is not None:
        return refused
    user = request.user
    try:
        if data.get("op") == "delete":
            if set(data) != {"op"}:
                return JsonResponse({"error": _("Unknown fields.")}, status=400)
            page_layouts.delete_layout(user, layout)
            return JsonResponse({"deleted": True})
        if not data or set(data) - UPDATE_FIELDS:
            return JsonResponse({"error": _("Unknown fields.")}, status=400)
        content = None
        if any(key in data for key in CONTENT_FIELDS):
            content = {key: data.get(key) for key in CONTENT_FIELDS if key in data}
        layout = page_layouts.update_layout(user, layout, name=data.get("name"), shared=data.get("shared"),
                                            content=content, visible=data.get("visible"), groups=data.get("groups"),
                                            owner_group=data.get("owner_group"))
    except page_layouts.PageLayoutError as e:
        return _refused(e)
    return JsonResponse(page_layouts.item(layout, user))


@login_required
@require_POST
def page_layout_clone(request, page, layout_id):
    """POST ``{name}``: a personal copy of a layout the caller may use."""
    page = _page_or_404(page)
    source = _layout_or_404(request, page, layout_id, manage=False)
    data, refused = _body(request)
    if refused is not None:
        return refused
    if set(data) - {"name"}:
        return JsonResponse({"error": _("Unknown fields.")}, status=400)
    try:
        layout = page_layouts.clone_layout(request.user, source, name=data.get("name"))
    except page_layouts.PageLayoutError as e:
        return _refused(e)
    return JsonResponse(page_layouts.item(layout, request.user), status=201)


@login_required
@require_POST
def page_layout_default(request, page):
    """POST ``{layout: id or null}``: choose or clear the caller's own default layout of ``page``."""
    page = _page_or_404(page)
    data, refused = _body(request)
    if refused is not None:
        return refused
    try:
        page_layouts.set_user_default(request.user, page, data.get("layout"))
    except page_layouts.PageLayoutError as e:
        return _refused(e)
    return JsonResponse({"default": _default(request.user, page)})


@login_required
@require_POST
def page_layout_instance_default(request, page):
    """Superusers: POST ``{layout: id or null}`` sets or clears the instance default (a shared layout)."""
    page = _page_or_404(page)
    data, refused = _body(request)
    if refused is not None:
        return refused
    try:
        page_layouts.set_instance_default(request.user, page, data.get("layout"))
    except page_layouts.PageLayoutError as e:
        return _refused(e)
    return JsonResponse({"instance_default": page_layouts.instance_default_id(page)})
