"""
Saved table views (P5 5.5): the JSON endpoints behind the "Default" picker. Thin views over
``dojo.pro.shell.table_views``; GET never writes, POST bodies are JSON (CSRF-protected by the middleware).
"""
import json

from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import Http404, JsonResponse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods, require_POST

from dojo.pro.shell import group_sharing, table_views
from dojo.pro.shell.constants import MAX_TABLE_VIEW_BODY


def _table_or_404(table):
    if table_views.table_spec(table) is None:
        raise Http404
    return table


def _body(request):
    """The JSON object posted, or a 400/413 response."""
    try:
        length = int(request.headers.get("content-length") or 0)
    except ValueError:
        length = 0
    if length > MAX_TABLE_VIEW_BODY or len(request.body) > MAX_TABLE_VIEW_BODY:
        return None, JsonResponse({"error": _("Request too large.")}, status=413)
    try:
        data = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return None, JsonResponse({"error": _("Send a JSON object.")}, status=400)
    if not isinstance(data, dict):
        return None, JsonResponse({"error": _("Send a JSON object.")}, status=400)
    return data, None


def _refused(error: table_views.TableViewError):
    return JsonResponse({"error": str(error)}, status=error.status)


def _item(user, view):
    return table_views.state_for([view], user, view.table)[0]


@login_required
@require_http_methods(["GET", "POST"])
def table_view_list(request, table):
    """GET: ``{mine, shared, default, can_share, restricted}``. POST ``{name, shared, state}``: create a view."""
    table = _table_or_404(table)
    user = request.user
    if request.method == "GET":
        data = table_views.listing(user, table)
        view, source = table_views.resolve_default(user, table)
        return JsonResponse({**data, "default": {"id": view.pk if view else None, "source": source},
                             "can_share": table_views.can_share(user),
                             "restricted": table_views.defaults.is_restricted(user)})
    data, refused = _body(request)
    if refused is not None:
        return refused
    try:
        view = table_views.create_view(user, table, name=data.get("name"), shared=data.get("shared", False),
                                       state=data.get("state"), visible=data.get("visible"),
                                       groups=data.get("groups"))
    except table_views.TableViewError as e:
        return _refused(e)
    return JsonResponse(_item(user, view), status=201)


@login_required
@require_POST
def table_view_detail(request, table, view_id):
    """POST ``{op: "delete"}`` deletes; any of ``{name, shared, state}`` updates. Owner or superuser only."""
    from dojo.pro.shell.models import TableView  # noqa: PLC0415 -- lazy import, avoids circular dependency
    table = _table_or_404(table)
    user = request.user
    views = TableView.objects.filter(table=table, pk=view_id)
    # Someone else's personal view answers like a missing one; superusers may change any view. The caller's own
    # views are found even while restricted, so the refusal says why.
    view = (views if user.is_superuser else views.filter(
        Q(shared=True) | Q(owner=user) | group_sharing.group_q(TableView, user))).first()
    if view is None:
        raise Http404
    data, refused = _body(request)
    if refused is not None:
        return refused
    try:
        if data.get("op") == "delete":
            table_views.delete_view(user, view)
            return JsonResponse({"deleted": True})
        unknown = set(data) - {"name", "shared", "state", "visible", "groups", "owner_group"}
        if unknown:
            return JsonResponse({"error": _("Unknown fields.")}, status=400)
        view = table_views.update_view(user, view, name=data.get("name"), shared=data.get("shared"),
                                       state=data.get("state"), visible=data.get("visible"),
                                       groups=data.get("groups"), owner_group=data.get("owner_group"))
    except table_views.TableViewError as e:
        return _refused(e)
    return JsonResponse(_item(user, view))


@login_required
@require_POST
def table_view_default(request, table):
    """POST ``{view: id or null}``: choose or clear the caller's own default view of ``table``."""
    table = _table_or_404(table)
    data, refused = _body(request)
    if refused is not None:
        return refused
    try:
        table_views.set_user_default(request.user, table, data.get("view"))
    except table_views.TableViewError as e:
        return _refused(e)
    view, source = table_views.resolve_default(request.user, table)
    return JsonResponse({"default": {"id": view.pk if view else None, "source": source}})
