"""
The Asset Hierarchy page (Pro's table-first page) and its session-authenticated JSON endpoints.

Views are thin: they parse and bound the request, then call ``queries`` (reads, scoped to what the user may view)
or ``services`` (changes, which check Product_Edit on every asset involved). GET handlers never write; changes are
POST-only and CSRF-protected.
"""
import json
from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.http import JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_POST

from dojo.pro.explorer.constants import PAGE_SIZES
from dojo.pro.explorer.filtering import filter_widget_context, parse_columns, query_without
from dojo.pro.hierarchy import queries, services, table
from dojo.pro.insights.constants import PAGES as INSIGHTS_PAGES
from dojo.utils import add_breadcrumb

MAX_SELECTED = 50
DOCUMENTATION_URL = "https://docs.defectdojo.com/asset_modelling/pro_hierarchy/asset_hierarchy/"


def _int(value, default, low=None, high=None):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    if (low is not None and value < low) or (high is not None and value > high):
        return default
    return value


def _ids(request, name):
    """Ids from ``?name=1,2`` or ``?name=1&name=2``; junk is dropped, at most MAX_SELECTED."""
    ids = []
    for raw in request.GET.getlist(name):
        for part in raw.split(","):
            value = _int(part.strip(), None, low=1)
            if value is not None and value not in ids:
                ids.append(value)
    return ids[:MAX_SELECTED]


def _i18n():
    """Strings the page script shows (it builds the canvas and panels with textContent)."""
    return {
        "selectNode": _("Select an asset on the canvas to act on it."),
        "nothing": _("Nothing to map yet."),
        "child": _("Child"), "children": _("Children"),
        "childCount": _("%(n)s child"), "childrenCount": _("%(n)s children"),
        "direct": _("direct"), "indirect": _("indirect"),
        "directHelp": _("Vulnerabilities found on this asset itself."),
        "indirectHelp": _("Vulnerabilities found on the assets nested under this one."),
        "loadParents": _("Load Parents"), "loadParentsHelp": _("Load the parents above this one."),
        "load": _("Load"), "loadHelp": _("Load more children of this node."),
        "organization": _("Organization"), "inHierarchy": _("In Hierarchy"), "topLevel": _("Top level"),
        "nested": _("Nested under a parent"), "metrics": _("Metrics"),
        "includeChildren": _("Include Child Assets"),
        "includeChildrenHelp": _("Include findings from the assets nested under this one in the Insights pages."),
        "selected": _("%(n)s Selected"), "hideList": _("Hide Asset List"), "chooseAssets": _("Choose Assets"),
        "selectAsset": _("Select Asset"), "submit": _("Submit"), "existing": _("Existing"),
        "createNew": _("Create New"), "noOptions": _("No assets to choose from."),
        "parentAsset": _("Parent Asset"), "parentHelp": _("The asset to be set as the new parent of the selected asset."),
        "childAsset": _("Child Asset"), "childHelp": _("The asset to be set as a new child of the selected asset."),
        "createChildHelp": _("Create a new asset in this organization, nested under the selected asset."),
        "createChild": _("New Asset"),
        "orphanChildren": _("Orphan Children"),
        "orphanHelp": _("Specifies if child assets should become orphans, or be moved to become children of the "
                        "parent asset."),
        "openAsset": _("Open Asset"), "editAsset": _("Edit Asset"), "addChild": _("Add Child"),
        "changeParent": _("Change Parent"), "removeFromHierarchy": _("Remove From Hierarchy"),
        "createFailed": _("Relationship Creation Failed"), "updateFailed": _("Relationship Update Failed"),
        "removeFailed": _("Remove Relationship Failed"), "loadFailed": _("The hierarchy could not be loaded."),
        "noParent": _("This asset has no parent to detach from."),
        "noEdit": _("No permission to edit this asset."), "selectFirst": _("Select an asset on the canvas first."),
        "updated": _("The hierarchy was updated."), "close": _("Close"), "back": _("Back"),
        "zoomIn": _("Zoom In"), "zoomOut": _("Zoom Out"), "fit": _("Fit View"),
    }


TIMEOUT_DETAIL = _("The hierarchy read took too long and was stopped. Ask for fewer levels or nodes, or narrow it "
                   "to fewer assets.")


def bounded_json(view):
    """A JSON read under ``queries.statement_timeout``: 503 {detail, code: timeout} when it runs out."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        try:
            with queries.statement_timeout():
                return view(request, *args, **kwargs)
        except queries.ReadTimeoutError:
            response = JsonResponse({"detail": str(TIMEOUT_DETAIL), "code": "timeout"}, status=503)
            response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
            return response
    return wrapper


def bounded_page(view):
    """The page under ``queries.statement_timeout``: rendered whole inside it, or a 503 page saying it ran out."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        try:
            with queries.statement_timeout():
                return view(request, *args, **kwargs)
        except queries.ReadTimeoutError:
            add_breadcrumb(title=_("Asset Hierarchy"), top_level=True, request=request)
            response = render(request, "pro/hierarchy/timeout.html", {"detail": TIMEOUT_DETAIL,
                                                                      "documentation_url": DOCUMENTATION_URL},
                              status=503)
            response._has_been_logged = True
            return response
    return wrapper


@login_required
@require_GET
@bounded_page
def asset_hierarchy(request):
    columns = table.columns(table.organization_options(request.user))
    conditions = parse_columns(columns, request.GET)
    search = (request.GET.get("search") or "").strip()[:200]
    page_size = _int(request.GET.get("page_size"), PAGE_SIZES[0])
    page_size = page_size if page_size in PAGE_SIZES else PAGE_SIZES[0]
    products, order = table.rows(request.user, search=search, conditions=conditions, order=request.GET.get("o"))
    _sort_links(columns, order)
    page = Paginator(products, page_size).get_page(request.GET.get("page"))
    hierarchy = queries.list_columns(request.user, [p.id for p in page.object_list])
    selected = sorted(queries.viewable_products(request.user).filter(id__in=_ids(request, "assets"))
                      .values_list("id", flat=True))

    add_breadcrumb(title=_("Asset Hierarchy"), top_level=True, request=request)
    return render(request, "pro/hierarchy/hierarchy.html", {
        "columns": columns,
        "rows": [{"product": p, "hierarchy": hierarchy.get(p.id, {})} for p in page.object_list],
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "search": search,
        "search_hidden": query_without(request.GET, "search"),
        "filtered": bool(search or conditions),
        "selected": selected,
        "documentation_url": DOCUMENTATION_URL,
        "hier_config": {
            "selected": selected,
            "urls": {
                "tree": reverse("pro_asset_hierarchy_tree"),
                "children": reverse("pro_asset_hierarchy_children"),
                "parents": reverse("pro_asset_hierarchy_parents"),
                "options": reverse("pro_asset_hierarchy_options"),
                "change": reverse("pro_asset_hierarchy_change"),
                "editAsset": reverse("edit_product", args=[0]),
                "newAsset": reverse("add_product_to_product_type", args=[0]),
            },
            "insights": [{"label": str(label), "url": reverse(url_name), "icon": icon}
                         for (url_name, label), icon in zip(INSIGHTS_PAGES.values(), INSIGHT_ICONS, strict=True)],
            "i18n": _i18n(),
        },
        **filter_widget_context(),
    })


INSIGHT_ICONS = ("fa-solid fa-envelope-open-text", "fa-solid fa-chart-pie", "fa-solid fa-store",
                 "fa-solid fa-circle-down", "fa-solid fa-toolbox")


def _sort_links(columns, order):
    current = (order or table.DEFAULT_ORDER).lstrip("-")
    descending = (order or table.DEFAULT_ORDER).startswith("-")
    for column in columns:
        if not column.sort:
            continue
        if column.sort == current:
            column.state["sorted"] = "desc" if descending else "asc"
            column.state["next_order"] = column.sort if descending else f"-{column.sort}"
        else:
            column.state["sorted"] = None
            column.state["next_order"] = column.sort if column.sort in table.NAME_FIRST else f"-{column.sort}"


def _not_found():
    return JsonResponse({"detail": _("Not found."), "code": "not_found"}, status=404)


@login_required
@require_GET
@bounded_json
def tree(request):
    roots = _ids(request, "roots")
    if not roots:
        return JsonResponse({"trees": [], "relationships": queries.relationships()})
    return JsonResponse(queries.load_tree(
        request.user, roots,
        depth=_int(request.GET.get("depth"), 3, 1, queries.MAX_DEPTH),
        per_level=_int(request.GET.get("per_level"), 5, 1, queries.MAX_PER_LEVEL)))


@login_required
@require_GET
@bounded_json
def children(request):
    result = queries.expand_down(
        request.user, _int(request.GET.get("node"), 0),
        depth=_int(request.GET.get("depth"), 1, 1, 5),
        limit=_int(request.GET.get("limit"), 10, 1, queries.MAX_PER_LEVEL),
        offset=_int(request.GET.get("offset"), 0, 0))
    return _not_found() if result is None else JsonResponse(result)


@login_required
@require_GET
@bounded_json
def parents(request):
    result = queries.expand_up(
        request.user, _int(request.GET.get("node"), 0),
        depth_up=_int(request.GET.get("depth_up"), 2, 1, queries.MAX_DEPTH),
        per_level=_int(request.GET.get("per_level"), 5, 1, queries.MAX_PER_LEVEL))
    return _not_found() if result is None else JsonResponse(result)


@login_required
@require_GET
@bounded_json
def options(request):
    mode = request.GET.get("mode")
    if mode not in {"parent", "child"}:
        return JsonResponse({"detail": _("Unknown picker."), "code": "invalid"}, status=400)
    # node: the asset the picker is for (none on the New Asset form); organization: the form's chosen one.
    options = queries.link_options(request.user, _int(request.GET.get("node"), None, low=1), mode,
                                   search=(request.GET.get("q") or "").strip()[:200],
                                   organization_id=_int(request.GET.get("organization"), None, low=1))
    return _not_found() if options is None else JsonResponse(options)


def _body(request):
    if request.content_type == "application/json":
        try:
            data = json.loads(request.body or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None
    return request.POST.dict()


def _flag(value):
    return value is True or str(value).lower() in {"true", "1", "on"}


@login_required
@require_POST
def change(request):
    """``op``: ``set_parent`` {asset, parent|null}, ``add_child`` {asset, child}, ``remove`` {asset, orphan_children}."""
    data = _body(request)
    if data is None:
        return JsonResponse({"detail": _("Send a JSON object."), "code": "invalid"}, status=400)
    op = data.get("op")
    if op not in {"set_parent", "add_child", "remove"}:
        return JsonResponse({"detail": _("Unknown operation."), "code": "invalid"}, status=400)
    names = {"set_parent": ("asset", "parent"), "add_child": ("asset", "child"), "remove": ("asset",)}[op]
    wanted = {name: _int(data.get(name), None, low=1) for name in names}
    if op == "set_parent" and data.get("parent") in {None, ""}:
        wanted.pop("parent")
    if any(value is None for value in wanted.values()):
        return JsonResponse({"detail": _("Select an asset."), "code": "invalid"}, status=400)
    found = {p.id: p for p in queries.viewable_products(request.user).filter(id__in=list(wanted.values()))}
    if any(value not in found for value in wanted.values()):
        return _not_found()
    products = {name: found[value] for name, value in wanted.items()}
    try:
        if op == "set_parent":
            services.set_parent(products["asset"], products.get("parent"), user=request.user)
        elif op == "add_child":
            services.add_child(products["asset"], products["child"], user=request.user)
        else:
            services.remove_parent(products["asset"], orphan_children=_flag(data.get("orphan_children")),
                                   user=request.user)
    except services.HierarchyError as error:
        return JsonResponse({"detail": str(error.detail), "code": error.code}, status=error.status)
    return JsonResponse({"ok": True})
