"""
Settings > Users & Permissions > Roles (R2): the list (``pro_roles``), its JSON (``pro_roles_data``) and the
permissions catalog (``pro_roles_catalog``). Any signed-in user may read; New, Edit, Clone and Delete show only to
superusers and built-in global Owners, and the modals write through ``/api/v2/roles/``, which checks again. Every
page is a 404 while RBAC mode is off.
"""
from django.core.paginator import Paginator
from django.http import Http404, JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET

from dojo.pro.rbac import catalog, mode, services
from dojo.utils import add_breadcrumb

PAGE_SIZES = (10, 25, 50, 100)


def _rbac_on(view):
    def wrapped(request, *args, **kwargs):
        if not mode.enabled():
            raise Http404
        return view(request, *args, **kwargs)
    wrapped.__name__ = view.__name__
    wrapped.__doc__ = view.__doc__
    return wrapped


def _page_size(request):
    try:
        size = int(request.GET.get("page_size", PAGE_SIZES[0]))
    except ValueError:
        return PAGE_SIZES[0]
    return size if size in PAGE_SIZES else PAGE_SIZES[0]


def _describe_all(roles):
    counts = services.global_user_counts([role.pk for role in roles])
    return [services.describe(role, counts) for role in roles]


@require_GET
@_rbac_on
def roles(request):
    query = request.GET.get("q", "").strip()[:200]
    page_size = _page_size(request)
    page = Paginator(services.roles_queryset(query), page_size).get_page(request.GET.get("page"))
    rows = _describe_all(list(page.object_list))
    can_manage = services.can_manage_roles(request.user)
    add_breadcrumb(title=_("Roles"), top_level=True, request=request)
    config = {
        "api": reverse("roles-list"),
        "catalog": reverse("pro_roles_catalog"),
        "can_manage": can_manage,
        "roles": rows,
        # Every role, for the Delete dialog's reassign choice: only those the user may hand out.
        "reassign_choices": ([{"id": role.pk, "name": role.name} for role in services.roles_queryset()
                              if services.may_grant(request.user, role)] if can_manage else []),
    }
    return render(request, "pro/rbac/roles.html", {
        "rows": rows,
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "query": query,
        "can_manage": can_manage,
        "roles_config": config,
    })


@require_GET
@_rbac_on
def roles_data(request):
    rows = _describe_all(list(services.roles_queryset(request.GET.get("q", "").strip()[:200])))
    return JsonResponse({"count": len(rows), "results": rows, "can_manage": services.can_manage_roles(request.user)})


@require_GET
@_rbac_on
def roles_catalog(request):
    return JsonResponse(catalog.catalog())
