"""
Settings > Users & Permissions > Service Users (P4 4.1): the list, New Service User, the service user's page, Edit,
Regenerate Token, Revoke Token, Disable / Enable and Delete. Superusers only (service_users.can_manage); anyone else
gets 403. A token is shown once, on the page a create or a regenerate POST returns (never cached), and never again.
"""
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import F, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.cache import add_never_cache_headers
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.models import Product, Product_Type
from dojo.pro.identity import service_users
from dojo.pro.identity.constants import SERVICE_DEFAULT_EXPIRY_DAYS
from dojo.pro.identity.models import ServiceUser
from dojo.pro.identity.ui.forms import ServiceUserForm
from dojo.utils import add_breadcrumb

PAGE_SIZES = (10, 25, 50, 100)
LIST_ORDERING = {"name": "label", "expires": "expires_at", "last_used": "last_used_at"}
STATUS_TAGS = {service_users.ACTIVE: "ok", service_users.EXPIRING_SOON: "warn", service_users.EXPIRED: "danger",
               service_users.DISABLED: "neutral", service_users.NO_TOKEN: "neutral"}


def _manager_required(view):
    def wrapped(request, *args, **kwargs):
        if not service_users.can_manage(request.user):
            raise PermissionDenied
        return view(request, *args, **kwargs)
    wrapped.__name__ = view.__name__
    wrapped.__doc__ = view.__doc__
    return wrapped


def _crumbs(request, title=None):
    add_breadcrumb(title=_("Service Users"), top_level=True, request=request, url=reverse("pro_service_users"))
    if title:
        add_breadcrumb(title=title, top_level=False, request=request)


def _page_size(request):
    try:
        size = int(request.GET.get("page_size", 10))
    except ValueError:
        return 10
    return size if size in PAGE_SIZES else 10


def _status(service_user):
    status = service_users.status_of(service_user)
    return {"key": status, "label": service_users.STATUS_LABELS[status], "tag": STATUS_TAGS[status]}


def _row(service_user):
    return {"obj": service_user, "status": _status(service_user), "prefix": service_users.token_prefix(service_user)}


@require_GET
@_manager_required
def service_user_list(request):
    query = (request.GET.get("q") or "").strip()
    rows = ServiceUser.objects.select_related("user")
    if query:
        rows = rows.filter(Q(label__icontains=query) | Q(user__username__icontains=query)
                           | Q(description__icontains=query))
    order = request.GET.get("o") or "name"
    key = LIST_ORDERING.get(order.lstrip("-"), "label")
    column = F(key).desc(nulls_last=True) if order.startswith("-") else F(key).asc(nulls_last=True)
    rows = rows.order_by(column, "label", "id")
    page_size = _page_size(request)
    page = Paginator(rows, page_size).get_page(request.GET.get("page"))
    _crumbs(request)
    return render(request, "pro/identity/service_users.html", {
        "page": page, "rows": [_row(su) for su in page], "query": query, "order": order, "page_size": page_size,
        "page_sizes": PAGE_SIZES, "total": page.paginator.count,
        "columns": [("name", _("Name"), True), ("token", _("Token"), False), ("expires", _("Expires"), True),
                    ("last_used", _("Last Used"), True), ("status", _("Status"), False)],
    })


def _token_page(request, service_user, token, *, created):
    _crumbs(request, service_user.label)
    response = render(request, "pro/identity/service_user_token.html", {
        "service_user": service_user, "token": token, "created": created})
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
@_manager_required
def service_user_add(request):
    form = ServiceUserForm(request.POST or None, initial={"expires_in_days": SERVICE_DEFAULT_EXPIRY_DAYS})
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        try:
            service_user, token = service_users.create(
                label=data["label"], username=data["username"], description=data["description"],
                expires_in_days=data["expires_in_days"], acting_user=request.user)
        except service_users.ServiceUserError as error:
            form.add_error("username", str(error))
        else:
            return _token_page(request, service_user, token, created=True)
    _crumbs(request, _("New Service User"))
    return render(request, "pro/identity/service_user_form.html", {"form": form, "service_user": None})


def _service_user(service_user_id):
    return get_object_or_404(ServiceUser.objects.select_related("user", "created_by", "token_issued_by"),
                             pk=service_user_id)


@require_GET
@_manager_required
def service_user_view(request, service_user_id):
    service_user = _service_user(service_user_id)
    user = service_user.user
    _crumbs(request, service_user.label)
    return render(request, "pro/identity/service_user.html", {
        "service_user": service_user, "status": _status(service_user),
        "prefix": service_users.token_prefix(service_user),
        # The viewer is a superuser: every Organization and Asset is theirs to see
        "organizations": Product_Type.objects.filter(service_users.member_of(Product_Type, user)).order_by("name")
        .only("id", "name"),
        "assets": Product.objects.filter(service_users.member_of(Product, user)).select_related("prod_type")
        .order_by("name").only("id", "name", "prod_type__name"),
    })


@require_http_methods(["GET", "POST"])
@_manager_required
def service_user_edit(request, service_user_id):
    service_user = _service_user(service_user_id)
    form = ServiceUserForm(request.POST or None, editing=True, initial={
        "label": service_user.label, "description": service_user.description,
        "expires_in_days": service_user.expires_in_days})
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        service_users.update(service_user, acting_user=request.user, label=data["label"],
                             description=data["description"], expires_in_days=data["expires_in_days"])
        messages.success(request, _("Service user saved."))
        return redirect("pro_service_user", service_user.pk)
    _crumbs(request, service_user.label)
    return render(request, "pro/identity/service_user_form.html", {"form": form, "service_user": service_user})


@require_POST
@_manager_required
def service_user_regenerate(request, service_user_id):
    service_user = _service_user(service_user_id)
    return _token_page(request, service_user, service_users.regenerate(service_user, acting_user=request.user),
                       created=False)


@require_POST
@_manager_required
def service_user_revoke(request, service_user_id):
    service_user = _service_user(service_user_id)
    service_users.revoke(service_user, acting_user=request.user)
    messages.success(request, _("The token of %(name)s was revoked. It no longer works.") % {
        "name": service_user.label})
    return redirect("pro_service_user", service_user.pk)


@require_POST
@_manager_required
def service_user_status(request, service_user_id):
    service_user = _service_user(service_user_id)
    active = request.POST.get("active") == "1"
    service_users.set_active(service_user, active=active, acting_user=request.user)
    text = (_("%(name)s is enabled. Its token works again.") if active
            else _("%(name)s is disabled. Its token is refused until it is enabled."))
    messages.success(request, text % {"name": service_user.label})
    return redirect("pro_service_user", service_user.pk)


@require_POST
@_manager_required
def service_user_delete(request, service_user_id):
    service_user = _service_user(service_user_id)
    name = service_user.label
    try:
        service_users.delete(service_user, acting_user=request.user)
    except service_users.ServiceUserError as error:
        messages.error(request, str(error))
        return redirect("pro_service_user", service_user.pk)
    messages.success(request, _("Service user %(name)s was deleted.") % {"name": name})
    return redirect("pro_service_users")
