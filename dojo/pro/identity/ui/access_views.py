"""
Access Administration, read-only (P4 4.4; owner answer Q7): a user's Access page (Pro's user Access tab) and the
Permission Audit with its CSV export, computed from OSS authorization by dojo.pro.identity.access. Every view is a
GET that writes nothing; each read runs under the hierarchy statement timeout. Who may look is access.can_view /
access.can_audit; anyone else gets 404.

RBAC mode (R5a) adds the Role column, Via Group, Global Roles, the Groups table and the audit's Global Roles and Groups
columns, and the audit's Add To / Remove From (``permission_audit_bulk``, a POST): each selected user and target is
its own ``member_services`` call with every rule it checks (the last Owner stays), and each refusal is reported.
"""
from django.contrib import messages
from django.core.paginator import Paginator
from django.http import Http404, HttpResponseRedirect, StreamingHttpResponse
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils import timezone
from django.utils.cache import add_never_cache_headers
from django.utils.http import urlencode
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.http import require_GET, require_POST

from dojo.models import Dojo_User
from dojo.pro.hierarchy.plans import stream_csv
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout
from dojo.pro.identity import access
from dojo.pro.rbac import member_services, view_as
from dojo.pro.rbac import mode as rbac_mode
from dojo.pro.rbac.models import Role
from dojo.utils import add_breadcrumb

PAGE_SIZES = (10, 25, 50, 100)
EXPORT_CHUNK = 500
TIMEOUT_MESSAGE = gettext_lazy("The read took too long and was stopped. Narrow the search, or try again.")
FLAG_LABELS = {access.ELEVATED: (gettext_lazy("Elevated"), "danger"),
               access.NO_ACCESS: (gettext_lazy("No Access"), "neutral"),
               access.INACTIVE: (gettext_lazy("Inactive"), "warn")}
EXPORT_COLUMNS = ("id", "username", "first_name", "last_name", "email", "is_active", "is_superuser", "is_staff",
                  "service_user", "flags", "configuration_permissions", "organizations", "assets", "last_login")
# RBAC mode only: OSS authorization has no global roles or groups, so its export keeps the columns above
RBAC_EXPORT_COLUMNS = (*EXPORT_COLUMNS[:-1], "global_roles", "groups", EXPORT_COLUMNS[-1])
BULK_TARGETS = {"group": ("group", gettext_lazy("Group")), "organization": ("product_type", gettext_lazy("Organization")),
                "asset": ("product", gettext_lazy("Asset"))}
MAX_BULK_CHOICES = 500


def _flags(keys):
    return [{"key": key, "label": FLAG_LABELS[key][0], "tag": FLAG_LABELS[key][1]} for key in keys]


def _page_links(request, table, prefix):
    """Previous/next links for one table's page, keeping every other parameter of the page."""
    def link(number):
        params = request.GET.copy()
        params[f"{prefix}_page"] = number
        return "?" + params.urlencode()
    return {"previous": link(table.page - 1) if table.page > 1 else None,
            "next": link(table.page + 1) if table.page < table.num_pages else None}


def _via_links(request, table, prefix, current):
    """The Via filter, shown only when the viewer can see more than one source (as on Pro)."""
    if len(table.vias) < 2:
        return []
    labels = {"": _("All"), access.VIA_DIRECT: _("Direct"), access.VIA_GROUP: _("Group"),
              access.VIA_ORGANIZATION: _("Organization")}
    links = []
    for key in ("", *table.vias):
        params = request.GET.copy()
        params.pop(f"{prefix}_page", None)
        if key:
            params[f"{prefix}_via"] = key
        else:
            params.pop(f"{prefix}_via", None)
        links.append({"key": key, "label": labels[key], "url": "?" + params.urlencode(), "active": key == current})
    return links


def _render_access(request, target, *, own):
    organization_query = (request.GET.get("organizations_q") or "").strip()
    asset_query = (request.GET.get("assets_q") or "").strip()
    asset_via = request.GET.get("assets_via") or ""
    if asset_via not in access.ASSET_VIAS:
        asset_via = ""
    organization_via = request.GET.get("organizations_via") or ""
    if organization_via not in access.ORGANIZATION_VIAS:
        organization_via = ""
    group_query = (request.GET.get("groups_q") or "").strip()
    limited = access.is_limited(request.user, target)
    rbac = rbac_mode.enabled()
    context = {"target": target, "own": own, "organizations_q": organization_query, "assets_q": asset_query,
               "assets_via": asset_via, "groups_q": group_query, "audit": access.can_audit(request.user),
               "limited": limited, "rbac": rbac, "view_as": not own and view_as.can_start(request, target)}
    status = 200
    try:
        with statement_timeout():
            summary = access.summary(target, limited=limited, viewer=request.user)
            organizations = access.organization_table(target, request.user, query=organization_query,
                                                      via=organization_via,
                                                      page=request.GET.get("organizations_page"))
            assets = access.asset_table(target, request.user, query=asset_query, via=asset_via,
                                        page=request.GET.get("assets_page"))
            groups = access.group_table(target, request.user, query=group_query,
                                        page=request.GET.get("groups_page")) if rbac else None
    except ReadTimeoutError:
        context["timeout"] = TIMEOUT_MESSAGE
        status = 503
    else:
        context.update({
            "summary": summary, "flags": _flags(summary.flags), "organizations": organizations, "assets": assets,
            "organizations_pages": _page_links(request, organizations, "organizations"),
            "assets_pages": _page_links(request, assets, "assets"),
            "assets_vias": _via_links(request, assets, "assets", asset_via),
            "organizations_vias": _via_links(request, organizations, "organizations", organization_via),
            "groups": groups, "groups_pages": _page_links(request, groups, "groups") if groups else None,
        })
    if own:
        add_breadcrumb(title=_("My Access"), top_level=True, request=request)
    else:
        if context["audit"]:
            add_breadcrumb(title=_("Permission Audit"), top_level=True, request=request,
                           url=reverse("pro_permission_audit"))
        add_breadcrumb(title=target.username, top_level=not context["audit"], request=request)
    response = render(request, "pro/identity/user_access.html", context, status=status)
    if status == 503:
        response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
    add_never_cache_headers(response)
    return response


@require_GET
def user_access(request, uid):
    if not access.can_view(request.user, uid):
        raise Http404
    target = get_object_or_404(Dojo_User, pk=uid)
    return _render_access(request, target, own=target.pk == request.user.pk)


@require_GET
def my_access(request):
    if not request.user.is_authenticated:
        raise Http404
    return _render_access(request, request.user, own=True)


def _audit_params(request):
    status = request.GET.get("status") or "active"
    if status not in access.AUDIT_STATUSES:
        status = "active"
    return status, (request.GET.get("q") or "").strip()


def _page_size(request):
    try:
        size = int(request.GET.get("page_size", 25))
    except ValueError:
        return 25
    return size if size in PAGE_SIZES else 25


def _audit_row(user, now):
    everything = access.audit_everything(user)
    return {"user": user, "everything": everything, "flags": _flags(access.audit_flags(user, now)),
            "configuration": None if user.is_superuser or user.is_staff else user.audit_configuration,
            "global_roles": _distinct(user.audit_global_roles) if hasattr(user, "audit_global_roles") else None,
            "groups": _names(getattr(user, "audit_groups", None)) if hasattr(user, "audit_groups") else None}


def _names(names):
    return list(names or ())


def _distinct(names):
    return sorted(set(names or ()))


def _bulk_context(actor):
    """The Add To / Remove From dialogs (RBAC mode): the targets ``actor`` may name, and every role."""
    targets = {}
    for key, (parent_attr, label) in BULK_TARGETS.items():
        choices = member_services.parent_queryset(actor, parent_attr).order_by("name").values("id", "name")
        targets[key] = {"label": label, "choices": list(choices[:MAX_BULK_CHOICES])}
    return {"targets": targets, "roles": list(Role.objects.order_by("name").values("id", "name"))}


@require_GET
def permission_audit(request):
    if not access.can_audit(request.user):
        raise Http404
    status, query = _audit_params(request)
    order = request.GET.get("o") or "username"
    if order.lstrip("-") not in access.AUDIT_ORDERING:
        order = "username"
    page_size = _page_size(request)
    context = {"status": status, "query": query, "order": order, "page_size": page_size, "page_sizes": PAGE_SIZES,
               "statuses": [("active", _("Active Users")), ("disabled", _("Disabled Users")), ("all", _("All Users"))],
               "columns": [("username", _("Username"), True), ("flags", _("Flags"), False),
                           ("global_roles", _("Global Roles"), False),
                           ("configuration", _("Configuration Permissions"), True),
                           ("organizations", _("Organizations"), True), ("assets", _("Assets"), True),
                           ("groups", _("Groups"), False), ("last_login", _("Last Login"), True)],
               "export_url": reverse("pro_permission_audit_export") + "?" + urlencode({"status": status, "q": query}),
               "rbac": rbac_mode.enabled()}
    if context["rbac"]:
        context["bulk"] = _bulk_context(request.user)
        context["bulk_actions"] = [("add", _("Add To"), "fa-user-plus"), ("remove", _("Remove From"), "fa-user-minus")]
    response_status = 200
    try:
        with statement_timeout():
            users = access.audit_order(access.audit_users(request.user, status=status, query=query), order)
            page = Paginator(users, page_size).get_page(request.GET.get("page"))
            now = timezone.now()
            context.update({"page": page, "rows": [_audit_row(user, now) for user in page],
                            "total": page.paginator.count})
    except ReadTimeoutError:
        context["timeout"] = TIMEOUT_MESSAGE
        response_status = 503
    add_breadcrumb(title=_("Permission Audit"), top_level=True, request=request)
    response = render(request, "pro/identity/permission_audit.html", context, status=response_status)
    if response_status == 503:
        response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
    add_never_cache_headers(response)
    return response


def _export_value(user, column, everything):
    if column == "flags":
        return [str(FLAG_LABELS[flag][0]) for flag in access.audit_flags(user)]
    if column == "service_user":
        return user.audit_service_user
    if column == "configuration_permissions":
        return "All" if user.is_superuser or user.is_staff else user.audit_configuration
    if column in {"organizations", "assets"}:
        return "All" if everything else getattr(user, f"audit_{column}")
    if column == "last_login":
        return user.last_login.isoformat() if user.last_login else ""
    if column == "global_roles":
        return "; ".join(_distinct(user.audit_global_roles))
    if column == "groups":
        return "; ".join(_names(user.audit_groups))
    return getattr(user, column)


def _export_rows(viewer, status, query):
    """
    The audit's users with the page's filters, in id order, EXPORT_CHUNK at a time: each chunk is one keyset read
    under its own statement timeout, so no statement runs unbounded and nothing holds every user. A chunk that runs
    past the timeout ends the file with a ``# `` line saying it is incomplete.
    """
    last = 0
    while True:
        try:
            with statement_timeout():
                chunk = list(access.audit_users(viewer, status=status, query=query)
                             .filter(id__gt=last).order_by("id")[:EXPORT_CHUNK])
        except ReadTimeoutError:
            yield {"truncated": _("The read took too long and was stopped, so the file is incomplete.")}
            return
        if not chunk:
            return
        columns = _export_columns()
        for user in chunk:
            everything = access.audit_everything(user)
            yield {column: _export_value(user, column, everything) for column in columns}
        last = chunk[-1].id


@require_GET
def permission_audit_export(request):
    if not access.can_audit(request.user):
        raise Http404
    status, query = _audit_params(request)
    response = StreamingHttpResponse(stream_csv(_export_columns(), _export_rows(request.user, status, query)),
                                     content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = 'attachment; filename="permission-audit.csv"'
    add_never_cache_headers(response)
    return response


def _export_columns():
    return RBAC_EXPORT_COLUMNS if rbac_mode.enabled() else EXPORT_COLUMNS


def _ids(request, name):
    return [int(value) for value in request.POST.getlist(name) if value.isdigit()]


@require_POST
def permission_audit_bulk(request):
    """
    Add To / Remove From (RBAC mode; auditors): the selected users joined to, or removed from, the chosen groups,
    organizations or assets. Targets the actor cannot see are dropped as unknown; every pair is checked by
    ``member_services``, and each refusal is named in the message.
    """
    if not rbac_mode.enabled() or not access.can_audit(request.user):
        raise Http404
    back = request.POST.get("next") or reverse("pro_permission_audit")
    if not back.startswith("/") or back.startswith("//"):
        back = reverse("pro_permission_audit")
    action, kind = request.POST.get("action"), request.POST.get("kind")
    if action not in {"add", "remove"} or kind not in BULK_TARGETS:
        raise Http404
    parent_attr = BULK_TARGETS[kind][0]
    users = list(Dojo_User.objects.filter(id__in=_ids(request, "ids")).order_by("username"))
    parents = list(member_services.parent_queryset(request.user, parent_attr).filter(
        id__in=_ids(request, "targets")).order_by("name"))
    try:
        if action == "add":
            role = Role.objects.filter(pk=(_ids(request, "role") or [0])[0]).first()
            if role is None:
                raise member_services.MembershipError(_("Choose a role."))
            done, refused = member_services.bulk_add(request.user, kind, users, parents, role)
        else:
            done, refused = member_services.bulk_remove(request.user, kind, users, parents)
    except member_services.MembershipError as error:
        messages.error(request, str(error), extra_tags="alert-danger")
        return HttpResponseRedirect(back)
    if done:
        messages.success(request, (_("%(n)d memberships added.") if action == "add" else
                                   _("%(n)d memberships removed.")) % {"n": done}, extra_tags="alert-success")
    for user, parent, reason in refused:
        messages.error(request, _("%(user)s, %(target)s: %(reason)s") % {"user": user.username, "target": parent.name,
                                                                         "reason": reason}, extra_tags="alert-danger")
    return HttpResponseRedirect(back)
