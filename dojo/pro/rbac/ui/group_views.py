"""
The R3b pages: All Groups (``pro_groups``), a group's page (``pro_group``, tabs Overview / Members / Access), Group
History, a role's global holders (the Roles page's Users link), and the POST routes behind the group page, the asset
and organization access cards and the user page's Global Role card.

Every write is a POST that calls ``member_services`` (which holds every rule: Add_Owner, last Owner, escalation, the
404 for what the actor cannot see) and answers with a message and a redirect; a GET never writes. Reads come from
``pages``, which applies the hidden-data rule. Everything is a 404 while RBAC mode is off.
"""
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.http import require_GET, require_POST

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Dojo_User
from dojo.pro.rbac import identity_sync, member_services, pages, queries
from dojo.pro.rbac.models import Dojo_Group, Global_Role, Role
from dojo.pro.rbac.ui.views import PAGE_SIZES, _page_size, _rbac_on
from dojo.utils import add_breadcrumb

GROUP_TABS = (("overview", gettext_lazy("Overview")), ("members", gettext_lazy("Members")),
              ("access", gettext_lazy("Access")))


def _visible_group_or_404(actor, gid):
    group = member_services.visible_groups(actor).filter(pk=gid).first()
    if group is None:
        raise Http404
    return group


def _back(request, default):
    target = request.POST.get("next", "")
    if target and url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()},
                                                  require_https=request.is_secure()):
        return HttpResponseRedirect(target)
    return HttpResponseRedirect(default)


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _run(request, action, success):
    """Run a service call; its refusal becomes an error message (a 404 for something the actor cannot see)."""
    try:
        action()
    except member_services.MembershipNotFoundError:
        raise Http404 from None
    except member_services.MembershipError as error:
        messages.error(request, str(error), extra_tags="alert-danger")
        return False
    messages.success(request, success, extra_tags="alert-success")
    return True


def _role_or_none(value):
    role_id = _int(value)
    return Role.objects.filter(pk=role_id).first() if role_id is not None else None


# --- All Groups ---


@require_GET
@_rbac_on
def groups(request):
    query = request.GET.get("q", "").strip()[:200]
    page_size = _page_size(request)
    queryset = member_services.visible_groups(request.user).order_by("id")
    if query:
        queryset = queryset.filter(Q(name__icontains=query) | Q(description__icontains=query))
    page = Paginator(queryset, page_size).get_page(request.GET.get("page"))
    can_create = member_services.can_create_groups(request.user)
    add_breadcrumb(title=_("All User Groups"), top_level=True, request=request)
    return render(request, "pro/rbac/groups.html", {
        "rows": pages.group_rows(request.user, list(page.object_list)),
        "page": page,
        "total": page.paginator.count,
        "page_size": page_size,
        "page_sizes": PAGE_SIZES,
        "query": query,
        "can_create": can_create,
        "global_role_choices": member_services.grantable_global_roles(request.user) if can_create else [],
        "default_group": _default_group_context() if request.user.is_superuser else None,
    })


def _default_group_context():
    row = identity_sync.default_group_settings()
    return {
        "row": row,
        "groups": list(Dojo_Group.objects.order_by("name")),
        "roles": list(Role.objects.filter(is_owner=False).order_by("name")),
    }


@require_POST
@_rbac_on
def default_group(request):
    """Superusers: the default group of new users (``identity_sync.save_default_group``)."""
    if not request.user.is_superuser:
        raise PermissionDenied
    try:
        identity_sync.save_default_group(request.user, group_id=request.POST.get("group", ""),
                                         role_id=request.POST.get("role", ""),
                                         email_pattern=request.POST.get("email_pattern", ""))
    except identity_sync.IdentitySyncError as error:
        messages.error(request, _("The default group was not saved: %(error)s") % {"error": error},
                       extra_tags="alert-danger")
    else:
        messages.success(request, _("Default group of new users saved."), extra_tags="alert-success")
    return HttpResponseRedirect(f"{reverse('pro_groups')}#pro-default-group")


@require_POST
@_rbac_on
def group_create(request):
    created = {}

    def create():
        created["group"] = member_services.create_group(
            request.user, name=request.POST.get("name", ""), description=request.POST.get("description", ""),
            email=request.POST.get("email", ""), global_role=_role_or_none(request.POST.get("global_role")))

    if _run(request, create, _("Group created.")):
        return HttpResponseRedirect(reverse("pro_group", args=(created["group"].pk,)))
    return HttpResponseRedirect(reverse("pro_groups"))


# --- One group ---


@require_GET
@_rbac_on
def group(request, gid):
    group = _visible_group_or_404(request.user, gid)
    tab = request.GET.get("tab", "overview")
    if tab not in dict(GROUP_TABS):
        tab = "overview"
    add_breadcrumb(title=_("All User Groups"), top_level=True, url=reverse("pro_groups"), request=request)
    add_breadcrumb(title=_("View User Group"), top_level=False, request=request)
    context = pages.group_context(request.user, group)
    context.update({"tab": tab, "tabs": GROUP_TABS})
    return render(request, "pro/rbac/group.html", context)


@require_POST
@_rbac_on
def group_edit(request, gid):
    group = _visible_group_or_404(request.user, gid)
    _run(request, lambda: member_services.update_group(
        request.user, group, name=request.POST.get("name"), description=request.POST.get("description"),
        email=request.POST.get("email")), _("Group updated."))
    return _back(request, reverse("pro_group", args=(gid,)))


@require_POST
@_rbac_on
def group_delete(request, gid):
    group = _visible_group_or_404(request.user, gid)
    if _run(request, lambda: member_services.delete_group(request.user, group), _("Group deleted.")):
        return HttpResponseRedirect(reverse("pro_groups"))
    return _back(request, reverse("pro_group", args=(gid,)))


@require_POST
@_rbac_on
def group_permissions(request, gid):
    group = _visible_group_or_404(request.user, gid)
    submitted = {pk for pk in (_int(v) for v in request.POST.getlist("permission")) if pk is not None}
    _run(request, lambda: member_services.update_group(
        request.user, group,
        configuration_permissions=pages.wanted_configuration_permissions(request.user, group, submitted)),
        _("Configuration permissions updated."))
    return HttpResponseRedirect(reverse("pro_group", args=(gid,)) + "?tab=overview")


@require_GET
@_rbac_on
def group_history(request, gid):
    group = _visible_group_or_404(request.user, gid)
    add_breadcrumb(title=_("All User Groups"), top_level=True, url=reverse("pro_groups"), request=request)
    add_breadcrumb(title=_("Group History"), top_level=False, request=request)
    return render(request, "pro/rbac/group_history.html", {
        "group": group, "entries": pages.group_history(request.user, group)})


@require_POST
@_rbac_on
def group_global_role(request, gid):
    group = _visible_group_or_404(request.user, gid)
    _set_or_remove_global_role(request, group=group)
    return _back(request, reverse("pro_group", args=(gid,)))


@require_POST
@_rbac_on
def user_global_role(request, uid):
    user = get_object_or_404(Dojo_User, pk=uid)
    _set_or_remove_global_role(request, user=user)
    return _back(request, reverse("view_user", args=(uid,)))


def _set_or_remove_global_role(request, *, user=None, group=None):
    value = request.POST.get("role", "")
    if not value:
        row = Global_Role.objects.filter(user=user) if user is not None else Global_Role.objects.filter(group=group)
        row = row.first()
        if row is None:
            return
        _run(request, lambda: member_services.remove_global_role(request.user, row), _("Global role removed."))
        return
    role = _role_or_none(value)
    if role is None:
        messages.error(request, _("Choose a role."), extra_tags="alert-danger")
        return
    _run(request, lambda: member_services.set_global_role(request.user, role, user=user, group=group),
         _("Global role saved."))


# --- Memberships (group page, asset and organization cards) ---


def _model(slug):
    model = pages.KIND_SLUGS.get(slug)
    if model is None:
        raise Http404
    return model


@require_POST
@_rbac_on
def membership_add(request, kind):
    model = _model(kind)
    spec = member_services.KINDS[model]
    parent = member_services.parent_queryset(request.user, spec.parent_attr).filter(
        pk=_int(request.POST.get("parent"))).first()
    if parent is None:
        raise Http404
    principal_id = _int(request.POST.get("principal"))
    if spec.principal_attr == "group":
        principal = member_services.parent_queryset(request.user, "group").filter(pk=principal_id).first()
    else:
        # A user the actor cannot see looks like an unknown id (the hidden-data rule).
        principal = queries.get_authorized_users(Permissions.Product_View, user=request.user).filter(
            pk=principal_id).first()
    role = _role_or_none(request.POST.get("role"))
    if principal is None or role is None:
        messages.error(request, _("Choose a user or group and a role."), extra_tags="alert-danger")
    else:
        _run(request, lambda: member_services.add_membership(request.user, model, parent, principal, role),
             _("Access added."))
    return _back(request, reverse("home"))


def _visible_row_or_404(request, kind, rid):
    row = member_services.visible_memberships(request.user, _model(kind)).filter(pk=rid).first()
    if row is None:
        raise Http404
    return row


@require_POST
@_rbac_on
def membership_role(request, kind, rid):
    row = _visible_row_or_404(request, kind, rid)
    role = _role_or_none(request.POST.get("role"))
    if role is None:
        messages.error(request, _("Choose a role."), extra_tags="alert-danger")
    else:
        _run(request, lambda: member_services.change_membership_role(request.user, row, role), _("Role changed."))
    return _back(request, reverse("home"))


@require_POST
@_rbac_on
def membership_remove(request, kind, rid):
    row = _visible_row_or_404(request, kind, rid)
    _run(request, lambda: member_services.remove_membership(request.user, row), _("Access removed."))
    return _back(request, reverse("home"))


# --- Roles page: a role's global holders ---


@require_GET
@_rbac_on
def role_users(request, rid):
    role = get_object_or_404(Role, pk=rid)
    add_breadcrumb(title=_("Roles"), top_level=True, url=reverse("pro_roles"), request=request)
    add_breadcrumb(title=_("Global Role Holders"), top_level=False, request=request)
    return render(request, "pro/rbac/role_users.html", {"role": role, **pages.role_holders(request.user, role)})
