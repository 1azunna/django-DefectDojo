"""
Settings > UI Defaults > Defaults (P5 5.1) and the ``/landing`` redirect (P5 5.2). Thin views over
``dojo.pro.shell.defaults``.

Superusers see the Instance Defaults and Default Profiles tabs; every signed-in user has the My Defaults tab (their
own landing page and what applies to them). The other tabs are 403 for everyone else.
"""
import functools
import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Prefetch
from django.http import Http404, HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.pro.shell import defaults, navigation, page_layouts, services, table_views
from dojo.pro.shell.constants import (
    CUSTOMIZATION_ALLOWED,
    CUSTOMIZATION_INHERIT,
    CUSTOMIZATION_RESTRICTED,
    MAX_DEFAULTS_BODY,
    MAX_PROFILE_DESCRIPTION_LENGTH,
    MAX_PROFILE_NAME_LENGTH,
)

TAB_INSTANCE = "instance"
TAB_PROFILES = "profiles"
TAB_MINE = "mine"
ADMIN_TABS = (TAB_INSTANCE, TAB_PROFILES)
PROFILE_PREVIEW_USERS = 5
_USER_SPLIT = re.compile(r"[\s,]+")


def _too_large(request):
    try:
        length = int(request.headers.get("content-length") or 0)
    except ValueError:
        length = 0
    if length > MAX_DEFAULTS_BODY:
        return HttpResponse(_("Request too large."), status=413)
    return None


def _source_label(source, profile=None) -> str:
    if source == defaults.SOURCE_USER:
        return _("Your choice")
    if source == defaults.SOURCE_PROFILE:
        return _("Default profile “%(name)s”") % {"name": profile["name"]} if profile else _("Default profile")
    if source == defaults.SOURCE_INSTANCE:
        return _("Instance default")
    return _("Built-in default")


def _profiles():
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.rbac.models import Dojo_Group  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell.models import DefaultProfile  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return list(
        DefaultProfile.objects.select_related("sidebar_preset", "dashboard")
        .annotate(user_count=Count("users", distinct=True))
        .prefetch_related(Prefetch("users", queryset=Dojo_User.objects.order_by("username").only("pk", "username")),
                          Prefetch("groups", queryset=Dojo_Group.objects.order_by("name").only("pk", "name")))
        .order_by("rank", "pk"),
    )


def _my_defaults(user, choices) -> dict:
    """What applies to ``user`` (only things they can see: the landing page resolves through their own nav)."""
    from dojo.pro.dashboards import services as dash_services  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell.models import SidebarPreset  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell.presets import usable_q  # noqa: PLC0415 -- lazy import, avoids circular dependency
    state = defaults.effective(user)
    prefs = services.get_shell_prefs(user)
    landing = defaults.resolve_landing(user, choices=choices)
    own_preset = prefs["sidebar_preset"] if not state["restricted"] else None
    if own_preset:
        preset_source = defaults.SOURCE_USER
        preset_id = own_preset
    else:
        preset_id, preset_source = defaults.default_sidebar_preset(user)
    preset = SidebarPreset.objects.filter(usable_q(user), pk=preset_id).first() if preset_id else None
    if preset is None:
        preset_source = defaults.SOURCE_BUILT_IN
    dashboard = dash_services.resolve_default(user)
    views = []
    for key, spec in table_views.TABLES.items():
        view, source = table_views.resolve_default(user, key)
        views.append({"label": spec["label"], "view": view, "source": _source_label(source, state["profile"])})
    layouts = []
    for key, spec in page_layouts.PAGE_LAYOUT_PAGES.items():
        layout, source = page_layouts.resolve_default(user, key)
        layouts.append({"label": spec["label"], "layout": layout, "source": _source_label(source, state["profile"])})
    return {
        "table_views": views,
        "page_layouts": layouts,
        "restricted": state["restricted"],
        "restricted_by": state["restricted_by"],
        "profile": state["profile"],
        "own_landing": prefs.get("landing_page") or "",
        "landing": landing,
        "landing_source": _source_label(landing["source"], state["profile"]),
        "preset": preset,
        "preset_source": _source_label(preset_source, state["profile"]),
        "dashboard": dashboard,
    }


def _render(request, tab, *, status=200, errors=None, profile=None, profile_form=None, creating=False):
    user = request.user
    choices = defaults.landing_choices(user)
    context = {
        "tab": tab,
        "tabs": ([(TAB_INSTANCE, _("Instance Defaults"), "fa-solid fa-building"),
                  (TAB_PROFILES, _("Default Profiles"), "fa-solid fa-ranking-star")] if user.is_superuser else [])
                + [(TAB_MINE, _("My Defaults"), "fa-solid fa-user")],
        "errors": errors or {},
        "landing_choices": choices,
        "restricted_message": defaults.RESTRICTED_MESSAGE,
        "unavailable": defaults.UNAVAILABLE,
        "groups_unavailable": defaults.GROUPS_UNAVAILABLE,
        "groups_available": defaults.groups_available(),
        "mine": _my_defaults(user, choices) if tab == TAB_MINE else None,
    }
    if tab in ADMIN_TABS:
        from dojo.pro.dashboards.models import DashboardLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
        context.update({
            "instance": defaults.instance_defaults(),
            "preset_choices": defaults.shared_preset_choices(),
            "layout_choices": defaults.default_layout_choices(),
            "global_default_id": DashboardLayout.objects.filter(is_global_default=True)
            .values_list("pk", flat=True).first(),
            "customization_choices": _customization_labels(),
        })
    if tab == TAB_INSTANCE:
        context["table_view_rows"] = _table_view_rows(table_views.scope_defaults())
        context["page_layout_rows"] = _page_layout_rows(page_layouts.scope_defaults())
    if tab == TAB_PROFILES and profile_form is not None:
        context["table_view_rows"] = _table_view_rows(profile_form.get("table_views") or {})
        context["page_layout_rows"] = _page_layout_rows(profile_form.get("page_layouts") or {})
    if "page_layout_rows" in context:
        context["page_layouts_any_shared"] = any(row["layouts"] for row in context["page_layout_rows"])
    if tab == TAB_PROFILES:
        context.update({
            "profiles": _profiles(),
            "profile": profile,
            "creating": creating,
            "profile_form": profile_form,
            "preview_users": PROFILE_PREVIEW_USERS,
            "max_name": MAX_PROFILE_NAME_LENGTH,
            "max_description": MAX_PROFILE_DESCRIPTION_LENGTH,
        })
    return render(request, "pro/shell/layout_defaults.html", context, status=status)


def _table_view_rows(selected) -> list[dict]:
    """Per registered table: its shared views and the one chosen (``selected``: ``{table: id}``)."""
    return [{**choice, "selected": str(selected.get(choice["key"]) or "")}
            for choice in table_views.default_choices()]


def _posted_table_views(post) -> dict:
    return {key: post.get(f"table_view__{key}", "") for key in table_views.TABLES}


def _page_layout_rows(selected) -> list[dict]:
    """Per registered page: its shared layouts and the one chosen (``selected``: ``{page: id}``)."""
    return [{**choice, "selected": str(selected.get(choice["key"]) or "")}
            for choice in page_layouts.default_choices()]


def _posted_page_layouts(post) -> dict:
    """Every registered page, so a page whose row was removed (posts nothing) is cleared."""
    return {key: post.get(f"page_layout__{key}", "") for key in page_layouts.PAGE_LAYOUT_PAGES}


def _customization_labels():
    return ((CUSTOMIZATION_INHERIT, _("Instance Setting")), (CUSTOMIZATION_ALLOWED, _("Allowed")),
            (CUSTOMIZATION_RESTRICTED, _("Restricted")))


class _ForbiddenError(Exception):

    """Raised by ``_require_superuser``; ``_forbidden_as_403`` answers it with a 403 page (OSS renders 400)."""


def _forbidden_as_403(view):
    @functools.wraps(view)
    def wrapper(request, *args, **kwargs):
        try:
            return view(request, *args, **kwargs)
        except _ForbiddenError:
            return render(request, "403.html", {}, status=403)
    return wrapper


def _require_superuser(request):
    if not request.user.is_superuser:
        raise _ForbiddenError


def _error(e: defaults.DefaultsError) -> dict:
    return {e.field or "form": str(e)}


@login_required
@require_http_methods(["GET", "POST"])
@_forbidden_as_403
def layout_defaults(request):
    """GET renders a tab (``?tab=``); POST saves the Instance Defaults (superuser) or the caller's own landing page."""
    if (refused := _too_large(request)) is not None:
        return refused
    if request.method == "GET":
        tab = request.GET.get("tab") or (TAB_INSTANCE if request.user.is_superuser else TAB_MINE)
        if tab not in {*ADMIN_TABS, TAB_MINE}:
            raise Http404
        if tab in ADMIN_TABS:
            _require_superuser(request)
        return _render(request, tab)
    form = request.POST.get("form")
    if form == TAB_INSTANCE:
        _require_superuser(request)
        try:
            defaults.update_instance(request.user, restrict=request.POST.get("restrict") == "on",
                                     landing_page=request.POST.get("landing_page", ""),
                                     sidebar_preset=request.POST.get("sidebar_preset", ""),
                                     dashboard=request.POST.get("dashboard", ""),
                                     table_views=_posted_table_views(request.POST),
                                     page_layouts=_posted_page_layouts(request.POST))
        except defaults.DefaultsError as e:
            return _render(request, TAB_INSTANCE, status=400, errors=_error(e))
        messages.add_message(request, messages.SUCCESS, _("Instance defaults saved."), extra_tags="alert-success")
        return HttpResponseRedirect(reverse("pro_layout_defaults") + "?tab=" + TAB_INSTANCE)
    if form == TAB_MINE:
        try:
            services.update_shell_prefs(request.user, {"landing_page": request.POST.get("landing_page") or None})
        except services.ShellPrefsError as e:
            return _render(request, TAB_MINE, status=400, errors={"landing_page": str(e)})
        messages.add_message(request, messages.SUCCESS, _("Your landing page was saved."), extra_tags="alert-success")
        return HttpResponseRedirect(reverse("pro_layout_defaults") + "?tab=" + TAB_MINE)
    return HttpResponse(_("Unknown form."), status=400)


def _profile_or_404(profile_id):
    from dojo.pro.shell.models import DefaultProfile  # noqa: PLC0415 -- lazy import, avoids circular dependency
    profile = DefaultProfile.objects.filter(pk=profile_id).first()
    if profile is None:
        raise Http404
    return profile


def _profile_data(post) -> dict:
    return {
        "name": post.get("name", ""),
        "description": post.get("description", ""),
        "layout_customization": post.get("layout_customization", ""),
        "landing_page": post.get("landing_page", ""),
        "sidebar_preset": post.get("sidebar_preset", ""),
        "dashboard": post.get("dashboard", ""),
        "users": [name for name in _USER_SPLIT.split(post.get("users", "")) if name],
        "groups": [name.strip() for name in post.get("groups", "").splitlines() if name.strip()],
        "table_views": _posted_table_views(post),
        "page_layouts": _posted_page_layouts(post),
    }


def _profile_form(profile) -> dict:
    return {
        "name": profile.name, "description": profile.description,
        "layout_customization": profile.layout_customization,
        "landing_page": navigation.current_key(profile.landing_page),
        "sidebar_preset": str(profile.sidebar_preset_id or ""), "dashboard": str(profile.dashboard_id or ""),
        "users": "\n".join(profile.users.order_by("username").values_list("username", flat=True)),
        "groups": "\n".join(profile.groups.order_by("name").values_list("name", flat=True)),
        "table_views": table_views.scope_defaults(profile),
        "page_layouts": page_layouts.scope_defaults(profile),
    }


def _form_echo(data) -> dict:
    return {**data, "users": "\n".join(data["users"]), "groups": "\n".join(data["groups"])}


@login_required
@require_http_methods(["GET", "POST"])
@_forbidden_as_403
def default_profile_create(request):
    _require_superuser(request)
    if (refused := _too_large(request)) is not None:
        return refused
    if request.method == "GET":
        empty = {"name": "", "description": "", "layout_customization": "inherit", "landing_page": "",
                 "sidebar_preset": "", "dashboard": "", "users": "", "groups": "", "table_views": {},
                 "page_layouts": {}}
        return _render(request, TAB_PROFILES, creating=True, profile_form=empty)
    data = _profile_data(request.POST)
    try:
        profile = defaults.create_profile(request.user, data)
    except defaults.DefaultsError as e:
        return _render(request, TAB_PROFILES, status=400, errors=_error(e), creating=True,
                       profile_form=_form_echo(data))
    messages.add_message(request, messages.SUCCESS,
                         _('Default profile "%(name)s" was created.') % {"name": profile.name},
                         extra_tags="alert-success")
    return HttpResponseRedirect(reverse("pro_layout_defaults") + "?tab=" + TAB_PROFILES)


@login_required
@require_http_methods(["GET", "POST"])
@_forbidden_as_403
def default_profile(request, profile_id):
    _require_superuser(request)
    if (refused := _too_large(request)) is not None:
        return refused
    profile = _profile_or_404(profile_id)
    if request.method == "GET":
        return _render(request, TAB_PROFILES, profile=profile, profile_form=_profile_form(profile))
    data = _profile_data(request.POST)
    try:
        defaults.update_profile(request.user, profile, data)
    except defaults.DefaultsError as e:
        profile.refresh_from_db()
        return _render(request, TAB_PROFILES, status=400, errors=_error(e), profile=profile,
                       profile_form=_form_echo(data))
    messages.add_message(request, messages.SUCCESS,
                         _('Default profile "%(name)s" was updated.') % {"name": profile.name},
                         extra_tags="alert-success")
    return HttpResponseRedirect(reverse("pro_layout_defaults") + "?tab=" + TAB_PROFILES)


@login_required
@require_POST
@_forbidden_as_403
def default_profile_delete(request, profile_id):
    _require_superuser(request)
    profile = _profile_or_404(profile_id)
    name = profile.name
    defaults.delete_profile(request.user, profile)
    messages.add_message(request, messages.SUCCESS, _('Default profile "%(name)s" was deleted.') % {"name": name},
                         extra_tags="alert-success")
    return HttpResponseRedirect(reverse("pro_layout_defaults") + "?tab=" + TAB_PROFILES)


@login_required
@require_POST
@_forbidden_as_403
def default_profile_move(request, profile_id):
    _require_superuser(request)
    profile = _profile_or_404(profile_id)
    try:
        defaults.move_profile(request.user, profile, request.POST.get("direction"))
    except defaults.DefaultsError as e:
        return HttpResponse(str(e), status=400)
    return HttpResponseRedirect(reverse("pro_layout_defaults") + "?tab=" + TAB_PROFILES)


@login_required
@require_GET
def landing(request):
    """Send the caller to their landing page: always a page of their own navigation, else Home. Takes no input."""
    return HttpResponseRedirect(defaults.resolve_landing(request.user)["href"])
