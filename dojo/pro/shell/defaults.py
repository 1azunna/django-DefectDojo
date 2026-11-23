"""
Instance Defaults and Default Profiles (P5 5.1) and the Default Landing Page (P5 5.2).

Every default resolves in one order: the user's own choice (unless layout customization is restricted for them),
then the top-ranked Default Profile assigned to them, then (RBAC mode only, R4) the top-ranked Default Profile assigned
to a group they belong to, then the Instance Defaults, then the built-in OSS behaviour. Exactly one profile applies:
one assigned to the user directly always wins over a group's, whatever the ranks.

* Restricting layout customization never applies to superusers. For everyone else it refuses changes to pins,
  sidebar presets, dashboards and the personal landing page on the server, and the user sees the defaults instead
  of their own choices. Their stored choices are kept and come back when the restriction is lifted.
* A landing page is a navigation registry key, never a URL: it resolves through the viewer's own
  permission-filtered navigation, so it is always a same-site page they may open, and a page they can no longer
  see falls through to the next default, ending at Home (``pro_home``, the site root).
* A default never reveals what the viewer cannot see: an instance or profile landing page they may not open is
  skipped without naming it, and the dashboards and sidebar presets offered as defaults are shared ones.
* Saved table views (P5 5.5) resolve in ``table_views.resolve_default`` and customizable page layouts (P5 5.5 part
  2) in ``page_layouts.resolve_default``; the instance and each profile pick a shared view per table and a shared
  layout per page. ``UNAVAILABLE`` lists any default whose feature this edition does not have yet.
"""
from __future__ import annotations

import logging
import time
from urllib.parse import urlsplit

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Exists, Max, OuterRef, Q
from django.urls import Resolver404, resolve, reverse
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.caching import dojo_settings_cache, invalidate_dojo_settings_cache
from dojo.pro.shell import navigation, services
from dojo.pro.shell.constants import (
    CUSTOMIZATION_ALLOWED,
    CUSTOMIZATION_CHOICES,
    CUSTOMIZATION_INHERIT,
    CUSTOMIZATION_RESTRICTED,
    LANDING_AFTER_LOGIN_SECONDS,
    LANDING_SESSION_KEY,
    MAX_DEFAULT_PROFILES,
    MAX_LANDING_KEY_LENGTH,
    MAX_PROFILE_DESCRIPTION_LENGTH,
    MAX_PROFILE_NAME_LENGTH,
    MAX_PROFILE_USERS,
    UI_DEFAULTS_CACHE_KEY,
)

logger = logging.getLogger(__name__)

RESTRICTED_MESSAGE = gettext_lazy("Layout customization is restricted to administrators.")
BUILT_IN_LANDING = "pro_home"
# Defaults whose feature this edition does not have yet: (key, label, reason).
UNAVAILABLE = ()
GROUPS_UNAVAILABLE = gettext_lazy("Assigning profiles to groups waits for the Roles and Groups programme; "
                                  "profiles are assigned to users for now.")
PROFILE_FIELDS = ("pk", "name", "layout_customization", "landing_page", "sidebar_preset_id", "dashboard_id")


def groups_available() -> bool:
    """Profiles may be assigned to groups only in RBAC mode (R4); otherwise groups grant nothing."""
    from dojo.pro.rbac import mode  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return mode.enabled()


SOURCE_USER = "user"
SOURCE_PROFILE = "profile"
SOURCE_INSTANCE = "instance"
SOURCE_BUILT_IN = "built_in"
_CACHE_ATTR = "_pro_effective_defaults"


class DefaultsError(ValueError):

    """A defaults change failed validation; ``field`` names the form field it belongs to, if any."""

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

@dojo_settings_cache(key=UI_DEFAULTS_CACHE_KEY, cache_none=True)
def saved_instance_defaults() -> dict | None:
    """The Instance Defaults row as values, or None with no row. Read at most once per request or task."""
    from dojo.pro.shell.models import UiDefaults  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return (UiDefaults.objects.filter(pk=1)
            .values("restrict_layout_customization", "landing_page", "sidebar_preset_id").first())


def instance_defaults() -> dict:
    row = saved_instance_defaults() or {}
    return {
        "restrict": bool(row.get("restrict_layout_customization")),
        "landing_page": navigation.current_key(row.get("landing_page") or ""),
        "sidebar_preset": row.get("sidebar_preset_id"),
    }


def _authenticated(user) -> bool:
    return user is not None and getattr(user, "is_authenticated", False) and bool(getattr(user, "pk", None))


def profile_for(user) -> dict | None:
    """
    The Default Profile that applies to ``user``, as values: the top-ranked one assigned to them (lowest rank, then
    oldest), else, in RBAC mode, the top-ranked one assigned to a group they are a member of. One query.
    """
    if not _authenticated(user):
        return None
    from dojo.pro.shell.models import DefaultProfile  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not groups_available():
        return DefaultProfile.objects.filter(users=user).order_by("rank", "pk").values(*PROFILE_FIELDS).first()
    direct = DefaultProfile.users.through.objects.filter(defaultprofile_id=OuterRef("pk"), dojo_user_id=user.pk)
    return (DefaultProfile.objects.filter(Q(users=user) | Q(groups__members__user=user))
            .annotate(direct=Exists(direct)).order_by("-direct", "rank", "pk")
            .values(*PROFILE_FIELDS, "direct").first())


def effective(user) -> dict:
    """
    What applies to ``user``: ``restricted`` (and ``restricted_by``: profile or instance), ``profile`` and
    ``instance``. Cached on the user object for the request; a write through this module forgets it.
    """
    cached = getattr(user, _CACHE_ATTR, None) if user is not None else None
    if cached is not None:
        return cached
    instance = instance_defaults()
    profile = profile_for(user)
    restricted_by = None
    if _authenticated(user) and not user.is_superuser:
        setting = profile["layout_customization"] if profile else CUSTOMIZATION_INHERIT
        if setting == CUSTOMIZATION_RESTRICTED:
            restricted_by = SOURCE_PROFILE
        elif setting != CUSTOMIZATION_ALLOWED and instance["restrict"]:
            restricted_by = SOURCE_INSTANCE
    result = {"restricted": restricted_by is not None, "restricted_by": restricted_by, "profile": profile,
              "instance": instance}
    if user is not None:
        try:
            setattr(user, _CACHE_ATTR, result)
        except Exception:
            logger.debug("defaults: user object is not writable", exc_info=True)
    return result


def forget(user) -> None:
    if user is not None and hasattr(user, _CACHE_ATTR):
        try:
            delattr(user, _CACHE_ATTR)
        except Exception:
            logger.debug("defaults: user object is not writable", exc_info=True)


def is_restricted(user) -> bool:
    return effective(user)["restricted"]


def check_unrestricted(user, error=DefaultsError) -> None:
    if is_restricted(user):
        raise error(str(RESTRICTED_MESSAGE))


def default_sidebar_preset(user) -> tuple[int | None, str]:
    """The sidebar preset a user without a usable choice of their own gets: (preset id or None, source)."""
    state = effective(user)
    if state["profile"] and state["profile"]["sidebar_preset_id"]:
        return state["profile"]["sidebar_preset_id"], SOURCE_PROFILE
    if state["instance"]["sidebar_preset"]:
        return state["instance"]["sidebar_preset"], SOURCE_INSTANCE
    return None, SOURCE_BUILT_IN


def default_dashboard(user):
    """The Default Profile's dashboard for ``user`` when it is a layout they can see, else None (then global)."""
    profile = effective(user)["profile"]
    if not profile or not profile["dashboard_id"]:
        return None
    from dojo.pro.dashboards.models import DashboardLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    layout = DashboardLayout.objects.filter(pk=profile["dashboard_id"]).first()
    return layout if layout is not None and layout.can_view(user) else None


# ---------------------------------------------------------------------------
# Landing page
# ---------------------------------------------------------------------------

def landing_choices(user) -> list[dict]:
    """
    The pages ``user`` may pick as a landing page: every linkable leaf of their own permission-filtered navigation
    (a sidebar preset never removes one), Home excluded since it is the built-in default.
    """
    nav = services.build_nav(user=user, prefs=services.default_prefs(), apply_preset=False)
    return [
        {"key": node["key"], "label": node["label"], "path": " / ".join(node["path"]), "href": node["href"],
         "section": section["label"]}
        for section, node in services.iter_leaves(nav) if node["key"] != "home"
    ]


def clean_landing_key(user, key) -> str:
    """``key`` when it is one of ``user``'s landing choices, "" for the built-in default; anything else raises."""
    if not key:
        return ""
    if not isinstance(key, str) or len(key) > MAX_LANDING_KEY_LENGTH:
        raise DefaultsError(_("Unknown landing page."), field="landing_page")
    if key not in {choice["key"] for choice in landing_choices(user)}:
        raise DefaultsError(_("Unknown landing page."), field="landing_page")
    return key


def resolve_landing(user, *, choices: list[dict] | None = None) -> dict:
    """
    The landing page for ``user``: ``{"href", "key", "label", "source"}``. Each default is used only when it is
    a page in the viewer's own navigation; otherwise the next one applies, and Home last.
    """
    if choices is None:
        choices = landing_choices(user) if _authenticated(user) else []
    by_key = {choice["key"]: choice for choice in choices}
    state = effective(user)
    candidates = []
    if not state["restricted"]:
        candidates.append((SOURCE_USER, services.get_shell_prefs(user).get("landing_page")))
    if state["profile"]:
        candidates.append((SOURCE_PROFILE, state["profile"]["landing_page"]))
    candidates.append((SOURCE_INSTANCE, state["instance"]["landing_page"]))
    for source, stored in candidates:
        key = navigation.current_key(stored)
        if key and key in by_key:
            choice = by_key[key]
            return {"href": choice["href"], "key": key, "label": choice["label"], "source": source}
    return {"href": reverse(BUILT_IN_LANDING), "key": "", "label": _("Home"), "source": SOURCE_BUILT_IN}


def _is_root(target) -> bool:
    """True when ``target`` is the site root (Home), which is the post-login default rather than a choice."""
    if not target:
        return True
    parts = urlsplit(str(target))
    if parts.scheme or parts.netloc or parts.query:
        return False
    try:
        return resolve(parts.path).url_name == BUILT_IN_LANDING
    except Resolver404:
        return False


def mark_after_login(request) -> None:
    """
    ``user_logged_in``: remember that the next visit to Home is the post-login default, so Home may forward to the
    landing page once. Not when the sign-in asked for another page (``next``), or when the deployment's
    ``LOGIN_REDIRECT_URL`` is not Home: those destinations are kept exactly as they are.
    """
    session = getattr(request, "session", None)
    if session is None or not _is_root(settings.LOGIN_REDIRECT_URL):
        return
    # The password form and LDAP post ``next``; social sign-in keeps it in the session; SAML returns it as RelayState.
    asked = [request.POST.get("next"), request.GET.get("next"), session.get("next"), request.POST.get("RelayState")]
    if any(not _is_root(target) for target in asked if target):
        session.pop(LANDING_SESSION_KEY, None)
        return
    session[LANDING_SESSION_KEY] = int(time.time())


def landing_after_login(request) -> dict | None:
    """
    The landing page to forward a visit to Home to, or None. Only while the post-login mark is fresh (set within
    ``LANDING_AFTER_LOGIN_SECONDS``) and the landing is not Home itself; the mark is consumed only when it forwards,
    so a visit that renders Home writes nothing.
    """
    session = getattr(request, "session", None)
    if session is None or LANDING_SESSION_KEY not in session:
        return None
    marked = session.get(LANDING_SESSION_KEY)
    if not isinstance(marked, int) or not 0 <= time.time() - marked <= LANDING_AFTER_LOGIN_SECONDS:
        return None
    landing = resolve_landing(request.user)
    if not landing["key"]:
        return None
    session.pop(LANDING_SESSION_KEY, None)
    return landing


# ---------------------------------------------------------------------------
# Writing (superusers only)
# ---------------------------------------------------------------------------

def _check_superuser(user) -> None:
    if not getattr(user, "is_superuser", False):
        raise DefaultsError(_("Only a superuser can change the defaults."))


def _shared_preset_id(raw):
    if not raw:
        return None
    from dojo.pro.shell.models import SidebarPreset  # noqa: PLC0415 -- lazy import, avoids circular dependency
    try:
        preset_id = int(raw)
    except (TypeError, ValueError):
        raise DefaultsError(_("Unknown sidebar preset."), field="sidebar_preset") from None
    if not SidebarPreset.objects.filter(pk=preset_id, is_shared=True).exists():
        raise DefaultsError(_("Choose a shared sidebar preset."), field="sidebar_preset")
    return preset_id


def _default_layout(raw):
    """A catalog template or a shared layout (what everyone can see), or None for the built-in default."""
    if not raw:
        return None
    from dojo.pro.dashboards.models import DashboardLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    try:
        layout_id = int(raw)
    except (TypeError, ValueError):
        raise DefaultsError(_("Unknown dashboard."), field="dashboard") from None
    layout = DashboardLayout.objects.filter(Q(is_catalog=True) | Q(is_shared=True), pk=layout_id).first()
    if layout is None:
        raise DefaultsError(_("Choose a template or a shared dashboard."), field="dashboard")
    return layout


def default_layout_choices():
    """Dashboards offered as defaults: the catalog templates and the shared layouts, which every user can see."""
    from dojo.pro.dashboards.models import DashboardLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return list(DashboardLayout.objects.filter(Q(is_catalog=True) | Q(is_shared=True))
                .order_by("-is_catalog", "name", "pk")[:200])


def shared_preset_choices():
    from dojo.pro.shell.models import SidebarPreset  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return list(SidebarPreset.objects.filter(is_shared=True).order_by("name", "pk"))


def update_instance(user, *, restrict, landing_page, sidebar_preset, dashboard, table_views=None,
                    page_layouts=None) -> None:
    """
    Save the Instance Defaults. ``dashboard`` sets (or, when empty, clears) the global default layout;
    ``table_views`` (``{table: view id or ""}``), when given, sets each table's default shared view, and
    ``page_layouts`` (``{page: layout id or ""}``) each page's default shared layout.
    """
    _check_superuser(user)
    landing = clean_landing_key(user, landing_page)
    preset_id = _shared_preset_id(sidebar_preset)
    layout = _default_layout(dashboard)
    from dojo.pro.dashboards import services as dash_services  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell import page_layouts as pl  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell import table_views as tv  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell.models import UiDefaults  # noqa: PLC0415 -- lazy import, avoids circular dependency
    views = tv.clean_scope_defaults(table_views) if table_views is not None else None
    layouts = pl.clean_scope_defaults(page_layouts) if page_layouts is not None else None
    with transaction.atomic():
        if views is not None:
            tv.save_scope_defaults(user, views)
        if layouts is not None:
            pl.save_scope_defaults(user, layouts)
        row = UiDefaults.objects.select_for_update().filter(pk=1).first() or UiDefaults(pk=1)
        values = {"restrict_layout_customization": bool(restrict), "landing_page": landing,
                  "sidebar_preset_id": preset_id}
        if row._state.adding or any(getattr(row, k) != v for k, v in values.items()):
            for key, value in values.items():
                setattr(row, key, value)
            row.updated_by = user
            row.save()
        if layout is None:
            dash_services.clear_global_default()
        elif not layout.is_global_default:
            dash_services.set_global_default(layout)
    invalidate_dojo_settings_cache(UI_DEFAULTS_CACHE_KEY)
    forget(user)
    logger.info("Instance defaults changed by user %s (restrict=%s, landing=%s, preset=%s, dashboard=%s)",
                user.pk, bool(restrict), landing, preset_id, getattr(layout, "pk", None))


def _clean_profile(user, data, *, exclude_pk=None) -> dict:
    from dojo.models import Dojo_User  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell.models import DefaultProfile  # noqa: PLC0415 -- lazy import, avoids circular dependency
    name = data.get("name") if isinstance(data.get("name"), str) else ""
    name = " ".join(name.split())
    description = (data.get("description") or "").strip() if isinstance(data.get("description"), str) else ""
    if not name:
        raise DefaultsError(_("A profile needs a name."), field="name")
    if len(name) > MAX_PROFILE_NAME_LENGTH:
        raise DefaultsError(_("Use at most %(max)d characters.") % {"max": MAX_PROFILE_NAME_LENGTH}, field="name")
    if len(description) > MAX_PROFILE_DESCRIPTION_LENGTH:
        raise DefaultsError(_("Use at most %(max)d characters.") % {"max": MAX_PROFILE_DESCRIPTION_LENGTH},
                            field="description")
    same = DefaultProfile.objects.filter(name__iexact=name)
    if exclude_pk is not None:
        same = same.exclude(pk=exclude_pk)
    if same.exists():
        raise DefaultsError(_("Another profile already has this name."), field="name")
    customization = data.get("layout_customization") or CUSTOMIZATION_INHERIT
    if customization not in CUSTOMIZATION_CHOICES:
        raise DefaultsError(_("Unknown layout customization setting."), field="layout_customization")
    usernames = data.get("users") or []
    if not isinstance(usernames, list | tuple) or any(not isinstance(u, str) for u in usernames):
        raise DefaultsError(_("Users must be a list of usernames."), field="users")
    usernames = list(dict.fromkeys(u.strip() for u in usernames if u.strip()))
    if len(usernames) > MAX_PROFILE_USERS:
        raise DefaultsError(_("Assign at most %(max)d users to a profile.") % {"max": MAX_PROFILE_USERS},
                            field="users")
    users = list(Dojo_User.objects.filter(username__in=usernames, is_active=True))
    unknown = sorted(set(usernames) - {u.username for u in users})
    if unknown:
        raise DefaultsError(_("No active user is named %(names)s.") % {"names": ", ".join(unknown[:10])},
                            field="users")
    groups = _clean_groups(data.get("groups")) if groups_available() else None
    layout = _default_layout(data.get("dashboard"))
    from dojo.pro.shell import page_layouts as pl  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell import table_views as tv  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return {
        "name": name, "description": description, "layout_customization": customization,
        "landing_page": clean_landing_key(user, data.get("landing_page")),
        "sidebar_preset_id": _shared_preset_id(data.get("sidebar_preset")),
        "dashboard_id": layout.pk if layout else None, "users": users, "groups": groups,
        "table_views": tv.clean_scope_defaults(data.get("table_views") or {}),
        "page_layouts": pl.clean_scope_defaults(data.get("page_layouts") or {}),
    }


def _clean_groups(names) -> list:
    """The groups named (one name per entry, as on the form); every name must be an existing group."""
    from dojo.pro.rbac.models import Dojo_Group  # noqa: PLC0415 -- lazy import, avoids circular dependency
    names = names or []
    if not isinstance(names, list | tuple) or any(not isinstance(n, str) for n in names):
        raise DefaultsError(_("Groups must be a list of group names."), field="groups")
    names = list(dict.fromkeys(n.strip() for n in names if n.strip()))
    if len(names) > MAX_PROFILE_USERS:
        raise DefaultsError(_("Assign at most %(max)d groups to a profile.") % {"max": MAX_PROFILE_USERS},
                            field="groups")
    groups = list(Dojo_Group.objects.filter(name__in=names))
    unknown = sorted(set(names) - {g.name for g in groups})
    if unknown:
        raise DefaultsError(_("No group is named %(names)s.") % {"names": ", ".join(unknown[:10])}, field="groups")
    return groups


def _save_profile(profile, values, user):
    from dojo.pro.shell import page_layouts as pl  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell import table_views as tv  # noqa: PLC0415 -- lazy import, avoids circular dependency
    users = values.pop("users")
    groups = values.pop("groups")
    views = values.pop("table_views")
    layouts = values.pop("page_layouts")
    for key, value in values.items():
        setattr(profile, key, value)
    profile.updated_by = user
    try:
        with transaction.atomic():
            profile.save()
            profile.users.set(users)
            if groups is not None:  # RBAC mode off: a profile keeps the groups it had
                profile.groups.set(groups)
            tv.save_scope_defaults(user, views, profile=profile)
            pl.save_scope_defaults(user, layouts, profile=profile)
    except IntegrityError:
        raise DefaultsError(_("Another profile already has this name."), field="name") from None
    forget(user)
    return profile


def create_profile(user, data):
    _check_superuser(user)
    from dojo.pro.shell.models import DefaultProfile  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if DefaultProfile.objects.count() >= MAX_DEFAULT_PROFILES:
        raise DefaultsError(_("There can be at most %(max)d profiles.") % {"max": MAX_DEFAULT_PROFILES})
    values = _clean_profile(user, data)
    rank = (DefaultProfile.objects.aggregate(top=Max("rank"))["top"] or 0) + 1
    return _save_profile(DefaultProfile(rank=rank), values, user)


def update_profile(user, profile, data):
    _check_superuser(user)
    return _save_profile(profile, _clean_profile(user, data, exclude_pk=profile.pk), user)


def delete_profile(user, profile) -> None:
    _check_superuser(user)
    profile.delete()
    _renumber()
    forget(user)


def move_profile(user, profile, direction) -> None:
    """Swap ``profile`` with its neighbour: "up" ranks it higher (a lower number), "down" lower."""
    _check_superuser(user)
    if direction not in {"up", "down"}:
        raise DefaultsError(_("Unknown direction."))
    from dojo.pro.shell.models import DefaultProfile  # noqa: PLC0415 -- lazy import, avoids circular dependency
    with transaction.atomic():
        ordered = list(DefaultProfile.objects.select_for_update().order_by("rank", "pk"))
        index = next((i for i, p in enumerate(ordered) if p.pk == profile.pk), None)
        other = (index - 1 if direction == "up" else index + 1) if index is not None else None
        if other is not None and 0 <= other < len(ordered):
            ordered[index], ordered[other] = ordered[other], ordered[index]
        _renumber(ordered)
    forget(user)


def _renumber(ordered=None) -> None:
    from dojo.pro.shell.models import DefaultProfile  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if ordered is None:
        ordered = list(DefaultProfile.objects.order_by("rank", "pk"))
    for rank, item in enumerate(ordered, start=1):
        if item.rank != rank:
            DefaultProfile.objects.filter(pk=item.pk).update(rank=rank)
            item.rank = rank
