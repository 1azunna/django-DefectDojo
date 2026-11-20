"""
Template tags for the global shell (base.html).

``{% shell_state as shell %}`` resolves the permission-filtered navigation, the
user's shell preferences, the breadcrumb trail and the shell banners (``banners``)
once per request. It never raises: error pages (500.html) and RequestFactory-rendered
views get ``None`` or a minimal state, and base.html degrades to no rail.
"""
import logging

from django import template
from django.conf import settings
from django.contrib.messages import constants as message_constants
from django.urls import reverse
from django.utils.translation import gettext

from dojo.pro.rbac import view_as
from dojo.pro.shell import banners, services, whats_new
from dojo.pro.shell.constants import THEME_DARK
from dojo.pro.shell.queries import search_types

logger = logging.getLogger(__name__)
register = template.Library()

_CACHE_ATTR = "_pro_shell_state"


@register.simple_tag(takes_context=True)
def shell_state(context):
    request = context.get("request")
    if request is None:
        return None
    cached = getattr(request, _CACHE_ATTR, None)
    if cached is not None:
        return cached
    user = getattr(request, "user", None)
    authenticated = bool(user is not None and getattr(user, "is_authenticated", False))
    state = {"authenticated": authenticated, "prefs": services.default_prefs(), "nav": None, "theme_css": ""}
    if authenticated:
        try:
            nav = services.build_nav(request)
            state.update({
                "nav": nav,
                "prefs": nav["prefs"],
                "palette": services.palette_entries(nav),
                "breadcrumbs": services.build_breadcrumbs(request, nav),
                "languages": list(settings.LANGUAGES),
                "client": {
                    "userId": user.pk,
                    "prefs": nav["prefs"],
                    "prefsUrl": reverse("pro_shell_prefs"),
                    "searchUrl": reverse("pro_shell_search"),
                    "searchTypes": list(search_types()),
                    "simpleSearchUrl": reverse("simple_search"),
                    # Layout customization restricted to administrators (P5 5.1): no pin toggles.
                    "pinsLocked": nav["pins_locked"],
                },
            })
            view_as_config = view_as.client_config(request)
            if view_as_config is not None:
                state["client"]["viewAs"] = view_as_config
            bundle = whats_new.current()
            if bundle is not None:
                state["client"]["whatsNew"] = {
                    "url": reverse("pro_shell_whats_new"), "version": bundle["version"],
                    "unseen": whats_new.is_unseen(bundle, nav["prefs"]), "badge": whats_new.badge(bundle),
                    "label": gettext("What's New"),
                    "unseenLabel": gettext("What's New: unread highlights for this release"),
                }
        except Exception:
            logger.exception("shell: navigation could not be built")
            state["nav"] = None
        try:
            state["theme_css"] = services.instance_theme_css()
        except Exception:
            logger.exception("shell: instance colors could not be read")
        state["banners"] = banners.collect(request)
    classes = []
    if state["nav"] is not None:
        classes.append("dd-has-rail")
        if state["prefs"]["rail_collapsed"]:
            classes.append("dd-rail-collapsed")
    if authenticated and state["prefs"]["theme"] == THEME_DARK:
        classes.append("dojo-dark")
    state["html_class"] = " ".join(classes)
    try:
        setattr(request, _CACHE_ATTR, state)
    except Exception:
        logger.debug("shell: request is not writable", exc_info=True)
    return state


_LEVELS = {
    message_constants.DEBUG: "info",
    message_constants.INFO: "info",
    message_constants.SUCCESS: "success",
    message_constants.WARNING: "warn",
    message_constants.ERROR: "error",
}


def toast_severity(message) -> str:
    tags = str(getattr(message, "extra_tags", "") or "")
    if "alert-danger" in tags or "alert-error" in tags:
        return "error"
    if "alert-warning" in tags:
        return "warn"
    if "alert-success" in tags:
        return "success"
    if "alert-info" in tags:
        return "info"
    return _LEVELS.get(getattr(message, "level", message_constants.INFO), "info")


# OSS rendered messages as ``alert alert-<level>``; the toast keeps that class so the selenium
# helpers (and anything else selecting on it) still find the message. The dd-toast styles win.
_ALERT_CLASSES = {"success": "alert-success", "info": "alert-info", "warn": "alert-warning", "error": "alert-danger"}


def toast_alert_class(severity: str) -> str:
    return _ALERT_CLASSES.get(severity, "alert-info")


@register.simple_tag(takes_context=True)
def shell_toasts(context):
    """Django messages with a toast severity (success, info, warn, error) for the toast stack."""
    # Keep the Message object: {{ toast.message }} renders exactly like the old inline
    # alerts (escaped, unless a view deliberately marked the message safe).
    toasts = []
    for message in context.get("messages") or []:
        severity = toast_severity(message)
        toasts.append({"severity": severity, "alert_class": toast_alert_class(severity), "message": message})
    return toasts


@register.inclusion_tag("pro/shell/_table_views.html", takes_context=True)
def pro_table_views(context, table, *, small=False):
    """The saved-view "Default" picker (P5 5.5) for a registered table; renders nothing without a request user."""
    from dojo.pro.shell import table_views  # noqa: PLC0415 -- lazy import, avoids circular dependency
    request = context.get("request")
    if request is None or not getattr(request.user, "is_authenticated", False):
        return {"enabled": False}
    return {"enabled": True, "small": small, **table_views.picker_context(request, table)}


@register.inclusion_tag("pro/shell/_page_layout.html", takes_context=True)
def pro_page_layout(context, page):
    """
    The "Page Layout" button, its popover and dialogs (P5 5.5 part 2) for a registered object page; renders nothing
    without a request user. The page marks each top-level card with ``data-pro-card="<key>"``.
    """
    from dojo.pro.shell import page_layouts  # noqa: PLC0415 -- lazy import, avoids circular dependency
    request = context.get("request")
    if request is None or not getattr(request.user, "is_authenticated", False) or page_layouts.page_spec(page) is None:
        return {"enabled": False}
    return {"enabled": True, **page_layouts.picker_context(request, page)}
