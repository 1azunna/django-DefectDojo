import datetime
import json
import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.http import HttpResponseBadRequest, HttpResponseRedirect, JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from dojo.pro.shell import appearance, services, whats_new
from dojo.pro.shell.constants import (
    MAX_APPEARANCE_BODY,
    SEARCH_DEFAULT_LIMIT,
    SEARCH_DEFAULT_PER_TYPE,
    SEARCH_MAX_LIMIT,
    SEARCH_MAX_PER_TYPE,
    SEARCH_MAX_QUERY,
    SEARCH_MIN_QUERY,
    SEARCH_RATE_PER_MINUTE,
    THEMES,
)
from dojo.pro.shell.queries import quick_search, search_types

logger = logging.getLogger(__name__)

MAX_PREFS_BODY = 16 * 1024


@login_required
@require_GET
def settings_all(request):
    # The hub lists every settings page the user may open; a sidebar preset hides entries from the rail only.
    nav = services.build_nav(request, apply_preset=False)
    hub = services.settings_hub(nav)
    return render(request, "pro/shell/settings_all.html", {"hub": hub, "shell_nav": nav})


@login_required
@require_http_methods(["GET", "POST"])
def settings_appearance(request):
    if request.method == "POST":
        # No-JS fallback for the theme control; the page normally saves through shell_prefs.
        theme = request.POST.get("theme", "")
        if theme not in THEMES:
            return HttpResponseBadRequest(_("Unknown theme."))
        services.update_shell_prefs(request.user, {"theme": theme})
        messages.add_message(request, messages.SUCCESS, _("Theme preference saved."), extra_tags="alert-success")
        return HttpResponseRedirect(reverse("pro_settings_appearance"))
    prefs = services.get_shell_prefs(request.user)
    theme = services.instance_theme()
    # The mode being edited follows the Theme control (as in Pro); "system" is settled by the page script.
    mode = "dark" if prefs["theme"] == "dark" else "light"
    return render(request, "pro/shell/settings_appearance.html", {
        "theme_pref": prefs["theme"], "themes": THEMES,
        "can_edit_colors": request.user.is_superuser,
        "edit_mode_name": _("dark mode") if mode == "dark" else _("light mode"),
        "edit_mode_other": _("Light") if mode == "dark" else _("Dark"),
        "cards": _appearance_cards(theme, mode),
        "legibility": _legibility_columns(theme),
        "appearance_state": appearance_state(theme),
    })


def _appearance_cards(theme: dict, mode: str) -> list[dict]:
    cards = []
    for card in appearance.CARDS:
        swatches = []
        for swatch in appearance.SWATCHES:
            if swatch.card != card.key:
                continue
            value = appearance.override(theme, swatch.key, mode)
            swatches.append({"swatch": swatch, "value": value or swatch.default(mode), "overridden": value is not None})
        cards.append({"card": card, "swatches": swatches, "tagged": card.key in appearance.TAGGED_CARDS})
    return cards


def _legibility_columns(theme: dict) -> list[dict]:
    checks = appearance.legibility(theme)
    return [{"mode": "light", "title": _("Light Mode"), "rows": checks["light"]},
            {"mode": "dark", "title": _("Dark Mode"), "rows": checks["dark"]}]


def appearance_state(theme: dict) -> dict:
    """What the Appearance page's script needs: every swatch's value, override and preset per mode, and the checks."""
    return {
        "colors": {mode: appearance.resolved(theme, mode) for mode in appearance.MODES},
        "overrides": {mode: {key: appearance.override(theme, key, mode) for key in appearance.TOKENS}
                      for mode in appearance.MODES},
        "presets": {mode: {key: swatch.default(mode) for key, swatch in appearance.TOKENS.items()}
                    for mode in appearance.MODES},
        "tokens": {key: list(swatch.tokens) for key, swatch in appearance.TOKENS.items()},
        "legibility": appearance.legibility(theme),
        "css": appearance.css(theme),
    }


@login_required
@require_POST
def settings_appearance_colors(request):
    """
    Superuser only. Body: ``{"mode": "light"|"dark", "colors": {swatch: "#rrggbb"|null}}`` or
    ``{"mode": ..., "reset": "<card>"|"all"}``. Returns the page state after the change.
    """
    if not request.user.is_superuser:
        return JsonResponse({"error": _("Only a superuser can change the instance colors.")}, status=403)
    if len(request.body) > MAX_APPEARANCE_BODY:
        return JsonResponse({"error": _("Request too large.")}, status=413)
    try:
        body = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"error": _("Body must be JSON.")}, status=400)
    if not isinstance(body, dict) or set(body) - {"mode", "colors", "reset"}:
        return JsonResponse({"error": _("Send mode with either colors or reset.")}, status=400)
    try:
        theme = services.update_instance_theme(request.user, mode=body.get("mode"), colors=body.get("colors"),
                                               reset=body.get("reset"))
    except appearance.AppearanceError as e:
        return JsonResponse({"error": str(e)}, status=400)
    return JsonResponse(appearance_state(theme))


@login_required
@require_GET
def whats_new_panel(request):
    """The What's New drawer: this release's bundled notes. Reading never marks them seen (the page POSTs that)."""
    bundle = whats_new.current()
    entries = whats_new.panel_entries(bundle, services.build_nav(request, apply_preset=False)) if bundle else []
    return render(request, "pro/shell/_whats_new_panel.html", {
        "bundle": bundle, "entries": entries,
        "released": datetime.date.fromisoformat(bundle["date"]) if bundle else None,
    })


@login_required
@require_http_methods(["GET", "POST"])
def shell_prefs(request):
    """GET returns the caller's shell preferences; POST merges a validated partial patch."""
    if request.method == "GET":
        return JsonResponse({"prefs": services.get_shell_prefs(request.user)})
    if len(request.body) > MAX_PREFS_BODY:
        return JsonResponse({"error": _("Request too large.")}, status=413)
    try:
        patch = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"error": _("Body must be JSON.")}, status=400)
    try:
        prefs = services.update_shell_prefs(request.user, patch)
    except services.ShellPrefsError as e:
        return JsonResponse({"error": str(e)}, status=400)
    return JsonResponse({"prefs": prefs})


def _bounded_int(raw, default, maximum):
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return max(1, min(value, maximum))


def _rate_limited(user) -> bool:
    key = f"pro_shell_search:{user.pk}:{timezone.now():%Y%m%d%H%M}"
    try:
        if cache.add(key, 1, timeout=70):
            return False
        return cache.incr(key) > SEARCH_RATE_PER_MINUTE
    except Exception:
        logger.debug("shell search rate limiter unavailable", exc_info=True)
        return False


@login_required
@require_GET
def shell_search(request):
    """Quick search over the caller's authorized findings, assets, organizations, engagements, tests and locations."""
    q = (request.GET.get("q") or "").strip()
    if len(q) < SEARCH_MIN_QUERY:
        return JsonResponse({"error": _("Type at least %(n)d characters.") % {"n": SEARCH_MIN_QUERY}}, status=400)
    if len(q) > SEARCH_MAX_QUERY:
        return JsonResponse({"error": _("Query too long.")}, status=400)
    kind = request.GET.get("type") or "all"
    searchable = search_types()
    if kind != "all" and kind not in searchable:
        return JsonResponse({"error": _("Unknown type.")}, status=400)
    if _rate_limited(request.user):
        return JsonResponse({"error": _("Too many searches; wait a moment.")}, status=429)
    limit = _bounded_int(request.GET.get("limit"), SEARCH_DEFAULT_LIMIT, SEARCH_MAX_LIMIT)
    per_type = _bounded_int(request.GET.get("per_type"), SEARCH_DEFAULT_PER_TYPE, SEARCH_MAX_PER_TYPE)
    types = searchable if kind == "all" else (kind,)
    payload = quick_search(request.user, q, types=types, limit=limit, per_type=per_type)
    if kind != "all" and payload["meta"]["timed_out"]:
        return JsonResponse({"error": _("This search took too long. Type more of what you are looking for.")}, status=503)
    return JsonResponse(payload)


@login_required
@require_POST
def shell_language(request):
    """Set the UI language from the rail's language menu (same store as the profile page)."""
    from dojo.middleware import set_language_cookie  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.models import UserContactInfo  # noqa: PLC0415 -- lazy import, avoids circular dependency

    language = request.POST.get("language", "")
    offered = {code for code, _name in settings.LANGUAGES}
    if language and language not in offered:
        return HttpResponseBadRequest(_("Unknown language."))
    contact, _created = UserContactInfo.objects.get_or_create(user_id=request.user.pk)
    if contact.language != language:
        contact.language = language
        contact.save(update_fields=["language"])
    target = request.POST.get("next") or request.headers.get("referer") or ""
    if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        target = reverse("home")
    return set_language_cookie(HttpResponseRedirect(target), language)
