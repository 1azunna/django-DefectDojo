"""
Shell business logic: permission-filtered navigation, shell preferences,
breadcrumb fallbacks and the settings hub. No request/response handling here;
functions take a ``NavContext`` (or a user) and plain values.
"""
from __future__ import annotations

import contextlib
import logging
from functools import cached_property
from urllib.parse import parse_qsl, urlsplit

from django.db import transaction
from django.urls import NoReverseMatch, Resolver404, get_script_prefix, resolve, reverse
from django.utils.translation import gettext as _

from dojo.caching import dojo_settings_cache, invalidate_dojo_settings_cache
from dojo.pro.shell import appearance, whats_new
from dojo.pro.shell.constants import (
    INSTANCE_THEME_CACHE_KEY,
    MAX_LANDING_KEY_LENGTH,
    MAX_PIN_PATH_LENGTH,
    MAX_PIN_QUERY_KEYS,
    MAX_PIN_VALUE_LENGTH,
    MAX_PINS,
    PINNED_SECTION_KEY,
    PREFS_KEY,
    TAG_DEPRECATED,
    TAG_LOCKED,
    THEME_SYSTEM,
    THEMES,
)
from dojo.pro.shell.navigation import (
    ALWAYS_SHOWN_KEYS,
    SECTION_KEY_PREFIX,
    SECTION_KEYS,
    NavItem,
    current_key,
    preset_keys,
    registry,
)

logger = logging.getLogger(__name__)

# Keys accepted in collapsed_sections: the registry sections and the Pinned block.
COLLAPSIBLE_KEYS = (*SECTION_KEYS, PINNED_SECTION_KEY)

LOCKED_TITLE = "Not available in this edition"
HOME_URL_NAMES = ("pro_home", "dashboard", "home")


class ShellPrefsError(ValueError):

    """A shell preference patch failed validation."""


# ---------------------------------------------------------------------------
# Context: who is asking, and what can they reach
# ---------------------------------------------------------------------------

class NavContext:

    """Per-request permission and URL resolution cache used by the registry predicates."""

    def __init__(self, request=None, user=None):
        self.request = request
        self.user = user if user is not None else getattr(request, "user", None)
        self._reverse_cache: dict[str, str | None] = {}
        self._config_cache: dict[str, bool] = {}

    @property
    def authenticated(self) -> bool:
        return bool(self.user is not None and getattr(self.user, "is_authenticated", False))

    @cached_property
    def is_superuser(self) -> bool:
        return self.authenticated and bool(getattr(self.user, "is_superuser", False))

    @cached_property
    def is_admin(self) -> bool:
        return self.authenticated and bool(self.user.is_superuser or self.user.is_staff)

    @cached_property
    def system_settings(self):
        from dojo.models import System_Settings  # noqa: PLC0415 -- lazy import, avoids circular dependency
        try:
            return System_Settings.objects.get()
        except Exception:
            logger.debug("shell: system settings unavailable", exc_info=True)
            return None

    def setting(self, name: str):
        return getattr(self.system_settings, name, None) if self.system_settings is not None else None

    @cached_property
    def compliance_settings(self):
        """The compliance switches (Regulatory Profiles, PCI DSS, EU Evidence Packs), read once for every item they gate."""
        from dojo.pro.compliance.models import ComplianceSettings  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return ComplianceSettings.for_request(self.request)

    def config(self, permission: str) -> bool:
        if permission not in self._config_cache:
            from dojo.authorization.authorization import user_has_configuration_permission  # noqa: PLC0415 -- lazy import, avoids circular dependency
            self._config_cache[permission] = self.authenticated and user_has_configuration_permission(self.user, permission)
        return self._config_cache[permission]

    def global_permission(self, permission: str) -> bool:
        from dojo.authorization.authorization import user_has_global_permission  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return self.authenticated and user_has_global_permission(self.user, permission)

    def reverse(self, url_name: str) -> str | None:
        if url_name not in self._reverse_cache:
            try:
                self._reverse_cache[url_name] = reverse(url_name)
            except NoReverseMatch:
                self._reverse_cache[url_name] = None
        return self._reverse_cache[url_name]

    def url_permitted(self, url_name: str) -> bool:
        """Apply the global/config checks the authorization middleware runs for ``url_name``."""
        from dojo.authorization.url_permissions import URL_PERMISSIONS  # noqa: PLC0415 -- lazy import, avoids circular dependency
        for check in URL_PERMISSIONS.get(url_name, ()):
            kind = check[0]
            if kind == "global" and not self.global_permission(check[1]):
                return False
            if kind == "config" and not self.config(check[1]):
                return False
            if kind == "object":
                # Object-scoped routes need an id; they are never nav targets.
                return False
        return True

    @cached_property
    def current_url_name(self) -> str | None:
        match = getattr(self.request, "resolver_match", None)
        if match is None:
            return None
        return match.view_name or match.url_name


# ---------------------------------------------------------------------------
# Navigation
# ---------------------------------------------------------------------------

def _text(label) -> str:
    return str(label() if callable(label) else label)


def _query_dict(query: str) -> dict[str, str]:
    return dict(parse_qsl(query, keep_blank_values=True))


def pin_key(to: str, query: dict) -> str:
    return to + ("?" + "&".join(f"{k}={v}" for k, v in sorted(query.items())) if query else "")


def _tag_for(item: NavItem) -> tuple[str | None, str]:
    if item.locked:
        return TAG_LOCKED, _text(item.locked_title) if item.locked_title else _(LOCKED_TITLE)
    if item.deprecation:
        from dojo.deprecations import get_deprecation  # noqa: PLC0415 -- lazy import, avoids circular dependency
        notice = get_deprecation(item.deprecation)
        if notice is not None and not notice.removed:
            return TAG_DEPRECATED, notice.message()
    return item.tag, ""


def _build_node(item: NavItem, ctx: NavContext, path: tuple[str, ...], depth: int, section_key: str,
                *, parent_locked: bool = False, hidden_keys: frozenset[str] = frozenset(),
                parent_hidden: bool = False) -> dict | None:
    # Permission filtering comes first and never depends on hidden_keys: a preset only marks nodes already built.
    if item.visible is not None and not item.visible(ctx):
        return None
    hidden = parent_hidden or item.key in hidden_keys
    label = _text(item.label)
    tag, tag_title = _tag_for(item)
    if parent_locked:
        # Inside a locked group the group's LOCKED tag already says it; keep the tooltip only.
        tag = None
    node = {
        "key": item.key,
        "label": label,
        "icon": item.icon if " " in item.icon else f"fa-solid {item.icon}",
        "tag": tag,
        "tag_title": tag_title,
        "locked": item.locked,
        "depth": depth,
        "path": path,
        "section": section_key,
        "dom_id": item.dom_id,
        "keywords": item.keywords,
        "description": _text(item.description) if item.description else "",
        "hub_label": _text(item.hub_label) if item.hub_label else label,
        "hub_elsewhere": item.hub_elsewhere,
        "active": False,
        "open": False,
        "children": [],
        "href": None,
        "to": None,
        "query": {},
        "pin_key": None,
        "pinned": False,
        # Hidden by the user's sidebar preset (cosmetic: the page stays reachable by URL).
        "hidden": hidden and item.key not in ALWAYS_SHOWN_KEYS,
    }
    if item.is_group:
        children = [
            child for child in (
                _build_node(c, ctx, (*path, label), depth + 1, section_key, parent_locked=item.locked,
                            hidden_keys=hidden_keys, parent_hidden=hidden)
                for c in item.children
            ) if child is not None
        ]
        if not children:
            return None
        node["children"] = children
        node["open"] = any(c["active"] or c["open"] for c in children)
        node["active"] = False
        return node
    if item.locked:
        return node
    for name in item.url_names:
        to = ctx.reverse(name)
        if to is None:
            continue
        if not ctx.url_permitted(name):
            return None
        query = _query_dict(item.query)
        node["to"] = to
        node["query"] = query
        node["href"] = to + (f"?{item.query}" if item.query else "")
        node["pin_key"] = pin_key(to, query)
        node["url_name"] = name
        current = ctx.current_url_name
        node["active"] = current is not None and (current == name or current in item.active_for)
        return node
    return None


def _walk(nodes):
    for node in nodes:
        yield node
        yield from _walk(node["children"])


def build_nav(request=None, *, user=None, prefs: dict | None = None, apply_preset: bool = True) -> dict:
    """
    Resolve the registry for one user: visible sections and items, the current page,
    the user's pins and collapsed sections (Pinned included). ``prefs`` defaults to the stored preferences.

    With ``apply_preset``, the entries the user's sidebar preset hides are left out of ``sections`` and ``pinned``
    (so out of the rail and the palette). Hiding runs after permission filtering, so a preset never shows an entry;
    the hidden pages stay pinned in ``prefs`` and come back when the preset shows them again. A user without a
    usable preset of their own, or whose layout customization is restricted, gets the default preset (P5 5.1).

    While layout customization is restricted for the user (``pins_locked``), their pins are left out of ``pinned``
    and of the returned ``prefs`` and stay stored, so they come back when the restriction is lifted.
    """
    from dojo.pro.shell import defaults  # noqa: PLC0415 -- lazy import, avoids circular dependency
    ctx = NavContext(request=request, user=user)
    if prefs is None:
        prefs = _stored_prefs(ctx.user)
    hidden_keys = frozenset()
    pins_locked = apply_preset and ctx.authenticated and defaults.is_restricted(ctx.user)
    if apply_preset:
        own = None
        if prefs["sidebar_preset"] is not None:
            own = _preset_hidden_keys(ctx.user, prefs["sidebar_preset"])
            if own is None:
                # A deleted or no longer usable preset, dropped on the next save.
                prefs = {**prefs, "sidebar_preset": None}
        if own is not None and not pins_locked:
            hidden_keys = own
        elif ctx.authenticated:
            preset_id, _source = defaults.default_sidebar_preset(ctx.user)
            hidden_keys = (_preset_hidden_keys(ctx.user, preset_id) if preset_id else None) or frozenset()
    sections = []
    for section in registry():
        section_label = _text(section.label)
        section_hidden = SECTION_KEY_PREFIX + section.key in hidden_keys
        nodes = [
            n for n in (
                _build_node(item, ctx, (section_label,), 0, section.key, hidden_keys=hidden_keys,
                            parent_hidden=section_hidden)
                for item in section.items
            )
            if n is not None
        ]
        if nodes:
            sections.append({
                "key": section.key,
                "label": section_label,
                "items": nodes,
                "collapsed": section.key in prefs["collapsed_sections"],
            })

    # Exactly one current item: the first match in tree order (hidden entries included, for the breadcrumb).
    current = None
    leaves_by_pin = {}
    for section in sections:
        for node in _walk(section["items"]):
            if node["active"]:
                if current is not None:
                    node["active"] = False
                else:
                    current = node
            if node["pin_key"]:
                leaves_by_pin.setdefault(node["pin_key"], node)

    pinned = []
    for pin in [] if pins_locked else prefs["pins"]:
        node = leaves_by_pin.get(pin_key(pin["to"], pin["query"]))
        if node is not None and not node["pinned"]:
            node["pinned"] = True
            if not node["hidden"]:
                pinned.append(node)

    if hidden_keys:
        sections = [
            {**section, "items": items} for section in sections
            if (items := _without_hidden(section["items"]))
        ]
    for section in sections:
        _recompute_open(section["items"])

    prefs = _prune_pins(prefs, set(leaves_by_pin))
    return {
        "sections": sections,
        "pinned": pinned,
        "pinned_collapsed": PINNED_SECTION_KEY in prefs["collapsed_sections"],
        "current": current,
        "pins_locked": pins_locked,
        # Pins that no longer resolve to a leaf the user may open never reach the client, which echoes its pins
        # back. Pins of entries the preset hides are kept: they return when the preset shows the entry again.
        "prefs": {**prefs, "pins": []} if pins_locked else prefs,
    }


def _without_hidden(nodes) -> list[dict]:
    """``nodes`` without the entries a preset hides; a group stays while any child is shown (always-shown ones)."""
    kept = []
    for node in nodes:
        if node["children"]:
            children = _without_hidden(node["children"])
            if children:
                kept.append({**node, "children": children})
        elif not node["hidden"]:
            kept.append(node)
    return kept


def _recompute_open(nodes) -> bool:
    any_active = False
    for node in nodes:
        if node["children"]:
            node["open"] = _recompute_open(node["children"])
        any_active = any_active or node["active"] or node["open"]
    return any_active


def iter_leaves(nav: dict):
    """Every linkable, visible leaf in tree order (locked items excluded)."""
    for section in nav["sections"]:
        for node in _walk(section["items"]):
            if node["href"]:
                yield section, node


def registry_leaves():
    """Every non-locked leaf of the unfiltered registry as ``(section_key, item)``, depth-first in rail order."""
    def walk(items):
        for item in items:
            if item.locked:
                continue
            if item.is_group:
                yield from walk(item.children)
            else:
                yield item

    for section in registry():
        for item in walk(section.items):
            yield section.key, item


def active_node(nav: dict) -> dict | None:
    if "current" in nav:
        # Set by build_nav even when the user's preset hides the current page.
        return nav["current"]
    for _section, node in iter_leaves(nav):
        if node["active"]:
            return node
    return None


def palette_entries(nav: dict) -> list[dict]:
    """Compact Navigate-mode index for the command palette (embedded with json_script)."""
    entries = []
    for section in nav["sections"]:
        for node in _walk(section["items"]):
            if node["children"]:
                continue
            entries.append({
                "k": node["key"],
                "l": node["label"],
                "i": node["icon"],
                "h": node["href"],
                "s": section["key"],
                "p": list(node["path"]),
                "t": node["tag"],
                "w": list(node["keywords"]),
                "to": node["to"],
                "q": node["query"],
            })
    return entries


# ---------------------------------------------------------------------------
# Shell preferences: UserContactInfo.user_state_details["shell"]
# ---------------------------------------------------------------------------

def default_prefs() -> dict:
    return {"pins": [], "collapsed_sections": [], "rail_collapsed": False, "theme": THEME_SYSTEM,
            "sidebar_preset": None, "whats_new_seen": None, "landing_page": None}


def _is_preset_id(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _normalize_stored(raw) -> dict:
    """Coerce whatever is stored into a well-formed prefs dict (never trusts stored shape)."""
    prefs = default_prefs()
    if not isinstance(raw, dict):
        return prefs
    pins = raw.get("pins")
    if isinstance(pins, list):
        prefs["pins"] = [
            {"to": pin["to"], "query": {str(k): str(v) for k, v in pin.get("query", {}).items()}}
            for pin in pins[:MAX_PINS]
            if isinstance(pin, dict) and isinstance(pin.get("to"), str) and isinstance(pin.get("query", {}), dict)
        ]
    sections = raw.get("collapsed_sections")
    if isinstance(sections, list):
        prefs["collapsed_sections"] = [s for s in sections if s in COLLAPSIBLE_KEYS]
    if isinstance(raw.get("rail_collapsed"), bool):
        prefs["rail_collapsed"] = raw["rail_collapsed"]
    if raw.get("theme") in THEMES:
        prefs["theme"] = raw["theme"]
    if _is_preset_id(raw.get("sidebar_preset")):
        prefs["sidebar_preset"] = raw["sidebar_preset"]
    if isinstance(raw.get("whats_new_seen"), str) and whats_new.VERSION.match(raw["whats_new_seen"]):
        prefs["whats_new_seen"] = raw["whats_new_seen"]
    landing = raw.get("landing_page")
    if isinstance(landing, str) and landing and len(landing) <= MAX_LANDING_KEY_LENGTH:
        prefs["landing_page"] = current_key(landing)
    return prefs


def _authenticated(user) -> bool:
    return user is not None and getattr(user, "is_authenticated", False) and bool(getattr(user, "pk", None))


def _stored_prefs(user) -> dict:
    """The stored preferences as saved, including pins whose page has since left the user's navigation."""
    if not _authenticated(user):
        return default_prefs()
    from dojo.models import UserContactInfo  # noqa: PLC0415 -- lazy import, avoids circular dependency
    state = UserContactInfo.objects.filter(user_id=user.pk).values_list("user_state_details", flat=True).first()
    return _normalize_stored((state or {}).get(PREFS_KEY) if isinstance(state, dict) else None)


def _preset_hidden_keys(user, preset_id) -> frozenset[str] | None:
    """
    The registry keys preset ``preset_id`` hides, or None when ``user`` may not use it (deleted, or another user's
    personal preset). Stored keys the registry no longer has are ignored. One query.
    """
    if not _authenticated(user) or not _is_preset_id(preset_id):
        return None
    from dojo.pro.shell.models import SidebarPreset  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.shell.presets import usable_q  # noqa: PLC0415 -- lazy import, avoids circular dependency
    row = SidebarPreset.objects.filter(usable_q(user), pk=preset_id).values_list("pk", "hidden_keys").first()
    if row is None:
        return None
    stored = row[1] if isinstance(row[1], list) else []
    return frozenset(current_key(k) for k in stored if isinstance(k, str)) & preset_keys()


def _allowed_pin_keys(user) -> set[str]:
    """Pin keys of every nav leaf ``user`` may see (independent of the current page and their preferences)."""
    nav = build_nav(user=user, prefs=default_prefs(), apply_preset=False)
    return {node["pin_key"] for _section, node in iter_leaves(nav)}


def _prune_pins(prefs: dict, allowed: set[str]) -> dict:
    """``prefs`` without the pins that no longer resolve to a nav leaf in ``allowed``."""
    return {**prefs, "pins": [pin for pin in prefs["pins"] if pin_key(pin["to"], pin["query"]) in allowed]}


def _prune_preset(user, prefs: dict) -> dict:
    """``prefs`` without a sidebar preset ``user`` may no longer use."""
    if prefs["sidebar_preset"] is None or _preset_hidden_keys(user, prefs["sidebar_preset"]) is not None:
        return prefs
    return {**prefs, "sidebar_preset": None}


def get_shell_prefs(user) -> dict:
    """The user's preferences as the client may see them: stale pins and an unusable preset are left out."""
    prefs = _prune_preset(user, _stored_prefs(user))
    if not prefs["pins"]:
        return prefs
    return _prune_pins(prefs, _allowed_pin_keys(user))


def _validate_pin(pin, allowed: set[str], stale: set[str]) -> dict | None:
    """
    A clean pin, or None for one of the user's stored pins whose page has left their navigation
    (dropped silently, so a client echoing its pins back is not locked out). Any other pin that is
    not an allowed nav page raises.
    """
    if not isinstance(pin, dict):
        raise ShellPrefsError(_("Each pin must be an object with 'to' and 'query'."))
    to = pin.get("to")
    query = pin.get("query", {}) or {}
    if not isinstance(to, str) or not to or len(to) > MAX_PIN_PATH_LENGTH:
        raise ShellPrefsError(_("A pin needs a 'to' path."))
    parts = urlsplit(to)
    if not to.startswith("/") or to.startswith("//") or parts.scheme or parts.netloc or parts.query or parts.fragment:
        raise ShellPrefsError(_("A pin's 'to' must be a local path."))
    if not isinstance(query, dict) or len(query) > MAX_PIN_QUERY_KEYS:
        raise ShellPrefsError(_("A pin's 'query' must be an object."))
    clean_query = {}
    for key, value in query.items():
        if not isinstance(key, str) or not isinstance(value, str | int) or len(key) > MAX_PIN_VALUE_LENGTH or len(str(value)) > MAX_PIN_VALUE_LENGTH:
            raise ShellPrefsError(_("A pin's query values must be short strings."))
        clean_query[key] = str(value)
    key = pin_key(to, clean_query)
    if key not in allowed and key in stale:
        return None
    prefix = get_script_prefix()
    route = to[len(prefix) - 1:] if prefix != "/" and to.startswith(prefix) else to
    try:
        resolve(route)
    except Resolver404:
        raise ShellPrefsError(_("A pin points at a page that does not exist.")) from None
    if key not in allowed:
        raise ShellPrefsError(_("Only pages in the navigation can be pinned."))
    return {"to": to, "query": clean_query}


def validate_prefs_patch(user, patch, *, allowed: set[str] | None = None) -> dict:
    """
    Validate a partial preferences object. Unknown keys are dropped; bad values raise ShellPrefsError.
    ``allowed`` is the user's allowed pin keys when the caller has already computed them.
    """
    if not isinstance(patch, dict):
        raise ShellPrefsError(_("Preferences must be a JSON object."))
    from dojo.pro.shell import defaults  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if {"pins", "sidebar_preset", "landing_page"} & set(patch):
        # Layout customization restricted to administrators (P5 5.1): refused here, not only hidden in the rail.
        defaults.check_unrestricted(user, ShellPrefsError)
    clean: dict = {}
    if "pins" in patch:
        pins = patch["pins"]
        if not isinstance(pins, list):
            raise ShellPrefsError(_("'pins' must be a list."))
        if allowed is None:
            allowed = _allowed_pin_keys(user)
        stale = {pin_key(p["to"], p["query"]) for p in _stored_prefs(user)["pins"]} - allowed
        # Stale pins the client echoes back do not count towards the cap; they are dropped below.
        if len(pins) > MAX_PINS + len(stale):
            raise ShellPrefsError(_("You can pin at most %(max)d pages.") % {"max": MAX_PINS})
        seen = set()
        clean["pins"] = []
        for pin in pins:
            valid = _validate_pin(pin, allowed, stale)
            if valid is None:
                continue
            key = pin_key(valid["to"], valid["query"])
            if key not in seen:
                seen.add(key)
                clean["pins"].append(valid)
        if len(clean["pins"]) > MAX_PINS:
            raise ShellPrefsError(_("You can pin at most %(max)d pages.") % {"max": MAX_PINS})
    if "collapsed_sections" in patch:
        sections = patch["collapsed_sections"]
        if not isinstance(sections, list) or any(not isinstance(s, str) for s in sections):
            raise ShellPrefsError(_("'collapsed_sections' must be a list of section keys."))
        unknown = [s for s in sections if s not in COLLAPSIBLE_KEYS]
        if unknown:
            raise ShellPrefsError(_("Unknown section."))
        clean["collapsed_sections"] = list(dict.fromkeys(sections))
    if "rail_collapsed" in patch:
        if not isinstance(patch["rail_collapsed"], bool):
            raise ShellPrefsError(_("'rail_collapsed' must be true or false."))
        clean["rail_collapsed"] = patch["rail_collapsed"]
    if "theme" in patch:
        if patch["theme"] not in THEMES:
            raise ShellPrefsError(_("'theme' must be one of system, light or dark."))
        clean["theme"] = patch["theme"]
    if "sidebar_preset" in patch:
        value = patch["sidebar_preset"]
        if value is not None and not _is_preset_id(value):
            raise ShellPrefsError(_("'sidebar_preset' must be a preset id or null."))
        if value is not None and _preset_hidden_keys(user, value) is None:
            # The stored choice whose preset has gone is dropped silently (a client may echo it back);
            # any other preset the user cannot use is refused.
            if value != _stored_prefs(user)["sidebar_preset"]:
                raise ShellPrefsError(_("Unknown sidebar preset."))
            value = None
        clean["sidebar_preset"] = value
    if "whats_new_seen" in patch:
        # Only the release this instance bundles can be marked seen (What's New, P5 5.6); the stored value is
        # accepted back unchanged, so a tab opened before an upgrade is not refused.
        bundle = whats_new.current()
        value = patch["whats_new_seen"]
        if bundle is not None and value == bundle["version"]:
            clean["whats_new_seen"] = value
        elif value is None or value != _stored_prefs(user)["whats_new_seen"]:
            raise ShellPrefsError(_("Unknown release."))
    if "landing_page" in patch:
        # A page of the user's own navigation, never a URL (P5 5.2); null follows the defaults.
        try:
            clean["landing_page"] = defaults.clean_landing_key(user, patch["landing_page"]) or None
        except defaults.DefaultsError as e:
            raise ShellPrefsError(str(e)) from None
    return clean


def update_shell_prefs(user, patch) -> dict:
    """Validate ``patch`` and merge it into the user's stored shell preferences. Returns the result."""
    allowed = _allowed_pin_keys(user)
    clean = validate_prefs_patch(user, patch, allowed=allowed)
    from dojo.models import UserContactInfo  # noqa: PLC0415 -- lazy import, avoids circular dependency
    # user_state_details is shared by other per-user flags: read-modify-write under a
    # row lock so a concurrent write to another key is not lost (same as OSS banners).
    with transaction.atomic():
        contact, _created = UserContactInfo.objects.get_or_create(user_id=user.pk)
        contact = UserContactInfo.objects.select_for_update().get(pk=contact.pk)
        state = contact.user_state_details if isinstance(contact.user_state_details, dict) else {}
        prefs = _normalize_stored(state.get(PREFS_KEY))
        prefs.update(clean)
        # Pins whose page has left the user's navigation, and a preset they can no longer use, are dropped on
        # every save.
        prefs = _prune_preset(user, _prune_pins(prefs, allowed))
        state[PREFS_KEY] = prefs
        contact.user_state_details = state
        contact.save(update_fields=["user_state_details"])
    return prefs


# ---------------------------------------------------------------------------
# Breadcrumbs
# ---------------------------------------------------------------------------

def build_breadcrumbs(request, nav: dict | None) -> list[dict]:
    """
    The breadcrumb trail for the card bar. Home is rendered as the house icon, so it is
    dropped here. Uses the OSS session trail when it ends at the current page; otherwise
    falls back to the registry path of the current nav item, then to the session trail.
    """
    if NavContext(request=request).current_url_name in HOME_URL_NAMES:
        return []  # Pro shows no breadcrumb bar on Home
    session = getattr(request, "session", None)
    crumbs = []
    try:
        crumbs = list(session.get("dojo_breadcrumbs") or []) if session is not None else []
    except Exception:
        crumbs = []
    home = None
    with contextlib.suppress(NoReverseMatch):
        home = reverse("home")
    trail = [c for c in crumbs if isinstance(c, dict)]
    if trail and trail[0].get("url") == home:
        trail = trail[1:]
    path = getattr(request, "path", None)
    full_path = request.get_full_path() if hasattr(request, "get_full_path") else path
    last_url = trail[-1].get("url") if trail else None
    session_matches = bool(trail) and last_url in {path, full_path}
    node = active_node(nav) if nav else None
    if not session_matches and node is not None:
        # Pro's trail for a page in the navigation is the page itself (house > All Settings).
        return [{"title": node["label"], "url": None, "current": True}]
    result = [{"title": c.get("title"), "url": c.get("url"), "current": False} for c in trail]
    if result:
        result[-1]["current"] = True
    return result


# ---------------------------------------------------------------------------
# Settings hub
# ---------------------------------------------------------------------------

def settings_hub(nav: dict) -> dict:
    """Group the SETTINGS section (plus cross-links flagged ``hub_elsewhere``) into hub cards."""
    groups = []
    total = 0
    settings_section = next((s for s in nav["sections"] if s["key"] == "settings"), None)
    if settings_section is not None:
        for node in settings_section["items"]:
            if not node["children"]:
                continue
            tiles = [_tile(child) for child in _walk(node["children"]) if child["href"]]
            if tiles:
                groups.append({"key": node["key"], "label": node["label"], "icon": node["icon"], "tiles": tiles})
                total += len(tiles)
    elsewhere = []
    for section, node in iter_leaves(nav):
        if node["hub_elsewhere"]:
            tile = _tile(node)
            tile["section_tag"] = section["label"]
            elsewhere.append(tile)
    if elsewhere:
        groups.append({
            "key": "elsewhere",
            "label": _("Elsewhere in the app"),
            "icon": "fa-solid fa-arrow-up-right-from-square",
            "tiles": elsewhere,
        })
        total += len(elsewhere)
    return {"groups": groups, "total": total}


def _tile(node: dict) -> dict:
    return {
        "key": node["key"],
        "title": node["hub_label"],
        "icon": node["icon"],
        "href": node["href"],
        "tag": node["tag"],
        "tag_title": node["tag_title"],
        "description": node["description"],
        "section_tag": "",
    }


# ---------------------------------------------------------------------------
# Instance colours (Appearance, P5 5.6)
# ---------------------------------------------------------------------------

@dojo_settings_cache(key=INSTANCE_THEME_CACHE_KEY, cache_none=True)
def saved_instance_theme() -> dict | None:
    """
    The saved colours as stored, or None with no row. Request/task-scoped (dojo.caching resets it at every request
    and task boundary, and ``update_instance_theme`` drops it), so a request reads the table at most once.
    """
    from dojo.pro.shell.models import InstanceTheme  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return InstanceTheme.objects.filter(pk=1).values_list("colors", flat=True).first()


def instance_theme() -> dict:
    """The saved colours, reduced to valid allow-listed entries: ``{shared, light, dark}``."""
    return appearance.coerce(saved_instance_theme())


def instance_theme_css() -> str:
    """The override block every page renders, or "" when every colour is the preset's."""
    return appearance.css(instance_theme())


def update_instance_theme(user, *, mode, colors=None, reset=None) -> dict:
    """Apply one Appearance change (see ``appearance.apply_change``) to the singleton under a row lock."""
    from dojo.pro.shell.models import InstanceTheme  # noqa: PLC0415 -- lazy import, avoids circular dependency
    with transaction.atomic():
        row = InstanceTheme.objects.select_for_update().filter(pk=1).first() or InstanceTheme(pk=1)
        theme = appearance.apply_change(row.colors, mode=mode, colors=colors, reset=reset)
        if theme != appearance.coerce(row.colors):  # an unchanged theme writes nothing (no audit event)
            row.colors = theme
            row.updated_by = user
            row.save()
    invalidate_dojo_settings_cache(INSTANCE_THEME_CACHE_KEY)
    logger.info("Instance colors changed by user %s (mode=%s, reset=%s, colors=%s)", getattr(user, "pk", None), mode,
                reset, sorted(colors) if isinstance(colors, dict) else None)
    return theme
