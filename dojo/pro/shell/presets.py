"""
Sidebar presets (P5 5.3): named sets of hidden navigation keys, personal or shared.

Who may do what (Pro's SidebarPresetAdd and SidebarPresetShare; this fork has neither permission):
* any signed-in user creates, edits and deletes their own personal presets, and duplicates any preset they can see;
* only superusers create, edit, share, unshare and delete shared presets; everyone else sees them read-only;
* a user uses (applies to their own sidebar) a shared preset or one of their own personal presets;
* while layout customization is restricted for a user (Defaults, P5 5.1), they change and use none: they get the
  default preset, and their own presets and choice are kept.

Hidden never means granted: the rail is permission-filtered first and a preset only removes entries from what is
left (``services.build_nav``). No view, URL permission or API consults a preset, so hidden pages stay reachable by
URL, bookmark and API, exactly as in Pro.
"""
from __future__ import annotations

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils.translation import gettext as _

from dojo.pro.shell import defaults, services
from dojo.pro.shell.constants import (
    MAX_PERSONAL_PRESETS,
    MAX_PRESET_DESCRIPTION_LENGTH,
    MAX_PRESET_NAME_LENGTH,
    MAX_SHARED_PRESETS,
)
from dojo.pro.shell.models import SidebarPreset
from dojo.pro.shell.navigation import ALWAYS_SHOWN_KEYS, SECTION_KEY_PREFIX, current_key, preset_keys, registry


class SidebarPresetError(ValueError):

    """A preset change failed validation; ``field`` names the form field it belongs to, if any."""

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


def usable_q(user) -> Q:
    """Presets ``user`` may see and use: every shared preset and their own personal ones."""
    return Q(is_shared=True) | Q(is_shared=False, owner_id=user.pk)


def can_share(user) -> bool:
    return bool(getattr(user, "is_superuser", False))


def can_edit(user, preset: SidebarPreset) -> bool:
    if preset.is_shared:
        return can_share(user)
    return preset.owner_id is not None and preset.owner_id == user.pk


def usable_presets(user) -> list[SidebarPreset]:
    """The presets listed for ``user``: shared first, then by name. Bounded by the per-user and shared caps."""
    return list(
        SidebarPreset.objects.filter(usable_q(user)).order_by("-is_shared", "name", "pk")
        [:MAX_SHARED_PRESETS + MAX_PERSONAL_PRESETS],
    )


def get_usable(user, preset_id) -> SidebarPreset | None:
    return SidebarPreset.objects.filter(usable_q(user), pk=preset_id).first()


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def clean_hidden_keys(keys, *, stored=()) -> list[str]:
    """
    Validate the keys to hide, in registry order. A key the registry no longer has is dropped silently when the
    preset already stored it (an editor may echo it back) and refused otherwise; always-shown entries are refused.
    """
    if not isinstance(keys, list | tuple) or any(not isinstance(k, str) for k in keys):
        raise SidebarPresetError(_("The hidden entries must be a list of entry keys."), field="hidden_keys")
    known = preset_keys()
    clean = set()
    for key in map(current_key, keys):
        if key in ALWAYS_SHOWN_KEYS:
            raise SidebarPresetError(_("Home, All Settings and Sidebar Presets are always shown."),
                                     field="hidden_keys")
        if key in known:
            clean.add(key)
        elif key not in stored:
            raise SidebarPresetError(_("Unknown sidebar entry."), field="hidden_keys")
    return [key for key in registry_order() if key in clean]


def stored_keys(keys) -> list[str]:
    """A preset's stored hidden or known keys as current registry keys (moved items under their new keys)."""
    return [current_key(key) for key in keys if isinstance(key, str)] if isinstance(keys, list) else []


def registry_order() -> list[str]:
    """Every preset key in rail order (sections before their items)."""
    order = []

    def walk(items):
        for item in items:
            order.append(item.key)
            walk(item.children)

    for section in registry():
        order.append(SECTION_KEY_PREFIX + section.key)
        walk(section.items)
    return [key for key in order if key not in ALWAYS_SHOWN_KEYS]


def _clean_text(name, description) -> tuple[str, str]:
    name = (name or "").strip() if isinstance(name, str) else ""
    description = (description or "").strip() if isinstance(description, str) else ""
    if not name:
        raise SidebarPresetError(_("A preset needs a name."), field="name")
    if len(name) > MAX_PRESET_NAME_LENGTH:
        raise SidebarPresetError(_("Use at most %(max)d characters.") % {"max": MAX_PRESET_NAME_LENGTH}, field="name")
    if len(description) > MAX_PRESET_DESCRIPTION_LENGTH:
        raise SidebarPresetError(_("Use at most %(max)d characters.") % {"max": MAX_PRESET_DESCRIPTION_LENGTH},
                                 field="description")
    return name, description


def _check_name(user, name: str, *, shared: bool, exclude_pk=None) -> None:
    same = SidebarPreset.objects.filter(name__iexact=name, is_shared=shared)
    if not shared:
        same = same.filter(owner_id=user.pk)
    if exclude_pk is not None:
        same = same.exclude(pk=exclude_pk)
    if same.exists():
        message = (_("A shared preset already has this name.") if shared
                   else _("It must differ from the names of your other personal presets."))
        raise SidebarPresetError(message, field="name")


def _check_cap(user, *, shared: bool) -> None:
    if shared:
        if SidebarPreset.objects.filter(is_shared=True).count() >= MAX_SHARED_PRESETS:
            raise SidebarPresetError(_("There can be at most %(max)d shared presets.") % {"max": MAX_SHARED_PRESETS})
    elif SidebarPreset.objects.filter(is_shared=False, owner_id=user.pk).count() >= MAX_PERSONAL_PRESETS:
        raise SidebarPresetError(_("You can keep at most %(max)d personal presets.") % {"max": MAX_PERSONAL_PRESETS})


def _save(preset: SidebarPreset) -> SidebarPreset:
    try:
        with transaction.atomic():
            preset.save()
    except IntegrityError:
        # A concurrent save took the name between the check and the insert.
        raise SidebarPresetError(_("Another preset already has this name."), field="name") from None
    return preset


# ---------------------------------------------------------------------------
# Changes
# ---------------------------------------------------------------------------

def create_preset(user, *, name, description="", is_shared=False, hidden_keys=()) -> SidebarPreset:
    defaults.check_unrestricted(user, SidebarPresetError)
    if is_shared and not can_share(user):
        raise SidebarPresetError(_("Only superusers can share presets."), field="is_shared")
    name, description = _clean_text(name, description)
    hidden = clean_hidden_keys(list(hidden_keys))
    _check_cap(user, shared=bool(is_shared))
    _check_name(user, name, shared=bool(is_shared))
    return _save(SidebarPreset(name=name, description=description, owner=user, is_shared=bool(is_shared),
                               hidden_keys=hidden, known_keys=sorted(preset_keys()), updated_by=user))


def update_preset(user, preset: SidebarPreset, *, name, description="", is_shared=None,
                  hidden_keys=()) -> SidebarPreset:
    defaults.check_unrestricted(user, SidebarPresetError)
    if not can_edit(user, preset):
        raise SidebarPresetError(_("You cannot change this preset."))
    shared = preset.is_shared if is_shared is None else bool(is_shared)
    if shared != preset.is_shared and not can_share(user):
        raise SidebarPresetError(_("Only superusers can share presets."), field="is_shared")
    name, description = _clean_text(name, description)
    hidden = clean_hidden_keys(list(hidden_keys), stored=stored_keys(preset.hidden_keys))
    if shared and not preset.is_shared:
        _check_cap(user, shared=True)
    if not shared and preset.owner_id is None:
        # Unsharing a preset whose creator has been deleted: it becomes the acting superuser's.
        preset.owner = user
    owner = preset.owner if not shared else user
    _check_name(owner, name, shared=shared, exclude_pk=preset.pk)
    preset.name = name
    preset.description = description
    preset.is_shared = shared
    preset.hidden_keys = hidden
    preset.known_keys = sorted(preset_keys())
    preset.updated_by = user
    return _save(preset)


def delete_preset(user, preset: SidebarPreset) -> None:
    """Delete ``preset``. Users who picked it get the full sidebar (their choice is pruned on read and save)."""
    defaults.check_unrestricted(user, SidebarPresetError)
    if not can_edit(user, preset):
        raise SidebarPresetError(_("You cannot delete this preset."))
    preset.delete()


def duplicate_preset(user, preset: SidebarPreset, *, name=None) -> SidebarPreset:
    """A personal copy of ``preset`` (any preset ``user`` can see), named ``name`` or "<name> (Copy)"."""
    if name is None or not str(name).strip():
        name = _("%(name)s (Copy)") % {"name": preset.name}
        name = name[:MAX_PRESET_NAME_LENGTH]
    hidden = [key for key in stored_keys(preset.hidden_keys) if key in preset_keys()]
    return create_preset(user, name=name, description=preset.description, is_shared=False, hidden_keys=hidden)


def use_preset(user, preset: SidebarPreset | None) -> dict:
    """Make ``preset`` shape ``user``'s sidebar, or the full sidebar for None. Saved with the shell preferences."""
    return services.update_shell_prefs(user, {"sidebar_preset": preset.pk if preset is not None else None})


# ---------------------------------------------------------------------------
# Editor catalog
# ---------------------------------------------------------------------------

def catalog(user) -> list[dict]:
    """
    The entries an editor lists, by section: every entry the sidebar can have on this instance (whatever the
    viewer may see, as in Pro, so a superuser can shape a shared preset), each marked ``visible_to_viewer`` when
    ``user``'s own permission-filtered rail has it. Items whose page does not exist here are left out.
    """
    visible = _viewer_keys(user)
    ctx = services.NavContext(user=user)
    sections = []
    for section in registry():
        rows = []
        for item in section.items:
            _catalog_rows(item, ctx, rows, depth=1, parent=SECTION_KEY_PREFIX + section.key, visible=visible)
        if rows:
            key = SECTION_KEY_PREFIX + section.key
            sections.append({
                "key": key, "label": str(section.label), "rows": rows, "depth": 0, "kind": "section",
                "always_shown": False, "visible_to_viewer": any(r["visible_to_viewer"] for r in rows),
            })
    return sections


def editor_sections(user, hidden, known=()) -> dict:
    """
    ``catalog(user)`` with each entry's state for the editor: ``hidden`` (its own switch is off), ``inherited_from``
    (the label of the hidden section or group that hides it), ``effective`` (hidden either way), ``is_new`` (added
    to the sidebar since the preset was last saved, when ``known`` is given), plus per-section and overall counts.
    """
    hidden = set(hidden)
    known = set(known)
    sections = catalog(user)
    total = hidden_total = new_total = 0
    for section in sections:
        section["hidden"] = section["effective"] = section["key"] in hidden
        section["is_new"] = bool(known) and section["key"] not in known
        effective = {section["key"]: section["hidden"]}
        for row in section["rows"]:
            parent_effective = effective[row["parent"]]
            row["hidden"] = row["key"] in hidden and not row["always_shown"]
            inherited = parent_effective and not row["always_shown"]
            # Name the outermost section or group whose own switch is off.
            row["inherited_from"] = _hiding_ancestor(row["parent"], section, hidden) if inherited else ""
            row["effective"] = row["hidden"] or inherited
            # Always-shown entries are not preset keys, so a saved preset never lists them as known.
            row["is_new"] = bool(known) and not row["always_shown"] and row["key"] not in known
            effective[row["key"]] = row["effective"]
        section["shown"] = sum(1 for r in section["rows"] if not r["effective"])
        section["total"] = len(section["rows"])
        total += 1 + section["total"]
        hidden_total += int(section["effective"]) + section["total"] - section["shown"]
        new_total += int(section["is_new"]) + sum(1 for r in section["rows"] if r["is_new"])
    return {"sections": sections, "total": total, "hidden": hidden_total, "new": new_total}


def _hiding_ancestor(key, section, hidden) -> str:
    if section["key"] in hidden:
        return section["label"]
    by_key = {r["key"]: r for r in section["rows"]}
    chain = []
    while key in by_key:
        chain.append(by_key[key])
        key = by_key[key]["parent"]
    return next((row["label"] for row in reversed(chain) if row["key"] in hidden), "")


def _catalog_rows(item, ctx, rows, *, depth, parent, visible) -> bool:
    """Append ``item`` (and its children) when the sidebar can have it; return whether it was appended."""
    position = len(rows)
    row = {
        "key": item.key,
        "label": services._text(item.label),
        "icon": item.icon if " " in item.icon else f"fa-solid {item.icon}",
        "depth": depth,
        "parent": parent,
        "kind": "group" if item.is_group else "leaf",
        "always_shown": item.key in ALWAYS_SHOWN_KEYS,
        "locked": item.locked,
        "visible_to_viewer": item.key in visible,
    }
    if item.is_group:
        rows.append(row)
        added = [_catalog_rows(c, ctx, rows, depth=depth + 1, parent=item.key, visible=visible)
                 for c in item.children]
        if not any(added):
            del rows[position:]
            return False
        return True
    if not item.locked and not any(ctx.reverse(name) for name in item.url_names):
        return False
    rows.append(row)
    return True


def _viewer_keys(user) -> set[str]:
    """Keys of every entry ``user``'s rail shows before any preset (groups included)."""
    nav = services.build_nav(user=user, prefs=services.default_prefs(), apply_preset=False)
    keys = set()
    for section in nav["sections"]:
        keys.update(node["key"] for node in services._walk(section["items"]))
    return keys
