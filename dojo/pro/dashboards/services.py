"""
Layout management: which layouts a person sees, which one loads by default, and every change to a layout.

Rules: catalog templates are read-only and visible to everyone; a personal layout is visible to its
owner, and to every signed-in user while it is shared; only the owner may change or delete it. Using a
template or a shared layout clones it into a personal layout. Widget data is always computed for the
viewer, so sharing a layout shares its arrangement, never data.
"""
import copy
import json
import re
import uuid

from django.db import transaction
from django.db.models import Q
from django.utils.translation import gettext as _

from dojo.pro.dashboards.constants import (
    DEFAULT_SIZES,
    FALLBACK_SIZE,
    GRID_COLUMNS,
    MAX_GRID_ROWS,
    MAX_LAYOUTS_PER_USER,
    MAX_TITLE_LENGTH,
    MAX_WIDGETS,
    WIDGET_TYPES,
)
from dojo.pro.dashboards.models import DashboardLayout, DashboardPreference

MAX_CONFIG_BYTES = 8 * 1024
WIDGET_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


class LayoutError(ValueError):

    """A layout change was refused; the message is safe to show."""


# ------------------------------------------------------------------------------------------------
# Visibility
# ------------------------------------------------------------------------------------------------


def visible_layouts(user):
    if not (user and user.is_authenticated):
        return DashboardLayout.objects.none()
    return DashboardLayout.objects.filter(Q(is_catalog=True) | Q(is_shared=True) | Q(owner=user))


def get_visible_layout(user, layout_id):
    return visible_layouts(user).select_related("owner").filter(pk=layout_id).first()


def own_layouts(user):
    return DashboardLayout.objects.filter(owner=user, is_catalog=False).order_by("name", "id")


def shared_layouts(user):
    """Layouts other people shared (catalog templates excluded)."""
    return (DashboardLayout.objects.filter(is_shared=True, is_catalog=False).exclude(owner=user)
            .select_related("owner").order_by("name", "id"))


def catalog_layouts():
    return DashboardLayout.objects.filter(is_catalog=True).order_by("category", "name", "id")


def preference_for(user):
    return DashboardPreference.objects.filter(user=user).select_related("default_layout").first()


def customization_locked(user):
    """Layout customization restricted to administrators for ``user`` (Defaults, P5 5.1)."""
    from dojo.pro.shell import defaults  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return defaults.is_restricted(user)


def resolve_default(user):
    """
    The layout that loads on the Dashboards landing page (read-only: never creates anything): the user's own
    default, their Default Profile's dashboard, the global default, their own layouts, then the starter template.
    While layout customization is restricted for them, their own default and layouts are skipped (and kept).
    """
    from dojo.pro.shell import defaults  # noqa: PLC0415 -- lazy import, avoids circular dependency
    locked = defaults.is_restricted(user)
    if not locked:
        preference = preference_for(user)
        if preference and preference.default_layout and preference.default_layout.can_view(user):
            return preference.default_layout
    profile_layout = defaults.default_dashboard(user)
    if profile_layout is not None:
        return profile_layout
    candidates = (
        DashboardLayout.objects.filter(is_global_default=True).filter(Q(is_catalog=True) | Q(is_shared=True)),
        DashboardLayout.objects.none() if locked else own_layouts(user),
        catalog_layouts().filter(is_starter=True),
        catalog_layouts(),
    )
    for queryset in candidates:
        layout = queryset.first()
        if layout is not None:
            return layout
    return None


# ------------------------------------------------------------------------------------------------
# Validation
# ------------------------------------------------------------------------------------------------


def clean_name(name):
    name = " ".join(str(name or "").split())
    if not name:
        raise LayoutError(_("Layout Name is required."))
    if len(name) > MAX_TITLE_LENGTH:
        raise LayoutError(_("Layout Name must be at most %(n)s characters.") % {"n": MAX_TITLE_LENGTH})
    return name


def _int(value, lo, hi, field):
    if isinstance(value, bool):
        raise LayoutError(_("%(field)s must be a whole number.") % {"field": field})
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise LayoutError(_("%(field)s must be a whole number.") % {"field": field}) from None
    if not lo <= number <= hi:
        raise LayoutError(_("%(field)s is out of range.") % {"field": field})
    return number


def clean_widget_config(widget_type, config):
    """Check one widget's type and settings (layout save and preview). Raises LayoutError."""
    # Type first: a crafted non-string (a list) is unhashable, so a membership test alone raises TypeError
    if not isinstance(widget_type, str) or widget_type not in WIDGET_TYPES:
        raise LayoutError(_("Unknown widget type."))
    if not isinstance(config, dict) or len(json.dumps(config)) > MAX_CONFIG_BYTES:
        raise LayoutError(_("A widget's settings are malformed or too large."))
    from dojo.pro.dashboards.widgets import validate_config  # noqa: PLC0415
    try:
        validate_config(widget_type, config)
    except Exception as err:
        raise LayoutError(str(err)) from err


def clean_layout(widgets, positions):
    """Validate an edited layout and return normalized (widgets, positions). Raises LayoutError."""
    if not isinstance(widgets, list) or not isinstance(positions, dict):
        raise LayoutError(_("The layout is malformed."))
    if len(widgets) > MAX_WIDGETS:
        raise LayoutError(_("A layout holds at most %(n)s widgets.") % {"n": MAX_WIDGETS})
    clean_widgets, clean_positions, seen = [], {}, set()
    for widget in widgets:
        if not isinstance(widget, dict):
            raise LayoutError(_("The layout is malformed."))
        widget_id = str(widget.get("id") or "")
        if not WIDGET_ID_RE.match(widget_id) or widget_id in seen:
            raise LayoutError(_("Every widget needs a unique id."))
        seen.add(widget_id)
        widget_type = widget.get("type")
        title = " ".join(str(widget.get("title") or "").split())[:MAX_TITLE_LENGTH]
        config = widget.get("config") or {}
        clean_widget_config(widget_type, config)
        refresh = _int(widget.get("refresh_interval") or 0, 0, 3600, _("Refresh interval"))
        clean_widgets.append({"id": widget_id, "type": widget_type, "title": title, "config": config,
                              "refresh_interval": refresh})
        pos = positions.get(widget_id)
        if not isinstance(pos, dict):
            raise LayoutError(_("Every widget needs a position."))
        size = {**FALLBACK_SIZE, **DEFAULT_SIZES.get(widget_type, {})}
        min_w = _int(pos.get("min_w", size["min_w"]), 1, GRID_COLUMNS, "min_w")
        max_w = _int(pos.get("max_w", size["max_w"]), min_w, GRID_COLUMNS, "max_w")
        min_h = _int(pos.get("min_h", size["min_h"]), 1, 20, "min_h")
        max_h = _int(pos.get("max_h", size["max_h"]), min_h, 20, "max_h")
        w = _int(pos.get("w"), min_w, max_w, _("Width"))
        h = _int(pos.get("h"), min_h, max_h, _("Height"))
        x = _int(pos.get("x"), 0, GRID_COLUMNS - w, _("Column"))
        y = _int(pos.get("y"), 0, MAX_GRID_ROWS, _("Row"))
        clean_positions[widget_id] = {"x": x, "y": y, "w": w, "h": h, "min_w": min_w, "min_h": min_h,
                                      "max_w": max_w, "max_h": max_h}
    return clean_widgets, clean_positions


# ------------------------------------------------------------------------------------------------
# Changes (every caller has already checked layout.can_manage(user) where the docstring says so)
# ------------------------------------------------------------------------------------------------


def _check_quota(user):
    if own_layouts(user).count() >= MAX_LAYOUTS_PER_USER:
        raise LayoutError(_("You have reached the limit of %(n)s layouts. Delete one first.") % {"n": MAX_LAYOUTS_PER_USER})


def create_layout(user, name):
    """A new, empty personal layout."""
    _check_quota(user)
    return DashboardLayout.objects.create(owner=user, name=clean_name(name), icon="fas fa-table-columns")


def clone_layout(user, source, name=None):
    """Use Layout / Duplicate: a personal copy of any layout the user can see."""
    if not source.can_view(user):
        raise LayoutError(_("Layout not found."))
    _check_quota(user)
    widgets = copy.deepcopy(source.widgets or [])
    positions = copy.deepcopy(source.layout or {})
    # Fresh widget ids keep the copy independent of the original (and of other copies).
    remap = {w.get("id"): str(uuid.uuid4()) for w in widgets}
    for widget in widgets:
        widget["id"] = remap[widget.get("id")]
    positions = {remap[k]: v for k, v in positions.items() if k in remap}
    if name is None:
        name = source.name if source.is_catalog or source.owner_id != user.id else _("%(name)s (Copy)") % {"name": source.name}
    return DashboardLayout.objects.create(
        owner=user, name=clean_name(name)[:MAX_TITLE_LENGTH], description=source.description, category=source.category,
        icon=source.icon, widgets=widgets, layout=positions, settings=copy.deepcopy(source.settings or {}),
        cloned_from=source,
    )


def rename_layout(layout, name):
    """Owner only."""
    layout.name = clean_name(name)
    layout.save(update_fields=["name", "updated"])
    return layout


def set_shared(layout, shared):
    """Owner only. Unsharing also withdraws it as the global default."""
    layout.is_shared = bool(shared)
    fields = ["is_shared", "updated"]
    if not shared and layout.is_global_default:
        layout.is_global_default = False
        fields.append("is_global_default")
    layout.save(update_fields=fields)
    return layout


def delete_layout(layout):
    """Owner only. People who had it as their default fall back to the global default."""
    layout.delete()


def set_default(user, layout):
    if not layout.can_view(user):
        raise LayoutError(_("Layout not found."))
    DashboardPreference.objects.update_or_create(user=user, defaults={"default_layout": layout})


@transaction.atomic
def set_global_default(layout):
    """Superuser only: the layout everyone without a default of their own sees first."""
    if not (layout.is_catalog or layout.is_shared):
        raise LayoutError(_("Only templates and shared layouts can be the global default."))
    DashboardLayout.objects.filter(is_global_default=True).exclude(pk=layout.pk).update(is_global_default=False)
    if not layout.is_global_default:
        layout.is_global_default = True
        layout.save(update_fields=["is_global_default", "updated"])


def clear_global_default():
    """Superuser only: no global default, so everyone without a default of their own gets the built-in one."""
    DashboardLayout.objects.filter(is_global_default=True).update(is_global_default=False)


def save_layout(layout, widgets, positions, expected_updated=None):
    """Owner only: replace the widgets and positions (edit mode). Refuses a stale edit."""
    if expected_updated and layout.updated.isoformat() != expected_updated:
        raise LayoutError(_("This layout was changed elsewhere. Reload it before saving."))
    layout.widgets, layout.layout = clean_layout(widgets, positions)
    layout.save(update_fields=["widgets", "layout", "updated"])
    return layout


def layout_payload(layout, user, preference=None):
    """The JSON the page script renders (no data, just arrangement and permissions)."""
    default_id = preference.default_layout_id if preference else None
    return {
        "id": layout.pk, "name": layout.name, "description": layout.description, "category": layout.category,
        "icon": layout.icon, "is_catalog": layout.is_catalog, "is_shared": layout.is_shared,
        "is_starter": layout.is_starter, "is_owned": layout.owner_id == user.id,
        "can_manage": layout.can_manage(user) and not customization_locked(user), "is_default": default_id == layout.pk,
        "is_global_default": layout.is_global_default, "widgets": layout.widgets or [], "layout": layout.layout or {},
        "settings": layout.settings or {}, "updated": layout.updated.isoformat() if layout.updated else None,
        "owner": (layout.owner.get_full_name() or layout.owner.username) if layout.owner_id else None,
    }
