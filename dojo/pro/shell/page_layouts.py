"""
Customizable page layouts (P5 5.5 part 2): the store behind the "Page Layout" button on object pages.

A layout arranges the cards one page of ``constants.PAGE_LAYOUT_PAGES`` already renders: their order, width and
height on a 12-column grid, and which are hidden. Personal layouts belong to their owner. Shared layouts can be
published only by superusers and holders of the configuration permission (the same ``can_share`` as saved table
views); anyone may use them.

* The JSON keeps Pro's shape: ``widgets = [{id, type: "card", config: {card}, title, icon}]`` and
  ``layout = {id: {x, y, w, h, min_w, min_h, max_w, max_h}}``, plus ``hidden`` (the cards the layout removed).
  Every write is checked against the page's card registry: unknown keys, cards, types and positions are refused.
  Every read is sanitised for the page: unknown cards are dropped, and registry cards the layout neither shows nor
  hides are appended, so a card the page gains later never disappears.
* A layout stores card keys and positions, never data. The page still renders exactly what its OSS view authorized
  for the viewer; a layout can only reorder, resize or hide those cards, so a shared layout reveals nothing.
* Defaults resolve as in ``defaults``: the user's own choice unless layout customization is restricted for them,
  then their Default Profile's, then the instance's, then the built-in layout (the page as OSS renders it). A
  restricted user cannot create, change or delete layouts, or choose their own default; their personal layouts are
  hidden until the restriction is lifted. Profile and instance defaults are shared layouts only, even for their
  author. The browser's own choice (``localStorage`` ``pageLayout:<page>``, as in Pro) sits above all of these and is
  ignored when it names a layout the viewer may not use.
"""
from __future__ import annotations

import logging
import re

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.urls import reverse
from django.utils.translation import gettext as _

from dojo.pro.shell import defaults, group_sharing
from dojo.pro.shell.constants import (
    MAX_PAGE_LAYOUT_NAME_LENGTH,
    MAX_PAGE_LAYOUT_TITLE_LENGTH,
    MAX_PAGE_LAYOUTS_PER_PAGE,
    MAX_SHARED_PAGE_LAYOUTS_LISTED,
    PAGE_LAYOUT_BUILT_IN,
    PAGE_LAYOUT_COLUMNS,
    PAGE_LAYOUT_MAX_ROWS,
    PAGE_LAYOUT_MAX_Y,
    PAGE_LAYOUT_PAGES,
    PAGE_LAYOUT_PAGES_LATER,
    PAGE_LAYOUT_ROW_PX,
    PAGE_LAYOUT_WIDGET_TYPE,
)

logger = logging.getLogger(__name__)

WIDGET_KEYS = frozenset({"id", "type", "config", "title", "icon"})
POSITION_KEYS = frozenset({"x", "y", "w", "h", "min_w", "min_h", "max_w", "max_h"})
WIDGET_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
START_BLANK = "blank"
START_DEFAULT = "default"


class PageLayoutError(ValueError):

    """A page layout change was refused; ``status`` is the HTTP status the view answers with."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def page_spec(page) -> dict | None:
    return PAGE_LAYOUT_PAGES.get(page) if isinstance(page, str) else None


def can_share(user) -> bool:
    """Superusers and holders of the configuration permission may publish shared layouts (as for table views)."""
    from dojo.pro.shell.table_views import can_share as can_share_views  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return can_share_views(user)


def card_widget_id(card) -> str:
    return f"card-{card}"


# ---------------------------------------------------------------------------
# Shapes
# ---------------------------------------------------------------------------

def _position(card_spec, x, y, w=PAGE_LAYOUT_COLUMNS, h=None) -> dict:
    return {"x": x, "y": y, "w": w, "h": h or card_spec.get("h", 2), "min_w": 1, "min_h": 1,
            "max_w": PAGE_LAYOUT_COLUMNS, "max_h": PAGE_LAYOUT_MAX_ROWS}


def copy_of_default(page) -> dict:
    """The built-in layout as a layout: every card in the page's order, full width, one above the other."""
    cards = page_spec(page)["cards"]
    widgets, layout, y = [], {}, 0
    for key, spec in cards.items():
        widget_id = card_widget_id(key)
        widgets.append({"id": widget_id, "type": PAGE_LAYOUT_WIDGET_TYPE, "config": {"card": key}, "title": None,
                        "icon": None})
        layout[widget_id] = _position(spec, 0, y)
        y += layout[widget_id]["h"]
    return {"widgets": widgets, "layout": layout, "hidden": []}


def blank(page) -> dict:
    """An empty grid: every card hidden, to be added back one by one."""
    return {"widgets": [], "layout": {}, "hidden": list(page_spec(page)["cards"])}


def _int(value, lo, hi, field) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PageLayoutError(_("%(field)s must be a whole number.") % {"field": field})
    if not lo <= value <= hi:
        raise PageLayoutError(_("%(field)s is out of range.") % {"field": field})
    return value


def _clean_title(title) -> str | None:
    if title is None:
        return None
    if not isinstance(title, str):
        raise PageLayoutError(_("A widget title must be text."))
    title = " ".join(title.split())
    if len(title) > MAX_PAGE_LAYOUT_TITLE_LENGTH:
        raise PageLayoutError(_("Use at most %(max)d characters.") % {"max": MAX_PAGE_LAYOUT_TITLE_LENGTH})
    return title or None


def _clean_position(pos) -> dict:
    if not isinstance(pos, dict):
        raise PageLayoutError(_("Every widget needs a position."))
    unknown = set(pos) - POSITION_KEYS
    if unknown:
        raise PageLayoutError(_("Unknown position settings: %(keys)s.") % {"keys": ", ".join(sorted(map(str, unknown)))})
    for required in ("x", "y", "w", "h"):
        if required not in pos:
            raise PageLayoutError(_("Every widget needs a position."))
    x = _int(pos["x"], 0, PAGE_LAYOUT_COLUMNS - 1, "x")
    w = _int(pos["w"], 1, PAGE_LAYOUT_COLUMNS, _("Width"))
    if x + w > PAGE_LAYOUT_COLUMNS:
        raise PageLayoutError(_("Width is out of range."))
    return {"x": x, "y": _int(pos["y"], 0, PAGE_LAYOUT_MAX_Y, "y"), "w": w,
            "h": _int(pos["h"], 1, PAGE_LAYOUT_MAX_ROWS, _("Height")), "min_w": 1, "min_h": 1,
            "max_w": PAGE_LAYOUT_COLUMNS, "max_h": PAGE_LAYOUT_MAX_ROWS}


def clean_content(page, widgets, layout, hidden) -> dict:
    """The content to store, or PageLayoutError. Strict: anything unknown or invalid is refused, not dropped."""
    spec = page_spec(page)
    if spec is None:
        raise PageLayoutError(_("Unknown page."), status=404)
    cards = spec["cards"]
    if not isinstance(widgets, list) or not isinstance(layout, dict) or not isinstance(hidden, list):
        raise PageLayoutError(_("The layout is malformed."))
    if len(widgets) > len(cards):
        raise PageLayoutError(_("A layout shows each card at most once."))
    clean_widgets, clean_layout, shown, ids = [], {}, set(), set()
    for widget in widgets:
        if not isinstance(widget, dict):
            raise PageLayoutError(_("The layout is malformed."))
        unknown = set(widget) - WIDGET_KEYS
        if unknown:
            raise PageLayoutError(_("Unknown widget settings: %(keys)s.") % {"keys": ", ".join(sorted(map(str, unknown)))})
        widget_id = widget.get("id")
        if not isinstance(widget_id, str) or not WIDGET_ID_RE.match(widget_id) or widget_id in ids:
            raise PageLayoutError(_("Every widget needs a unique id."))
        ids.add(widget_id)
        if widget.get("type") != PAGE_LAYOUT_WIDGET_TYPE:
            raise PageLayoutError(_("Unknown widget type."))
        config = widget.get("config")
        if not isinstance(config, dict) or set(config) != {"card"}:
            raise PageLayoutError(_("A widget's settings are malformed."))
        card = config["card"]
        if not isinstance(card, str) or card not in cards:
            raise PageLayoutError(_("Unknown card: %(card)s.") % {"card": str(card)[:50]})
        if card in shown:
            raise PageLayoutError(_("A layout shows each card at most once."))
        shown.add(card)
        if widget.get("icon") not in {None, ""}:
            raise PageLayoutError(_("Widget icons cannot be changed."))
        clean_widgets.append({"id": widget_id, "type": PAGE_LAYOUT_WIDGET_TYPE, "config": {"card": card},
                              "title": _clean_title(widget.get("title")), "icon": None})
        clean_layout[widget_id] = _clean_position(layout.get(widget_id))
    if set(layout) - ids:
        raise PageLayoutError(_("A position names no widget."))
    if any(not isinstance(card, str) for card in hidden) or len(set(hidden)) != len(hidden):
        raise PageLayoutError(_("List each hidden card once."))
    bad = [card for card in hidden if card not in cards]
    if bad:
        raise PageLayoutError(_("Unknown card: %(card)s.") % {"card": bad[0][:50]})
    if shown & set(hidden):
        raise PageLayoutError(_("A card cannot be both shown and hidden."))
    return {"widgets": clean_widgets, "layout": clean_layout, "hidden": list(hidden)}


def content_for(page, layout_obj) -> dict:
    """
    A stored layout as the page applies it. Never raises: unknown cards and malformed entries are dropped, and the
    registry cards the layout neither shows nor hides are appended below, so new cards never disappear.
    """
    cards = page_spec(page)["cards"]
    raw_widgets = layout_obj.widgets if isinstance(layout_obj.widgets, list) else []
    raw_layout = layout_obj.layout if isinstance(layout_obj.layout, dict) else {}
    raw_hidden = layout_obj.hidden if isinstance(layout_obj.hidden, list) else []
    widgets, layout, shown = [], {}, set()
    for widget in raw_widgets:
        if not isinstance(widget, dict) or widget.get("type") != PAGE_LAYOUT_WIDGET_TYPE:
            continue
        config = widget.get("config") if isinstance(widget.get("config"), dict) else {}
        card, widget_id = config.get("card"), widget.get("id")
        if (not isinstance(card, str) or card not in cards or card in shown or not isinstance(widget_id, str)
                or not WIDGET_ID_RE.match(widget_id) or widget_id in layout):
            continue
        try:
            position = _clean_position(raw_layout.get(widget_id))
        except PageLayoutError:
            position = None
        try:
            title = _clean_title(widget.get("title"))
        except PageLayoutError:
            title = None
        shown.add(card)
        widgets.append({"id": widget_id, "type": PAGE_LAYOUT_WIDGET_TYPE, "config": {"card": card}, "title": title,
                        "icon": None})
        layout[widget_id] = position
    bottom = max((p["y"] + p["h"] for p in layout.values() if p), default=0)
    for widget in widgets:  # a malformed position goes to the bottom, full width
        if layout[widget["id"]] is None:
            layout[widget["id"]] = _position(cards[widget["config"]["card"]], 0, bottom)
            bottom += layout[widget["id"]]["h"]
    hidden = [card for card in dict.fromkeys(raw_hidden) if isinstance(card, str) and card in cards and card not in shown]
    for key, spec in cards.items():
        if key not in shown and key not in hidden:
            widget_id = card_widget_id(key)
            while widget_id in layout:
                widget_id += "-x"
            widgets.append({"id": widget_id, "type": PAGE_LAYOUT_WIDGET_TYPE, "config": {"card": key}, "title": None,
                            "icon": None})
            layout[widget_id] = _position(spec, 0, bottom)
            bottom += layout[widget_id]["h"]
    return {"widgets": widgets, "layout": layout, "hidden": hidden}


def item(layout_obj, user, default_id=None, instance_default_id=None) -> dict:
    """One layout for the picker and Manage Layouts, sanitised for the page."""
    mine = layout_obj.owner_id == user.pk
    return {"id": layout_obj.pk, "name": layout_obj.name, "shared": layout_obj.shared, "mine": mine,
            "sharing": group_sharing.describe(layout_obj, user),
            "can_manage": _may_manage(user, layout_obj), "is_default": layout_obj.pk == default_id,
            "is_instance_default": layout_obj.pk == instance_default_id,
            "updated": layout_obj.updated.isoformat() if layout_obj.updated else "",
            **content_for(layout_obj.page_key, layout_obj)}


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def usable_q(user) -> Q:
    """Layouts ``user`` may use: shared ones, and their own unless layout customization is restricted for them."""
    if not defaults._authenticated(user):
        return Q(pk__in=[])
    from dojo.pro.shell.models import PageLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    groups = group_sharing.group_q(PageLayout, user)
    if defaults.is_restricted(user):
        return Q(shared=True) | groups
    return Q(shared=True) | Q(owner=user) | groups


def listing(user, page) -> dict:
    """``{mine, shared}`` model lists for the picker: only layouts ``user`` may use."""
    from dojo.pro.shell.models import PageLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not defaults._authenticated(user):
        return {"mine": [], "shared": []}
    restricted = defaults.is_restricted(user)
    rows = PageLayout.objects.prefetch_related("shared_groups").select_related("owner_group")
    mine = [] if restricted else list(rows.filter(page_key=page, owner=user).order_by("name", "pk"))
    shared = rows.filter(Q(shared=True) | group_sharing.group_q(PageLayout, user), page_key=page)
    if not restricted:
        shared = shared.exclude(owner=user)  # the caller's own shared layouts are listed under "mine"
    return {"mine": mine, "shared": list(shared.order_by("name", "pk")[:MAX_SHARED_PAGE_LAYOUTS_LISTED])}


def usable_layout(user, page, layout_id):
    from dojo.pro.shell.models import PageLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if isinstance(layout_id, bool):
        return None
    try:
        layout_id = int(layout_id)
    except (TypeError, ValueError):
        return None
    return PageLayout.objects.filter(usable_q(user), page_key=page, pk=layout_id).first()


def resolve_default(user, page) -> tuple[object | None, str]:
    """(the default layout ``user`` gets for ``page``, its source); (None, built-in) when none applies. One query."""
    from dojo.pro.shell.models import PageLayoutDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not defaults._authenticated(user):
        return None, defaults.SOURCE_BUILT_IN
    state = defaults.effective(user)
    scope = Q(user__isnull=True, profile__isnull=True)
    if not state["restricted"]:
        scope |= Q(user=user)
    if state["profile"]:
        scope |= Q(profile_id=state["profile"]["pk"])
    by_source = {}
    for row in PageLayoutDefault.objects.filter(scope, page_key=page).select_related("layout"):
        source = (defaults.SOURCE_USER if row.user_id else defaults.SOURCE_PROFILE if row.profile_id
                  else defaults.SOURCE_INSTANCE)
        by_source[source] = row.layout
    for source in (defaults.SOURCE_USER, defaults.SOURCE_PROFILE, defaults.SOURCE_INSTANCE):
        layout = by_source.get(source)
        # Instance and profile defaults must be shared layouts; only the user's own choice may be their personal one.
        own = (source == defaults.SOURCE_USER and layout is not None and not state["restricted"]
               and (layout.owner_id == user.pk or group_sharing.shared_with_member(layout, user)))
        if layout is not None and layout.page_key == page and (layout.shared or own):
            return layout, source
    return None, defaults.SOURCE_BUILT_IN


def instance_default_id(page) -> int | None:
    from dojo.pro.shell.models import PageLayoutDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    return (PageLayoutDefault.objects.filter(page_key=page, user__isnull=True, profile__isnull=True,
                                             layout__shared=True)
            .values_list("layout_id", flat=True).first())


def picker_context(request, page) -> dict:
    """The "Page Layout" button, popover and dialogs for ``page`` (the partial's context and the page's config)."""
    spec = page_spec(page)
    user = request.user
    data = listing(user, page)
    default_layout, default_source = resolve_default(user, page)
    default_id = default_layout.pk if default_layout is not None else None
    instance_id = instance_default_id(page) if user.is_superuser else None
    mine = [item(layout, user, default_id, instance_id) for layout in data["mine"]]
    shared = [item(layout, user, default_id, instance_id) for layout in data["shared"]]
    # The resolved default may be a layout not listed (a shared one past the listing cap): include it so it applies.
    listed = {entry["id"] for entry in (*mine, *shared)}
    extra = [item(default_layout, user, default_id, instance_id)] if default_id and default_id not in listed else []
    restricted = defaults.is_restricted(user)
    every = [*mine, *shared, *extra]
    return {
        "page": page,
        "page_label": spec["label"],
        "mine": mine,
        "shared": [*shared, *extra],
        "restricted": restricted,
        "restricted_message": defaults.RESTRICTED_MESSAGE,
        "can_share": can_share(user) and not restricted,
        "groups_available": group_sharing.available(),
        "share_groups": group_sharing.share_choices(user),
        "transfer_groups": group_sharing.transfer_choices(user),
        "is_superuser": bool(user.is_superuser),
        "default_id": default_id,
        "default_source": default_source,
        "personal_name": _("My %(page)s Layout") % {"page": spec["label"]},
        "cards": [{"key": key, "label": card["label"]} for key, card in spec["cards"].items()],
        "config": {
            "page": page,
            "endpoint": reverse("pro_page_layouts", args=[page]),
            "defaultEndpoint": reverse("pro_page_layout_default", args=[page]),
            "instanceDefaultEndpoint": reverse("pro_page_layout_instance_default", args=[page]),
            "storageKey": f"pageLayout:{page}",
            "builtIn": PAGE_LAYOUT_BUILT_IN,
            "columns": PAGE_LAYOUT_COLUMNS,
            "rowPx": PAGE_LAYOUT_ROW_PX,
            "maxRows": PAGE_LAYOUT_MAX_ROWS,
            "cards": {key: {"label": card["label"], "icon": card["icon"], "h": card.get("h", 2)}
                      for key, card in spec["cards"].items()},
            "layouts": {str(entry["id"]): {key: entry[key] for key in ("name", "shared", "mine", "can_manage",
                                                                       "widgets", "layout", "hidden")}
                        for entry in every},
            "defaultId": default_id,
            "restricted": restricted,
            "gridClass": spec.get("grid_class", ""),
            "messages": {
                "default": _("Default"),
                "saved": _("Layout saved."),
                "failed": _("Request failed."),
                "nameRequired": _("Layout Name is required."),
                "removeTitle": _("Remove Widget"),
                "removeText": _('Remove the "%(name)s" widget from this layout?'),
                "remove": _("Remove"),
                "deleteTitle": _("Delete Layout"),
                "deleteText": _('Delete the "%(name)s" layout? This cannot be undone.'),
                "delete": _("Delete"),
                "copyOf": _("Copy of %(name)s"),
                "configure": _("Configure Widget"),
                "removeWidget": _("Remove Widget"),
                "add": _("Add"),
                "notShown": _("Not shown for this %(record)s: the page has nothing to show in this card.")
                % {"record": spec["label"].lower()},
                "notOnPage": _("Not on this record"),
                "empty": _("This layout shows no cards. Choose Edit Layout, then Add Widget."),
                "emptyEditing": _("This layout is empty. Use Add Widget to place cards."),
                "titleHelp": _('Leave empty to use the card\'s own title, "%(name)s".'),
                "moveHint": _("Drag to move. Alt+Arrow keys move, Alt+Shift+Arrow keys resize."),
            },
        },
    }


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

def _check_writable(user) -> None:
    if not defaults._authenticated(user):
        raise PageLayoutError(_("Sign in to save page layouts."), status=403)
    if defaults.is_restricted(user):
        raise PageLayoutError(str(defaults.RESTRICTED_MESSAGE), status=403)


def _check_page(page) -> dict:
    spec = page_spec(page)
    if spec is None:
        raise PageLayoutError(_("Unknown page."), status=404)
    return spec


def _clean_name(name) -> str:
    name = " ".join(name.split()) if isinstance(name, str) else ""
    if not name:
        raise PageLayoutError(_("Layout Name is required."))
    if len(name) > MAX_PAGE_LAYOUT_NAME_LENGTH:
        raise PageLayoutError(_("Use at most %(max)d characters.") % {"max": MAX_PAGE_LAYOUT_NAME_LENGTH})
    return name


def _check_share(user, shared) -> None:
    if not isinstance(shared, bool):
        raise PageLayoutError(_("Shared must be true or false."))
    if shared and not can_share(user):
        raise PageLayoutError(_("Only administrators can publish shared layouts."), status=403)


def _save_new(user, page, name, content, *, shared):
    from dojo.pro.shell.models import PageLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if PageLayout.objects.filter(owner=user, page_key=page).count() >= MAX_PAGE_LAYOUTS_PER_PAGE:
        raise PageLayoutError(_("You can save at most %(max)d layouts per page.") % {"max": MAX_PAGE_LAYOUTS_PER_PAGE})
    try:
        with transaction.atomic():
            layout = PageLayout.objects.create(page_key=page, name=name, owner=user, shared=shared, **content)
    except IntegrityError:
        raise PageLayoutError(_("Could not create the layout. Try a different name.")) from None
    logger.info("Page layout %s (%s, shared=%s) created by user %s", layout.pk, page, shared, user.pk)
    return layout


def create_layout(user, page, *, name, start=START_DEFAULT, shared=False):
    """A new layout of ``page``: a copy of the built-in layout, or ``start="blank"`` for an empty grid."""
    _check_writable(user)
    _check_page(page)
    _check_share(user, shared)
    if start not in {START_BLANK, START_DEFAULT}:
        raise PageLayoutError(_("Start from a blank layout or a copy of the default."))
    content = blank(page) if start == START_BLANK else copy_of_default(page)
    return _save_new(user, page, _clean_name(name), content, shared=shared)


def clone_layout(user, source, *, name):
    """A personal copy of ``source`` (a layout the caller may use), owned by the caller."""
    _check_writable(user)
    content = content_for(source.page_key, source)
    return _save_new(user, source.page_key, _clean_name(name), content, shared=False)


def _is_manager(user, layout) -> bool:
    """The owner (or, once transferred, the owning group's Owners and Maintainers) and superusers."""
    if group_sharing.group_managed(layout):
        return group_sharing.can_edit_group(user, layout.owner_group_id)
    return layout.owner_id == user.pk or user.is_superuser


def _may_manage(user, layout) -> bool:
    if not defaults._authenticated(user) or defaults.is_restricted(user):
        return False
    if not _is_manager(user, layout):
        return False
    return not layout.shared or can_share(user)


def _check_owner(user, layout) -> None:
    _check_writable(user)
    if not _is_manager(user, layout):
        if group_sharing.group_managed(layout):
            raise PageLayoutError(_("Only the owning group's Owners and Maintainers can change this layout."),
                                  status=403)
        raise PageLayoutError(_("Only the owner or a superuser can change this layout."), status=403)
    if layout.shared and not can_share(user):
        raise PageLayoutError(_("Only administrators can change shared layouts."), status=403)


def update_layout(user, layout, *, name=None, shared=None, content=None, visible=None, groups=None,
                  owner_group=None):
    """
    Rename, share or unshare, or save the arrangement (``content``: ``{widgets, layout, hidden}``). In RBAC mode,
    ``visible`` (me, groups or everyone, with ``groups``) sets Visible To and ``owner_group`` transfers it.
    """
    _check_owner(user, layout)
    if shared is not None:
        _check_share(user, shared)
        layout.shared = shared
    shared_groups = None
    if visible is not None:
        shared_groups = group_sharing.apply_visibility(user, layout, visible, groups, PageLayoutError, _check_share)
    if owner_group is not None:
        group_sharing.transfer(user, layout, owner_group, PageLayoutError)
    if name is not None:
        layout.name = _clean_name(name)
    if content is not None:
        if not isinstance(content, dict) or set(content) != {"widgets", "layout", "hidden"}:
            raise PageLayoutError(_("Send the widgets, their positions and the hidden cards together."))
        cleaned = clean_content(layout.page_key, content["widgets"], content["layout"], content["hidden"])
        layout.widgets, layout.layout, layout.hidden = cleaned["widgets"], cleaned["layout"], cleaned["hidden"]
    try:
        with transaction.atomic():
            layout.save()
            if shared_groups is not None:
                layout.shared_groups.set(shared_groups)
    except IntegrityError:
        raise PageLayoutError(_("You already have a layout with this name.")) from None
    logger.info("Page layout %s (%s, shared=%s) changed by user %s", layout.pk, layout.page_key, layout.shared,
                user.pk)
    return layout


def delete_layout(user, layout) -> None:
    _check_owner(user, layout)
    logger.info("Page layout %s (%s) deleted by user %s", layout.pk, layout.page_key, user.pk)
    layout.delete()


def set_user_default(user, page, layout_id) -> None:
    """Choose (or, with no ``layout_id``, clear) the caller's own default layout of ``page``."""
    from dojo.pro.shell.models import PageLayoutDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    _check_writable(user)
    _check_page(page)
    if layout_id in {None, ""}:
        PageLayoutDefault.objects.filter(page_key=page, user=user).delete()
        return
    layout = usable_layout(user, page, layout_id)
    if layout is None:
        raise PageLayoutError(_("Unknown layout."), status=404)
    PageLayoutDefault.objects.update_or_create(page_key=page, user=user,
                                               defaults={"layout": layout, "updated_by": user})


def set_instance_default(user, page, layout_id) -> None:
    """Superusers: make a shared layout the instance default of ``page``, or clear it (no ``layout_id``)."""
    _check_page(page)
    if not getattr(user, "is_superuser", False):
        raise PageLayoutError(_("Only a superuser can change the defaults."), status=403)
    if layout_id in {None, ""}:
        save_scope_defaults(user, {page: None})
        return
    try:
        cleaned = clean_scope_defaults({page: layout_id})
    except defaults.DefaultsError as e:
        raise PageLayoutError(str(e)) from None
    save_scope_defaults(user, cleaned)


# ---------------------------------------------------------------------------
# Instance and profile defaults (superusers, through ``defaults``)
# ---------------------------------------------------------------------------

def default_choices() -> list[dict]:
    """Per registered page: ``{key, label, layouts}`` with the shared layouts a superuser may make its default."""
    from dojo.pro.shell.models import PageLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    by_page: dict[str, list] = {key: [] for key in PAGE_LAYOUT_PAGES}
    for layout in PageLayout.objects.filter(shared=True, page_key__in=list(PAGE_LAYOUT_PAGES)).order_by("name", "pk"):
        by_page[layout.page_key].append(layout)
    return [{"key": key, "label": spec["label"], "layouts": by_page[key]} for key, spec in PAGE_LAYOUT_PAGES.items()]


def later_pages() -> tuple:
    """Object pages Pro offers that have no registry entry yet: none since part 3 (all six are registered)."""
    return PAGE_LAYOUT_PAGES_LATER


def scope_defaults(profile=None) -> dict[str, int]:
    """``{page: layout id}`` of the instance (no ``profile``) or a profile."""
    from dojo.pro.shell.models import PageLayoutDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    rows = PageLayoutDefault.objects.filter(user__isnull=True)
    rows = rows.filter(profile=profile) if profile is not None else rows.filter(profile__isnull=True)
    return dict(rows.values_list("page_key", "layout_id"))


def clean_scope_defaults(raw) -> dict[str, int | None]:
    """``{page: "id" or ""}`` from a defaults form into ``{page: layout id or None}``; only shared layouts."""
    from dojo.pro.shell.models import PageLayout  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not isinstance(raw, dict):
        raise defaults.DefaultsError(_("Unknown page layout."), field="page_layouts")
    cleaned = {}
    for page, value in raw.items():
        if page not in PAGE_LAYOUT_PAGES:
            raise defaults.DefaultsError(_("Unknown page."), field="page_layouts")
        if value in {None, ""}:
            cleaned[page] = None
            continue
        if isinstance(value, bool) or not str(value).isdigit() or not PageLayout.objects.filter(
                pk=int(value), page_key=page, shared=True).exists():
            raise defaults.DefaultsError(
                _("Choose a shared layout for the %(page)s page.") % {"page": PAGE_LAYOUT_PAGES[page]["label"]},
                field="page_layouts")
        cleaned[page] = int(value)
    return cleaned


def save_scope_defaults(user, cleaned: dict[str, int | None], profile=None) -> None:
    from dojo.pro.shell.models import PageLayoutDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not getattr(user, "is_superuser", False):
        raise defaults.DefaultsError(_("Only a superuser can change the defaults."))
    for page, layout_id in cleaned.items():
        rows = PageLayoutDefault.objects.filter(page_key=page, user__isnull=True)
        rows = rows.filter(profile=profile) if profile is not None else rows.filter(profile__isnull=True)
        if layout_id is None:
            rows.delete()
        elif not rows.update(layout_id=layout_id, updated_by=user):
            PageLayoutDefault.objects.create(page_key=page, layout_id=layout_id, profile=profile, updated_by=user)
