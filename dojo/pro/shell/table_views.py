"""
Saved table views (P5 5.5): the store behind the "Default" picker on Pro tables.

A view keeps the columns (visible, in order), row density and query string (sort and filters) of one table in
``constants.TABLES``. Personal views belong to their owner. Shared views can be published only by superusers and
holders of the configuration permission ``TABLE_VIEW_SHARE_PERMISSION``; anyone may use them.

* Every write validates the state against the table's registry: unknown state keys, columns, query parameters and
  sort keys are refused, values are type-checked, and object references (assets, organizations, users, ...) must
  be ones the author can see.
* A shared view never reveals what its viewer cannot see. Applying it is a navigation to the page with the view's
  query, so the page re-runs its own authorized query for the viewer. Before a view's query is rendered for a
  viewer, ``state_for`` re-validates it: parameters and columns no longer in the registry are dropped, and object
  references (ids, and the text filters that match object names) the viewer cannot see are dropped too, so their
  ids or names never reach the page. The list only offers views the viewer may use.
* Defaults resolve as in ``defaults``: the user's own choice unless layout customization is restricted for them,
  then their Default Profile's, then the instance's, then the built-in layout. A restricted user cannot create,
  change or delete views, or choose their own default, and their personal views are hidden until the restriction
  is lifted. Profile and instance defaults are shared views only.
"""
from __future__ import annotations

import datetime
import functools
import logging
import math
from urllib.parse import parse_qsl, urlencode, urlsplit

from crum import impersonate
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import HttpResponseRedirect
from django.urls import reverse
from django.utils.translation import gettext as _

from dojo.pro.shell import defaults, group_sharing
from dojo.pro.shell.constants import (
    MAX_SHARED_TABLE_VIEWS_LISTED,
    MAX_TABLE_VIEW_NAME_LENGTH,
    MAX_TABLE_VIEW_QUERY_LENGTH,
    MAX_TABLE_VIEW_QUERY_PAIRS,
    MAX_TABLE_VIEW_VALUE_LENGTH,
    MAX_TABLE_VIEWS_PER_TABLE,
    TABLE_VIEW_BUILT_IN,
    TABLE_VIEW_DENSITIES,
    TABLE_VIEW_PARAM,
    TABLE_VIEW_SHARE_PERMISSION,
    TABLES,
)

logger = logging.getLogger(__name__)

STATE_KEYS = frozenset({"columns", "density", "query"})
SORT_PARAM = "o"
# Parameters a page reads that are navigation, not view state: dropped silently from a stored query.
TRANSIENT_PARAMS = frozenset({"page", TABLE_VIEW_PARAM})
BOOL_VALUES = frozenset({"true", "false", "1"})
OPS = frozenset({"eq", "ne", "gt", "gte", "lt", "lte", "on", "before", "after"})
MODES = frozenset({"include", "exclude"})
ID_KINDS = frozenset({"product", "product_type", "user", "test_type", "environment", "connector"})
NAME_KINDS = frozenset({"engagement_name", "test_tag", "ra_host", "ra_accepted_by"})


class TableViewError(ValueError):

    """A table view change was refused; ``status`` is the HTTP status the view answers with."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def table_spec(table) -> dict | None:
    return TABLES.get(table) if isinstance(table, str) else None


def can_share(user) -> bool:
    """Superusers and holders of the configuration permission may publish shared views."""
    from dojo.authorization.authorization import user_has_configuration_permission  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not defaults._authenticated(user):
        return False
    return bool(user.is_superuser or user_has_configuration_permission(user, TABLE_VIEW_SHARE_PERMISSION))


# ---------------------------------------------------------------------------
# Value checks
# ---------------------------------------------------------------------------

def _valid_value(kind, value: str) -> bool:
    if len(value) > MAX_TABLE_VIEW_VALUE_LENGTH:
        return False
    if isinstance(kind, tuple):
        return value in kind
    if kind in ID_KINDS or kind == "int":
        return value.isdigit() and 0 < len(value) <= 12
    if kind == "number":
        try:
            return math.isfinite(float(value))
        except ValueError:
            return False
    if kind == "date":
        try:
            datetime.date.fromisoformat(value)
        except ValueError:
            return False
        return True
    if kind == "bool":
        return value in BOOL_VALUES
    if kind == "op":
        return value in OPS
    if kind == "mode":
        return value in MODES
    return kind in {"text", *NAME_KINDS}


def _pairs(raw) -> list[tuple[str, str]]:
    """The (key, value) pairs of a stored query string. Refuses anything that is more than a query string."""
    if not isinstance(raw, str) or len(raw) > MAX_TABLE_VIEW_QUERY_LENGTH:
        raise TableViewError(_("The query is too long."))
    raw = raw.removeprefix("?")
    if raw.startswith("/") or "://" in raw or "?" in raw or "#" in raw or urlsplit(raw).netloc:
        raise TableViewError(_("Store only the query string of the page."))
    try:
        pairs = parse_qsl(raw, keep_blank_values=False, max_num_fields=MAX_TABLE_VIEW_QUERY_PAIRS + 10)
    except ValueError:
        raise TableViewError(_("The query has too many parameters.")) from None
    pairs = [(key, value) for key, value in pairs if key not in TRANSIENT_PARAMS]
    if len(pairs) > MAX_TABLE_VIEW_QUERY_PAIRS:
        raise TableViewError(_("The query has too many parameters."))
    return pairs


def _kind(spec, key):
    if key == SORT_PARAM:
        return tuple(sorts for s in spec["sorts"] for sorts in (s, f"-{s}"))
    return spec["params"].get(key)


# ---------------------------------------------------------------------------
# What a viewer may see
# ---------------------------------------------------------------------------

def _visible_ids(user, kind, ids) -> set[str]:
    """The subset of ``ids`` (strings) of ``kind`` that ``user`` may see. One query per kind."""
    from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.archived import live  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import, avoids circular dependency
    numbers = sorted({int(i) for i in ids if i.isdigit()})
    if not numbers or not defaults._authenticated(user):
        return set()
    if kind == "product":
        found = live(get_authorized_products(Permissions.Product_View, user)).filter(id__in=numbers)
    elif kind == "product_type":
        from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415 -- lazy import, avoids circular dependency
        with impersonate(user):
            found = get_authorized_product_types(Permissions.Product_Type_View).filter(id__in=numbers)
            return {str(pk) for pk in found.values_list("id", flat=True)}
    elif kind == "user":
        from dojo.user.queries import get_authorized_users  # noqa: PLC0415 -- lazy import, avoids circular dependency
        found = get_authorized_users(Permissions.Product_View, user=user).filter(id__in=numbers)
    elif kind == "test_type":
        from dojo.models import Test_Type  # noqa: PLC0415 -- lazy import, avoids circular dependency
        found = Test_Type.objects.filter(id__in=numbers)
    elif kind == "environment":
        from dojo.models import Development_Environment  # noqa: PLC0415 -- lazy import, avoids circular dependency
        found = Development_Environment.objects.filter(id__in=numbers)
    elif kind == "connector":
        from django.apps import apps  # noqa: PLC0415 -- optional app
        try:
            record = apps.get_model("pro_connectors", "UpstreamRecord")
        except LookupError:
            return set()
        products = live(get_authorized_products(Permissions.Product_View, user)).values("id")
        return {str(pk) for pk in record.objects.filter(connector_id__in=numbers, product__in=products)
                .values_list("connector_id", flat=True).distinct()}
    else:
        return set()
    return {str(pk) for pk in found.values_list("id", flat=True)}


def _name_matches(user, kind, value) -> bool:
    """Whether a text filter that matches object names finds anything in the viewer's own table."""
    from dojo.pro.explorer import queries  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.explorer.filtering import Condition  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not defaults._authenticated(user):
        return False
    if kind in {"engagement_name", "test_tag"}:
        field = "engagement" if kind == "engagement_name" else "tags"
        rows, _order = queries.all_test_rows(user, conditions=[Condition(field, "contains", value)])
    elif kind in {"ra_host", "ra_accepted_by"}:
        field = "host" if kind == "ra_host" else "accepted_by"
        rows, _order = queries.risk_acceptance_rows(user, conditions=[Condition(field, "contains", value)])
    else:
        return False
    return rows.order_by().exists()


class _Visibility:

    """Memoised answers to "may this viewer see these references" for one listing: one query per kind/value."""

    def __init__(self, user):
        self.user = user
        self.ids: dict[str, set[str]] = {}
        self.checked: dict[str, set[str]] = {}
        self.names: dict[tuple[str, str], bool] = {}

    def prime(self, wanted: dict[str, set[str]]):
        for kind, ids in wanted.items():
            missing = ids - self.checked.get(kind, set())
            if missing:
                self.checked.setdefault(kind, set()).update(missing)
                self.ids.setdefault(kind, set()).update(_visible_ids(self.user, kind, missing))

    def sees(self, kind, value) -> bool:
        if kind in ID_KINDS:
            return value in self.ids.get(kind, set())
        if kind in NAME_KINDS:
            key = (kind, value)
            if key not in self.names:
                self.names[key] = _name_matches(self.user, kind, value)
            return self.names[key]
        return True


# ---------------------------------------------------------------------------
# Validation (writes) and sanitising (reads)
# ---------------------------------------------------------------------------

def clean_state(table, state, user) -> dict:
    """The state to store, or TableViewError. Strict: anything unknown or invalid is refused, not dropped."""
    spec = table_spec(table)
    if spec is None:
        raise TableViewError(_("Unknown table."), status=404)
    if not isinstance(state, dict):
        raise TableViewError(_("A view's state must be an object."))
    unknown = set(state) - STATE_KEYS
    if unknown:
        raise TableViewError(_("Unknown view settings: %(keys)s.") % {"keys": ", ".join(sorted(map(str, unknown)))})
    columns = state.get("columns")
    if (not isinstance(columns, list) or not columns or len(columns) > len(spec["columns"])
            or any(not isinstance(c, str) for c in columns) or len(set(columns)) != len(columns)):
        raise TableViewError(_("Choose at least one column, each once."))
    bad = [c for c in columns if c not in spec["columns"]]
    if bad:
        raise TableViewError(_("Unknown columns: %(keys)s.") % {"keys": ", ".join(bad[:10])})
    density = state.get("density") or TABLE_VIEW_DENSITIES[0]
    if density not in TABLE_VIEW_DENSITIES:
        raise TableViewError(_("Unknown row density."))
    pairs = _pairs(state.get("query") or "")
    wanted: dict[str, set[str]] = {}
    for key, value in pairs:
        kind = _kind(spec, key)
        if kind is None:
            raise TableViewError(_("Unknown filter: %(key)s.") % {"key": key[:50]})
        if not _valid_value(kind, value):
            raise TableViewError(_("Invalid value for %(key)s.") % {"key": key})
        if kind in ID_KINDS:
            wanted.setdefault(kind, set()).add(value)
    seen = _Visibility(user)
    seen.prime(wanted)
    for key, value in pairs:
        kind = _kind(spec, key)
        if kind in ID_KINDS and not seen.sees(kind, value):
            # The same answer whether the object does not exist or the author may not see it.
            raise TableViewError(_("Invalid value for %(key)s.") % {"key": key})
    return {"columns": columns, "density": density, "query": urlencode(pairs)}


def _sanitize(spec, state, seen: _Visibility) -> tuple[dict, bool]:
    """(state for the viewer, whether anything was dropped). Never raises: a stale view degrades."""
    state = state if isinstance(state, dict) else {}
    raw_columns = state.get("columns") if isinstance(state.get("columns"), list) else []
    columns = [c for c in dict.fromkeys(raw_columns) if isinstance(c, str) and c in spec["columns"]]
    dropped = len(columns) != len(raw_columns)
    density = state.get("density") if state.get("density") in TABLE_VIEW_DENSITIES else TABLE_VIEW_DENSITIES[0]
    try:
        pairs = _pairs(state.get("query") or "")
    except TableViewError:
        pairs, dropped = [], True
    kept = []
    for key, value in pairs:
        kind = _kind(spec, key)
        if kind is not None and _valid_value(kind, value) and seen.sees(kind, value):
            kept.append((key, value))
        else:
            dropped = True
    return {"columns": columns or list(spec["columns"]), "density": density, "query": urlencode(kept)}, dropped


def _wanted(spec, views) -> dict[str, set[str]]:
    wanted: dict[str, set[str]] = {}
    for view in views:
        state = view.state if isinstance(view.state, dict) else {}
        try:
            pairs = _pairs(state.get("query") or "")
        except TableViewError:
            continue
        for key, value in pairs:
            kind = _kind(spec, key)
            if kind in ID_KINDS:
                wanted.setdefault(kind, set()).add(value)
    return wanted


def state_for(views, user, table) -> list[dict]:
    """Each view as its viewer may see it: ``{id, name, shared, mine, columns, density, query, partial}``."""
    spec = table_spec(table)
    views = list(views)
    seen = _Visibility(user)
    seen.prime(_wanted(spec, views))
    result = []
    for view in views:
        state, dropped = _sanitize(spec, view.state, seen)
        result.append({"id": view.pk, "name": view.name, "shared": view.shared, "mine": view.owner_id == user.pk,
                       "sharing": group_sharing.describe(view, user), "can_manage": _may_manage(user, view),
                       "updated": view.updated.isoformat() if view.updated else "", "partial": dropped, **state})
    return result


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def usable_q(user) -> Q:
    """Views ``user`` may use: shared ones, and their own unless layout customization is restricted for them."""
    if not defaults._authenticated(user):
        return Q(pk__in=[])
    from dojo.pro.shell.models import TableView  # noqa: PLC0415 -- lazy import, avoids circular dependency
    groups = group_sharing.group_q(TableView, user)
    if defaults.is_restricted(user):
        return Q(shared=True) | groups
    return Q(shared=True) | Q(owner=user) | groups


def listing(user, table) -> dict:
    """``{mine, shared}`` for the picker: only views ``user`` may use, each sanitised for them."""
    from dojo.pro.shell.models import TableView  # noqa: PLC0415 -- lazy import, avoids circular dependency
    restricted = defaults.is_restricted(user)
    rows = TableView.objects.prefetch_related("shared_groups").select_related("owner_group")
    mine = [] if restricted else list(rows.filter(table=table, owner=user).order_by("name", "pk"))
    shared = rows.filter(Q(shared=True) | group_sharing.group_q(TableView, user), table=table)
    if not restricted:
        shared = shared.exclude(owner=user)  # the caller's own shared views are listed under "mine"
    shared = list(shared.order_by("name", "pk")[:MAX_SHARED_TABLE_VIEWS_LISTED])
    items = state_for([*mine, *shared], user, table)
    return {"mine": items[:len(mine)], "shared": items[len(mine):]}


def usable_view(user, table, view_id):
    from dojo.pro.shell.models import TableView  # noqa: PLC0415 -- lazy import, avoids circular dependency
    try:
        view_id = int(view_id)
    except (TypeError, ValueError):
        return None
    return TableView.objects.filter(usable_q(user), table=table, pk=view_id).first()


def resolve_default(user, table) -> tuple[object | None, str]:
    """(the default view ``user`` gets for ``table``, its source); (None, built-in) when none applies. One query."""
    from dojo.pro.shell.models import TableViewDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not defaults._authenticated(user):
        return None, defaults.SOURCE_BUILT_IN
    state = defaults.effective(user)
    scope = Q(user__isnull=True, profile__isnull=True)
    if not state["restricted"]:
        scope |= Q(user=user)
    if state["profile"]:
        scope |= Q(profile_id=state["profile"]["pk"])
    rows = list(TableViewDefault.objects.filter(scope, table=table).select_related("view"))
    by_source = {}
    for row in rows:
        source = (defaults.SOURCE_USER if row.user_id else defaults.SOURCE_PROFILE if row.profile_id
                  else defaults.SOURCE_INSTANCE)
        by_source[source] = row.view
    for source in (defaults.SOURCE_USER, defaults.SOURCE_PROFILE, defaults.SOURCE_INSTANCE):
        view = by_source.get(source)
        # Instance and profile defaults must be shared views; only the user's own choice may be their personal view.
        own = (source == defaults.SOURCE_USER and view is not None and not state["restricted"]
               and (view.owner_id == user.pk or group_sharing.shared_with_member(view, user)))
        if view is not None and view.table == table and (view.shared or own):
            return view, source
    return None, defaults.SOURCE_BUILT_IN


def view_url(path, view_id, query) -> str:
    query = f"{query}&" if query else ""
    return f"{path}?{query}{TABLE_VIEW_PARAM}={view_id}"


def default_redirect(request, table) -> str | None:
    """
    Where a GET of a table page should go to apply a view, or None to render it as asked:
    a bare page URL gets the viewer's default view, and ``?tv=<id>`` alone gets that view's query. Never loops:
    a view whose query is empty for the viewer leaves the page as it is.
    """
    if request.method != "GET" or request.headers.get("HX-Request") or not defaults._authenticated(request.user):
        return None
    keys = set(request.GET.keys())
    if not keys:
        view, _source = resolve_default(request.user, table)
    elif keys == {TABLE_VIEW_PARAM} and request.GET.get(TABLE_VIEW_PARAM, "").isdigit():
        view = usable_view(request.user, table, request.GET[TABLE_VIEW_PARAM])
        if view is None:
            return None
    else:
        return None
    if view is None:
        return None
    item = state_for([view], request.user, table)[0]
    if keys and not item["query"]:
        return None
    return view_url(request.path, view.pk, item["query"])


def with_table_views(table):
    """Decorate a table page: apply the viewer's default view, or a ``?tv=<id>`` link's view, by redirect."""
    if table not in TABLES:
        msg = f"Unregistered table {table!r}"
        raise ValueError(msg)

    def decorator(view_func):
        @functools.wraps(view_func)
        def wrapper(request, *args, **kwargs):
            target = default_redirect(request, table)
            if target is not None:
                return HttpResponseRedirect(target)
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator


def picker_context(request, table) -> dict:
    """The "Default" picker for ``table`` on the current page (the partial's context)."""
    spec = table_spec(table)
    user = request.user
    data = listing(user, table)
    raw = request.GET.get(TABLE_VIEW_PARAM, "")
    every = [*data["mine"], *data["shared"]]
    active = next((item for item in every if raw.isdigit() and item["id"] == int(raw)), None)
    if active is None and raw.isdigit():
        view = usable_view(user, table, raw)
        if view is not None:
            active = state_for([view], user, table)[0]
    default_view, default_source = resolve_default(user, table)
    for item in every:
        item["href"] = view_url(request.path, item["id"], item["query"])
    restricted = defaults.is_restricted(user)
    return {
        "table": table,
        "active": active,
        "built_in": raw == TABLE_VIEW_BUILT_IN,
        "mine": data["mine"],
        "shared": data["shared"],
        "restricted": restricted,
        "restricted_message": defaults.RESTRICTED_MESSAGE,
        "can_share": can_share(user) and not restricted,
        "groups_available": group_sharing.available(),
        "share_groups": group_sharing.share_choices(user),
        "transfer_groups": group_sharing.transfer_choices(user),
        "default_id": default_view.pk if default_view is not None else None,
        "default_source": default_source,
        "built_in_href": f"{request.path}?{TABLE_VIEW_PARAM}={TABLE_VIEW_BUILT_IN}",
        "config": {
            "key": table,
            "endpoint": reverse("pro_table_views", args=[table]),
            "defaultEndpoint": reverse("pro_table_view_default", args=[table]),
            "storage": {"kind": spec["storage"][0], "table": spec["storage"][1]},
            "columns": list(spec["columns"]),
            "active": ({"id": active["id"], "updated": active["updated"], "columns": active["columns"],
                        "density": active["density"]} if active else None),
            "views": {str(item["id"]): {"columns": item["columns"], "density": item["density"],
                                        "updated": item["updated"], "sharing": item["sharing"]} for item in every},
            "path": request.path,
            "builtIn": raw == TABLE_VIEW_BUILT_IN,
        },
    }


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

def _check_writable(user) -> None:
    if not defaults._authenticated(user):
        raise TableViewError(_("Sign in to save table views."), status=403)
    if defaults.is_restricted(user):
        raise TableViewError(str(defaults.RESTRICTED_MESSAGE), status=403)


def _clean_name(name) -> str:
    name = " ".join(name.split()) if isinstance(name, str) else ""
    if not name:
        raise TableViewError(_("A view needs a name."))
    if len(name) > MAX_TABLE_VIEW_NAME_LENGTH:
        raise TableViewError(_("Use at most %(max)d characters.") % {"max": MAX_TABLE_VIEW_NAME_LENGTH})
    return name


def _check_share(user, shared) -> None:
    if shared and not can_share(user):
        raise TableViewError(_("Only administrators can publish shared views."), status=403)


def create_view(user, table, *, name, shared=False, state, visible=None, groups=None):
    """A new view; in RBAC mode ``visible`` (me, groups with ``groups``, or everyone) replaces ``shared``."""
    from dojo.pro.shell.models import TableView  # noqa: PLC0415 -- lazy import, avoids circular dependency
    _check_writable(user)
    if table_spec(table) is None:
        raise TableViewError(_("Unknown table."), status=404)
    if not isinstance(shared, bool):
        raise TableViewError(_("Shared must be true or false."))
    _check_share(user, shared)
    shared_groups = []
    if visible is not None:
        probe = TableView(shared=shared)
        shared_groups = group_sharing.apply_visibility(user, probe, visible, groups, TableViewError, _check_share)
        shared = probe.shared
    name = _clean_name(name)
    state = clean_state(table, state, user)
    if TableView.objects.filter(owner=user, table=table).count() >= MAX_TABLE_VIEWS_PER_TABLE:
        raise TableViewError(_("You can save at most %(max)d views per table.") % {"max": MAX_TABLE_VIEWS_PER_TABLE})
    try:
        with transaction.atomic():
            view = TableView.objects.create(table=table, name=name, owner=user, shared=shared, state=state)
            if shared_groups:
                view.shared_groups.set(shared_groups)
    except IntegrityError:
        raise TableViewError(_("You already have a view with this name.")) from None
    logger.info("Table view %s (%s, shared=%s) created by user %s", view.pk, table, shared, user.pk)
    return view


def _is_manager(user, view) -> bool:
    """The owner (or, once transferred, the owning group's Owners and Maintainers) and superusers."""
    if group_sharing.group_managed(view):
        return group_sharing.can_edit_group(user, view.owner_group_id)
    return view.owner_id == user.pk or user.is_superuser


def _may_manage(user, view) -> bool:
    if not defaults._authenticated(user) or defaults.is_restricted(user) or not _is_manager(user, view):
        return False
    return not view.shared or can_share(user)


def _check_owner(user, view) -> None:
    _check_writable(user)
    if not _is_manager(user, view):
        if group_sharing.group_managed(view):
            raise TableViewError(_("Only the owning group's Owners and Maintainers can change this view."),
                                 status=403)
        raise TableViewError(_("Only the owner or a superuser can change this view."), status=403)
    if view.shared and not can_share(user):
        raise TableViewError(_("Only administrators can change shared views."), status=403)


def update_view(user, view, *, name=None, shared=None, state=None, visible=None, groups=None, owner_group=None):
    """Rename, share or unshare, or save the state; in RBAC mode also Visible To (``visible``) and Transfer."""
    _check_owner(user, view)
    if shared is not None:
        if not isinstance(shared, bool):
            raise TableViewError(_("Shared must be true or false."))
        _check_share(user, shared)
        view.shared = shared
    shared_groups = None
    if visible is not None:
        shared_groups = group_sharing.apply_visibility(user, view, visible, groups, TableViewError, _check_share)
    if owner_group is not None:
        group_sharing.transfer(user, view, owner_group, TableViewError)
    if name is not None:
        view.name = _clean_name(name)
    if state is not None:
        view.state = clean_state(view.table, state, user)
    try:
        with transaction.atomic():
            view.save()
            if shared_groups is not None:
                view.shared_groups.set(shared_groups)
    except IntegrityError:
        raise TableViewError(_("You already have a view with this name.")) from None
    logger.info("Table view %s (%s, shared=%s) changed by user %s", view.pk, view.table, view.shared, user.pk)
    return view


def delete_view(user, view) -> None:
    _check_owner(user, view)
    logger.info("Table view %s (%s) deleted by user %s", view.pk, view.table, user.pk)
    view.delete()


def set_user_default(user, table, view_id) -> None:
    """Choose (or, with no ``view_id``, clear) the caller's own default view of ``table``."""
    from dojo.pro.shell.models import TableViewDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    _check_writable(user)
    if table_spec(table) is None:
        raise TableViewError(_("Unknown table."), status=404)
    if view_id in {None, ""}:
        TableViewDefault.objects.filter(table=table, user=user).delete()
        return
    view = usable_view(user, table, view_id)
    if view is None:
        raise TableViewError(_("Unknown view."), status=404)
    TableViewDefault.objects.update_or_create(table=table, user=user, defaults={"view": view, "updated_by": user})


# ---------------------------------------------------------------------------
# Instance and profile defaults (superusers, through ``defaults``)
# ---------------------------------------------------------------------------

def default_choices() -> list[dict]:
    """Per registered table: ``{key, label, views}`` with the shared views a superuser may make its default."""
    from dojo.pro.shell.models import TableView  # noqa: PLC0415 -- lazy import, avoids circular dependency
    by_table: dict[str, list] = {key: [] for key in TABLES}
    for view in TableView.objects.filter(shared=True, table__in=list(TABLES)).order_by("name", "pk"):
        by_table[view.table].append(view)
    return [{"key": key, "label": spec["label"], "views": by_table[key]} for key, spec in TABLES.items()]


def scope_defaults(profile=None) -> dict[str, int]:
    """``{table: view id}`` of the instance (no ``profile``) or a profile."""
    from dojo.pro.shell.models import TableViewDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    rows = TableViewDefault.objects.filter(user__isnull=True)
    rows = rows.filter(profile=profile) if profile is not None else rows.filter(profile__isnull=True)
    return dict(rows.values_list("table", "view_id"))


def clean_scope_defaults(raw) -> dict[str, int | None]:
    """``{table: "id" or ""}`` from a defaults form into ``{table: view id or None}``; only shared views."""
    from dojo.pro.shell.models import TableView  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not isinstance(raw, dict):
        raise defaults.DefaultsError(_("Unknown table view."), field="table_views")
    cleaned = {}
    for table, value in raw.items():
        if table not in TABLES:
            raise defaults.DefaultsError(_("Unknown table."), field="table_views")
        if not value:
            cleaned[table] = None
            continue
        if not str(value).isdigit() or not TableView.objects.filter(pk=int(value), table=table, shared=True).exists():
            raise defaults.DefaultsError(_("Choose a shared view for %(table)s.") % {"table": TABLES[table]["label"]},
                                         field="table_views")
        cleaned[table] = int(value)
    return cleaned


def save_scope_defaults(user, cleaned: dict[str, int | None], profile=None) -> None:
    from dojo.pro.shell.models import TableViewDefault  # noqa: PLC0415 -- lazy import, avoids circular dependency
    if not getattr(user, "is_superuser", False):
        raise defaults.DefaultsError(_("Only a superuser can change the defaults."))
    for table, view_id in cleaned.items():
        rows = TableViewDefault.objects.filter(table=table, user__isnull=True)
        rows = rows.filter(profile=profile) if profile is not None else rows.filter(profile__isnull=True)
        if view_id is None:
            rows.delete()
        elif not rows.update(view_id=view_id, updated_by=user):
            TableViewDefault.objects.create(table=table, view_id=view_id, profile=profile, updated_by=user)
