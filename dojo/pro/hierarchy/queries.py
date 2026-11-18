"""
Reads for the asset hierarchy. Every function starts from what ``user`` may see:

* assets come from ``get_authorized_products(Product_View, user)``, findings from
  ``get_authorized_findings(Finding_View, user)``;
* a link is read only when both of its assets are visible, so an asset the user cannot see is left out of trees,
  lists and counts entirely, and so is anything reached only through it;
* roll-ups are computed here on every read and stored nowhere: direct = the asset's own active findings, indirect =
  the active findings of its visible descendants over ``parent`` and ``contains`` links, each finding counted once.

Nothing here writes.
"""
from __future__ import annotations

from contextlib import contextmanager

from crum import impersonate
from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import EmptyResultSet
from django.db import OperationalError, connection, transaction
from django.db.models import Case, Count, Exists, F, Func, IntegerField, OuterRef, Q, Subquery, Value, When, Window
from django.db.models.functions import Cast, Coalesce, Lower, RowNumber
from django.urls import reverse
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Product
from dojo.pro.archived import live
from dojo.pro.hierarchy.models import RELATIONSHIPS, ROLLUP, AssetLink, Relationship
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types

MAX_DEPTH = 10
MAX_PER_LEVEL = 100


def viewable_products(user):
    if user is None or not getattr(user, "is_authenticated", False):
        return Product.objects.none()
    return live(get_authorized_products(Permissions.Product_View, user))


def editable_ids(user, product_ids) -> set[int]:
    """The subset of ``product_ids`` the user holds Product_Edit on (one query)."""
    if user is None or not getattr(user, "is_authenticated", False) or not product_ids:
        return set()
    return set(live(get_authorized_products(Permissions.Product_Edit, user)).filter(id__in=list(product_ids))
               .values_list("id", flat=True))


def can_add_to_organization(user, organization_id) -> bool:
    """Product_Type_Add_Product on the Organization (the OSS query reads the user from crum)."""
    with impersonate(user):
        return live(get_authorized_product_types(Permissions.Product_Type_Add_Product)).filter(id=organization_id).exists()


def visible_links(user):
    """Link rows whose two assets the user may view."""
    visible = viewable_products(user).order_by().values("id")
    return AssetLink.objects.filter(source_id__in=visible, target_id__in=visible)


def direct_counts(user, product_ids) -> dict[int, int]:
    """Active findings per asset, from the user's authorized findings (one aggregate)."""
    if not product_ids:
        return {}
    rows = (live(get_authorized_findings(Permissions.Finding_View, user)).filter(
        active=True, test__engagement__product_id__in=list(product_ids)).order_by()
        .values_list("test__engagement__product_id").annotate(n=Count("id", distinct=True)))
    return dict(rows)


def rollup(user, product_ids) -> dict[int, tuple[int, int]]:
    """``{asset id: (direct, indirect)}`` for visible assets among ``product_ids`` (aggregated in the database)."""
    visible = list(viewable_products(user).filter(id__in=list(product_ids)).values_list("id", flat=True))
    direct, indirect = direct_counts(user, visible), indirect_counts(user, visible)
    return {pid: (direct.get(pid, 0), indirect.get(pid, 0)) for pid in visible}


# "Include Child Assets" adds at most this many child assets to an Insights scope; beyond it the numbers are shown as
# unavailable, never computed on a part of the hierarchy.
MAX_CHILD_ASSETS = 2000


class ChildAssetsUnavailableError(Exception):

    """The child assets of an Insights selection could not be read: too many, or the read ran past its timeout."""

    def __init__(self, detail, code):
        super().__init__(detail)
        self.detail = detail
        self.code = code


def child_asset_ids(user, product_ids) -> tuple[int, ...]:
    """
    The visible descendants over ``parent`` and ``contains`` of ``product_ids``, not themselves ("Include Child
    Assets"): one recursive walk in the database, under the statement timeout, reading at most MAX_CHILD_ASSETS + 1
    rows. Raises ChildAssetsUnavailableError when there are more, or when the read times out.
    """
    if not product_ids:
        return ()
    try:
        with statement_timeout():
            rows = _walk(user, product_ids, ROLLUP, "SELECT DISTINCT node FROM walk WHERE node <> ALL(%s) LIMIT %s",
                         select_params=[list(product_ids), MAX_CHILD_ASSETS + 1])
    except ReadTimeoutError:
        raise ChildAssetsUnavailableError(_("The child assets took too long to read, so these numbers are "
                                            "unavailable. Select fewer assets or turn off Include Child Assets."),
                                          "timeout") from None
    if len(rows) > MAX_CHILD_ASSETS:
        raise ChildAssetsUnavailableError(_("The selected assets have more than %(max)s child assets, so these numbers "
                                            "are unavailable. Select fewer assets or turn off Include Child Assets.")
                                          % {"max": MAX_CHILD_ASSETS}, "too_many_child_assets")
    return tuple(sorted(node for (node,) in rows))


def has_children(product_id) -> bool:
    """Whether any asset is nested under ``product_id`` (visible or not: an Organization move carries them all)."""
    return AssetLink.objects.filter(relationship=Relationship.PARENT, source_id=product_id).exists()


# --------------------------------------------------------------------------------------------------
# List columns (All Assets, the Organization page, the hierarchy page's own table)
# --------------------------------------------------------------------------------------------------

def list_columns(user, product_ids) -> dict[int, dict]:
    """
    PARENT ASSET and CHILD ASSETS for one page of assets, in two queries whatever the page size:
    ``{asset id: {"parent": (id, name) | None, "children": n}}``. Hidden parents and children are left out.
    """
    ids = list(product_ids)
    if not ids:
        return {}
    visible = viewable_products(user).order_by().values("id")
    rows = {pid: {"parent": None, "children": 0} for pid in ids}
    parents = (AssetLink.objects.filter(relationship=Relationship.PARENT, target_id__in=ids, source_id__in=visible)
               .values_list("target_id", "source_id", "source__name"))
    for target, source, name in parents:
        rows[target]["parent"] = (source, name)
    children = (AssetLink.objects.filter(relationship=Relationship.PARENT, source_id__in=ids, target_id__in=visible)
                .order_by().values_list("source_id").annotate(n=Count("id")))
    for source, count in children:
        rows[source]["children"] = count
    return rows


def visible_parent_exists(user):
    visible = viewable_products(user).order_by().values("id")
    return Exists(AssetLink.objects.filter(relationship=Relationship.PARENT, target_id=OuterRef("pk"),
                                           source_id__in=visible))


def visible_child_exists(user):
    visible = viewable_products(user).order_by().values("id")
    return Exists(AssetLink.objects.filter(relationship=Relationship.PARENT, source_id=OuterRef("pk"),
                                           target_id__in=visible))


def parent_name_subquery(user):
    visible = viewable_products(user).order_by().values("id")
    return Subquery(AssetLink.objects.filter(relationship=Relationship.PARENT, target_id=OuterRef("pk"),
                                             source_id__in=visible).values("source__name")[:1])


def child_count_subquery(user):
    visible = viewable_products(user).order_by().values("id")
    counts = (AssetLink.objects.filter(relationship=Relationship.PARENT, source_id=OuterRef("pk"),
                                       target_id__in=visible)
              .order_by().values("source_id").annotate(n=Count("id")).values("n")[:1])
    return Coalesce(Subquery(counts, output_field=IntegerField()), Value(0))


# --------------------------------------------------------------------------------------------------
# Canvas (Pro's tree shapes: Tree {root, nodes, edges}, Node, Edge, Relationship)
# --------------------------------------------------------------------------------------------------

def relationships():
    return [{key: str(value) for key, value in row.items()} for row in RELATIONSHIPS]


# Bounds of one tree response, all trees together. Pro's schema bounds depth, children per node and roots but
# documents no total, so these caps are ours. Trees grow breadth-first and stop when either runs out; a node cut off
# keeps has_more_children (fewer children drawn than total_children), so a client expands it with expand_tree_down.
# Every edge drawn costs one from MAX_EDGES (a pure tree needs fewer edges than nodes; links converging on a node
# already drawn cost edges only), and each level's query is LIMITed to the edges still allowed, so the link rows the
# database returns for one response, all levels together, never exceed MAX_EDGES.
MAX_NODES = 2000
MAX_EDGES = 2000
# Asset ids listed per duplicate-name group in structure_summary (Pro's DuplicateName has no count field).
DUPLICATE_IDS_PER_GROUP = 20
# statement_timeout of every hierarchy read, API and pages (milliseconds; settings.PRO_HIERARCHY_STATEMENT_TIMEOUT_MS
# overrides). It bounds the database work no cap can: the recursive walks of whole visible subtrees behind indirect
# counts, node_stats, max_depth and the pickers' exclusions, the counts over every visible asset, and the ranking of a
# frontier's children.
STATEMENT_TIMEOUT_MS = 10_000
QUERY_CANCELED = "57014"  # SQLSTATE of a statement cancelled by statement_timeout


class ReadTimeoutError(Exception):

    """A hierarchy read ran past its statement timeout; its transaction was rolled back."""


@contextmanager
def statement_timeout():
    """
    Run a read in a transaction whose statements are cancelled after the timeout (SET LOCAL, restored before the
    block ends, so an enclosing transaction keeps its own). A cancelled statement raises ReadTimeoutError.
    """
    timeout = int(getattr(settings, "PRO_HIERARCHY_STATEMENT_TIMEOUT_MS", STATEMENT_TIMEOUT_MS))
    try:
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_setting('statement_timeout')")
                previous = cursor.fetchone()[0]
                cursor.execute(f"SET LOCAL statement_timeout = {timeout:d}")
            yield
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('statement_timeout', %s, true)", [previous])
    except OperationalError as error:
        cause = error.__cause__
        if QUERY_CANCELED in {getattr(cause, "sqlstate", None), getattr(cause, "pgcode", None)}:
            raise ReadTimeoutError from None
        raise


LINK_TABLE = AssetLink._meta.db_table


def _sql(queryset, empty):
    """``queryset`` as SQL and parameters; ``empty`` (a SELECT of no rows with the same columns) when it is none()."""
    try:
        return queryset.query.sql_with_params()
    except EmptyResultSet:
        return empty, ()


VISIBLE_NONE = "SELECT NULL::integer WHERE false"


def _walk(user, origins, relationship_types, select, *, findings=False, up=False, select_params=(), every_link=False):
    """
    Run ``select`` in the database over ``walk(origin, node)``: each visible asset below each of ``origins`` (above
    them with ``up``) over visible links of ``relationship_types`` (each pair once, never the origin itself; a loop
    across types ends). ``every_link``: every link, visible or not (the services' rules; ``user`` is not used). With
    ``findings``, ``found(fid, pid, severity)`` holds the user's active findings. Returns the rows of ``select``
    (whose own parameters are ``select_params``), which aggregates or limits, so nothing grows with the size of the
    subtrees.
    """
    near, far = ("target_id", "source_id") if up else ("source_id", "target_id")
    if every_link:
        ctes, params = [], []
        first_visible = next_visible = ""
    else:
        visible_sql, visible_params = _sql(viewable_products(user).order_by().values("id"), VISIBLE_NONE)
        ctes, params = [f"visible(id) AS ({visible_sql})"], list(visible_params)
        first_visible = "AND l.source_id IN (SELECT id FROM visible) AND l.target_id IN (SELECT id FROM visible)"
        next_visible = f"AND l.{far} IN (SELECT id FROM visible)"
    ctes.append(f"""walk(origin, node) AS (
                SELECT l.{near}, l.{far} FROM {LINK_TABLE} l
                WHERE l.{near} = ANY(%s) AND l.relationship = ANY(%s) AND l.target_id <> l.source_id {first_visible}
                UNION
                SELECT w.origin, l.{far} FROM walk w JOIN {LINK_TABLE} l ON l.{near} = w.node
                WHERE l.relationship = ANY(%s) AND l.{far} <> w.origin {next_visible})""")
    params = [*params, list(origins), [str(t) for t in relationship_types], [str(t) for t in relationship_types]]
    if findings:
        found_sql, found_params = _sql(live(get_authorized_findings(Permissions.Finding_View, user)).filter(active=True)
                                       .order_by().values_list("id", "test__engagement__product_id", "severity"),
                                       "SELECT NULL::integer, NULL::integer, NULL::text WHERE false")
        ctes.append(f"found(fid, pid, severity) AS ({found_sql})")
        params += found_params
    with connection.cursor() as cursor:
        cursor.execute(f"WITH RECURSIVE {', '.join(ctes)} {select}", [*params, *select_params])
        return cursor.fetchall()


def parent_edges(product_ids, *, up, limit) -> list[tuple[int, int]]:
    """
    ``(parent, child)`` for the ``parent`` links above (``up``) or below ``product_ids``, visible or not (the rules
    a change plan's dry run checks, as ``services`` does): one recursive walk in the database, whose rows are the
    ancestor chains or the subtrees of ``product_ids``, never the instance's links, and at most ``limit`` rows (the
    caller asks for one more than it accepts, to tell a cut walk from a complete one).
    """
    if not product_ids or limit < 1:
        return []
    near, far = ("target_id", "parent") if up else ("source_id", "child")
    sql = (f"WITH RECURSIVE e(parent, child) AS ("
           f"SELECT l.source_id, l.target_id FROM {LINK_TABLE} l WHERE l.relationship = %s AND l.{near} = ANY(%s) "
           f"UNION SELECT l.source_id, l.target_id FROM e JOIN {LINK_TABLE} l ON l.{near} = e.{far} "
           f"WHERE l.relationship = %s) SELECT parent, child FROM e LIMIT %s")
    with connection.cursor() as cursor:
        cursor.execute(sql, [str(Relationship.PARENT), list(product_ids), str(Relationship.PARENT), limit])
        return cursor.fetchall()


def asset_rollup(user, product_id) -> tuple[int, int]:
    """(direct, indirect) active findings of one asset (the asset detail page), aggregated in the database."""
    return (direct_counts(user, [product_id]).get(product_id, 0),
            indirect_counts(user, [product_id]).get(product_id, 0))


def indirect_counts(user, product_ids) -> dict[int, int]:
    """Active findings of each asset's visible descendants over ``parent`` and ``contains`` (Q4), each once."""
    if not product_ids:
        return {}
    return dict(_walk(user, product_ids, ROLLUP, "SELECT w.origin, COUNT(DISTINCT f.fid) FROM walk w "
                      "JOIN found f ON f.pid = w.node GROUP BY w.origin", findings=True))


class TreeBuilder:

    """
    Builds Pro's Node / Edge dicts. Trees grow breadth-first, all trees of a response together: one query per level
    reads the next window of children of every node on the frontier (sorted by name, at most ``per_level`` each),
    limited to the edges still allowed (``MAX_EDGES``); nodes stop at ``MAX_NODES``. The WHERE (frontier sources, link
    types, visibility) is applied before the ranking, so only the frontier's children are ranked. ``facts`` then reads
    what every placed node shows in a fixed number of queries. ``relationship_types``: the link types followed down (empty: every type);
    ``total_children`` counts the same types.
    """

    def __init__(self, user, relationship_types=None):
        self.user = user
        self.relationship_types = tuple(relationship_types) if relationship_types else None
        self.labels = dict(Relationship.choices)
        self.budget = MAX_NODES
        self.edge_budget = MAX_EDGES

    def links(self):
        links = visible_links(self.user)
        return links.filter(relationship__in=self.relationship_types) if self.relationship_types else links

    def take(self, n=1):
        self.budget -= n

    def child_rows(self, sources, low, high, limit):
        """
        Children ranked ``low`` < rank <= ``high`` of each of ``sources``, in frontier order; at most ``limit``. The
        sources are placed nodes, so already visible: only the children's visibility is checked.
        """
        if limit <= 0 or not sources:
            return []
        position = Func(Cast(Value(list(sources)), ArrayField(IntegerField())), F("source_id"),
                        function="array_position", output_field=IntegerField())
        links = AssetLink.objects.filter(source_id__in=sources,
                                         target_id__in=viewable_products(self.user).order_by().values("id"))
        if self.relationship_types:
            links = links.filter(relationship__in=self.relationship_types)
        return list(links
                    .annotate(rank=Window(RowNumber(), partition_by=[F("source_id")],
                                          order_by=[Lower("target__name").asc(), F("target_id").asc(),
                                                    F("relationship").asc()]))
                    .filter(rank__gt=low, rank__lte=high)
                    .annotate(position=position).order_by("position", "rank")
                    .values_list("source_id", "target_id", "relationship")[:limit])

    def edge(self, source, target, relationship):
        return {"source_id": source, "target_id": target, "relationship_code": relationship,
                "relationship_label": str(self.labels.get(relationship, relationship))}

    def draw(self, edges, source, target, relationship) -> bool:
        """Append an edge if one is still allowed."""
        if self.edge_budget <= 0:
            return False
        edges.append(self.edge(source, target, relationship))
        self.edge_budget -= 1
        return True

    def grow(self, starts, depth, per_level, *, offset=0):
        """
        ``starts``: ``[(placed, edges, node)]``, each node already placed in its tree. Breadth-first, every tree at
        once; ``offset`` skips that many children of the start nodes only. Stops when no node or no edge is allowed
        any more; ``loaded_children`` counts only the edges drawn, so a node cut short keeps has_more_children.
        """
        frontier = list(starts)
        for level in range(depth):
            if not frontier or self.budget <= 0 or self.edge_budget <= 0:
                break
            low = offset if level == 0 else 0
            sources = list(dict.fromkeys(node for _placed, _edges, node in frontier))
            rows: dict[int, list] = {}
            for source, target, relationship in self.child_rows(sources, low, low + per_level, self.edge_budget):
                rows.setdefault(source, []).append((target, relationship))
            following = []
            for placed, edges, node in frontier:
                loaded = low
                for target, relationship in rows.get(node, ()):
                    new = target not in placed
                    if (new and self.budget <= 0) or not self.draw(edges, node, target, relationship):
                        break
                    if new:
                        level_above = placed[node]["level"]
                        placed[target] = {"parent_id": node, "relationship": relationship,
                                          "level": level_above + 1 if level_above is not None else 1}
                        self.take()
                        following.append((placed, edges, target))
                    loaded += 1
                placed[node]["loaded_children"] = loaded
            frontier = following

    def facts(self, ids) -> dict[int, dict]:
        """Name, Organization, counts, child count, visible parent and edit permission (six queries)."""
        ids = list(set(ids))
        info = {row["id"]: row for row in viewable_products(self.user).filter(id__in=ids).values(
            "id", "name", "prod_type_id", "prod_type__name")}
        ids = list(info)
        direct = direct_counts(self.user, ids)
        indirect = indirect_counts(self.user, ids)
        editable = editable_ids(self.user, ids)
        totals = dict(self.links().filter(source_id__in=ids).order_by().values_list("source_id")
                      .annotate(n=Count("id")))
        parents = dict(visible_links(self.user).filter(relationship=Relationship.PARENT, target_id__in=ids)
                       .values_list("target_id", "source_id"))
        return {pid: {**row, "direct": direct.get(pid, 0), "indirect": indirect.get(pid, 0),
                      "total": totals.get(pid, 0), "parent": parents.get(pid), "editable": pid in editable}
                for pid, row in info.items()}

    def node(self, pid, place, fact):
        return {
            "id": pid,
            "name": fact["name"],
            "url": reverse("view_product", args=[pid]),
            "parent_id": place["parent_id"] if "parent_id" in place else fact["parent"],
            "relationship": place.get("relationship"),
            "level": place.get("level"),
            "has_more_children": fact["total"] > place.get("loaded_children", 0),
            "total_children": fact["total"],
            "findings_count": fact["direct"],
            "direct_findings_count": fact["direct"],
            "indirect_findings_count": fact["indirect"],
            "asset_type": None,
            "asset_type_label": None,
            "asset_type_icon": None,
            "has_parent": fact["parent"] is not None,
            "permissions": {"organization": fact["prod_type_id"], "organization_label": fact["prod_type__name"],
                            "has_view_permission": True, "has_edit_permission": fact["editable"]},
        }

    def tree(self, root, placed, edges, facts) -> dict:
        nodes = {pid: self.node(pid, place, facts[pid]) for pid, place in placed.items() if pid in facts}
        return {"root": nodes[root], "nodes": [nodes[n] for n in placed if n != root and n in nodes], "edges": edges}

    def trees(self, roots, depth, per_level) -> list[dict]:
        """One Tree per root (roots known visible; each counts against the cap), grown together."""
        roots = roots[:max(self.budget, 0)]
        self.take(len(roots))
        grown = [(root, {root: {"relationship": None, "level": None}}, []) for root in roots]
        self.grow([(placed, edges, root) for root, placed, edges in grown], depth, per_level)
        facts = self.facts({pid for _root, placed, _edges in grown for pid in placed})
        return [self.tree(root, placed, edges, facts) for root, placed, edges in grown if root in facts]

    def up(self, node):
        """The visible link above ``node``: over ``parent``, or over ``relationship_types`` in their order."""
        wanted = self.relationship_types or (Relationship.PARENT,)
        order = Case(*(When(relationship=t, then=Value(i)) for i, t in enumerate(wanted)), output_field=IntegerField())
        return (visible_links(self.user).filter(target_id=node, relationship__in=wanted)
                .order_by(order, Lower("source__name"), "source_id").values_list("source_id", "relationship").first())


def _visible_ids(user, ids):
    return set(viewable_products(user).filter(id__in=list(ids)).values_list("id", flat=True))


def load_tree(user, root_ids, *, depth=3, per_level=5, relationship_types=None):
    """Pro's ``load_tree``: one Tree per visible root, following every link type (or only ``relationship_types``)."""
    builder = TreeBuilder(user, relationship_types=relationship_types)
    visible = _visible_ids(user, root_ids)
    roots = [r for r in dict.fromkeys(root_ids) if r in visible]
    return {"trees": builder.trees(roots, depth, per_level), "relationships": relationships()}


def expand_down(user, node_id, *, depth=1, limit=10, offset=0, relationship_types=None):
    """
    Pro's ``expand_tree_down``: the next page of a node's children (and ``depth`` - 1 levels below them). The node
    itself is read too (for ``total``), so it counts against the cap although it is not returned.
    """
    if node_id not in _visible_ids(user, [node_id]):
        return None
    builder = TreeBuilder(user, relationship_types=relationship_types)
    placed = {node_id: {"parent_id": None, "relationship": None, "level": 0}}
    builder.take()
    edges: list[dict] = []
    builder.grow([(placed, edges, node_id)], depth, limit, offset=offset)
    facts = builder.facts(placed)
    nodes = {pid: builder.node(pid, place, facts[pid]) for pid, place in placed.items() if pid in facts}
    total = facts[node_id]["total"]
    return {"nodes": [nodes[n] for n in placed if n != node_id and n in nodes], "edges": edges,
            "has_more": total > offset + limit, "total": total}


def expand_up(user, node_id, *, depth_up=2, per_level=10, depth_down=0, relationship_types=None):
    """
    Pro's ``expand_tree_up``: the visible ancestors of a node (over ``parent``, or over ``relationship_types`` when
    given: the first listed type found, then the first source by name), each with its first children, the path
    down to the node, and ``depth_down`` levels below the node. The path is placed first, so it is always drawn.
    """
    if node_id not in _visible_ids(user, [node_id]):
        return None
    builder = TreeBuilder(user, relationship_types=relationship_types)
    chain: list[tuple[int, str]] = []  # (ancestor, relationship to the asset below it), nearest first
    below = node_id
    while len(chain) < depth_up and (link := builder.up(below)) is not None:
        if link[0] == node_id or any(link[0] == a for a, _r in chain):
            break
        chain.append(link)
        below = link[0]
    path = [a for a, _r in reversed(chain)] + [node_id]
    placed = {path[0]: {"relationship": None, "level": None}}
    for level, (asset, (above, relationship)) in enumerate(zip(path[1:], reversed(chain), strict=True), start=1):
        placed[asset] = {"parent_id": above, "relationship": relationship, "level": level}
    builder.take(len(placed))
    edges: list[dict] = []
    reserved = len(path) - 1  # the path's own edges are always drawn: kept out of the siblings' share
    builder.edge_budget -= reserved
    for above in path[:-1]:
        builder.grow([(placed, edges, above)], 1, per_level)
    builder.edge_budget += reserved
    for asset in path[1:]:
        place = placed[asset]
        if not any(e["source_id"] == place["parent_id"] and e["target_id"] == asset for e in edges):
            builder.draw(edges, place["parent_id"], asset, place["relationship"])
    if depth_down:
        builder.grow([(placed, edges, node_id)], depth_down, per_level)
    facts = builder.facts(placed)
    tree = builder.tree(path[0], placed, edges, facts)
    return {"tree": tree, "highlight_node_id": node_id, "target_level": len(chain)}


def load_forest(user, *, depth=3, per_level=5, max_roots=25, relationship_types=None):
    """
    Pro's ``load_forest``: every parent tree the user can see. Roots head a parent tree (a visible child over
    ``parent`` and no visible parent), ordered by Organization name, then name. Traversal follows ``parent`` only
    unless ``relationship_types`` names others. ``unconnected_count``: visible assets with no visible link of a
    followed type. Roots and counts are SQL; the trees share the node cap.
    """
    relationship_types = tuple(relationship_types) if relationship_types else (Relationship.PARENT,)
    builder = TreeBuilder(user, relationship_types=relationship_types)
    roots = viewable_products(user).filter(visible_child_exists(user)).exclude(visible_parent_exists(user))
    total = roots.count()
    ordered = list(roots.order_by("prod_type__name", "name", "id").values_list("id", flat=True)[:max_roots])
    unconnected = (viewable_products(user).exclude(_link_exists(user, relationship_types, outgoing=True))
                   .exclude(_link_exists(user, relationship_types, outgoing=False)).count())
    return {"trees": builder.trees(ordered, depth, per_level), "relationships": relationships(),
            "total_roots": total, "has_more_roots": total > max_roots, "unconnected_count": unconnected}


def _link_exists(user, relationship_types, *, outgoing):
    visible = viewable_products(user).order_by().values("id")
    links = AssetLink.objects.filter(relationship__in=relationship_types, source_id__in=visible, target_id__in=visible)
    return Exists(links.filter(source_id=OuterRef("pk")) if outgoing else links.filter(target_id=OuterRef("pk")))


SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")


def node_stats(user, node_id):
    """
    Pro's ``node_stats`` for one visible asset: its active findings (direct), those of its visible descendants over
    ``parent`` and ``contains`` (indirect, each finding once; Q4), by severity, and its visible descendants over
    ``parent`` only (``descendant_count``, the schema's "Parent relationship only"). Aggregated in the database.
    """
    if node_id not in _visible_ids(user, [node_id]):
        return None
    direct = dict.fromkeys(SEVERITIES, 0)
    direct.update(live(get_authorized_findings(Permissions.Finding_View, user)).filter(
        active=True, test__engagement__product_id=node_id).order_by().values_list("severity")
        .annotate(n=Count("id", distinct=True)))
    indirect = dict.fromkeys(SEVERITIES, 0)
    indirect.update(_walk(user, [node_id], ROLLUP, "SELECT f.severity, COUNT(DISTINCT f.fid) FROM walk w "
                          "JOIN found f ON f.pid = w.node GROUP BY f.severity", findings=True))
    descendants = _walk(user, [node_id], (Relationship.PARENT,), "SELECT COUNT(DISTINCT node) FROM walk")[0][0]
    return {"node_id": node_id, "direct_findings": sum(direct.values()), "indirect_findings": sum(indirect.values()),
            "descendant_count": descendants, "direct_by_severity": direct, "indirect_by_severity": indirect}


def _max_depth(user):
    """Levels below the deepest visible parent-tree root (one row from the database)."""
    visible_sql, params = _sql(viewable_products(user).order_by().values("id"), VISIBLE_NONE)
    sql = f"""WITH RECURSIVE visible(id) AS ({visible_sql}),
        links AS (SELECT source_id, target_id FROM {LINK_TABLE} WHERE relationship = %s
                  AND source_id IN (SELECT id FROM visible) AND target_id IN (SELECT id FROM visible)),
        walk(node, depth, path) AS (
            SELECT l.target_id, 1, ARRAY[l.source_id, l.target_id] FROM links l
            WHERE NOT EXISTS (SELECT 1 FROM links p WHERE p.target_id = l.source_id)
            UNION ALL
            SELECT l.target_id, w.depth + 1, w.path || l.target_id FROM walk w JOIN links l ON l.source_id = w.node
            WHERE NOT l.target_id = ANY(w.path))
        SELECT COALESCE(MAX(depth), 0) FROM walk"""
    with connection.cursor() as cursor:
        cursor.execute(sql, [*params, str(Relationship.PARENT)])
        return cursor.fetchone()[0]


def structure_summary(user, *, limit=25):
    """
    Pro's ``structure_summary`` over what the user can view: totals, assets outside any parent tree, names that
    collide case-insensitively, and Organizations with no visible asset. Counts are SQL aggregates (complete);
    examples are capped at ``limit``, and each duplicate group lists its first ``DUPLICATE_IDS_PER_GROUP`` asset ids
    (ranked in the database); no tree is built.
    """
    assets = viewable_products(user).order_by()
    with impersonate(user):
        organizations = live(get_authorized_product_types(Permissions.Product_Type_View)).order_by()
    roots = assets.filter(visible_child_exists(user)).exclude(visible_parent_exists(user))
    orphans = assets.filter(~visible_parent_exists(user), ~visible_child_exists(user))
    duplicates = (assets.annotate(lowered=Lower("name")).values("lowered").annotate(n=Count("id")).filter(n__gte=2)
                  .order_by("lowered"))
    examples = list(duplicates.values_list("lowered", flat=True)[:limit])
    groups: dict[str, list] = {}
    for pid, name in (assets.annotate(lowered=Lower("name")).filter(lowered__in=examples)
                      .annotate(rank=Window(RowNumber(), partition_by=[Lower("name")], order_by=F("id").asc()))
                      .filter(rank__lte=DUPLICATE_IDS_PER_GROUP).order_by("lowered", "id").values_list("id", "name")):
        groups.setdefault(name.lower(), []).append((pid, name))
    empty = organizations.filter(~Exists(assets.filter(prod_type_id=OuterRef("pk")).values("id")))
    return {
        "totals": {"organizations": organizations.count(), "assets": assets.count(), "roots": roots.count(),
                   "max_depth": _max_depth(user)},
        "orphans": {"count": orphans.count(), "examples": [
            {"id": pid, "name": name, "url": reverse("view_product", args=[pid])}
            for pid, name in orphans.order_by("name", "id").values_list("id", "name")[:limit]]},
        "duplicate_names": {"count": duplicates.count(), "examples": [
            {"name": groups[key][0][1], "asset_ids": [pid for pid, _name in groups[key]]}
            for key in examples if key in groups]},
        "organizations_without_assets": {"count": empty.count(), "examples": [
            {"id": oid, "name": name, "url": reverse("view_product_type", args=[oid])}
            for oid, name in empty.order_by("name", "id").values_list("id", "name")[:limit]]},
    }


OPTIONS_PAGE = 50  # assets one picker request returns; the picker asks again with ?q= while the user types


def link_options(user, node_id, mode, *, search="", limit=OPTIONS_PAGE, organization_id=None):
    """
    Assets the Change Parent / Add Child pickers and the asset form's Parent Asset offer (Pro's
    ``products/editable``): visible and editable, in the node's Organization (or ``organization_id``: the form's chosen
    one), never the node itself. ``parent`` also leaves out the node's visible descendants over ``parent`` (a loop);
    ``child`` leaves out its visible ancestors over ``parent`` and its current children. ``node_id`` None: a new
    asset (``parent`` with ``organization_id`` only). The exclusion is a recursive walk in the database, and at most
    ``limit`` + 1 rows are read, so ``{"results": [...], "has_more": bool}`` costs the same for any size of
    hierarchy. ``None`` when the node is not visible.
    """
    if node_id is None:
        if mode != "parent" or organization_id is None:
            return None
        node = {"id": 0, "prod_type_id": organization_id}
    else:
        node = viewable_products(user).filter(id=node_id).values("id", "prod_type_id").first()
        if node is None:
            return None
    node_id = node["id"]
    organization = organization_id if organization_id is not None else node["prod_type_id"]
    candidates = live(get_authorized_products(Permissions.Product_Edit, user)).filter(prod_type_id=organization)
    if search:
        candidates = candidates.filter(Q(name__icontains=search))
    if mode == "child":
        candidates = candidates.exclude(id__in=AssetLink.objects.filter(
            relationship=Relationship.PARENT, source_id=node_id).values("target_id"))
    candidates_sql, candidates_params = _sql(candidates.exclude(id=node_id).order_by().values_list("id", "name"),
                                             "SELECT NULL::integer, NULL::text WHERE false")
    rows = _walk(user, [node_id], (Relationship.PARENT,),
                 f"SELECT c.id, c.name FROM ({candidates_sql}) AS c(id, name) "
                 "WHERE c.id NOT IN (SELECT node FROM walk) ORDER BY c.name, c.id LIMIT %s",
                 up=mode == "child", select_params=[*candidates_params, limit + 1])
    return {"results": [{"id": pid, "name": name} for pid, name in rows[:limit]], "has_more": len(rows) > limit}
