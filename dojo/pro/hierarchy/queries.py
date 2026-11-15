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

from collections import deque

from crum import impersonate
from django.db.models import Count, Exists, IntegerField, OuterRef, Q, Subquery, Value
from django.db.models.functions import Coalesce
from django.urls import reverse

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Product
from dojo.pro.hierarchy.models import RELATIONSHIPS, ROLLUP, AssetLink, Relationship
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types

MAX_DEPTH = 10
MAX_PER_LEVEL = 100


def viewable_products(user):
    if user is None or not getattr(user, "is_authenticated", False):
        return Product.objects.none()
    return get_authorized_products(Permissions.Product_View, user)


def editable_ids(user, product_ids) -> set[int]:
    """The subset of ``product_ids`` the user holds Product_Edit on (one query)."""
    if user is None or not getattr(user, "is_authenticated", False) or not product_ids:
        return set()
    return set(get_authorized_products(Permissions.Product_Edit, user).filter(id__in=list(product_ids))
               .values_list("id", flat=True))


def can_add_to_organization(user, organization_id) -> bool:
    """Product_Type_Add_Product on the Organization (the OSS query reads the user from crum)."""
    with impersonate(user):
        return get_authorized_product_types(Permissions.Product_Type_Add_Product).filter(id=organization_id).exists()


def visible_links(user):
    """Link rows whose two assets the user may view."""
    visible = viewable_products(user).order_by().values("id")
    return AssetLink.objects.filter(source_id__in=visible, target_id__in=visible)


def direct_counts(user, product_ids) -> dict[int, int]:
    """Active findings per asset, from the user's authorized findings (one aggregate)."""
    if not product_ids:
        return {}
    rows = (get_authorized_findings(Permissions.Finding_View, user).filter(
        active=True, test__engagement__product_id__in=list(product_ids)).order_by()
        .values_list("test__engagement__product_id").annotate(n=Count("id", distinct=True)))
    return dict(rows)


class Graph:

    """The links the user can see, loaded once (one query), walked in Python."""

    def __init__(self, user):
        self.user = user
        self.out: dict[int, list[tuple[int, str]]] = {}
        self.into: dict[int, list[tuple[int, str]]] = {}
        for source, target, relationship in visible_links(user).values_list("source_id", "target_id", "relationship"):
            self.out.setdefault(source, []).append((target, relationship))
            self.into.setdefault(target, []).append((source, relationship))

    def parent(self, node) -> int | None:
        return next((s for s, rel in self.into.get(node, ()) if rel == Relationship.PARENT), None)

    def children(self, node, relationships=None) -> list[tuple[int, str]]:
        return [(t, rel) for t, rel in self.out.get(node, ()) if relationships is None or rel in relationships]

    def descendants(self, node, relationships=ROLLUP) -> set[int]:
        seen: set[int] = set()
        queue = deque([node])
        while queue:
            for child, _rel in self.children(queue.popleft(), relationships):
                if child != node and child not in seen:
                    seen.add(child)
                    queue.append(child)
        return seen

    def ancestors(self, node) -> list[int]:
        """Parent, grandparent, ... (``parent`` links only)."""
        chain = []
        current = self.parent(node)
        while current is not None and current not in chain and current != node:
            chain.append(current)
            current = self.parent(current)
        return chain


def rollup(user, product_ids, graph: Graph | None = None) -> dict[int, tuple[int, int]]:
    """``{asset id: (direct, indirect)}`` for visible assets among ``product_ids``."""
    graph = graph or Graph(user)
    visible = set(viewable_products(user).filter(id__in=list(product_ids)).values_list("id", flat=True))
    subtrees = {pid: graph.descendants(pid) for pid in visible}
    counts = direct_counts(user, visible.union(*subtrees.values()) if subtrees else visible)
    return {pid: (counts.get(pid, 0), sum(counts.get(d, 0) for d in subtrees[pid])) for pid in visible}


def expand_with_descendants(user, product_ids) -> tuple[int, ...]:
    """``product_ids`` plus their visible descendants over ``parent`` and ``contains`` ("Include Child Assets")."""
    if not product_ids:
        return ()
    graph = Graph(user)
    expanded = set(product_ids)
    for pid in product_ids:
        expanded |= graph.descendants(pid)
    return tuple(sorted(expanded))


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


class TreeBuilder:

    """Builds Pro's Node / Edge dicts for nodes the caller picked, with their counts, in a fixed number of queries."""

    def __init__(self, user, graph: Graph | None = None):
        self.user = user
        self.graph = graph or Graph(user)
        self.labels = dict(Relationship.choices)

    def names(self, nodes) -> dict[int, str]:
        """Names of the children of ``nodes`` (one query per call; ``grow`` calls it once per level)."""
        children = {c for node in nodes for c, _r in self.graph.children(node)}
        return dict(Product.objects.filter(id__in=children).values_list("id", "name")) if children else {}

    def sorted_children(self, node, names):
        children = self.graph.children(node)
        return sorted(((c, r) for c, r in children if c in names), key=lambda cr: (names[cr[0]].lower(), cr[0], cr[1]))

    def edge(self, source, target, relationship):
        return {"source_id": source, "target_id": target, "relationship_code": relationship,
                "relationship_label": str(self.labels.get(relationship, relationship))}

    def nodes(self, placed: dict[int, dict]) -> dict[int, dict]:
        """``placed``: ``{id: {"parent_id", "relationship", "level", "loaded_children"}}`` -> Pro nodes."""
        ids = list(placed)
        info = {row["id"]: row for row in Product.objects.filter(id__in=ids).values(
            "id", "name", "prod_type_id", "prod_type__name")}
        subtrees = {pid: self.graph.descendants(pid) for pid in ids}
        counts = direct_counts(self.user, set(ids).union(*subtrees.values()))
        editable = editable_ids(self.user, ids)
        result = {}
        for pid, place in placed.items():
            if pid not in info:
                continue
            row = info[pid]
            total = len(self.graph.children(pid))
            direct = counts.get(pid, 0)
            result[pid] = {
                "id": pid,
                "name": row["name"],
                "url": reverse("view_product", args=[pid]),
                "parent_id": place.get("parent_id"),
                "relationship": place.get("relationship"),
                "level": place.get("level"),
                "has_more_children": total > place.get("loaded_children", 0),
                "total_children": total,
                "findings_count": direct,
                "direct_findings_count": direct,
                "indirect_findings_count": sum(counts.get(d, 0) for d in subtrees[pid]),
                "asset_type": None,
                "asset_type_label": None,
                "asset_type_icon": None,
                "has_parent": self.graph.parent(pid) is not None,
                "permissions": {"organization": row["prod_type_id"], "organization_label": row["prod_type__name"],
                                "has_view_permission": True, "has_edit_permission": pid in editable},
            }
        return result

    def grow(self, start_nodes, depth, per_level, placed, edges, *, offset=0):
        """Breadth-first from ``start_nodes`` (already placed), at most ``per_level`` children per node per level."""
        frontier = list(start_nodes)
        for _level in range(depth):
            following = []
            names = self.names(frontier)
            for node in frontier:
                children = self.sorted_children(node, names)
                window = children[offset:offset + per_level] if node in start_nodes else children[:per_level]
                loaded = 0
                for child, relationship in window:
                    edges.append(self.edge(node, child, relationship))
                    loaded += 1
                    if child in placed:
                        continue
                    placed[child] = {"parent_id": node, "relationship": relationship,
                                     "level": placed[node]["level"] + 1 if placed[node]["level"] is not None else 1}
                    following.append(child)
                placed[node]["loaded_children"] = (offset if node in start_nodes else 0) + loaded
            frontier = following
            if not frontier:
                break


def _visible_ids(user, ids):
    return set(viewable_products(user).filter(id__in=list(ids)).values_list("id", flat=True))


def load_tree(user, root_ids, *, depth=3, per_level=5):
    """Pro's ``load_tree``: one Tree per visible root, following every link type."""
    builder = TreeBuilder(user)
    visible = _visible_ids(user, root_ids)
    trees = []
    for root in [r for r in dict.fromkeys(root_ids) if r in visible]:
        placed = {root: {"parent_id": builder.graph.parent(root), "relationship": None, "level": None}}
        edges: list[dict] = []
        builder.grow([root], depth, per_level, placed, edges)
        nodes = builder.nodes(placed)
        trees.append({"root": nodes[root], "nodes": [nodes[n] for n in placed if n != root and n in nodes],
                      "edges": edges})
    return {"trees": trees, "relationships": relationships()}


def expand_down(user, node_id, *, depth=1, limit=10, offset=0):
    """Pro's ``expand_tree_down``: the next page of a node's children (and ``depth`` - 1 levels below them)."""
    if node_id not in _visible_ids(user, [node_id]):
        return None
    builder = TreeBuilder(user)
    placed = {node_id: {"parent_id": None, "relationship": None, "level": 0}}
    edges: list[dict] = []
    builder.grow([node_id], depth, limit, placed, edges, offset=offset)
    nodes = builder.nodes(placed)
    total = len(builder.graph.children(node_id))
    return {"nodes": [nodes[n] for n in placed if n != node_id and n in nodes], "edges": edges,
            "has_more": total > offset + limit, "total": total}


def expand_up(user, node_id, *, depth_up=2, per_level=10):
    """Pro's ``expand_tree_up``: the visible ancestors of a node, each with its first children."""
    if node_id not in _visible_ids(user, [node_id]):
        return None
    builder = TreeBuilder(user)
    chain = builder.graph.ancestors(node_id)[:depth_up]
    top = chain[-1] if chain else node_id
    placed = {top: {"parent_id": builder.graph.parent(top), "relationship": None, "level": None}}
    edges: list[dict] = []
    for ancestor in reversed(chain):
        builder.grow([ancestor], 1, per_level, placed, edges)
        # The path down to the target is always drawn, even past the per-level window.
        below = next((a for a in [*chain, node_id] if builder.graph.parent(a) == ancestor), None)
        if below is not None and below not in placed:
            relationship = Relationship.PARENT
            edges.append(builder.edge(ancestor, below, relationship))
            placed[below] = {"parent_id": ancestor, "relationship": relationship, "level": None}
    nodes = builder.nodes(placed)
    return {"tree": {"root": nodes[top], "nodes": [nodes[n] for n in placed if n != top and n in nodes],
                     "edges": edges},
            "highlight_node_id": node_id, "target_level": len(chain)}


def link_options(user, node_id, mode, *, search="", limit=50):
    """
    Assets the Change Parent / Add Child pickers offer (Pro's ``products/editable``): visible and editable, in the
    node's Organization, never the node itself. ``parent`` also leaves out the node's descendants (a loop);
    ``child`` leaves out its ancestors and its current children.
    """
    node = viewable_products(user).filter(id=node_id).values("id", "prod_type_id").first()
    if node is None:
        return None
    graph = Graph(user)
    if mode == "parent":
        excluded = {node_id, *graph.descendants(node_id, relationships=(Relationship.PARENT,))}
    else:
        excluded = {node_id, *graph.ancestors(node_id),
                    *(c for c, r in graph.children(node_id) if r == Relationship.PARENT)}
    candidates = (get_authorized_products(Permissions.Product_Edit, user).filter(prod_type_id=node["prod_type_id"])
                  .exclude(id__in=excluded))
    if search:
        candidates = candidates.filter(Q(name__icontains=search))
    return list(candidates.order_by("name", "id").values("id", "name")[:limit])
