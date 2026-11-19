"""
Graph validation for Triage Engine rules.

A graph is ``{"nodes": [{"id", "type", "name", "config", "position"}], "edges": [{"id", "source", "target",
"sourceHandle"}]}``. ``validate_graph`` returns a cleaned copy (node configs reduced to their schema, typed
and checked) plus a list of human-readable errors; a rule is only saved when the list is empty.
"""
from __future__ import annotations

from collections import defaultdict, deque
from itertools import pairwise

from django.utils.translation import gettext as _

from dojo.pro.rules import nodes
from dojo.pro.rules.constants import (
    ENTITY_ASSET,
    ENTITY_FINDING,
    ENTITY_PAYLOAD,
    ENTITY_SCAN,
    LOOKUP_NODE,
    MAX_GRAPH_NODES,
    MAX_NODE_ID_LENGTH,
    REPORT_NODE,
)


class GraphError(ValueError):
    pass


def validate_graph(graph, *, unavailable=None):
    """Return (clean_graph, errors). ``unavailable`` maps node types to the reason they cannot be used."""
    errors = []
    if not isinstance(graph, dict):
        return {"nodes": [], "edges": []}, [_("The rule graph is malformed.")]
    raw_nodes = graph.get("nodes") if isinstance(graph.get("nodes"), list) else []
    raw_edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    if not raw_nodes:
        return {"nodes": [], "edges": []}, [_("Add a trigger to start the rule.")]
    if len(raw_nodes) > MAX_GRAPH_NODES:
        errors.append(_("A rule can have at most %(n)s nodes.") % {"n": MAX_GRAPH_NODES})
    clean_nodes, ids = [], set()
    unavailable = unavailable or {}
    for raw in raw_nodes[:MAX_GRAPH_NODES]:
        if not isinstance(raw, dict):
            errors.append(_("A node is malformed."))
            continue
        node_id = str(raw.get("id") or "").strip()
        type_ = raw.get("type")
        if not node_id or len(node_id) > MAX_NODE_ID_LENGTH:
            errors.append(_("Every node needs an id of at most %(n)s characters.") % {"n": MAX_NODE_ID_LENGTH})
            continue
        if node_id in ids:
            errors.append(_("Node id %(id)s is used twice.") % {"id": node_id})
            continue
        ids.add(node_id)
        if type_ not in nodes.NODE_TYPES:
            errors.append(_("Node %(id)s has an unknown type: %(type)s") % {"id": node_id, "type": type_})
            continue
        label = str(nodes.NODE_TYPES[type_]["label"])
        if type_ in unavailable:
            errors.append(f"{label}: {unavailable[type_]}")
        config, config_errors = nodes.validate_config(type_, raw.get("config"))
        errors.extend(f"{label}: {e}" for e in config_errors)
        if raw.get("config", {}).get("secret_set") if isinstance(raw.get("config"), dict) else False:
            config["secret_set"] = True
        position = raw.get("position") if isinstance(raw.get("position"), dict) else {}
        clean_nodes.append({
            "id": node_id, "type": type_, "name": str(raw.get("name") or "")[:255], "config": config,
            "position": {"x": _num(position.get("x")), "y": _num(position.get("y"))},
        })
    by_id = {n["id"]: n for n in clean_nodes}
    triggers = [n for n in clean_nodes if n["type"] in nodes.TRIGGERS]
    if len(triggers) != 1:
        errors.append(_("A rule needs exactly one trigger.") if not triggers
                      else _("A rule can only have one trigger."))
    clean_edges, seen = [], set()
    for raw in raw_edges:
        if not isinstance(raw, dict):
            errors.append(_("A connection is malformed."))
            continue
        source, target = str(raw.get("source") or ""), str(raw.get("target") or "")
        handle = str(raw.get("sourceHandle") or "out")
        if source not in by_id or target not in by_id:
            errors.append(_("A connection points at a node that does not exist."))
            continue
        if handle not in nodes.NODE_TYPES[by_id[source]["type"]]["outputs"]:
            errors.append(_("Node %(id)s has no output named %(handle)s.") % {"id": source, "handle": handle})
            continue
        if nodes.NODE_TYPES[by_id[target]["type"]]["inputs"] == 0:
            errors.append(_("Nothing can connect into a trigger."))
            continue
        key = (source, handle, target)
        if key in seen:
            continue
        seen.add(key)
        clean_edges.append({"id": f"e{source}-{target}-{handle}"[:200], "source": source, "target": target,
                            "sourceHandle": handle})
    clean = {"nodes": clean_nodes, "edges": clean_edges}
    try:
        order = topological_order(clean)
    except GraphError as exc:
        errors.append(str(exc))
    else:
        if triggers and len(triggers) == 1:
            reachable = _reachable(clean, triggers[0]["id"])
            orphans = [n["id"] for n in order if n["id"] not in reachable]
            if orphans:
                errors.append(_("These nodes are not connected to the trigger: %(ids)s") % {"ids": ", ".join(orphans)})
            errors.extend(entity_errors(clean, order))
    return clean, errors


def _kind_label(entity):
    return {ENTITY_PAYLOAD: _("webhook items"), ENTITY_ASSET: _("assets"), ENTITY_SCAN: _("scans")}.get(
        entity, _("findings"))


def _needs_findings(type_):
    meta = nodes.NODE_TYPES[type_]
    return (meta["category"] == "Findings" or type_ == "flow.dedupe_batch"
            or (meta["category"] == "Egress" and type_ not in nodes.ITEM_EGRESS))


def entity_errors(graph, order):
    """
    Check that every node gets the kind of item it works on (Engine item kinds).

    A trigger emits its ``entity``; Find Findings by a Value turns webhook items into findings on ``found`` and passes
    the rest on ``not_found``; every other node passes its input kind on. A node that changes or tickets findings
    downstream of webhook items or assets, or a node fed two kinds at once, is refused.
    """
    errors, emitted = [], {}
    incoming = defaultdict(list)
    for edge in graph["edges"]:
        incoming[edge["target"]].append((edge["source"], edge["sourceHandle"]))
    for node in order:
        type_ = node["type"]
        meta = nodes.NODE_TYPES[type_]
        label = str(meta["label"])
        if type_ in nodes.TRIGGERS:
            emitted[node["id"]] = dict.fromkeys(meta["outputs"], meta["entity"])
            continue
        kinds = {emitted.get(source, {}).get(handle) for source, handle in incoming[node["id"]]} - {None}
        if len(kinds) > 1:
            errors.append(_("%(label)s receives both findings and other items; give each kind its own path.")
                          % {"label": label})
            emitted[node["id"]] = {}
            continue
        kind = next(iter(kinds), None)
        if type_ == LOOKUP_NODE:
            if kind not in {None, ENTITY_PAYLOAD}:
                errors.append(_("%(label)s reads webhook items; this rule's trigger emits %(kind)s.")
                              % {"label": label, "kind": _kind_label(kind)})
            emitted[node["id"]] = {"found": ENTITY_FINDING, "not_found": ENTITY_PAYLOAD}
            continue
        if kind not in {None, ENTITY_FINDING} and _needs_findings(type_):
            errors.append(_("%(label)s works on findings; this rule's trigger emits %(kind)s.")
                          % {"label": label, "kind": _kind_label(kind)})
        report_scope = node["config"].get("scope")
        if type_ == REPORT_NODE and kind not in {None, ENTITY_FINDING} and report_scope not in {
                "template_default", *({"each_asset"} if kind == ENTITY_ASSET else ())}:
            errors.append(_("%(label)s: with %(kind)s, a report covers the template's own scope%(asset)s.")
                          % {"label": label, "kind": _kind_label(kind),
                             "asset": _(" or one asset per item") if kind == ENTITY_ASSET else ""})
        emitted[node["id"]] = dict.fromkeys(meta["outputs"], kind)
    return errors


def _num(value):
    try:
        return round(float(value), 1)
    except (TypeError, ValueError):
        return 0.0


def topological_order(graph):
    """Nodes in execution order (Kahn); raises GraphError on a cycle. Ties keep the graph's node order."""
    node_list = graph.get("nodes") or []
    index = {n["id"]: i for i, n in enumerate(node_list)}
    indegree = dict.fromkeys(index, 0)
    children = defaultdict(list)
    for edge in graph.get("edges") or []:
        if edge["source"] in index and edge["target"] in index:
            children[edge["source"]].append(edge["target"])
            indegree[edge["target"]] += 1
    queue = deque(sorted((i for i, d in indegree.items() if d == 0), key=index.get))
    order = []
    while queue:
        node_id = queue.popleft()
        order.append(node_list[index[node_id]])
        for child in sorted(children[node_id], key=index.get):
            indegree[child] -= 1
            if indegree[child] == 0:
                queue.append(child)
    if len(order) != len(node_list):
        raise GraphError(_("The rule graph has a loop. Remove a connection so items cannot flow in a circle."))
    return order


def _reachable(graph, start):
    children = defaultdict(list)
    for edge in graph["edges"]:
        children[edge["source"]].append(edge["target"])
    seen, stack = {start}, [start]
    while stack:
        for child in children[stack.pop()]:
            if child not in seen:
                seen.add(child)
                stack.append(child)
    return seen


def trigger_node(graph):
    for node in graph.get("nodes") or []:
        if node.get("type") in nodes.TRIGGERS:
            return node
    return None


def scoped_product_ids(graph):
    trigger = trigger_node(graph)
    return list((trigger or {}).get("config", {}).get("products") or [])


def is_linear(graph):
    """True when the builder's form mode can edit the graph: one chain, each node continuing on its first output."""
    order = topological_order(graph)
    edges = graph.get("edges") or []
    if len(edges) != max(0, len(order) - 1):
        return False
    for upstream, downstream in pairwise(order):
        meta = nodes.NODE_TYPES.get(upstream["type"])
        expected = meta["outputs"][0] if meta else "out"
        if not any(e["source"] == upstream["id"] and e["target"] == downstream["id"] and e["sourceHandle"] == expected
                   for e in edges):
            return False
    return True
