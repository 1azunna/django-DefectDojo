"""
The executor: runs a validated rule graph over findings and returns a per-node trace.

Items flow through the graph as finding ids, most severe first. The trigger selects them in SQL: the
findings the owner may edit (``get_authorized_findings(Finding_Edit, owner)``), narrowed by the event's
finding ids and the trigger's scope. ``If / Filter`` pushes plain column conditions into SQL and evaluates
the rest (patterns) in Python on loaded findings. Finding nodes change findings through OSS helpers
(``actions.py``); egress nodes write deliveries (``egress.py``).

Modes:
* live / simulate (a real run, inside one transaction): finding changes are made for real; egress is
  ``pending`` (live, sent after commit) or ``simulated`` (never sent). An error rolls the whole run back.
* preview: nothing is written. Finding nodes only plan their change and the planned field values are
  mirrored on in-memory findings, so later nodes see them; egress counts what it would record.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

import pghistory
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.jira import services as jira_services
from dojo.models import Finding
from dojo.pro.archived import live
from dojo.pro.rules import actions, conditions, egress
from dojo.pro.rules.constants import (
    CHUNK_SIZE,
    FINDING_TRIGGER,
    IMPORT_TRIGGER,
    MAX_ITEM_DELIVERIES,
    MAX_RECORDED_IDS,
    PREVIEW_SAMPLE_CHANGES,
    NodeStatus,
)
from dojo.pro.rules.graph import topological_order, trigger_node

logger = logging.getLogger(__name__)


@dataclass
class NodeTrace:
    node_id: str
    node_type: str
    label: str
    order: int
    status: str = NodeStatus.SUCCESS
    input_count: int = 0
    output_counts: dict = field(default_factory=dict)
    summary: dict = field(default_factory=dict)
    error: str = ""
    changes: list = field(default_factory=list)  # preview only: a sample of proposed changes

    def as_dict(self):
        return {"node_id": self.node_id, "node_type": self.node_type, "label": self.label, "order": self.order,
                "status": self.status, "input_count": self.input_count, "output_counts": self.output_counts,
                "summary": self.summary, "error": self.error, "changes": self.changes}


@dataclass
class Result:
    scanned: int = 0
    changed_ids: set = field(default_factory=set)
    traces: list = field(default_factory=list)
    error: str = ""
    truncated: bool = False
    changed_fields: dict = field(default_factory=dict)
    changed_field_values: dict = field(default_factory=dict)

    @property
    def stats(self):
        return {"entity": "finding", "scanned": self.scanned, "changed": len(self.changed_ids),
                "left_alone": max(0, self.scanned - len(self.changed_ids)), "cascaded_events": [],
                "changed_ids": sorted(self.changed_ids)[:MAX_RECORDED_IDS]}


class RunError(Exception):

    def __init__(self, message, result):
        super().__init__(message)
        self.result = result


def _label(node):
    from dojo.pro.rules.nodes import NODE_TYPES  # noqa: PLC0415 -- avoid an import cycle at module load

    return node.get("name") or str(NODE_TYPES[node["type"]]["label"])


def _normalized(rows):
    return [conditions.normalize(row) for row in rows or []]


def load_findings(ids, *, extra_prefetch=()):
    """Findings by id with everything conditions, templates and actions read, in one round per relation."""
    queryset = (live(Finding.objects.filter(id__in=ids))
                .select_related("test__test_type", "test__engagement__product__prod_type", "pro_priority")
                .prefetch_related("tags", "test__engagement__product__tags",
                                  "vulnerability_references__vulnerability", *extra_prefetch))
    by_id = {f.id: f for f in queryset}
    return [by_id[i] for i in ids if i in by_id]


def _chunks(ids):
    for start in range(0, len(ids), CHUNK_SIZE):
        yield ids[start:start + CHUNK_SIZE]


class Executor:

    def __init__(self, *, graph, owner, rule_name, mode, event=None, preview=False, preview_limit=25, rule=None,
                 run=None, now=None):
        self.graph = graph
        self.owner = owner
        self.mode = mode
        self.event = event or {}
        self.preview = preview
        self.preview_limit = preview_limit
        self.rule = rule
        self.run = run
        self.now = now or timezone.now()
        self.ctx = {"rule_name": rule_name, "rule_id": getattr(rule, "id", None), "run_id": getattr(run, "id", None),
                    "mode": "preview" if preview else mode, "trigger": self.event.get("type", ""), "count": 0,
                    "changed_fields": self.event.get("changed_fields") or []}
        self.result = Result()
        # Preview: findings stay in memory so planned changes carry forward (never saved); _modified holds
        # the ids whose in-memory state differs from the database.
        self._cache = {}
        self._modified = set()

    # -------------------------------------------------------------------------------------------- items

    def _findings(self, ids, extra_prefetch=()):
        if not self.preview:
            return load_findings(ids, extra_prefetch=extra_prefetch)
        missing = [i for i in ids if i not in self._cache]
        for finding in load_findings(missing, extra_prefetch=extra_prefetch) if missing else ():
            self._cache[finding.id] = finding
        return [self._cache[i] for i in ids if i in self._cache]

    def scope_ids(self, node):
        config = node["config"]
        queryset = live(get_authorized_findings(Permissions.Finding_Edit, user=self.owner))
        event_ids = self.event.get("finding_ids")
        # An event hands over its findings; a hand-started run of an event rule sweeps the rule's scope.
        if node["type"] in {FINDING_TRIGGER, IMPORT_TRIGGER} and not self.event.get("sweep"):
            queryset = queryset.filter(id__in=event_ids or [])
        if config.get("products"):
            queryset = queryset.filter(test__engagement__product_id__in=config["products"])
        rows = _normalized(config.get("conditions"))
        q, python_rows = conditions.conditions_q(rows, config.get("mode", "all"), self.now)
        if q is not None:
            queryset = queryset.filter(q)
        ids = list(queryset.order_by("numerical_severity", "id").values_list("id", flat=True).distinct())
        ids = list(dict.fromkeys(ids))
        if python_rows:
            ids = [f.id for chunk in _chunks(ids) for f in self._findings(chunk)
                   if conditions.matches(python_rows, config.get("mode", "all"), f, self.now, ctx=self.ctx)]
        if self.preview and len(ids) > self.preview_limit:
            self.result.truncated = True
            ids = ids[:self.preview_limit]
        return ids

    # -------------------------------------------------------------------------------------------- nodes

    def node_filter(self, node, ids, trace):
        config = node["config"]
        rows = _normalized(config.get("conditions"))
        mode = config.get("mode", "all")
        if not rows:
            trace.output_counts = {"true": len(ids), "false": 0}
            return {"true": ids, "false": []}
        q, python_rows = conditions.conditions_q(rows, mode, self.now)
        # Preview findings may carry unsaved planned changes, which SQL cannot see.
        if self.preview and any(i in self._modified for i in ids):
            q, python_rows = None, rows
        passed = set()
        for chunk in _chunks(ids):
            candidates = chunk
            if q is not None:
                candidates = set(live(Finding.objects.filter(id__in=chunk)).filter(q).values_list("id", flat=True).distinct())
                candidates = [i for i in chunk if i in candidates]
            if python_rows:
                candidates = [f.id for f in self._findings(candidates)
                              if conditions.matches(python_rows, mode, f, self.now, ctx=self.ctx)]
            passed.update(candidates)
        true_ids = [i for i in ids if i in passed]
        false_ids = [i for i in ids if i not in passed]
        trace.output_counts = {"true": len(true_ids), "false": len(false_ids)}
        return {"true": true_ids, "false": false_ids}

    def node_limit(self, node, ids, trace):
        kept = ids[:node["config"]["count"]]
        trace.output_counts = {"out": len(kept)}
        trace.summary = {"dropped": len(ids) - len(kept)} if len(ids) > len(kept) else {}
        return {"out": kept}

    def node_dedupe(self, node, ids, trace):
        key = node["config"]["key"]
        seen, kept = set(), []
        for chunk in _chunks(ids):
            for finding in self._findings(chunk):
                if key == "component":
                    value = (finding.component_name or "", finding.component_version or "")
                    value = value if any(value) else None
                elif key == "vulnerability_id":
                    value = (finding.vulnerability_ids or [None])[0]
                else:
                    value = getattr(finding, key) or None
                if value is None or value not in seen:
                    kept.append(finding.id)
                if value is not None:
                    seen.add(value)
        trace.output_counts = {"out": len(kept)}
        trace.summary = {"duplicates": len(ids) - len(kept)} if len(ids) > len(kept) else {}
        return {"out": kept}

    def node_action(self, node, ids, trace):
        type_, config = node["type"], node["config"]
        summary = {"affected": 0, "unchanged": 0}
        extra = ("notes",) if type_ == "finding.add_note" else ("reviewers",) if type_ == "finding.set_reviewers" else ()
        for chunk in _chunks(ids):
            for finding in self._findings(chunk, extra_prefetch=extra):
                try:
                    change = actions.plan(type_, finding, config, self.ctx)
                    if change is None:
                        summary["unchanged"] += 1
                        continue
                    if self.preview:
                        actions.preview_apply(finding, change)
                        self._modified.add(finding.id)
                        if len(trace.changes) < PREVIEW_SAMPLE_CHANGES:
                            trace.changes.append(_describe(finding, type_, change))
                    else:
                        with pghistory.context(rule_id=self.ctx["rule_id"], rule_run_id=self.ctx["run_id"],
                                               node_id=node["id"], source="pro_rules"):
                            actions.apply(type_, finding, config, self.ctx, change, self.owner)
                except actions.Skip as skip:
                    summary[skip.key] = summary.get(skip.key, 0) + 1
                    continue
                summary["affected"] += 1
                self.result.changed_ids.add(finding.id)
                if not self.preview:
                    touched = set(change.get("fields", {}).keys())
                    if change.get("tags"):
                        touched.add("tags")
                    if change.get("note") or type_ == "finding.add_note":
                        touched.add("notes")
                    self.result.changed_fields.setdefault(finding.id, set()).update(touched)
                    self.result.changed_field_values.setdefault(finding.id, {}).update(change.get("fields", {}))
        trace.summary = {k: v for k, v in summary.items() if v or k in {"affected", "unchanged"}}
        trace.output_counts = {"out": len(ids)}
        return {"out": ids}

    def node_egress(self, node, ids, trace):
        if not ids:
            trace.summary = {"recorded": 0}
            trace.output_counts = {"out": 0}
            return {"out": []}
        findings = [f for chunk in _chunks(ids) for f in self._findings(chunk)]
        ctx = {**self.ctx, "count": len(findings)}
        if self.preview:
            if node["type"] == "ticket.jira":
                seen_groups = set()
                skipped_already_ticketed = 0
                skipped_no_project = 0
                would_record = 0
                skip_existing = node["config"].get("skip_existing", True)
                update_existing = node["config"].get("update_existing", False)
                project_of = egress.jira_lookups(findings[:MAX_ITEM_DELIVERIES])
                for finding in findings[:MAX_ITEM_DELIVERIES]:
                    fg = getattr(finding, "finding_group", None)
                    if fg is not None:
                        if fg.id in seen_groups:
                            skipped_already_ticketed += 1
                            continue
                        seen_groups.add(fg.id)

                    has_issue = jira_services.has_issue(finding) or (fg is not None and jira_services.has_issue(fg))
                    if has_issue:
                        if skip_existing or not update_existing:
                            skipped_already_ticketed += 1
                            continue

                    jira_project = project_of(finding)
                    if not jira_project:
                        skipped_no_project += 1
                        would_record += 1
                    else:
                        would_record += 1

                skipped = max(0, len(findings) - MAX_ITEM_DELIVERIES)
                summary = {
                    "would_record": would_record,
                    "skipped_already_ticketed": skipped_already_ticketed,
                    "skipped_no_project": skipped_no_project,
                }
                if skipped:
                    summary["skipped_limit"] = skipped
                trace.summary = summary
            elif node["type"] == "ticket.downstream":
                trace.summary = {"would_record": min(len(findings), MAX_ITEM_DELIVERIES)}
            else:
                per_item = node["type"] in {"notify.webhook", "notify.slack", "notify.msteams"} and node["config"].get("per_item")
                trace.summary = {"would_record": len(findings) if per_item else 1}
        else:
            _, summary = egress.record(node, findings, ctx, rule=self.rule, run=self.run, mode=self.mode)
            trace.summary = summary
        trace.output_counts = {"out": len(ids)}
        return {"out": ids}

    # -------------------------------------------------------------------------------------------- run

    def execute(self):
        order = topological_order(self.graph)
        trigger = trigger_node(self.graph)
        incoming = {}
        for edge in self.graph.get("edges") or []:
            incoming.setdefault(edge["target"], []).append((edge["source"], edge["sourceHandle"]))
        outputs = {}
        for position, node in enumerate(order):
            trace = NodeTrace(node["id"], node["type"], _label(node), position)
            self.result.traces.append(trace)
            try:
                if node is trigger:
                    ids = self.scope_ids(node)
                    self.result.scanned = len(ids)
                    self.ctx["count"] = len(ids)
                    trace.input_count = 0
                    trace.output_counts = {"out": len(ids)}
                    outputs[node["id"]] = {"out": ids}
                    continue
                ids = []
                for source, handle in incoming.get(node["id"], []):
                    ids.extend(outputs.get(source, {}).get(handle, []))
                ids = list(dict.fromkeys(ids))
                trace.input_count = len(ids)
                if not incoming.get(node["id"]):
                    trace.status = NodeStatus.NOT_REACHED
                    outputs[node["id"]] = {}
                    continue
                outputs[node["id"]] = self._dispatch(node, ids, trace)
            except Exception as exc:
                trace.status = NodeStatus.ERROR
                trace.error = str(exc)[:2000] or exc.__class__.__name__
                self.result.error = f"{trace.label}: {trace.error}"
                logger.exception("Triage Engine node %s (%s) failed", node["id"], node["type"])
                raise RunError(self.result.error, self.result) from exc
        return self.result

    def _dispatch(self, node, ids, trace):
        type_ = node["type"]
        if type_ == "filter.if":
            return self.node_filter(node, ids, trace)
        if type_ == "flow.limit":
            return self.node_limit(node, ids, trace)
        if type_ == "flow.dedupe_batch":
            return self.node_dedupe(node, ids, trace)
        if type_ in actions.ACTION_TYPES:
            return self.node_action(node, ids, trace)
        return self.node_egress(node, ids, trace)


def _describe(finding, type_, change):
    shown = {k: v for k, v in change.items() if k != "fields"}
    return {"finding_id": finding.id, "title": finding.title, "severity": finding.severity, "change": shown}
