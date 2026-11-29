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
from django.conf import settings
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.jira import services as jira_services
from dojo.models import Finding, Product
from dojo.pro.archived import live
from dojo.pro.rules import actions, conditions, egress
from dojo.pro.rules.constants import (
    CHUNK_SIZE,
    ENTITY_ASSET,
    ENTITY_FINDING,
    ENTITY_PAYLOAD,
    ENTITY_SCAN,
    FINDING_TRIGGER,
    IMPORT_GROUP_TRIGGER,
    IMPORT_TRIGGER,
    LOOKUP_NODE,
    MAX_ITEM_DELIVERIES,
    MAX_RECORDED_IDS,
    MAX_REPORTS_PER_NODE,
    MAX_SCAN_ABSENCE_ITEMS,
    PREVIEW_SAMPLE_CHANGES,
    REPORT_NODE,
    SCAN_ABSENCE_TRIGGER,
    WEBHOOK_TRIGGER,
    NodeStatus,
    ReceiptStatus,
)
from dojo.pro.rules.graph import topological_order, trigger_node
from dojo.product.queries import get_authorized_products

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
    entity: str = ENTITY_FINDING

    @property
    def stats(self):
        return {"entity": self.entity, "scanned": self.scanned, "changed": len(self.changed_ids),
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
        # Non-finding items (webhook payload items) by key; their keys are strings, finding ids are ints.
        self.items = {}
        # The webhook item each finding was found for by "Find Findings by a Value" (its webhook.fields).
        self.finding_items = {}
        self.trigger_summary = {}
        # The trigger's output the items leave on (When a Group of Scans Has Landed: complete or incomplete).
        self.trigger_handle = None

    @staticmethod
    def _is_items(ids):
        return bool(ids) and isinstance(ids[0], str)

    def _item_ctx(self, item):
        return {**self.ctx, **item.get("ctx", {}), "webhook_fields": item.get("fields", {})}

    def _finding_ctx(self, finding_id):
        item = self.finding_items.get(finding_id)
        return self._item_ctx(item) if item is not None else self.ctx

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

    def scope_webhook_items(self, node):
        """
        The payload items of the receipt that woke the rule (preview: the receiver's saved sample payload).

        The receipt must belong to the trigger's receiver, and the rule owner must still be allowed to listen to that
        receiver (its owner, or a superuser); otherwise the rule sees nothing.
        """
        from dojo.pro.rules import webhooks  # noqa: PLC0415 -- webhooks imports the dispatcher and the models
        from dojo.pro.rules.models import WebhookReceipt, WebhookReceiver  # noqa: PLC0415 -- see above

        config = node["config"]
        self.result.entity = ENTITY_PAYLOAD
        receiver = WebhookReceiver.objects.filter(id=config.get("receiver")).first()
        if not webhooks.can_listen(self.owner, receiver):
            self.trigger_summary = {"receiver_unavailable": 1}
            return []
        if self.preview:
            body, headers, receipt_id = receiver.sample_payload, {}, None
        else:
            receipt = (WebhookReceipt.objects.filter(id=self.event.get("receipt_id"), receiver=receiver)
                       .exclude(status=ReceiptStatus.REJECTED).first())
            if receipt is None:
                self.trigger_summary = {"receipt_missing": 1}
                return []
            body, headers, receipt_id = receipt.body, receipt.headers, receipt.id
        if body is None:
            return []
        limit = self.preview_limit if self.preview else None
        items, stats = webhooks.build_items(config, body, headers=headers, receiver_name=receiver.name,
                                            receipt_id=receipt_id, **({"limit": limit} if limit else {}))
        if self.preview and stats.get("truncated"):
            self.result.truncated = True
        self.trigger_summary = stats
        for item in items:
            self.items[item["key"]] = item
        return [item["key"] for item in items]

    def scope_scan_absence(self, node):
        """
        On a Missing Scan: one asset item per (asset, scan type) whose latest scan is older than Expected within, read
        with Scan Cadence's query and classifier (a scan is a live Test whose target start is not in the future). The
        assets are the ones the rule owner can edit (archived ones are absent), narrowed by Assets. With Scan types
        listed, a pair never scanned is reported too and comes first; otherwise only types an asset already received
        are checked. Then most overdue first, at most MAX_SCAN_ABSENCE_ITEMS items. A fixed number of queries.
        """
        from dojo.pro.compliance.constants import CadenceStatus  # noqa: PLC0415 -- lazy import, avoids circular dependency
        from dojo.pro.compliance.queries import last_scans_by_type  # noqa: PLC0415 -- see above
        from dojo.pro.compliance.services import classify  # noqa: PLC0415 -- see above

        config = node["config"]
        self.result.entity = ENTITY_ASSET
        products = live(get_authorized_products(Permissions.Product_Edit, user=self.owner))
        if config.get("products"):
            products = products.filter(id__in=config["products"])
        wanted = list(dict.fromkeys(config.get("scan_types") or []))
        last = last_scans_by_type(products.order_by().values("id"), self.now, wanted)
        if wanted:
            canonical = {name.lower(): name for name in wanted}
            received = {(pid, name.lower()): at for (pid, name), at in last.items()}
            pairs = [(pid, canonical[key], received.get((pid, key)))
                     for pid in products.order_by("id").values_list("id", flat=True) for key in canonical]
        else:
            pairs = [(pid, name, at) for (pid, name), at in last.items()]
        interval = config["interval_days"]
        breaches = []
        for product_id, scan_type, at in pairs:
            if classify(at, interval, 0, self.now) in {CadenceStatus.OVERDUE, CadenceStatus.NEVER_SCANNED}:
                overdue = None if at is None else max(0, (self.now - at).days - interval)
                breaches.append((product_id, scan_type, at, overdue))
        breaches.sort(key=lambda b: (b[2] is not None, -(b[3] or 0), b[0], b[1].lower()))
        cap = self.preview_limit if self.preview else MAX_SCAN_ABSENCE_ITEMS
        if len(breaches) > cap:
            self.trigger_summary = {"truncated": len(breaches) - cap}
            self.result.truncated = True
            breaches = breaches[:cap]
        details = {p.id: p for p in Product.objects.filter(id__in={b[0] for b in breaches})
                   .select_related("prod_type").prefetch_related("tags")}
        base = settings.SITE_URL.rstrip("/")
        keys = []
        for index, (product_id, scan_type, at, overdue) in enumerate(breaches):
            product = details[product_id]
            last_import = at.isoformat() if at else ""
            ctx = {"scan_type": scan_type, "last_import": last_import, "days_overdue": overdue,
                   "expected_interval_days": interval, "never_imported": at is None}
            item = {
                "key": f"a{index}", "entity": ENTITY_ASSET, "product_id": product_id, "fields": None, "ctx": ctx,
                "title": f"{product.name}: {scan_type}",
                "values": {"product.name": product.name, "product.business_criticality": product.business_criticality,
                           "product.internet_accessible": product.internet_accessible,
                           "product.external_audience": product.external_audience,
                           "product.tags": [t.name for t in product.tags.all()],
                           "product_type.name": product.prod_type.name, "test.scan_type": scan_type},
                "public": {"id": product_id, "name": product.name, "organization": product.prod_type.name,
                           "url": base + reverse("view_product", args=(product_id,)), **ctx},
            }
            self.items[item["key"]] = item
            keys.append(item["key"])
        return keys

    def scope_import_group(self):
        """The scan items of the closed cycle that woke the rule: on ``complete`` or ``incomplete`` (preview: none)."""
        from dojo.pro.rules import import_groups  # noqa: PLC0415 -- import_groups imports the task module
        from dojo.pro.rules.models import ImportGroupCycle  # noqa: PLC0415 -- see above

        self.result.entity = ENTITY_SCAN
        cycle = ImportGroupCycle.objects.select_related("rule").filter(
            id=self.event.get("cycle_id"), rule_id=getattr(self.rule, "id", None)).first()
        if cycle is None:
            self.trigger_summary = {"no_closed_group": 1}
            return []
        status, scan_items, ctx = import_groups.items(cycle, self.owner)
        if status is None:
            self.trigger_summary = {"asset_unavailable": 1}
            return []
        self.trigger_handle = status
        self.ctx.update(ctx)
        for item in scan_items:
            self.items[item["key"]] = item
        self.trigger_summary = {"arrived": ctx["arrived_count"], "expected": ctx["expected_count"]}
        return [item["key"] for item in scan_items]

    # -------------------------------------------------------------------------------------------- nodes

    def node_filter(self, node, ids, trace):
        config = node["config"]
        rows = _normalized(config.get("conditions"))
        mode = config.get("mode", "all")
        if not rows:
            trace.output_counts = {"true": len(ids), "false": 0}
            return {"true": ids, "false": []}
        if self._is_items(ids):
            true_ids = [k for k in ids if conditions.matches_item(rows, mode, self.items[k], self.now)]
            false_ids = [k for k in ids if k not in set(true_ids)]
            trace.output_counts = {"true": len(true_ids), "false": len(false_ids)}
            return {"true": true_ids, "false": false_ids}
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
                              if conditions.matches(python_rows, mode, f, self.now, ctx=self._finding_ctx(f.id))]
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
                ctx = self._finding_ctx(finding.id)
                try:
                    change = actions.plan(type_, finding, config, ctx)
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
                            actions.apply(type_, finding, config, ctx, change, self.owner)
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

    def node_lookup(self, node, keys, trace):
        """
        Find Findings by a Value: render Value (then Fallback Value) for each webhook item and look the findings up
        among those the rule owner may edit (archived ones are absent). Matching values go through one query per
        chunk of values, never one per item, and only by an exact, parameterized match on the chosen column.
        """
        config = node["config"]
        items = [self.items[k] for k in keys if k in self.items]
        wanted = []
        for item in items:
            values = conditions.token_values(None, self._item_ctx(item))
            candidates = [conditions.render_template(config[key], values).strip()[:500]
                          for key in ("value", "fallback_value") if config.get(key)]
            wanted.append((item, [c for c in candidates if c]))
        mapping = self._lookup(config, {v for _, vs in wanted for v in vs})
        found, not_found, seen, limited = [], [], set(), 0
        for item, candidates in wanted:
            ids = next((mapping[v] for v in candidates if mapping.get(v)), [])
            fresh = [i for i in ids if i not in seen]
            if not ids:
                not_found.append(item["key"])
                continue
            if len(seen) + len(fresh) > config["limit"]:
                limited += 1
                not_found.append(item["key"])
                continue
            for finding_id in fresh:
                seen.add(finding_id)
                found.append(finding_id)
                self.finding_items[finding_id] = item
        trace.output_counts = {"found": len(found), "not_found": len(not_found)}
        trace.summary = {"items_found": len(items) - len(not_found), "items_not_found": len(not_found),
                         **({"limited": limited} if limited else {})}
        return {"found": found, "not_found": not_found}

    def _lookup(self, config, values):
        """{value: [finding id, ...]} for ``values`` under ``config["match_by"]``, within the owner's findings."""
        from dojo.models import JIRA_Issue  # noqa: PLC0415 -- app registry
        from dojo.pro.connectors.models import DownstreamTicket  # noqa: PLC0415 -- lazy import, avoids circular dependency

        match_by, groups = config["match_by"], config.get("include_group_members", True)
        allowed = live(get_authorized_findings(Permissions.Finding_Edit, user=self.owner))
        values = sorted(values)
        candidates = {}  # value -> finding ids or ("group", id) markers, before the authorization filter
        for chunk in (values[i:i + CHUNK_SIZE] for i in range(0, len(values), CHUNK_SIZE)):
            if match_by == "finding_id":
                rows = [(str(v), int(v)) for v in chunk if v.isdigit() and len(v) <= 18]
            elif match_by in {"unique_id_from_tool", "hash_code"}:
                rows = list(allowed.filter(**{f"{match_by}__in": chunk}).values_list(match_by, "id"))
            elif match_by == "tag":
                rows = list(allowed.filter(tags__name__in=chunk).values_list("tags__name", "id"))
            elif match_by == "jira_issue":
                rows = []
                for jira_id, jira_key, finding_id, group_id in JIRA_Issue.objects.filter(
                        Q(jira_id__in=chunk) | Q(jira_key__in=chunk)).values_list(
                        "jira_id", "jira_key", "finding_id", "finding_group_id"):
                    for value in {jira_id, jira_key} & set(chunk):
                        rows.extend(_target_rows(value, finding_id, group_id, groups))
            else:  # downstream_ticket
                rows = []
                for external_id, finding_id, group_id in DownstreamTicket.objects.filter(
                        external_id__in=chunk).values_list("external_id", "finding_id", "finding_group_id"):
                    rows.extend(_target_rows(external_id, finding_id, group_id, groups))
            for value, target in rows:
                candidates.setdefault(value, []).append(target)
        group_ids = {t[1] for targets in candidates.values() for t in targets if isinstance(t, tuple)}
        members = {}
        if group_ids:
            for finding_id, group_id in allowed.filter(finding_group__in=group_ids).values_list("id", "finding_group"):
                members.setdefault(group_id, []).append(finding_id)
        flat = {value: list(dict.fromkeys(i for t in targets for i in (members.get(t[1], []) if isinstance(t, tuple)
                                                                      else [t])))
                for value, targets in candidates.items()}
        ids = sorted({i for found in flat.values() for i in found})
        permitted = set()
        for chunk in _chunks(ids):
            permitted.update(allowed.filter(id__in=chunk).values_list("id", flat=True))
        return {value: [i for i in found if i in permitted] for value, found in flat.items()}

    def _egress_items(self, node, keys, trace):
        items = [self.items[k] for k in keys if k in self.items]
        ctx = {**self.ctx, "count": len(items)}
        if self.preview and node["type"] == REPORT_NODE:
            trace.summary = {"would_record": min(len(egress.report_scopes(node["config"], items=items)),
                                                 MAX_REPORTS_PER_NODE)}
        elif self.preview:
            per_item = node["type"] == "notify.webhook" and node["config"].get("per_item")
            trace.summary = {"would_record": min(len(items), MAX_ITEM_DELIVERIES) if per_item else 1}
        else:
            _, trace.summary = egress.record_items(node, items, ctx, rule=self.rule, run=self.run, mode=self.mode)
        trace.output_counts = {"out": len(keys)}
        return {"out": keys}

    def node_egress(self, node, ids, trace):
        if not ids:
            trace.summary = {"recorded": 0}
            trace.output_counts = {"out": 0}
            return {"out": []}
        if self._is_items(ids):
            return self._egress_items(node, ids, trace)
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
            elif node["type"] == REPORT_NODE:
                trace.summary = {"would_record": min(len(egress.report_scopes(node["config"], findings=findings)),
                                                     MAX_REPORTS_PER_NODE)}
            else:
                per_item = node["type"] in {"notify.webhook", "notify.slack", "notify.msteams", "notify.sns"} and \
                    node["config"].get("per_item")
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
                    if node["type"] == WEBHOOK_TRIGGER:
                        ids = self.scope_webhook_items(node)
                    elif node["type"] == SCAN_ABSENCE_TRIGGER:
                        ids = self.scope_scan_absence(node)
                    elif node["type"] == IMPORT_GROUP_TRIGGER:
                        ids = self.scope_import_group()
                    else:
                        ids = self.scope_ids(node)
                    self.result.scanned = len(ids)
                    self.ctx["count"] = len(ids)
                    trace.input_count = 0
                    handle = self.trigger_handle or "out"
                    trace.output_counts = {handle: len(ids)}
                    trace.summary = dict(self.trigger_summary)
                    outputs[node["id"]] = {handle: ids}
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
        if type_ == LOOKUP_NODE:
            return self.node_lookup(node, ids, trace)
        if type_ in actions.ACTION_TYPES:
            return self.node_action(node, ids, trace)
        return self.node_egress(node, ids, trace)


def _describe(finding, type_, change):
    shown = {k: v for k, v in change.items() if k != "fields"}
    return {"finding_id": finding.id, "title": finding.title, "severity": finding.severity, "change": shown}


def _target_rows(value, finding_id, group_id, groups):
    """A ticket's targets: its finding, or its finding group (expanded to members later) when groups count."""
    if finding_id:
        return [(value, finding_id)]
    if group_id and groups:
        return [(value, ("group", group_id))]
    return []
