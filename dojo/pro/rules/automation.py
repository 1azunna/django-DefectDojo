"""
Automation ledger for the Command Center: what rule runs changed, per asset and per action.

Registered with ``dojo.pro.command_center.automation.register_automation_provider`` in ``apps.ready()``.

Every rule action runs inside ``pghistory.context(source="pro_rules", rule_run_id=..., node_id=...)``,
so the finding audit trail (``FindingEvent``) is the ledger: one change = one distinct
(run, node, finding) triple. Changes are classified by the acting node's type and, for Set Status, by the
status configured in the rule version that ran. Simulate mode changes findings for real (only its egress is
held back), so its changes count too; deliveries count only when a live run actually sent them.
"""
from collections import Counter, defaultdict

from django.db.models import Q

from dojo.pro.rules.constants import RETENTION_DAYS, DeliveryStatus, Mode
from dojo.pro.rules.models import RuleDelivery, RuleRun, RuleVersion

STATUS_ACTIONS = {
    "mitigated": "closed", "false_positive": "closed", "out_of_scope": "closed", "inactive": "closed",
    "reopen": "reopened", "verified": "status_change", "unverified": "status_change",
}
TYPE_ACTIONS = {
    "finding.risk_accept": "status_change", "finding.set_severity": "updated", "finding.add_tags": "updated",
    "finding.add_note": "updated", "finding.set_reviewers": "updated", "finding.set_field": "updated",
}


def rule_actions(product_ids, start, end):
    from dojo.models import FindingEvent  # noqa: PLC0415 -- pghistory event models exist once apps are ready

    changes = set(
        FindingEvent.objects.filter(
            pgh_context__metadata__source="pro_rules",
            pgh_created_at__gte=start, pgh_created_at__lt=end,
            pgh_obj__test__engagement__product_id__in=list(product_ids),
        ).values_list(
            "pgh_context__metadata__rule_run_id", "pgh_context__metadata__node_id",
            "pgh_obj_id", "pgh_obj__test__engagement__product_id",
        ).distinct(),
    )
    node_kinds = _node_kinds({run_id for run_id, _node, _f, _p in changes})

    by_product = defaultdict(set)
    actions = Counter()
    for run_id, node_id, finding_id, product_id in changes:
        by_product[product_id].add(finding_id)
        kind = node_kinds.get((run_id, node_id))
        if kind:
            actions[kind] += 1

    deliveries = RuleDelivery.objects.filter(
        mode=Mode.LIVE, status=DeliveryStatus.SENT, sent_at__gte=start, sent_at__lt=end,
        product_id__in=list(product_ids),
    ).count()
    return {
        "by_product": {pid: len(fids) for pid, fids in by_product.items()},
        "actions": {key: actions.get(key, 0) for key in ("closed", "duplicate", "status_change", "updated",
                                                         "created", "reopened", "notified")} | {"notified": deliveries},
        "deliveries": deliveries,
        "retention_days": RETENTION_DAYS,
    }


def _node_kinds(run_ids):
    """Map (run id, node id) to an action key, using the graph of the rule version each run executed."""
    run_ids = {int(r) for r in run_ids if str(r).isdigit()}
    if not run_ids:
        return {}
    runs = list(RuleRun.objects.filter(id__in=run_ids).values_list("id", "rule_id", "rule_version"))
    wanted = Q()
    for _run, rule_id, version in runs:
        wanted |= Q(rule_id=rule_id, version=version)
    graphs = {(v.rule_id, v.version): v.graph for v in RuleVersion.objects.filter(wanted).only("rule_id", "version", "graph")}
    kinds = {}
    for run_id, rule_id, version in runs:
        for node in (graphs.get((rule_id, version)) or {}).get("nodes", []):
            type_ = node.get("type")
            if type_ == "finding.set_status":
                kind = STATUS_ACTIONS.get((node.get("config") or {}).get("status"))
            else:
                kind = TYPE_ACTIONS.get(type_)
            if kind:
                kinds[run_id, node.get("id")] = kind
                kinds[str(run_id), node.get("id")] = kind
    return kinds
