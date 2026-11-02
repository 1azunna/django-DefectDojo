"""Shared helpers for the Triage Engine tests (no tests here)."""
from dojo.pro.rules import services
from dojo.pro.rules.constants import Mode
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


def chain(*steps):
    """A linear graph from (type, config) steps; If nodes continue on their true output."""
    nodes, edges = [], []
    for index, (type_, config) in enumerate(steps, start=1):
        nodes.append({"id": f"n{index}", "type": type_, "name": "", "config": config, "position": {"x": 0, "y": 0}})
        if index > 1:
            handle = "true" if nodes[index - 2]["type"] == "filter.if" else "out"
            edges.append({"id": f"e{index}", "source": f"n{index - 1}", "target": f"n{index}", "sourceHandle": handle})
    return {"nodes": nodes, "edges": edges}


def manual(*conditions, products=(), mode="all"):
    return ("trigger.manual", {"products": list(products), "conditions": list(conditions), "mode": mode})


def cond(path, op, value=None):
    return {"path": path, "op": op, "value": value}


class RulesWorldMixin(ProWorldMixin):

    """ProWorldMixin plus helpers to save and run rules."""

    @classmethod
    def save(cls, *steps, name="Rule", user=None, mode=Mode.LIVE, enabled=True):
        return services.save_rule(user=user or cls.admin, name=name, mode=mode, enabled=enabled, graph=chain(*steps))

    @staticmethod
    def run_rule(rule, event=None, trigger="manual"):
        claimed, run = services.claim_run(rule.id, trigger=trigger, event=event or {"type": trigger})
        return services.execute_run(claimed, run)
