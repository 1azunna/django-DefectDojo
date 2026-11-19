"""
Shipped rule templates ("Start From a Template"). Each one arrives as a new rule, disabled and in simulate
mode, so nothing runs or sends until it has been configured and turned on. Templates are plain graphs:
nothing here is evaluated until a person creates, reviews and enables the rule.
"""
from django.utils.translation import gettext_lazy as _


def _chain(*steps):
    """A linear graph from (type, config[, handle]) steps: the trigger first, If nodes continue on true."""
    graph_nodes, edges = [], []
    for index, step in enumerate(steps, start=1):
        type_, config = step[0], step[1]
        node_id = f"n{index}"
        graph_nodes.append({"id": node_id, "type": type_, "name": "", "config": config,
                            "position": {"x": 0, "y": (index - 1) * 140}})
        if index > 1:
            previous = graph_nodes[index - 2]
            handle = {"filter.if": "true", "trigger.import_group": "complete"}.get(previous["type"], "out")
            edges.append({"id": f"en{index - 1}-n{index}-{handle}", "source": previous["id"], "target": node_id,
                          "sourceHandle": handle})
    return {"nodes": graph_nodes, "edges": edges}


def _if(*rows, mode="all"):
    return ("filter.if", {"conditions": [{"path": p, "op": o, "value": v} for p, o, v in rows], "mode": mode})


ACTIVE = {"path": "finding.active", "op": "eq", "value": True}

TEMPLATES = (
    {
        "slug": "alert-new-kev", "category": _("Imports"),
        "name": _("Alert on new Known Exploited findings"),
        "description": _("When an import creates findings that CISA lists as known exploited, raise an in-app "
                         "alert so someone looks at them the same day."),
        "steps": (_("A finding is created"), _("Known exploited"), _("Raise an in-app alert")),
        "setup": (_("Pick the alert recipients (empty alerts every superuser)."),),
        "graph": _chain(
            ("trigger.finding", {"on": "created", "products": [], "conditions": [], "mode": "all"}),
            _if(("finding.known_exploited", "eq", True)),
            ("notify.alert", {"title": "Triage Engine: {{ ctx.rule_name }}",
                              "description": "{{ ctx.count }} new known exploited finding(s) landed.",
                              "recipients": []}),
        ),
    },
    {
        "slug": "tag-new-critical-high", "category": _("Imports"),
        "name": _("Tag new Critical and High findings for triage"),
        "description": _("Tags every new Critical or High finding with needs-triage, so a saved finding filter "
                         "becomes the team's triage queue."),
        "steps": (_("A finding is created"), _("Critical or High"), _("Add the needs-triage tag")),
        "setup": (_("Optionally narrow the trigger scope to the assets your team owns."),),
        "graph": _chain(
            ("trigger.finding", {"on": "created", "products": [], "conditions": [], "mode": "all"}),
            _if(("finding.severity", "in", ["Critical", "High"])),
            ("finding.add_tags", {"tags": ["needs-triage"]}),
        ),
    },
    {
        "slug": "scan-landed-email", "category": _("Imports"),
        "name": _("Email when a scan has landed"),
        "description": _("Sends one email per import or reimport, with the number of findings the scan "
                         "reported."),
        "steps": (_("A scan has landed"), _("Send an email")),
        "setup": (_("Turn on email notifications in System Settings."), _("Add the recipient addresses.")),
        "graph": _chain(
            ("trigger.import", {"scan_types": [], "findings": "all", "products": [], "conditions": [], "mode": "all"}),
            ("notify.email", {"recipients": [], "subject": "Triage Engine: {{ ctx.rule_name }}",
                              "body": "A scan landed with {{ ctx.count }} finding(s)."}),
        ),
    },
    {
        "slug": "epss-escalation", "category": _("Prioritization"),
        "name": _("Flag findings with a high EPSS score"),
        "description": _("Every day, tags active findings whose EPSS score is at least 0.5 and leaves a note, so "
                         "likely-to-be-exploited findings stand out."),
        "steps": (_("Every day at 06:00"), _("EPSS at least 0.5"), _("Add the epss-high tag"), _("Add a note")),
        "setup": (_("Finding enrichment (EPSS) must be switched on."),),
        "graph": _chain(
            ("trigger.schedule", {"frequency": "daily", "minute": "0", "hour": "6", "weekday": "0", "products": [],
                                  "conditions": [ACTIVE], "mode": "all"}),
            _if(("finding.epss_score", "gte", 0.5)),
            ("finding.add_tags", {"tags": ["epss-high"]}),
            ("finding.add_note", {"note": "EPSS score is at least 0.5: flagged by {{ ctx.rule_name }}."}),
        ),
    },
    {
        "slug": "verify-new-kev", "category": _("Prioritization"),
        "name": _("Verify new findings that are known exploited"),
        "description": _("Marks new findings that CISA lists as known exploited as verified and notes why, so they "
                         "enter the verified queue without waiting for a person."),
        "steps": (_("A finding is created"), _("Known exploited"), _("Set status: verified")),
        "setup": (_("Finding enrichment (CISA KEV) must be switched on."),),
        "graph": _chain(
            ("trigger.finding", {"on": "created", "products": [], "conditions": [], "mode": "all"}),
            _if(("finding.known_exploited", "eq", True)),
            ("finding.set_status", {"status": "verified",
                                    "note": "Verified by {{ ctx.rule_name }}: listed in CISA KEV."}),
        ),
    },
    {
        "slug": "sla-breach-digest", "category": _("Hygiene"),
        "name": _("Weekly alert for findings past their SLA"),
        "description": _("Every Monday, alerts on active findings whose SLA expiration date has passed."),
        "steps": (_("Every Monday at 08:00"), _("SLA date has passed"), _("Raise an in-app alert")),
        "setup": (_("Pick the alert recipients."),),
        "graph": _chain(
            ("trigger.schedule", {"frequency": "weekly", "minute": "0", "hour": "8", "weekday": "0", "products": [],
                                  "conditions": [ACTIVE], "mode": "all"}),
            _if(("finding.sla_expiration_date", "older_than_days", 0)),
            ("notify.alert", {"title": "Triage Engine: {{ ctx.rule_name }}",
                              "description": "{{ ctx.count }} active finding(s) are past their SLA.",
                              "recipients": []}),
        ),
    },
    {
        "slug": "risk-accept-old-info", "category": _("Hygiene"),
        "name": _("Risk-accept informational findings older than 30 days"),
        "description": _("Every week, risk-accepts active Info findings first seen more than 30 days ago, on "
                         "assets that allow simple risk acceptance. Review the preview before turning it on."),
        "steps": (_("Every Sunday at 03:00"), _("Info, older than 30 days"), _("Accept risk")),
        "setup": (_("Enable simple risk acceptance on the assets in scope."),),
        "graph": _chain(
            ("trigger.schedule", {"frequency": "weekly", "minute": "0", "hour": "3", "weekday": "6", "products": [],
                                  "conditions": [ACTIVE], "mode": "all"}),
            _if(("finding.severity", "eq", "Info"), ("finding.date", "older_than_days", 30)),
            ("finding.risk_accept", {"max_severity": "Info"}),
        ),
    },
    {
        "slug": "fedramp-class-c-machine-cadence", "category": _("FedRAMP Class C"),
        "name": _("FedRAMP Class C: machine-based scan cadence"),
        "description": _("Every day, reports each asset whose machine-based scan has not arrived for 4 days (FedRAMP "
                         "Class C asks for 3; the extra day absorbs a scanner that runs exactly every 3 days)."),
        "steps": (_("No scan in 4 days"), _("Alert the compliance owner")),
        "setup": (_("List the scan types your machines must report."), _("Pick the alert recipients.")),
        "graph": _chain(
            ("trigger.scan_absence", {"frequency": "daily", "minute": "0", "hour": "6", "weekday": "0",
                                      "interval_days": 4, "scan_types": [], "products": []}),
            ("notify.alert", {"title": "Missing scans: {{ ctx.rule_name }}",
                              "description": "{{ ctx.count }} asset and scan type pair(s) have had no scan within "
                                             "the expected interval.",
                              "recipients": []}),
        ),
    },
)
TEMPLATES += (
    {
        "slug": "scan-group-landed", "category": _("Imports"),
        "name": _("Report when a group of scans has landed"),
        "description": _("Waits for every scan type an asset received in the last 30 days to land again (or the types "
                         "you list), then raises an in-app alert with what arrived."),
        "steps": (_("Every listed scan landed"), _("Raise an in-app alert")),
        "setup": (_("Keep 'Every scan type seen recently', or list the scan types your pipeline runs."),
                  _("Pick the alert recipients.")),
        "graph": _chain(
            ("trigger.import_group", {"products": [], "membership_mode": "learned", "members": [],
                                      "lookback_days": 30, "correlate_by": "none", "tag_prefix": "",
                                      "cycle_mode": "rolling", "max_wait_minutes": 1440, "settle_minutes": 2,
                                      "on_failure": "wait_for_deadline"}),
            ("notify.alert", {"title": "Scans landed: {{ ctx.rule_name }}", "description": "{{ ctx.import_summary }}",
                              "recipients": []}),
        ),
    },
)
BY_SLUG = {t["slug"]: t for t in TEMPLATES}


def gallery():
    """Templates grouped by category for the gallery dialog."""
    groups = {}
    for template in TEMPLATES:
        groups.setdefault(str(template["category"]), []).append(template)
    return list(groups.items())
