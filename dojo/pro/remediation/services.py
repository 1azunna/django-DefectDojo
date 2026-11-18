"""
Remediation Center business logic: the grouping engine and the action workflow. No HTTP here.

Grouping engine (``regroup_product`` / ``regroup``)
--------------------------------------------------
For one asset at a time, inside one transaction:

1. Classify every open finding (active, not duplicate / false positive / out of scope / risk accepted /
   mitigated) with ``grouping.classify`` and group them by grouping key.
2. Upsert one automatic action per key and move each finding's membership to it. Manual memberships and
   manual actions are never touched. Closed findings keep their membership, so an action remembers what
   it resolved and reopens when one of them reopens.
3. Refresh each action's cache from its members: deadline (the earliest SLA among open findings, which sets
   the driving finding), counts, CVEs, KEV, severity, risk (from ``Finding.pro_priority``), upgrade target.
4. Complete an action when every finding it resolves is closed (recording whether they were fixed or closed
   for another reason), reopen a completed action when one of its findings is open again, and delete an
   automatic action that has no findings left.
5. Attach every action to the campaign of its subject (created on first use, deleted when empty).

It runs after every import and finding save (debounced Celery task), nightly, from
``manage.py regroup_remediation_actions`` and from "Regroup Now". It never runs on a page view.
"""
from __future__ import annotations

import logging
import operator
from collections import defaultdict

from django.conf import settings
from django.db import transaction
from django.db.models import Count, Min, Q
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import ngettext

from dojo.pro.archived import live, live_q
from dojo.pro.remediation import grouping
from dojo.pro.remediation.constants import (
    MANUAL_STATUSES,
    NO_SEVERITY_RANK,
    SEVERITY_RANK,
    ActionStatus,
    ActivityKind,
    Membership,
    Rule,
)
from dojo.pro.remediation.models import (
    RemediationAction,
    RemediationActionFinding,
    RemediationActivity,
    RemediationCampaign,
)
from dojo.pro.remediation.queries import live_actions

logger = logging.getLogger(__name__)

OPEN_FINDING_Q = Q(active=True, duplicate=False, false_p=False, out_of_scope=False, risk_accepted=False,
                   is_mitigated=False)
DEFAULT_RISK_BANDS = [10, 47, 66, 100]
EMPTY_MITIGATIONS = {"", "n/a", "na", "none", "no solution provided", "-"}
FINDING_FIELDS = (
    "id", "title", "severity", "component_name", "component_version", "fix_version", "file_path",
    "sast_source_file_path", "line", "sast_source_line", "cwe", "vuln_id_from_tool", "mitigation",
    "sla_expiration_date", "known_exploited", "test__test_type__name", "test__test_type__static_tool",
    "test__test_type__dynamic_tool",
)
ENGINE_FIELDS = (
    "rule", "confidence", "rationale", "rationale_text", "action_type", "source_category", "scope_type",
    "scope_label", "scope_detail", "title", "subject", "component_name", "current_versions", "target_version",
    "target_alternatives", "major_upgrade", "solution", "due_date", "driving_finding", "open_findings",
    "total_findings", "cve_count", "kev_count", "max_severity", "severity_rank", "max_priority", "max_risk",
    "max_risk_score", "risk_bands", "scanners", "last_computed_at",
)
STATUS_FIELDS = ("status", "status_changed_at", "completed_at", "reopen_count")


# --------------------------------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------------------------------

def _hosts_for(finding_ids) -> dict[int, list]:
    """Finding id -> [(protocol, host, port)] from the finding's locations (v3) or endpoints."""
    hosts = defaultdict(list)
    if not finding_ids:
        return hosts
    if getattr(settings, "V3_FEATURE_LOCATIONS", False):
        from dojo.location.models import LocationFindingReference  # noqa: PLC0415 -- app registry

        rows = (LocationFindingReference.objects.filter(finding_id__in=finding_ids, location__location_type="url")
                .values_list("finding_id", "location__url__protocol", "location__url__host", "location__url__port"))
    else:
        from dojo.models import Endpoint_Status  # noqa: PLC0415 -- app registry

        rows = (Endpoint_Status.objects.filter(finding_id__in=finding_ids)
                .values_list("finding_id", "endpoint__protocol", "endpoint__host", "endpoint__port"))
    for finding_id, protocol, host, port in rows.iterator(chunk_size=5000):
        if host:
            hosts[finding_id].append((protocol or "", host, port))
    return hosts


def _cves_for(finding_ids) -> dict[int, set]:
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415 -- app registry

    cves = defaultdict(set)
    if finding_ids:
        rows = (FindingVulnerabilityReference.objects
                .filter(finding_id__in=finding_ids, vulnerability__vulnerability_id__istartswith="CVE-")
                .values_list("finding_id", "vulnerability__vulnerability_id"))
        for finding_id, vuln_id in rows.iterator(chunk_size=5000):
            cves[finding_id].add(vuln_id.upper())
    return cves


def _priorities_for(finding_ids) -> dict[int, tuple]:
    from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- app registry

    if not finding_ids:
        return {}
    rows = (FindingPriority.objects.filter(finding_id__in=finding_ids, risk__isnull=False)
            .values_list("finding_id", "priority", "risk", "risk_score", "factors__bands"))
    return {fid: (priority, risk, score, bands) for fid, priority, risk, score, bands in rows.iterator(chunk_size=5000)}


def _facts(row, product) -> grouping.FindingFacts:
    return grouping.FindingFacts(
        id=row["id"], product_id=product["id"], product_name=product["name"], title=row["title"] or "",
        severity=row["severity"] or "", test_type=row["test__test_type__name"] or "",
        static_tool=bool(row["test__test_type__static_tool"]), dynamic_tool=bool(row["test__test_type__dynamic_tool"]),
        component_name=row["component_name"] or "", component_version=row["component_version"] or "",
        fix_version=row["fix_version"] or "", file_path=row["file_path"] or row["sast_source_file_path"] or "",
        line=row["line"] or row["sast_source_line"], cwe=row["cwe"], vuln_id_from_tool=row["vuln_id_from_tool"] or "",
        mitigation=row["mitigation"] or "", hosts=row.get("_hosts", []),
    )


def _sev_rank(severity):
    return SEVERITY_RANK.get(severity or "", NO_SEVERITY_RANK)


def _clean_mitigation(text):
    text = (text or "").strip()
    return "" if text.lower().strip(" .") in EMPTY_MITIGATIONS else text


def closure_reason(row) -> str:
    """Why a member finding is closed: fixed, risk_accepted, false_positive, out_of_scope, duplicate or inactive."""
    if row["false_p"]:
        return "false_positive"
    if row["risk_accepted"]:
        return "risk_accepted"
    if row["out_of_scope"]:
        return "out_of_scope"
    if row["duplicate"]:
        return "duplicate"
    if row["is_mitigated"]:
        return "fixed"
    return "inactive"


# --------------------------------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------------------------------

def _new_action(product_id, cls):
    return RemediationAction(
        product_id=product_id, grouping_key=cls.grouping_key, rule=cls.rule, confidence=cls.confidence,
        action_type=cls.action_type, source_category=cls.source_category, scope_type=cls.scope_type,
        scope_label=cls.scope_label, scope_detail=cls.scope_detail, title=cls.title, subject=cls.subject,
        component_name=cls.component_name, rationale_text=cls.rationale_text, status=ActionStatus.NEW,
    )


def _refresh(action, open_items, closed_rows, cves, priorities, now):
    """Recompute the engine-owned fields of one action from its members (pure apart from ``action``)."""
    overridden = set(action.overridden_fields or [])
    open_items = sorted(open_items, key=lambda item: (_sev_rank(item[0]["severity"]), item[0]["id"]))
    values = {"open_findings": len(open_items), "total_findings": len(open_items) + len(closed_rows)}
    if open_items:
        rep_row, rep_cls = open_items[0]
        with_sla = [row for row, _cls in open_items if row["sla_expiration_date"]]
        driving = min(with_sla, key=lambda r: (r["sla_expiration_date"], _sev_rank(r["severity"]), r["id"])) if with_sla else None
        open_ids = [row["id"] for row, _cls in open_items]
        scored = [priorities[i] for i in open_ids if i in priorities]
        top = max(scored, key=operator.itemgetter(0)) if scored else None
        values.update({
            "rule": rep_cls.rule, "confidence": rep_cls.confidence, "action_type": rep_cls.action_type,
            "source_category": rep_cls.source_category, "scope_type": rep_cls.scope_type,
            "scope_label": rep_cls.scope_label, "scope_detail": rep_cls.scope_detail, "subject": rep_cls.subject,
            "component_name": rep_cls.component_name, "rationale_text": rep_cls.rationale_text,
            "due_date": driving["sla_expiration_date"] if driving else None,
            "driving_finding_id": driving["id"] if driving else None,
            "cve_count": len(set().union(*(cves.get(i, set()) for i in open_ids))),
            "kev_count": sum(1 for row, _cls in open_items if row["known_exploited"]),
            "max_severity": rep_row["severity"] or "", "severity_rank": _sev_rank(rep_row["severity"]),
            "max_priority": top[0] if top else None, "max_risk": top[1] if top else None,
            "max_risk_score": top[2] if top else None,
            "risk_bands": (top[3] if top and isinstance(top[3], list) and len(top[3]) == 4 else DEFAULT_RISK_BANDS),
            "scanners": sorted({row["test__test_type__name"] for row, _cls in open_items if row["test__test_type__name"]}),
            "solution": next((m for m in (_clean_mitigation(row["mitigation"]) for row, _cls in open_items) if m), ""),
        })
        rationale = {"rule": rep_cls.rule, "confidence": rep_cls.confidence, "scope": rep_cls.scope_label,
                     "subject": rep_cls.subject_label, "evidence": rep_cls.evidence, "scanners": values["scanners"],
                     "signatures": len({cls.key for _row, cls in open_items})}
        values["rationale"] = rationale
        title = rep_cls.title
        if rep_cls.rule == Rule.COMPONENT:
            rows = [(row["component_version"], grouping.fix_candidates(row["fix_version"] or "", row["mitigation"] or "",
                                                                          row["component_name"] or ""))
                    for row, _cls in open_items]
            target, alternatives, major = grouping.upgrade_target(rows)
            values.update({"current_versions": grouping.sort_versions(row["component_version"] for row, _cls in open_items),
                           "target_version": target, "target_alternatives": alternatives, "major_upgrade": major})
            if target:
                title = _("Upgrade %(component)s to %(version)s") % {"component": rep_cls.component_name, "version": target}
        elif rep_cls.rule == Rule.TITLE_UPGRADE:
            version = rep_cls.evidence.get("version", "")
            values.update({"current_versions": [], "target_version": version, "major_upgrade": False,
                           "target_alternatives": [{"version": version, "resolves": len(open_items), "same_major": False}]})
        else:
            values.update({"current_versions": [], "target_version": "", "target_alternatives": [], "major_upgrade": False})
        values["title"] = title
    else:
        values.update({"due_date": None, "driving_finding_id": None, "cve_count": 0, "kev_count": 0})
        if closed_rows:
            worst = min(closed_rows, key=lambda r: _sev_rank(r["severity"]))
            values.update({"max_severity": worst["severity"] or "", "severity_rank": _sev_rank(worst["severity"])})
    changed = False
    for name, value in values.items():
        attr = name.removesuffix("_id") if name == "driving_finding_id" else name
        if attr in overridden:
            continue
        if getattr(action, name) != value:
            setattr(action, name, value)
            changed = True
    if changed or action.last_computed_at is None:
        action.last_computed_at = now
        changed = True
    return changed


def completion_activity(action, closed_rows, previous):
    """The activity row the engine writes when an action's last open finding closes."""
    reasons = defaultdict(int)
    for row in closed_rows:
        reasons[closure_reason(row)] += 1
    fixed = reasons.pop("fixed", 0)
    n = len(closed_rows)
    if fixed:
        message = ngettext("Completed: the %(n)s finding it resolves is closed",
                           "Completed: the %(n)s findings it resolves are closed", n) % {"n": n}
        return RemediationActivity(action=action, kind=ActivityKind.VALIDATED, message=message, data={
            "source": "engine", "from": previous, "to": ActionStatus.COMPLETE, "previous": previous,
            "fixed": fixed, "resolved": n, "not_fixed": n - fixed, "closures": dict(reasons)})
    message = ngettext(
        "Closed without a fix: its %(n)s finding was closed for another reason, such as a risk acceptance or a false positive",
        "Closed without a fix: its %(n)s findings were closed for another reason, such as a risk acceptance or a false positive",
        n) % {"n": n}
    return RemediationActivity(action=action, kind=ActivityKind.STATUS, message=message, data={
        "source": "engine", "from": previous, "to": ActionStatus.COMPLETE, "previous": previous, "fixed": 0,
        "resolved": n, "closures": dict(reasons), "closed_without_fix": True})


def _previous_status(action):
    last = (RemediationActivity.objects.filter(action=action, data__to=ActionStatus.COMPLETE, data__source="engine")
            .order_by("-created_at", "-id").values_list("data__previous", flat=True).first())
    return last if last in MANUAL_STATUSES else ActionStatus.NEW


def _lock_actions(*product_ids) -> dict:
    """
    Lock the actions of these assets in id order and return them by id.

    Lock order for every service that locks actions and writes memberships (regroup_product, merge, move_finding,
    release_finding, hand_back): these action rows first, always in id order, then the membership rows. A single
    order means two of them cannot each hold a row the other waits for.
    """
    ids = sorted(set(product_ids))
    where = Q(product_id=ids[0]) if len(ids) == 1 else Q(product_id__in=ids)
    return {a.id: a for a in RemediationAction.objects.select_for_update().filter(where).order_by("id")}


def regroup_product(product_id, *, now=None) -> dict:
    """
    Regroup one asset's findings into actions. Returns counters, plus ``also_regroup``: the other assets whose
    actions gained or lost findings here (an engagement moved between assets), which need a regroup too.
    """
    from dojo.models import Finding, Product  # noqa: PLC0415 -- app registry

    now = now or timezone.now()
    stats = {"findings": 0, "created": 0, "updated": 0, "completed": 0, "reopened": 0, "deleted": 0,
             "also_regroup": []}
    product = live(Product.objects.filter(id=product_id)).values("id", "name").first()
    if product is None:
        return stats
    with transaction.atomic():
        open_rows = list(live(Finding.objects.filter(test__engagement__product_id=product_id)).filter(OPEN_FINDING_Q)
                         .order_by().values(*FINDING_FIELDS))
        open_ids = [row["id"] for row in open_rows]
        stats["findings"] = len(open_ids)
        hosts = _hosts_for(open_ids)
        for row in open_rows:
            row["_hosts"] = hosts.get(row["id"], [])
        classified = {row["id"]: (row, grouping.classify(_facts(row, product))) for row in open_rows}

        actions = _lock_actions(product_id)
        by_key = {a.grouping_key: a for a in actions.values() if not a.is_manual}
        memberships = {m.finding_id: m for m in RemediationActionFinding.objects.filter(
            Q(action__product_id=product_id) | Q(finding_id__in=open_ids))}
        # Open findings of this asset still filed under another asset's action (their engagement moved here).
        foreign_action_ids = {m.action_id for m in memberships.values() if m.action_id not in actions}

        groups = defaultdict(list)
        for finding_id, (row, cls) in classified.items():
            member = memberships.get(finding_id)
            if member and member.membership == Membership.MANUAL and member.action_id in actions:
                continue
            groups[cls.grouping_key].append((row, cls))

        new_actions = []
        for key, items in groups.items():
            if key not in by_key:
                action = _new_action(product_id, items[0][1])
                by_key[key] = action
                new_actions.append(action)
        RemediationAction.objects.bulk_create(new_actions)
        for action in new_actions:
            actions[action.id] = action
        stats["created"] = len(new_actions)

        to_create, to_move = [], []
        for key, items in groups.items():
            action = by_key[key]
            for row, _cls in items:
                member = memberships.get(row["id"])
                if member is None:
                    member = RemediationActionFinding(action=action, finding_id=row["id"])
                    memberships[row["id"]] = member
                    to_create.append(member)
                elif member.action_id != action.id:
                    member.action_id = action.id
                    member.membership = Membership.AUTO
                    to_move.append(member)
        RemediationActionFinding.objects.bulk_create(to_create)
        RemediationActionFinding.objects.bulk_update(to_move, ["action", "membership"])

        members_by_action = defaultdict(list)
        for member in memberships.values():
            if member.action_id in actions:
                members_by_action[member.action_id].append(member.finding_id)
        closed_ids = [fid for ids in members_by_action.values() for fid in ids if fid not in classified]
        # Archived members (P3 3.7) are neither open nor closed: archiving only hides, so it never completes, reopens
        # or deletes an action. An action made only of archived findings is left exactly as it was.
        archived = set(Finding.objects.filter(id__in=closed_ids).exclude(live_q(Finding)).values_list("id", flat=True))
        closed, departed, also = {}, [], set()
        for row in Finding.objects.filter(id__in=closed_ids).exclude(id__in=archived).order_by().values(
                "id", "severity", "active", "is_mitigated", "false_p", "risk_accepted", "out_of_scope", "duplicate",
                "test__engagement__product_id"):
            if row["test__engagement__product_id"] == product_id:
                closed[row["id"]] = row
            else:  # no longer on this asset (its engagement moved): neither open nor closed here
                departed.append(row["id"])
                also.add(row["test__engagement__product_id"])
        if departed:
            RemediationActionFinding.objects.filter(finding_id__in=departed, action_id__in=list(actions)).delete()
        if foreign_action_ids:
            also.update(RemediationAction.objects.filter(id__in=foreign_action_ids).values_list("product_id", flat=True))
        cves = _cves_for(open_ids)
        priorities = _priorities_for(open_ids)

        activities, to_delete, engine_updates, status_updates = [], [], [], []
        new_ids = {a.id for a in new_actions}
        for action_id, action in actions.items():
            ids = members_by_action.get(action_id, [])
            open_items = [classified[i] for i in ids if i in classified]
            closed_rows = [closed[i] for i in ids if i in closed]
            holds_archived = any(i in archived for i in ids)
            if holds_archived and not open_items and not closed_rows:
                continue
            if not open_items and not closed_rows and not action.is_manual:
                to_delete.append(action_id)
                continue
            if _refresh(action, open_items, closed_rows, cves, priorities, now):
                engine_updates.append(action)
            if action_id in new_ids:
                activities.append(RemediationActivity(action=action, kind=ActivityKind.CREATED,
                                                      message=_("Created by the grouping engine"), data={"source": "engine"}))
            if not open_items and closed_rows and not holds_archived and action.status != ActionStatus.COMPLETE:
                activities.append(completion_activity(action, closed_rows, action.status))
                action.status, action.status_changed_at, action.completed_at = ActionStatus.COMPLETE, now, now
                status_updates.append(action)
                stats["completed"] += 1
            elif open_items and action.status == ActionStatus.COMPLETE:
                previous = _previous_status(action)
                activities.append(RemediationActivity(
                    action=action, kind=ActivityKind.REOPENED, data={"source": "engine", "from": ActionStatus.COMPLETE,
                                                                     "to": previous, "open": len(open_items)},
                    message=ngettext("Reopened: %(n)s finding it resolves is open again",
                                     "Reopened: %(n)s findings it resolves are open again", len(open_items)) % {"n": len(open_items)}))
                action.status, action.status_changed_at, action.completed_at = previous, now, None
                action.reopen_count += 1
                status_updates.append(action)
                stats["reopened"] += 1
        RemediationAction.objects.bulk_update(engine_updates, ENGINE_FIELDS, batch_size=500)
        RemediationAction.objects.bulk_update(status_updates, STATUS_FIELDS, batch_size=500)
        RemediationActivity.objects.bulk_create(activities, batch_size=1000)
        if to_delete:
            RemediationAction.objects.filter(id__in=to_delete).delete()
        stats["updated"] = len({a.id for a in engine_updates} - new_ids)
        stats["deleted"] = len(to_delete)
        sync_campaigns(product_id=product_id)
    stats["also_regroup"] = sorted(also - {product_id, None})
    return stats


def sync_campaigns(*, product_id=None) -> None:
    """Attach the asset's actions to the campaign of their subject; refresh titles; drop empty campaigns."""
    actions = list(RemediationAction.objects.filter(product_id=product_id).exclude(subject="")
                   .only("id", "subject", "campaign_id", "action_type", "rule", "rationale", "title", "component_name"))
    subjects = {}
    for action in actions:
        subjects.setdefault(action.subject, action)
    existing = {c.subject: c for c in RemediationCampaign.objects.filter(subject__in=subjects)}
    missing = []
    for subject, action in subjects.items():
        if subject not in existing:
            title = campaign_default_title(action)
            missing.append(RemediationCampaign(subject=subject, title=title, action_type=action.action_type,
                                               short_title=grouping.short_title(campaign_label(action))))
    if missing:
        RemediationCampaign.objects.bulk_create(missing, ignore_conflicts=True)
        existing = {c.subject: c for c in RemediationCampaign.objects.filter(subject__in=subjects)}
    moved = []
    previous = set()
    for action in actions:
        campaign = existing.get(action.subject)
        if campaign and action.campaign_id != campaign.id:
            if action.campaign_id:
                previous.add(action.campaign_id)
            action.campaign_id = campaign.id
            moved.append(action)
    RemediationAction.objects.bulk_update(moved, ["campaign"], batch_size=500)
    refresh_campaign_titles({c.id for c in existing.values()} | previous)
    RemediationCampaign.objects.filter(actions__isnull=True).delete()


def campaign_label(action) -> str:
    rationale = action.rationale or {}
    return rationale.get("subject") or action.component_name or action.subject.split(":", 1)[-1]


def campaign_default_title(action) -> str:
    """The campaign title when its actions' titles differ (rule-generic wording)."""
    label = campaign_label(action)
    rule = action.rule
    if rule == Rule.COMPONENT:
        return _("Upgrade %(component)s to a fixed version") % {"component": label}
    if rule == Rule.TITLE_PATCH:
        return _("Apply %(advisory)s") % {"advisory": label}
    if rule == Rule.TITLE_UPGRADE:
        return action.title
    if rule in {Rule.CODE_CWE, Rule.SITE_CWE}:
        try:
            cwe = int(action.subject.split(":", 1)[1])
        except (IndexError, ValueError):
            cwe = None
        return grouping.CWE_PLAYBOOK.get(cwe) or _("Fix: %(subject)s") % {"subject": label}
    return _("Fix: %(subject)s") % {"subject": label}


def refresh_campaign_titles(campaign_ids) -> None:
    """A campaign whose actions all share one title takes that title; otherwise the rule-generic one."""
    if not campaign_ids:
        return
    rows = {r["campaign_id"]: r for r in RemediationAction.objects.filter(campaign_id__in=campaign_ids).order_by()
            .values("campaign_id").annotate(titles=Count("title", distinct=True), first=Min("title"), any_id=Min("id"))}
    campaigns = list(RemediationCampaign.objects.filter(id__in=rows))
    sample = {a.id: a for a in RemediationAction.objects.filter(id__in=[r["any_id"] for r in rows.values()])}
    changed = []
    now = timezone.now()
    for campaign in campaigns:
        row = rows[campaign.id]
        title = row["first"] if row["titles"] == 1 else campaign_default_title(sample[row["any_id"]])
        if title and campaign.title != title:
            campaign.title = title
            campaign.updated_at = now
            changed.append(campaign)
    RemediationCampaign.objects.bulk_update(changed, ["title", "updated_at"])


def regroup(product_ids=None) -> dict:
    """
    Regroup the given assets (default: every asset). One transaction per asset. An asset another asset's regroup
    reports (findings moved between them) is regrouped as well, at most twice per run.
    """
    from collections import deque  # noqa: PLC0415

    from dojo.models import Product  # noqa: PLC0415 -- app registry

    ids = list(product_ids) if product_ids is not None else list(live(Product.objects.order_by("id")).values_list("id", flat=True))
    totals = defaultdict(int)
    runs = defaultdict(int)
    pending, queued = deque(ids), set(ids)
    while pending:
        product_id = pending.popleft()
        queued.discard(product_id)
        stats = regroup_product(product_id)
        for other in stats.pop("also_regroup", ()):
            if other not in queued and runs[other] < 2:
                pending.append(other)
                queued.add(other)
        if runs[product_id]:
            stats.pop("findings", None)  # counted on the first pass
        runs[product_id] += 1
        for key, value in stats.items():
            totals[key] += value
    totals["assets"] = len(runs)
    return dict(totals)


# --------------------------------------------------------------------------------------------------
# Workflow (every mutation writes an activity row)
# --------------------------------------------------------------------------------------------------

def user_label(user) -> str:
    """'First Last (username)', or the username alone. OSS ``get_full_name()`` already appends the username."""
    if user is None:
        return ""
    name = f"{user.first_name or ''} {user.last_name or ''}".strip()
    return f"{name} ({user.username})" if name else user.username


def _user_label(user):
    return user_label(user) if user is not None else _("Unassigned")


def set_status(action, status, *, user, reason="") -> bool:
    if status not in MANUAL_STATUSES:
        msg = "This status is set by the grouping engine."
        raise ValueError(msg)
    if action.status == status and (status != ActionStatus.BLOCKED or action.blocked_reason == reason):
        return False
    previous = action.status
    action.status = status
    action.status_changed_at = timezone.now()
    action.blocked_reason = reason if status == ActionStatus.BLOCKED else ""
    action.save(update_fields=["status", "status_changed_at", "blocked_reason", "updated_at"])
    RemediationActivity.objects.create(
        action=action, kind=ActivityKind.STATUS, actor=user, body=reason,
        message=_("Changed status from %(from)s to %(to)s") % {"from": ActionStatus(previous).label,
                                                               "to": ActionStatus(status).label},
        data={"from": previous, "to": status, "source": "user"})
    return True


def assign(action, assignee, *, user) -> bool:
    if action.assignee_id == (assignee.id if assignee else None):
        return False
    previous = action.assignee
    action.assignee = assignee
    action.save(update_fields=["assignee", "updated_at"])
    message = (_("Assigned to %(user)s") % {"user": _user_label(assignee)}) if assignee else _("Removed the assignee")
    RemediationActivity.objects.create(
        action=action, kind=ActivityKind.ASSIGN, actor=user, message=message,
        data={"from": previous.id if previous else None, "to": assignee.id if assignee else None})
    return True


def add_comment(action, body, *, user):
    body = (body or "").strip()
    if not body:
        msg = "A comment cannot be empty."
        raise ValueError(msg)
    return RemediationActivity.objects.create(action=action, kind=ActivityKind.COMMENT, actor=user, body=body,
                                              message=_("Commented"))


def suppress(action, reason, *, user) -> bool:
    if action.suppressed:
        return False
    action.suppressed = True
    action.suppressed_reason = (reason or "").strip()
    action.save(update_fields=["suppressed", "suppressed_reason", "updated_at"])
    RemediationActivity.objects.create(action=action, kind=ActivityKind.SUPPRESSED, actor=user,
                                       body=action.suppressed_reason, message=_("Suppressed the action"))
    return True


def unsuppress(action, *, user) -> bool:
    if not action.suppressed:
        return False
    action.suppressed = False
    action.suppressed_reason = ""
    action.save(update_fields=["suppressed", "suppressed_reason", "updated_at"])
    RemediationActivity.objects.create(action=action, kind=ActivityKind.UNSUPPRESSED, actor=user,
                                       message=_("Restored the action to the queue"))
    return True


def set_ticket(action, url, *, user) -> bool:
    url = (url or "").strip()
    if action.ticket_url == url:
        return False
    action.ticket_url = url
    action.save(update_fields=["ticket_url", "updated_at"])
    RemediationActivity.objects.create(action=action, kind=ActivityKind.TICKET, actor=user, body=url,
                                       message=_("Linked a ticket") if url else _("Removed the ticket link"))
    return True


def ticket_description(action, findings) -> str:
    """Ready-made, plain-text ticket body for the action (copied into any tracker)."""
    lines = [action.title, "", _("Location: %(scope)s") % {"scope": action.scope_label}]
    if action.scope_detail:
        lines.append(action.scope_detail)
    if action.due_date:
        lines.append(_("Due: %(date)s") % {"date": action.due_date.isoformat()})
    if action.target_version:
        lines.append(_("Target version: %(version)s") % {"version": action.target_version})
    if action.solution:
        lines += ["", _("How to fix:"), action.solution]
    lines += ["", _("Findings this action resolves:")]
    lines += [f"- [{f.severity}] {f.title} (#{f.id})" for f in findings]
    return "\n".join(lines)


class ActionConflictError(ValueError):

    """A merge, move or hand back the current state refuses (for example a concurrent change); shown to the user."""


def merge(into: RemediationAction, others: list[RemediationAction], *, user) -> int:
    """
    Merge one or more actions on the same asset into ``into``.
    All memberships become MANUAL; ``into`` becomes manual and pins its title.
    Returns the number of findings moved.
    """
    if into.status == ActionStatus.COMPLETE:
        msg = "Cannot merge into a complete action."
        raise ActionConflictError(msg)
    if not others:
        return 0

    product_id = into.product_id
    for other in others:
        if other.product_id != product_id:
            msg = "All actions to merge must belong to the same asset."
            raise ActionConflictError(msg)
        if other.id == into.id:
            msg = "Cannot merge an action into itself."
            raise ActionConflictError(msg)
        if other.status == ActionStatus.COMPLETE:
            msg = "Cannot merge a complete action."
            raise ActionConflictError(msg)

    with transaction.atomic():
        actions = _lock_actions(product_id)
        if into.id not in actions:
            msg = "Target action does not exist."
            raise ActionConflictError(msg)
        into = actions[into.id]

        other_ids = [o.id for o in others if o.id in actions]
        if len(other_ids) != len(others):
            msg = "Some actions to merge do not exist."
            raise ActionConflictError(msg)
        # Re-check from the locked rows: the caller's objects may be stale.
        if into.status == ActionStatus.COMPLETE:
            msg = "Cannot merge into a complete action."
            raise ActionConflictError(msg)
        if any(actions[other_id].status == ActionStatus.COMPLETE for other_id in other_ids):
            msg = "Cannot merge a complete action."
            raise ActionConflictError(msg)

        RemediationActionFinding.objects.filter(action_id=into.id).update(membership=Membership.MANUAL)
        moved_count = RemediationActionFinding.objects.filter(action_id__in=other_ids).update(
            action_id=into.id, membership=Membership.MANUAL,
        )

        overridden = list(into.overridden_fields or [])
        if "title" not in overridden:
            overridden.append("title")
        into.overridden_fields = overridden
        into.is_manual = True
        update_fields = ["is_manual", "overridden_fields", "updated_at"]
        # The sources' comments and activity, and an assignee or ticket the target lacks, move to the target;
        # read from the locked rows, not the caller's objects.
        sources = [actions[o.id] for o in others]
        RemediationActivity.objects.filter(action_id__in=other_ids).update(action_id=into.id)
        if not into.assignee_id:
            assignee_id = next((src.assignee_id for src in sources if src.assignee_id), None)
            if assignee_id:
                into.assignee_id = assignee_id
                update_fields.append("assignee")
        if not into.ticket_url:
            ticket_url = next((src.ticket_url for src in sources if src.ticket_url), "")
            if ticket_url:
                into.ticket_url = ticket_url
                update_fields.append("ticket_url")
        into.save(update_fields=update_fields)

        merged_info = [{"id": src.id, "title": src.title, "assignee_id": src.assignee_id,
                        "ticket_url": src.ticket_url} for src in sources]
        RemediationAction.objects.filter(id__in=other_ids).delete()

        message = _("Merged %(n)s actions into this one") % {"n": len(others)}
        RemediationActivity.objects.create(
            action=into,
            kind=ActivityKind.MERGED,
            actor=user,
            message=message,
            data={"merged": merged_info, "findings": moved_count},
        )

        regroup_product(product_id)
        return moved_count


def move_finding(finding, target: RemediationAction, *, user) -> bool:
    """
    Move a single finding to an open action on the same asset with MANUAL membership.
    Marks target as manual; writes MOVED activities on both actions; regroups the asset.
    """
    product_id = finding.test.engagement.product_id
    if target.product_id != product_id:
        msg = "Target action must belong to the finding's asset."
        raise ActionConflictError(msg)
    if not target.is_open:
        msg = "Target action must be open."
        raise ActionConflictError(msg)

    with transaction.atomic():
        actions = _lock_actions(product_id)
        if target.id not in actions:
            msg = "Target action does not exist."
            raise ActionConflictError(msg)
        target = actions[target.id]
        if not target.is_open:
            msg = "Target action must be open."
            raise ActionConflictError(msg)

        target.is_manual = True
        target.save(update_fields=["is_manual", "updated_at"])
        RemediationActionFinding.objects.filter(action_id=target.id).update(membership=Membership.MANUAL)

        member = RemediationActionFinding.objects.select_for_update().filter(finding_id=finding.id).first()
        source_action = member.action if member else None

        if member is None:
            RemediationActionFinding.objects.create(
                action=target, finding=finding, membership=Membership.MANUAL,
            )
        else:
            member.action = target
            member.membership = Membership.MANUAL
            member.save(update_fields=["action", "membership"])

        here_msg = _("Moved finding #%(id)s here") % {"id": finding.id}
        RemediationActivity.objects.create(
            action=target,
            kind=ActivityKind.MOVED,
            actor=user,
            message=here_msg,
            data={"finding_id": finding.id, "from_action_id": source_action.id if source_action else None},
        )

        if source_action and source_action.id != target.id and source_action.id in actions:
            there_msg = _("Moved finding #%(id)s to %(title)s") % {"id": finding.id, "title": target.title}
            RemediationActivity.objects.create(
                action=source_action,
                kind=ActivityKind.MOVED,
                actor=user,
                message=there_msg,
                data={"finding_id": finding.id, "to_action_id": target.id},
            )

        regroup_product(product_id)
        return True


class _MembershipMovedError(Exception):

    """The membership was filed under another action between release_finding's unlocked read and its lock."""


RELEASE_ATTEMPTS = 3


def release_finding(finding, *, user) -> bool:
    """
    Release a manually-moved finding back to automatic grouping.
    Sets membership to AUTO, writes REGROUPED activity, and regroups the asset.
    """
    product_id = finding.test.engagement.product_id
    for _attempt in range(RELEASE_ATTEMPTS):
        try:
            return _release_finding(finding, product_id, user=user)
        except _MembershipMovedError:
            continue
    return False


def _release_finding(finding, product_id, *, user) -> bool:
    with transaction.atomic():
        # Lock order as in _lock_actions: the actions, then the membership row. The membership's action can be on
        # another asset (the finding's engagement moved and no regroup has run since), so read it unlocked first and
        # lock both assets' actions before the membership.
        action_id = (RemediationActionFinding.objects.filter(finding_id=finding.id)
                     .values_list("action_id", flat=True).first())
        if action_id is None:
            return False
        actions = _lock_actions(product_id, *RemediationAction.objects.filter(id=action_id)
                                .values_list("product_id", flat=True))
        member = RemediationActionFinding.objects.select_for_update().filter(finding_id=finding.id).first()
        if member is None:
            return False
        action = actions.get(member.action_id)
        if action is None:
            # Re-filed under an action outside the locked rows since the read. Rolling back this block releases its
            # locks, so the next attempt takes them in order again rather than adding one after the membership's.
            raise _MembershipMovedError

        member.membership = Membership.AUTO
        member.save(update_fields=["membership"])

        message = _("Returned finding #%(id)s to automatic grouping") % {"id": finding.id}
        RemediationActivity.objects.create(
            action=action,
            kind=ActivityKind.REGROUPED,
            actor=user,
            message=message,
            data={"finding_id": finding.id},
        )

        regroup_product(action.product_id)
        return True


def hand_back(action: RemediationAction, *, user) -> RemediationAction:
    """
    Hand a manual action back to automatic grouping.
    Sets memberships to AUTO, clears overridden_fields, and either unsets is_manual or merges
    into an existing automatic twin with the same grouping key.
    """
    with transaction.atomic():
        actions = _lock_actions(action.product_id)
        if action.id not in actions:
            msg = "Action does not exist."
            raise ActionConflictError(msg)
        action = actions[action.id]

        twin = RemediationAction.objects.filter(
            product_id=action.product_id,
            grouping_key=action.grouping_key,
            is_manual=False,
        ).exclude(id=action.id).first()

        if twin is not None:
            RemediationActionFinding.objects.filter(action_id=action.id).update(
                action_id=twin.id, membership=Membership.AUTO,
            )
            RemediationActivity.objects.filter(action_id=action.id).update(action_id=twin.id)

            twin_updates = []
            if not twin.assignee_id and action.assignee_id:
                twin.assignee_id = action.assignee_id
                twin_updates.append("assignee")
            if not twin.ticket_url and action.ticket_url:
                twin.ticket_url = action.ticket_url
                twin_updates.append("ticket_url")
            if twin.status == ActionStatus.NEW and action.status != ActionStatus.NEW:
                twin.status = action.status
                twin.status_changed_at = action.status_changed_at
                twin_updates.extend(["status", "status_changed_at"])
            if twin_updates:
                twin.save(update_fields=twin_updates)

            message = _("Handed back to automatic grouping")
            RemediationActivity.objects.create(
                action=twin,
                kind=ActivityKind.REGROUPED,
                actor=user,
                message=message,
                data={"previous_action_id": action.id},
            )

            action.delete()
            surviving = twin
        else:
            RemediationActionFinding.objects.filter(action_id=action.id).update(membership=Membership.AUTO)
            action.overridden_fields = []
            action.is_manual = False
            action.save(update_fields=["is_manual", "overridden_fields", "updated_at"])

            message = _("Handed back to automatic grouping")
            RemediationActivity.objects.create(
                action=action,
                kind=ActivityKind.REGROUPED,
                actor=user,
                message=message,
                data={},
            )
            surviving = action

        regroup_product(surviving.product_id)
        return surviving


# --------------------------------------------------------------------------------------------------
# Due-date alerts (daily task)
# --------------------------------------------------------------------------------------------------

def _alert_recipients(action):
    if action.assignee_id and action.assignee.is_active:
        return [action.assignee]
    product = action.product
    owners = [getattr(product, name) for name in ("product_manager", "technical_contact", "team_manager")]
    unique = {u.id: u for u in owners if u is not None and u.is_active}
    return list(unique.values())


def due_date_alerts(*, day=None) -> dict:
    """
    Alert the people working each open action ``alert_days`` days before its due date, and once when it
    becomes overdue. Sends through ``create_notification`` (event "other": in-app alerts, plus the email /
    Slack / Teams channels each recipient enabled). Records every alert on the action's timeline.
    """
    import datetime  # noqa: PLC0415

    from django.urls import reverse  # noqa: PLC0415

    from dojo.notifications.helper import create_notification  # noqa: PLC0415 -- heavy import, only here
    from dojo.pro.remediation.models import RemediationSettings  # noqa: PLC0415

    config = RemediationSettings.load()
    stats = {"due": 0, "overdue": 0, "skipped_no_recipient": 0}
    if not config.alerts_enabled:
        return stats
    day = day or timezone.localdate()
    offsets = sorted({int(d) for d in (config.alert_days or []) if str(d).isdigit() and int(d) > 0})
    # Archived assets and actions made only of archived findings get no alert (P3 3.7): their page is a 404.
    open_actions = (live_actions(RemediationAction.objects.filter(suppressed=False, due_date__isnull=False))
                    .exclude(status=ActionStatus.COMPLETE)
                    .select_related("assignee", "product", "product__product_manager", "product__technical_contact",
                                    "product__team_manager"))
    targets = {day + datetime.timedelta(days=d): d for d in offsets}
    sent_today = set(RemediationActivity.objects.filter(kind=ActivityKind.ALERT, data__on=day.isoformat())
                     .values_list("action_id", flat=True))
    escalated = set(RemediationActivity.objects.filter(kind=ActivityKind.ALERT, data__kind="overdue")
                    .values_list("action_id", "data__due_date"))
    activities = []
    candidates = list(open_actions.filter(due_date__in=list(targets))) + list(open_actions.filter(due_date__lt=day))
    for action in candidates:
        overdue = action.due_date < day
        if action.id in sent_today or (overdue and (action.id, action.due_date.isoformat()) in escalated):
            continue
        recipients = _alert_recipients(action)
        if not recipients:
            stats["skipped_no_recipient"] += 1
            continue
        days = (action.due_date - day).days
        if overdue:
            title = _("Remediation action overdue: %(title)s") % {"title": action.title}
        else:
            title = ngettext("Remediation action due in %(n)s day: %(title)s",
                             "Remediation action due in %(n)s days: %(title)s", days) % {"n": days, "title": action.title}
        url = reverse("pro_remediation_action", args=[action.id])
        description = _("%(title)s on %(scope)s (%(asset)s) is due %(date)s and closes %(n)s open findings.") % {
            "title": action.title, "scope": action.scope_label, "asset": action.product.name,
            "date": action.due_date.isoformat(), "n": action.open_findings}
        create_notification(event="other", title=title, description=description, url=url, product=action.product,
                            recipients=[u.username for u in recipients])
        names = ", ".join(_user_label(u) for u in recipients)
        activities.append(RemediationActivity(
            action=action, kind=ActivityKind.ALERT,
            message=(_("Overdue alert sent to %(names)s") if overdue else _("Due-date alert sent to %(names)s")) % {"names": names},
            data={"kind": "overdue" if overdue else "due", "on": day.isoformat(), "due_date": action.due_date.isoformat(),
                  "days": days, "recipients": [u.id for u in recipients]}))
        stats["overdue" if overdue else "due"] += 1
    RemediationActivity.objects.bulk_create(activities)
    return stats
