"""
Finding action nodes. Every change goes through the code a person's click uses.

Each action has a ``plan`` that decides, without writing anything, whether a finding would change (a dict
describing the change), stays as it is (None), or is not eligible (raises Skip with Pro's summary key);
and an ``apply`` that performs the planned change through OSS helpers:

* closing (mitigated, false positive, out of scope): ``dojo.finding.helper.close_finding``. A false
  positive or out-of-scope finding is closed with ``is_mitigated=False``: the rule never claims a fix.
* verifying: ``dojo.finding.helper.verify_finding``.
* risk acceptance: ``dojo.risk_acceptance.helper.simple_risk_accept`` (only where the asset allows it).
* mitigation policy: ``dojo.pro.workflow.services.set_finding_policy`` (guidance only; no status change).
* other edits: the finding is saved through ``finding.helper._save_finding_with_jira_sync``, the save the
  status helpers use, so Jira sync behaves as it does for a person.

Preview runs ``plan`` only (``preview_apply`` mirrors the field changes on the in-memory finding so later
nodes see them); nothing is written.
"""
from __future__ import annotations

from django.urls import reverse
from django.utils import timezone

from dojo.finding import helper as finding_helper
from dojo.jira import services as jira_services
from dojo.location.feature import locations_enabled
from dojo.location.status import FindingLocationStatus
from dojo.models import Dojo_User, Notes
from dojo.notifications.helper import create_notification
from dojo.pro.rules.conditions import SEVERITIES, render_template, token_values
from dojo.risk_acceptance import helper as ra_helper

SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # Critical = 0 ... Info = 4
NOT_ELIGIBLE = "skipped_not_eligible"  # the finding is not in a state the action applies to
GATED = "skipped_gated"  # the action's own guard (e.g. a severity cap) held the finding back


class Skip(Exception):  # noqa: N818 -- a control-flow signal, not an error

    def __init__(self, key):
        super().__init__(key)
        self.key = key


def _note(finding, entry, user):
    if not entry:
        return None
    note = Notes.objects.create(entry=entry, author=user, date=timezone.now())
    finding.notes.add(note)
    return note


def _rendered(text, finding, ctx):
    return render_template(text, token_values(finding, ctx)).strip()


def _signature(ctx):
    return f'Triage Engine rule "{ctx['rule_name']}"'


# --------------------------------------------------------------------------------------------------
# plan
# --------------------------------------------------------------------------------------------------

def plan(type_, finding, config, ctx):
    return _PLANS[type_](finding, config, ctx)


def _plan_set_severity(finding, config, ctx):
    new = config["severity"]
    if finding.severity == new:
        return None
    return {"severity": [finding.severity, new], "fields": {"severity": new}}


_STATUS_TARGET = {
    # status: (already-in-state predicate, preview field changes)
    "verified": (lambda f: f.verified, {"verified": True}),
    "unverified": (lambda f: not f.verified, {"verified": False}),
    "false_positive": (lambda f: f.false_p, {"false_p": True, "active": False, "verified": False}),
    "out_of_scope": (lambda f: f.out_of_scope, {"out_of_scope": True, "active": False, "verified": False}),
    "mitigated": (lambda f: f.is_mitigated and not f.active and not f.false_p and not f.out_of_scope,
                  {"is_mitigated": True, "active": False, "false_p": False, "out_of_scope": False}),
    "inactive": (lambda f: not f.active, {"active": False}),
    "reopen": (lambda f: f.active and not f.is_mitigated and not f.false_p and not f.out_of_scope
               and not f.risk_accepted,
               {"active": True, "is_mitigated": False, "false_p": False, "out_of_scope": False,
                "risk_accepted": False}),
}


def _plan_set_status(finding, config, ctx):
    status = config["status"]
    done, fields = _STATUS_TARGET[status]
    if done(finding):
        return None
    if status in {"verified", "unverified"} and not finding.active:
        raise Skip(NOT_ELIGIBLE)
    if finding.duplicate and status == "reopen":
        raise Skip(NOT_ELIGIBLE)
    return {"status": status, "fields": fields, "note": _rendered(config.get("note", ""), finding, ctx)}


def _plan_add_tags(finding, config, ctx):
    current = {t.name.lower() for t in finding.tags.all()}
    missing = [t.lower() for t in config["tags"] if t.lower() not in current]
    return {"tags": missing} if missing else None


def _plan_add_note(finding, config, ctx):
    entry = _rendered(config["note"], finding, ctx)
    if not entry:
        return None
    # A sweep that runs every day must not stack the same note again and again.
    if any(note.entry == entry for note in finding.notes.all()):
        return None
    return {"note": entry}


def _plan_set_reviewers(finding, config, ctx):
    if not finding.active or finding.is_mitigated:
        raise Skip(NOT_ELIGIBLE)
    wanted = set(config["reviewers"])
    current = {u.id for u in finding.reviewers.all()}
    if finding.under_review and wanted <= current:
        return None
    return {"reviewers": sorted(wanted), "fields": {"under_review": True},
            "note": _rendered(config.get("note", ""), finding, ctx)}


def _plan_risk_accept(finding, config, ctx):
    if finding.risk_accepted:
        return None
    if not finding.active or finding.duplicate:
        raise Skip(NOT_ELIGIBLE)
    if SEVERITY_RANK.get(finding.severity, 0) < SEVERITY_RANK[config["max_severity"]]:
        raise Skip(GATED)
    if not finding.test.engagement.product.enable_simple_risk_acceptance:
        raise Skip(NOT_ELIGIBLE)
    return {"risk_accepted": True, "fields": {"risk_accepted": True, "active": False}}


def _plan_set_field(finding, config, ctx):
    field, mode = config["field"], config["mode"]
    value = _rendered(config["value"], finding, ctx)
    current = getattr(finding, field) or ""
    if mode == "append":
        new = f"{current}\n\n{value}".strip() if value and value not in current else current
    elif mode == "prepend":
        new = f"{value}\n\n{current}".strip() if value and value not in current else current
    else:
        new = value
    max_length = getattr(type(finding)._meta.get_field(field), "max_length", None)
    if max_length:
        new = new[:max_length]
    if new == current:
        return None
    return {"field": field, "fields": {field: new}}


def _plan_set_mitigation_policy(finding, config, ctx):
    from dojo.pro.workflow.models import FindingMitigationPolicy, MitigationPolicy  # noqa: PLC0415 -- app registry

    policy = MitigationPolicy.objects.filter(id=int(config["policy"])).only("id", "title").first()
    if policy is None:  # deleted since the rule was saved
        raise Skip(NOT_ELIGIBLE)
    current = FindingMitigationPolicy.objects.filter(finding_id=finding.id).values_list("policy_id", flat=True).first()
    if current == policy.id:
        return None
    return {"mitigation_policy": policy.title, "policy_id": policy.id}


_PLANS = {
    "finding.set_severity": _plan_set_severity,
    "finding.set_status": _plan_set_status,
    "finding.add_tags": _plan_add_tags,
    "finding.add_note": _plan_add_note,
    "finding.set_reviewers": _plan_set_reviewers,
    "finding.risk_accept": _plan_risk_accept,
    "finding.set_field": _plan_set_field,
    "finding.set_mitigation_policy": _plan_set_mitigation_policy,
}
ACTION_TYPES = frozenset(_PLANS)


def preview_apply(finding, change):
    """Mirror a planned change on the in-memory finding (never saved) so later preview nodes see it."""
    for field, value in (change.get("fields") or {}).items():
        setattr(finding, field, value)


# --------------------------------------------------------------------------------------------------
# apply (live and simulate runs)
# --------------------------------------------------------------------------------------------------

def apply(type_, finding, config, ctx, change, user):
    _APPLIES[type_](finding, config, ctx, change, user)


def _apply_set_severity(finding, config, ctx, change, user):
    old, new = change["severity"]
    finding.severity = new
    note = _note(finding, f"Severity changed from {old} to {new} by the {_signature(ctx)}.", user)
    finding.last_reviewed = timezone.now()
    finding.last_reviewed_by = user
    finding_helper._save_finding_with_jira_sync(finding, new_note=note)


def _apply_set_status(finding, config, ctx, change, user):
    status = change["status"]
    entry = change.get("note") or f"Status set to {status.replace('_', ' ')} by the {_signature(ctx)}."
    if status in {"mitigated", "false_positive", "out_of_scope"}:
        finding_helper.close_finding(
            finding=finding, user=user,
            is_mitigated=status == "mitigated", mitigated=None, mitigated_by=user,
            false_p=status == "false_positive", out_of_scope=status == "out_of_scope",
            duplicate=finding.duplicate, note_entry=entry,
        )
    elif status == "verified":
        finding_helper.verify_finding(finding=finding, user=user, note_entry=entry)
    elif status == "unverified":
        finding.verified = False
        finding.last_reviewed, finding.last_reviewed_by = timezone.now(), user
        finding_helper._save_finding_with_jira_sync(finding, new_note=_note(finding, entry, user))
    elif status == "inactive":
        finding.active = False
        finding.last_reviewed, finding.last_reviewed_by = timezone.now(), user
        finding_helper._save_finding_with_jira_sync(finding, new_note=_note(finding, entry, user))
    elif status == "reopen":
        _reopen(finding, user, entry)


def _reopen(finding, user, entry):
    """The OSS reopen (dojo/finding/ui/views.py: reopen_finding), which has no helper of its own."""
    now = timezone.now()
    finding.active = True
    finding.mitigated = None
    finding.mitigated_by = user
    finding.is_mitigated = False
    finding.false_p = False
    finding.out_of_scope = False
    finding.last_reviewed = now
    finding.last_reviewed_by = user
    finding.under_review = False
    finding.review_requested_by = None
    if locations_enabled():
        for ref in finding.locations.all():
            ref.set_status(FindingLocationStatus.Active, user, now)
    else:
        for status in finding.status_finding.all():
            status.mitigated_by = None
            status.mitigated_time = None
            status.mitigated = False
            status.last_modified = now
            status.save()
    ra_helper.risk_unaccept(user, finding)
    finding.save(dedupe_option=False, push_to_jira=False)
    finding.reviewers.clear()
    _note(finding, entry, user)
    if jira_services.is_push_all_issues(finding) or jira_services.is_keep_in_sync(finding):
        jira_services.push(finding)
    create_notification(
        event="finding_reopened", title=f"Reopening of {finding.title}", finding=finding,
        description=f'The finding "{finding.title}" was reopened by {user}',
        url=reverse("view_finding", args=(finding.id,)),
    )


def _apply_add_tags(finding, config, ctx, change, user):
    for tag in change["tags"]:
        finding.tags.add(tag)


def _apply_add_note(finding, config, ctx, change, user):
    _note(finding, change["note"], user)


def _apply_set_reviewers(finding, config, ctx, change, user):
    reviewers = list(Dojo_User.objects.filter(id__in=change["reviewers"], is_active=True))
    if not reviewers:
        raise Skip(NOT_ELIGIBLE)
    entry = "Review Request: " + (change.get("note") or f"requested by the {_signature(ctx)}")
    note = _note(finding, entry, user)
    now = timezone.now()
    finding.under_review = True
    finding.review_requested_by = user
    finding.last_reviewed, finding.last_reviewed_by = now, user
    finding.reviewers.set(reviewers)
    finding_helper._save_finding_with_jira_sync(finding, new_note=note)
    create_notification(
        event="review_requested",
        title=f"Finding review requested for Test created for {finding.test.engagement.product}: "
              f"{finding.test.engagement.name}: {finding.test} - {finding.title}",
        requested_by=user, note=note, finding=finding, reviewers=reviewers,
        recipients=[r.username for r in reviewers], description=entry,
        url=reverse("view_finding", args=(finding.id,)),
    )


def _apply_risk_accept(finding, config, ctx, change, user):
    ra_helper.simple_risk_accept(user, finding)


def _apply_set_field(finding, config, ctx, change, user):
    for field, value in change["fields"].items():
        setattr(finding, field, value)
    finding_helper._save_finding_with_jira_sync(finding)


def _apply_set_mitigation_policy(finding, config, ctx, change, user):
    from dojo.pro.workflow import services as workflow_services  # noqa: PLC0415 -- app registry
    from dojo.pro.workflow.models import MitigationPolicy  # noqa: PLC0415 -- app registry

    policy = MitigationPolicy.objects.filter(id=change["policy_id"]).first()
    if policy is None:
        raise Skip(NOT_ELIGIBLE)
    workflow_services.set_finding_policy(finding, policy, user)


_APPLIES = {
    "finding.set_severity": _apply_set_severity,
    "finding.set_status": _apply_set_status,
    "finding.add_tags": _apply_add_tags,
    "finding.add_note": _apply_add_note,
    "finding.set_reviewers": _apply_set_reviewers,
    "finding.risk_accept": _apply_risk_accept,
    "finding.set_field": _apply_set_field,
    "finding.set_mitigation_policy": _apply_set_mitigation_policy,
}
