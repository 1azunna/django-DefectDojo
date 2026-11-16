"""
Advisor > Hierarchy suggestions: who sees them, their lifecycle, and their fixes (Pro's ``/api/v2/hierarchy/``).

Who (Q6, D2, D3): an Organization's suggestions are for people who can edit that Organization (Product_Type_Edit)
and superusers; a connector's suggestions (h17) and instance-wide Check Now and the settings are for superusers only.
A suggestion of a check turned off (``disabled_checks``), or of a structural check where the structure is kept flat,
is hidden while it is open, snoozed or dismissed. Group members, examples and rows name only assets the viewer can
see; the rest are counted as hidden.

Fixing (D2, D5, Q3): a fix is never written here. ``preview`` turns the suggestion's groups, with the reviewer's edits,
into an advisor change plan (``create_asset`` for each new group parent, ``set_parent`` for each member) dry-run as
the reviewer; ``apply`` applies the reviewed revision of that plan through ``plans.apply`` (Product_Edit on every asset,
the Organization locks, drift and lock checks), and the plan's outcome sets the suggestion's status
(``on_plan_finished``). ``undo`` builds the inverse plan, applied from the Change Plans page.
"""
from __future__ import annotations

import copy
from datetime import timedelta

from crum import impersonate
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.models import Product, Product_Type
from dojo.pro.hierarchy import checks, plans, queries
from dojo.pro.hierarchy.models import (
    ChangePlan,
    CheckRunStatus,
    CheckRunTrigger,
    DismissReason,
    HierarchyCheckRun,
    HierarchyHealthSettings,
    HierarchySuggestion,
    PlanSource,
    PlanStatus,
    ScopeType,
    SuggestionDraft,
    SuggestionStatus,
)
from dojo.product_type.queries import get_authorized_product_types

TABS = {"open": (SuggestionStatus.OPEN, SuggestionStatus.APPLYING),
        "applied": (SuggestionStatus.APPLIED, SuggestionStatus.PARTLY_APPLIED, SuggestionStatus.UNDONE),
        "dismissed": (SuggestionStatus.DISMISSED, SuggestionStatus.SNOOZED)}
HIDDEN_WHILE_OFF = (SuggestionStatus.OPEN, SuggestionStatus.SNOOZED, SuggestionStatus.DISMISSED)
CHECK_NOW_INTERVAL = timedelta(minutes=5)  # Pro: "at most once every five minutes per scope"; superusers exempt
DRAFT_TTL = timedelta(hours=24)
SNOOZE_DAYS = 30
REMIND_DAYS = 90  # "intentional": ask again in 90 days
EXAMPLES = 3
GROUP_DESCRIPTION = "Group parent created by a hierarchy suggestion (Advisor > Hierarchy)."
EDIT_KEYS = ("group_renames", "groups_excluded", "members_excluded", "member_moves")
MAX_NOTE = 2000


class SuggestionError(Exception):

    """A refused action: 400 (``status``) or 409, with Pro's ``code``."""

    def __init__(self, detail, code, status=400, **extra):
        super().__init__(detail)
        self.detail = detail
        self.code = code
        self.status = status
        self.extra = extra


class ThrottledError(SuggestionError):
    def __init__(self, available_at):
        super().__init__(_("The checks ran for this scope less than five minutes ago. Check again later."),
                         "throttled", status=429, check_available_at=available_at.isoformat())


# --------------------------------------------------------------------------------------------------
# Who sees what
# --------------------------------------------------------------------------------------------------

def _authenticated(user):
    return user is not None and getattr(user, "is_authenticated", False)


def editable_organizations(user):
    """The Organizations ``user`` may edit (Product_Type_Edit), as a queryset."""
    if not _authenticated(user):
        return Product_Type.objects.none()
    with impersonate(user):
        return get_authorized_product_types(Permissions.Product_Type_Edit)


def can_use(user) -> bool:
    """The Advisor > Hierarchy page and its nav item: superusers, and anyone who can edit an Organization."""
    if not _authenticated(user):
        return False
    return user.is_superuser or editable_organizations(user).exists()


def load_settings():
    """The settings for a read: the stored row, or the defaults unsaved (a read writes nothing)."""
    return HierarchyHealthSettings.objects.filter(pk=1).first() or HierarchyHealthSettings(pk=1)


def flat_organization_ids(config):
    return [] if config._state.adding else list(config.flat_structure_organizations.values_list("id", flat=True))


def visible(user, config=None):
    """The suggestions ``user`` may see and act on (every status; ``TABS`` picks the list's)."""
    if not _authenticated(user):
        return HierarchySuggestion.objects.none()
    config = config or load_settings()
    rows = HierarchySuggestion.objects.all()
    if config.disabled_checks:
        rows = rows.exclude(check_key__in=list(config.disabled_checks), status__in=HIDDEN_WHILE_OFF)
    if config.flat_structure_instance:
        rows = rows.exclude(check_key__in=checks.STRUCTURAL, status__in=HIDDEN_WHILE_OFF)
    elif flat := flat_organization_ids(config):
        rows = rows.exclude(check_key__in=checks.STRUCTURAL, organization_id__in=flat, status__in=HIDDEN_WHILE_OFF)
    if user.is_superuser:
        return rows
    return rows.filter(scope_type=ScopeType.ORGANIZATION,
                       organization_id__in=editable_organizations(user).order_by().values("id"))


def listed(user, *, tab="open", check=None, connector_config=None, actionable=False):
    rows = visible(user).filter(status__in=TABS[tab])
    if check:
        rows = rows.filter(check_key=check)
    if connector_config is not None:
        rows = rows.filter(scope_type=ScopeType.CONNECTOR_CONFIG, scope_id=connector_config)
    if actionable:
        rows = rows.filter(informational=False)
    return rows.defer("groups").order_by("-assets_affected", "-id")


def get_visible(user, suggestion_id):
    return visible(user).filter(id=suggestion_id).first()


# --------------------------------------------------------------------------------------------------
# Lifecycle: dismiss, snooze, restore
# --------------------------------------------------------------------------------------------------

def _locked(suggestion):
    return HierarchySuggestion.objects.select_for_update().get(pk=suggestion.pk)


def _set_status(suggestion, status, user, **values):
    suggestion.status = status
    suggestion.status_changed_at = timezone.now()
    suggestion.status_changed_by = user if getattr(user, "pk", None) else None
    for name, value in values.items():
        setattr(suggestion, name, value)
    suggestion.save()
    return suggestion


def _not_open(suggestion):
    return SuggestionError(_("This suggestion is %(status)s, so it cannot change that way.")
                           % {"status": suggestion.get_status_display().lower()}, "not_open", status=409)


def dismiss(suggestion, user, *, reason, note="", remind=False):
    """Dismiss with a reason; ``remind`` (with intentional) asks again in 90 days. Its draft plans are discarded."""
    with transaction.atomic():
        suggestion = _locked(suggestion)
        if suggestion.status not in {SuggestionStatus.OPEN, SuggestionStatus.SNOOZED}:
            raise _not_open(suggestion)
        remind_at = timezone.now() + timedelta(days=REMIND_DAYS) if remind and reason == DismissReason.INTENTIONAL \
            else None
        checks._discard_drafts(suggestion)
        return _set_status(suggestion, SuggestionStatus.DISMISSED, user, dismiss_reason=reason,
                           dismiss_note=(note or "")[:MAX_NOTE], remind_at=remind_at)


def snooze(suggestion, user, *, days=SNOOZE_DAYS):
    """Hide an open suggestion for ``days``; the first check after that opens it again if the problem remains."""
    with transaction.atomic():
        suggestion = _locked(suggestion)
        if suggestion.status != SuggestionStatus.OPEN:
            raise _not_open(suggestion)
        checks._discard_drafts(suggestion)
        return _set_status(suggestion, SuggestionStatus.SNOOZED, user,
                           remind_at=timezone.now() + timedelta(days=days))


def restore(suggestion, user):
    """A dismissed or snoozed suggestion is open again."""
    with transaction.atomic():
        suggestion = _locked(suggestion)
        if suggestion.status not in {SuggestionStatus.DISMISSED, SuggestionStatus.SNOOZED}:
            raise _not_open(suggestion)
        return _set_status(suggestion, SuggestionStatus.OPEN, user, dismiss_reason="", dismiss_note="",
                           remind_at=None)


# --------------------------------------------------------------------------------------------------
# The fix: groups, edits, preview, apply, undo
# --------------------------------------------------------------------------------------------------

def _clean_edits(suggestion, edits):
    """Pro's edits, checked against the suggestion's groups. Returns them normalised or raises SuggestionError."""
    if not edits:
        edits = {}
    if not isinstance(edits, dict) or set(edits) - set(EDIT_KEYS):
        raise SuggestionError(_("edits takes group_renames, groups_excluded, members_excluded and member_moves."),
                              "invalid")
    gids = {group["gid"]: group for group in suggestion.groups}
    members = {m for group in suggestion.groups for m in group["members"]}
    renames = edits.get("group_renames") or {}
    excluded = edits.get("groups_excluded") or []
    left_out = edits.get("members_excluded") or []
    moves = edits.get("member_moves") or {}
    problems = []
    if not isinstance(renames, dict) or not isinstance(excluded, list) or not isinstance(left_out, list) \
            or not isinstance(moves, dict):
        raise SuggestionError(_("edits has a value of the wrong type."), "invalid")
    for key, name in renames.items():
        if key not in gids:
            problems.append(_("Group %(gid)s is not part of this suggestion.") % {"gid": key})
        elif gids[key]["existing_id"] is not None:
            problems.append(_("%(name)s exists already: a suggestion never renames an existing asset.")
                            % {"name": gids[key]["name"]})
        elif not isinstance(name, str) or not name.strip() or len(name.strip()) > 255:
            problems.append(_("A group name needs 1 to 255 characters."))
    problems += [_("Group %(gid)s is not part of this suggestion.") % {"gid": g} for g in excluded if g not in gids]
    problems += [_("Asset %(id)s is not a member of this suggestion.") % {"id": m} for m in left_out if m not in members]
    for member, target in moves.items():
        if not str(member).isdigit() or int(member) not in members:
            problems.append(_("Asset %(id)s is not a member of this suggestion.") % {"id": member})
        elif target not in gids:
            problems.append(_("Group %(gid)s is not part of this suggestion.") % {"gid": target})
    if problems:
        raise SuggestionError(" ".join(problems), "invalid")
    return {"group_renames": {k: v.strip() for k, v in renames.items()}, "groups_excluded": sorted(set(excluded)),
            "members_excluded": sorted(set(left_out)), "member_moves": {str(k): v for k, v in moves.items()}}


def edited_groups(suggestion, edits):
    """The suggestion's groups under ``edits``: renamed, members moved, excluded groups and members marked."""
    groups = copy.deepcopy(suggestion.groups)
    by_gid = {group["gid"]: group for group in groups}
    moves = {int(member): target for member, target in (edits.get("member_moves") or {}).items()}
    for group in groups:
        group["original_name"] = group["name"]
        group["name"] = (edits.get("group_renames") or {}).get(group["gid"], group["name"])
        group["excluded"] = group["gid"] in set(edits.get("groups_excluded") or ())
        group["members"] = [m for m in group["members"] if moves.get(m, group["gid"]) == group["gid"]]
        group["moved_in"] = []
    for member, target in moves.items():
        if member not in by_gid[target]["members"]:
            by_gid[target]["members"].append(member)
            by_gid[target]["moved_in"].append(member)
    excluded_members = set(edits.get("members_excluded") or ())
    for group in groups:
        group["excluded_members"] = [m for m in group["members"] if m in excluded_members]
        group["members"] = [m for m in group["members"] if m not in excluded_members]
    return groups


def build_ops(suggestion, user, edits):
    """
    The change plan operations of the fix under ``edits``, as ``user`` may write them: only members they can see
    (the others are left out, counted), each group's parent created (new) or reused (existing, if they can see it).
    Returns ``(ops, left_out)``.
    """
    groups = edited_groups(suggestion, edits)
    wanted = {m for g in groups for m in g["members"]} | {g["existing_id"] for g in groups if g["existing_id"]}
    seen = set(queries.viewable_products(user).filter(id__in=wanted).values_list("id", flat=True))
    ops, left_out = [], []
    for group in groups:
        if group["excluded"]:
            left_out.append({"gid": group["gid"], "reason": "excluded", "members": len(group["members"])})
            continue
        members = [m for m in group["members"] if m in seen]
        hidden = len(group["members"]) - len(members)
        if hidden:
            left_out.append({"gid": group["gid"], "reason": "hidden", "members": hidden})
        existing = group["existing_id"]
        if existing is not None and existing not in seen:
            left_out.append({"gid": group["gid"], "reason": "parent_hidden", "members": len(members)})
            continue
        if not members:
            continue
        if existing is None:
            ops.append({"op": "create_asset", "name": group["name"], "organization": {"id": suggestion.organization_id},
                        "description": GROUP_DESCRIPTION})
            parent = {"match": {"name": group["name"]}}
        else:
            parent = {"id": existing}
        ops.extend({"op": "set_parent", "asset": {"id": m}, "parent": parent} for m in members)
    return ops, left_out


def _review(plan, left_out):
    diff = plan.diff or {}
    summary = diff.get("summary", {})
    return {"created": [entry["name"] for entry in diff.get("assets_created", [])],
            "moves": summary.get("parents_changed", 0),
            "left_out": left_out,
            "access": {"loses": [], "gains": []},  # parent links never change who sees an asset
            "warnings": diff.get("warnings", []),
            "errors": diff.get("errors", []),
            "recalculation": diff.get("recalculation", {}),
            "summary": summary,
            "empty": not plan.ops}


def _plan_name(suggestion):
    return (_("%(title)s (suggestion %(id)s)") % {"title": checks.title_of(suggestion), "id": suggestion.id})[:255]


def preview(suggestion, user, edits):
    """
    Build the reviewer's draft: a new revision, and an advisor change plan dry-run from the fix under ``edits`` (the
    previous draft plan is discarded). A refused preview also moves the revision on and drops the plan, so nothing
    reviewed earlier can be applied instead. Returns the draft; raises SuggestionError (400).
    """
    if not suggestion.previewable:
        raise SuggestionError(_("This suggestion has nothing to apply right now. Reload it."), "not_previewable")
    try:
        edits = _clean_edits(suggestion, edits)
    except SuggestionError:
        _refused(suggestion, user)
        raise
    with transaction.atomic():
        suggestion = _locked(suggestion)
        if not suggestion.previewable:
            raise SuggestionError(_("This suggestion has nothing to apply right now. Reload it."), "not_previewable")
        draft = _next_revision(suggestion, user)
        ops, left_out = build_ops(suggestion, user, edits)
        plan = plans.create_plan(user, _plan_name(suggestion), ops, source=PlanSource.ADVISOR, suggestion=suggestion)
        draft.edits, draft.plan, draft.review = edits, plan, _review(plan, left_out)
        draft.save()
    return draft


def _next_revision(suggestion, user):
    """The reviewer's draft, locked, on its next revision: its previous plan is discarded and dropped."""
    draft, _created = SuggestionDraft.objects.select_for_update().get_or_create(
        suggestion=suggestion, user=user, defaults={"expires_at": timezone.now() + DRAFT_TTL})
    if draft.plan_id is not None:
        ChangePlan.objects.filter(id=draft.plan_id, status=PlanStatus.DRAFT).update(
            status=PlanStatus.DISCARDED, updated_at=timezone.now())
    draft.revision += 1
    draft.plan, draft.edits, draft.review = None, {}, {}
    draft.expires_at = timezone.now() + DRAFT_TTL
    return draft


def _refused(suggestion, user):
    """A refused preview still moves the revision on and drops the plan (committed before the 400)."""
    with transaction.atomic():
        _next_revision(_locked(suggestion), user).save()


def draft_of(suggestion, user):
    return SuggestionDraft.objects.select_related("plan").filter(suggestion=suggestion, user=user).first()


def apply(suggestion, user, *, draft_id, revision):
    """
    Apply the reviewer's draft at the revision they reviewed (Pro): 400 draft_expired when it is not their current
    draft and revision; 409 not_open when the suggestion is no longer open; then ``plans.apply`` (400 refused, 409
    stale or locked). The suggestion is applying until its plan ends (``on_plan_finished``). Returns the plan.
    """
    with transaction.atomic():
        suggestion = _locked(suggestion)
        draft = SuggestionDraft.objects.select_related("plan").filter(id=draft_id, suggestion=suggestion,
                                                                       user=user).first()
        if (draft is None or draft.revision != revision or draft.plan is None
                or draft.plan.status != PlanStatus.DRAFT or draft.expires_at <= timezone.now()):
            raise SuggestionError(_("This review is out of date: preview it again, then apply the new revision."),
                                  "draft_expired")
        if suggestion.status != SuggestionStatus.OPEN:
            raise _not_open(suggestion)
        if not draft.plan.ops:
            raise SuggestionError(_("The review leaves everything out, so there is nothing to apply."),
                                  "nothing_to_apply")
        plan = draft.plan
        _set_status(suggestion, SuggestionStatus.APPLYING, user)
    try:
        # Outside the suggestion's transaction: a stale plan is saved as stale before PlanStaleError is raised.
        return plans.apply(plan, user, from_suggestion=True)
    except BaseException:
        with transaction.atomic():
            suggestion = _locked(suggestion)
            if suggestion.status == SuggestionStatus.APPLYING:
                _set_status(suggestion, SuggestionStatus.OPEN, user)
        raise


def on_plan_finished(plan):
    """
    A plan of a suggestion ended: an advisor plan applied marks it applied (partly applied when the review left
    anything out), a failed or stale one opens it again; an undo plan applied marks it undone.
    """
    if plan.suggestion_id is None:
        return
    with transaction.atomic():
        suggestion = HierarchySuggestion.objects.select_for_update().filter(id=plan.suggestion_id).first()
        if suggestion is None:
            return
        if plan.source == PlanSource.ADVISOR and suggestion.status == SuggestionStatus.APPLYING:
            if plan.status == PlanStatus.APPLIED:
                draft = SuggestionDraft.objects.filter(suggestion=suggestion, plan=plan).first()
                left = bool(draft and draft.review.get("left_out"))
                _set_status(suggestion, SuggestionStatus.PARTLY_APPLIED if left else SuggestionStatus.APPLIED,
                            plan.applied_by, applied={"plan": plan.id, "applied_at": plan.applied_at.isoformat(),
                                                      "applied_by": plan.applied_by_id,
                                                      "summary": plan.summary or {}})
            elif plan.status in {PlanStatus.FAILED, PlanStatus.STALE}:
                _set_status(suggestion, SuggestionStatus.OPEN, plan.applied_by)
        elif plan.source == PlanSource.UNDO and plan.status == PlanStatus.APPLIED and suggestion.status in {
                SuggestionStatus.APPLIED, SuggestionStatus.PARTLY_APPLIED}:
            _set_status(suggestion, SuggestionStatus.UNDONE, plan.applied_by)


def undo(suggestion, user):
    """A new draft change plan (source undo) reversing what the suggestion applied, reviewed on its plan page."""
    if suggestion.status not in {SuggestionStatus.APPLIED, SuggestionStatus.PARTLY_APPLIED}:
        raise _not_open(suggestion)
    plan = (ChangePlan.objects.filter(suggestion=suggestion, source=PlanSource.ADVISOR, status=PlanStatus.APPLIED)
            .order_by("-applied_at", "-id").first())
    if plan is None:
        raise SuggestionError(_("Nothing this suggestion applied is left to undo."), "nothing_to_undo")
    try:
        return plans.undo(plan, user, from_suggestion=True)
    except plans.PlanError as error:
        raise SuggestionError(str(error.detail), error.code or "invalid") from None


def groups_view(suggestion, user, edits=None, *, search="", ordering="", limit=50, offset=0):
    """
    The groups of the fix under ``edits`` (the viewer's draft): name (blank when the viewer can see none of its
    assets), existing_id (when they can see it), members and visible members, a few visible examples.
    """
    groups = edited_groups(suggestion, edits or {})
    wanted = {m for g in groups for m in [*g["members"], *g["excluded_members"]]} | {
        g["existing_id"] for g in groups if g["existing_id"]}
    names = dict(queries.viewable_products(user).filter(id__in=wanted).values_list("id", "name"))
    rows = []
    for group in groups:
        everyone = [*group["members"], *group["excluded_members"]]
        shown = [m for m in everyone if m in names]
        named = bool(shown) or group["existing_id"] in names
        rows.append({"gid": group["gid"], "name": group["name"] if named else "",
                     "lands_in": "existing" if group["existing_id"] is not None else "new",
                     "existing_id": group["existing_id"] if group["existing_id"] in names else None,
                     "excluded": group["excluded"], "members": len(everyone), "members_visible": len(shown),
                     "members_included": len([m for m in group["members"] if m in names]),
                     "examples": [{"id": m, "name": names[m]} for m in sorted(shown, key=lambda m: names[m].lower())
                                  [:EXAMPLES]],
                     "dimensions": group.get("dimensions", [])})
    if search:
        rows = [row for row in rows if search.lower() in row["name"].lower()]
    rows.sort(key=(lambda r: (-r["members"], r["name"].lower())) if ordering == "-members"
              else (lambda r: (r["name"].lower(), r["gid"])))
    return {"count": len(rows), "members_total": sum(r["members"] for r in rows), "results": rows[offset:offset + limit]}


def members_view(suggestion, user, group_id, edits=None, *, search="", limit=50, offset=0):
    """One group's members the viewer can see (included, excluded or moved in), paged; the rest counted as hidden."""
    groups = {g["gid"]: g for g in edited_groups(suggestion, edits or {})}
    group = groups.get(group_id)
    if group is None:
        return None
    everyone = [*group["members"], *group["excluded_members"]]
    assets = queries.viewable_products(user).filter(id__in=everyone)
    if search:
        assets = assets.filter(name__icontains=search)
    total = assets.count()
    page = list(assets.order_by("name", "id").values_list("id", "name")[offset:offset + limit])
    state = dict.fromkeys(group["excluded_members"], "excluded") | dict.fromkeys(group["moved_in"], "moved")
    return {"count": total, "hidden": len(everyone) - queries.viewable_products(user).filter(id__in=everyone).count(),
            "results": [{"id": pid, "name": name, "state": state.get(pid, "included"),
                         "reason": suggestion.kind} for pid, name in page]}


ROW_FILTERS = {"priority_data": tuple(checks.PRIORITY_MISSING)}


def rows_view(suggestion, user, *, row_filter="", search="", limit=50, offset=0):
    """
    An informational suggestion's own list, live and paged: the assets it is about (that the viewer can see; the
    others are counted in ``hidden``), or the connector's unmapped records. None for a suggestion with groups.
    """
    from dojo.pro.connectors.constants import RecordState  # noqa: PLC0415 -- app registry
    from dojo.pro.connectors.models import UpstreamRecord  # noqa: PLC0415 -- app registry

    config = load_settings()
    org = suggestion.organization_id
    filters = {}
    if suggestion.kind == "unmapped_records":
        records = UpstreamRecord.objects.filter(connector_id=suggestion.scope_id, state=RecordState.NEW)
        if search:
            records = records.filter(vendor_name__icontains=search)
        return {"count": records.count(), "hidden": 0, "filters": {}, "results": [
            {"id": rid, "name": name or vendor_id, "vendor_id": vendor_id, "first_seen": seen}
            for rid, name, vendor_id, seen in records.order_by("vendor_name", "id").values_list(
                "id", "vendor_name", "vendor_id", "first_seen")[offset:offset + limit]]}
    if suggestion.kind == "empty_organization":
        everyone = Product.objects.none()
    elif suggestion.kind == "stale_assets":
        everyone = checks.stale_assets(org, config)
    elif suggestion.kind == "priority_data":
        everyone = Product.objects.filter(prod_type_id=org).filter(checks.priority_missing())
        filters = {key: everyone.filter(condition).filter(
            id__in=queries.viewable_products(user).order_by().values("id")).count()
            for key, condition in checks.PRIORITY_MISSING.items()}
        if row_filter in checks.PRIORITY_MISSING:
            everyone = everyone.filter(checks.PRIORITY_MISSING[row_filter])
    elif suggestion.kind == "engagement_sprawl":
        everyone = checks.sprawling_assets(org, config)
    else:
        return None
    shown = everyone.filter(id__in=queries.viewable_products(user).order_by().values("id"))
    if search:
        shown = shown.filter(name__icontains=search)
    columns = ["id", "name"]
    if suggestion.kind == "priority_data":
        columns += ["business_criticality", "user_records", "revenue"]
    if suggestion.kind == "engagement_sprawl":
        columns += ["ci_engagements"]
    hidden = everyone.count() - everyone.filter(id__in=queries.viewable_products(user).order_by().values("id")).count()
    return {"count": shown.count(), "hidden": hidden, "filters": filters,
            "results": [dict(zip(columns, row, strict=True))
                        for row in shown.order_by("name", "id").values_list(*columns)[offset:offset + limit]]}


def touching(user, *, assets=(), organizations=(), connector_config=None, check_keys=(), actionable=False, limit=3):
    """Open suggestions touching what a page shows (Pro's touching/): count and the first few."""
    rows = listed(user, tab="open", actionable=actionable).filter(status=SuggestionStatus.OPEN)
    if check_keys:
        rows = rows.filter(check_key__in=list(check_keys))
    scope = Q()
    narrowed = False
    if organizations or assets:
        orgs = set(organizations)
        if assets:
            orgs |= set(queries.viewable_products(user).filter(id__in=list(assets)).values_list("prod_type_id",
                                                                                                flat=True))
        scope |= Q(scope_type=ScopeType.ORGANIZATION, organization_id__in=sorted(orgs))
        narrowed = True
    if connector_config is not None:
        scope |= Q(scope_type=ScopeType.CONNECTOR_CONFIG, scope_id=connector_config)
        narrowed = True
    if narrowed:
        rows = rows.filter(scope)
    return rows.count(), list(rows[:limit])


# --------------------------------------------------------------------------------------------------
# Health: the measures, the counts, Check Now, the settings
# --------------------------------------------------------------------------------------------------

def measures(user):
    """Pro's two measures over the assets ``user`` can see: outside connector holding Organizations, priority data."""
    from dojo.pro.connectors.models import UpstreamConnector  # noqa: PLC0415 -- app registry

    holding = UpstreamConnector.objects.exclude(auto_map_organization=None).values("auto_map_organization_id")
    counts = queries.viewable_products(user).order_by().aggregate(
        total=Count("id"), placed=Count("id", filter=~Q(prod_type_id__in=holding)),
        priority_complete=Count("id", filter=~checks.priority_missing()))
    return {"total_assets": counts["total"], "placed": counts["placed"],
            "priority_complete": counts["priority_complete"]}


def run_summary(run):
    if run is None:
        return None
    return {"id": run.id, "status": run.status, "scope_type": run.scope_type, "scope_id": run.scope_id,
            "trigger": run.trigger, "created_at": run.created_at, "started_at": run.started_at,
            "finished_at": run.finished_at, "result": run.result}


def visible_runs(user):
    if not _authenticated(user):
        return HierarchyCheckRun.objects.none()
    if user.is_superuser:
        return HierarchyCheckRun.objects.all()
    return HierarchyCheckRun.objects.filter(requested_by=user)


def check_available_at(user, scope_type=ScopeType.INSTANCE, scope_id=None, now=None):
    """When ``user`` may run Check Now on the scope again (None: now; superusers are exempt)."""
    if user.is_superuser:
        return None
    now = now or timezone.now()
    last = (HierarchyCheckRun.objects.filter(scope_type=scope_type, scope_id=scope_id,
                                             trigger=CheckRunTrigger.CHECK_NOW).order_by("-created_at").first())
    if last is None or last.created_at + CHECK_NOW_INTERVAL <= now:
        return None
    return last.created_at + CHECK_NOW_INTERVAL


def health(user):
    config = load_settings()
    rows = visible(user, config)
    tabs = {tab: rows.filter(status__in=statuses).count() for tab, statuses in TABS.items()}
    now = timezone.now()
    last_own = visible_runs(user).filter(trigger=CheckRunTrigger.CHECK_NOW).order_by("-created_at").first()
    available_at = None
    if last_own is not None and not user.is_superuser:
        available_at = check_available_at(user, last_own.scope_type, last_own.scope_id, now)
    arrival = queries.viewable_products(user).filter(created__gte=now - timedelta(days=7)).count()
    return {"measures": measures(user),
            "open": rows.filter(status=SuggestionStatus.OPEN).count(), "tabs": tabs,
            "top": list(listed(user)[:3]),
            "last_check_at": config.last_check_at,
            "last_run": run_summary(visible_runs(user).order_by("-created_at").first()),
            "check_available_at": available_at,
            "arrival": {"count": arrival, "days": 7} if arrival >= 100 else None}


def check_now(user, scope_type, scope_id):
    """
    Queue a run of the checks (Q6): the instance (no scope_type, or instance) for superusers; one Organization for
    people who can edit it; one connector for superusers. At most once every five minutes per scope (superusers are
    exempt), and one run per scope at a time (a run still queued or running is returned). The task is dispatched when
    the transaction commits. Raises PermissionDenied, SuggestionError (400 / 429).
    """
    from dojo.pro.connectors.models import UpstreamConnector  # noqa: PLC0415 -- app registry

    scope_type = scope_type or ScopeType.INSTANCE
    if scope_type == ScopeType.INSTANCE:
        scope_id = None
        if not user.is_superuser:
            raise PermissionDenied(_("Only a superuser can run the checks for the whole instance."))
    elif scope_id is None:
        raise SuggestionError(_("scope_id is required with scope_type %(scope)s.") % {"scope": scope_type},
                              "invalid", field="scope_id")
    elif scope_type == ScopeType.ORGANIZATION:
        if not editable_organizations(user).filter(id=scope_id).exists():
            raise PermissionDenied(_("You need permission to edit this organization to check it."))
    elif scope_type == ScopeType.CONNECTOR_CONFIG:
        if not user.is_superuser:
            raise PermissionDenied(_("Only a superuser can run the checks for a connector."))
        if not UpstreamConnector.objects.filter(id=scope_id).exists():
            raise SuggestionError(_("Connector %(id)s was not found.") % {"id": scope_id}, "not_found",
                                  field="scope_id")
    checks.fail_stalled_runs()
    with transaction.atomic():
        # The settings row serialises every Check Now, so two requests never both start a run for one scope.
        HierarchyHealthSettings.objects.select_for_update().get_or_create(pk=1)
        running = (HierarchyCheckRun.objects
                   .filter(scope_type=scope_type, scope_id=scope_id,
                           status__in=[CheckRunStatus.QUEUED, CheckRunStatus.RUNNING]).order_by("-created_at").first())
        if running is not None:
            return running
        available_at = check_available_at(user, scope_type, scope_id)
        if available_at is not None:
            raise ThrottledError(available_at)
        run = HierarchyCheckRun.objects.create(scope_type=scope_type, scope_id=scope_id, requested_by=user,
                                               trigger=CheckRunTrigger.CHECK_NOW)
        transaction.on_commit(lambda: dispatch_run(run.id), robust=True)
    return run


def dispatch_run(run_id):
    """Queue the run's task (never inline in a request); a run whose task cannot be queued is failed."""
    from dojo.pro.hierarchy.tasks import run_hierarchy_checks  # noqa: PLC0415 -- celery app import order

    try:
        dojo_dispatch_task(run_hierarchy_checks, run_id, force_async=True)
    except Exception:
        checks.logger.exception("Hierarchy check run %s could not be queued", run_id)
        HierarchyCheckRun.objects.filter(id=run_id, status=CheckRunStatus.QUEUED).update(
            status=CheckRunStatus.FAILED, finished_at=timezone.now(),
            result={**checks.empty_result(), "errors": [{"code": "not_queued"}]})


def settings_view(user, config=None):
    config = config or load_settings()
    flat = set(flat_organization_ids(config))
    with impersonate(user):
        seen = get_authorized_product_types(Permissions.Product_Type_View).filter(id__in=flat).order_by("name", "id")
    active = {check.key for check in checks.active_checks(config)}
    disabled = set(config.disabled_checks or ())
    return {
        **{name: getattr(config, name) for name in THRESHOLDS},
        "disabled_checks": list(config.disabled_checks or []),
        "flat_structure_instance": config.flat_structure_instance,
        "notify": config.notify,
        "sensei_names": config.sensei_names,
        "sensei_names_shared": bool(config.sensei_names),
        "flat_structure_organizations": [{"id": o.id, "name": o.name} for o in seen],
        "checks": [{"key": check.key, "version": check.version, "scope_type": check.scope_type,
                    "precedence": check.precedence, "structural": check.structural,
                    "enabled": check.key not in disabled, "active": check.key in active,
                    "available": check.available, "reason": str(check.reason)} for check in checks.CHECKS],
        "last_check_at": config.last_check_at,
        "last_sweep_at": config.last_sweep_at,
        "last_incremental_sweep_at": config.last_incremental_sweep_at,
    }


THRESHOLDS = ("flat_org_min_assets", "flat_org_max_parented_percent", "dimension_min_coverage_percent",
              "dimension_min_values", "dimension_max_values", "placement_high_coverage_percent", "stale_days",
              "stale_min_age_days", "sprawl_min_engagements", "duplicate_min_jaccard_percent",
              "duplicate_min_shared_hashes", "phone_apply_max_assets", "left_out_blocking_percent", "debounce_minutes")
SETTINGS_FIELDS = (*THRESHOLDS, "disabled_checks", "flat_structure_instance", "notify", "sensei_names")


def can_read_settings(user):
    return can_use(user)


def update_settings(user, values):
    """PATCH health/settings/ (Q6: superusers only). ``values`` are validated by the serializer."""
    if not user.is_superuser:
        raise PermissionDenied(_("Only a superuser can change the hierarchy suggestion settings."))
    unknown = sorted(set(values.get("disabled_checks", ())) - set(checks.BY_KEY))
    if unknown:
        raise SuggestionError(_("Unknown checks: %(keys)s.") % {"keys": ", ".join(unknown)}, "invalid",
                              field="disabled_checks")
    with transaction.atomic():
        config = HierarchyHealthSettings.objects.select_for_update().get_or_create(pk=1)[0]
        for name, value in values.items():
            setattr(config, name, sorted(set(value)) if name == "disabled_checks" else value)
        config.save()
    return config


def set_flat_structure(user, organization_id, flat):
    """Keep one Organization (Product_Type_Edit on it), or the whole instance (superuser), flat on purpose."""
    if organization_id is None:
        if not user.is_superuser:
            raise PermissionDenied(_("Only a superuser can keep the whole instance flat."))
    elif not editable_organizations(user).filter(id=organization_id).exists():
        return None
    with transaction.atomic():
        config = HierarchyHealthSettings.objects.select_for_update().get_or_create(pk=1)[0]
        if organization_id is None:
            config.flat_structure_instance = flat
            config.save(update_fields=["flat_structure_instance"])
        elif flat:
            config.flat_structure_organizations.add(organization_id)
        else:
            config.flat_structure_organizations.remove(organization_id)
    return {"organization": organization_id, "flat": flat}
