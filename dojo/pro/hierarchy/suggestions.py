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
from django.db.models import BooleanField, Case, Count, Exists, F, Q, Value, When
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.engagement.queries import get_authorized_engagements
from dojo.finding.queries import get_authorized_findings
from dojo.models import Finding, Product, Product_Type
from dojo.pro.archived import live
from dojo.pro.hierarchy import checks, plans, queries
from dojo.pro.hierarchy.models import (
    ACTIVE_SUGGESTION_STATUSES,
    ChangePlan,
    CheckRunStatus,
    CheckRunTrigger,
    DismissReason,
    HierarchyCheckRun,
    HierarchyHealthSettings,
    HierarchyPairSuppression,
    HierarchySuggestion,
    HierarchySuggestionLabel,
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
        return live(get_authorized_product_types(Permissions.Product_Type_Edit))


def shadow_rows():
    """The settings row while shadow mode is on (empty otherwise), for an EXISTS."""
    return HierarchyHealthSettings.objects.filter(pk=1, shadow_mode=True)


def can_use(user) -> bool:
    """
    The Advisor > Hierarchy page and its nav item: superusers, and anyone who can edit an Organization while shadow
    mode is off (in shadow mode only superusers see suggestions; everyone else is answered as if the feature were off).
    One query.
    """
    if not _authenticated(user):
        return False
    return user.is_superuser or editable_organizations(user).filter(~Exists(shadow_rows())).exists()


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
    if config.shadow_mode:
        return HierarchySuggestion.objects.none()
    return rows.filter(scope_type=ScopeType.ORGANIZATION,
                       organization_id__in=editable_organizations(user).order_by().values("id"))


# A viewer who cannot see every asset of some Organizations: at most this many of their suggestions in those
# Organizations are checked against what they can see per request; the rest are left out (fail closed).
MAX_PARTIAL_SUGGESTIONS = 100


class View:

    """
    What one viewer sees of suggestions (D3). Every number about assets (params and facts counts, assets_affected,
    the title and rationale built from them, group and member counts) is computed at read time from the assets the
    viewer can view (get_authorized_products), in aggregates bounded like the checks; the stored numbers count every
    asset and are never shown. In an Organization where the viewer cannot see every asset ("partial"), a suggestion
    that does not hold over what they can see (a large flat organization they see as small, a family of which they see
    one variant) is hidden from them, before lists are counted and paged.
    """

    def __init__(self, user, config=None):
        self.user = user
        self.config = config or load_settings()
        self.viewable = queries.viewable_products(user)
        self.visible_ids = self.viewable.order_by().values("id")
        # The assets the viewer can view as a plain queryset (the authorized one may be DISTINCT, which aggregates
        # with subqueries cannot wrap).
        self.assets = Product.objects.filter(id__in=self.visible_ids)
        self._partial: dict[int, bool] = {}
        self._presented: dict[int, dict | None] = {}
        self._pairs: dict[int, tuple[list, list]] = {}
        self._blind: dict[int, bool] = {}

    # ---- whose assets the viewer cannot all see ------------------------------------------------------

    def partial_in(self, rows):
        """The Organizations of ``rows`` holding an asset the viewer cannot see (one query)."""
        organizations = rows.order_by().filter(organization__isnull=False).values("organization_id")
        return set(live(Product.objects.filter(prod_type_id__in=organizations)).exclude(id__in=self.visible_ids)
                   .order_by().values_list("prod_type_id", flat=True).distinct())

    def partial(self, organization_id):
        if organization_id is None:
            return False
        if organization_id not in self._partial:
            self._partial[organization_id] = live(Product.objects.filter(prod_type_id=organization_id)).exclude(
                id__in=self.visible_ids).exists()
        return self._partial[organization_id]

    def seen(self, ids):
        ids = [i for i in ids if i is not None]
        return set(self.viewable.filter(id__in=ids).values_list("id", flat=True)) if ids else set()

    # ---- h9: only for viewers who see everything it is computed from (P8 8.4 review) -----------------------------

    def blind_in(self, organization_ids):
        """
        The Organizations among ``organization_ids`` where the viewer cannot see every live asset (Product_View) or
        every active finding of their live assets (Finding_View). h9 pairs are derived from all of those, so any
        answer about an h9 suggestion there could reveal what they cannot see. Two queries; none for superusers.
        """
        wanted = {i for i in organization_ids if i is not None and i not in self._blind}
        if wanted and self.user.is_superuser:
            self._blind.update(dict.fromkeys(wanted, False))
        elif wanted:
            assets = set(live(Product.objects.filter(prod_type_id__in=wanted)).exclude(id__in=self.visible_ids)
                         .order_by().values_list("prod_type_id", flat=True).distinct())
            authorized = live(get_authorized_findings(Permissions.Finding_View, self.user)).filter(
                active=True, test__engagement__product__prod_type_id__in=wanted).order_by().values("id")
            findings = set(live(Finding.objects.filter(active=True,
                                                       test__engagement__product__prod_type_id__in=wanted))
                           .exclude(id__in=authorized).order_by()
                           .values_list("test__engagement__product__prod_type_id", flat=True).distinct())
            self._blind.update({i: i in assets or i in findings for i in wanted})
        return {i for i in organization_ids if self._blind.get(i)}

    def blind(self, organization_id):
        return bool(self.blind_in({organization_id}))

    def pairs(self, suggestion):
        """
        h9's stored pairs, in the check's order, as ``(open, marked)``: marked are the pairs marked not copies since in
        the suggestion's Organization. Only a viewer who is not blind there (``blind_in``) reaches them; a pair is
        kept only while the viewer can see both assets and both are still in the suggestion's Organization.
        """
        if suggestion.id not in self._pairs:
            stored = [p for p in (suggestion.params.get("pairs") or []) if isinstance(p, dict)]
            ids = [i for p in stored for i in (p["low"], p["high"])]
            seen = set(self.viewable.filter(id__in=ids, prod_type_id=suggestion.organization_id)
                       .values_list("id", flat=True)) if ids else set()
            whole = [p for p in stored if p["low"] in seen and p["high"] in seen]
            marked = checks.suppressed_pairs(suggestion.organization_id) if whole else set()
            self._pairs[suggestion.id] = ([p for p in whole if (p["low"], p["high"]) not in marked],
                                          [p for p in whole if (p["low"], p["high"]) in marked])
        return self._pairs[suggestion.id]

    # ---- the fix ---------------------------------------------------------------------------------------

    def _holds(self, kind, group, seen):
        """Whether a stored group is still a group over the assets the viewer can see (the check's own rule)."""
        if kind == "name_families":
            values = {value for pid, value in group.get("variants", {}).items() if int(pid) in seen}
            return len(values) >= max(self.config.dimension_min_values, 1)
        return len([m for m in group["members"] if m in seen]) >= max(self.config.dimension_min_values, 2)

    def groups(self, suggestion, edits=None):
        """
        The fix's groups under ``edits`` as the viewer sees them: only groups that hold over the assets they can see,
        whose existing parent they can see, with only the members they can see. Nothing names or counts the rest.
        """
        stored = {group["gid"]: group for group in suggestion.groups}
        wanted = {m for g in suggestion.groups for m in g["members"]} | {
            int(pid) for g in suggestion.groups for pid in g.get("variants", {})} | {
            g["existing_id"] for g in suggestion.groups}
        seen = self.seen(wanted)
        shown = []
        for group in edited_groups(suggestion, edits or {}):
            original = stored[group["gid"]]
            if original["existing_id"] is not None and original["existing_id"] not in seen:
                continue
            if not self._holds(suggestion.kind, original, seen):
                continue
            for key in ("members", "excluded_members", "moved_in"):
                group[key] = [m for m in group[key] if m in seen]
            group.pop("variants", None)
            if group["members"] or group["excluded_members"]:
                shown.append(group)
        return shown

    # ---- what the viewer sees of one suggestion -------------------------------------------------------------------

    def present(self, suggestion):
        """
        ``{params, facts, assets_affected, confidence, informational, previewable, fallback_title,
        fallback_rationale, groups}`` for the viewer, or None when the suggestion is hidden from them (it does not
        hold over what they can see in an Organization where they cannot see every asset).
        """
        if suggestion.id in self._presented:
            return self._presented[suggestion.id]
        presented = self._present(suggestion)
        self._presented[suggestion.id] = presented
        return presented

    def _present(self, suggestion):
        kind, config, organization = suggestion.kind, self.config, suggestion.organization_id
        partial = self.partial(organization)
        assets = self.assets.filter(prod_type_id=organization)
        ref = suggestion.params.get("organization")
        groups, facts, informational, confidence = [], [], True, "info"
        if kind in {"name_families", "flat_organization"}:
            groups = self.groups(suggestion)
            placeable = sum(len(g["members"]) for g in groups)
            new = sum(1 for g in groups if g["existing_id"] is None)
            if kind == "name_families":
                if partial and not groups:
                    return None
                kinds: dict[str, int] = {}
                for group in groups:
                    for dimension in group.get("dimensions", []):
                        kinds[dimension] = kinds.get(dimension, 0) + 1
                params = {"organization": ref, "families": len(groups), "groups": new, "placeable": placeable}
                facts = [{"key": "family_kinds", "params": {"kinds": kinds}}]
                affected, informational = placeable, False
                confidence = "high" if groups and new == 0 else "medium"
            else:
                total, linked = checks.flat_counts(assets, self.visible_ids)
                if partial and (total < max(config.flat_org_min_assets, 1)
                                or linked * 100 > config.flat_org_max_parented_percent * total):
                    return None
                params = {"organization": ref, "count": total, "linked": linked, "groups": new, "placeable": placeable}
                facts = [{"key": "flat_organization", "params": {"organization": ref, "count": total, "linked": linked}},
                         {"key": "grouping_dimension", "params": {
                             "dimension": "name", "coverage_percent": round(placeable * 100 / total) if total else 0}}]
                informational = not groups
                affected, confidence = (placeable, "medium") if groups else (total, "info")
        elif kind == "empty_organization":
            if partial and assets.exists():
                return None
            params, affected = {"organization": ref}, 0
        elif kind == "stale_assets":
            affected = checks.stale_assets(organization, config, assets=self.assets).count()
            params = {"organization": ref, "count": affected, "days": config.stale_days}
        elif kind == "priority_data":
            counts = checks.priority_counts(assets)
            affected = counts["missing"]
            params = {"organization": ref, "count": affected, "total": counts["total"]}
        elif kind == "engagement_sprawl":
            affected = checks.sprawling_assets(organization, config, assets=self.assets).count()
            params = {"organization": ref, "count": affected, "min_engagements": config.sprawl_min_engagements}
        elif kind == "possible_duplicates":
            if self.blind(organization):
                return None  # h9 is for viewers who see every asset and finding it is computed from
            pairs, _marked = self.pairs(suggestion)
            involved = {p["low"] for p in pairs} | {p["high"] for p in pairs}
            thresholds = {"min_shared": suggestion.params.get("min_shared", config.duplicate_min_shared_hashes),
                          "min_jaccard": suggestion.params.get("min_jaccard", config.duplicate_min_jaccard_percent)}
            params = {"organization": ref, "count": len(pairs), "assets": len(involved), **thresholds}
            facts = [{"key": "duplicate_thresholds", "params": thresholds}]
            affected = len(involved)
        else:  # unmapped_records: connector records, not assets (superusers only)
            params, affected = suggestion.params, suggestion.assets_affected
        if partial and kind in {"stale_assets", "priority_data", "engagement_sprawl"} and not affected:
            return None
        texts = checks.render(kind, params)
        return {"params": params, "facts": facts, "assets_affected": affected, "confidence": confidence,
                "informational": informational,
                "previewable": not informational and suggestion.status == SuggestionStatus.OPEN,
                "fallback_title": texts["title"][:255], "fallback_rationale": texts["rationale"], "groups": groups}

    # ---- lists ---------------------------------------------------------------------------------------

    def shown(self, rows, *, actionable=False):
        """
        ``rows`` (visible suggestions) without those hidden from the viewer (and, with ``actionable``, those that have
        nothing to apply over what they can see). Only suggestions of partial Organizations can be hidden or change;
        at most MAX_PARTIAL_SUGGESTIONS of them are checked, the rest are left out.
        For such a viewer the list is ordered newest first: the stored "most assets affected" order would rank by
        assets they cannot see.
        """
        duplicates = set(rows.filter(kind="possible_duplicates").order_by()
                         .values_list("organization_id", flat=True).distinct())
        blind = self.blind_in(duplicates) if duplicates else set()
        if blind:
            rows = rows.exclude(kind="possible_duplicates", organization_id__in=sorted(blind))
        partial = self.partial_in(rows)
        if not partial:
            return rows.order_by("-assets_affected", "-id")
        self._partial.update(dict.fromkeys(partial, True))
        suspects = list(rows.filter(organization_id__in=partial).order_by("-id")[:MAX_PARTIAL_SUGGESTIONS])
        hidden = [s.id for s in suspects if self.present(s) is None
                  or (actionable and self.present(s)["informational"])]
        checked = [s.id for s in suspects]
        return (rows.exclude(id__in=hidden).exclude(Q(organization_id__in=partial) & ~Q(id__in=checked))
                .order_by("-last_seen_at", "-id"))


def listed(user, *, tab="open", check=None, connector_config=None, actionable=False, view=None):
    """The suggestions of a list tab the viewer sees (``View.shown``); ``actionable`` as the viewer sees them."""
    view = view or View(user)
    rows = visible(user, view.config).filter(status__in=TABS[tab])
    if check:
        rows = rows.filter(check_key=check)
    if connector_config is not None:
        rows = rows.filter(scope_type=ScopeType.CONNECTOR_CONFIG, scope_id=connector_config)
    if actionable:
        rows = rows.filter(informational=False)
    return view.shown(rows, actionable=actionable)


def get_visible(user, suggestion_id, view=None):
    """The suggestion, or None when the viewer may not see it or it is hidden from them (``View``)."""
    view = view or View(user)
    suggestion = visible(user, view.config).filter(id=suggestion_id).first()
    if suggestion is not None and view.present(suggestion) is None:
        return None
    return suggestion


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

def _clean_edits(suggestion, edits, view):
    """
    Pro's edits, checked against the groups and members the viewer sees (a group or asset they cannot see is
    refused as not part of the suggestion). Returns them normalised or raises SuggestionError.
    """
    if not edits:
        edits = {}
    if not isinstance(edits, dict) or set(edits) - set(EDIT_KEYS):
        raise SuggestionError(_("edits takes group_renames, groups_excluded, members_excluded and member_moves."),
                              "invalid")
    shown = view.groups(suggestion)
    gids = {group["gid"]: group for group in shown}
    members = {m for group in shown for m in group["members"]}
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


def build_ops(suggestion, view, edits):
    """
    The change plan operations of the fix under ``edits``, over the groups the viewer sees (``View.groups``: only
    members and parents they can see; nothing else is named or counted), each group's parent created (new) or reused
    (existing). Returns ``(ops, left_out)``: the groups the reviewer left out.
    """
    ops, left_out = [], []
    for group in view.groups(suggestion, edits):
        if group["excluded"]:
            left_out.append({"gid": group["gid"], "reason": "excluded", "members": len(group["members"])})
            continue
        members = group["members"]
        existing = group["existing_id"]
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


def _review(plan, left_out, diff=None):
    """The review of a draft: from ``diff`` (a viewer's redacted copy, ``present_draft``), else the plan's own."""
    diff = (plan.diff or {}) if diff is None else diff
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
    view = View(user)
    presented = view.present(suggestion)
    if presented is None or not presented["previewable"]:
        raise SuggestionError(_("This suggestion has nothing to apply right now. Reload it."), "not_previewable")
    try:
        edits = _clean_edits(suggestion, edits, view)
    except SuggestionError:
        _refused(suggestion, user)
        raise
    with transaction.atomic():
        suggestion = _locked(suggestion)
        if not suggestion.previewable:
            raise SuggestionError(_("This suggestion has nothing to apply right now. Reload it."), "not_previewable")
        draft = _next_revision(suggestion, user)
        ops, left_out = build_ops(suggestion, View(user, view.config), edits)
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


def plan_ref(plan, user):
    """
    Pro's HierarchySuggestionPlanRef for ``user``: the summary recounted over what they can see now (the phase-3
    plan redaction, ``plans.redact``); the stored summary is never shown.
    """
    if plan is None:
        return None
    diff = plans.redact(plan, user)[0] if plan.diff else {}
    return {"id": plan.id, "name": plan.name, "status": plan.status, "source": plan.source,
            "applied_at": plan.applied_at, "summary": diff.get("summary", {})}


def _plan_assets(plan):
    """The existing assets a stored plan names by id (its asset and parent references)."""
    ids = set()
    for op in plan.ops or []:
        if not isinstance(op, dict):
            continue
        for argument in ("asset", "parent"):
            ref = plans.parse_ref(op.get(argument))
            if ref is not None and ref.kind == "id":
                ids.add(ref.value)
    return ids


def draft_holds(draft, suggestion, view):
    """
    Whether the viewer's draft can still be shown and applied: its plan is a draft not past its time, and every asset
    and group its plan and edits name is one they can see now (else they must preview again).
    """
    plan = draft.plan if draft is not None else None
    if plan is None or plan.status != PlanStatus.DRAFT or draft.expires_at <= timezone.now():
        return False
    edits = draft.edits or {}
    ids = _plan_assets(plan) | {int(m) for m in edits.get("members_excluded", [])} | {
        int(m) for m in (edits.get("member_moves") or {})}
    if not ids <= view.seen(ids):
        return False
    gids = {group["gid"] for group in view.groups(suggestion)}
    named = set(edits.get("groups_excluded", [])) | set(edits.get("group_renames") or {}) | set(
        (edits.get("member_moves") or {}).values())
    return named <= gids


def present_draft(draft, suggestion, view):
    """
    The viewer's draft as they may see it now (Pro's HierarchySuggestionDraft), or None when it no longer holds over
    what they can see (``draft_holds``: preview again). The review and the plan's summary are recomputed from the plan's
    diff redacted for them (``plans.redact``) and their current groups; the stored review is never shown.
    """
    if not draft_holds(draft, suggestion, view):
        return None
    edits = draft.edits or {}
    left_out = [{"gid": group["gid"], "reason": "excluded", "members": len(group["members"])}
                for group in view.groups(suggestion, edits) if group["excluded"]]
    return {"id": draft.id, "revision": draft.revision, "edits": edits,
            "review": _review(draft.plan, left_out, plans.redact(draft.plan, view.user)[0]),
            "plan": plan_ref(draft.plan, view.user), "expires_at": draft.expires_at}


def apply(suggestion, user, *, draft_id, revision):
    """
    Apply the reviewer's draft at the revision they reviewed (Pro): 400 draft_expired when it is not their current
    draft and revision; 409 not_open when the suggestion is no longer open; then ``plans.apply`` (400 refused, 409
    stale or locked). The suggestion is applying until its plan ends (``on_plan_finished``). Returns the plan. In
    shadow mode nothing is applied (400 shadow_mode).
    """
    refuse_in_shadow_mode()
    with transaction.atomic():
        suggestion = _locked(suggestion)
        draft = SuggestionDraft.objects.select_related("plan").filter(id=draft_id, suggestion=suggestion,
                                                                       user=user).first()
        if (draft is None or draft.revision != revision
                or not draft_holds(draft, suggestion, View(user))):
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
                # Partly applied when the plan placed fewer assets than the fix holds (left out by the reviewer, or
                # not theirs to see).
                placed = sum(1 for op in plan.ops if isinstance(op, dict) and op.get("op") == "set_parent")
                left = placed < sum(len(group["members"]) for group in suggestion.groups)
                _set_status(suggestion, SuggestionStatus.PARTLY_APPLIED if left else SuggestionStatus.APPLIED,
                            plan.applied_by, applied={"plan": plan.id, "applied_at": plan.applied_at.isoformat(),
                                                      "applied_by": plan.applied_by_id})
            elif plan.status in {PlanStatus.FAILED, PlanStatus.STALE}:
                _set_status(suggestion, SuggestionStatus.OPEN, plan.applied_by)
        elif plan.source == PlanSource.UNDO and plan.status == PlanStatus.APPLIED and suggestion.status in {
                SuggestionStatus.APPLIED, SuggestionStatus.PARTLY_APPLIED}:
            _set_status(suggestion, SuggestionStatus.UNDONE, plan.applied_by)


def undo(suggestion, user):
    """A new draft change plan (source undo) reversing what the suggestion applied, reviewed on its plan page."""
    refuse_in_shadow_mode()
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


def groups_view(suggestion, view, edits=None, *, search="", ordering="", limit=50, offset=0):
    """
    The groups of the fix under ``edits`` (the viewer's draft) as the viewer sees them (``View.groups``): name,
    existing_id, the members they can see (included or not), a few examples. Nothing counts an asset they cannot see.
    """
    groups = view.groups(suggestion, edits)
    ids = {m for g in groups for m in [*g["members"], *g["excluded_members"]]}
    names = dict(view.viewable.filter(id__in=list(ids)).values_list("id", "name")) if ids else {}
    rows = []
    for group in groups:
        everyone = [*group["members"], *group["excluded_members"]]
        rows.append({"gid": group["gid"], "name": group["name"],
                     "lands_in": "existing" if group["existing_id"] is not None else "new",
                     "existing_id": group["existing_id"], "excluded": group["excluded"], "members": len(everyone),
                     "members_included": len(group["members"]),
                     "examples": [{"id": m, "name": names[m]}
                                  for m in sorted(everyone, key=lambda m: names[m].lower())[:EXAMPLES]],
                     "dimensions": group.get("dimensions", [])})
    if search:
        rows = [row for row in rows if search.lower() in row["name"].lower()]
    rows.sort(key=(lambda r: (-r["members"], r["name"].lower())) if ordering == "-members"
              else (lambda r: (r["name"].lower(), r["gid"])))
    return {"count": len(rows), "members_total": sum(r["members"] for r in rows), "results": rows[offset:offset + limit]}


def members_view(suggestion, view, group_id, edits=None, *, search="", limit=50, offset=0):
    """One group's members the viewer can see (included, excluded or moved in), paged. None for a group they do not see."""
    group = next((g for g in view.groups(suggestion, edits) if g["gid"] == group_id), None)
    if group is None:
        return None
    assets = view.viewable.filter(id__in=[*group["members"], *group["excluded_members"]])
    if search:
        assets = assets.filter(name__icontains=search)
    page = list(assets.order_by("name", "id").values_list("id", "name")[offset:offset + limit])
    state = dict.fromkeys(group["excluded_members"], "excluded") | dict.fromkeys(group["moved_in"], "moved")
    return {"count": assets.count(), "results": [{"id": pid, "name": name, "state": state.get(pid, "included"),
                                                  "reason": suggestion.kind} for pid, name in page]}


ROW_FILTERS = {"priority_data": tuple(checks.PRIORITY_MISSING)}
ROW_ASSET_KINDS = ("stale_assets", "priority_data", "engagement_sprawl")


def row_assets(suggestion, view):
    """The assets an informational suggestion's own list holds that the viewer can see (None for another kind)."""
    config, org = view.config, suggestion.organization_id
    if suggestion.kind == "stale_assets":
        return checks.stale_assets(org, config, assets=view.assets)
    if suggestion.kind == "priority_data":
        return view.assets.filter(prod_type_id=org).filter(checks.priority_missing())
    if suggestion.kind == "engagement_sprawl":
        return checks.sprawling_assets(org, config, assets=view.assets)
    return None


def _pair_rows(suggestion, view, search, limit, offset):
    """h9's list: the open pairs the viewer sees whole, by the check's order, each named by its two assets."""
    pairs, _marked = view.pairs(suggestion)
    ids = {i for p in pairs for i in (p["low"], p["high"])}
    names = dict(view.viewable.filter(id__in=list(ids)).values_list("id", "name")) if ids else {}
    rows = [{"id": p["pair"], "name": f"{names[p['low']]} / {names[p['high']]}"} for p in pairs]
    if search:
        rows = [row for row in rows if search.lower() in row["name"].lower()]
    return {"count": len(rows), "filters": {}, "results": rows[offset:offset + limit]}


def rows_view(suggestion, view, *, row_filter="", search="", limit=50, offset=0):
    """
    An informational suggestion's own list, live and paged: the assets it is about that the viewer can see, or the
    connector's unmapped records. ``filters`` counts the viewer's rows behind each filter. None for a suggestion with
    groups.
    """
    from dojo.pro.connectors.constants import RecordState  # noqa: PLC0415 -- app registry
    from dojo.pro.connectors.models import UpstreamRecord  # noqa: PLC0415 -- app registry

    filters = {}
    if suggestion.kind == "possible_duplicates":
        return _pair_rows(suggestion, view, search, limit, offset)
    if suggestion.kind == "unmapped_records":
        records = UpstreamRecord.objects.filter(connector_id=suggestion.scope_id, state=RecordState.NEW)
        if search:
            records = records.filter(vendor_name__icontains=search)
        return {"count": records.count(), "filters": {}, "results": [
            {"id": rid, "name": name or vendor_id, "vendor_id": vendor_id, "first_seen": seen}
            for rid, name, vendor_id, seen in records.order_by("vendor_name", "id").values_list(
                "id", "vendor_name", "vendor_id", "first_seen")[offset:offset + limit]]}
    if suggestion.kind == "empty_organization":
        shown = view.assets.none()
    else:
        shown = row_assets(suggestion, view)
        if shown is None:
            return None
    if suggestion.kind == "priority_data":
        filters = {key: shown.filter(condition).count() for key, condition in checks.PRIORITY_MISSING.items()}
        if row_filter in checks.PRIORITY_MISSING:
            shown = shown.filter(checks.PRIORITY_MISSING[row_filter])
    if search:
        shown = shown.filter(name__icontains=search)
    columns = ["id", "name"]
    if suggestion.kind == "priority_data":
        columns += ["business_criticality", "user_records", "revenue"]
    if suggestion.kind == "engagement_sprawl":
        columns += ["ci_engagements"]
    return {"count": shown.count(), "filters": filters,
            "results": [dict(zip(columns, row, strict=True))
                        for row in shown.order_by("name", "id").values_list(*columns)[offset:offset + limit]]}


def touching(user, *, assets=(), organizations=(), connector_config=None, check_keys=(), actionable=False, limit=3,
             view=None):
    """Open suggestions touching what a page shows (Pro's touching/): count and the first few, as the viewer sees them."""
    rows = listed(user, tab="open", actionable=actionable, view=view).filter(status=SuggestionStatus.OPEN)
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


# What a run's result shows to someone other than a superuser: how much of their scope was checked, and the codes of
# what went wrong. The suggestion counts (opened, updated, reopened, resolved) count suggestions of every viewer.
RESULT_FOR_EVERYONE = ("organizations_checked", "organizations_skipped", "connectors_checked", "connectors_skipped")


def run_summary(run, user=None):
    if run is None:
        return None
    result = run.result or {}
    if user is not None and not user.is_superuser:
        result = {**{key: result[key] for key in RESULT_FOR_EVERYONE if key in result},
                  "skipped_checks": [{"check": s.get("check"), "code": s.get("code")}
                                     for s in result.get("skipped_checks", [])],
                  "errors": [{"code": e.get("code")} for e in result.get("errors", [])]}
    return {"id": run.id, "status": run.status, "scope_type": run.scope_type, "scope_id": run.scope_id,
            "trigger": run.trigger, "created_at": run.created_at, "started_at": run.started_at,
            "finished_at": run.finished_at, "result": result}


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


def health(user, view=None):
    """
    Pro's health/ for the viewer: their measures, their tab counts and top three (``View``), the last check they
    can see (the instance's for superusers, their own Check Now otherwise), and the arrival over their assets.
    """
    view = view or View(user)
    config = view.config
    tabs = {tab: listed(user, tab=tab, view=view).count() for tab in TABS}
    now = timezone.now()
    last_own = visible_runs(user).filter(trigger=CheckRunTrigger.CHECK_NOW).order_by("-created_at").first()
    available_at = None
    if last_own is not None and not user.is_superuser:
        available_at = check_available_at(user, last_own.scope_type, last_own.scope_id, now)
    arrival = queries.viewable_products(user).filter(created__gte=now - timedelta(days=7)).count()
    if user.is_superuser:
        last_check_at = config.last_check_at
    else:
        last_check_at = (visible_runs(user).exclude(finished_at=None).order_by("-finished_at")
                         .values_list("finished_at", flat=True).first())
    opened = listed(user, view=view)
    return {"measures": measures(user),
            "open": opened.filter(status=SuggestionStatus.OPEN).count(), "tabs": tabs,
            "top": list(opened[:3]),
            "last_check_at": last_check_at,
            "last_run": run_summary(visible_runs(user).order_by("-created_at").first(), user),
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
        seen = live(get_authorized_product_types(Permissions.Product_Type_View)).filter(id__in=flat).order_by("name", "id")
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
    """Q6: the suggestion settings (thresholds, checks turned off, flat structure) are for superusers only."""
    return _authenticated(user) and user.is_superuser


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
    """Keep one Organization, or the whole instance, flat on purpose: a suggestion setting, for superusers (Q6)."""
    if not can_read_settings(user):
        raise PermissionDenied(_("Only a superuser can change the hierarchy suggestion settings."))
    if organization_id is not None and not live(Product_Type.objects.filter(id=organization_id)).exists():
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


# --------------------------------------------------------------------------------------------------
# Deeper cleanup (P8 8.4): name checks, h9 pairs, labels and precision, shadow mode
# --------------------------------------------------------------------------------------------------

SHADOW_REFUSAL = gettext_lazy("Suggestions are labeled here, not applied, until shadow mode is turned off.")
PRECISION_SAMPLE_SIZE = 50  # Pro: the labels a gated check needs
PRECISION_GATES = {"h1": 90, "h2": 90, "h3": 90, "h4": 90, "h9": 95}  # Pro's GA gates (percent right)


def refuse_in_shadow_mode():
    if load_settings().shadow_mode:
        raise SuggestionError(str(SHADOW_REFUSAL), "shadow_mode")


def _require_superuser(user, message):
    if not (_authenticated(user) and user.is_superuser):
        raise PermissionDenied(message)


def _clean_name(name):
    name = (name or "").strip()
    if not name or len(name) > 255:
        raise SuggestionError(_("A name needs 1 to 255 characters."), "invalid", field="name")
    return name


def group_name_check(suggestion, view, group_id, name, edits=None):
    """
    Where a group of the fix would land under ``name`` (Pro's groups/{gid}/name/), read under the viewer's draft
    edits: ``group`` when another group of this review has that name (named: the viewer sees every group listed),
    ``taken`` when an asset they can see holds it, ``existing_hidden`` when one they cannot see does, else ``new``.
    A renamed group is always created by its plan, so a held name is never reused (Pro's ``existing``). None for a
    group the viewer does not see; SuggestionError for an existing group or a bad name.
    """
    groups = view.groups(suggestion, edits)
    group = next((g for g in groups if g["gid"] == group_id), None)
    if group is None:
        return None
    if group["existing_id"] is not None:
        raise SuggestionError(_("%(name)s exists already: a suggestion never renames an existing asset.")
                              % {"name": group["name"]}, "invalid")
    name = _clean_name(name)
    other = next((g for g in groups if g["gid"] != group_id and g["name"].lower() == name.lower()), None)
    if other is not None:
        return {"lands_in": "group", "group": {"gid": other["gid"], "name": other["name"]}}
    holder = Product.objects.filter(name=name).values_list("id", flat=True).first()
    if holder is None:
        return {"lands_in": "new"}
    return {"lands_in": "taken" if holder in view.seen([holder]) else "existing_hidden"}


def row_name_check(suggestion, view, row_id, name):
    """
    Whether ``name`` is free for one row (an asset) of the suggestion's own list (Pro's rows/{row}/name/): ``same``
    (its name now), ``taken`` (another asset holds it; never named) or ``free``. No row of this build's lists is
    renamed in a review, so ``in_review`` is never answered. None for a row the viewer does not see or a list of no
    assets; SuggestionError for a suggestion with groups or a bad name.
    """
    if suggestion.groups:
        raise SuggestionError(_("This suggestion has no list of its own: see its groups."), "no_rows")
    assets = row_assets(suggestion, view)
    current = assets.filter(id=row_id).values_list("name", flat=True).first() if assets is not None else None
    if current is None:
        return None
    name = _clean_name(name)
    if name == current:
        return {"status": "same"}
    return {"status": "taken" if Product.objects.filter(name=name).exclude(id=row_id).exists() else "free"}


def _folded(name):
    return "".join(ch for ch in name.lower() if ch.isalnum())


def _pair_entry(suggestion, view, key):
    """
    The stored pair ``key`` when the viewer sees it whole (whether open or marked) and both its assets are still in
    the suggestion's Organization, else None.
    """
    parsed = checks.parse_pair(key)
    if parsed is None or suggestion.kind != "possible_duplicates":
        return None
    open_pairs, marked = view.pairs(suggestion)
    entry = next((p for p in [*open_pairs, *marked] if (p["low"], p["high"]) == parsed), None)
    if entry is None or Product.objects.filter(id__in=parsed, prod_type_id=suggestion.organization_id).count() != 2:
        return None
    return entry


def pair_view(suggestion, view, key):
    """
    One h9 pair side by side (Pro's pairs/{pair}/), or None when it is not one of the suggestion's pairs or the
    viewer cannot see both assets. Its place (position, count, previous, next) is among the open pairs they see;
    every count is read now from their authorized engagements and findings.
    """
    entry = _pair_entry(suggestion, view, key)
    if entry is None:
        return None
    user, low, high = view.user, entry["low"], entry["high"]
    open_pairs, _marked = view.pairs(suggestion)
    order = [p["pair"] for p in suggestion.params.get("pairs") or [] if isinstance(p, dict)]
    keys = [p["pair"] for p in open_pairs]
    suppression = HierarchyPairSuppression.objects.select_related("created_by").filter(
        organization_id=suggestion.organization_id, low_id=low, high_id=high).first()
    if entry["pair"] in keys:
        index = keys.index(entry["pair"])
        position, before, after = index + 1, keys[:index], keys[index + 1:]
    else:
        here = order.index(entry["pair"])
        position = None
        before = [k for k in keys if order.index(k) < here]
        after = [k for k in keys if order.index(k) > here]
    sides = {row["id"]: row for row in view.viewable.filter(id__in=[low, high]).values(
        "id", "name", "created", "prod_type_id", "prod_type__name")}
    with impersonate(user):
        engagements = dict(live(get_authorized_engagements(Permissions.Engagement_View)).filter(
            product_id__in=[low, high]).order_by().values_list("product_id").annotate(n=Count("id")))
    findings = queries.direct_counts(user, [low, high])
    hashes = (live(get_authorized_findings(Permissions.Finding_View, user)).filter(
        active=True, test__engagement__product_id__in=[low, high]).exclude(hash_code__isnull=True)
        .exclude(hash_code="").order_by().values("hash_code").annotate(
            low=Count("id", filter=Q(test__engagement__product_id=low)),
            high=Count("id", filter=Q(test__engagement__product_id=high))))
    union = hashes.count()
    shared = hashes.filter(low__gt=0, high__gt=0).count()
    return {
        "pair": entry["pair"], "status": "not_copies" if suppression is not None else "open",
        "position": position, "count": len(keys),
        "previous": before[-1] if before else None, "next": after[0] if after else None,
        "sides": [{"id": pid, "name": sides[pid]["name"],
                   "organization": {"id": sides[pid]["prod_type_id"], "name": sides[pid]["prod_type__name"]},
                   "created": sides[pid]["created"], "engagements": engagements.get(pid, 0),
                   "active_findings": findings.get(pid, 0)} for pid in (low, high)],
        "shared": {"findings": shared, "jaccard_percent": round(shared * 100 / union, 1) if union else 0.0,
                   "same_name": _folded(sides[low]["name"]) == _folded(sides[high]["name"])},
        "fixes": [],
        "marked": {"by": suppression.created_by.username if suppression.created_by_id else None,
                   "at": suppression.created_at} if suppression is not None else None,
    }


def mark_not_copies(suggestion, user, key, view):
    """
    "These are not copies" (Pro's pairs/{pair}/not_copies/): the pair is not suggested again in the suggestion's
    Organization. On an open suggestion only (409 not_open); a pair already marked changes nothing. With no stored
    pair left open the suggestion is resolved. Only viewers who see every asset and finding of the Organization reach
    an h9 suggestion (``View.blind_in``), so nothing here depends on what the viewer cannot see. Returns the
    suggestion, or None for a pair the viewer cannot see whole.
    """
    entry = _pair_entry(suggestion, view, key)
    if entry is None:
        return None
    with transaction.atomic():
        suggestion = _locked(suggestion)
        if suggestion.status != SuggestionStatus.OPEN:
            raise _not_open(suggestion)
        HierarchyPairSuppression.objects.get_or_create(
            organization_id=suggestion.organization_id, low_id=entry["low"], high_id=entry["high"],
            defaults={"suggestion": suggestion, "created_by": user})
        marked = checks.suppressed_pairs(suggestion.organization_id)
        if all((p["low"], p["high"]) in marked for p in suggestion.params.get("pairs") or [] if isinstance(p, dict)):
            checks._discard_drafts(suggestion)
            _set_status(suggestion, SuggestionStatus.RESOLVED, user)
    return suggestion


def restore_pair(suggestion, user, key, view):
    """
    Take back "these are not copies" (Pro's pairs/{pair}/restore/): the pair is open again, and a suggestion resolved
    with no pair left open opens again (unless the checks opened another for that Organization since). On an open or
    resolved suggestion (409 not_open otherwise); a pair not marked changes nothing. Returns the suggestion, or None
    for a pair the viewer cannot see whole.
    """
    entry = _pair_entry(suggestion, view, key)
    if entry is None:
        return None
    with transaction.atomic():
        suggestion = _locked(suggestion)
        if suggestion.status not in {SuggestionStatus.OPEN, SuggestionStatus.RESOLVED}:
            raise _not_open(suggestion)
        removed, _rows = HierarchyPairSuppression.objects.filter(
            organization_id=suggestion.organization_id, low_id=entry["low"], high_id=entry["high"]).delete()
        if removed and suggestion.status == SuggestionStatus.RESOLVED and not HierarchySuggestion.objects.filter(
                check_key=suggestion.check_key, target_key=suggestion.target_key,
                status__in=ACTIVE_SUGGESTION_STATUSES).exists():
            _set_status(suggestion, SuggestionStatus.OPEN, user)
    return suggestion


def label_body(suggestion):
    """Pro's HierarchySuggestionLabelResponse ``label``: the suggestion's label and whether it counts, or None."""
    label = HierarchySuggestionLabel.objects.select_related("labeled_by").filter(suggestion=suggestion).first()
    if label is None:
        return None
    check = checks.BY_KEY.get(suggestion.check_key)
    reason = None
    if check is None or label.check_version != check.version:
        reason = "earlier_version"
    elif label.kind != suggestion.kind:
        reason = "kind_changed"
    return {"verdict": label.verdict, "note": label.note, "check_version": label.check_version, "kind": label.kind,
            "labeled_by": {"id": label.labeled_by_id, "username": label.labeled_by.username}
            if label.labeled_by_id else None,
            "labeled_at": label.labeled_at, "counts": reason is None, "not_counted_reason": reason}


def set_label(suggestion, user, *, verdict, note=""):
    """Superusers: label the suggestion right, wrong or unclear, replacing any earlier label (Pro's label/ POST)."""
    _require_superuser(user, _("Only a superuser can label hierarchy suggestions."))
    check = checks.BY_KEY.get(suggestion.check_key)
    HierarchySuggestionLabel.objects.update_or_create(suggestion=suggestion, defaults={
        "verdict": verdict, "note": (note or "")[:MAX_NOTE], "check_version": check.version if check else 0,
        "kind": suggestion.kind, "labeled_by": user, "labeled_at": timezone.now()})


def precision(user):
    """
    Superusers: per check, the labels that count (the check's current version and the suggestion's kind unchanged)
    by verdict, the share right, and Pro's GA gate (Pro's health/precision/). One grouped query. A check this build
    does not run is not registered and has no version.
    """
    _require_superuser(user, _("Only a superuser can see the labeling precision."))
    rows = (HierarchySuggestionLabel.objects.order_by()
            .annotate(changed=Case(When(kind=F("suggestion__kind"), then=Value(value=False)), default=Value(value=True),
                                   output_field=BooleanField()))
            .values_list("suggestion__check_key", "check_version", "changed", "verdict").annotate(n=Count("id")))
    tally = {check.key: {"right": 0, "wrong": 0, "unclear": 0, "not_counted": 0} for check in checks.CHECKS}
    for key, version, changed, verdict, count in rows:
        check = checks.BY_KEY.get(key)
        if check is None:
            continue
        tally[key]["not_counted" if changed or version != check.version else verdict] += count
    results = []
    for check in checks.CHECKS:
        counts = tally[check.key]
        labeled = counts["right"] + counts["wrong"] + counts["unclear"]
        gate = PRECISION_GATES.get(check.key)
        right_percent = round(counts["right"] * 100 / labeled, 1) if labeled else None
        if gate is None:
            state = "no_gate"
        elif labeled < PRECISION_SAMPLE_SIZE:
            state = "collecting"
        else:
            state = "meets" if right_percent >= gate else "below"
        results.append({"check": check.key, "version": check.version if check.available else None,
                        "registered": check.available, "gate_percent": gate, "gate_kinds": None,
                        "labeled": labeled, **counts, "right_percent": right_percent,
                        "needed": max(PRECISION_SAMPLE_SIZE - labeled, 0) if gate is not None else None,
                        "status": state})
    return {"sample_size": PRECISION_SAMPLE_SIZE, "checks": results}


def shadow_body(config=None):
    config = config or load_settings()
    return {"shadow_mode": config.shadow_mode, "shadow_mode_changed_at": config.shadow_mode_changed_at}


def set_shadow_mode(user, shadow_mode):
    """Superusers: shadow mode on or off; ``shadow_mode_changed_at`` moves only when the value changes."""
    _require_superuser(user, _("Only a superuser can see or change shadow mode."))
    with transaction.atomic():
        config = HierarchyHealthSettings.objects.select_for_update().get_or_create(pk=1)[0]
        if config.shadow_mode != shadow_mode:
            config.shadow_mode = shadow_mode
            config.shadow_mode_changed_at = timezone.now()
            config.save(update_fields=["shadow_mode", "shadow_mode_changed_at"])
    return config
