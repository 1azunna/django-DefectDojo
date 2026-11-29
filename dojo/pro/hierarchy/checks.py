"""
Advisor > Hierarchy: Pro's hierarchy suggestion checks (rules over the structure, no AI, no Sensei licence).

Pro's checks are h1 to h17 (``CHECKS``, Pro's keys and titles). This build runs the ones its data supports and lists
the others as unavailable with the reason (``Check.reason``):

* h2 Large Flat Organization (structural, actionable): an Organization with at least ``flat_org_min_assets`` assets
  of which at most ``flat_org_max_parented_percent`` percent have a parent or child; the fix groups the unlinked assets
  by the first part of their names under new (or existing, same-named) group parents.
* h3 Name Families (structural, actionable): assets whose names are one service plus an environment, region, branch
  or version (``payments-prod``, ``payments-staging``); the fix places each variant under its service (an asset with
  the service's name, else a new group parent).
* h5 Empty and Stale Containers (informational): Organizations with no assets; assets older than
  ``stale_min_age_days`` with no test imported or updated for ``stale_days``.
* h6 Priority Data (informational): assets without business criticality, user records or revenue.
* h9 Possible Duplicates (informational, P8 8.4): pairs of assets of one Organization whose active findings share at
  least ``duplicate_min_shared_hashes`` hash codes and ``duplicate_min_jaccard_percent`` of their hash codes together;
  a pair can be marked "not copies" (``HierarchyPairSuppression``). Nothing to apply: merging assets is not built.
* h10 CI Engagement Sprawl (informational): assets with at least ``sprawl_min_engagements`` CI/CD engagements.
* h17 Unmapped Records (informational, per connector): connector records discovered and not mapped yet.

A run (``run``) checks one Organization, one connector or the whole instance: each Organization and each connector in
its own transaction under the hierarchy statement timeout, so one that fails or times out is recorded in the run and
the others go on; the run stops starting new ones at its deadline (``CHECK_RUN_DEADLINE_S``) and checks at most
``MAX_RUN_ORGANIZATIONS`` Organizations and ``MAX_RUN_CONNECTORS`` connectors. Each check of one Organization runs a
fixed number of statements; the name checks read at most ``MAX_CHECK_ASSETS`` assets and skip a larger Organization
(its suggestions are left as they are). Findings are reconciled with the stored suggestions (``reconcile``): a problem
found again updates its suggestion, a new one opens one, and one no longer found is resolved. Nothing here changes an
asset: fixes are applied through change plans (``suggestions``).
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from itertools import combinations

from django.conf import settings
from django.db import connection, transaction
from django.db.models import Count, Exists, OuterRef, Q
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.models import Engagement, Finding, Product, Product_Type, Test
from dojo.pro.archived import live, live_q
from dojo.pro.hierarchy import queries
from dojo.pro.hierarchy.models import (
    ACTIVE_SUGGESTION_STATUSES,
    AssetLink,
    CheckRunStatus,
    CheckRunTrigger,
    Confidence,
    HierarchyCheckRun,
    HierarchyHealthSettings,
    HierarchyPairSuppression,
    HierarchySuggestion,
    PlanStatus,
    Relationship,
    ScopeType,
    SuggestionStatus,
)

logger = logging.getLogger(__name__)

# Bounds of one run (settings.PRO_HIERARCHY_CHECK_DEADLINE_S overrides the deadline).
CHECK_RUN_DEADLINE_S = 600
MAX_RUN_ORGANIZATIONS = 5000
MAX_RUN_CONNECTORS = 500
# Assets a name check (h2, h3) reads from one Organization; a larger one is skipped by those checks.
MAX_CHECK_ASSETS = 5000
# What one suggestion stores of its fix: groups, and members over all its groups (the largest groups first).
MAX_GROUPS = 200
MAX_GROUP_MEMBERS = 2000
# A run still queued or running this long after it was created is failed (its worker is gone).
RUN_STALL_MINUTES = 30
# The run deadline bounds each scope too (as plans.DEADLINE_STEP_MS bounds a dry run): every statement runs with a
# statement_timeout of at most the run time left, lowered in steps of this many milliseconds; with less than one step
# left the scope stops (code "deadline") and the run ends partial.
DEADLINE_STEP_MS = 250
# h9 Possible Duplicates: a hash code more assets of one Organization hold is not counted (a common finding does not
# make two assets copies); the (asset, hash code) rows read per Organization (else the check skips it); pairs stored.
MAX_DUPLICATE_HASH_ASSETS = 50
MAX_DUPLICATE_ROWS = 200_000
MAX_DUPLICATE_PAIRS = 500
# The work h9 may do in Python for one Organization: assets with hash codes, and candidate pairs counted (else the
# check skips it, too_many_assets / too_many_pairs, and leaves its suggestion as it is).
MAX_DUPLICATE_ASSETS = 5_000
MAX_DUPLICATE_CANDIDATES = 1_000_000
PAIR = re.compile(r"^(?P<low>[1-9]\d{0,9})-(?P<high>[1-9]\d{0,9})$")

SEPARATORS = re.compile(r"[-_. /:]+")
ENVIRONMENTS = frozenset({"prod", "production", "prd", "live", "staging", "stage", "stg", "preprod", "uat", "qa",
                          "test", "testing", "dev", "development", "sandbox", "demo", "int", "integration"})
BRANCHES = frozenset({"main", "master", "develop", "trunk"})
REGION = re.compile(r"^(?:us|eu|ap|sa|ca|me|af|il|mx)-(?:north|south|east|west|central|northeast|northwest|southeast|"
                    r"southwest)-\d$")
VERSION = re.compile(r"^v\d+(?:\.\d+)*$")
REGION_SUFFIX = re.compile(r"^(?P<base>.+?)[-_. ]+(?P<value>[a-z]{2}-[a-z]+-\d)$")
SUFFIX = re.compile(r"^(?P<base>.+?)[-_. ]+(?P<value>[a-z0-9.]+)$")


@dataclass(frozen=True)
class Check:
    key: str
    title: object
    scope_type: str = ScopeType.ORGANIZATION
    structural: bool = False
    version: int = 1
    precedence: int = 100
    reason: object = ""  # why the check is not available in this build ("" when it runs)

    @property
    def available(self):
        return not self.reason


UNKNOWN_RULES = gettext_lazy("Pro documents only this check's title; its rules are not published, so it is not built "
                             "here.")
CHECKS = (
    Check("h1", gettext_lazy("Connector Placement"), ScopeType.CONNECTOR_CONFIG, precedence=1,
          reason=gettext_lazy("Placing assets needs the connector's own placement options and a discovery that "
                              "records where each asset belongs. This build's connectors have neither, only a "
                              "holding organization.")),
    Check("h2", gettext_lazy("Large Flat Organization"), structural=True, precedence=3),
    Check("h3", gettext_lazy("Name Families"), structural=True, precedence=2),
    Check("h4", gettext_lazy("Link Health"),
          reason=gettext_lazy("This build refuses and removes parent links between organizations on every path, and "
                              "connectors record no skipped or conflicting links, so this check has nothing to "
                              "find.")),
    Check("h5", gettext_lazy("Empty and Stale Containers"), precedence=5),
    Check("h6", gettext_lazy("Priority Data"), precedence=6),
    Check("h7", gettext_lazy("Access Gaps"), reason=UNKNOWN_RULES),
    Check("h8", gettext_lazy("Readiness"), reason=UNKNOWN_RULES),
    Check("h9", gettext_lazy("Possible Duplicates"), precedence=9),
    Check("h10", gettext_lazy("CI Engagement Sprawl"), precedence=10),
    Check("h11", gettext_lazy("Grain at the Source"), ScopeType.CONNECTOR_CONFIG,
          reason=gettext_lazy("It needs the hosts connector records report; this build records no hosts.")),
    Check("h12", gettext_lazy("Split and Route"),
          reason=gettext_lazy("It needs host locations; this build records no hosts.")),
    Check("h13", gettext_lazy("Readable Names"),
          reason=gettext_lazy("Its fix renames assets (rename_asset), which this build's change plans do not "
                              "support.")),
    Check("h14", gettext_lazy("Imports Resolved Through History"),
          reason=gettext_lazy("It needs former asset names (import tolerance); this build keeps none.")),
    Check("h15", gettext_lazy("Source of Truth"), reason=UNKNOWN_RULES),
    Check("h16", gettext_lazy("Organize With Sensei"),
          reason=gettext_lazy("Organize with Sensei is an Advisor (AI) run that proposes group rules; it is not built "
                              "here.")),
    Check("h17", gettext_lazy("Unmapped Records"), ScopeType.CONNECTOR_CONFIG, precedence=17),
)
BY_KEY = {check.key: check for check in CHECKS}
STRUCTURAL = tuple(check.key for check in CHECKS if check.structural)
# Kind titles where Pro's vocabulary has its own (the list renders these over the check title).
KIND_TITLES = {"flat_organization": gettext_lazy("Large Flat Organization"),
               "name_families": gettext_lazy("Name Families"),
               "empty_organization": gettext_lazy("Organizations That Hold Nothing")}


def title_of(suggestion):
    title = KIND_TITLES.get(suggestion.kind) or getattr(BY_KEY.get(suggestion.check_key), "title", "")
    return str(title or suggestion.check_key)


def active_checks(config: HierarchyHealthSettings, organization_id=None):
    """The checks that run: available, not in disabled_checks, and structural ones only where not kept flat."""
    flat = config.flat_structure_instance or (
        organization_id is not None and not config._state.adding
        and config.flat_structure_organizations.filter(id=organization_id).exists())
    disabled = set(config.disabled_checks or ())
    return [check for check in CHECKS
            if check.available and check.key not in disabled and not (check.structural and flat)]


# --------------------------------------------------------------------------------------------------
# What a check finds
# --------------------------------------------------------------------------------------------------

@dataclass
class Found:
    check: str
    kind: str
    target_key: str
    title: str
    rationale: str
    scope_type: str = ScopeType.ORGANIZATION
    scope_id: int | None = None
    organization_id: int | None = None
    params: dict = field(default_factory=dict)
    facts: list = field(default_factory=list)
    groups: list = field(default_factory=list)
    assets_affected: int = 0
    confidence: str = Confidence.INFO
    informational: bool = True


class CheckSkippedError(Exception):

    """A check could not look at all of its scope within its bounds; its suggestions there are left as they are."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def render(kind, params):
    """
    The title and rationale of a suggestion from its params: the check's own, or the viewer's (``suggestions.View``
    recomputes the params from what the viewer can see, so the text never counts an asset they cannot see).
    """
    organization = (params.get("organization") or {}).get("name", "")
    values = {**params, "organization": organization}
    texts = {
        "name_families": (_("%(placeable)s assets in %(organization)s are variants of %(families)s services"),
                          _("Adds %(groups)s group parents and places each variant under its service. Access does "
                            "not change.")),
        "flat_organization": (_("%(count)s assets in %(organization)s have no structure: %(linked)s have a parent or "
                                "child"),
                              _("Adds %(groups)s group parents. Access does not change.") if params.get("placeable")
                              else _("No part of their names is shared widely enough to group them by. Nothing to "
                                     "apply here.")),
        "empty_organization": (_("%(organization)s holds no assets"),
                               _("Nothing to apply here. Delete it from its page if it is not needed, or keep it for "
                                 "the assets to come.")),
        "stale_assets": (_("%(count)s assets in %(organization)s have had no test for %(days)s days"),
                         _("Nothing to apply here. Archive or delete the ones that are gone, from their pages.")),
        "priority_data": (_("%(count)s of the %(total)s assets in %(organization)s lack priority data"),
                          _("Business criticality, user records and revenue feed priority. Nothing to apply here: "
                            "fill them on each asset, or in a change plan.")),
        "engagement_sprawl": (_("%(count)s assets in %(organization)s have %(min_engagements)s or more CI/CD "
                                "engagements"),
                              _("Each CI run that opens its own engagement splits the asset's history. Nothing to "
                                "apply here: reuse one engagement per pipeline.")),
        "possible_duplicates": (_("%(count)s pairs of assets in %(organization)s may be copies of each other"),
                                _("Each pair shares at least %(min_shared)s active findings, %(min_jaccard)s%% or more of "
                                  "their findings together. Nothing to apply here: merging assets is not built. Compare "
                                  "each pair, and mark the ones that are not copies.")),
        "unmapped_records": (_("%(count)s records from %(connector_name)s are not mapped"),
                             _("Nothing to apply here. Map them, or ignore the ones you do not need, on the "
                               "connector's page.")),
    }
    title, rationale = texts[kind]
    return {"title": title % values, "rationale": rationale % values}


def gid(name):
    """A group's id: stable for its name (case-insensitive), safe in a URL."""
    return hashlib.sha1(name.lower().encode()).hexdigest()[:12]  # noqa: S324 -- an id, not a secret


def organization_ref(organization_id, name):
    return {"id": organization_id, "name": name}


def split_variant(name):
    """``(service, dimension, value)`` when ``name`` is a service name plus an environment, region, branch or version."""
    lowered = name.strip().lower()
    match = REGION_SUFFIX.match(lowered)
    if match and REGION.match(match["value"]):
        dimension = "region"
    else:
        match = SUFFIX.match(lowered)
        if match is None:
            return None
        value = match["value"]
        if value in ENVIRONMENTS:
            dimension = "environment"
        elif value in BRANCHES:
            dimension = "branch"
        elif VERSION.match(value):
            dimension = "version"
        else:
            return None
    base = name.strip()[:len(match["base"])]
    if len(base) < 2:
        return None
    return base, dimension, match["value"]


def _names(organization_id, *, linked=False):
    """
    The Organization's assets as ``[(id, name)]`` (``[(id, name, has a parent or child)]`` with ``linked``), at most
    MAX_CHECK_ASSETS (else CheckSkippedError).
    """
    assets = live(Product.objects.filter(prod_type_id=organization_id)).order_by("id")
    columns = ("id", "name")
    if linked:
        assets = assets.annotate(linked=_linked())
        columns = ("id", "name", "linked")
    rows = list(assets.values_list(*columns)[:MAX_CHECK_ASSETS + 1])
    if len(rows) > MAX_CHECK_ASSETS:
        code = "too_many_assets"
        raise CheckSkippedError(code)
    return rows


def _linked(visible=None):
    """
    An asset with a parent or a child; with ``visible`` (a subquery of asset ids) only a parent or child among them,
    so a viewer's count never counts a link to an asset they cannot see.
    """
    links = AssetLink.objects.filter(relationship=Relationship.PARENT)
    children, parents = links.filter(source_id=OuterRef("pk")), links.filter(target_id=OuterRef("pk"))
    if visible is not None:
        children, parents = children.filter(target_id__in=visible), parents.filter(source_id__in=visible)
    return Exists(children) | Exists(parents)


def flat_counts(assets, visible=None):
    """``(assets, assets with a parent or child)`` of ``assets``, in one aggregate."""
    counts = assets.order_by().aggregate(total=Count("id"), linked=Count("id", filter=_linked(visible)))
    return counts["total"], counts["linked"]


def _with_parent(organization_id):
    return set(AssetLink.objects.filter(relationship=Relationship.PARENT, target__prod_type_id=organization_id)
               .values_list("target_id", flat=True)[:MAX_CHECK_ASSETS + 1])


def _taken(names):
    """The names among ``names`` an asset already has (asset names are unique across the instance)."""
    return set(Product.objects.filter(name__in=list(names)).values_list("name", flat=True)) if names else set()


def _cap_groups(groups):
    """The largest groups first, at most MAX_GROUPS groups and MAX_GROUP_MEMBERS members in all."""
    kept, members = [], 0
    for group in sorted(groups, key=lambda g: (-len(g["members"]), g["name"].lower())):
        if len(kept) >= MAX_GROUPS or members + len(group["members"]) > MAX_GROUP_MEMBERS:
            break
        kept.append(group)
        members += len(group["members"])
    return sorted(kept, key=lambda g: g["name"].lower()), len(groups) - len(kept)


# --------------------------------------------------------------------------------------------------
# The checks (one Organization each; a fixed number of statements)
# --------------------------------------------------------------------------------------------------

def check_name_families(organization, config, claimed):
    """h3: services with variants (environment, region, branch, version); each variant goes under its service."""
    rows = _names(organization.id)
    placed = _with_parent(organization.id)
    by_name = {name.lower(): pid for pid, name in rows}
    families: dict[str, dict] = {}
    for pid, name in rows:
        split = split_variant(name)
        if split is None:
            continue
        base, dimension, value = split
        family = families.setdefault(base.lower(), {"base": base, "variants": []})
        family["variants"].append((pid, dimension, value))
    candidates = []
    for key, family in sorted(families.items()):
        values = {value for _pid, _dimension, value in family["variants"]}
        if not config.dimension_min_values <= len(values) <= max(config.dimension_max_values, 1):
            continue
        members = [pid for pid, _dimension, _value in family["variants"] if pid not in placed]
        if not members:
            continue
        existing = by_name.get(key)
        dimensions = sorted({dimension for _pid, dimension, _value in family["variants"]})
        candidates.append({"name": family["base"] if existing is None else next(n for i, n in rows if i == existing),
                           "existing_id": existing, "members": members, "dimensions": dimensions,
                           "variants": {str(pid): value for pid, _dimension, value in family["variants"]}})
    taken = _taken({c["name"] for c in candidates if c["existing_id"] is None})
    groups = [{"gid": gid(c["name"]), **c} for c in candidates if c["existing_id"] is not None or c["name"] not in taken]
    if not groups:
        return []
    groups, left = _cap_groups(groups)
    members = sum(len(g["members"]) for g in groups)
    claimed |= {m for g in groups for m in g["members"]}
    kinds: dict[str, int] = {}
    for group in groups:
        for dimension in group["dimensions"]:
            kinds[dimension] = kinds.get(dimension, 0) + 1
    new = sum(1 for g in groups if g["existing_id"] is None)
    facts = [{"key": "family_kinds", "params": {"kinds": kinds}}]
    if taken:
        facts.append({"key": "names_taken", "params": {"count": len(taken)}})
    if left:
        facts.append({"key": "groups_left_out", "params": {"count": left}})
    params = {"organization": organization_ref(organization.id, organization.name), "families": len(groups),
              "groups": new, "placeable": members}
    return [Found(
        check="h3", kind="name_families", target_key=f"org:{organization.id}", organization_id=organization.id,
        scope_id=organization.id, informational=False,
        confidence=Confidence.HIGH if new == 0 else Confidence.MEDIUM,
        params=params, facts=facts, groups=groups, assets_affected=members, **render("name_families", params))]


def check_flat_organization(organization, config, claimed):
    """h2: a large Organization with almost no parent links; the fix groups unlinked assets by their names."""
    total, linked_count = flat_counts(live(Product.objects.filter(prod_type_id=organization.id)))
    if total < max(config.flat_org_min_assets, 1):
        return []
    if linked_count * 100 > config.flat_org_max_parented_percent * total:
        return []
    rows = _names(organization.id, linked=True)
    by_name = {name.lower(): pid for pid, name, _linked_asset in rows}
    prefixes: dict[str, dict] = {}
    for pid, name, linked in rows:
        if linked or pid in claimed:
            continue
        parts = [part for part in SEPARATORS.split(name.strip()) if part]
        if len(parts) < 2 or len(parts[0]) < 2:
            continue
        group = prefixes.setdefault(parts[0].lower(), {"name": parts[0], "members": []})
        group["members"].append(pid)
    candidates = []
    for key, group in sorted(prefixes.items()):
        existing = by_name.get(key)
        members = [pid for pid in group["members"] if pid != existing]
        if len(members) < max(config.dimension_min_values, 2):
            continue
        name = group["name"] if existing is None else next(n for i, n, _l in rows if i == existing)
        candidates.append({"name": name, "existing_id": existing, "members": members})
    taken = _taken({c["name"] for c in candidates if c["existing_id"] is None})
    groups = [{"gid": gid(c["name"]), **c} for c in candidates if c["existing_id"] is not None or c["name"] not in taken]
    groups, left = _cap_groups(groups)
    members = sum(len(g["members"]) for g in groups)
    coverage = round(members * 100 / total) if total else 0
    facts = [{"key": "flat_organization", "params": {"organization": organization_ref(organization.id,
                                                                                       organization.name),
                                                      "count": total, "linked": linked_count}},
             {"key": "grouping_dimension", "params": {"dimension": "name", "coverage_percent": coverage}}]
    if taken:
        facts.append({"key": "names_taken", "params": {"count": len(taken)}})
    if left:
        facts.append({"key": "groups_left_out", "params": {"count": left}})
    new = sum(1 for g in groups if g["existing_id"] is None)
    params = {"organization": organization_ref(organization.id, organization.name), "count": total,
              "linked": linked_count, "groups": new, "placeable": members}
    return [Found(
        check="h2", kind="flat_organization", target_key=f"org:{organization.id}", organization_id=organization.id,
        scope_id=organization.id, informational=not groups,
        confidence=Confidence.MEDIUM if groups else Confidence.INFO,
        params=params, facts=facts, groups=groups, assets_affected=members if groups else total,
        **render("flat_organization", params))]


def check_empty_and_stale(organization, config, claimed):
    """h5: an Organization that holds no assets; assets with no recent test activity."""
    assets = live(Product.objects.filter(prod_type_id=organization.id))
    ref = organization_ref(organization.id, organization.name)
    if not assets.exists():
        return [Found(
            check="h5", kind="empty_organization", target_key=f"org:{organization.id}:empty",
            organization_id=organization.id, scope_id=organization.id, params={"organization": ref},
            **render("empty_organization", {"organization": ref}))]
    count = stale_assets(organization.id, config).count()
    if not count:
        return []
    params = {"organization": ref, "count": count, "days": config.stale_days}
    return [Found(
        check="h5", kind="stale_assets", target_key=f"org:{organization.id}:stale", organization_id=organization.id,
        scope_id=organization.id, params=params, assets_affected=count, **render("stale_assets", params))]


def stale_assets(organization_id, config, now=None, assets=None):
    now = now or timezone.now()
    recent = live(Test.objects.all()).filter(engagement__product_id=OuterRef("pk"),
                                 updated__gte=now - timedelta(days=config.stale_days))
    assets = live(Product.objects.all() if assets is None else assets)
    return (assets.filter(prod_type_id=organization_id, created__lte=now - timedelta(days=config.stale_min_age_days))
            .exclude(Exists(recent)))


PRIORITY_MISSING = {
    "business_criticality": Q(business_criticality__isnull=True) | Q(business_criticality=""),
    "user_records": Q(user_records__isnull=True),
    "revenue": Q(revenue__isnull=True),
}


def priority_counts(assets):
    return assets.order_by().aggregate(total=Count("id"), missing=Count("id", filter=priority_missing()))


def priority_missing():
    """Assets without all of Pro's five priority fields (the two yes/no fields always hold a value here)."""
    missing = Q()
    for condition in PRIORITY_MISSING.values():
        missing |= condition
    return missing


def check_priority_data(organization, config, claimed):
    """h6: assets without business criticality, user records or revenue."""
    counts = priority_counts(live(Product.objects.filter(prod_type_id=organization.id)))
    if not counts["missing"]:
        return []
    params = {"organization": organization_ref(organization.id, organization.name), "count": counts["missing"],
              "total": counts["total"]}
    return [Found(
        check="h6", kind="priority_data", target_key=f"org:{organization.id}", organization_id=organization.id,
        scope_id=organization.id, assets_affected=counts["missing"], params=params, **render("priority_data", params))]


def sprawling_assets(organization_id, config, assets=None):
    assets = live(Product.objects.all() if assets is None else assets)
    return (assets.filter(prod_type_id=organization_id)
            .annotate(ci_engagements=Count("engagement", filter=Q(engagement__engagement_type="CI/CD")
                                            & live_q(Engagement, "engagement__")))
            .filter(ci_engagements__gte=max(config.sprawl_min_engagements, 1)))


def check_engagement_sprawl(organization, config, claimed):
    """h10: assets that collected at least sprawl_min_engagements CI/CD engagements."""
    count = sprawling_assets(organization.id, config).count()
    if not count:
        return []
    params = {"organization": organization_ref(organization.id, organization.name), "count": count,
              "min_engagements": config.sprawl_min_engagements}
    return [Found(
        check="h10", kind="engagement_sprawl", target_key=f"org:{organization.id}", organization_id=organization.id,
        scope_id=organization.id, assets_affected=count, params=params, **render("engagement_sprawl", params))]


def pair_key(low, high):
    return f"{low}-{high}"


def parse_pair(value):
    """``(low, high)`` from Pro's pair id ("12-40", the lower asset id first), or None."""
    match = PAIR.match(value or "")
    if match is None or int(match["low"]) >= int(match["high"]):
        return None
    return int(match["low"]), int(match["high"])


def suppressed_pairs(organization_id):
    """The pairs of the Organization marked not copies, as ``{(low, high)}`` (one query)."""
    return set(HierarchyPairSuppression.objects.filter(organization_id=organization_id)
               .values_list("low_id", "high_id"))


def duplicate_pairs(organization_id, config):
    """
    h9's pairs of one Organization: ``[{pair, low, high, shared, jaccard_percent}]``, the highest share first, at most
    MAX_DUPLICATE_PAIRS. Two statements: the (asset, hash code) rows of the live assets' active findings (at most
    MAX_DUPLICATE_ROWS) and the pairs marked not copies. At most MAX_DUPLICATE_ASSETS assets and
    MAX_DUPLICATE_CANDIDATES candidate pairs are held in memory; past any cap CheckSkippedError.
    """
    assets = live(Product.objects.filter(prod_type_id=organization_id)).order_by().values("id")
    findings = live(Finding.objects.filter(active=True, test__engagement__product_id__in=assets)).exclude(
        hash_code__isnull=True).exclude(hash_code="")
    rows = list(findings.order_by("test__engagement__product_id", "hash_code")
                .values_list("test__engagement__product_id", "hash_code").distinct()[:MAX_DUPLICATE_ROWS + 1])
    if len(rows) > MAX_DUPLICATE_ROWS:
        code = "too_many_findings"
        raise CheckSkippedError(code)
    held: dict[int, set] = defaultdict(set)
    holders: dict[str, list] = defaultdict(list)
    for asset_id, hash_code in rows:
        held[asset_id].add(hash_code)
        holders[hash_code].append(asset_id)
    del rows
    if len(held) > MAX_DUPLICATE_ASSETS:
        code = "too_many_assets"
        raise CheckSkippedError(code)
    shared: Counter = Counter()
    for asset_ids in holders.values():
        if 2 <= len(asset_ids) <= MAX_DUPLICATE_HASH_ASSETS:
            shared.update(combinations(sorted(asset_ids), 2))
            if len(shared) > MAX_DUPLICATE_CANDIDATES:
                code = "too_many_pairs"
                raise CheckSkippedError(code)
    del holders
    marked = suppressed_pairs(organization_id) if shared else set()
    pairs = []
    for (low, high), count in shared.items():
        if (low, high) in marked or count < max(config.duplicate_min_shared_hashes, 1):
            continue
        percent = count * 100 / (len(held[low]) + len(held[high]) - count)
        if percent < config.duplicate_min_jaccard_percent:
            continue
        pairs.append({"pair": pair_key(low, high), "low": low, "high": high, "shared": count,
                      "jaccard_percent": round(percent, 1)})
    pairs.sort(key=lambda p: (-p["jaccard_percent"], -p["shared"], p["low"], p["high"]))
    return pairs


def check_possible_duplicates(organization, config, claimed):
    """h9: pairs of assets whose findings are mostly the same (informational: merging assets is not built)."""
    pairs = duplicate_pairs(organization.id, config)
    if not pairs:
        return []
    kept = pairs[:MAX_DUPLICATE_PAIRS]
    assets = {p["low"] for p in kept} | {p["high"] for p in kept}
    params = {"organization": organization_ref(organization.id, organization.name), "count": len(kept),
              "assets": len(assets), "min_shared": config.duplicate_min_shared_hashes,
              "min_jaccard": config.duplicate_min_jaccard_percent, "pairs": kept}
    facts = [{"key": "duplicate_thresholds", "params": {"min_shared": config.duplicate_min_shared_hashes,
                                                        "min_jaccard": config.duplicate_min_jaccard_percent}}]
    if len(pairs) > len(kept):
        facts.append({"key": "pairs_left_out", "params": {"count": len(pairs) - len(kept)}})
    return [Found(
        check="h9", kind="possible_duplicates", target_key=f"org:{organization.id}:duplicates",
        organization_id=organization.id, scope_id=organization.id, assets_affected=len(assets), params=params,
        facts=facts, **render("possible_duplicates", params))]


ORGANIZATION_CHECKS = {"h3": check_name_families, "h2": check_flat_organization, "h5": check_empty_and_stale,
                       "h6": check_priority_data, "h9": check_possible_duplicates, "h10": check_engagement_sprawl}


def check_unmapped_records(connector, config):
    """h17: records a connector discovered that are not mapped to an asset yet."""
    from dojo.pro.connectors.constants import RecordState  # noqa: PLC0415 -- app registry

    count = connector.records.filter(state=RecordState.NEW).count()
    if not count:
        return []
    params = {"connector_name": connector.label, "count": count}
    return [Found(
        check="h17", kind="unmapped_records", target_key=f"connector:{connector.id}",
        scope_type=ScopeType.CONNECTOR_CONFIG, scope_id=connector.id, assets_affected=count, params=params,
        **render("unmapped_records", params))]


# --------------------------------------------------------------------------------------------------
# Reconciling findings with stored suggestions
# --------------------------------------------------------------------------------------------------

def _discard_drafts(suggestion):
    """The draft plans of a suggestion whose fix is gone or changed can no longer be applied."""
    from dojo.pro.hierarchy.models import ChangePlan  # noqa: PLC0415 -- kept beside its one use

    ChangePlan.objects.filter(suggestion=suggestion, status=PlanStatus.DRAFT).update(
        status=PlanStatus.DISCARDED, updated_at=timezone.now())


def reconcile(scope_type, scope_id, checks, found, result, now=None):
    """
    Store what ``checks`` found in one scope: update the active suggestion of each problem found again (a snoozed
    one, or one dismissed to be asked again, whose time has come is opened again), open one for each new problem
    (not for a problem whose last suggestion was undone: Pro does not offer it again), and resolve the active ones no
    longer found. An applying suggestion is left to its plan.
    """
    now = now or timezone.now()
    existing = {(s.check_key, s.target_key): s for s in HierarchySuggestion.objects.select_for_update().filter(
        scope_type=scope_type, scope_id=scope_id, check_key__in=list(checks), status__in=ACTIVE_SUGGESTION_STATUSES)}
    for item in found:
        suggestion = existing.pop((item.check, item.target_key), None)
        values = {"check_version": BY_KEY[item.check].version, "kind": item.kind, "informational": item.informational,
                  "params": item.params, "facts": item.facts, "assets_affected": item.assets_affected,
                  "confidence": item.confidence, "fallback_title": item.title[:255],
                  "fallback_rationale": item.rationale, "last_seen_at": now}
        if suggestion is None:
            previous = (HierarchySuggestion.objects.filter(check_key=item.check, target_key=item.target_key)
                        .order_by("-id").first())
            if previous is not None and previous.status == SuggestionStatus.UNDONE:
                continue
            HierarchySuggestion.objects.create(
                check_key=item.check, target_key=item.target_key, scope_type=item.scope_type, scope_id=item.scope_id,
                organization_id=item.organization_id, groups=item.groups, reappeared_from=previous,
                status_changed_at=now, **values)
            result["opened"] += 1
            continue
        if suggestion.status == SuggestionStatus.APPLYING:
            suggestion.last_seen_at = now
            suggestion.save(update_fields=["last_seen_at", "updated_at"])
            continue
        if suggestion.groups != item.groups:
            _discard_drafts(suggestion)
        for name, value in {**values, "groups": item.groups}.items():
            setattr(suggestion, name, value)
        due = suggestion.remind_at is not None and suggestion.remind_at <= now
        if due and suggestion.status in {SuggestionStatus.SNOOZED, SuggestionStatus.DISMISSED}:
            suggestion.status = SuggestionStatus.OPEN
            suggestion.remind_at = None
            suggestion.dismiss_reason, suggestion.dismiss_note = "", ""
            suggestion.status_changed_at = now
            result["reopened"] += 1
        suggestion.save()
        result["updated"] += 1
    for suggestion in existing.values():
        if suggestion.status == SuggestionStatus.APPLYING:
            continue
        _discard_drafts(suggestion)
        suggestion.status = SuggestionStatus.RESOLVED
        suggestion.status_changed_at = now
        suggestion.save(update_fields=["status", "status_changed_at", "updated_at"])
        result["resolved"] += 1


def check_organization(organization, config, result):
    """Every active check of one Organization (h3 before h2: a variant h3 places is not grouped again by h2)."""
    found, complete, claimed = [], set(), set()
    active = {check.key for check in active_checks(config, organization.id)}
    for key, check in ORGANIZATION_CHECKS.items():
        if key not in active:
            continue
        try:
            found += check(organization, config, claimed)
        except CheckSkippedError as skipped:
            result["skipped_checks"].append({"check": key, "scope_type": ScopeType.ORGANIZATION,
                                             "scope_id": organization.id, "code": skipped.code})
            continue
        complete.add(key)
    reconcile(ScopeType.ORGANIZATION, organization.id, complete, found, result)


def check_connector(connector, config, result):
    if "h17" not in {check.key for check in active_checks(config)}:
        return
    reconcile(ScopeType.CONNECTOR_CONFIG, connector.id, {"h17"}, check_unmapped_records(connector, config), result)


# --------------------------------------------------------------------------------------------------
# Runs (the Celery task's body)
# --------------------------------------------------------------------------------------------------

def _now():
    return time.monotonic()


def empty_result():
    return {"organizations_checked": 0, "organizations_skipped": 0, "connectors_checked": 0, "connectors_skipped": 0,
            "opened": 0, "updated": 0, "reopened": 0, "resolved": 0, "skipped_checks": [], "errors": []}


class _Deadline:

    """
    The guard of every statement of one scope: refused once less than DEADLINE_STEP_MS of the run is left
    (queries.ReadTimeoutError), else run with a statement_timeout of at most the time left (never below one step), so
    no scope outlives the run's deadline.
    """

    def __init__(self, deadline):
        self.deadline = deadline
        self.timeout_ms = int(getattr(settings, "PRO_HIERARCHY_STATEMENT_TIMEOUT_MS", queries.STATEMENT_TIMEOUT_MS))
        self.passed = False

    def __call__(self, execute, sql, params, many, context):
        left_ms = int((self.deadline - _now()) * 1000)
        if left_ms < DEADLINE_STEP_MS:
            self.passed = True
            raise queries.ReadTimeoutError
        step = left_ms // DEADLINE_STEP_MS * DEADLINE_STEP_MS
        if step < self.timeout_ms:
            context["cursor"].cursor.execute(f"SET LOCAL statement_timeout = {step:d}")
            self.timeout_ms = step
        return execute(sql, params, many, context)


def _isolated(result, scope_type, scope_id, step, deadline):
    """
    One Organization or connector in its own transaction under the statement timeout and the run's deadline: a
    failure, a timeout or the deadline is recorded (and its writes rolled back), and the run goes on.
    """
    guard = _Deadline(deadline)
    scratch = {"opened": 0, "updated": 0, "reopened": 0, "resolved": 0, "skipped_checks": []}
    try:
        with queries.statement_timeout(), connection.execute_wrapper(guard):
            step(scratch)
    except queries.ReadTimeoutError:
        code = "deadline" if guard.passed else "timeout"
        result["errors"].append({"scope_type": scope_type, "scope_id": scope_id, "code": code})
        return False
    except Exception:
        logger.exception("Hierarchy checks: %s %s failed", scope_type, scope_id)
        result["errors"].append({"scope_type": scope_type, "scope_id": scope_id, "code": "error"})
        return False
    for key in ("opened", "updated", "reopened", "resolved"):  # counted only for a scope that committed
        result[key] += scratch[key]
    result["skipped_checks"] += scratch["skipped_checks"]
    return True


def _claim(run_id):
    with transaction.atomic():
        run = HierarchyCheckRun.objects.select_for_update().filter(id=run_id).first()
        if run is None or run.status != CheckRunStatus.QUEUED:
            return None
        run.status = CheckRunStatus.RUNNING
        run.started_at = timezone.now()
        run.save(update_fields=["status", "started_at"])
        return run


def run(run_id):
    """
    Run the checks of a queued run over its scope; returns the run. A run that is not queued (taken by another
    worker, or failed by the stall sweep) is left as it is.
    """
    from dojo.pro.connectors.models import UpstreamConnector  # noqa: PLC0415 -- app registry

    run = _claim(run_id)
    if run is None:
        return HierarchyCheckRun.objects.filter(id=run_id).first()
    result = empty_result()
    status = CheckRunStatus.COMPLETED
    deadline = _now() + float(getattr(settings, "PRO_HIERARCHY_CHECK_DEADLINE_S", CHECK_RUN_DEADLINE_S))
    try:
        config = HierarchyHealthSettings.load()
        if run.scope_type in {ScopeType.INSTANCE, ScopeType.ORGANIZATION}:
            organizations = live(Product_Type.objects.order_by("id"))
            if run.scope_type == ScopeType.ORGANIZATION:
                organizations = organizations.filter(id=run.scope_id)
            organizations = list(organizations.only("id", "name")[:MAX_RUN_ORGANIZATIONS + 1])
            if len(organizations) > MAX_RUN_ORGANIZATIONS:
                result["organizations_truncated"] = True
            for organization in organizations[:MAX_RUN_ORGANIZATIONS]:
                if _now() >= deadline:
                    result["organizations_skipped"] += 1
                    continue
                if _isolated(result, ScopeType.ORGANIZATION, organization.id,
                             lambda scratch, organization=organization: check_organization(organization, config, scratch),
                             deadline):
                    result["organizations_checked"] += 1
        if run.scope_type in {ScopeType.INSTANCE, ScopeType.CONNECTOR_CONFIG}:
            connectors = UpstreamConnector.objects.select_related("tool_configuration").order_by("id")
            if run.scope_type == ScopeType.CONNECTOR_CONFIG:
                connectors = connectors.filter(id=run.scope_id)
            connectors = list(connectors[:MAX_RUN_CONNECTORS + 1])
            if len(connectors) > MAX_RUN_CONNECTORS:
                result["connectors_truncated"] = True
            for connector in connectors[:MAX_RUN_CONNECTORS]:
                if _now() >= deadline:
                    result["connectors_skipped"] += 1
                    continue
                if _isolated(result, ScopeType.CONNECTOR_CONFIG, connector.id,
                             lambda scratch, connector=connector: check_connector(connector, config, scratch), deadline):
                    result["connectors_checked"] += 1
        if (result["errors"] or result["skipped_checks"] or result["organizations_skipped"]
                or result["connectors_skipped"] or result.get("organizations_truncated")
                or result.get("connectors_truncated")):
            status = CheckRunStatus.PARTIAL
    except Exception:
        logger.exception("Hierarchy check run %s failed", run_id)
        result["errors"].append({"scope_type": run.scope_type, "scope_id": run.scope_id, "code": "error"})
        status = CheckRunStatus.FAILED
    finished = timezone.now()
    HierarchyCheckRun.objects.filter(id=run.id).update(status=status, result=result, finished_at=finished)
    stamps = {"last_check_at": finished}
    if run.scope_type == ScopeType.INSTANCE:
        stamps["last_sweep_at" if run.trigger == CheckRunTrigger.NIGHTLY else "last_incremental_sweep_at"] = finished
    config = HierarchyHealthSettings.objects.get_or_create(pk=1)[0]
    HierarchyHealthSettings.objects.filter(pk=config.pk).update(**stamps)
    run.refresh_from_db()
    return run


def fail_stalled_runs(now=None):
    """Fail the runs queued or running for longer than RUN_STALL_MINUTES (their worker is gone). Returns how many."""
    cutoff = (now or timezone.now()) - timedelta(minutes=RUN_STALL_MINUTES)
    return HierarchyCheckRun.objects.filter(
        status__in=[CheckRunStatus.QUEUED, CheckRunStatus.RUNNING], created_at__lt=cutoff).update(
        status=CheckRunStatus.FAILED, finished_at=now or timezone.now(),
        result={**empty_result(), "errors": [{"code": "stalled"}]})
