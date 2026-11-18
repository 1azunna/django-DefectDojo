"""
Authorized reads of the Remediation Center. Every queryset starts from ``authorized_actions(user)``
(actions on assets the user can view), so counts, campaigns and charts never cross the user's scope.
All aggregations are single grouped queries; nothing here writes.
"""
from __future__ import annotations

import datetime
from collections import defaultdict

from django.db.models import Case, CharField, Count, Exists, F, Max, Min, OuterRef, Q, Sum, Value, When
from django.db.models.functions import Coalesce, TruncWeek
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Finding, Product
from dojo.pro.archived import live, live_q
from dojo.pro.prioritization.constants import BAND_ORDER
from dojo.pro.remediation.constants import (
    SANKEY_TARGETS,
    SANKEY_TOP_N,
    SEVERITY_ORDER,
    ActionStatus,
    ActionType,
    Scope,
    ScopeType,
    SlaState,
    SourceCategory,
    View,
)
from dojo.pro.remediation.models import (
    RemediationAction,
    RemediationActionFinding,
    RemediationCampaign,
    RemediationSettings,
)
from dojo.product.queries import get_authorized_products

THROUGHPUT_WEEKS = 12
PARETO_SIZE = 20
TOP_CAMPAIGNS = 8


# --------------------------------------------------------------------------------------------------
# Scope
# --------------------------------------------------------------------------------------------------

def live_actions(queryset):
    """
    The actions Pro shows and works on (P3 3.7): on a live asset, and not made only of archived findings. An action
    whose findings are all archived is hidden and left as it was; it is back once one of them is restored.
    """
    members = RemediationActionFinding.objects.filter(action=OuterRef("pk"))
    archived_only = Exists(members.exclude(live_q(Finding, "finding__"))) & ~Exists(members.filter(live_q(Finding, "finding__")))
    return queryset.filter(live_q(Product, "product__")).exclude(archived_only)


def authorized_actions(user):
    return live_actions(
        RemediationAction.objects.filter(product__in=live(get_authorized_products(Permissions.Product_View, user))))


def team_product_q(user) -> Q:
    """Assets a group the user belongs to is a member of (directly or through the asset's organization)."""
    from dojo.authorization.models import Dojo_Group_Member, Product_Group, Product_Type_Group  # noqa: PLC0415

    groups = Dojo_Group_Member.objects.filter(user_id=user.id).values("group_id")
    return (Q(product_id__in=Product_Group.objects.filter(group_id__in=groups).values("product_id"))
            | Q(product__prod_type_id__in=Product_Type_Group.objects.filter(group_id__in=groups).values("product_type_id")))


def user_has_teams(user) -> bool:
    from dojo.authorization.models import Dojo_Group_Member  # noqa: PLC0415

    return Dojo_Group_Member.objects.filter(user_id=user.id).exists()


def apply_scope(qs, user, scope):
    if scope == Scope.ASSIGNED_TO_ME:
        return qs.filter(assignee_id=user.id)
    if scope == Scope.MY_TEAMS:
        return qs.filter(team_product_q(user))
    return qs


def parse_scope(params) -> str:
    scope = params.get("scope") or ""
    if params.get("assigned_to_me") in {"true", "1"}:
        scope = Scope.ASSIGNED_TO_ME
    elif params.get("my_teams") in {"true", "1"}:
        scope = Scope.MY_TEAMS
    return scope if scope in Scope.values else Scope.ALL


def apply_view(qs, view):
    if view == View.OPEN:
        return qs.filter(suppressed=False).exclude(status=ActionStatus.COMPLETE)
    if view == View.COMPLETE:
        return qs.filter(status=ActionStatus.COMPLETE)
    if view == View.SUPPRESSED:
        return qs.filter(suppressed=True)
    return qs


def parse_view(params) -> str:
    view = params.get("view") or View.OPEN
    return view if view in View.values else View.OPEN


# --------------------------------------------------------------------------------------------------
# SLA state
# --------------------------------------------------------------------------------------------------

def today():
    return timezone.localdate()


def sla_q(state, day=None, config=None) -> Q:
    """The Q for one SLA state: overdue < today <= at risk <= today+at_risk_days < due soon <= today+due_soon_days."""
    day = day or today()
    config = config or RemediationSettings.load()
    at_risk_end = day + datetime.timedelta(days=config.at_risk_days)
    due_soon_end = day + datetime.timedelta(days=max(config.due_soon_days, config.at_risk_days))
    return {
        SlaState.OVERDUE: Q(due_date__lt=day),
        SlaState.AT_RISK: Q(due_date__gte=day, due_date__lte=at_risk_end),
        SlaState.DUE_SOON: Q(due_date__gt=at_risk_end, due_date__lte=due_soon_end),
        SlaState.ON_TRACK: Q(due_date__gt=due_soon_end),
        SlaState.NO_DUE_DATE: Q(due_date__isnull=True),
    }[state]


def sla_state_expression(day=None, config=None):
    config = config or RemediationSettings.load()
    return Case(*(When(sla_q(state, day, config), then=Value(state.value)) for state in SlaState),
                default=Value(SlaState.NO_DUE_DATE.value), output_field=CharField())


def sla_state_of(due_date, day=None, config=None) -> str:
    """Python twin of ``sla_q`` for one date (rows already loaded)."""
    if due_date is None:
        return SlaState.NO_DUE_DATE
    day = day or today()
    config = config or RemediationSettings.load()
    days = (due_date - day).days
    if days < 0:
        return SlaState.OVERDUE
    if days <= config.at_risk_days:
        return SlaState.AT_RISK
    if days <= max(config.due_soon_days, config.at_risk_days):
        return SlaState.DUE_SOON
    return SlaState.ON_TRACK


# --------------------------------------------------------------------------------------------------
# Filters (Pro's list parameters; unknown or invalid values are ignored)
# --------------------------------------------------------------------------------------------------

def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _date(value):
    try:
        return datetime.date.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None


def apply_filters(qs, params, *, day=None, config=None):
    """Apply the list filters. Returns (queryset, {param: value} of the filters that applied)."""
    applied = {}
    sources = [s for s in (params.get("source_category") or "").split(",") if s in SourceCategory.values]
    if sources:
        qs = qs.filter(source_category__in=sources)
        applied["source_category"] = ",".join(sources)
    for name, choices in (("action_type", ActionType.values), ("status", ActionStatus.values),
                          ("scope_type", ScopeType.values), ("max_severity", SEVERITY_ORDER),
                          ("max_risk", [b.value for b in BAND_ORDER])):
        value = params.get(name)
        if value in choices:
            qs = qs.filter(**{name: value})
            applied[name] = value
    state = params.get("sla_state")
    if state in SlaState.values:
        qs = qs.filter(sla_q(state, day, config))
        applied["sla_state"] = state
    for name, field in (("product", "product_id"), ("campaign", "campaign_id"), ("assignee", "assignee_id")):
        value = _int(params.get(name))
        if value:
            qs = qs.filter(**{field: value})
            applied[name] = value
    if params.get("unassigned") in {"true", "1"}:
        qs = qs.filter(assignee__isnull=True)
        applied["unassigned"] = "true"
    if params.get("known_exploited") in {"true", "1"}:
        qs = qs.filter(kev_count__gt=0)
        applied["known_exploited"] = "true"
    search = (params.get("search") or "").strip()
    if search:
        qs = qs.filter(Q(title__icontains=search) | Q(scope_label__icontains=search) | Q(scope_detail__icontains=search)
                       | Q(component_name__icontains=search) | Q(product__name__icontains=search))
        applied["search"] = search
    after = _date(params.get("due_date_after"))
    if after:
        qs = qs.filter(due_date__gte=after)
        applied["due_date_after"] = after.isoformat()
    return qs, applied


ORDERING = {
    "due": [F("due_date").asc(nulls_last=True), "severity_rank", "id"],
    "-due": [F("due_date").desc(nulls_last=True), "severity_rank", "id"],
    "risk": [F("max_priority").asc(nulls_first=True), "id"],
    "-risk": [F("max_priority").desc(nulls_last=True), "id"],
    "source": ["source_category", "id"], "-source": ["-source_category", "id"],
    "title": ["title", "id"], "-title": ["-title", "id"],
    "asset": ["product__name", "id"], "-asset": ["-product__name", "id"],
    "findings": ["open_findings", "id"], "-findings": ["-open_findings", "id"],
    "severity": ["severity_rank", "id"], "-severity": ["-severity_rank", "id"],
    "status": ["status", "id"], "-status": ["-status", "id"],
    "type": ["action_type", "id"], "-type": ["-action_type", "id"],
}


def order_actions(qs, order):
    order = order if order in ORDERING else "due"
    return qs.order_by(*ORDERING[order]), order


def action_queryset(user, params, *, day=None, config=None):
    """The Action Queue's rows: authorized, scoped, viewed, filtered (not ordered)."""
    qs = apply_scope(authorized_actions(user), user, parse_scope(params))
    qs = apply_view(qs, parse_view(params))
    return apply_filters(qs, params, day=day, config=config)


def with_row_data(qs):
    return qs.select_related("product", "product__prod_type", "assignee", "campaign")


def campaign_sizes(user, campaign_ids) -> dict[int, int]:
    """Number of authorized actions per campaign (the queue hides the campaign of a single-location change)."""
    ids = [i for i in set(campaign_ids) if i]
    if not ids:
        return {}
    return dict(authorized_actions(user).filter(campaign_id__in=ids).order_by().values("campaign_id")
                .annotate(n=Count("id")).values_list("campaign_id", "n"))


# --------------------------------------------------------------------------------------------------
# Summary (Overview + KPI headers): Pro's /summary contract
# --------------------------------------------------------------------------------------------------

def kpis(open_qs, user, *, day=None, config=None) -> dict:
    day = day or today()
    config = config or RemediationSettings.load()
    multi = (authorized_actions(user).exclude(campaign=None).order_by().values("campaign")
             .annotate(n=Count("id")).filter(n__gte=2).values("campaign"))
    agg = open_qs.order_by().aggregate(
        open_actions=Count("id"),
        open_findings=Coalesce(Sum("open_findings"), 0),
        overdue=Count("id", filter=sla_q(SlaState.OVERDUE, day, config)),
        at_risk=Count("id", filter=sla_q(SlaState.AT_RISK, day, config)),
        due_soon_only=Count("id", filter=sla_q(SlaState.DUE_SOON, day, config)),
        unassigned=Count("id", filter=Q(assignee__isnull=True)),
        blocked=Count("id", filter=Q(status=ActionStatus.BLOCKED)),
        known_exploited=Count("id", filter=Q(kev_count__gt=0)),
        next_due=Min("due_date"),
        sources=Count("source_category", distinct=True),
        assets=Count("product", distinct=True),
        in_campaigns=Count("id", filter=Q(campaign_id__in=multi)),
    )
    due_soon_only = agg.pop("due_soon_only")
    agg["due_soon"] = agg["at_risk"] + due_soon_only  # cumulative: due within the due-soon window
    agg["compression"] = round(agg["open_findings"] / agg["open_actions"], 1) if agg["open_actions"] else None
    agg["at_risk_days"] = config.at_risk_days
    agg["due_soon_days"] = config.due_soon_days
    return agg


def funnel(open_qs, *, day=None, config=None) -> list[dict]:
    rows = {r["state"]: r for r in open_qs.order_by().annotate(state=sla_state_expression(day, config))
            .values("state").annotate(actions=Count("id"), findings=Coalesce(Sum("open_findings"), 0))}
    return [{"state": s.value, "label": str(s.label), "actions": rows.get(s.value, {}).get("actions", 0),
             "findings": rows.get(s.value, {}).get("findings", 0)} for s in SlaState]


def _target_expression(target, *, day, config, risk_available):
    if target == "sla_state":
        return sla_state_expression(day, config)
    if target == "risk":
        return F("max_risk") if risk_available else F("max_severity")
    if target == "status":
        return F("status")
    if target == "asset":
        return F("product__name")
    if target == "organization":
        return F("product__prod_type__name")
    return Value("")


def _target_label(target, value, risk_available):
    if target == "sla_state":
        return str(SlaState(value).label) if value in SlaState.values else str(value)
    if target == "status":
        return str(ActionStatus(value).label) if value in ActionStatus.values else str(value)
    if target == "team":
        return _("No team")
    if target == "risk" and not value:
        return _("Not scored") if risk_available else _("No severity")
    return str(value or _("Unknown"))


def _target_order(target, risk_available):
    if target == "sla_state":
        return [str(s.label) for s in SlaState]
    if target == "status":
        return [str(s.label) for s in ActionStatus]
    if target == "risk":
        return ([str(b) for b in reversed(BAND_ORDER)] + [_("Not scored")]) if risk_available else [*SEVERITY_ORDER, _("No severity")]
    return None


def sankey(open_qs, target, *, day=None, config=None, risk_available=True) -> dict:
    """Open findings by source -> action type -> target (link width = findings)."""
    target = target if target in SANKEY_TARGETS else "sla_state"
    rows = list(open_qs.order_by().annotate(tgt=_target_expression(target, day=day, config=config, risk_available=risk_available))
                .values("source_category", "action_type", "tgt")
                .annotate(findings=Coalesce(Sum("open_findings"), 0), actions=Count("id")))
    labels = {}
    for row in rows:
        row["tgt_label"] = labels.setdefault(row["tgt"], _target_label(target, row["tgt"], risk_available))
    if target in {"asset", "organization"}:
        totals = defaultdict(int)
        for row in rows:
            totals[row["tgt_label"]] += row["findings"]
        keep = {label for label, _n in sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:SANKEY_TOP_N]}
        for row in rows:
            if row["tgt_label"] not in keep:
                row["tgt_label"] = _("Other")
    nodes = {}
    links = defaultdict(lambda: {"value": 0, "actions": 0})

    def node(name, label, stage, key=None):
        entry = nodes.setdefault(name, {"name": name, "label": label, "stage": stage, "findings": 0, "actions": 0})
        if key is not None:
            entry["key"] = key
        return entry

    sources = dict(SourceCategory.choices)
    types = dict(ActionType.choices)
    for row in rows:
        src = node(f"src::{row['source_category']}", str(sources.get(row["source_category"], row["source_category"])), 0)
        typ = node(f"type::{row['action_type']}", str(types.get(row["action_type"], row["action_type"])), 1)
        tgt = node(f"tgt::{row['tgt_label']}", row["tgt_label"], 2,
                   key=row["tgt"] if target in {"sla_state", "status", "risk"} else None)
        for entry in (src, typ, tgt):
            entry["findings"] += row["findings"]
            entry["actions"] += row["actions"]
        for a, b in ((src, typ), (typ, tgt)):
            link = links[a["name"], b["name"]]
            link["value"] += row["findings"]
            link["actions"] += row["actions"]
    order = _target_order(target, risk_available)

    def sort_key(entry):
        if entry["stage"] == 2 and order:
            return (entry["stage"], order.index(entry["label"]) if entry["label"] in order else len(order), entry["label"])
        return (entry["stage"], entry["label"] == _("Other"), -entry["findings"], entry["label"])

    return {
        "target": target,
        "nodes": sorted(nodes.values(), key=sort_key),
        "links": [{"source": a, "target": b, **v} for (a, b), v in links.items()],
    }


def pareto(open_qs, total_findings) -> dict:
    items, running = [], 0
    for row in (open_qs.order_by("-open_findings", F("due_date").asc(nulls_last=True), "id")
                .values("id", "title", "scope_label", "open_findings")[:PARETO_SIZE]):
        running += row["open_findings"]
        items.append({"id": row["id"], "title": row["title"], "location": row["scope_label"],
                      "findings": row["open_findings"],
                      "cumulative_percent": round(100 * running / total_findings, 1) if total_findings else 0})
    return {"total_findings": total_findings, "items": items}


def throughput(scoped_qs, *, day=None, weeks=THROUGHPUT_WEEKS) -> list[dict]:
    """Actions opened and completed per week (Mondays), and the findings the completed ones closed."""
    day = day or today()
    monday = day - datetime.timedelta(days=day.weekday())
    first = monday - datetime.timedelta(weeks=weeks - 1)
    tz = timezone.get_current_timezone()
    start = timezone.make_aware(datetime.datetime.combine(first, datetime.time.min), tz)
    created = {r["week"].date() if hasattr(r["week"], "date") else r["week"]: r["n"] for r in
               scoped_qs.filter(created_at__gte=start).order_by().annotate(week=TruncWeek("created_at", tzinfo=tz))
               .values("week").annotate(n=Count("id"))}
    completed = {r["week"].date() if hasattr(r["week"], "date") else r["week"]: r for r in
                 scoped_qs.filter(status=ActionStatus.COMPLETE, completed_at__gte=start).order_by()
                 .annotate(week=TruncWeek("completed_at", tzinfo=tz)).values("week")
                 .annotate(n=Count("id"), findings=Coalesce(Sum("total_findings"), 0))}
    out = []
    for i in range(weeks):
        week = first + datetime.timedelta(weeks=i)
        done = completed.get(week, {})
        out.append({"week": week.isoformat(), "created": created.get(week, 0), "completed": done.get("n", 0),
                    "findings_closed": done.get("findings", 0)})
    return out


def top_campaigns(open_qs, limit=TOP_CAMPAIGNS) -> list[dict]:
    rows = (open_qs.exclude(campaign=None).order_by().values("campaign_id", "campaign__title")
            .annotate(actions=Count("id"), assets=Count("product", distinct=True),
                      findings=Coalesce(Sum("open_findings"), 0), due_date=Min("due_date"))
            .filter(actions__gte=2).order_by("-findings", F("due_date").asc(nulls_last=True), "campaign_id")[:limit])
    return [{"id": r["campaign_id"], "title": r["campaign__title"], "actions": r["actions"], "assets": r["assets"],
             "findings": r["findings"], "due_date": r["due_date"]} for r in rows]


def summary(user, params, *, sections=None, day=None, config=None, risk_available=True) -> dict:
    """Pro's summary payload for the scoped + filtered actions (the view is always Open)."""
    day = day or today()
    config = config or RemediationSettings.load()
    scoped = apply_scope(authorized_actions(user), user, parse_scope(params))
    scoped, _applied = apply_filters(scoped, params, day=day, config=config)
    open_qs = apply_view(scoped, View.OPEN)
    sections = set(sections or ("kpis", "funnel", "sankey", "pareto", "throughput", "campaigns", "teams"))
    data = {}
    figures = kpis(open_qs, user, day=day, config=config)
    data["has_actions"] = scoped.exists() if not figures["open_actions"] else True
    if "kpis" in sections:
        data["kpis"] = figures
    if "funnel" in sections:
        data["funnel"] = funnel(open_qs, day=day, config=config)
    if "sankey" in sections:
        data["sankey"] = sankey(open_qs, params.get("sankey_target") or "sla_state", day=day, config=config,
                                risk_available=risk_available)
    if "pareto" in sections:
        data["pareto"] = pareto(open_qs, figures["open_findings"])
    if "throughput" in sections:
        data["throughput"] = throughput(scoped, day=day)
    if "campaigns" in sections:
        data["campaigns"] = top_campaigns(open_qs)
    if "teams" in sections:
        data["teams"] = ([{"id": None, "name": _("No team"), "actions": figures["open_actions"],
                           "findings": figures["open_findings"], "overdue": figures["overdue"],
                           "unassigned": figures["unassigned"]}] if figures["open_actions"] else [])
    return data


# --------------------------------------------------------------------------------------------------
# Campaigns (counts aggregated over the user's authorized actions only)
# --------------------------------------------------------------------------------------------------

RISK_RANK = Case(*(When(actions__max_risk=band, then=Value(rank)) for rank, band in enumerate(BAND_ORDER, start=1)),
                 default=Value(0))


def campaigns(user, params, *, day=None):
    """Campaign rows. Default: active campaigns with two or more actions (Pro's list default)."""
    day = day or today()
    mine = Q(actions__in=authorized_actions(user).values("id"))
    is_open = mine & Q(actions__suppressed=False) & ~Q(actions__status=ActionStatus.COMPLETE)
    qs = RemediationCampaign.objects.annotate(
        action_count=Count("actions", filter=mine),
        open_action_count=Count("actions", filter=is_open),
        completed_action_count=Count("actions", filter=mine & Q(actions__status=ActionStatus.COMPLETE)),
        asset_count=Count("actions__product", filter=mine, distinct=True),
        open_findings=Coalesce(Sum("actions__open_findings", filter=is_open), 0),
        overdue_count=Count("actions", filter=is_open & Q(actions__due_date__lt=day)),
        due_date=Min("actions__due_date", filter=is_open),
        max_risk_rank=Max(RISK_RANK, filter=is_open),
        max_risk_score=Max("actions__max_risk_score", filter=is_open),
        max_priority=Max("actions__max_priority", filter=is_open),
    ).filter(action_count__gt=0)
    include_all = params.get("include_all") in {"true", "1", "on"}
    if not include_all:
        qs = qs.filter(open_action_count__gt=0, action_count__gte=2)
    action_type = params.get("action_type")
    if action_type in ActionType.values:
        qs = qs.filter(action_type=action_type)
    search = (params.get("search") or "").strip()
    if search:
        qs = qs.filter(Q(title__icontains=search) | Q(subject__icontains=search))
    return qs, include_all


CAMPAIGN_ORDERING = {
    "title": ["title", "id"], "-title": ["-title", "id"],
    "risk": [F("max_priority").asc(nulls_first=True), "id"], "-risk": [F("max_priority").desc(nulls_last=True), "id"],
    "actions": ["open_action_count", "id"], "-actions": ["-open_action_count", "id"],
    "assets": ["asset_count", "id"], "-assets": ["-asset_count", "id"],
    "findings": ["open_findings", "id"], "-findings": ["-open_findings", "id"],
    "due": [F("due_date").asc(nulls_last=True), "id"], "-due": [F("due_date").desc(nulls_last=True), "id"],
    "progress": ["completed_action_count", "id"], "-progress": ["-completed_action_count", "id"],
}


def order_campaigns(qs, order):
    order = order if order in CAMPAIGN_ORDERING else "-findings"
    return qs.order_by(*CAMPAIGN_ORDERING[order]), order


def band_for_rank(rank):
    if not rank:
        return None
    return BAND_ORDER[rank - 1]
