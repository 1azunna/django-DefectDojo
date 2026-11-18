"""
The Command Center scene: Pro's ``command_center_scene`` contract (version 1), built from authorized data.

``build_scene(user, window_days, as_of)`` returns one JSON-serialisable dict. Every number is a metric envelope
``{value, availability, delta, delta_pct, drill}`` where availability is ``live`` (computed now from the
database), ``ledger`` (read from the posture ledger) or ``unavailable`` (DefectDojo cannot compute it; the
envelope then carries a ``reason`` and the UI renders an em dash). Drills point at the OSS finding lists with
matching filters (``url``), at a server-rendered drawer (``kind: "drawer"``) or at the posture breakdown.
"""
from __future__ import annotations

import hashlib
from datetime import date, timedelta
from operator import itemgetter

from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone
from django.utils.http import urlencode
from django.utils.translation import gettext as _
from django.utils.translation import ngettext

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.labels import get_labels
from dojo.pro.archived import live
from dojo.pro.command_center import automation, formula, queries
from dojo.pro.command_center.models import PostureLedgerDay
from dojo.pro.prioritization.constants import RiskBand
from dojo.product.queries import get_authorized_products
from dojo.utils import get_system_setting

CONTRACT_VERSION = 1
WINDOWS = (7, 30, 90, 365)
DEFAULT_WINDOW = 30
HISTORY_DAYS = 365
SPARK_DAYS = 30
TOP_SOURCES = 7
CACHE_SECONDS = 60
RULES_RETENTION_DAYS = 180
SEVERITIES = formula.SEVERITIES
SEV_ORDER = {sev: i for i, sev in enumerate(SEVERITIES)}


# ----------------------------------------------------------------------------------------------------
# Envelopes and drills
# ----------------------------------------------------------------------------------------------------

def metric(value, availability="live", *, delta=None, baseline=None, drill=None, **extra) -> dict:
    """Pro's metric envelope. ``baseline`` (a number) derives delta and delta_pct when no delta is given."""
    if delta is None and baseline is not None and value is not None:
        delta = value - baseline
    delta_pct = None
    if delta is not None and baseline:
        delta_pct = round(delta / baseline * 100, 1)
    if isinstance(delta, float):
        delta = round(delta, 1)
    return {"value": value, "availability": availability, "delta": delta, "delta_pct": delta_pct, "drill": drill,
            **extra}


def unavailable(reason: str, **extra) -> dict:
    return metric(None, "unavailable", reason=reason, **extra)


def finding_drill(label: str, params, view: str = "all_findings") -> dict:
    """A drill into an OSS finding list; ``params`` is a list of (key, value) pairs."""
    pairs = [(key, value) for key, value in params if value is not None]
    filters: dict[str, str] = {}
    for key, value in pairs:
        filters[key] = f"{filters[key]},{value}" if key in filters else str(value)
    url = reverse(view)
    if pairs:
        url = f"{url}?{urlencode(pairs)}"
    return {"kind": "list", "model": "finding", "filters": filters, "label": label, "url": url}


def drawer_drill(kind: str, label: str, **params) -> dict:
    query = urlencode({key: value for key, value in params.items() if value is not None})
    url = reverse("pro_home_drill", args=[kind]) + (f"?{query}" if query else "")
    return {"kind": "drawer", "model": kind, "label": label, "url": url}


def why_drill(as_of: date | None = None) -> dict:
    url = reverse("pro_home_why") + (f"?{urlencode({'as_of': as_of.isoformat()})}" if as_of else "")
    return {"kind": "posture_why", "label": _("Score Breakdown"), "url": url}


def _found_between(start: date, end: date):
    """OSS finding-list filters for findings discovered from ``start`` to ``end`` inclusive."""
    return [("after", (start - timedelta(days=1)).isoformat()), ("before", (end + timedelta(days=1)).isoformat())]


def _mitigated_between(start: date, end: date):
    return [("mitigated_after", (start - timedelta(days=1)).isoformat()),
            ("mitigated_before", (end + timedelta(days=1)).isoformat())]


def _severities(*sevs):
    return [("severity", sev) for sev in sevs]


def _window_phrase(days: int) -> str:
    return ngettext("the last %(n)d day", "the last %(n)d days", days) % {"n": days}


# ----------------------------------------------------------------------------------------------------
# Scope and ledger
# ----------------------------------------------------------------------------------------------------

def authorized_scope(user):
    products = live(get_authorized_products(Permissions.Product_View, user=user))
    product_ids = sorted(products.values_list("id", flat=True))
    findings = live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(
        test__engagement__product_id__in=product_ids)
    return product_ids, findings


def ledger_by_date(product_ids, dates) -> dict[date, dict]:
    """{date: {"inputs": merged inputs, "rows": n, "reconstructed": bool}} for the dates that have rows."""
    grouped: dict[date, list] = {}
    flags: dict[date, bool] = {}
    if not product_ids:
        return {}
    rows = (PostureLedgerDay.objects.filter(product_id__in=product_ids, date__in=sorted(set(dates)))
            .order_by().values_list("date", "inputs", "reconstructed"))
    for day, inputs, reconstructed in rows:
        grouped.setdefault(day, []).append(inputs)
        flags[day] = flags.get(day, False) or reconstructed
    return {day: {"inputs": formula.merge_inputs(values), "rows": len(values), "reconstructed": flags[day]}
            for day, values in grouped.items()}


def _scoring_available() -> bool:
    from dojo.pro.prioritization.services import risk_scoring_available  # noqa: PLC0415 -- app registry

    return risk_scoring_available()


def _cache_key(user, product_ids, window_days, as_of, scored) -> str:
    scope = hashlib.sha1(",".join(map(str, product_ids)).encode(), usedforsecurity=False).hexdigest()[:16]
    return f"pro_cc_scene:v{CONTRACT_VERSION}:{user.pk}:{scope}:{window_days}:{as_of.isoformat()}:{int(scored)}"


def clamp_window(value) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return DEFAULT_WINDOW
    return value if value in WINDOWS else DEFAULT_WINDOW


def clamp_as_of(value, today: date) -> date:
    """A history date within the scrubber's range, or today."""
    if isinstance(value, str):
        try:
            value = date.fromisoformat(value)
        except ValueError:
            return today
    if not isinstance(value, date) or value >= today:
        return today
    return max(value, today - timedelta(days=HISTORY_DAYS))


# ----------------------------------------------------------------------------------------------------
# The scene
# ----------------------------------------------------------------------------------------------------

def build_scene(user, window_days: int = DEFAULT_WINDOW, as_of: date | None = None, *, use_cache: bool = True) -> dict:
    now = timezone.now()
    today = timezone.localdate(now)
    window_days = clamp_window(window_days)
    as_of = clamp_as_of(as_of, today)
    product_ids, findings = authorized_scope(user)
    scored = _scoring_available()
    key = _cache_key(user, product_ids, window_days, as_of, scored)
    if use_cache:
        cached = cache.get(key)
        if cached is not None:
            return cached
    scene = _SceneBuilder(user, product_ids, findings, window_days, as_of, now, scored).build()
    if use_cache:
        cache.set(key, scene, CACHE_SECONDS)
    return scene


class _SceneBuilder:

    def __init__(self, user, product_ids, findings, window_days, as_of, now, scored):
        self.user, self.product_ids, self.findings = user, product_ids, findings
        self.window_days, self.as_of, self.now, self.scored = window_days, as_of, now, scored
        self.today = timezone.localdate(now)
        self.live = as_of == self.today
        self.end = as_of
        self.start = as_of - timedelta(days=window_days - 1)
        self.prev_end = self.start - timedelta(days=1)
        self.prev_start = self.prev_end - timedelta(days=window_days - 1)
        labels = get_labels()
        self.asset, self.assets = str(labels.ASSET_LABEL), str(labels.ASSET_PLURAL_LABEL)
        self.jira = bool(get_system_setting("enable_jira"))
        self.window_text = _window_phrase(window_days)

    # -- data ---------------------------------------------------------------------------------------

    def load(self):
        rules = None
        if automation.available():
            rules = automation.rule_actions(
                self.product_ids, queries.day_start(self.start), queries.day_start(self.end + timedelta(days=1)))
        self.rules = rules
        rule_by_product = None
        if self.live and automation.available():
            window_start = queries.day_start(self.today - timedelta(days=formula.MTTR_WINDOW_DAYS - 1))
            answer = automation.rule_actions(self.product_ids, window_start, self.now)
            rule_by_product = None if answer is None else (answer.get("by_product") or {})
        if self.live:
            per_product = queries.live_inputs_by_product(self.findings, self.product_ids, now=self.now,
                                                         scored=self.scored, rule_actions=rule_by_product)
            self.inputs = formula.merge_inputs(per_product.values())
        self.counts = queries.window_counts(
            self.findings, start=self.start, end=self.end, prev_start=self.prev_start, prev_end=self.prev_end,
            today=self.today, scored=self.scored, jira=self.jira)
        self.sources = queries.source_rows(self.findings, self.product_ids, start=self.start, end=self.end)
        self.matched = queries.matched_existing(self.product_ids, start=self.start, end=self.end)
        self.acceptances = queries.risk_acceptance_counts(self.product_ids, now=self.now) if self.live else None
        self.spark_dates = [self.as_of - timedelta(days=SPARK_DAYS - 1 - i) for i in range(SPARK_DAYS)]
        self.baseline_date = self.as_of - timedelta(days=self.window_days)
        self.score_baseline_date = self.as_of - timedelta(days=30)
        self.ledger = ledger_by_date(self.product_ids, [*self.spark_dates, self.baseline_date, self.score_baseline_date])
        if not self.live:
            entry = self.ledger.get(self.as_of)
            self.inputs = entry["inputs"] if entry else None

    def ledger_value(self, day, fn):
        entry = self.ledger.get(day)
        return None if entry is None else fn(entry["inputs"])

    def sparkline(self, fn, live_value=None):
        points = [self.ledger_value(day, fn) for day in self.spark_dates]
        if self.live and live_value is not None:
            points[-1] = live_value
        return points

    @property
    def stock_availability(self):
        return "live" if self.live else "ledger"

    # -- blocks -------------------------------------------------------------------------------------

    def build(self) -> dict:
        self.load()
        score = self.score()
        strip = self.strip()
        outcomes, families = self.outcomes()
        flow = self.flow()
        scene = {
            "contract_version": CONTRACT_VERSION,
            "as_of": self.as_of.isoformat(),
            "availability": self.availability(),
            "live": self.live,
            "window_days": self.window_days,
            "window": {"start": self.start.isoformat(), "end": self.end.isoformat()},
            "scope": "authorized",
            "generated_at": self.now.isoformat(),
            "labels": {"asset": self.asset, "assets": self.assets},
            "features": {"rules": automation.available(), "risk_scoring": self.scored, "jira": self.jira},
            "brief": [],
            "sources": self.source_list(),
            "flow": flow,
            "automation": self.automation(),
            "score": score,
            "outcomes": outcomes,
            "families": families,
            "strip": strip,
        }
        if self.live:
            scene["brief"] = self.brief(scene)
        return scene

    def availability(self) -> str:
        if self.live:
            return "live"
        return "ledger" if self.as_of in self.ledger else "unavailable"

    def score(self) -> dict:
        if self.inputs is None or not self.inputs["products_total"]:
            reason = (_("No ledger for this day") if self.inputs is None
                      else _("There are no %(assets)s in your scope to score") % {"assets": self.assets.lower()})
            return {**unavailable(reason), "band": None, "band_label": None, "delta_30d": None,
                    "date": self.as_of.isoformat(), "model_version": formula.FORMULA_VERSION, "reconstructed_periods": 0,
                    "components": [], "levers": [], "most_lost": None, "inputs": None, "drill": None,
                    "sparkline": self.sparkline(formula.score_of)}
        posture = formula.compute(self.inputs)
        baseline = self.ledger_value(self.score_baseline_date, formula.score_of)
        for lever in posture["levers"]:
            lever["text"] = formula.lever_text(lever, assets=self.assets.lower())
        for component in posture["components"]:
            if component["lever"]:
                component["lever"]["text"] = formula.lever_text(component["lever"], assets=self.assets.lower())
            component["basis_label"] = formula.BASIS_LABELS.get(component["basis"])
        reconstructed = sum(1 for day in self.spark_dates if self.ledger.get(day, {}).get("reconstructed"))
        envelope = metric(posture["score"], "live" if self.live else "ledger", baseline=baseline,
                          drill=why_drill(None if self.live else self.as_of))
        return {
            **envelope,
            "band": posture["band"], "band_label": posture["band_label"], "band_color": posture["band_color"],
            "delta_30d": envelope["delta"], "date": self.as_of.isoformat(), "model_version": formula.FORMULA_VERSION,
            "reconstructed": bool(self.ledger.get(self.as_of, {}).get("reconstructed")) if not self.live else False,
            "reconstructed_periods": reconstructed, "components": posture["components"], "levers": posture["levers"],
            "most_lost": posture["most_lost"], "inputs": formula.display_inputs(self.inputs),
            "sparkline": self.sparkline(formula.score_of, posture["score"]),
        }

    def source_list(self) -> list[dict]:
        total = sum(row["volume"] for row in self.sources) or 0
        window = _found_between(self.start, self.end)
        out = []
        for row in self.sources[:TOP_SOURCES]:
            last_seen = row["last_seen"]
            if last_seen is None:
                state, detail = "silent", _("no imports recorded")
            else:
                idle = (self.as_of - timezone.localdate(last_seen)).days
                if idle > queries.SILENT_AFTER_DAYS:
                    state = "silent"
                    detail = ngettext("silent for %(n)d day", "silent for %(n)d days", idle) % {"n": idle}
                else:
                    state, detail = "ok", None
            out.append({
                "key": row["name"], "label": row["name"], "kind": "import", "test_type": row["id"],
                "volume": row["volume"], "share": round(row["volume"] / total, 4) if total else 0.0,
                "records": row["records"], "errors": None,
                "errors_reason": _("DefectDojo does not record failed imports per scan type"),
                "last_seen": last_seen.isoformat() if last_seen else None, "state": state, "detail": detail,
                "availability": "live", "delta": None, "delta_pct": None,
                "drill": finding_drill(_("Findings from %(source)s") % {"source": row["name"]},
                                       [("test__test_type", row["id"]), *window]),
            })
        rest = self.sources[TOP_SOURCES:]
        if rest:
            volume = sum(row["volume"] for row in rest)
            last = max((row["last_seen"] for row in rest if row["last_seen"]), default=None)
            out.append({
                "key": "other", "label": ngettext("%(n)d other source", "%(n)d other sources", len(rest)) % {"n": len(rest)},
                "kind": "import", "folded": [row["name"] for row in rest], "volume": volume,
                "share": round(volume / total, 4) if total else 0.0, "records": sum(row["records"] for row in rest),
                "errors": None, "errors_reason": _("DefectDojo does not record failed imports per scan type"),
                "last_seen": last.isoformat() if last else None,
                "state": "ok" if any(s["state"] == "ok" for s in self._states(rest)) else "silent", "detail": None,
                "availability": "live", "delta": None, "delta_pct": None,
                "drill": finding_drill(_("Findings from other sources"),
                                       [*[("test__test_type", row["id"]) for row in rest], *window]),
            })
        return out

    def _states(self, rows):
        for row in rows:
            seen = row["last_seen"]
            fresh = seen is not None and (self.as_of - timezone.localdate(seen)).days <= queries.SILENT_AFTER_DAYS
            yield {"state": "ok" if fresh else "silent"}

    def flow(self) -> dict:
        c = self.counts
        window = _found_between(self.start, self.end)
        unique_total = sum(c[f"unique_{sev}"] for sev in SEVERITIES)
        unique = metric(unique_total, baseline=c["unique_prev"],
                        drill=finding_drill(_("Unique findings discovered in %(w)s") % {"w": self.window_text},
                                            [("duplicate", 2), *window]))
        unique["by_severity"] = {
            sev: metric(c[f"unique_{sev}"], drill=finding_drill(
                _("%(sev)s findings discovered in %(w)s") % {"sev": sev, "w": self.window_text},
                [("duplicate", 2), *_severities(sev), *window]))
            for sev in SEVERITIES
        }
        if self.live:
            actionable = self.actionable(window)
        else:
            actionable = unavailable(_("Actionable findings depend on today's state; the ledger keeps the stock only"),
                                     basis="window", by_risk={}, sparkline=self.sparkline(itemgetter("prioritized_open")))
        after_triage = c["after_triage"]
        return {
            "ingested": metric(c["ingested"], baseline=c["ingested_prev"], drill=finding_drill(
                _("Findings discovered in %(w)s") % {"w": self.window_text}, window)),
            "unique": unique,
            "actionable": actionable,
            "stages": {"after_triage": after_triage, "prioritized": actionable["value"]},
            "gaps": {
                "matched_existing": metric(
                    self.matched["untouched"] + self.matched["reactivated"], basis="computed",
                    itemized={"created": self.matched["created"], "closed": self.matched["closed"],
                              "reactivated": self.matched["reactivated"], "untouched": self.matched["untouched"]},
                    imports=self.matched["imports"],
                    drill=drawer_drill("receipts", _("Import receipts"), window=self.window_days,
                                       as_of=None if self.live else self.as_of.isoformat())),
                "rules_removed": self.rules_removed(),
                "manual_triage": unavailable(
                    _("DefectDojo does not record who closed a finding during triage, so manual and rule closures cannot be told apart"),
                    basis="sources_disagree" if self.live else "as_of"),
            },
        }

    def actionable(self, window) -> dict:
        c = self.counts
        urgent, needs = c["actionable_urgent"], c["actionable_needs_action"]
        if self.scored:
            definition = _("Open findings discovered in %(w)s that the Prioritization Engine rates Urgent or Needs Action.") % {"w": self.window_text}
            drill = finding_drill(_("Actionable findings"), [("risk", RiskBand.URGENT), ("risk", RiskBand.NEEDS_ACTION), *window], view="open_findings")
            by_risk = {
                RiskBand.URGENT.value: metric(urgent, drill=finding_drill(_("Urgent findings"), [("risk", RiskBand.URGENT), *window], view="open_findings")),
                RiskBand.NEEDS_ACTION.value: metric(needs, drill=finding_drill(_("Needs Action findings"), [("risk", RiskBand.NEEDS_ACTION), *window], view="open_findings")),
            }
            method = "risk_engine"
        else:
            definition = _("Risk scoring is not configured, so Actionable uses a fallback: Urgent is a known exploited finding or a Critical past its SLA; Needs Action is any other Critical or High, or a finding past its SLA.")
            drill = None
            by_risk = {RiskBand.URGENT.value: metric(urgent), RiskBand.NEEDS_ACTION.value: metric(needs)}
            method = "fallback"
        return metric(urgent + needs, basis="window", method=method, definition=definition, drill=drill,
                      by_risk=by_risk, sparkline=self.sparkline(itemgetter("prioritized_open")))

    def rules_removed(self) -> dict:
        if self.rules is None:
            return unavailable(_("No rules ledger: DefectDojo does not record rule actions"), retention_days=RULES_RETENTION_DAYS,
                               itemized=None)
        actions = self.rules.get("actions") or {}
        removed = {key: int(actions.get(key) or 0) for key in ("closed", "duplicate", "status_change")}
        return metric(sum(removed.values()), itemized=removed,
                      retention_days=self.rules.get("retention_days", RULES_RETENTION_DAYS))

    def automation(self) -> dict:
        if self.rules is None:
            reason = _("No rules ledger: DefectDojo does not record rule actions")
            return {"actions": [{**unavailable(reason), "key": key, "label": automation.ACTION_LABELS[key]}
                                for key in automation.ACTION_KEYS],
                    "total": unavailable(reason), "deliveries": None, "retention_days": RULES_RETENTION_DAYS}
        actions = self.rules.get("actions") or {}
        rows = [{**metric(int(actions.get(key) or 0)), "key": key, "label": automation.ACTION_LABELS[key]}
                for key in automation.ACTION_KEYS]
        return {"actions": rows, "total": metric(sum(row["value"] for row in rows)),
                "deliveries": self.rules.get("deliveries"),
                "retention_days": self.rules.get("retention_days", RULES_RETENTION_DAYS)}

    def outcomes(self):
        c = self.counts
        window_mitigated = _mitigated_between(self.start, self.end)
        resolved = metric(c["resolved"], baseline=c["resolved_prev"], verified=c["resolved_verified"],
                          sparkline=self.sparkline(itemgetter("resolved_on_day"),
                                                   self.inputs["resolved_on_day"] if self.live and self.inputs else None),
                          drill=finding_drill(_("Findings resolved in %(w)s") % {"w": self.window_text},
                                              window_mitigated, view="closed_findings"))
        if not self.live:
            reason = _("Replaying a past day: only live states are known for outcomes")
            outcomes = {
                "needs_attention": unavailable(reason, parts={}),
                "in_progress": unavailable(reason, parts={}),
                "mitigated_with_controls": unavailable(reason),
                "resolved": resolved,
                "accepted_risk": unavailable(reason),
            }
            families = {"active": {"by_severity": {}}, "mitigated": {"by_severity": {}}}
            return outcomes, families
        past_sla = [("outside_of_sla", 1)]
        na_total = c["needs_attention_Critical"] + c["needs_attention_High"]
        na_drill = finding_drill(_("Critical and High findings past SLA"), [*past_sla, *_severities("Critical", "High")],
                                 view="open_findings")
        kev_drill = finding_drill(_("Known exploited findings"),
                                  [("kev_before", (self.today + timedelta(days=1)).isoformat())], view="open_findings")
        needs_attention = metric(na_total, drill=na_drill, source="live", parts={
            "past_sla_critical_high": metric(na_total, drill=na_drill,
                                             sparkline=self.sparkline(itemgetter("past_sla_critical_high"), na_total)),
            "known_exploited": metric(c["known_exploited"], drill=kev_drill,
                                      sparkline=self.sparkline(itemgetter("kev_open"), c["known_exploited"])),
        })
        review_drill = finding_drill(_("Findings under review"), [("status", 7)], view="all_findings")
        ticketed = (metric(c["ticketed"], drill=finding_drill(_("Open findings with a Jira issue"), [("has_jira_issue", "true")], view="open_findings"))
                    if self.jira else unavailable(_("Jira is not enabled")))
        in_progress = metric(c["under_review"], drill=review_drill, parts={
            "under_review": metric(c["under_review"], drill=review_drill),
            "claimed": unavailable(_("DefectDojo has no review claims")),
            "ticketed": ticketed,
        })
        ra = self.acceptances
        accepted_drill = finding_drill(_("Risk accepted findings"), [], view="accepted_findings")
        outcomes = {
            "needs_attention": needs_attention,
            "in_progress": in_progress,
            # No OSS list shows only Mitigate-decision acceptances ("Risk accepted findings" mixes in every
            # Accept decision), so this number has no drill rather than one that contradicts it.
            "mitigated_with_controls": metric(ra["controls"], findings=ra["controls_finding_count"], drill=None),
            "resolved": resolved,
            "accepted_risk": metric(ra["accepted"], findings=ra["accepted_finding_count"], drill=accepted_drill,
                                    expiring_30d=metric(ra["expiring_30d"], drill=accepted_drill),
                                    overdue=metric(ra["overdue"], drill=accepted_drill)),
        }
        families = {
            "active": {"by_severity": {sev: metric(c[f"needs_attention_{sev}"]) for sev in SEVERITIES}},
            "mitigated": {"by_severity": {sev: metric(c[f"resolved_{sev}"] + c[f"accepted_{sev}"]) for sev in SEVERITIES}},
        }
        return outcomes, families

    def strip(self) -> dict:
        c = self.counts
        inputs = self.inputs
        availability = self.stock_availability
        baseline = self.ledger.get(self.baseline_date, {}).get("inputs")

        def base(key):
            return None if baseline is None else baseline[key]

        def base_open():
            return None if baseline is None else sum(baseline["open_by_severity"].values())

        resolved_n = c["resolved"]
        mttr_reason = _("Nothing was resolved in %(w)s") % {"w": self.window_text}
        by_sev = {}
        total_seconds = total_n = 0
        for sev in SEVERITIES:
            n, seconds = c[f"mttr_n_{sev}"], c[f"mttr_sum_{sev}"]
            by_sev[sev] = round(seconds / n / 86400, 1) if n else None
            total_seconds += seconds
            total_n += n
        mttr_drill = finding_drill(_("Findings resolved in %(w)s") % {"w": self.window_text},
                                   _mitigated_between(self.start, self.end), view="closed_findings")
        mttr = (metric(round(total_seconds / total_n / 86400, 1), by_severity=by_sev, resolved=resolved_n, unit="days", drill=mttr_drill)
                if total_n else unavailable(mttr_reason, by_severity=by_sev, resolved=resolved_n, unit="days", drill=mttr_drill))
        if self.rules is None:
            auto = unavailable(_("No rules ledger: DefectDojo does not record rule actions"), rule_actions=None,
                               manual_closures=resolved_n, unit="percent")
        else:
            rule_total = sum(int(v or 0) for v in (self.rules.get("actions") or {}).values())
            handled = rule_total + resolved_n
            auto = metric(round(rule_total / handled * 100) if handled else None, rule_actions=rule_total,
                          manual_closures=resolved_n, unit="percent")
        if inputs is None:
            reason = _("No ledger for this day")
            return {
                "vulnerable_assets": unavailable(reason, total=None, never_scanned=unavailable(reason),
                                                 sparkline=self.sparkline(itemgetter("vulnerable_assets"))),
                "active": unavailable(reason, by_severity={}, sparkline=self.sparkline(itemgetter("actionable_open"))),
                "mttr": mttr, "auto_handled": auto,
                "scanned_30d": unavailable(reason, total=None, sparkline=self.sparkline(itemgetter("scanned_30d"))),
            }
        total = inputs["products_total"]
        never = total - inputs["products_assessed"]
        open_total = sum(inputs["open_by_severity"].values())
        as_of = None if self.live else self.as_of.isoformat()
        active_by_sev = {
            sev: metric(inputs["open_by_severity"][sev], availability, drill=finding_drill(
                _("Active %(sev)s findings") % {"sev": sev}, _severities(sev), view="open_findings") if self.live else None)
            for sev in SEVERITIES
        }
        return {
            "vulnerable_assets": metric(
                inputs["vulnerable_assets"], availability, baseline=base("vulnerable_assets"), total=total,
                never_scanned=metric(never, availability, drill=drawer_drill("never_scanned", _("Never scanned %(assets)s") % {"assets": self.assets.lower()}, as_of=as_of) if self.live else None),
                sparkline=self.sparkline(itemgetter("vulnerable_assets"), inputs["vulnerable_assets"]),
                drill=drawer_drill("vulnerable", _("Vulnerable %(assets)s") % {"assets": self.assets.lower()}) if self.live else None),
            "active": metric(open_total, availability, baseline=base_open(), by_severity=active_by_sev,
                             sparkline=self.sparkline(itemgetter("actionable_open"), open_total),
                             drill=finding_drill(_("Active findings"), [], view="open_findings") if self.live else None),
            "mttr": mttr,
            "auto_handled": auto,
            "scanned_30d": metric(
                inputs["scanned_30d"], availability, baseline=base("scanned_30d"), total=total,
                sparkline=self.sparkline(itemgetter("scanned_30d"), inputs["scanned_30d"]),
                drill=drawer_drill("scanned_30d", _("%(assets)s scanned within 30 days") % {"assets": self.assets}) if self.live else None),
        }

    def brief(self, scene) -> list[dict]:
        needs = scene["outcomes"]["needs_attention"]
        actionable_open = self.inputs["prioritized_open"]
        n = needs["value"]
        if n:
            text = _("%(n)d Critical or High findings are past their SLA, with %(m)d actionable findings open overall.") % {"n": n, "m": actionable_open}
        else:
            text = _("No Critical or High findings are past their SLA, with %(m)d actionable findings open overall.") % {"m": actionable_open}
        first = {"text": text, "cites": ["past_sla_critical_high", "actionable_open"], "drill": needs["drill"]}
        score = scene["score"]
        if score["value"] is None:
            second = {"text": score["reason"] + ".", "cites": ["posture_score"], "drill": None}
            return [first, second]
        if score["levers"]:
            lever = score["levers"][0]
            lever_text = formula.lever_text(lever, assets=self.assets.lower(), thousands=False)
            second_text = _("%(lever)s to raise the score most (at least +%(delta)d points).") % {"lever": lever_text, "delta": lever["delta"]}
        else:
            second_text = _("No single change would raise the posture score of %(score)d right now.") % {"score": score["value"]}
        second = {"text": second_text, "cites": ["top_lever", "posture_score"], "drill": score["drill"]}
        return [first, second]


# ----------------------------------------------------------------------------------------------------
# Presentation helpers shared by the page, the kiosk and the drawers
# ----------------------------------------------------------------------------------------------------

def _change(envelope) -> str:
    if envelope.get("availability") == "unavailable":
        return _("unavailable")
    delta = envelope.get("delta")
    if delta is None:
        return _("no baseline yet")
    if delta == 0:
        return _("unchanged")
    return (_("up %(n)s") if delta > 0 else _("down %(n)s")) % {"n": f"{abs(delta):,}"}


def _source_label(envelope) -> str:
    return {"live": _("Live"), "ledger": _("From the ledger")}.get(envelope.get("availability"), _("Unavailable"))


def _value(envelope, suffix="") -> str:
    value = envelope.get("value")
    if value is None:
        return "—"
    return f"{value:,}{suffix}" if isinstance(value, int) else f"{value}{suffix}"


def numbers_table(scene) -> list[dict]:
    """The accessible "numbers as a table" rows (also the no-JavaScript fallback)."""
    rows = []

    def add(section, number, envelope, suffix=""):
        rows.append({"section": section, "number": number, "value": _value(envelope, suffix),
                     "change": _change(envelope), "source": _source_label(envelope),
                     "reason": envelope.get("reason") or ""})

    for source in scene["sources"]:
        add(_("Sources"), source["label"], {"value": source["volume"], "availability": source["availability"]})
    flow = scene["flow"]
    add(_("Flow"), _("Processed"), flow["ingested"])
    add(_("Flow"), _("Unique"), flow["unique"])
    add(_("Flow"), _("Actionable"), flow["actionable"])
    add(_("Flow"), _("Matched existing on import"), flow["gaps"]["matched_existing"])
    add(_("Flow"), _("Removed by rules"), flow["gaps"]["rules_removed"])
    add(_("Score"), _("Posture score"), scene["score"], " / 1000")
    for component in scene["score"]["components"]:
        add(_("Score"), component["label"], {"value": round(component["points"]), "availability": scene["score"]["availability"]},
            f" / {component['weight']}")
    add(_("Automation"), _("Rule actions"), scene["automation"]["total"])
    outcomes = scene["outcomes"]
    for key, label in (("needs_attention", _("Needs Attention")), ("in_progress", _("In Progress")),
                       ("mitigated_with_controls", _("Mitigated With Controls")), ("resolved", _("Resolved")),
                       ("accepted_risk", _("Accepted Risk"))):
        add(_("Outcomes"), label, outcomes[key])
    strip = scene["strip"]
    for key, label, suffix in (("vulnerable_assets", _("Vulnerable %(assets)s") % {"assets": scene["labels"]["assets"]}, ""),
                               ("active", _("Active Findings"), ""), ("mttr", _("MTTR"), " " + _("days")),
                               ("auto_handled", _("Automation"), "%"),
                               ("scanned_30d", _("Scanned Within 30d"), "")):
        add(_("Strip"), label, strip[key], suffix)
    return rows


def scene_page_context(request, scene, window, as_of, today):
    from datetime import datetime  # noqa: PLC0415

    return {
        "scene": scene,
        "generated": datetime.fromisoformat(scene["generated_at"]),
        "table": numbers_table(scene),
        "window": window,
        "windows": WINDOWS,
        "as_of": as_of,
        "today": today,
        "history_days": HISTORY_DAYS,
        "scrub_value": HISTORY_DAYS - (today - as_of).days,
        "config": {
            "sceneUrl": reverse("pro_home_scene"),
            "homeUrl": reverse("pro_home"),
            "kioskUrl": request.build_absolute_uri(reverse("pro_dashboard_kiosk")),
            "today": today.isoformat(),
            "historyDays": HISTORY_DAYS,
        },
    }
