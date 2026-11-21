"""
Risk-based SLAs (Pro: Service Level Agreements of type Risk, Cap by KEV due date).

``finding_sla_period`` is DefectDojo's ``FINDING_SLA_PERIOD_METHOD`` (one ``Pro:`` line in settings.dist.py), so
every SLA date OSS computes passes through it: a finding save, an import, the OSS recompute when an SLA configuration
or an asset's SLA configuration changes, and the SLA notifications run.

* With risk-based SLAs **off** (the default, a superuser-only setting) it returns exactly what OSS's own method
  returns: the configuration's days and enforce flag for the finding's severity. Nothing else is read.
* With them **on**, an SLA configuration of type Risk gives a finding the days of its current Risk band
  (``FindingPriority.risk``); an unscored finding keeps its severity days until it is scored. A configuration with
  Cap by KEV due date caps an enforced deadline at the earliest CISA KEV due date of the finding's CVEs (a capped
  deadline can be in the past). The SLA start date is OSS's: a band change moves the deadline, never the clock.

Rewrites of ``Finding.sla_expiration_date`` outside an OSS save go through OSS's own helpers
(``Finding.set_sla_expiration_date`` inside ``dojo.utils.mass_model_updater``, a ``bulk_update`` that fires no save
signal, so nothing here re-enters the finding save handlers) under a ``pghistory.context(source="pro_risk_sla")``, so
the Audit Log shows each changed date with its reason:

* after a rescore, for the findings whose band changed, and after an EPSS/KEV update, for the findings it changed,
  under a Risk-type or KEV-capped configuration (``rewrite_findings``);
* when the setting is turned on or off, or a configuration's Risk fields change, for every finding of the assets on
  the affected configurations (``recompute_task``), at most ``RECOMPUTE_MAX_FINDINGS`` per task run, the next run
  continuing after the last id. Turning the setting off recomputes those findings with the setting off, which is
  OSS's severity calculation: the dates go back to what OSS gives, not to a stored copy.

The state the hook reads (the switch and every configuration's Risk fields) is one small dict in Django's cache,
published after each committed change and after ``migrate``, and kept for ``MEMO_SECONDS`` in each process, so the
hook costs no query (a cache miss reads the two small tables once).
"""
from __future__ import annotations

import datetime
import logging
import time

import dateutil.parser
import pghistory
from django.core.cache import cache
from django.db import transaction
from django.db.models import Min

from dojo.pro.archived import live
from dojo.pro.hooks import import_in_progress
from dojo.pro.prioritization.constants import BAND_ORDER, SLAConfigurationType

logger = logging.getLogger(__name__)

STATE_KEY = "pro_risk_sla_state_v1"
MEMO_SECONDS = 2.0
OFF_STATE = {"enabled": False, "configs": {}}
RECOMPUTE_MAX_FINDINGS = 50_000
RECOMPUTE_PAGE = 1000
AUDIT_SOURCE = "pro_risk_sla"

_memo = {"state": None, "at": 0.0}


# --------------------------------------------------------------------------------------------------
# State
# --------------------------------------------------------------------------------------------------

def load_state() -> dict:
    """The switch and every configuration's Risk fields, from the database (2 queries)."""
    from dojo.pro.prioritization.models import RiskSLAConfiguration, RiskSLASettings  # noqa: PLC0415 -- app registry

    enabled = bool(RiskSLASettings.objects.filter(pk=1).values_list("enabled", flat=True).first())
    configs = {}
    for row in RiskSLAConfiguration.objects.all():
        configs[row.sla_configuration_id] = {
            "risk": row.is_risk,
            "cap": row.cap_by_kev_due_date,
            "bands": {str(band): list(row.period_for(band)) for band in BAND_ORDER},
        }
    return {"enabled": enabled, "configs": configs}


def store_state(state: dict) -> None:
    cache.set(STATE_KEY, state, timeout=None)
    _memo.update(state=state, at=time.monotonic())


def publish_state() -> dict:
    """Read the state from the database and publish it to every process (through the cache)."""
    state = load_state()
    store_state(state)
    return state


def _publish_quietly() -> None:
    try:
        publish_state()
    except Exception as error:  # a cache outage must not fail the save that committed; readers fall back to OSS
        logger.error("Risk-based SLA state could not be published (%s)", type(error).__name__)


def publish_on_commit() -> None:
    transaction.on_commit(_publish_quietly)


def warm_after_migrate(**kwargs) -> None:
    """post_migrate: publish the state so the first finding save of a process needs no query."""
    try:
        publish_state()
    except Exception:  # the tables may not exist yet when only some apps are migrated
        logger.debug("Risk-based SLA state not published after migrate", exc_info=True)


def state() -> dict:
    now = time.monotonic()
    memo = _memo["state"]
    if memo is not None and now - _memo["at"] < MEMO_SECONDS:
        return memo
    current = cache.get(STATE_KEY)
    if current is None:
        current = load_state()
        cache.set(STATE_KEY, current, timeout=None)
    _memo.update(state=current, at=now)
    return current


def enabled() -> bool:
    return bool(state()["enabled"])


def config_state(sla_configuration_id) -> dict | None:
    return state()["configs"].get(sla_configuration_id)


def follows_risk(sla_configuration_id) -> bool:
    """Whether findings under this SLA configuration currently get Risk-band deadlines."""
    current = state()
    config = current["configs"].get(sla_configuration_id)
    return bool(current["enabled"] and config and config["risk"])


def affected_configuration_ids(current=None) -> list[int]:
    """Configurations whose findings Pro may give a different date than OSS: Risk type or KEV cap."""
    current = current or load_state()
    return sorted(cid for cid, config in current["configs"].items() if config["risk"] or config["cap"])


# --------------------------------------------------------------------------------------------------
# FINDING_SLA_PERIOD_METHOD
# --------------------------------------------------------------------------------------------------

# During an import every saved finding passes through the hook: one query per test loads the bands (and KEV due
# dates) of all its findings, reused for IMPORT_MEMO_SECONDS, instead of one query per finding. A band that changes
# meanwhile is rewritten by the rescore that changed it (rewrite_findings).
IMPORT_MEMO_SECONDS = 60.0
IMPORT_MEMO_MAX_TESTS = 100
_import_memo: dict[tuple[str, int], tuple[float, dict]] = {}


def _per_test(kind, test_id, load):
    now = time.monotonic()
    entry = _import_memo.get((kind, test_id))
    if entry is None or now - entry[0] > IMPORT_MEMO_SECONDS:
        if len(_import_memo) >= IMPORT_MEMO_MAX_TESTS:
            _import_memo.clear()
        entry = (now, load())
        _import_memo[kind, test_id] = entry
    return entry[1]


def _band_of(finding):
    cached = finding._state.fields_cache
    if "pro_priority" in cached:
        priority = cached["pro_priority"]
        return priority.risk if priority is not None else None
    if not finding.pk:
        return None  # being created: not scored yet
    from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- app registry

    if import_in_progress() and finding.test_id:
        bands = _per_test("band", finding.test_id, lambda: dict(
            FindingPriority.objects.filter(finding__test_id=finding.test_id).values_list("finding_id", "risk")))
        return bands.get(finding.pk)
    return FindingPriority.objects.filter(finding_id=finding.pk).values_list("risk", flat=True).first()


def kev_due_date(finding):
    """The earliest CISA KEV due date of the finding's CVEs, or None (queried only for KEV-listed findings)."""
    if not finding.pk or not finding.known_exploited:
        return None
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415 -- app registry

    if import_in_progress() and finding.test_id:
        dues = _per_test("kev", finding.test_id, lambda: dict(
            FindingVulnerabilityReference.objects.filter(finding__test_id=finding.test_id,
                                                         vulnerability__kev_due_date__isnull=False)
            .values("finding_id").annotate(due=Min("vulnerability__kev_due_date")).values_list("finding_id", "due")))
        return dues.get(finding.pk)
    return (FindingVulnerabilityReference.objects.filter(finding_id=finding.pk)
            .aggregate(due=Min("vulnerability__kev_due_date"))["due"])


def _as_date(value):
    """A date from a date, a datetime (parsers and reimport's SLA restart set datetimes) or an ISO string."""
    if isinstance(value, str):
        value = dateutil.parser.parse(value)
    if isinstance(value, datetime.datetime):
        return value.date()
    return value


def _start_date(finding):
    start = finding.get_sla_start_date()
    return _as_date(start) if start else None


# Finding ids whose Pro SLA calculation failed and was logged (once each per process).
_failed_ids: set = set()
FAILED_IDS_MAX = 10_000


def _log_failure(finding, error):
    """Log a failed Pro calculation once per finding: its id and the exception type only, never finding content."""
    key = finding.pk
    if key in _failed_ids:
        return
    if len(_failed_ids) >= FAILED_IDS_MAX:
        _failed_ids.clear()
    _failed_ids.add(key)
    logger.error("Risk-based SLA calculation failed for finding %s (%s); using DefectDojo's SLA period instead",
                 key, type(error).__name__)


def finding_sla_period(finding):
    """
    (days, enforce) for a finding: OSS's severity period, or its Risk band's when risk-based SLAs apply.

    OSS's own period is computed first, exactly as ``Finding.get_sla_period`` does without the hook. Everything Pro
    adds is guarded: any error in it is logged (once per finding) and OSS's period is returned, so a finding save or
    an import never fails because of Pro SLA logic.
    """
    configuration = finding.get_sla_configuration()
    days = getattr(configuration, finding.severity.lower(), None)
    enforce = getattr(configuration, str("enforce_" + finding.severity.lower()), None)
    if configuration is None:
        return days, enforce
    try:
        return _pro_period(finding, configuration, days, enforce)
    except Exception as error:
        _log_failure(finding, error)
        return days, enforce


def _pro_period(finding, configuration, days, enforce):
    current = state()
    if not current["enabled"]:
        return days, enforce
    config = current["configs"].get(configuration.id)
    if config is None:
        return days, enforce
    if config["risk"]:
        band = _band_of(finding)
        if band in config["bands"]:  # unscored: the severity days until the finding is scored
            days, enforce = config["bands"][band]
    if config["cap"] and enforce and days is not None:
        due = _as_date(kev_due_date(finding))
        start = _start_date(finding) if due else None
        if due and start:
            days = min(days, (due - start).days)
    return days, enforce


# --------------------------------------------------------------------------------------------------
# Rewrites (OSS helpers, bulk_update, audited)
# --------------------------------------------------------------------------------------------------

def _findings(queryset):
    return queryset.select_related("test__engagement__product__sla_configuration", "pro_priority")


def _rewrite(queryset, *, reason) -> int:
    from dojo.models import Finding  # noqa: PLC0415 -- app registry
    from dojo.utils import mass_model_updater  # noqa: PLC0415 -- heavy import, only here

    changed = 0

    def update(finding):
        nonlocal changed
        before = finding.sla_expiration_date
        finding.set_sla_expiration_date()
        changed += finding.sla_expiration_date != before

    with pghistory.context(source=AUDIT_SOURCE, reason=reason):
        mass_model_updater(Finding, _findings(queryset), update, fields=["sla_expiration_date"], page_size=RECOMPUTE_PAGE)
    return changed


def rewrite_findings(finding_ids, *, reason="rescored") -> int:
    """
    After a rescore or a threat-intelligence update: recompute the deadline of these findings when their configuration
    follows Risk or caps by KEV due date. A no-op while risk-based SLAs are off.
    """
    ids = sorted({int(i) for i in finding_ids})
    current = state()
    if not ids or not current["enabled"]:
        return 0
    configs = affected_configuration_ids(current)
    if not configs:
        return 0
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    findings = live(Finding.objects.filter(id__in=ids, test__engagement__product__sla_configuration_id__in=configs))
    return _rewrite(findings, reason=reason)


def rewrite_findings_safely(finding_ids, *, reason="rescored") -> int:
    """
    ``rewrite_findings`` for callers that must not fail because of it (rescoring, a priority override, an EPSS/KEV
    sync): any error is logged without finding content and rolled back to a savepoint, so the caller's own writes and
    transaction stand. Returns the number of deadlines changed, 0 after an error.
    """
    try:
        with transaction.atomic():
            return rewrite_findings(finding_ids, reason=reason)
    except Exception as error:
        logger.error("Risk-based SLA rewrite (%s) failed for %d findings (%s); their deadlines are unchanged",
                     reason, len(set(finding_ids)), type(error).__name__)
        return 0


def recompute_configurations(configuration_ids, *, after_id=0, reason, limit=RECOMPUTE_MAX_FINDINGS) -> dict:
    """
    Recompute the deadline of findings on assets using these configurations, through OSS's calculation as it stands
    now (risk-based when on, severity when off): at most ``limit`` findings with an id above ``after_id``.

    Returns {"changed", "last_id", "complete"}; a caller continues an incomplete run from ``last_id``.
    """
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    findings = live(Finding.objects.all()).filter(test__engagement__product__sla_configuration_id__in=list(configuration_ids),
                                      id__gt=after_id)
    upper = list(findings.order_by("id").values_list("id", flat=True)[limit - 1:limit])
    complete = not upper
    if upper:
        findings = findings.filter(id__lte=upper[0])
    last_id = upper[0] if upper else None
    changed = _rewrite(findings, reason=reason)
    return {"changed": changed, "last_id": last_id, "complete": complete}


# --------------------------------------------------------------------------------------------------
# Changes (pages and API call these)
# --------------------------------------------------------------------------------------------------

def _queue_recompute(configuration_ids, reason):
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- circular import
    from dojo.pro.prioritization.tasks import recompute_sla_dates  # noqa: PLC0415 -- celery app import order

    ids = sorted(configuration_ids)
    if ids:
        transaction.on_commit(lambda: dojo_dispatch_task(recompute_sla_dates, ids, reason=reason, force_async=True))


def set_enabled(user, *, value: bool) -> bool:
    """
    Turn risk-based SLAs on or off (superusers only; the page checks). Returns whether the setting changed.

    Either way the findings of the Risk-type and KEV-capped configurations are recomputed once the change commits, so
    their deadlines follow the new setting: turning it off puts OSS's severity deadlines back.
    """
    from dojo.pro.prioritization.models import RiskSLASettings  # noqa: PLC0415 -- app registry

    with transaction.atomic():
        row, _created = RiskSLASettings.objects.select_for_update().get_or_create(pk=1)
        if row.enabled == bool(value):
            return False
        row.enabled = bool(value)
        row.updated_by = user
        row.save()
    publish_on_commit()
    _queue_recompute(affected_configuration_ids(), "risk-based SLAs turned " + ("on" if value else "off"))
    return True


RISK_FIELDS = ("configuration_type", "urgent_risk", "enforce_urgent_risk", "needs_action_risk",
               "enforce_needs_action_risk", "medium_risk", "enforce_medium_risk", "low_risk", "enforce_low_risk",
               "cap_by_kev_due_date")


def save_risk_configuration(sla_configuration, values: dict) -> bool:
    """
    Save an SLA configuration's Risk fields. Returns whether they changed.

    While risk-based SLAs are on, a change recomputes the findings of the configuration's assets once it commits.
    """
    from dojo.pro.prioritization.models import RiskSLAConfiguration, RiskSLASettings  # noqa: PLC0415 -- app registry

    row = (RiskSLAConfiguration.objects.filter(sla_configuration_id=sla_configuration.pk).first()
           or RiskSLAConfiguration(sla_configuration_id=sla_configuration.pk))
    before = None if row._state.adding else {name: getattr(row, name) for name in RISK_FIELDS}
    for name in RISK_FIELDS:
        if name in values:
            setattr(row, name, values[name])
    after = {name: getattr(row, name) for name in RISK_FIELDS}
    if before == after:
        return False
    row.save()
    publish_on_commit()
    was_neutral = before is None or (before["configuration_type"] != SLAConfigurationType.RISK
                                     and not before["cap_by_kev_due_date"])
    is_neutral = after["configuration_type"] != SLAConfigurationType.RISK and not after["cap_by_kev_due_date"]
    if RiskSLASettings.load().enabled and not (was_neutral and is_neutral):
        _queue_recompute([sla_configuration.pk], f'SLA configuration "{sla_configuration.name}" changed')
    return True


def risk_fields_of(sla_configuration_id) -> dict:
    """The Risk fields of a configuration as a dict (defaults when it has no row)."""
    from dojo.pro.prioritization.models import RiskSLAConfiguration  # noqa: PLC0415 -- app registry

    row = (RiskSLAConfiguration.objects.filter(sla_configuration_id=sla_configuration_id).first()
           or RiskSLAConfiguration())
    return {name: getattr(row, name) for name in RISK_FIELDS}


# --------------------------------------------------------------------------------------------------
# Criticality to SLA (Pro: "Assets keep a hand-set SLA; only those on the default are moved.")
# --------------------------------------------------------------------------------------------------

CRITICALITY_MAX_MOVES = 500
CRITICALITY_LOCK_KEY = "pro_criticality_sla_running"
CRITICALITY_LOCK_SECONDS = 1800


def default_sla_configuration_id() -> int:
    from dojo.models import Product  # noqa: PLC0415 -- app registry

    return Product._meta.get_field("sla_configuration").default


def products_to_move(mapping, product_ids=None):
    """
    Assets in the mapping's band that are on the default SLA configuration (and not already on the mapped one). While
    regulatory profiles are enabled, an asset whose profile is SLA Locked is never moved.
    """
    from dojo.models import Product  # noqa: PLC0415 -- app registry
    from dojo.pro.compliance import regulatory  # noqa: PLC0415 -- lazy import, avoids circular dependency

    products = (live(Product.objects.all()).filter(business_criticality=mapping.business_criticality,
                                       sla_configuration_id=default_sla_configuration_id())
                .exclude(sla_configuration_id=mapping.sla_configuration_id))
    if regulatory.profiles_enabled():
        products = products.exclude(id__in=regulatory.sla_locked_product_ids())
    if product_ids is not None:
        products = products.filter(id__in=list(product_ids))
    return products


def apply_criticality_mappings(*, mapping_ids=None, product_ids=None, limit=CRITICALITY_MAX_MOVES) -> dict:
    """
    Move the assets each enabled mapping covers onto its SLA configuration, at most ``limit`` per run (the nightly
    run continues). Each move is ``Product.save()``, which queues OSS's recompute of that asset's SLA dates. One run
    at a time (cache lock).
    """
    from dojo.pro.prioritization.models import CriticalitySLAMapping  # noqa: PLC0415 -- app registry

    if not cache.add(CRITICALITY_LOCK_KEY, value=True, timeout=CRITICALITY_LOCK_SECONDS):
        return {"skipped": "already running"}
    moved, complete = 0, True
    try:
        mappings = CriticalitySLAMapping.objects.filter(enabled=True).order_by("id")
        if mapping_ids is not None:
            mappings = mappings.filter(id__in=list(mapping_ids))
        for mapping in mappings:
            remaining = limit - moved
            batch = list(products_to_move(mapping, product_ids).order_by("id")[:remaining + 1])
            if len(batch) > remaining:
                complete, batch = False, batch[:remaining]
            for product in batch:
                product.sla_configuration_id = mapping.sla_configuration_id
                product.save()
                moved += 1
            if not complete:
                break
    finally:
        cache.delete(CRITICALITY_LOCK_KEY)
    return {"moved": moved, "complete": complete}
