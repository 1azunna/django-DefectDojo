"""
Dedupe Pools in OSS deduplication (Pro: Settings > Finding Workflow > Dedupe Pools).

OSS deduplicates a finding against the findings of its own asset (or of its engagement). Its settings hooks let a
plugin choose the candidate set; this module is that plugin, set in the ``Pro:`` block of settings.dist.py:

  FINDING_DEDUPE_BATCH_METHOD                   ``dedupe_batch``      imports, reimports, the dedupe command
  FINDING_DEDUPE_METHOD                         ``dedupe_single``     one finding saved outside an import

``fp_history_scope`` (false-positive history across a pool, which runs when deduplication is off) is ready for
FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD but is not set: with any provider set, OSS itself groups every
false-positive history batch by engagement before asking it, which loads each finding's test and so changes OSS's
queries even with no pool (unittests.test_false_positive_history_logic counts them). Turning it on is an owner decision.

**No pool, no change.** When the finding's asset is in no pool (or its pool has no other member for the kind), each
hook does what OSS does without hooks: the same enabled check, the same algorithm dispatch onto the same OSS functions,
called with no scope, so OSS derives the candidates, matches and marks exactly as before. The pool state is read from
Django's cache (``state()``: published after every committed pool change, kept ``MEMO_SECONDS`` per process), so a hook
costs no query when no pool applies.

**Same Tool pool.** The candidate set is OSS's own (the asset, with OSS's engagement isolation) plus the live findings of
the pool's other member assets that come from the same tool (the test type), in engagements that do not deduplicate on
engagement. Matching is OSS's: its algorithm, its age check (a duplicate always points at an older finding), its
engagement mismatch check, and ``set_duplicate`` / the batch flush to mark the duplicate. The widened run is recorded
under ``pghistory.context(source="pro_dedupe_pool", dedupe_pool=<id>)``, so the Audit Log shows why a finding became a
duplicate of a finding on another asset. With Designated Asset, Then Oldest, the candidates on the designated asset are
tried first (a stable sort, so oldest first within each group); the age check still applies.

**Never widened:** a finding whose engagement deduplicates on engagement; a finding under an archived row (the Archive
rule: Pro treats archived rows as absent); a batch the caller already scoped (``candidate_qs`` / ``ordering_key``).
**Never a candidate from another asset:** an archived finding or one under an archived test, engagement, asset or
organization; a finding of an asset outside the pool; a finding from another tool. Within its own asset, an archived
finding stays a candidate exactly as OSS has it (OSS does not know archives). Cross Tool memberships are refused until
Matching Configuration offers cross-tool fields (``pools``), so only Same Tool is read here.

**Guarded like the risk-based SLA hook.** Any error in Pro's part (the state, the scope, the widened run) is logged once
per process and kind of error, with the exception type only, and the findings are deduplicated by OSS's own scope
instead; a transient database conflict is re-raised so OSS's retry handles it as before.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from operator import attrgetter

import pghistory
from django.conf import settings
from django.core.cache import cache
from django.db import OperationalError, transaction
from django.db.models import Q

from dojo.db_utils import is_transient_db_conflict
from dojo.pro.archived import live, live_q

logger = logging.getLogger(__name__)

STATE_KEY = "pro_dedupe_pools_state_v1"
MEMO_SECONDS = 2.0
EMPTY_STATE = {"products": {}}
AUDIT_SOURCE = "pro_dedupe_pool"
SAME_TOOL = "same_tool"

_memo = {"state": None, "at": 0.0}
_failures: set = set()
FAILURES_MAX = 100
_FAILED = object()
# The fields set_duplicate changes on a finding object; put back when a widened run fails and is rolled back.
_MARK_FIELDS = ("duplicate", "active", "verified", "duplicate_finding_id")


# --------------------------------------------------------------------------------------------------
# State: {"products": {product_id: {kind: {"pool": id, "members": (product ids), "designated": id or None}}}}
# --------------------------------------------------------------------------------------------------

def load_state() -> dict:
    """Every membership, grouped by pool and kind, from the database (one query)."""
    from dojo.pro.workflow.models import DedupePoolMembership, OriginalsPolicy  # noqa: PLC0415 -- app registry

    groups: dict = {}
    designated: dict = {}
    rows = DedupePoolMembership.objects.values_list(
        "pool_id", "product_id", "kind", "pool__originals_policy", "pool__designated_product_id")
    for pool_id, product_id, kind, policy, designated_id in rows:
        groups.setdefault((pool_id, kind), []).append(product_id)
        designated[pool_id] = designated_id if policy == OriginalsPolicy.DESIGNATED_THEN_OLDEST else None
    products: dict = {}
    for (pool_id, kind), product_ids in groups.items():
        members = tuple(sorted(product_ids))
        target = designated[pool_id] if designated[pool_id] in members else None
        for product_id in members:
            products.setdefault(product_id, {})[kind] = {"pool": pool_id, "members": members, "designated": target}
    return {"products": products}


def store_state(current: dict) -> None:
    cache.set(STATE_KEY, current, timeout=None)
    _memo.update(state=current, at=time.monotonic())


def publish_state() -> dict:
    """Read the state from the database and publish it to every process (through the cache)."""
    current = load_state()
    store_state(current)
    return current


def _publish_quietly() -> None:
    try:
        publish_state()
    except Exception as error:  # a cache outage must not fail the change that committed
        logger.error("Dedupe Pools state could not be published (%s)", type(error).__name__)


def publish_on_commit(*args, **kwargs) -> None:
    """post_save / post_delete of a pool or membership: publish once the change commits."""
    transaction.on_commit(_publish_quietly)


def warm_after_migrate(**kwargs) -> None:
    """post_migrate: publish the state so the first import of a process needs no query."""
    try:
        publish_state()
    except Exception:  # the tables may not exist yet when only some apps are migrated
        logger.debug("Dedupe Pools state not published after migrate", exc_info=True)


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


def _log_failure(where, error) -> None:
    """Log a failed Pro step once per process and kind of error: where, and the exception type only."""
    key = (where, type(error).__name__)
    if key in _failures:
        return
    if len(_failures) >= FAILURES_MAX:
        _failures.clear()
    _failures.add(key)
    logger.error("Dedupe Pools: the %s step failed (%s); deduplicated with DefectDojo's own scope instead",
                 where, type(error).__name__)


# --------------------------------------------------------------------------------------------------
# Scope
# --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class PoolScope:
    pool_id: int
    product_id: int
    others: tuple  # the pool's other member assets for the kind
    designated: int | None


def oss_scope_q(test) -> Q:
    """OSS's deduplication scope of a test whose engagement does not deduplicate on engagement."""
    return Q(test__engagement__product_id=test.engagement.product_id) & (
        Q(test__engagement=test.engagement_id) | Q(test__engagement__deduplication_on_engagement=False))


def pooled_q(test, others) -> Q:
    """The live findings of the other member assets that come from the test's tool, outside isolated engagements."""
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    return Q(test__engagement__product_id__in=others, test__engagement__deduplication_on_engagement=False,
             test__test_type_id=test.test_type_id) & live_q(Finding)


def scope_for(test, entry) -> PoolScope | None:
    """The pool scope of a test from its asset's state entry, or None where OSS's scope applies unchanged."""
    if not entry:
        return None
    product_id = test.engagement.product_id
    others = tuple(p for p in entry["members"] if p != product_id)
    if not others or test.engagement.deduplication_on_engagement:
        return None
    from dojo.models import Test  # noqa: PLC0415 -- app registry

    with transaction.atomic():  # a failed read must not leave the caller's transaction unusable
        if not live(Test.objects.filter(pk=test.pk)).exists():
            return None
    return PoolScope(pool_id=entry["pool"], product_id=product_id, others=others, designated=entry["designated"])


def pool_scope(test, kind=SAME_TOOL) -> PoolScope | None:
    """The pool scope of a test: no query when its asset is in no pool for the kind (the state is cached)."""
    entry = state()["products"].get(test.engagement.product_id, {}).get(kind)
    return scope_for(test, entry)


def candidates(test, scope, *, include_own=True):
    """OSS's candidates (unless ``include_own`` is False) plus the pooled ones, for build_candidate_scope_queryset."""
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    condition = pooled_q(test, scope.others)
    if include_own:
        condition = oss_scope_q(test) | condition
    return Finding.objects.filter(condition)


def ordering_key(scope):
    """Designated Asset, Then Oldest: the designated asset's candidates first; a stable sort keeps oldest first."""
    if scope.designated is None:
        return None
    designated = scope.designated
    return lambda candidate: candidate.test.engagement.product_id != designated


# --------------------------------------------------------------------------------------------------
# OSS's algorithm dispatch (as at the end of dedupe_batch_of_findings and in do_dedupe_finding_task_internal)
# --------------------------------------------------------------------------------------------------

def dispatch(findings, test, candidate_qs=None, key=None):
    from dojo.finding import deduplication  # noqa: PLC0415 -- circular import (it reads these settings)

    algorithm = test.deduplication_algorithm
    if algorithm == settings.DEDUPE_ALGO_HASH_CODE:
        return deduplication._dedupe_batch_hash_code(findings, candidate_qs=candidate_qs, ordering_key=key)
    if algorithm == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL:
        return deduplication._dedupe_batch_unique_id(findings, candidate_qs=candidate_qs, ordering_key=key)
    if algorithm == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE:
        return deduplication._dedupe_batch_uid_or_hash(findings, candidate_qs=candidate_qs, ordering_key=key)
    return deduplication._dedupe_batch_legacy(findings, candidate_qs=candidate_qs, ordering_key=key)


def run_in_pool(findings, test, scope, *, include_own=True, source=AUDIT_SOURCE):
    """Deduplicate with the pool scope in a savepoint; on a Pro error, put the objects back and return _FAILED."""
    snapshot = [(finding, {name: getattr(finding, name) for name in _MARK_FIELDS}) for finding in findings]
    try:
        with transaction.atomic(), pghistory.context(source=source, dedupe_pool=scope.pool_id):
            return dispatch(findings, test, candidates(test, scope, include_own=include_own), ordering_key(scope))
    except OperationalError as error:
        if is_transient_db_conflict(error):
            raise
        _log_failure("pool deduplication", error)
    except Exception as error:
        _log_failure("pool deduplication", error)
    for finding, values in snapshot:
        for name, value in values.items():
            setattr(finding, name, value)
        finding._state.fields_cache.pop("duplicate_finding", None)
    return _FAILED


def _guarded_scope(test):
    try:
        return pool_scope(test)
    except OperationalError as error:
        if is_transient_db_conflict(error):
            raise
        _log_failure("pool lookup", error)
    except Exception as error:
        _log_failure("pool lookup", error)
    return None


# --------------------------------------------------------------------------------------------------
# The hooks
# --------------------------------------------------------------------------------------------------

def dedupe_batch(findings, *args, candidate_qs=None, ordering_key=None, **kwargs):
    """FINDING_DEDUPE_BATCH_METHOD: OSS's dedupe_batch_of_findings, with the pool's candidates where a pool applies."""
    from dojo.models import System_Settings  # noqa: PLC0415 -- app registry

    if not findings:
        logger.debug("dedupe_batch called with no findings")
        return []
    if not System_Settings.objects.get().enable_deduplication:
        return []
    findings = sorted(findings, key=attrgetter("id"))
    test = findings[0].test
    if candidate_qs is None and ordering_key is None and (scope := _guarded_scope(test)) is not None:
        result = run_in_pool(findings, test, scope)
        if result is not _FAILED:
            return result
    return dispatch(findings, test, candidate_qs, ordering_key)


def dedupe_single(new_finding, *args, **kwargs):
    """FINDING_DEDUPE_METHOD: OSS's do_dedupe_finding_task_internal, with the pool's candidates where a pool applies."""
    from dojo.models import System_Settings  # noqa: PLC0415 -- app registry

    try:
        enabled = System_Settings.objects.get(no_cache=True).enable_deduplication
    except System_Settings.DoesNotExist:
        logger.warning("system settings not found")
        enabled = False
    if not enabled:
        return
    test = new_finding.test
    if (scope := _guarded_scope(test)) is not None and run_in_pool([new_finding], test, scope) is not _FAILED:
        return
    dispatch([new_finding], test)


def fp_history_scope(findings):
    """
    For FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD (not set; see the module docstring): for findings of one engagement,
    the asset plus its Same Tool pool's other assets (live findings of the same tool), as filter keyword arguments;
    None keeps OSS's asset scope.
    """
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    try:
        test = findings[0].test
        scope = pool_scope(test)
        if scope is None:
            return None
        own = Q(test__engagement__product_id=scope.product_id)
        return {"id__in": Finding.objects.filter(own | pooled_q(test, scope.others)).values("id")}
    except OperationalError as error:
        if is_transient_db_conflict(error):
            raise
        _log_failure("false-positive history scope", error)
    except Exception as error:
        _log_failure("false-positive history scope", error)
    return None
