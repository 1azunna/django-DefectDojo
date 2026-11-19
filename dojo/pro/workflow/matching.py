"""
Matching Configuration in OSS hashing (Pro: Settings > Finding Workflow > Matching Configuration).

DefectDojo builds a finding's ``hash_code`` from the fields its tool lists in ``HASHCODE_FIELDS_PER_SCANNER``.
``Finding.compute_hash_code`` asks the ``FINDING_COMPUTE_HASH_METHOD`` hook first; this module is that hook, set in the
``Pro:`` block of settings.dist.py (owner decision IG:208). A superuser may give a tool other hash fields
(``MatchingOverride``); every other tool, and every tool until someone edits it, hashes exactly as DefectDojo does.

**No override, no change.** ``compute_hash_code`` with no override for the finding's tool runs ``oss_hash_code``: the
body of ``Finding.compute_hash_code`` after its hook check, copied line for line (the same settings checks, the same
legacy fallbacks, the same field loop over OSS's own helpers ``get_locations``, ``get_vulnerability_ids``, ``get_cwes``
and ``hash_fields``). ``unittests.pro.test_workflow_matching`` compares both over the OSS parser fixtures of every tool
in ``HASHCODE_FIELDS_PER_SCANNER``; a change to the OSS body shows up there.

**With an override** the same loop runs over the chosen fields, so only the list of fields differs (the CWE and
``HASH_CODE_FIELDS_ALWAYS`` rules stay DefectDojo's). The tool a test belongs to is resolved as DefectDojo resolves its
fields: the test type name if the settings list it, else the scan type (``tool_key``).

**Read once per test.** The overrides are read from Django's cache (``state()``: published after every committed
change and after migrate, kept ``MEMO_SECONDS`` per process), and the fields a test resolves to are remembered on the
test object, so an import reads the configuration once, not once per finding.

**Guarded like the SLA and dedupe hooks.** Any error in Pro's part (the state, the override's fields) is logged once
per process and kind of error, with the exception type only, and the finding gets DefectDojo's own hash instead; a
transient database conflict is re-raised so OSS's retry handles it as before.

**Changing fields** goes through ``review`` (compute-only: counts and warnings, and a signed acknowledgement) and
``save`` (needs that acknowledgement, once). A save stores or deletes the override and queues one background rehash of
the tool (``RehashRun``, ``run_rehash``): bounded batches that recompute ``hash_code`` with OSS's own helper
(``dedupe.generate_hash_code``, the one ``manage.py dedupe --hash_code_only`` uses), then re-run deduplication over the
tool's non-duplicate findings as the command's second phase does (``dedupe_batch_of_findings``, which goes through the
Dedupe Pools hook: never across assets except within a configured pool). Choosing the default fields again deletes the
override and rehashes the same way, which restores DefectDojo's hashes.
"""
from __future__ import annotations

import hashlib
import logging
import math
import secrets
import time
from dataclasses import dataclass, field

import pghistory
from django.conf import settings
from django.core import signing
from django.core.cache import cache
from django.core.exceptions import FieldDoesNotExist, ValidationError
from django.db import IntegrityError, OperationalError, transaction
from django.db.models import F, Q
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.db_utils import is_transient_db_conflict
from dojo.pro.archived import live
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout
from dojo.pro.workflow.constants import (
    MATCHING_ACK_MAX_AGE,
    MATCHING_ACK_SALT,
    MATCHING_ACK_USED_KEY,
    MATCHING_PREVIEW_EXACT_MAX,
    REHASH_CHUNK,
    REHASH_KEEP_COMPLETED_SECONDS,
    REHASH_KEEP_FAILED_SECONDS,
    REHASH_LOCK_KEY,
    REHASH_LOCK_SECONDS,
    REHASH_MAX_CHUNKS,
)

logger = logging.getLogger(__name__)
deduplicationLogger = logging.getLogger("dojo.specific-loggers.deduplication")

STATE_KEY = "pro_matching_state_v1"
MEMO_SECONDS = 2.0
EMPTY_STATE = {"fields": {}}
AUDIT_SOURCE = "pro_matching_configuration"
REHASH_SOURCE = "pro_matching_rehash"
# The pseudo fields OSS computes in its hash loop rather than reading an attribute.
COMPUTED_FIELDS = ("endpoints", "vulnerability_ids", "cwes")
CWE_FIELDS = frozenset({"cwe", "cwes"})
UNIQUE_ID_ALGORITHMS = ("unique_id_from_tool", "unique_id_from_tool_or_hash_code")
_TEST_MEMO = "_pro_hash_fields"

_memo = {"state": None, "at": 0.0}
_failures: set = set()
FAILURES_MAX = 100
_UNSET = object()


class AckError(Exception):

    """The acknowledgement is missing, forged, expired, already used or from before a change to the tool."""


def _models():
    from dojo.pro.workflow import models  # noqa: PLC0415 -- app registry

    return models


# --------------------------------------------------------------------------------------------------
# State: {"fields": {tool name: [hash fields]}}, the overrides only
# --------------------------------------------------------------------------------------------------

def load_state() -> dict:
    """Every override, from the database (one query)."""
    rows = _models().MatchingOverride.objects.values_list("scan_type", "hash_fields")
    return {"fields": {name: list(fields) for name, fields in rows}}


def store_state(current: dict) -> None:
    cache.set(STATE_KEY, current, timeout=None)
    _memo.update(state=current, at=time.monotonic())


def publish_state() -> dict:
    """Read the overrides from the database and publish them to every process (through the cache)."""
    current = load_state()
    store_state(current)
    return current


def _publish_quietly() -> None:
    try:
        publish_state()
    except Exception as error:  # a cache outage must not fail the change that committed
        logger.error("Matching Configuration state could not be published (%s)", type(error).__name__)


def publish_on_commit(*args, **kwargs) -> None:
    """post_save / post_delete of an override: publish once the change commits."""
    transaction.on_commit(_publish_quietly)


def warm_after_migrate(**kwargs) -> None:
    """post_migrate: publish the state so the first import of a process needs no query."""
    try:
        publish_state()
    except Exception:  # the table may not exist yet when only some apps are migrated
        logger.debug("Matching Configuration state not published after migrate", exc_info=True)


def state() -> dict:
    now = time.monotonic()
    memo = _memo["state"]
    if memo is not None and now - _memo["at"] < MEMO_SECONDS:
        return memo
    current = cache.get(STATE_KEY)
    if current is None:
        with transaction.atomic():  # a failed read must not leave the caller's (import's) transaction unusable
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
    logger.error("Matching Configuration: the %s step failed (%s); hashed with DefectDojo's own fields instead",
                 where, type(error).__name__)


# --------------------------------------------------------------------------------------------------
# Tools and their fields
# --------------------------------------------------------------------------------------------------

def default_fields(tool) -> list | None:
    """DefectDojo's hash fields for a tool (HASHCODE_FIELDS_PER_SCANNER), or None when it has none (legacy hash)."""
    fields = getattr(settings, "HASHCODE_FIELDS_PER_SCANNER", {}).get(tool)
    return list(fields) if fields is not None else None


def tool_key(test) -> str | None:
    """The tool a test's hash fields come from, resolved as Test.hash_code_fields does: test type name, then scan type."""
    table = getattr(settings, "HASHCODE_FIELDS_PER_SCANNER", {})
    name = test.test_type.name
    if name in table:
        return name
    if test.scan_type in table:
        return test.scan_type
    return None


def override_fields(test) -> list | None:
    """The override's hash fields for a test's tool, or None (DefectDojo's own); resolved once per test object."""
    memo = test.__dict__.get(_TEST_MEMO, _UNSET)
    if memo is not _UNSET:
        return memo
    key = tool_key(test)
    fields = state()["fields"].get(key) if key is not None else None
    test.__dict__[_TEST_MEMO] = fields
    return fields


def stored_override(tool) -> list | None:
    """A tool's override as the database has it now (not the cached state): what a review or save compares with."""
    return _models().MatchingOverride.objects.filter(scan_type=tool).values_list("hash_fields", flat=True).first()


def effective_fields(tool) -> list | None:
    """The hash fields a tool hashes with now: its override, else DefectDojo's."""
    fields = stored_override(tool)
    return list(fields) if fields is not None else default_fields(tool)


def algorithm_for(tool) -> str:
    """The Same Tool algorithm DefectDojo uses for a tool (DEDUPLICATION_ALGORITHM_PER_PARSER, legacy otherwise)."""
    return getattr(settings, "DEDUPLICATION_ALGORITHM_PER_PARSER", {}).get(tool, settings.DEDUPE_ALGO_LEGACY)


def allows_null_cwe(tool) -> bool:
    return getattr(settings, "HASHCODE_ALLOWS_NULL_CWE", {}).get(tool, True)


def allowed_fields() -> list:
    """The fields a hash may use: OSS's HASHCODE_ALLOWED_FIELDS that are Finding fields or OSS's computed ones."""
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    out = []
    for name in getattr(settings, "HASHCODE_ALLOWED_FIELDS", []):
        if name in COMPUTED_FIELDS:
            out.append(name)
            continue
        try:
            model_field = Finding._meta.get_field(name)
        except FieldDoesNotExist:
            continue
        if getattr(model_field, "concrete", False) and not model_field.is_relation:
            out.append(name)
    return out


def tool_names() -> list:
    """Every tool the page lists: the parsers DefectDojo registers and every tool its matching settings name."""
    from dojo.tools.factory import PARSERS  # noqa: PLC0415 -- the parser registry imports models

    names = set(PARSERS) | set(getattr(settings, "HASHCODE_FIELDS_PER_SCANNER", {})) | set(
        getattr(settings, "DEDUPLICATION_ALGORITHM_PER_PARSER", {}))
    return sorted(names, key=str.casefold)


# --------------------------------------------------------------------------------------------------
# The hook
# --------------------------------------------------------------------------------------------------

def _hash_from_fields(finding, hash_code_fields):
    """The body of Finding.compute_hash_code from ``hash_code_fields = self.test.hash_code_fields`` on, unchanged."""
    # Check if hash_code fields are found in the settings
    if not hash_code_fields:
        deduplicationLogger.debug(
            "No configuration for hash_code computation found; using default fields for " + ("dynamic" if finding.dynamic_finding else "static") + " scanners")
        return finding.compute_hash_code_legacy()

    # Check if all elements of HASHCODE_FIELDS_PER_SCANNER are in HASHCODE_ALLOWED_FIELDS
    if not (all(elem in settings.HASHCODE_ALLOWED_FIELDS for elem in hash_code_fields)):
        deduplicationLogger.debug(
            "compute_hash_code - configuration error: some elements of HASHCODE_FIELDS_PER_SCANNER are not in the allowed list HASHCODE_ALLOWED_FIELDS. "
            "Using default fields")
        return finding.compute_hash_code_legacy()

    # Make sure that we have a cwe if we need one
    if finding.cwe == 0 and not finding.test.hash_code_allows_null_cwe:
        deduplicationLogger.debug(
            "Cannot compute hash_code based on configured fields because cwe is 0 for finding of title '" + finding.title + "' found in file '" + str(finding.file_path)
            + "'. Fallback to legacy mode for this finding.")
        return finding.compute_hash_code_legacy()

    deduplicationLogger.debug("computing hash_code for finding id " + str(finding.id) + " based on: " + ", ".join(hash_code_fields))

    fields_to_hash = ""
    for hashcodeField in hash_code_fields:
        # Note: preserve this field label ("endpoints") for settings purposes through the Locations migration
        if hashcodeField == "endpoints":
            # For locations/endpoints, need to compute the field
            locations = finding.get_locations()
            fields_to_hash += locations
            deduplicationLogger.debug(hashcodeField + " : " + locations)
        elif hashcodeField == "vulnerability_ids":
            # For vulnerability_ids, need to compute the field
            my_vulnerability_ids = finding.get_vulnerability_ids()
            fields_to_hash += my_vulnerability_ids
            deduplicationLogger.debug(hashcodeField + " : " + my_vulnerability_ids)
        elif hashcodeField == "cwes":
            # For the CWE set (primary cwe + additional CWEs), need to compute the field
            my_cwes = finding.get_cwes()
            fields_to_hash += my_cwes
            deduplicationLogger.debug(hashcodeField + " : " + my_cwes)
        else:
            # Generically use the finding attribute having the same name, converts to str in case it's integer
            fields_to_hash += str(getattr(finding, hashcodeField))
            deduplicationLogger.debug(hashcodeField + " : " + str(getattr(finding, hashcodeField)))

    # Log the hash_code fields that are always included (but are not part of the hash_code_fields list as they are inserted downtstream in self.hash_fields)
    hash_code_fields_always = getattr(settings, "HASH_CODE_FIELDS_ALWAYS", [])
    for hashcodeField in hash_code_fields_always:
        if getattr(finding, hashcodeField):
            deduplicationLogger.debug(hashcodeField + " : " + str(getattr(finding, hashcodeField)))

    deduplicationLogger.debug("compute_hash_code - fields_to_hash = " + fields_to_hash)
    return finding.hash_fields(fields_to_hash)


def oss_hash_code(finding):
    """DefectDojo's hash_code for a finding: Finding.compute_hash_code without its hook."""
    # Check if all needed settings are defined
    if not hasattr(settings, "HASHCODE_FIELDS_PER_SCANNER") or not hasattr(settings, "HASHCODE_ALLOWS_NULL_CWE") or not hasattr(settings, "HASHCODE_ALLOWED_FIELDS"):
        deduplicationLogger.debug("no or incomplete configuration per hash_code found; using legacy algorithm")
        return finding.compute_hash_code_legacy()
    return _hash_from_fields(finding, finding.test.hash_code_fields)


def hash_with(finding, fields):
    """The hash a finding would get with ``fields`` (None: DefectDojo's own), without storing it."""
    if fields is None:
        return oss_hash_code(finding)
    return _hash_from_fields(finding, fields)


def compute_hash_code(finding):
    """FINDING_COMPUTE_HASH_METHOD: the override's fields for the finding's tool, else DefectDojo's hash unchanged."""
    try:
        fields = override_fields(finding.test)
    except OperationalError as error:
        if is_transient_db_conflict(error):
            raise
        _log_failure("configuration lookup", error)
        fields = None
    except Exception as error:
        _log_failure("configuration lookup", error)
        fields = None
    if fields is not None:
        try:
            return _hash_from_fields(finding, fields)
        except OperationalError as error:
            if is_transient_db_conflict(error):
                raise
            _log_failure("configured fields", error)
        except Exception as error:
            _log_failure("configured fields", error)
    return oss_hash_code(finding)


# --------------------------------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------------------------------

def clean_fields(tool, fields) -> list:
    """
    The fields a superuser chose for a tool, validated and in a stable order: DefectDojo's default fields first in
    their own order, then the others in HASHCODE_ALLOWED_FIELDS order (the order changes the hash). ValidationError
    when the tool cannot be configured, a field is not one OSS allows in a hash, the list is empty or CWE-only.
    """
    default = default_fields(tool)
    if default is None:
        raise ValidationError(_("DefectDojo has no per-tool hash fields for this tool, so they cannot be changed "
                                "here."))
    if not isinstance(fields, (list, tuple)) or not all(isinstance(name, str) for name in fields):
        raise ValidationError(_("Choose the hash fields from the list."))
    chosen = set(fields)
    if not chosen:
        raise ValidationError(_("Choose at least one hash field."))
    allowed = allowed_fields()
    unknown = sorted(chosen - set(allowed))
    if unknown:
        raise ValidationError(_("These are not fields a hash can use: %(fields)s.") % {"fields": ", ".join(unknown)})
    if chosen <= CWE_FIELDS:
        raise ValidationError(_("CWE fields cannot be the only criteria: add another field."))
    ordered = [name for name in default if name in chosen]
    ordered += [name for name in allowed if name in chosen and name not in ordered]
    return ordered


def fields_signature(tool) -> str:
    """What an acknowledgement is bound to: the tool and the fields it hashes with now."""
    text = f"{tool}|{stored_override(tool)}"
    return hashlib.sha256(text.encode()).hexdigest()


def make_ack(tool, fields) -> str:
    return signing.dumps({"tool": tool, "fields": fields, "sig": fields_signature(tool),
                          "nonce": secrets.token_urlsafe(16)}, salt=MATCHING_ACK_SALT)


def check_ack(token, tool, fields) -> str:
    """The nonce of an acknowledgement, if it is fresh and made for this tool, these fields and the current fields."""
    try:
        payload = signing.loads(token or "", salt=MATCHING_ACK_SALT, max_age=MATCHING_ACK_MAX_AGE)
    except signing.BadSignature as error:
        raise AckError from error
    if not isinstance(payload, dict):
        raise AckError
    nonce = payload.pop("nonce", None)
    if not nonce or payload != {"tool": tool, "fields": fields, "sig": fields_signature(tool)}:
        raise AckError
    return nonce


# --------------------------------------------------------------------------------------------------
# Rows of the page
# --------------------------------------------------------------------------------------------------

@dataclass
class ToolRow:
    name: str
    algorithm: str
    fields: list | None
    default: list | None
    customized: bool
    configurable: bool

    @property
    def field_count(self):
        return len(self.fields or [])


def rows() -> list[ToolRow]:
    overrides = load_state()["fields"]
    out = []
    for name in tool_names():
        default = default_fields(name)
        custom = overrides.get(name) if default is not None else None
        out.append(ToolRow(name=name, algorithm=algorithm_for(name), fields=custom if custom is not None else default,
                           default=default, customized=custom is not None, configurable=default is not None))
    return out


# --------------------------------------------------------------------------------------------------
# Findings of a tool
# --------------------------------------------------------------------------------------------------

def tool_q(tool) -> Q:
    """The findings whose hash fields come from ``tool`` (its test type name, or its scan type where the name is not listed)."""
    listed = list(getattr(settings, "HASHCODE_FIELDS_PER_SCANNER", {}))
    return Q(test__test_type__name=tool) | (Q(test__scan_type=tool) & ~Q(test__test_type__name__in=listed))


def tool_findings(tool):
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    return Finding.objects.filter(tool_q(tool))


def visible_findings(user):
    from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415 -- lazy import, avoids circular dependency

    return live(get_authorized_findings(Permissions.Finding_View, user=user))


def deduplication_enabled() -> bool:
    from dojo.models import System_Settings  # noqa: PLC0415 -- app registry

    return bool(System_Settings.objects.get().enable_deduplication)


def _hash_queryset(ids):
    """Findings loaded as manage.py dedupe loads them for hashing (its select_related and prefetches)."""
    from django.db.models import Prefetch  # noqa: PLC0415 -- only the hash paths need it

    from dojo.location.queries import location_prefetch_lookups  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.models import Finding  # noqa: PLC0415 -- app registry
    from dojo.vulnerability.queries import vulnerability_id_prefetch  # noqa: PLC0415 -- lazy import, avoids circular dependency

    return (Finding.objects.filter(id__in=ids)
            .select_related("test", "test__engagement", "test__engagement__product", "test__test_type")
            .prefetch_related(*location_prefetch_lookups(), vulnerability_id_prefetch(),
                              Prefetch("original_finding",
                                       queryset=Finding.objects.only("id", "duplicate_finding_id").order_by("-id")))
            .order_by("id"))


# --------------------------------------------------------------------------------------------------
# Review Impact (compute-only) and Save
# --------------------------------------------------------------------------------------------------

@dataclass
class Review:
    ok: bool = True
    unchanged: bool = False
    detail: str = ""
    counts: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    token: str = ""
    fields: list | None = None  # the proposed fields; None means DefectDojo's defaults


def proposed(tool, fields, *, reset=False) -> list | None:
    """The fields a change would store: None (no override) for a reset or for exactly DefectDojo's fields."""
    if reset:
        if default_fields(tool) is None:
            raise ValidationError(_("DefectDojo has no per-tool hash fields for this tool, so they cannot be changed "
                                    "here."))
        return None
    cleaned = clean_fields(tool, fields)
    return None if set(cleaned) == set(default_fields(tool)) else cleaned


def review(user, tool, fields, *, reset=False) -> Review:
    """
    Review Impact: what saving these fields would do, over the live findings of the tool the user may view. Nothing
    is written. The acknowledgement it returns is what ``save`` needs.
    """
    new = proposed(tool, fields, reset=reset)
    current_override = stored_override(tool)
    new_effective = new if new is not None else default_fields(tool)
    if new == current_override:
        return Review(unchanged=True, fields=new, detail=_(
            "This matches the configuration already in force, so there is nothing to apply."))
    scope = visible_findings(user).filter(tool_q(tool))
    algorithm = algorithm_for(tool)
    warnings = []
    try:
        with statement_timeout():
            in_scope = scope.count()
            without_uid = scope.filter(Q(unique_id_from_tool__isnull=True) | Q(unique_id_from_tool="")).count() if (
                algorithm in UNIQUE_ID_ALGORITHMS) else 0
            null_cwe = scope.filter(cwe=0).count() if not allows_null_cwe(tool) else 0
    except ReadTimeoutError:
        return Review(ok=False, fields=new, detail=_("The impact of this change could not be calculated."))
    would_change = None
    if in_scope <= MATCHING_PREVIEW_EXACT_MAX:
        would_change = 0
        ids = list(scope.order_by("id").values_list("id", flat=True))
        for start in range(0, len(ids), REHASH_CHUNK):
            for finding in _hash_queryset(ids[start:start + REHASH_CHUNK]):
                if hash_with(finding, new_effective) != finding.hash_code:
                    would_change += 1
    counts = {"in_scope": in_scope, "would_change": would_change, "exact_max": MATCHING_PREVIEW_EXACT_MAX,
              "without_unique_id": without_uid, "null_cwe": null_cwe}
    warnings.append(_("Changing which fields make up this tool's hash makes every hash already stored for it stale. "
                      "Until the recompute finishes, this tool's findings are hashed under two different definitions "
                      "and may not match each other. Existing duplicate links are not revisited."))
    if algorithm == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL:
        warnings.append(_("This tool deduplicates on the unique ID from the tool, so its hash does not decide Same "
                          "Tool matching; it is still what reimport and the stored hashes use."))
    if without_uid:
        if algorithm == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL:
            warnings.append(_("%(count)s visible findings of this tool have no unique ID from the tool, so they never "
                              "match under its Unique ID From Tool algorithm, whatever the hash fields are.")
                            % {"count": f"{without_uid:,}"})
        else:
            warnings.append(_("%(count)s visible findings of this tool have no unique ID from the tool, so they match "
                              "on these hash fields alone.") % {"count": f"{without_uid:,}"})
    if null_cwe:
        warnings.append(_("%(count)s visible findings of this tool have no CWE; DefectDojo hashes those with its legacy "
                          "fields whatever is chosen here (HASHCODE_ALLOWS_NULL_CWE).") % {"count": f"{null_cwe:,}"})
    if not deduplication_enabled():
        warnings.append(_("Deduplication is disabled in System Settings: the hashes are recomputed, and nothing is "
                          "deduplicated again."))
    return Review(counts=counts, warnings=warnings, fields=new, token=make_ack(tool, new), detail=_(
        "Findings are recomputed in batches in the background, archived ones included so they still match when "
        "restored; then the tool's findings that are not duplicates are deduplicated again."))


def save(user, tool, fields, token, *, reset=False):
    """Store the reviewed fields (or delete the override) and queue the rehash. Returns the RehashRun."""
    models = _models()
    new = proposed(tool, fields, reset=reset)
    nonce = check_ack(token, tool, new)
    if new == stored_override(tool):
        raise ValidationError(_("This matches the configuration already in force, so there is nothing to apply."))
    if not cache.add(MATCHING_ACK_USED_KEY.format(nonce=nonce), value=True, timeout=MATCHING_ACK_MAX_AGE):
        raise AckError
    with transaction.atomic(), pghistory.context(source=AUDIT_SOURCE, tool=tool):
        if new is None:
            models.MatchingOverride.objects.filter(scan_type=tool).delete()
        else:
            models.MatchingOverride.objects.update_or_create(
                scan_type=tool, defaults={"hash_fields": new, "updated_by": user if getattr(user, "pk", None) else None})
        return queue_rehash(tool, new, user)


# --------------------------------------------------------------------------------------------------
# The rehash
# --------------------------------------------------------------------------------------------------

ACTIVE = ("queued", "running")


class _StaleError(Exception):

    """The run was restarted by a newer save (or resumed elsewhere) while this task held it."""


def _batches(count) -> int:
    return math.ceil(count / REHASH_CHUNK)


def _dedupe_scope(tool):
    """The findings the second phase deduplicates again: live, not duplicates (manage.py dedupe excludes them too)."""
    return live(tool_findings(tool).filter(duplicate=False))


def _prune() -> None:
    """Rehash Progress keeps completed runs for an hour and failed runs for seven days."""
    models = _models()
    now = timezone.now()
    models.RehashRun.objects.filter(
        Q(status=models.RehashStatus.COMPLETED, finished__lt=now - timezone.timedelta(seconds=REHASH_KEEP_COMPLETED_SECONDS))
        | Q(status=models.RehashStatus.FAILED, finished__lt=now - timezone.timedelta(seconds=REHASH_KEEP_FAILED_SECONDS)),
    ).delete()


def _dispatch_on_commit(run) -> None:
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 -- celery app import order
    from dojo.pro.workflow.tasks import rehash_tool  # noqa: PLC0415 -- celery app import order

    run_id, generation = run.pk, run.generation
    transaction.on_commit(lambda: dojo_dispatch_task(rehash_tool, run_id, generation, force_async=True))


def queue_rehash(tool, fields, user):
    """
    One active run per tool: a save while a run is queued or running restarts that run with the new fields (a new
    generation, so the task of the replaced definition stops at its next batch); otherwise a new run. The task is
    queued on commit.
    """
    models = _models()
    _prune()
    values = {"hash_fields": fields, "status": models.RehashStatus.QUEUED, "phase": models.RehashPhase.HASH,
              "cursor": 0, "batches_done": 0, "batches_total": _batches(tool_findings(tool).count()), "hashed": 0,
              "changed": 0, "marked": 0, "error": "", "finished": None,
              "created_by": user if getattr(user, "pk", None) else None}
    active = models.RehashRun.objects.select_for_update().filter(
        scan_type=tool, kind=models.MatchingKind.SAME_TOOL, status__in=ACTIVE)
    run = active.first()
    if run is None:
        try:
            with transaction.atomic():
                run = models.RehashRun.objects.create(scan_type=tool, kind=models.MatchingKind.SAME_TOOL, **values)
        except IntegrityError:  # a concurrent save created the active run first: restart that one
            run = active.get()
        else:
            _dispatch_on_commit(run)
            return run
    models.RehashRun.objects.filter(pk=run.pk).update(generation=F("generation") + 1, **values)
    run.refresh_from_db()
    _dispatch_on_commit(run)
    return run


def resumable(run) -> bool:
    """A failed run, or one held by no task for longer than a task may hold it (its worker went away)."""
    models = _models()
    if run.status == models.RehashStatus.FAILED:
        return True
    return run.status in ACTIVE and (timezone.now() - run.updated).total_seconds() > REHASH_LOCK_SECONDS


def resume(run):
    """Queue a stopped run again from its last finished batch, while its fields are still the tool's fields."""
    models = _models()
    if not resumable(run):
        raise ValidationError(_("This run is not stopped, so there is nothing to resume."))
    if stored_override(run.scan_type) != run.hash_fields:
        raise ValidationError(_("The tool's hash fields changed after this run; that change has its own run."))
    try:
        with transaction.atomic():
            models.RehashRun.objects.filter(pk=run.pk).update(
                generation=F("generation") + 1, status=models.RehashStatus.QUEUED, error="", finished=None)
    except IntegrityError as error:
        raise ValidationError(_("Another run for this tool is queued or running.")) from error
    run.refresh_from_db()
    _dispatch_on_commit(run)
    return run


def _advance(run, generation, **changes) -> None:
    """Record one finished batch (in the batch's transaction); _StaleError when a newer generation took the run."""
    counters = {name: F(name) + changes.pop(name) for name in ("hashed", "changed", "marked") if name in changes}
    updated = _models().RehashRun.objects.filter(pk=run.pk, generation=generation).update(
        batches_done=F("batches_done") + 1, **counters, **changes)
    if not updated:
        raise _StaleError
    run.refresh_from_db()


def _set(run, generation, **changes) -> None:
    if not _models().RehashRun.objects.filter(pk=run.pk, generation=generation).update(**changes):
        raise _StaleError
    run.refresh_from_db()


def _hash_batch(run, ids, writer) -> int:
    from dojo.management.commands.dedupe import generate_hash_code  # noqa: PLC0415 -- OSS's own helper
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    changed = []
    for finding in _hash_queryset(ids):
        old = finding.hash_code
        generate_hash_code(finding)
        if finding.hash_code != old:
            changed.append(finding)
    if changed:
        if writer is None:
            Finding.objects.bulk_update(changed, ["hash_code"])
        else:
            writer(Finding, changed, ["hash_code"])
    return len(changed)


def _dedupe_batch(ids) -> int:
    from dojo.finding.deduplication import (  # noqa: PLC0415 -- circular import
        dedupe_batch_of_findings,
        get_finding_models_for_deduplication,
    )

    by_test: dict = {}
    for finding in get_finding_models_for_deduplication(ids):
        by_test.setdefault(finding.test_id, []).append(finding)
    marked = 0
    for loaded in by_test.values():
        findings = [f for f in loaded if not f.duplicate]
        if not findings:
            continue
        dedupe_batch_of_findings(findings)
        marked += sum(1 for f in findings if f.duplicate)
    return marked


def run_rehash(run_id, generation, *, max_chunks=None, chunk=None) -> dict:
    """
    One bounded task run of a rehash: at most ``max_chunks`` batches of ``chunk`` findings, each in its own transaction
    with its progress, so a run stopped anywhere resumes after its last finished batch. Phase one recomputes the
    hash_code of every finding of the tool (archived ones and duplicates too, so every stored hash follows one
    definition) with OSS's generate_hash_code; phase two, when deduplication is enabled, deduplicates the tool's live,
    non-duplicate findings again, one test at a time, through dedupe_batch_of_findings. Returns {"continue": True}
    when batches remain (the task queues its next run), {"completed": True}, {"failed": True} or {"skipped": reason}.
    """
    from dojo.finding.deduplication import hashcode_values_writer  # noqa: PLC0415 -- circular import

    models = _models()
    max_chunks = max_chunks or REHASH_MAX_CHUNKS
    chunk = chunk or REHASH_CHUNK
    lock_key = REHASH_LOCK_KEY.format(run=run_id)
    holder = secrets.token_hex(8)
    if not cache.add(lock_key, value=holder, timeout=REHASH_LOCK_SECONDS):
        return {"skipped": "running"}
    run = None
    try:
        run = models.RehashRun.objects.filter(pk=run_id).first()
        if run is None or run.generation != generation or run.status not in ACTIVE:
            return {"skipped": "stale"}
        store_state(load_state())  # this worker's memo may predate the save that queued the run
        if state()["fields"].get(run.scan_type) != run.hash_fields:
            return {"skipped": "stale"}
        tool = run.scan_type
        _set(run, generation, status=models.RehashStatus.RUNNING)
        writer = hashcode_values_writer if getattr(settings, "MASS_HASH_CODE_USE_SQL_WRITER", False) else None
        for _ in range(max_chunks):
            if run.phase == models.RehashPhase.HASH:
                ids = list(tool_findings(tool).filter(id__gt=run.cursor).order_by("id")
                           .values_list("id", flat=True)[:chunk])
                if not ids:
                    if not deduplication_enabled():
                        break
                    remaining = math.ceil(_dedupe_scope(tool).count() / chunk)
                    _set(run, generation, phase=models.RehashPhase.DEDUPE, cursor=0,
                         batches_total=run.batches_done + remaining)
                    continue
                with transaction.atomic(), pghistory.context(source=REHASH_SOURCE, tool=tool, rehash_run=run.pk):
                    changed = _hash_batch(run, ids, writer)
                    _advance(run, generation, cursor=ids[-1], hashed=len(ids), changed=changed)
            else:
                ids = list(_dedupe_scope(tool).filter(id__gt=run.cursor).order_by("id")
                           .values_list("id", flat=True)[:chunk])
                if not ids:
                    break
                with transaction.atomic(), pghistory.context(source=REHASH_SOURCE, tool=tool, rehash_run=run.pk):
                    marked = _dedupe_batch(ids)
                    _advance(run, generation, cursor=ids[-1], marked=marked)
        else:
            return {"continue": True, "batches_done": run.batches_done}
        _set(run, generation, status=models.RehashStatus.COMPLETED, finished=timezone.now(),
             batches_total=run.batches_done)
    except _StaleError:
        return {"skipped": "stale"}
    except Exception as error:  # the batch was rolled back; the run stays resumable from its last finished batch
        return _fail(run, generation, error)
    else:
        _record(run, {})
        return {"completed": True, "hashed": run.hashed, "changed": run.changed, "marked": run.marked}
    finally:
        if cache.get(lock_key) == holder:
            cache.delete(lock_key)


def _fail(run, generation, error) -> dict:
    """A failed batch was rolled back: keep the run at its last finished batch, failed, with the error type only."""
    models = _models()
    logger.error("Matching Configuration: a rehash batch failed (%s)", type(error).__name__)
    if run is None:
        return {"failed": True}
    if models.RehashRun.objects.filter(pk=run.pk, generation=generation).update(
            status=models.RehashStatus.FAILED, error=type(error).__name__[:200], finished=timezone.now()):
        run.refresh_from_db()
        _record(run, {"failed": True})
    return {"failed": True, "error": type(error).__name__}


def progress_rows():
    """Rehash Progress: active runs, completed ones for an hour, failed ones for seven days (newest first)."""
    models = _models()
    now = timezone.now()
    return list(models.RehashRun.objects.filter(
        Q(status__in=ACTIVE)
        | Q(status=models.RehashStatus.COMPLETED, finished__gte=now - timezone.timedelta(seconds=REHASH_KEEP_COMPLETED_SECONDS))
        | Q(status=models.RehashStatus.FAILED, finished__gte=now - timezone.timedelta(seconds=REHASH_KEEP_FAILED_SECONDS)),
    ).order_by("-created", "-id"))


def _record(run, outcome) -> None:
    from dojo.pro.diagnostics.constants import Source, Status, Trigger  # noqa: PLC0415 -- app registry
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415 -- app registry

    if outcome.get("failed"):
        status = Status.FAILED
        summary = f"Rehash of {run.scan_type} stopped after {run.batches_done:,} batches; it can be resumed"
    else:
        status = Status.SUCCESS
        summary = (f"{run.changed:,} of {run.hashed:,} {run.scan_type} findings got a new hash; "
                   f"{run.marked:,} marked as duplicates when deduplicated again")
    record_event(source=Source.SYSTEM, provider="Matching Configuration", operation="matching_configuration.rehash",
                 status=status, trigger=Trigger.UI, started_at=run.created, actor=run.created_by, summary=summary,
                 detail={"run_id": run.pk, "tool": run.scan_type, "hashed": run.hashed, "changed": run.changed,
                         "marked": run.marked, "batches_done": run.batches_done, "error": run.error})
