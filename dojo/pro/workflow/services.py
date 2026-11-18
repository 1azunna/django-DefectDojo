"""
Mitigation Policies: saving, the default, and a finding's policy.

A policy is guidance. Nothing here reads or writes a finding's status, SLA dates or risk acceptance: it writes only
the ``FindingMitigationPolicy`` side table. The default is applied to findings without a policy, never over one:
rows are inserted with ``ignore_conflicts`` on the finding's primary key, so a policy chosen by a person (or by a
rule) is never replaced, even by a backfill running at the same moment.
"""
from __future__ import annotations

import logging

from django.core.cache import cache
from django.db import transaction

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.archived import live
from dojo.pro.diagnostics.constants import Trigger
from dojo.pro.workflow.constants import APPLY_CHUNK, APPLY_LOCK_KEY, APPLY_LOCK_SECONDS, APPLY_MAX_CHUNKS

logger = logging.getLogger(__name__)


def default_policy_id() -> int | None:
    from dojo.pro.workflow.models import MitigationPolicy  # noqa: PLC0415 -- app registry

    return MitigationPolicy.objects.filter(is_default=True).values_list("id", flat=True).first()


def save_policy(policy) -> bool:
    """
    Save a policy. When it is (or becomes) the default, the previous default is cleared in the same transaction.

    Returns True when the policy became the default with this save; the backfill of findings without a policy is
    then queued once the transaction commits.
    """
    from dojo.pro.workflow import tasks  # noqa: PLC0415 -- celery app import order
    from dojo.pro.workflow.models import MitigationPolicy  # noqa: PLC0415 -- app registry

    with transaction.atomic():
        was_default = bool(policy.pk) and MitigationPolicy.objects.filter(pk=policy.pk, is_default=True).exists()
        if policy.is_default:
            # Row locks serialize two concurrent "make default" saves; the partial unique constraint backs this up.
            previous = list(MitigationPolicy.objects.select_for_update().filter(is_default=True)
                            .exclude(pk=policy.pk).values_list("id", flat=True))
            MitigationPolicy.objects.filter(id__in=previous).update(is_default=False)
        policy.save()
    became_default = policy.is_default and not was_default
    if became_default:
        transaction.on_commit(lambda: dojo_dispatch_task(tasks.apply_default_policy, trigger=str(Trigger.UI), force_async=True))
    return became_default


def delete_policy(policy) -> None:
    """Delete a policy. Its findings' rows go with it (CASCADE): those findings have no policy afterwards."""
    policy.delete()


def set_finding_policy(finding, policy, user) -> bool:
    """Set (or, with ``policy=None``, clear) one finding's policy. Returns whether anything changed."""
    from dojo.pro.workflow.models import FindingMitigationPolicy  # noqa: PLC0415 -- app registry

    current = FindingMitigationPolicy.objects.filter(finding_id=finding.id).first()
    if policy is None:
        if current is None:
            return False
        current.delete()
        return True
    if current is not None and current.policy_id == policy.id:
        return False
    FindingMitigationPolicy.objects.update_or_create(finding_id=finding.id,
                                                     defaults={"policy": policy, "set_by": user})
    return True


def apply_default_to_findings(finding_ids) -> int:
    """Give the default policy to those of these findings that have none. Returns the number of rows written."""
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    ids = sorted({int(i) for i in finding_ids})
    policy_id = default_policy_id()
    if not ids or policy_id is None:
        return 0
    written = 0
    for start in range(0, len(ids), APPLY_CHUNK):
        chunk = ids[start:start + APPLY_CHUNK]
        missing = list(live(Finding.objects.filter(id__in=chunk, pro_mitigation_policy__isnull=True))
                       .values_list("id", flat=True))
        written += _insert(missing, policy_id)
    return written


def _insert(finding_ids, policy_id) -> int:
    from dojo.pro.workflow.models import FindingMitigationPolicy  # noqa: PLC0415 -- app registry

    if not finding_ids:
        return 0
    created = FindingMitigationPolicy.objects.bulk_create(
        [FindingMitigationPolicy(finding_id=fid, policy_id=policy_id) for fid in finding_ids],
        batch_size=APPLY_CHUNK, ignore_conflicts=True)
    return len(created)


def backfill_default(max_chunks=APPLY_MAX_CHUNKS, chunk=APPLY_CHUNK, after_id=0) -> dict:
    """
    Give the default policy to findings without one, at most ``max_chunks`` x ``chunk`` findings with an id above
    ``after_id`` per call. Returns {"written", "complete", "last_id"}; an incomplete run is continued from
    ``last_id`` (``tasks.apply_default_policy`` queues that run itself).

    Walks findings by id (keyset), reading the default again for every chunk, so a default changed part-way is used
    for the rest. One run at a time: a run that finds another one going returns ``{"skipped": "already running"}``.
    """
    from dojo.models import Finding  # noqa: PLC0415 -- app registry

    if not cache.add(APPLY_LOCK_KEY, value=True, timeout=APPLY_LOCK_SECONDS):
        return {"skipped": "already running"}
    try:
        written, last, complete = 0, after_id, False
        for _ in range(max_chunks):
            policy_id = default_policy_id()
            if policy_id is None:
                complete = True
                break
            # Archived findings are skipped (P3 3.7); the nightly run gives them the default once restored.
            ids = list(live(Finding.objects.filter(id__gt=last, pro_mitigation_policy__isnull=True))
                       .order_by("id").values_list("id", flat=True)[:chunk])
            if not ids:
                complete = True
                break
            written += _insert(ids, policy_id)
            last = ids[-1]
        return {"written": written, "complete": complete, "last_id": last}
    finally:
        cache.delete(APPLY_LOCK_KEY)
