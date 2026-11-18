"""
Keep priorities current without touching OSS code paths.

* After every import (``dojo.pro.hooks``): one Celery task projects EPSS/KEV onto the landed findings and
  scores them.
* After a finding is saved outside an import (UI/API edit, manual creation): the finding's asset is queued
  for one debounced recalculation (``tasks.schedule_product_recalculation``: at most one task per asset per
  30 s, whatever the number of saves).
* After an asset is saved: when its business attributes changed, the same debounced recalculation; and, while it
  is on the default SLA configuration, one Criticality to SLA check (``tasks.apply_criticality_sla``).
* After a risk-based SLA setting or configuration changes: the hook's state is published once the change commits.
Nothing here computes in the request; each handler costs one cache operation or one queued task.
"""
import logging

from django.core.cache import cache
from django.db import transaction

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.hooks import import_in_progress
from dojo.pro.prioritization.reachability import is_scanner_source

logger = logging.getLogger(__name__)

IMPORT_TASK_CHUNK = 5000
ASSET_FIELDS = ("business_criticality", "user_records", "revenue", "external_audience", "internet_accessible")


def on_import(event):
    """Post-import hook: score the findings the scan created, reactivated or left in place."""
    from dojo.pro.prioritization.tasks import process_import  # noqa: PLC0415 -- celery app import order

    finding_ids = sorted({*event.new_finding_ids, *event.reactivated_finding_ids, *event.untouched_finding_ids})
    # Scanner reachability rides along only for the scan types the reachability table maps (the source name).
    scanner = is_scanner_source(event.scan_type)
    # One task per IMPORT_TASK_CHUNK ids keeps task payloads small on very large scans.
    for start in range(0, len(finding_ids), IMPORT_TASK_CHUNK):
        chunk = finding_ids[start:start + IMPORT_TASK_CHUNK]
        if not scanner:
            transaction.on_commit(lambda chunk=chunk: dojo_dispatch_task(process_import, chunk))
            continue
        # Per finding of this chunk: its value, or None when the scan reported it without reachability. A finding
        # the pass recorded nothing for is left out, so the task never treats it as reported without evidence.
        reachability = {fid: event.reachability[fid] for fid in chunk if fid in event.reachability}
        transaction.on_commit(lambda chunk=chunk, reachability=reachability: dojo_dispatch_task(
            process_import, chunk, test_id=event.test_id, scan_type=event.scan_type, reimport=event.reimport,
            reachability=reachability))


def _product_id_for_test(test_id):
    # Not cached: an engagement can move to another asset, and a per-process cache would go stale in
    # the other workers. Imports never reach here (see import_in_progress), so this is one query per edit.
    from dojo.models import Test  # noqa: PLC0415 -- app registry

    return Test.objects.filter(id=test_id).values_list("engagement__product_id", flat=True).first()


def _product_id_of(finding):
    test = finding._state.fields_cache.get("test")
    if test is not None:
        engagement = test._state.fields_cache.get("engagement")
        if engagement is not None:
            return engagement.product_id
    return _product_id_for_test(finding.test_id)


def finding_saved(sender, instance, created, **kwargs):
    if kwargs.get("raw") or not instance.test_id:
        return
    if import_in_progress():  # the post-import hook schedules this asset once the import is done
        return
    from dojo.pro.prioritization.tasks import schedule_product_recalculation  # noqa: PLC0415

    try:
        product_id = _product_id_of(instance)
        transaction.on_commit(lambda: schedule_product_recalculation(product_id))
    except Exception:  # never break a finding save over a priority refresh
        logger.exception("Could not queue priority recalculation for finding %s", instance.pk)


def _asset_signature(product):
    return "|".join(str(getattr(product, name)) for name in ASSET_FIELDS)


def product_saved(sender, instance, created, **kwargs):
    if kwargs.get("raw") or created:
        return
    from dojo.pro.prioritization.tasks import schedule_product_recalculation  # noqa: PLC0415

    key = f"pro_prio_asset_sig:{instance.pk}"
    signature = _asset_signature(instance)
    try:
        if cache.get(key) == signature:
            return
        cache.set(key, signature, timeout=None)
        transaction.on_commit(lambda: schedule_product_recalculation(instance.pk))
    except Exception:
        logger.exception("Could not queue priority recalculation for asset %s", instance.pk)


def product_saved_for_sla(sender, instance, created, **kwargs):
    """Criticality to SLA: an asset on the default SLA configuration may belong on its band's (dispatch only)."""
    if kwargs.get("raw"):
        return
    from dojo.pro.prioritization import sla  # noqa: PLC0415 -- app registry
    from dojo.pro.prioritization.tasks import apply_criticality_sla  # noqa: PLC0415 -- celery app import order

    try:  # never break an asset save over a Criticality to SLA check
        if instance.sla_configuration_id != sla.default_sla_configuration_id() or not instance.business_criticality:
            return
        product_id = instance.pk
        transaction.on_commit(lambda: dojo_dispatch_task(apply_criticality_sla, product_ids=[product_id],
                                                         trigger="system"))
    except Exception:
        logger.exception("Could not queue the Criticality to SLA check for asset %s", instance.pk)


def risk_sla_changed(sender, **kwargs):
    if kwargs.get("raw"):
        return
    from dojo.pro.prioritization import sla  # noqa: PLC0415 -- app registry

    sla.publish_on_commit()
