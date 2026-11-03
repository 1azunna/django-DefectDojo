"""
Keep actions current without touching OSS code paths: after an import (``dojo.pro.hooks``), after a finding
is saved or deleted (closed, reopened, risk accepted, edited) and after an engagement moves to another asset, the
asset is queued for one debounced regroup
(``tasks.schedule_product_regroup``). Each handler costs one cache operation; nothing is computed in the request.
"""
import logging

from django.db import transaction

from dojo.pro.hooks import import_in_progress

logger = logging.getLogger(__name__)


def on_import(event):
    from dojo.pro.remediation.tasks import schedule_product_regroup  # noqa: PLC0415 -- celery app import order

    product_id = event.product_id
    transaction.on_commit(lambda: schedule_product_regroup(product_id))


def on_risk_recalculated(product_ids):
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415
    from dojo.pro.diagnostics.constants import Trigger  # noqa: PLC0415
    from dojo.pro.remediation.tasks import (  # noqa: PLC0415
        PRODUCT_DEBOUNCE_SECONDS,
        regroup_all,
        regroup_products,
    )

    clean_ids = list(dict.fromkeys(int(pid) for pid in product_ids)) if product_ids else []
    if not clean_ids:
        return
    # force_async: a block_execution user would otherwise run the regroup inline, inside the caller's transaction.
    if len(clean_ids) <= 5000:
        dojo_dispatch_task(regroup_products, clean_ids, trigger=Trigger.AUTO, countdown=PRODUCT_DEBOUNCE_SECONDS,
                           force_async=True)
    else:
        dojo_dispatch_task(regroup_all, trigger=Trigger.AUTO, countdown=PRODUCT_DEBOUNCE_SECONDS, force_async=True)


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


def engagement_loaded(sender, instance, **kwargs):
    """Remember the asset an engagement was loaded with (no query: a deferred product_id is left alone)."""
    instance._pro_rem_product_id = instance.__dict__.get("product_id")


def engagement_saved(sender, instance, **kwargs):
    """
    OSS lets an engagement move to another asset; its findings change asset without a finding save. Regroup both
    assets so the old asset's actions drop the findings and the new asset's actions take them.
    """
    if kwargs.get("raw") or kwargs.get("created"):
        return
    old, new = getattr(instance, "_pro_rem_product_id", None), instance.__dict__.get("product_id")
    instance._pro_rem_product_id = new
    if old is None or new is None or old == new:
        return
    from dojo.pro.remediation.tasks import schedule_product_regroup  # noqa: PLC0415

    try:
        transaction.on_commit(lambda: [schedule_product_regroup(pid) for pid in (old, new)])
    except Exception:  # never break an engagement save over a regroup
        logger.exception("Could not queue a remediation regroup for engagement %s", instance.pk)


def finding_changed(sender, instance, **kwargs):
    if kwargs.get("raw") or not instance.test_id:
        return
    if import_in_progress():  # the post-import hook schedules this asset once the import is done
        return
    from dojo.pro.remediation.tasks import schedule_product_regroup  # noqa: PLC0415

    try:
        product_id = _product_id_of(instance)
        transaction.on_commit(lambda: schedule_product_regroup(product_id))
    except Exception:  # never break a finding save over a regroup
        logger.exception("Could not queue a remediation regroup for finding %s", instance.pk)
