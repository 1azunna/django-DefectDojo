"""
Keep actions current without touching OSS code paths: after an import (``dojo.pro.hooks``) and after a finding
is saved or deleted (closed, reopened, risk accepted, edited), the asset is queued for one debounced regroup
(``tasks.schedule_product_regroup``). Each handler costs one cache operation; nothing is computed in the request.
"""
import logging
from functools import lru_cache

from django.db import transaction

logger = logging.getLogger(__name__)


def on_import(event):
    from dojo.pro.remediation.tasks import schedule_product_regroup  # noqa: PLC0415 -- celery app import order

    product_id = event.product_id
    transaction.on_commit(lambda: schedule_product_regroup(product_id))


@lru_cache(maxsize=4096)
def _product_id_for_test(test_id):
    from dojo.models import Test  # noqa: PLC0415 -- app registry

    return Test.objects.filter(id=test_id).values_list("engagement__product_id", flat=True).first()


def _product_id_of(finding):
    test = finding._state.fields_cache.get("test")
    if test is not None:
        engagement = test._state.fields_cache.get("engagement")
        if engagement is not None:
            return engagement.product_id
    return _product_id_for_test(finding.test_id)


def finding_changed(sender, instance, **kwargs):
    if kwargs.get("raw") or not instance.test_id:
        return
    from dojo.pro.remediation.tasks import schedule_product_regroup  # noqa: PLC0415

    try:
        product_id = _product_id_of(instance)
        transaction.on_commit(lambda: schedule_product_regroup(product_id))
    except Exception:  # never break a finding save over a regroup
        logger.exception("Could not queue a remediation regroup for finding %s", instance.pk)
