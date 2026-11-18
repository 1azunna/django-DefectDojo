"""Hooks of the compliance app into OSS flows (registered in apps.py)."""
from django.db import transaction

from dojo.celery_dispatch import dojo_dispatch_task


def on_import(event):
    """Post-import hook: re-evaluate the imported asset's scan cadence. Only dispatches."""
    from dojo.pro.compliance.tasks import evaluate_scan_cadence_for_product  # noqa: PLC0415 -- celery app import order

    product_id = event.product_id
    transaction.on_commit(lambda: dojo_dispatch_task(evaluate_scan_cadence_for_product, product_id=product_id))


def policy_saved(policy_id):
    """After a policy is created or changed: evaluate it once the change is committed. Only dispatches."""
    from dojo.pro.compliance.tasks import evaluate_scan_cadence_policy  # noqa: PLC0415 -- celery app import order

    transaction.on_commit(lambda: dojo_dispatch_task(evaluate_scan_cadence_policy, policy_id=policy_id))
