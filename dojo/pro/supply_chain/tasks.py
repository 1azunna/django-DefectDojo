"""
Celery tasks of the supply chain app.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-supply-chain-nightly  dojo.pro.supply_chain.tasks.sync_supply_chain_feed  crontab(hour=3, minute=30)
"""
import logging

from django.core.cache import cache

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.read_only import ProTask
from dojo.pro.supply_chain.constants import EVALUATION_BATCH, SYNC_LOCK_KEY, SYNC_LOCK_SECONDS

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def sync_supply_chain_feed(**kwargs):
    """Sync the chosen ecosystems of the OSSF feed (one run at a time), then dispatch the evaluation of every asset."""
    from dojo.pro.supply_chain import feed, services  # noqa: PLC0415 -- celery app import order
    from dojo.pro.supply_chain.models import SupplyChainSettings  # noqa: PLC0415 -- celery app import order

    if not services.available():
        logger.info("Supply chain sync skipped: Supply Chain Security is off")
        return None
    if not cache.add(SYNC_LOCK_KEY, value=True, timeout=SYNC_LOCK_SECONDS):
        logger.info("Supply chain sync already running")
        return None
    try:
        outcome = feed.sync(SupplyChainSettings.load().ecosystems)
    finally:
        cache.delete(SYNC_LOCK_KEY)
    dojo_dispatch_task(evaluate_supply_chain, user_id=None, force_async=True)
    return outcome


@app.task(base=ProTask)
def evaluate_supply_chain(product_ids=None, user_id=None, **kwargs):
    """Fan out the evaluation of the assets (``product_ids``, or every asset with something to check) in batches."""
    from dojo.pro.supply_chain import evaluation, services  # noqa: PLC0415 -- celery app import order

    if not services.available():
        return 0
    ids = evaluation.assets_to_evaluate(product_ids)
    for start in range(0, len(ids), EVALUATION_BATCH):
        dojo_dispatch_task(evaluate_supply_chain_assets, ids[start:start + EVALUATION_BATCH], user_id,
                           force_async=True)
    return len(ids)


@app.task(base=ProTask)
def evaluate_supply_chain_assets(product_ids, user_id=None, **kwargs):
    """Raise or close the Supply Chain Security findings of each asset; {product id: import counts or None}."""
    from dojo.models import Product  # noqa: PLC0415 -- celery app import order
    from dojo.pro.supply_chain import evaluation, services  # noqa: PLC0415 -- celery app import order

    if not services.available():
        return {}
    user = evaluation.run_user(user_id)
    if user is None:
        logger.info("Supply chain evaluation skipped: no active superuser to attribute findings to")
        return {}
    outcome = {}
    for product in Product.objects.filter(id__in=product_ids).order_by("id"):
        result = evaluation.evaluate_asset(product, user)
        outcome[product.id] = (None if result is None
                               else {"new": result.new, "closed": result.closed, "untouched": result.untouched})
    return outcome
