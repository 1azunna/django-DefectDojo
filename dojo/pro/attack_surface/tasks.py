"""
Celery tasks of the attack surface app.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-ai-governance-nightly  dojo.pro.attack_surface.tasks.evaluate_ai_governance  crontab(hour=6, minute=0)
"""
import logging

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def capture_images(product_id, images, **kwargs):
    """The import hook's work: record the scan's images for the asset (``services.record_images``)."""
    from dojo.pro.attack_surface import services  # noqa: PLC0415 -- celery app import order

    return services.record_images(product_id, images)


@app.task(base=ProTask)
def capture_sbom_support(product_id, test_id, user_id, scan_type, name, payload, **kwargs):
    """
    The import hook's SBOM work: read the report's component support metadata (``sbom``) and record it on the asset's
    Organization's Dependency records (``services.record_sbom_support``). A report that cannot be read safely records
    nothing.
    """
    from dojo.pro.attack_surface import sbom, services  # noqa: PLC0415 -- celery app import order

    try:
        components = sbom.parse(sbom.decode_payload(payload), scan_type, name)
    except sbom.SbomError as exc:
        logger.warning("SBOM support metadata: the report of test %s was not read: %s", test_id, exc)
        return None
    return services.record_sbom_support(product_id, test_id, user_id, components)


@app.task(base=ProTask)
def evaluate_ai_governance(product_ids=None, user_id=None, **kwargs):
    """Fan out one AI governance evaluation per asset (``product_ids``, or every asset with something to decide)."""
    from dojo.pro.attack_surface import governance  # noqa: PLC0415 -- celery app import order

    ids = governance.assets_to_evaluate(product_ids)
    for product_id in ids:
        dojo_dispatch_task(evaluate_ai_governance_asset, product_id, user_id, force_async=True)
    return len(ids)


@app.task(base=ProTask)
def evaluate_ai_governance_asset(product_id, user_id=None, **kwargs):
    """Decide one asset's AI packages, store the verdicts and raise or close its AI Governance findings."""
    from dojo.models import Product  # noqa: PLC0415 -- celery app import order
    from dojo.pro.attack_surface import governance  # noqa: PLC0415 -- celery app import order

    product = Product.objects.filter(id=product_id).first()
    user = governance.run_user(user_id)
    if product is None or user is None:
        logger.info("AI governance: skipped asset %s (asset or user missing)", product_id)
        return None
    result = governance.evaluate_asset(product, user)
    return None if result is None else {"new": result.new, "closed": result.closed, "untouched": result.untouched}
