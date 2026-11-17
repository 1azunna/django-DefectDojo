"""Celery tasks of the attack surface app."""
from dojo.celery import app
from dojo.pro.read_only import ProTask


@app.task(base=ProTask)
def capture_images(product_id, images, **kwargs):
    """The import hook's work: record the scan's images for the asset (``services.record_images``)."""
    from dojo.pro.attack_surface import services  # noqa: PLC0415 -- celery app import order

    return services.record_images(product_id, images)
