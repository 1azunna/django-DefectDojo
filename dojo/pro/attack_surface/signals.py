"""The import hook: record the container image a Trivy, Grype or Anchore scan ran on (in the background)."""
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.attack_surface.constants import IMAGE_SCAN_TYPES


def on_import(event):
    """
    Post-import hook (``hooks.register_post_import``; it runs once the import has committed, isolated from the import
    and from the other handlers): hand the scan's images to ``tasks.capture_images`` for the test's asset. Scans of
    other types, and scans that reported no image, dispatch nothing.
    """
    from dojo.pro.attack_surface.tasks import capture_images  # noqa: PLC0415 -- celery app import order

    if event.scan_type not in IMAGE_SCAN_TYPES or not event.images:
        return
    images = [{"image": dict(entry["image"]), "finding_ids": list(entry["finding_ids"])} for entry in event.images]
    dojo_dispatch_task(capture_images, event.product_id, images)
