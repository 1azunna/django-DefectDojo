"""
The import hook: record the container image a Trivy, Grype or Anchore scan ran on, and the component support metadata
a CycloneDX or SPDX report carries (both in the background).
"""
import base64
import zlib

from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.attack_surface.constants import IMAGE_SCAN_TYPES
from dojo.pro.attack_surface.sbom import SCAN_TYPES as SBOM_SCAN_TYPES


def on_import(event):
    """
    Post-import hook (``hooks.register_post_import``; it runs once the import has committed, isolated from the import
    and from the other handlers): hand the scan's images to ``tasks.capture_images`` and an SBOM's report (compressed:
    the Celery serializer is JSON) to ``tasks.capture_sbom_support`` for the test's asset. Scans of other types, and
    scans that reported no image or kept no report, dispatch nothing.
    """
    from dojo.pro.attack_surface.tasks import capture_images, capture_sbom_support  # noqa: PLC0415 -- celery app import order

    if event.scan_type in IMAGE_SCAN_TYPES and event.images:
        images = [{"image": dict(entry["image"]), "finding_ids": list(entry["finding_ids"])} for entry in event.images]
        dojo_dispatch_task(capture_images, event.product_id, images)
    if event.scan_type in SBOM_SCAN_TYPES and event.scan_report:
        payload = base64.b64encode(zlib.compress(event.scan_report)).decode("ascii")
        dojo_dispatch_task(capture_sbom_support, event.product_id, event.test_id, event.user_id, event.scan_type,
                           event.scan_report_name, payload)
