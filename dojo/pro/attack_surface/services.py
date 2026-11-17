"""
Changes made from the attack surface pages. Each one checks the permission on every object it touches and goes
through the OSS helpers (``LocationFindingReference.set_status``, ``URL.get_or_create_from_object``,
``Location.associate_with_product`` / ``associate_with_finding``); nothing here writes a reference row directly.
"""
from dataclasses import dataclass

from django.db import transaction
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.location.models import Location, LocationFindingReference, LocationProductReference
from dojo.location.queries import get_authorized_location_finding_reference, locations_shared_outside
from dojo.location.status import FindingLocationStatus
from dojo.models import Finding
from dojo.pro.attack_surface import queries
from dojo.pro.attack_surface.constants import MAX_BULK_FINDINGS


@dataclass(frozen=True)
class BulkStatusResult:
    updated: int  # reference rows whose status was set
    skipped: int  # finding ids refused: not the user's to edit, or with no reference to the location


def set_reference_status(user, location, finding_ids, status):
    """
    Set the status of ``location``'s references on the findings named by ``finding_ids`` (Pro's "Reference Status"
    bulk action on the Affected Open Findings table). A finding counts only when the user may edit it
    (Finding_Edit) and its reference rows (Location_Edit through the OSS reference filter); every other id is
    skipped, and a skipped id is never told apart from one that does not exist. At most MAX_BULK_FINDINGS ids.
    """
    status = FindingLocationStatus(status)
    named = list(dict.fromkeys(finding_ids))
    requested = named[:MAX_BULK_FINDINGS]
    editable = queries.permitted_finding_ids(user, Permissions.Finding_Edit, requested)
    references = get_authorized_location_finding_reference(
        Permissions.Location_Edit,
        LocationFindingReference.objects.filter(location=location, finding_id__in=editable),
        user,
    ).order_by("id")
    now = timezone.now()
    touched = set()
    updated = 0
    with transaction.atomic():
        for reference in references.select_for_update(of=("self",)):
            reference.set_status(status, user, now)
            touched.add(reference.finding_id)
            updated += 1
    return BulkStatusResult(updated=updated, skipped=len(named) - len(touched))


class RenameRefusedError(Exception):

    """The URL is also recorded by an asset the user cannot edit, so its value is not the user's to change."""


def create_url(user, url, *, products=(), findings=(), tags=()):
    """
    Record ``url`` (an unsaved, validated URL) and tie it to ``products`` and ``findings``, which the caller has
    resolved through ``queries.addable_products`` / ``queries.editable_findings``. A URL with the same value is
    reused (OSS deduplicates locations globally). Tags are added, never replaced: the row may be shared.
    """
    from dojo.url.models import URL  # noqa: PLC0415 -- lazy import, avoids circular dependency

    with transaction.atomic():
        url = URL.get_or_create_from_object(url)
        for product in products:
            url.location.associate_with_product(product)
        for finding in findings:
            url.location.associate_with_finding(finding)
        if tags:
            url.location.tags.add(*tags)
    return url


def update_url(user, url, *, renamed, products, findings, tags):
    """
    Save the edited ``url`` and set its references within the user's reach: references to assets the user may edit
    (``queries.editable_products``) and findings the user may edit (``queries.editable_findings``) are added or
    removed to match ``products`` / ``findings``; references on anything else are left as they are. A renamed value
    is refused (RenameRefusedError) while an asset the user cannot edit also records the URL; Django's
    ValidationError is raised when the new value is already another URL's.
    """
    location = url.location
    editable_products = queries.editable_products(user)
    shared = locations_shared_outside(Location.objects.filter(pk=location.pk), editable_products).exists()
    if renamed and shared:
        raise RenameRefusedError
    with transaction.atomic():
        if renamed:
            url.save()
        wanted_products = {product.pk for product in products}
        current_products = set(LocationProductReference.objects.filter(location=location, product__in=editable_products)
                               .values_list("product_id", flat=True))
        for product in products:
            if product.pk not in current_products:
                location.associate_with_product(product)
        for product_id in current_products - wanted_products:
            location.disassociate_from_product(editable_products.get(pk=product_id))
        editable_findings = queries.editable_findings(user)
        wanted_findings = {finding.pk for finding in findings}
        current_findings = set(LocationFindingReference.objects.filter(location=location, finding__in=editable_findings)
                               .values_list("finding_id", flat=True))
        for finding in findings:
            if finding.pk not in current_findings:
                location.associate_with_finding(finding)
        for finding in Finding.objects.filter(pk__in=current_findings - wanted_findings):
            location.disassociate_from_finding(finding)
        if shared:
            location.tags.add(*tags)
        else:
            location.tags.set(tags)
    return url
