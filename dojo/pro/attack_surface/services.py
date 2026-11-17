"""
Changes made from the attack surface pages. Each one checks the permission on every object it touches. Location
changes go through the OSS helpers (``LocationFindingReference.set_status``, ``URL.get_or_create_from_object``,
``Location.associate_with_product`` / ``associate_with_finding``); nothing here writes an OSS reference row directly.
Dependency changes write only the Pro side tables (``models``).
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
from dojo.pro.attack_surface.constants import MAX_BULK_DEPENDENCIES, MAX_BULK_FINDINGS
from dojo.pro.attack_surface.models import Dependency, DependencyAsset, DependencyFinding, identity_hash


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


# --------------------------------------------------------------------------------------------------
# Dependencies
# --------------------------------------------------------------------------------------------------

SUPPORT_FIELDS = ("supplier_name", "supplier_url", "support_level", "end_of_support_date")


@dataclass(frozen=True)
class SupportResult:
    updated: int  # dependencies whose support metadata was set
    skipped: int  # dependencies refused: not seen, not the user's to change, or past the cap


def _record(identity):
    """The Dependency row of ``identity``, created when there is none (locked for the rest of the transaction)."""
    fields = dict(zip(("purl_type", "namespace", "name", "version", "qualifiers", "subpath"), identity, strict=True))
    record, _created = Dependency.objects.select_for_update().get_or_create(identity_hash=identity_hash(*identity),
                                                                            defaults=fields)
    return record


def _set_support(record, user, support, now):
    for name in SUPPORT_FIELDS:
        value = support.get(name)
        if value not in {None, ""}:
            setattr(record, name, value)
    record.support_updated_at = now
    record.support_updated_by = user


def set_support_metadata(user, identities, support):
    """
    Pro's "Set Support Metadata" bulk action: the non-empty fields of ``support`` on each dependency of
    ``identities`` (six pURL parts each) that the user sees, whose fields are the user's (``owned``) and that the user
    holds Location_Edit on (``queries.permitted_dependency_keys``). A derived dependency gets its Dependency row here.
    Every other identity is skipped, and a skipped one is never told apart from one that does not exist. At most
    MAX_BULK_DEPENDENCIES identities.
    """
    named = list(dict.fromkeys(tuple(identity) for identity in identities))
    rows = queries.dependency_rows_for(user, named[:MAX_BULK_DEPENDENCIES])
    permitted = queries.permitted_dependency_keys(user, Permissions.Location_Edit,
                                                  [row for row in rows.values() if row["owned"]])
    now = timezone.now()
    updated = 0
    with transaction.atomic():
        for key in sorted(permitted):
            record = _record(rows[key]["identity"])
            _set_support(record, user, support, now)
            record.save()
            updated += 1
    return SupportResult(updated=updated, skipped=len(named) - updated)


def _tie(record, products, findings):
    """Tie ``record`` to ``products`` and ``findings``; a finding's asset is tied too (as OSS associate_with_finding)."""
    product_ids = {product.pk for product in products} | {finding.test.engagement.product_id for finding in findings}
    for product_id in product_ids:
        DependencyAsset.objects.get_or_create(dependency=record, product_id=product_id)
    for finding in findings:
        DependencyFinding.objects.get_or_create(dependency=record, finding=finding)


def create_dependency(user, identity, *, products=(), findings=(), tags=(), support=None):
    """
    Pro's New Dependency: record ``identity`` and tie it to ``products`` and ``findings``, which the caller has
    resolved through ``queries.addable_products`` / ``queries.editable_findings``. An existing row with the same
    identity is reused (one row per package, as Pro's locations). Its tags and support fields are written only when
    they are the user's once the ties are made (nothing hidden records it); otherwise only the ties are added.
    """
    support = support or {}
    with transaction.atomic():
        record = _record(identity)
        _tie(record, products, findings)
        row = queries.dependency_rows_for(user, [record.identity]).get(queries.identity_key(record.identity))
        if row is not None and row["owned"]:
            record.tags = list(dict.fromkeys([*record.tags, *tags]))
            if any(support.get(name) not in {None, ""} for name in SUPPORT_FIELDS):
                _set_support(record, user, support, timezone.now())
            record.save()
    return record


class DependencyExistsError(Exception):

    """The edited identity is already another Dependency row's."""


def update_dependency(user, record, *, owned, identity, products, findings, tags, support):
    """
    Pro's Edit Dependency. The ties within the user's reach (assets the user may edit, findings the user may edit)
    are set to ``products`` / ``findings``; ties to anything else are left as they are. The identity, tags and support
    fields change only when they are the user's (``owned``); a new identity that is already another row's raises
    DependencyExistsError.
    """
    with transaction.atomic():
        record = Dependency.objects.select_for_update().get(pk=record.pk)
        if owned:
            if tuple(identity) != record.identity:
                if Dependency.objects.filter(identity_hash=identity_hash(*identity)).exclude(pk=record.pk).exists():
                    raise DependencyExistsError
                (record.purl_type, record.namespace, record.name, record.version, record.qualifiers,
                 record.subpath) = identity
            record.tags = list(tags)
            wanted = {name: support.get(name) or (None if name == "end_of_support_date" else "")
                      for name in SUPPORT_FIELDS}
            if any(getattr(record, name) != value for name, value in wanted.items()):
                for name, value in wanted.items():
                    setattr(record, name, value)
                record.support_updated_at = timezone.now()
                record.support_updated_by = user
            record.save()
        editable_products = queries.editable_products(user)
        wanted_products = {product.pk for product in products} | {f.test.engagement.product_id for f in findings}
        current_products = set(DependencyAsset.objects.filter(dependency=record, product__in=editable_products)
                               .values_list("product_id", flat=True))
        DependencyAsset.objects.filter(dependency=record, product_id__in=current_products - wanted_products).delete()
        editable_findings = queries.editable_findings(user)
        wanted_findings = {finding.pk for finding in findings}
        current_findings = set(DependencyFinding.objects.filter(dependency=record, finding__in=editable_findings)
                               .values_list("finding_id", flat=True))
        DependencyFinding.objects.filter(dependency=record, finding_id__in=current_findings - wanted_findings).delete()
        _tie(record, products, findings)
    return record


def delete_dependency(user, record):
    """Delete a Dependency row and its ties (the caller has checked ``queries.deletable_dependency_ids``)."""
    with transaction.atomic():
        record.delete()
