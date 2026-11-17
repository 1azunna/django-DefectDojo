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
from dojo.pro.attack_surface.models import (
    IDENTITY_FIELDS,
    Dependency,
    DependencyAsset,
    DependencyFinding,
    identity_hash,
)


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
# Every change stays inside one Organization: a record's identity is (organization, pURL parts), its ties point only
# at that Organization's assets and findings, and a collision is looked for only there.

SUPPORT_FIELDS = ("supplier_name", "supplier_url", "support_level", "end_of_support_date")


@dataclass(frozen=True)
class SupportResult:
    updated: int  # dependencies whose support metadata was set
    skipped: int  # dependencies refused: not seen, not the user's to change, or past the cap


class DependencyExistsError(Exception):

    """The identity is already another Dependency record's in the same Organization."""


def _set_support(record, user, support, now):
    for name in SUPPORT_FIELDS:
        value = support.get(name)
        if value not in {None, ""}:
            setattr(record, name, value)
    record.support_updated_at = now
    record.support_updated_by = user


def _tie(record, products=(), findings=()):
    """
    Tie ``record`` to ``products`` and ``findings`` of its own Organization (anything else is left out); a finding's
    asset is tied too, as OSS associate_with_finding does.
    """
    organization = record.organization_id
    finding_products = _finding_products(record, findings)
    product_ids = ({product.pk for product in products if product.prod_type_id == organization}
                   | set(finding_products.values()))
    DependencyAsset.objects.bulk_create([DependencyAsset(dependency=record, product_id=product_id)
                                         for product_id in sorted(product_ids)], ignore_conflicts=True)
    DependencyFinding.objects.bulk_create([DependencyFinding(dependency=record, finding_id=finding_id)
                                           for finding_id in sorted(finding_products)], ignore_conflicts=True)


def _finding_products(record, findings):
    """{finding id: asset id} for those of ``findings`` in ``record``'s Organization (one query)."""
    ids = [finding.pk for finding in findings]
    if not ids:
        return {}
    return dict(Finding.objects.filter(pk__in=ids, test__engagement__product__prod_type_id=record.organization_id)
                .values_list("id", "test__engagement__product_id"))


def set_support_metadata(user, keys, support):
    """
    Pro's "Set Support Metadata" bulk action: the non-empty fields of ``support`` on each row of ``keys``
    (``queries.row_key`` strings) that the user sees, in an Organization where the user holds Location_Edit on an
    asset. A derived row gets its record here, in the row's Organization, tied to the user's findings that report it
    and their assets, so it stays tied when those findings close. Every other key is skipped, and a skipped one is
    never told apart from one that does not exist. At most MAX_BULK_DEPENDENCIES keys.
    """
    named = list(dict.fromkeys(keys))
    rows = queries.dependency_rows_for(user, named[:MAX_BULK_DEPENDENCIES])
    permitted = queries.permitted_dependency_keys(user, Permissions.Location_Edit, list(rows.values()))
    now = timezone.now()
    updated = 0
    with transaction.atomic():
        for key in sorted(permitted):
            row = rows[key]
            fields = dict(zip(IDENTITY_FIELDS, row["identity"], strict=True))
            record, created = Dependency.objects.select_for_update().get_or_create(
                organization_id=row["p_org"], identity_hash=identity_hash(*row["identity"]), defaults=fields)
            if created:
                _tie(record, findings=list(queries.reporting_findings(user, row["p_org"], row["identity"]).only("id")))
            _set_support(record, user, support, now)
            record.save()
            updated += 1
    return SupportResult(updated=updated, skipped=len(named) - updated)


def create_dependency(user, organization, identity, *, products=(), findings=(), tags=(), support=None):
    """
    Pro's New Dependency: record ``identity`` in ``organization`` and tie it to ``products`` and ``findings``, which
    the form has resolved within that Organization and the user's reach. DependencyExistsError when the
    Organization already has a record with that identity.
    """
    support = support or {}
    with transaction.atomic():
        record, created = Dependency.objects.get_or_create(
            organization=organization, identity_hash=identity_hash(*identity),
            defaults={**dict(zip(IDENTITY_FIELDS, identity, strict=True)), "tags": list(tags)})
        if not created:
            raise DependencyExistsError
        _tie(record, products, findings)
        if any(support.get(name) not in {None, ""} for name in SUPPORT_FIELDS):
            _set_support(record, user, support, timezone.now())
            record.save()
    return record


def update_dependency(user, record, *, identity, products, findings, tags, support):
    """
    Pro's Edit Dependency: identity, tags and support fields as given, and the ties within the user's reach (assets
    and findings of the record's Organization that the user may edit) set to ``products`` / ``findings``; ties to
    anything else are left as they are. DependencyExistsError when the new identity is already another record's in
    the same Organization.
    """
    with transaction.atomic():
        record = Dependency.objects.select_for_update().select_related("organization").get(pk=record.pk)
        if tuple(identity) != record.identity:
            if (Dependency.objects.filter(organization_id=record.organization_id,
                                          identity_hash=identity_hash(*identity)).exclude(pk=record.pk).exists()):
                raise DependencyExistsError
            for name, value in zip(IDENTITY_FIELDS, identity, strict=True):
                setattr(record, name, value)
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
        wanted_products = {product.pk for product in products} | set(_finding_products(record, findings).values())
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
    """Delete a Dependency record and its ties (the caller has checked ``queries.deletable_dependency_ids``)."""
    with transaction.atomic():
        record.delete()
