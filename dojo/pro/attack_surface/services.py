"""
Changes made from the attack surface pages. Each one checks the permission on every object it touches. Location
changes go through the OSS helpers (``LocationFindingReference.set_status``, ``URL.get_or_create_from_object``,
``Location.associate_with_product`` / ``associate_with_finding``); nothing here writes an OSS reference row directly.
Dependency changes write only the Pro side tables (``models``). Container image changes write the image tables and
draw or remove hierarchy links only through ``dojo.pro.hierarchy.services`` (same Organization, no loop, Product_Edit
on both assets, the Organization locks).
"""
import logging
from dataclasses import dataclass, field

from django.db import transaction
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.location.models import Location, LocationFindingReference, LocationProductReference
from dojo.location.queries import get_authorized_location_finding_reference, locations_shared_outside
from dojo.location.status import FindingLocationStatus
from dojo.models import Dojo_User, Finding, Product
from dojo.pro.archived import live
from dojo.pro.attack_surface import oci, queries
from dojo.pro.attack_surface.constants import MAX_BULK_DEPENDENCIES, MAX_BULK_FINDINGS, MAX_IMAGES_PER_CAPTURE
from dojo.pro.attack_surface.models import (
    IDENTITY_FIELDS,
    SBOM_FIELDS,
    ContainerImage,
    ContainerImageAsset,
    ContainerImageFinding,
    Dependency,
    DependencyAsset,
    DependencyFinding,
    identity_hash,
)
from dojo.pro.attack_surface.purl import finding_component_name
from dojo.pro.hierarchy import edges
from dojo.pro.hierarchy import queries as hierarchy_queries
from dojo.pro.hierarchy import services as hierarchy
from dojo.pro.hierarchy.models import AssetLink, Origin, Relationship
from dojo.product.queries import get_authorized_products

logger = logging.getLogger(__name__)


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
    """The non-empty fields of ``support`` on ``record``, each one manual from now on (an SBOM no longer changes it)."""
    named = set()
    for name in SUPPORT_FIELDS:
        value = support.get(name)
        if value not in {None, ""}:
            setattr(record, name, value)
            named.add(name)
    record.sbom_fields = [name for name in record.sbom_fields or () if name not in named]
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


# --------------------------------------------------------------------------------------------------
# Component support metadata from SBOM imports (P7 7.7; the import hook's task, ``sbom`` reads the report)
# --------------------------------------------------------------------------------------------------
# Precedence per field, manual > SBOM > none: an SBOM value is written only into an empty field or one an SBOM filled
# before (``Dependency.sbom_fields``); a hand-set field is never changed. A field a later SBOM omits keeps its value.

def _apply_sbom(record, entry):
    """Write ``entry``'s values into ``record``'s empty or SBOM-held fields. True when anything changed."""
    held = set(record.sbom_fields or ())
    changed = False
    for name in SBOM_FIELDS:
        value = entry.get(name)
        if value in {None, ""}:
            continue
        current = getattr(record, name)
        if current not in {None, ""} and name not in held:
            continue  # set by hand: manual wins
        if current != value:
            setattr(record, name, value)
            changed = True
        held.add(name)
    if sorted(held) != sorted(record.sbom_fields or ()):
        record.sbom_fields = sorted(held)
        changed = True
    return changed


def record_sbom_support(product_id, test_id, user_id, components):
    """
    Record ``components`` (``sbom.parse`` entries) on the Dependency records of ``product_id``'s Organization: each one
    with metadata gets its record (created on first sight), tied to the asset and to the test's findings that name it.
    Only for an importing user who may view the live asset; nothing otherwise. Idempotent: the same report writes
    nothing. A fixed number of queries, whatever the number of components. Returns the number of records written.
    """
    product = live(Product.objects.filter(pk=product_id)).values("id", "prod_type_id").first()
    user = Dojo_User.objects.filter(pk=user_id, is_active=True).first() if user_id else None
    if product is None or user is None:
        return 0
    if not live(get_authorized_products(Permissions.Product_View, user)).filter(pk=product_id).exists():
        return 0
    organization = product["prod_type_id"]
    wanted = {}
    for entry in components:
        if any(entry.get(name) not in {None, ""} for name in SBOM_FIELDS):
            wanted.setdefault(identity_hash(*entry["identity"]), entry)
    if not wanted:
        return 0
    now = timezone.now()
    with transaction.atomic():
        existing = {record.identity_hash: record for record in Dependency.objects.select_for_update()
                    .filter(organization_id=organization, identity_hash__in=list(wanted))}
        create, update = [], []
        for key, entry in wanted.items():
            record = existing.get(key)
            if record is None:
                record = Dependency(organization_id=organization, identity_hash=key,
                                    **dict(zip(IDENTITY_FIELDS, entry["identity"], strict=True)))
                _apply_sbom(record, entry)
                create.append(record)
            elif _apply_sbom(record, entry):
                update.append(record)
            else:
                continue
            record.sbom_recorded_at, record.sbom_test_id, record.updated = now, test_id, now
        Dependency.objects.bulk_create(create, batch_size=FINDING_TIE_BATCH)
        Dependency.objects.bulk_update(update, [*SBOM_FIELDS, "sbom_fields", "sbom_recorded_at", "sbom_test",
                                                "updated"], batch_size=FINDING_TIE_BATCH)
        records = [*existing.values(), *create]
        DependencyAsset.objects.bulk_create([DependencyAsset(dependency=record, product_id=product_id)
                                             for record in records], ignore_conflicts=True, batch_size=FINDING_TIE_BATCH)
        named = {}
        for finding_id, name, version in (Finding.objects.filter(test_id=test_id, test__engagement__product_id=product_id)
                                          .exclude(component_name__isnull=True).exclude(component_name="")
                                          .values_list("id", "component_name", "component_version")):
            named.setdefault((name, version or ""), []).append(finding_id)
        ties = [DependencyFinding(dependency=record, finding_id=finding_id) for record in records
                for finding_id in named.get((finding_component_name(record.purl_type, record.namespace, record.name),
                                             record.version), ())]
        DependencyFinding.objects.bulk_create(ties, ignore_conflicts=True, batch_size=FINDING_TIE_BATCH)
    return len(create) + len(update)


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
        changed = {name for name, value in wanted.items() if getattr(record, name) != value}
        if changed:
            for name, value in wanted.items():
                setattr(record, name, value)
            # A field the edit changed is manual from now on; one it left as it was keeps its source.
            record.sbom_fields = [name for name in record.sbom_fields or () if name not in changed]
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


# --------------------------------------------------------------------------------------------------
# Container images
# --------------------------------------------------------------------------------------------------
# Capture (the import hook's task) records what a scan reported and draws nothing: Runs In feeds the hierarchy's
# deploys_to edges only as suggestions (``edges.generate``), which a person accepts. Link Repository is a person's
# decision: it sets Built From and draws ``derived_from`` from each Runs In asset the person may edit to the Built
# From asset, through ``hierarchy.add_link``. Pro: "No edge is ever drawn without a person accepting it".

FINDING_TIE_BATCH = 1000


def record_images(product_id, images):
    """
    Record the images a scan of ``product_id`` reported (``hooks.ImportEvent.images``): each one, normalised, in the
    asset's Organization (created on first sight), with the asset as Runs In and the reported findings of that asset
    tied to it. Idempotent: a reimport of the same report changes nothing but the last-seen time and the tag of a
    digest image. Then refreshes the Organization's edge suggestions. Returns the ids of the images recorded.
    """
    # Nothing is recorded for an archived asset (P3 3.7); the first import after the restore records its images.
    product = live(Product.objects.filter(pk=product_id)).values("id", "prod_type_id").first()
    if product is None:
        return []
    organization = product["prod_type_id"]
    now = timezone.now()
    recorded = []
    with transaction.atomic():
        for entry in list(images)[:MAX_IMAGES_PER_CAPTURE]:
            parts = oci.normalise(entry.get("image") if isinstance(entry, dict) else None)
            if parts is None:
                continue
            image = _upsert_image(organization, parts)
            ContainerImageAsset.objects.bulk_create(
                [ContainerImageAsset(image=image, product_id=product["id"], last_seen=now)],
                update_conflicts=True, unique_fields=["image", "product"], update_fields=["last_seen"])
            finding_ids = [i for i in entry.get("finding_ids") or () if isinstance(i, int)]
            for start in range(0, len(finding_ids), FINDING_TIE_BATCH):
                own = Finding.objects.filter(pk__in=finding_ids[start:start + FINDING_TIE_BATCH],
                                             test__engagement__product_id=product["id"]).values_list("id", flat=True)
                ContainerImageFinding.objects.bulk_create(
                    [ContainerImageFinding(image=image, finding_id=fid) for fid in own], ignore_conflicts=True)
            recorded.append(image.id)
    if recorded:
        refresh_edge_suggestions(organization)
    return recorded


def _upsert_image(organization, parts):
    canonical = oci.value(parts["registry"], parts["repository"], parts["tag"], parts["digest"], parts["digest_known"])
    image, created = ContainerImage.objects.get_or_create(
        organization_id=organization, identity_hash=oci.identity_hash(canonical), defaults=parts)
    if created:
        return image
    # A digest image's tag moves (the latest one reported is kept); the labels are kept until a scan reports others.
    changed = [name for name in ("tag", "oci_source", "oci_revision")
               if parts[name] and getattr(image, name) != parts[name]]
    if changed:
        for name in changed:
            setattr(image, name, parts[name])
        image.save(update_fields=[*changed, "updated"])
    return image


def refresh_edge_suggestions(organization_id):
    """Regenerate the Organization's deploys_to suggestions; never raises (a suggestion must not undo a change)."""
    try:
        edges.generate(organization_ids=[organization_id])
    except edges.EdgeSuggestionsUnavailableError:
        pass
    except Exception:
        logger.exception("Edge suggestions could not be refreshed for organization %s", organization_id)


class ImagePermissionError(Exception):

    """The user may not change this image's repository, or may not link that asset."""


@dataclass
class LinkResult:
    drawn: list = field(default_factory=list)      # names of the assets a derived_from link was drawn from
    refused: list = field(default_factory=list)    # (asset name, the hierarchy's reason) for links not drawn
    removed: int = 0                               # derived_from links removed from the previous Built From asset


def _runs_in_ids(image):
    """The image's Runs In assets in its own Organization."""
    return set(ContainerImageAsset.objects.filter(image=image, product__prod_type_id=image.organization_id)
               .values_list("product_id", flat=True))


def _draw_derived(user, image, result):
    """derived_from from each Runs In asset the user may edit to the Built From asset (hierarchy.add_link)."""
    target = image.built_from
    sources = sorted(hierarchy_queries.editable_ids(user, _runs_in_ids(image) - {target.id}))
    for source in Product.objects.filter(id__in=sources).order_by("name", "id"):
        try:
            hierarchy.add_link(source, target, Relationship.DERIVED_FROM, user=user, origin=Origin.CONTAINER_EVIDENCE)
        except hierarchy.HierarchyError as error:
            result.refused.append((source.name, str(error.detail)))
        else:
            result.drawn.append(source.name)


def _remove_derived(user, image, old_target_id, result):
    """
    Remove the derived_from links (container evidence) from the image's Runs In assets to its previous Built From
    asset, unless another image of the Organization still built from it runs there. Only links whose two assets the
    user may edit are removed (hierarchy.remove_link checks); the others stay.
    """
    runs_in = _runs_in_ids(image)
    still = set(ContainerImageAsset.objects.filter(
        image__organization_id=image.organization_id, image__built_from_id=old_target_id, product_id__in=runs_in)
        .exclude(image=image).values_list("product_id", flat=True))
    links = AssetLink.objects.filter(relationship=Relationship.DERIVED_FROM, origin=Origin.CONTAINER_EVIDENCE,
                                     target_id=old_target_id, source_id__in=runs_in - still)
    editable = hierarchy_queries.editable_ids(user, {old_target_id, *(link.source_id for link in links)})
    for link in links.select_related("source", "target"):
        if {link.source_id, link.target_id} <= editable:
            hierarchy.remove_link(link.source, link.target, Relationship.DERIVED_FROM, user=user)
            result.removed += 1


def link_repository(user, image, product, revision=""):
    """
    Pro's Link Repository: ``product`` (an asset of the image's Organization the user may edit) becomes the image's
    Built From asset, at ``revision``, by hand, and derived_from is drawn from each Runs In asset the user may edit to
    it. The previous Built From asset's links from this image are removed (``_remove_derived``). Needs Location_Edit
    on a Runs In asset of the image, and a current Built From asset the user may view: a link to an asset the user
    cannot see is never replaced (checked again under the row lock). ImagePermissionError otherwise, which the view
    answers with the same 404 as an image out of scope.
    """
    if (image.pk not in queries.editable_image_ids(user, [image.pk])
            or not queries.repository_choices(user, image).filter(pk=product.pk).exists()):
        raise ImagePermissionError
    result = LinkResult()
    with transaction.atomic():
        image = ContainerImage.objects.select_for_update().get(pk=image.pk)
        if queries.built_from_hidden(user, image):
            raise ImagePermissionError
        previous = image.built_from_id
        if previous is not None and previous != product.pk:
            _remove_derived(user, image, previous, result)
        image.built_from = product
        image.built_from_revision = (revision or "")[:oci.REVISION_LENGTH]
        image.built_from_by = user if getattr(user, "pk", None) else None
        image.built_from_at = timezone.now()
        image.save()
        _draw_derived(user, image, result)
    refresh_edge_suggestions(image.organization_id)
    return result


def unlink_repository(user, image):
    """
    Pro's Unlink: clear Built From and remove this image's derived_from links (``_remove_derived``). Refused, like
    ``link_repository``, unless the user may change the image and may view its current Built From asset.
    """
    if image.pk not in queries.editable_image_ids(user, [image.pk]):
        raise ImagePermissionError
    result = LinkResult()
    with transaction.atomic():
        image = ContainerImage.objects.select_for_update().get(pk=image.pk)
        if queries.built_from_hidden(user, image):
            raise ImagePermissionError
        if image.built_from_id is not None:
            _remove_derived(user, image, image.built_from_id, result)
        image.built_from = None
        image.built_from_revision = ""
        image.built_from_by = user if getattr(user, "pk", None) else None
        image.built_from_at = timezone.now()
        image.save()
    refresh_edge_suggestions(image.organization_id)
    return result
