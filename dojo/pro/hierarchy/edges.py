"""
Edge suggestions (Pro's ``/api/vue/edge_suggestions``): a ``deploys_to`` link from an asset an image is built from to
an asset it is seen running in, in the same Organization, with no such link yet. Accepting draws the link through
``services.add_link`` (origin container evidence, Product_Edit on both assets, the Organization locks).

The evidence is the Attack Surface's Container Image records (``pro_attack_surface.ContainerImage``): an image whose
Built From asset R was linked by hand (Link Repository) and whose Runs In assets (the assets whose Trivy, Grype or
Anchore scans reported it) include A, A not R, suggests "R deploys to A". ``generate`` writes the suggestions; it runs
after each capture of a scan's images and after each Link Repository / Unlink. Images are recorded only while the
Locations feature is on (the parsers report them only then): while it is off the source is unavailable,
``availability`` says so, ``generate`` refuses, and the endpoints answer as Pro does while Container Image Locations is
off. Nothing makes up suggestions, and nothing is drawn until a person accepts one.
"""
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.location.feature import locations_enabled
from dojo.models import Product
from dojo.pro.archived import live_q
from dojo.pro.attack_surface import oci
from dojo.pro.attack_surface.models import ContainerImageAsset
from dojo.pro.hierarchy import queries, services
from dojo.pro.hierarchy.models import AssetLink, EdgeSuggestion, EdgeSuggestionStatus, Origin, Relationship

FEATURE = "container_images"
UNAVAILABLE_REASON = gettext_lazy("No container image data: container images are recorded only while the Locations "
                                  "feature is on, so no edge can be suggested.")
# Images kept as a suggestion's evidence (Pro's evidence_images); evidence_count counts them all.
MAX_EVIDENCE_IMAGES = 5


class EdgeSuggestionsUnavailableError(Exception):
    pass


class EdgeSuggestionError(Exception):
    def __init__(self, detail):
        super().__init__(detail)
        self.detail = detail


def availability():
    """``(available, reason)``: whether container images are being recorded, the evidence suggestions come from."""
    if locations_enabled():
        return True, ""
    return False, str(UNAVAILABLE_REASON)


def disabled_body():
    """Pro's 403 while Container Image Locations is off (observed on the Pro demo)."""
    return {"detail": _("Container Image Locations is not enabled."), "code": "feature_disabled", "feature": FEATURE}


def _pairs(organization_ids):
    """
    ``{(builder id, runner id): [evidence, ...]}`` from the images of ``organization_ids`` (every Organization with
    None): an image with a Built From asset, seen running in another asset of its own Organization. Evidence is newest
    image first.
    """
    ties = ContainerImageAsset.objects.filter(
        live_q(Product, "image__built_from__"), live_q(Product, "product__"),
        image__built_from__isnull=False, image__built_from__prod_type_id=F("image__organization_id"),
        product__prod_type_id=F("image__organization_id"),
    ).exclude(product_id=F("image__built_from_id"))
    if organization_ids is not None:
        ties = ties.filter(image__organization_id__in=list(organization_ids))
    rows = ties.order_by("image__built_from_id", "product_id", "-image__updated", "-image_id").values_list(
        "image__built_from_id", "product_id", "image__repository", "image__tag", "image__digest")
    pairs = {}
    for builder, runner, repository, tag, digest in rows.iterator(chunk_size=2000):
        pairs.setdefault((builder, runner), []).append(
            {"repository": repository, "tag": tag, "short_digest": oci.short_digest(digest)})
    return pairs


def generate(organization_ids=None):
    """
    Bring the deploys_to suggestions of ``organization_ids`` (every Organization with None) in line with the container
    evidence: a new pair is suggested; an existing one, whatever its status, gets its evidence updated (a dismissed
    pair stays dismissed, later evidence is only counted); a pair a deploys_to link already joins is not suggested; an
    open suggestion with no evidence left, or whose link was drawn meanwhile, is removed. Accepted and dismissed rows
    are kept as the record of a decision. Returns the number of open suggestions in scope.
    """
    available, reason = availability()
    if not available:
        raise EdgeSuggestionsUnavailableError(reason)
    pairs = _pairs(organization_ids)
    # A suggestion touching an archived asset is left as it was (P3 3.7): neither added, updated nor removed; the
    # next generation after the restore brings it in line.
    scope = EdgeSuggestion.objects.filter(live_q(Product, "source__"), live_q(Product, "target__"),
                                          relationship=Relationship.DEPLOYS_TO)
    links = AssetLink.objects.filter(relationship=Relationship.DEPLOYS_TO)
    if organization_ids is not None:
        scope = scope.filter(source__prod_type_id__in=list(organization_ids))
        links = links.filter(source__prod_type_id__in=list(organization_ids))
    linked = set(links.values_list("source_id", "target_id"))
    wanted = {pair: evidence for pair, evidence in pairs.items() if pair not in linked}
    with transaction.atomic():
        existing = {(row.source_id, row.target_id): row for row in scope.select_for_update()}
        stale = [row.pk for pair, row in existing.items()
                 if row.status == EdgeSuggestionStatus.SUGGESTED and pair not in wanted]
        EdgeSuggestion.objects.filter(pk__in=stale).delete()
        for pair, evidence in wanted.items():
            row = existing.get(pair)
            shown = evidence[:MAX_EVIDENCE_IMAGES]
            if row is None:
                EdgeSuggestion.objects.bulk_create(
                    [EdgeSuggestion(source_id=pair[0], target_id=pair[1], relationship=Relationship.DEPLOYS_TO,
                                    evidence=shown, evidence_count=len(evidence))], ignore_conflicts=True)
            elif (row.evidence, row.evidence_count) != (shown, len(evidence)):
                row.evidence, row.evidence_count = shown, len(evidence)
                row.save(update_fields=["evidence", "evidence_count", "updated_at"])
    return scope.filter(status=EdgeSuggestionStatus.SUGGESTED).count()


def visible(user, product_ids=()):
    """Suggestions whose two assets ``user`` can see (optionally touching ``product_ids``)."""
    seen = queries.viewable_products(user).order_by().values("id")
    rows = EdgeSuggestion.objects.filter(source_id__in=seen, target_id__in=seen)
    if product_ids:
        rows = rows.filter(source_id__in=list(product_ids)) | rows.filter(target_id__in=list(product_ids))
    return rows


def _decide(suggestion, user, status, *, expected, reason=""):
    with transaction.atomic():
        suggestion = EdgeSuggestion.objects.select_for_update().get(pk=suggestion.pk)
        if suggestion.status not in expected:
            raise EdgeSuggestionError(_("This suggestion is %(status)s.") % {
                "status": suggestion.get_status_display().lower()})
        services.require_edit(user, [suggestion.source_id, suggestion.target_id])
        if status == EdgeSuggestionStatus.ACCEPTED:
            services.add_link(suggestion.source, suggestion.target, Relationship(suggestion.relationship), user=user,
                              origin=Origin.CONTAINER_EVIDENCE)
        suggestion.status = status
        suggestion.dismiss_reason = reason[:255]
        suggestion.decided_by = user if getattr(user, "pk", None) else None
        suggestion.decided_at = timezone.now()
        suggestion.save()
    return suggestion


def accept(suggestion, user):
    """Draw the suggested link (``services.add_link``: same Organization, no loop, Product_Edit on both)."""
    return _decide(suggestion, user, EdgeSuggestionStatus.ACCEPTED, expected={EdgeSuggestionStatus.SUGGESTED})


def dismiss(suggestion, user, reason=""):
    """Suppress the pair; later evidence is counted but does not reopen it."""
    return _decide(suggestion, user, EdgeSuggestionStatus.DISMISSED, expected={EdgeSuggestionStatus.SUGGESTED},
                   reason=reason)


def reopen(suggestion, user):
    return _decide(suggestion, user, EdgeSuggestionStatus.SUGGESTED, expected={EdgeSuggestionStatus.DISMISSED})


def editable_pairs(user, suggestions):
    """The asset ids among ``suggestions``' ends that ``user`` may edit (one query for a whole page)."""
    return queries.editable_ids(user, {i for s in suggestions for i in (s.source_id, s.target_id)})


def as_row(suggestion, user, editable=None):
    """
    Pro's row: the two assets with their Organizations, the evidence, and whether ``user`` may decide it. ``editable``
    (``editable_pairs`` of the page) saves a query per row.
    """
    def end(product):
        return {"id": product.id, "name": product.name, "organization_id": product.prod_type_id,
                "organization_name": product.prod_type.name}

    if editable is None:
        editable = editable_pairs(user, [suggestion])
    return {"id": suggestion.id, "source": end(suggestion.source), "target": end(suggestion.target),
            "status": suggestion.status, "relationship_forward": str(dict(Relationship.choices)[suggestion.relationship]),
            "can_edit": {suggestion.source_id, suggestion.target_id} <= editable,
            "evidence_count": suggestion.evidence_count, "evidence_images": suggestion.evidence}


# Suggestions the advisor page lists at most (most evidence first); the API pages through the rest.
MAX_PAGE_ROWS = 50


def page_rows(user, status=EdgeSuggestionStatus.SUGGESTED):
    """The advisor page's rows: ``(rows, total)``, at most MAX_PAGE_ROWS, in a fixed number of queries."""
    rows = visible(user).filter(status=status)
    shown = list(rows.select_related("source__prod_type", "target__prod_type")
                 .order_by("-evidence_count", "-id")[:MAX_PAGE_ROWS])
    editable = editable_pairs(user, shown)
    return [as_row(suggestion, user, editable) for suggestion in shown], rows.count()
