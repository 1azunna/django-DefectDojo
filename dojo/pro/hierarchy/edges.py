"""
Edge suggestions (Pro's ``/api/vue/edge_suggestions``): a ``deploys_to`` link from an asset an image is built from to
an asset it is seen running in, in the same Organization, with no such link yet. Accepting draws the link through
``services.add_link`` (origin container evidence, Product_Edit on both assets, the Organization locks).

Pro finds them in its Container Image Locations (images on findings, and the repository each one is built from).
This build records no container images (``LocationManager`` registers URL locations only), so the source is
unavailable (Q7): ``availability`` says so, ``generate`` refuses, and the endpoints answer as Pro does while
Container Image Locations is off. Nothing makes up suggestions.
"""
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.pro.hierarchy import queries, services
from dojo.pro.hierarchy.models import EdgeSuggestion, EdgeSuggestionStatus, Origin, Relationship

FEATURE = "container_images"
UNAVAILABLE_REASON = gettext_lazy("No container image data: image locations are not recorded by this build, so no "
                                  "edge can be suggested.")


class EdgeSuggestionsUnavailableError(Exception):
    pass


class EdgeSuggestionError(Exception):
    def __init__(self, detail):
        super().__init__(detail)
        self.detail = detail


def availability():
    """``(available, reason)``: whether this build has the container evidence edge suggestions are made from."""
    return False, str(UNAVAILABLE_REASON)


def disabled_body():
    """Pro's 403 while Container Image Locations is off (observed on the Pro demo)."""
    return {"detail": _("Container Image Locations is not enabled."), "code": "feature_disabled", "feature": FEATURE}


def generate():
    """Pair builder and running assets from container evidence: unavailable in this build, so it never writes."""
    available, reason = availability()
    if not available:
        raise EdgeSuggestionsUnavailableError(reason)
    return 0  # pragma: no cover -- no container evidence exists in this build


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


def as_row(suggestion, user):
    """Pro's row: the two assets with their Organizations, the evidence, and whether ``user`` may decide it."""
    def end(product):
        return {"id": product.id, "name": product.name, "organization_id": product.prod_type_id,
                "organization_name": product.prod_type.name}

    return {"id": suggestion.id, "source": end(suggestion.source), "target": end(suggestion.target),
            "status": suggestion.status, "relationship_forward": str(dict(Relationship.choices)[suggestion.relationship]),
            "can_edit": queries.editable_ids(user, [suggestion.source_id, suggestion.target_id])
            == {suggestion.source_id, suggestion.target_id},
            "evidence_count": suggestion.evidence_count, "evidence_images": suggestion.evidence}
