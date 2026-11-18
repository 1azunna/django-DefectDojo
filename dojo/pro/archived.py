"""
Archived rows on Pro pages (P3 3.7, owner answer Q8).

Pro archives an Organization, Asset, Engagement, Test or Finding by stamping upstream's ``archived_at`` /
``archive_batch`` columns (``dojo.pro.hierarchy.archive``). Pro pages, counts, metrics, reports, rules and the Pro APIs
hide those rows; OSS lists stay unchanged until upstream defines archive semantics, so nothing here is registered as a
default-queryset filter (``dojo.query_hooks``) and the ``get_authorized_*`` functions are left as they are.

A row is live when neither it nor any row above it is archived: a Finding under an archived Test is hidden even while
the archive's background cascade has not stamped it yet, and a Finding added under an archived Test after the cascade
stays hidden until that Test is restored. ``live_q`` is the one condition every Pro read applies, either through
``live(queryset)`` or, for a queryset on a related model, as ``live_q(Finding, "finding__")``.
"""
from django.db.models import Exists, OuterRef, Q

# For each archivable model, the path from it to itself and to every row above it.
_CHAINS = {
    "dojo.product_type": ("",),
    "dojo.product": ("", "prod_type__"),
    "dojo.engagement": ("", "product__", "product__prod_type__"),
    "dojo.test": ("", "engagement__", "engagement__product__", "engagement__product__prod_type__"),
    "dojo.finding": ("", "test__", "test__engagement__", "test__engagement__product__",
                     "test__engagement__product__prod_type__"),
}


def live_q(model, prefix=""):
    """The rows of ``model`` (reached from the queried model through ``prefix``) that no archive hides."""
    chain = _CHAINS[model._meta.label_lower]
    return Q(**{f"{prefix}{step}archived_at__isnull": True for step in chain})


def live(queryset):
    """``queryset`` without the archived rows of its own (archivable) model."""
    return queryset.filter(live_q(queryset.model))


def is_live(obj):
    """
    Whether ``obj`` (an archivable row) is visible on Pro pages: one query, remembered on the object, so the several
    Pro parts of one page (menu item, buttons, inline editing) ask the database once.
    """
    cached = obj.__dict__.get("_pro_is_live")
    if cached is None:
        cached = obj.__dict__["_pro_is_live"] = live(type(obj).objects.filter(pk=obj.pk)).exists()
    return cached


def live_risk_acceptances(queryset):
    """Risk acceptances that belong to a live engagement (the engagement link is a reverse many-to-many)."""
    from dojo.models import Engagement  # noqa: PLC0415 -- this module imports no models at load time

    return queryset.filter(Exists(live(Engagement.objects.filter(risk_acceptance=OuterRef("pk")))))
