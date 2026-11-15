"""
Product receivers, connected from ``HierarchyConfig.ready`` (no OSS signal code changes).

An asset whose Organization changes, by any path (the asset form, the OSS API, a script), keeps the hierarchy within
one Organization: ``services.on_organization_changed`` moves its subtree along when the save asked for it (the asset
form's "Move Children Along", ``services.move_to_organization``) and otherwise drops the ``parent`` links left
crossing Organizations. The Organization at load time is remembered on the instance, so an ordinary save costs no
query here.
"""
import logging

from django.db.models.signals import post_init, post_save

from dojo.models import Product
from dojo.pro.hierarchy import services

logger = logging.getLogger(__name__)

LOADED_ORGANIZATION = "_pro_hierarchy_organization"
MOVE_CHILDREN = "_pro_hierarchy_move_children"


def remember_organization(sender, instance, **kwargs):
    # __dict__, not the attribute: a deferred prod_type_id must not cost a query on load.
    setattr(instance, LOADED_ORGANIZATION, instance.__dict__.get("prod_type_id"))


def on_product_saved(sender, instance, created, *, raw=False, **kwargs):
    before = getattr(instance, LOADED_ORGANIZATION, None)
    after = instance.__dict__.get("prod_type_id")
    setattr(instance, LOADED_ORGANIZATION, after)
    move_children = bool(getattr(instance, MOVE_CHILDREN, False))
    setattr(instance, MOVE_CHILDREN, False)
    if created or raw or before is None or after is None or before == after or services.is_carrying():
        return
    try:
        services.on_organization_changed(instance, before, after, move_children=move_children)
    except Exception:
        # Isolated, as every Pro receiver: the asset save itself has succeeded and must not fail here.
        logger.exception("Asset hierarchy: could not apply the Organization change of asset %s", instance.pk)


def connect():
    post_init.connect(remember_organization, sender=Product, dispatch_uid="pro_hierarchy_remember_organization")
    post_save.connect(on_product_saved, sender=Product, dispatch_uid="pro_hierarchy_product_saved")
