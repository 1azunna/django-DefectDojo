"""
Product receivers, connected from ``HierarchyConfig.ready`` (no OSS signal code changes).

An asset whose Organization changes keeps the hierarchy within one Organization, and the change is checked against
the acting user (the user ``services.move_to_organization`` was given, else the current request's user; with neither
it is a system action and is not checked). The whole move runs in the transaction of the save:

* pre_save: inside a transaction, the old and new Organization rows are locked first (ascending id, the lock every
  hierarchy change takes), then the move is checked; a refusal raises PermissionDenied before the row is written.
  Every known path that moves an asset saves in a transaction: the asset form (``forms.saving``), API v2 and v3
  (``api.organization_write``), Django admin (its change view is atomic) and ``services.move_to_organization``.
  Outside a transaction a move of an asset with hierarchy links is refused before the row is written
  (HierarchyTransactionRequiredError: fail closed); an asset without links moves as before.
* post_save: ``services.on_organization_changed`` re-checks under the locks and only then removes the crossing links
  and moves the subtree, all in the same transaction; a refusal propagates and the transaction rolls the move back.

The Organization at load time is remembered on the instance, so an ordinary save costs no query here.
"""
import logging

from crum import get_current_user
from django.core.exceptions import PermissionDenied
from django.db import connection
from django.db.models.signals import post_init, post_save, pre_save

from dojo.models import Product
from dojo.pro.hierarchy import services

logger = logging.getLogger(__name__)

LOADED_ORGANIZATION = "_pro_hierarchy_organization"
MOVE_CHILDREN = "_pro_hierarchy_move_children"
CHECKED = "_pro_hierarchy_checked"
ACTING_USER = "_pro_hierarchy_user"


def remember_organization(sender, instance, **kwargs):
    # __dict__, not the attribute: a deferred prod_type_id must not cost a query on load.
    setattr(instance, LOADED_ORGANIZATION, instance.__dict__.get("prod_type_id"))


def _organization_change(instance):
    before = getattr(instance, LOADED_ORGANIZATION, None)
    after = instance.__dict__.get("prod_type_id")
    if instance.pk is None or before is None or after is None or before == after or services.is_carrying():
        return None
    return before, after


def _acting_user(instance):
    return getattr(instance, ACTING_USER, None) or get_current_user()


def check_organization_change(sender, instance, *, raw=False, **kwargs):
    change = None if raw else _organization_change(instance)
    if change is None:
        return
    if not connection.in_atomic_block:
        # The lock cannot outlive an autocommit save: refuse a move that would change links, before the UPDATE.
        if services.has_links(instance.pk):
            raise services.HierarchyTransactionRequiredError(product=instance.pk)
        return
    if getattr(instance, CHECKED, False):
        return  # services.move_to_organization locked and checked in this transaction
    services.lock_organizations(change)
    try:
        services.check_organization_move(instance, change[1], move_children=bool(getattr(instance, MOVE_CHILDREN, False)),
                                         user=_acting_user(instance))
    except services.HierarchyPermissionError as error:
        raise PermissionDenied(error.detail) from None


def on_product_saved(sender, instance, created, *, raw=False, **kwargs):
    change = None if created or raw else _organization_change(instance)
    move_children = bool(getattr(instance, MOVE_CHILDREN, False))
    # An autocommit save got here only because the asset had no links when pre_save looked: anything found now was
    # linked by a concurrent change after that, and is cleaned up as a system action (the move is already committed).
    user = _acting_user(instance) if connection.in_atomic_block else None
    for name, value in ((LOADED_ORGANIZATION, instance.__dict__.get("prod_type_id")), (MOVE_CHILDREN, False),
                        (CHECKED, False), (ACTING_USER, None)):
        setattr(instance, name, value)
    if change is None:
        return
    try:
        services.on_organization_changed(instance, *change, move_children=move_children, user=user)
    except services.HierarchyPermissionError as error:
        # Refused under the lock, inside the save's transaction: the caller's rollback undoes the move.
        setattr(instance, LOADED_ORGANIZATION, change[0])
        raise PermissionDenied(error.detail) from None


def connect():
    post_init.connect(remember_organization, sender=Product, dispatch_uid="pro_hierarchy_remember_organization")
    pre_save.connect(check_organization_change, sender=Product, dispatch_uid="pro_hierarchy_check_organization_change")
    post_save.connect(on_product_saved, sender=Product, dispatch_uid="pro_hierarchy_product_saved")
