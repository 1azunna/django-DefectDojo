"""
Product receivers, connected from ``HierarchyConfig.ready`` (no OSS signal code changes).

An asset whose Organization changes keeps the hierarchy within one Organization, and the change is checked against
the acting user (the user ``services.move_to_organization`` was given, else the current request's user; with neither
it is a system action and is not checked). The whole move runs in the transaction of the save:

* pre_save: inside a transaction, the old and new Organization rows are locked first (ascending id, the lock every
  hierarchy change takes), then the move is checked; a refusal raises PermissionDenied before the row is written.
  Every known path that moves an asset saves in a transaction: the asset form (``forms.saving``), API v2 and v3
  (``api.organization_write``), Django admin (its change view is atomic) and ``services.move_to_organization``.
  Outside a transaction every Organization change of an existing asset is refused before the row is written
  (HierarchyTransactionRequiredError: fail closed). Creating an asset is not a move and is never checked.
* post_save: ``services.on_organization_changed`` re-checks under the locks and only then removes the crossing links
  and moves the subtree, all in the same transaction; a refusal propagates and the transaction rolls the move back.
  It runs only inside a transaction. With no acting user (trusted code: ``move_to_organization(user=None)``, or a
  task / management command saving inside ``transaction.atomic()`` with no request user) the cleanup is a system
  action, still under the Organization locks.

The Organization at load time is remembered on the instance, so an ordinary save costs no query here.

Former names (Imports Follow Renames and Moves, ``identity``): the name and Organization of an asset, and the name of
an Organization, are remembered at load time too; a save that changed one writes a ``FormerName`` row (a move costs
one query for the old Organization's name). Recorded whether or not the switch is on, never on create or a raw load.
"""
import logging

from crum import get_current_user
from django.core.exceptions import PermissionDenied
from django.db import connection
from django.db.models.signals import post_delete, post_init, post_save, pre_save

from dojo.caching import invalidate_dojo_settings_cache
from dojo.models import Product, Product_Type
from dojo.pro.hierarchy import identity, services
from dojo.pro.hierarchy.models import AssetIdentitySettings, FormerName, FormerNameKind

logger = logging.getLogger(__name__)

LOADED_ORGANIZATION = "_pro_hierarchy_organization"
MOVE_CHILDREN = "_pro_hierarchy_move_children"
CHECKED = "_pro_hierarchy_checked"
ACTING_USER = "_pro_hierarchy_user"
LOADED_NAME = "_pro_identity_name"
LOADED_IDENTITY_ORGANIZATION = "_pro_identity_organization"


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
        # The lock cannot outlive an autocommit save, and links may appear between a check and the UPDATE: refuse.
        raise services.HierarchyTransactionRequiredError(product=instance.pk)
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
    user = _acting_user(instance)
    for name, value in ((LOADED_ORGANIZATION, instance.__dict__.get("prod_type_id")), (MOVE_CHILDREN, False),
                        (CHECKED, False), (ACTING_USER, None)):
        setattr(instance, name, value)
    if change is None:
        return
    if not connection.in_atomic_block:
        # Only reachable when the pre_save receiver did not run (it refuses this save). The move is committed and
        # cannot be checked under a lock any more, so no link is touched: never an unchecked system action.
        logger.error("Asset hierarchy: asset %s changed Organization outside a transaction; its links were left "
                     "as they are", instance.pk)
        return
    try:
        services.on_organization_changed(instance, *change, move_children=move_children, user=user)
    except services.HierarchyPermissionError as error:
        # Refused under the lock, inside the save's transaction: the caller's rollback undoes the move.
        setattr(instance, LOADED_ORGANIZATION, change[0])
        raise PermissionDenied(error.detail) from None


def remember_name(sender, instance, **kwargs):
    # __dict__ again: a deferred name must not cost a query on load.
    setattr(instance, LOADED_NAME, instance.__dict__.get("name"))
    if sender is Product:
        setattr(instance, LOADED_IDENTITY_ORGANIZATION, instance.__dict__.get("prod_type_id"))


def record_former_names(sender, instance, created, *, raw=False, **kwargs):
    name_before, name_after = getattr(instance, LOADED_NAME, None), instance.__dict__.get("name")
    organization_before = getattr(instance, LOADED_IDENTITY_ORGANIZATION, None)
    organization_after = instance.__dict__.get("prod_type_id") if sender is Product else None
    remember_name(sender, instance)
    if created or raw:
        return
    owner = {"product": instance} if sender is Product else {"product_type": instance}
    if name_before and name_after and name_before != name_after:
        kind = FormerNameKind.ASSET_NAME if sender is Product else FormerNameKind.ORGANIZATION_NAME
        FormerName.objects.create(kind=kind, name=name_before, **owner)
    if organization_before and organization_after and organization_before != organization_after:
        left = Product_Type.objects.filter(id=organization_before).values_list("name", flat=True).first()
        if left:
            FormerName.objects.create(kind=FormerNameKind.ASSET_ORGANIZATION, name=left, **owner)


def drop_cached_switch(sender, **kwargs):
    invalidate_dojo_settings_cache(identity.SETTINGS_CACHE_KEY)


def connect():
    post_init.connect(remember_organization, sender=Product, dispatch_uid="pro_hierarchy_remember_organization")
    pre_save.connect(check_organization_change, sender=Product, dispatch_uid="pro_hierarchy_check_organization_change")
    post_save.connect(on_product_saved, sender=Product, dispatch_uid="pro_hierarchy_product_saved")
    for model, label in ((Product, "product"), (Product_Type, "product_type")):
        post_init.connect(remember_name, sender=model, dispatch_uid=f"pro_identity_remember_{label}_name")
        post_save.connect(record_former_names, sender=model, dispatch_uid=f"pro_identity_{label}_former_names")
    post_save.connect(drop_cached_switch, sender=AssetIdentitySettings, dispatch_uid="pro_identity_switch_saved")
    post_delete.connect(drop_cached_switch, sender=AssetIdentitySettings, dispatch_uid="pro_identity_switch_deleted")
