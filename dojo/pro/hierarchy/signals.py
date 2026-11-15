"""
Product receivers, connected from ``HierarchyConfig.ready`` (no OSS signal code changes).

An asset whose Organization changes, by any path (the asset form, the OSS API, admin, a script), keeps the hierarchy
within one Organization, and the change is checked against the acting user (the user ``services.move_to_organization``
was given, else the current request's user; with neither it is a system action and is not checked):

* pre_save: inside a transaction (the asset form saves in one, see ``forms.saving``; so does
  ``services.move_to_organization``) the old and new Organization rows are locked first, so the check and everything
  up to the commit run under the same locks the other hierarchy changes take. A refused move raises PermissionDenied
  (a 403) before the row is written. Outside a transaction (autocommit: the OSS API, admin) the lock cannot outlive the
  save, so this check is only the early refusal.
* post_save: ``services.on_organization_changed`` locks again, checks again, and only then removes the crossing links
  and moves the subtree. A refusal there (a link added after an unlocked pre-save check) puts the Organization back and
  raises PermissionDenied.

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
    if change is None or getattr(instance, CHECKED, False):
        return
    if connection.in_atomic_block:
        services.lock_organizations(change)
    try:
        services.check_organization_move(instance, change[1], move_children=bool(getattr(instance, MOVE_CHILDREN, False)),
                                         user=_acting_user(instance))
    except services.HierarchyError as error:
        raise PermissionDenied(error.detail) from None


def on_product_saved(sender, instance, created, *, raw=False, **kwargs):
    change = None if created or raw else _organization_change(instance)
    move_children = bool(getattr(instance, MOVE_CHILDREN, False))
    user = _acting_user(instance)
    setattr(instance, LOADED_ORGANIZATION, instance.__dict__.get("prod_type_id"))
    setattr(instance, MOVE_CHILDREN, False)
    setattr(instance, CHECKED, False)
    setattr(instance, ACTING_USER, None)
    if change is None:
        return
    try:
        services.on_organization_changed(instance, *change, move_children=move_children, user=user)
    except services.HierarchyError as error:
        # Refused under the lock: the Organization was put back; the caller gets a 403.
        setattr(instance, LOADED_ORGANIZATION, change[0])
        raise PermissionDenied(error.detail) from None
    except Exception:
        # Isolated, as every Pro receiver: the asset save itself has succeeded and must not fail here.
        logger.exception("Asset hierarchy: could not apply the Organization change of asset %s", instance.pk)


def connect():
    post_init.connect(remember_organization, sender=Product, dispatch_uid="pro_hierarchy_remember_organization")
    pre_save.connect(check_organization_change, sender=Product, dispatch_uid="pro_hierarchy_check_organization_change")
    post_save.connect(on_product_saved, sender=Product, dispatch_uid="pro_hierarchy_product_saved")
