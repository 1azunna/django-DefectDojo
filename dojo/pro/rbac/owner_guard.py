"""
The last-Owner guard (R3a review fix): while RBAC is on, no deletion may leave an asset, organization or group without
an Owner, whatever starts it: removing a membership, deleting a group that holds the only Owner grant of an asset or
organization, or deleting a user who is the only Owner (the OSS user pages and API, the service-user delete, Django
admin).

``refuse_last_owner`` is a ``pre_delete`` receiver on the five membership kinds, connected by ``mirror.connect()`` (so
only while RBAC is on) for both this app's models and the dojo shells: deleting a user, product or product type
collects the rows through the shells' CASCADE foreign keys, deleting a ``Dojo_Group`` through this app's. It raises
``LastOwnerError`` when the row is the last Owner of its parent (``authorization.is_last_owner``) unless:

- the parent itself is being deleted by the same delete (the delete's ``origin`` is the asset, its organization, the
  organization, the group or the group's Django group), so the ownerless object goes too; deletions through
  ``dojo.utils.async_delete`` remove the rows with compiled SQL and send no signal at all;
- the delete is the RBAC machinery's own (``bypassed()``: role deletion after a reassign; the switch-over, which runs
  with the mirror suspended).

Every pre_delete is sent inside the delete's transaction before any row is deleted, so a refusal deletes nothing.
``LastOwnerError`` is a DRF ``APIException`` (400, like the other last-Owner refusals), so the API answers it; web
views turn it into a message and a redirect (``middleware``).

Superusers get no override (decision): to delete a user who is the last Owner of something, first give that object
another Owner (or delete the object). The same holds for a group holding the last Owner grant.
"""
from contextlib import contextmanager
from contextvars import ContextVar

from django.apps import apps
from django.contrib.auth.models import Group
from django.db.models import QuerySet
from rest_framework import status
from rest_framework.exceptions import APIException

from dojo.models import Product, Product_Type
from dojo.pro.rbac import permissions as rbac_permissions
from dojo.pro.rbac.authorization import is_last_owner

MEMBERSHIP_MODEL_NAMES = ("Product_Member", "Product_Type_Member", "Product_Group", "Product_Type_Group",
                          "Dojo_Group_Member")
_NOUNS = {"product": "asset", "product_type": "organization", "group": "group"}


class LastOwnerError(APIException):
    status_code = status.HTTP_400_BAD_REQUEST
    default_detail = "There must be at least one owner."
    default_code = "last_owner"


_bypassed = ContextVar("pro_rbac_owner_guard_bypassed", default=False)


@contextmanager
def bypassed():
    """Deletes inside this block are the RBAC machinery's own and skip the guard."""
    token = _bypassed.set(True)
    try:
        yield
    finally:
        _bypassed.reset(token)


def guarded_models():
    """This app's membership models and the dojo shells for the same tables."""
    return [apps.get_model(label, name) for label in ("pro_rbac", "dojo") for name in MEMBERSHIP_MODEL_NAMES]


def _parent_attr(row):
    return rbac_permissions.MEMBERSHIP_ACTIONS[type(row).__name__][0]


def _parents_being_deleted(row):
    """(model test, pk) pairs: deleting any of these objects deletes the row's parent as well."""
    parent_attr = _parent_attr(row)
    parent_id = getattr(row, f"{parent_attr}_id")
    if parent_attr == "product":
        prod_type_id = Product.objects.filter(pk=parent_id).values_list("prod_type_id", flat=True).first()
        return [(lambda m: issubclass(m, Product), parent_id), (lambda m: issubclass(m, Product_Type), prod_type_id)]
    if parent_attr == "product_type":
        return [(lambda m: issubclass(m, Product_Type), parent_id)]
    auth_group_id = apps.get_model("pro_rbac", "Dojo_Group").objects.filter(pk=parent_id).values_list(
        "auth_group_id", flat=True).first()
    return [(lambda m: m.__name__ == "Dojo_Group", parent_id), (lambda m: issubclass(m, Group), auth_group_id)]


def _parent_deleted_too(row, origin):
    if origin is None:
        return False
    model = origin.model if isinstance(origin, QuerySet) else type(origin)
    for matches, pk in _parents_being_deleted(row):
        if pk is None or not matches(model):
            continue
        if isinstance(origin, QuerySet):
            if origin.filter(pk=pk).exists():
                return True
        elif origin.pk == pk:
            return True
    return False


def describe(row):
    """'the asset "X"' for the row's parent."""
    parent_attr = _parent_attr(row)
    parent = getattr(row, parent_attr)
    return f'the {_NOUNS[parent_attr]} "{parent}"'


def refuse_last_owner(sender, instance, origin=None, **kwargs):
    from dojo.pro.rbac import mirror  # noqa: PLC0415 -- lazy import, mirror imports this module

    if _bypassed.get() or mirror.is_suspended():
        return
    if not is_last_owner(instance) or _parent_deleted_too(instance, origin):
        return
    msg = f"This would leave {describe(instance)} without an Owner. Give it another Owner first."
    raise LastOwnerError(msg)


def last_owner_rows(names=MEMBERSHIP_MODEL_NAMES, **filters):
    """
    The rows of the membership kinds ``names`` matching ``filters`` (e.g. ``user=...``) that are the last Owner of
    their parent. Read before a delete, to refuse it with a clear message instead of failing inside it.
    """
    found = []
    for name in names:
        model = apps.get_model("pro_rbac", name)
        field_names = {f.name for f in model._meta.fields}
        if not set(filters) <= field_names:
            continue
        found += [row for row in model.objects.filter(role__is_owner=True, **filters).select_related("role")
                  if is_last_owner(row)]
    return found
