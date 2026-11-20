"""
RBAC versions of the OSS authorization functions the shadow replaces (build plan §1.1). Same signatures and the same
"deny unless granted" contract as ``dojo.authorization.authorization``; the permission id comes from
``permissions.resolve`` and the answer from ``resolver``.

Child objects map to their product exactly as OSS ``_user_authorized_for`` does (Engagement -> product, Test ->
engagement.product, Finding and Finding_Group -> test.engagement.product, Risk_Acceptance -> its first engagement,
Location -> any product reference, AbstractLocation -> location, Endpoint / Languages / App_Analysis /
Product_API_Scan_Configuration -> product). An unknown class raises OSS's NoAuthorizationImplementedError, never
falls back to legacy.

This module must not bind the OSS leaf functions by name: the shadow sweeps every loaded ``dojo`` module by identity.
"""
from dojo.authorization.authorization import NoAuthorizationImplementedError
from dojo.authorization.roles_permissions import Permissions
from dojo.location.models import AbstractLocation, Location
from dojo.models import (
    App_Analysis,
    Endpoint,
    Engagement,
    Finding,
    Finding_Group,
    Languages,
    Product,
    Product_API_Scan_Configuration,
    Product_Type,
    Risk_Acceptance,
    Test,
)
from dojo.pro.rbac import permissions as rbac_permissions
from dojo.pro.rbac.builtins import OBJECT
from dojo.pro.rbac.models import RolePermission
from dojo.pro.rbac.resolver import effective_access


def _is_user(user):
    return bool(user) and not getattr(user, "is_anonymous", False)


def user_has_configuration_permission(user, permission):
    """
    Configuration permissions keep the OSS rule under RBAC (owner answer, build plan §2.3 option A): superuser, staff
    (the configuration bypass staff keep), or a Django permission, which a group grants through
    ``Dojo_Group.auth_group``.
    """
    if not _is_user(user):
        return False
    if user.is_superuser or user.is_staff:
        return True
    return user.has_perm(permission)


def user_is_superuser_or_global_owner(user):
    """Superuser, or holder of the built-in Owner role as a global role (directly or through a group)."""
    if not _is_user(user):
        return False
    if user.is_superuser:
        return True
    return effective_access(user).is_global_owner()


def user_has_global_permission(user, permission):
    if not _is_user(user):
        return False
    if user.is_superuser:
        return True
    perm = rbac_permissions.resolve_global(permission)
    # The Django configuration-permission carve-out OSS keeps for adding organizations.
    if perm == Permissions.Product_Type_Add and user_has_configuration_permission(user, "dojo.add_product_type"):
        return True
    if perm is None:
        return False
    return effective_access(user).global_grants(perm)


def _product_of(obj):
    """The Product a product-scoped object belongs to, None when it has none, or a list for a Location."""
    if isinstance(obj, Product):
        return obj
    if isinstance(obj, Engagement):
        return obj.product
    if isinstance(obj, Test):
        return obj.engagement.product if obj.engagement_id else None
    if isinstance(obj, Finding | Finding_Group):
        return obj.test.engagement.product
    if isinstance(obj, Risk_Acceptance):
        engagement = obj.engagement_set.first()
        return engagement.product if engagement is not None else None
    if isinstance(obj, Location):
        return [ref.product for ref in obj.products.all()]
    if isinstance(obj, AbstractLocation):
        return _product_of(obj.location)
    if isinstance(obj, Endpoint | Languages | App_Analysis | Product_API_Scan_Configuration):
        return obj.product
    msg = f"No RBAC authorization implemented for class {type(obj).__name__}"
    raise NoAuthorizationImplementedError(msg)


def _on_product_type(access, product_type, perm):
    if access.on_product_type(product_type.pk, perm):
        return True
    if perm != Permissions.Product_Type_View:
        return False
    through_products, through_type_roles = access.product_types_viewable_through_products()
    if product_type.pk in through_products:
        return True
    return product_type.pk in through_type_roles and Product.objects.filter(prod_type_id=product_type.pk).exists()


# The Owner rows of a parent: a direct or group membership with an owner role, on an asset or organization; a member
# role on a group. Keyed by parent attribute; each entry lists (model name, filter on the parent).
_OWNER_TABLES = {
    "product": ("Product_Member", "Product_Group"),
    "product_type": ("Product_Type_Member", "Product_Type_Group"),
    "group": ("Dojo_Group_Member",),
}


def is_last_owner(row):
    """
    True when ``row`` (a membership) holds an Owner role and is the only Owner row of its parent: no other direct or
    group membership of the asset or organization, or no other member of the group, is an Owner. That Owner may not be
    removed or demoted, not even by themselves.
    """
    from dojo.pro.rbac import models as rbac_models  # noqa: PLC0415 -- lazy import, keeps this module's imports minimal

    if not row.role_id or not getattr(row.role, "is_owner", False):
        return False
    parent_attr = rbac_permissions.MEMBERSHIP_ACTIONS[type(row).__name__][0]
    parent_id = getattr(row, f"{parent_attr}_id")
    for model_name in _OWNER_TABLES[parent_attr]:
        others = getattr(rbac_models, model_name).objects.filter(**{f"{parent_attr}_id": parent_id,
                                                                    "role__is_owner": True})
        if model_name == type(row).__name__:
            others = others.exclude(pk=row.pk)
        if others.exists():
            return False
    return True


def _membership_permission(user, access, row, parent_attr, perm):
    parent = getattr(row, parent_attr)
    # Self-removal: a user may always leave, except the last Owner of the object.
    if perm in {Permissions.Product_Member_Delete, Permissions.Product_Type_Member_Delete,
                Permissions.Group_Member_Delete} and getattr(row, "user_id", None) == user.pk:
        return not is_last_owner(row)
    if perm is None:
        return False
    return object_permission(access, parent, perm)


def object_permission(access, obj, perm):
    """``perm`` (an id) on ``obj`` for the holder of ``access``: the object check without the superuser bypass."""
    if isinstance(obj, Product_Type):
        return _on_product_type(access, obj, perm)
    if type(obj).__name__ == "Dojo_Group":
        return access.on_group(obj.pk, perm)
    product = _product_of(obj)
    # A global role grants its ids on every object, including those with no product (a Location with no product
    # reference, an Endpoint without a product, a Risk_Acceptance on no engagement), exactly as the lists return
    # every row to its holder. _product_of runs first so an uncovered class still raises.
    if access.global_grants(perm):
        return True
    if product is None:
        return False
    products = product if isinstance(product, list) else [product]
    return any(access.on_product(p.pk, p.prod_type_id, perm) for p in products)


def user_has_permission(user, obj, permission):
    if not _is_user(user):
        return False
    if user.is_superuser:
        return True
    if obj is None:
        return False
    access = effective_access(user)
    membership = rbac_permissions.resolve_membership(obj, permission)
    if membership is not None:
        parent_attr, perm = membership
        return _membership_permission(user, access, obj, parent_attr, perm)
    perm = rbac_permissions.resolve(obj, permission)
    if perm is None:
        if rbac_permissions.object_actions(obj) is None:
            # The same failure OSS raises for a class it does not cover.
            msg = f"No RBAC authorization implemented for class {type(obj).__name__}"
            raise NoAuthorizationImplementedError(msg)
        return False
    return object_permission(access, obj, perm)


def _role_id(role):
    return getattr(role, "pk", role)


def get_roles_for_permission(permission):
    """Role ids whose object-scope set grants ``permission`` (an id or ``Permissions`` member)."""
    perm = rbac_permissions.resolve_global(permission)
    if perm is None:
        return set()
    return set(RolePermission.objects.filter(permission=perm, scope=OBJECT).values_list("role_id", flat=True))


def role_has_permission(role, permission):
    perm = rbac_permissions.resolve_global(permission)
    if perm is None:
        return False
    return RolePermission.objects.filter(role_id=_role_id(role), permission=perm, scope=OBJECT).exists()


def role_has_global_permission(role, permission):
    """True when ``role`` held as a global role grants ``permission`` (object-scope or global-scope id)."""
    perm = rbac_permissions.resolve_global(permission)
    if perm is None:
        return False
    return RolePermission.objects.filter(role_id=_role_id(role), permission=perm).exists()


# The shadow maps each OSS function to the RBAC function of the same name.
REPLACEMENT_NAMES = (
    "user_has_permission",
    "user_has_global_permission",
    "user_has_configuration_permission",
    "user_is_superuser_or_global_owner",
    "get_roles_for_permission",
    "role_has_permission",
    "role_has_global_permission",
)
