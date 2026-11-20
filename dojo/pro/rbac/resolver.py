"""
One resolver for object checks and lists (build plan §2.1).

``effective_access(user)`` reads everything a user's access depends on in a fixed two queries, cached for the request
or Celery task (``cache_for_request_or_task``, under names distinct from the OSS id-set caches):

1. the role permission map (``RolePermission`` joined to the role's ``is_owner`` and built-in flag), shared by every
   user;
2. one UNION ALL over the five grant sources plus group management roles: the user's global role and their groups'
   global roles, product-type memberships (direct and through groups), product memberships (direct and through
   groups, with the product's organization), and ``Dojo_Group_Member`` roles.

A check of permission ``p`` on a product-scoped object holds when a role from any source grants ``p``: a global role,
a membership on the product, or a membership on its product type. The answer is the union (no deny rules, as in Pro).
Lists filter on the same in-memory product and product-type id sets (``product_scope``), so a list and an object
check can never disagree. Superusers pass everything; anonymous users nothing; ``is_staff`` grants no object access
(owner answer: staff become global Maintainers at switch-over and keep only the configuration bypass).

Fail closed: until the switch-over has run (no ``RbacState`` row) the role map is empty, so no role grants anything and
only superusers have object access. The condition is part of the role map query, so it costs no extra query.

``invalidate_effective_access`` drops the cached access (and the cached ``get_authorized_*`` querysets, which embed
the id sets) from the current request or task, so a check made after a membership change in the same request sees it.
``invalidate_role_map`` also drops the role map, after a role or its permissions change. Both caches live only for one
request or one Celery task (``dojo.request_cache``); nothing caches them longer, so another worker's next request reads
the change from the database.
"""
import re
from dataclasses import dataclass, field

from django.db.models import Exists, F, IntegerField, Q, Value

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.rbac.builtins import GLOBAL
from dojo.pro.rbac.models import (
    Dojo_Group_Member,
    Global_Role,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
    RbacState,
    RolePermission,
)
from dojo.request_cache import cache_for_request_or_task, get_request_cache, get_task_cache

# Source kinds in the UNION query.
_GLOBAL, _PRODUCT_TYPE, _PRODUCT, _GROUP = 1, 2, 3, 4


@dataclass(frozen=True)
class RoleMap:
    object_perms: dict = field(default_factory=dict)   # role_id -> frozenset of object-scope ids
    global_perms: dict = field(default_factory=dict)   # role_id -> frozenset of global-scope ids
    owner_roles: frozenset = frozenset()

    def roles_with(self, permission, *, as_global=False):
        """Role ids granting ``permission``; ``as_global`` adds the global-scope ids a global role carries."""
        found = {r for r, perms in self.object_perms.items() if permission in perms}
        if as_global:
            found |= {r for r, perms in self.global_perms.items() if permission in perms}
        return frozenset(found)


@cache_for_request_or_task
def rbac_role_map():
    object_perms, global_perms, owners = {}, {}, set()
    # Empty until the switch-over has run: RBAC then grants nothing beyond the superuser bypass.
    switched_over = Exists(RbacState.objects.all())
    for role_id, permission, scope, is_owner, is_system in RolePermission.objects.filter(switched_over).values_list(
            "role_id", "permission", "scope", "role__is_owner", "role__detail__is_system"):
        target = global_perms if scope == GLOBAL else object_perms
        target.setdefault(role_id, set()).add(permission)
        # The global tier rule: only the built-in Owner ranks as Owner. A custom role never does, whatever it covers
        # and whatever its is_owner column says (tiers.py).
        if is_owner and is_system:
            owners.add(role_id)
    return RoleMap(
        object_perms={r: frozenset(p) for r, p in object_perms.items()},
        global_perms={r: frozenset(p) for r, p in global_perms.items()},
        owner_roles=frozenset(owners),
    )


@dataclass(frozen=True)
class Access:
    role_map: RoleMap
    global_roles: frozenset = frozenset()
    pt_roles: dict = field(default_factory=dict)        # product_type_id -> frozenset(role_id)
    prod_roles: dict = field(default_factory=dict)      # product_id -> frozenset(role_id)
    prod_type_of: dict = field(default_factory=dict)    # product_id -> product_type_id, for products in prod_roles
    group_roles: dict = field(default_factory=dict)     # dojo_group_id -> frozenset(role_id) (group management)

    def _granted(self, roles, permission):
        return any(permission in self.role_map.object_perms.get(r, ()) for r in roles)

    def global_grants(self, permission):
        """True when a global role grants ``permission`` (object-scope ids everywhere, plus global-scope ids)."""
        rm = self.role_map
        return any(permission in rm.object_perms.get(r, ()) or permission in rm.global_perms.get(r, ())
                   for r in self.global_roles)

    def is_global_owner(self):
        return bool(self.global_roles & self.role_map.owner_roles)

    def product_scope(self, permission):
        """(product ids, product-type ids) where a membership grants ``permission``; ignores global roles."""
        product_ids = frozenset(pid for pid, roles in self.prod_roles.items() if self._granted(roles, permission))
        pt_ids = frozenset(ptid for ptid, roles in self.pt_roles.items() if self._granted(roles, permission))
        return product_ids, pt_ids

    def on_product(self, product_id, product_type_id, permission):
        if self.global_grants(permission):
            return True
        if self._granted(self.prod_roles.get(product_id, ()), permission):
            return True
        return self._granted(self.pt_roles.get(product_type_id, ()), permission)

    def on_product_type(self, product_type_id, permission):
        return self.global_grants(permission) or self._granted(self.pt_roles.get(product_type_id, ()), permission)

    def on_group(self, group_id, permission):
        return self.global_grants(permission) or self._granted(self.group_roles.get(group_id, ()), permission)

    def product_types_viewable_through_products(self):
        """
        Upstream's rule, which breadcrumbs and the organization list need: a user may view a product type when they
        may view one of its products. Returns (types of products a product membership lets them view, types whose own
        membership grants Product_View); the second set counts only for types that hold at least one product.
        """
        view = int(Permissions.Product_View)
        through_products = frozenset(self.prod_type_of[pid] for pid, roles in self.prod_roles.items()
                                     if self._granted(roles, view))
        through_type_roles = frozenset(ptid for ptid, roles in self.pt_roles.items() if self._granted(roles, view))
        return through_products, through_type_roles


_NO_ACCESS = None


def _int(value):
    return Value(value, output_field=IntegerField())


def _source(queryset, kind, obj, extra=None):
    # Every column is an annotation, declared in the same order in every branch, so the UNION's columns line up.
    return queryset.annotate(
        rbac_kind=_int(kind), rbac_obj=obj, rbac_role=F("role_id"), rbac_extra=extra if extra is not None else _int(0),
    ).values_list("rbac_kind", "rbac_obj", "rbac_role", "rbac_extra")


@cache_for_request_or_task
def rbac_effective_access(user_pk):
    role_map = rbac_role_map()
    user_groups = Dojo_Group_Member.objects.filter(user_id=user_pk).values("group_id")
    rows = _source(
        Global_Role.objects.filter(Q(user_id=user_pk) | Q(group_id__in=user_groups), role__isnull=False),
        _GLOBAL, _int(0),
    ).union(
        _source(Product_Type_Member.objects.filter(user_id=user_pk), _PRODUCT_TYPE, F("product_type_id")),
        _source(Product_Type_Group.objects.filter(group_id__in=user_groups), _PRODUCT_TYPE, F("product_type_id")),
        _source(Product_Member.objects.filter(user_id=user_pk), _PRODUCT, F("product_id"),
                F("product__prod_type_id")),
        _source(Product_Group.objects.filter(group_id__in=user_groups), _PRODUCT, F("product_id"),
                F("product__prod_type_id")),
        _source(Dojo_Group_Member.objects.filter(user_id=user_pk), _GROUP, F("group_id")),
        all=True,
    )
    global_roles, pt_roles, prod_roles, prod_type_of, group_roles = set(), {}, {}, {}, {}
    for kind, obj, role_id, extra in rows:
        if kind == _GLOBAL:
            global_roles.add(role_id)
        elif kind == _PRODUCT_TYPE:
            pt_roles.setdefault(obj, set()).add(role_id)
        elif kind == _PRODUCT:
            prod_roles.setdefault(obj, set()).add(role_id)
            prod_type_of[obj] = extra
        else:
            group_roles.setdefault(obj, set()).add(role_id)
    return Access(
        role_map=role_map,
        global_roles=frozenset(global_roles),
        pt_roles={k: frozenset(v) for k, v in pt_roles.items()},
        prod_roles={k: frozenset(v) for k, v in prod_roles.items()},
        prod_type_of=prod_type_of,
        group_roles={k: frozenset(v) for k, v in group_roles.items()},
    )


# cache_for_request_or_task keys are str((function name, current user pk, *args, marker, ...)).
# The lists: every get_authorized_* wrapper, and api_v3's organization id set built from one.
_CACHED_LISTS_PREFIXES = ("('get_authorized_", "('_authorized_organization_ids'")
_ACCESS_PREFIX = "('rbac_effective_access', "
_ROLE_MAP_PREFIX = "('rbac_role_map', "


def invalidate_effective_access(user_pk=None):
    """
    Drop cached access from the current request and task cache: ``user_pk``'s access, or everyone's when None (a
    group or global-role change reaches several users), plus every cached list built from access.
    """
    own_entry = None if user_pk is None else re.compile(rf"^\('rbac_effective_access', (?:None|\d+), {int(user_pk)}, ")
    for cache in (get_request_cache(), get_task_cache()):
        if cache is None:
            continue
        for key in [k for k in vars(cache) if isinstance(k, str)]:
            if key.startswith(_CACHED_LISTS_PREFIXES) or (
                    key.startswith(_ACCESS_PREFIX) and (own_entry is None or own_entry.match(key))):
                delattr(cache, key)


def invalidate_role_map():
    """Drop the cached role map from the current request and task cache, and with it everyone's cached access."""
    for cache in (get_request_cache(), get_task_cache()):
        if cache is None:
            continue
        for key in [k for k in vars(cache) if isinstance(k, str) and k.startswith(_ROLE_MAP_PREFIX)]:
            delattr(cache, key)
    invalidate_effective_access()


def is_unrestricted_user(user):
    return bool(user) and not getattr(user, "is_anonymous", False) and bool(user.is_superuser)


def effective_access(user):
    """The user's Access, or None for a missing or anonymous user (who has none)."""
    if not user or getattr(user, "is_anonymous", False):
        return _NO_ACCESS
    return rbac_effective_access(user.pk)
