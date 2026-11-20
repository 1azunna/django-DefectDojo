"""
The global tier rule (identity.md): a role held as a global role ranks as the highest built-in role whose permission
set it fully covers (object-scope and global-scope ids), and a custom role never ranks as Owner, however much it
covers. A built-in role ranks as itself.

Where the tier matters in this fork:
- ``user_is_superuser_or_global_owner`` and role management: global Owner tier only, which only the built-in Owner
  has (``resolver.RoleMap.owner_roles`` takes roles that are both ``is_owner`` and built-in).
- ``pro_rbac_switch_back --apply-global-roles``: Owner tier -> superuser, Maintainer / Writer / API_Importer tier ->
  staff, as upstream 0268 mapped the built-ins.
- the API's ``is_owner_tier``.
Configuration permissions do not depend on the tier: they stay superuser, staff or a Django permission (build plan
§2.3 option A), so a custom global role, whatever it covers, carries none.
"""
from dojo.pro.rbac.builtins import BUILTIN_ROLES, GLOBAL, OBJECT
from dojo.pro.rbac.models import Role, RoleDetail, RolePermission

OWNER = "Owner"
# Highest first. Reader and API_Importer do not cover each other; API_Importer ranks above Reader as upstream did.
ORDER = ("Owner", "Maintainer", "Writer", "API_Importer", "Reader")
STAFF_TIERS = frozenset({"Maintainer", "Writer", "API_Importer"})


def tier_of(name, pairs, *, is_system):
    """The tier of a role given its name, built-in flag and (permission, scope) pairs; None when it covers none."""
    if is_system and name in BUILTIN_ROLES:
        return name
    objects = {p for p, s in pairs if s == OBJECT}
    globals_ = {p for p, s in pairs if s == GLOBAL}
    for tier in ORDER:
        if tier == OWNER:
            continue
        _preferred_id, object_perms, global_perms, _is_owner = BUILTIN_ROLES[tier]
        if object_perms <= objects and global_perms <= globals_:
            return tier
    return None


def tiers_by_role():
    """{role_id: tier or None} for every role."""
    pairs = {}
    for role_id, permission, scope in RolePermission.objects.values_list("role_id", "permission", "scope"):
        pairs.setdefault(role_id, set()).add((permission, scope))
    system = set(RoleDetail.objects.filter(is_system=True).values_list("role_id", flat=True))
    return {role_id: tier_of(name, pairs.get(role_id, set()), is_system=role_id in system)
            for role_id, name in Role.objects.values_list("id", "name")}


def roles_in_tiers(tiers):
    return {role_id for role_id, tier in tiers_by_role().items() if tier in tiers}
