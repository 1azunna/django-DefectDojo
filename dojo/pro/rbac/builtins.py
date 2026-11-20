"""
The five built-in roles and their permission sets (identity.md "RBAC mode with Roles and Groups pages", captured from
the Pro demo; OSS ``Permissions`` ids). API_Importer keeps 1206 (Engagement_Edit) and 1306 (Test_Edit), which reimport
needs: it updates the test, and closing old findings or moving the engagement end date edits the engagement.

``seed_builtin_roles`` takes the model classes so migration 0003 can pass its historical models and tests the live
ones. It is idempotent: roles already in dojo_role (upstream seeds ids 1-5 in dojo 0106 and the role fixture) are
matched by name, and a built-in's permission rows are set to exactly the set below.
"""
from django.core.management.color import no_style
from django.db import connection

from dojo.authorization.roles_permissions import Roles

OBJECT = 1
GLOBAL = 2

READER = frozenset({
    1002, 1102, 1202, 1302, 1402, 1502, 1702, 1803, 1902, 2002, 2102, 2202, 2302, 2402, 2502, 2602,
})
API_IMPORTER = frozenset({
    1002, 1102, 1202, 1203, 1206, 1302, 1306, 1402, 1404, 1502, 1702, 1902, 2002, 2102, 2402,
})
WRITER = READER | frozenset({
    1203, 1206, 1303, 1306, 1403, 1404, 1406, 1503, 1506, 1606, 1802, 1803, 1806, 1903, 1906, 1907, 2303, 2306, 2307,
    2403, 2406,
})
MAINTAINER = frozenset({
    1001, 1002, 1003, 1004, 1006, 1102, 1103, 1104, 1106, 1107, 1202, 1203, 1206, 1207, 1302, 1303, 1306, 1307, 1402,
    1403, 1404, 1406, 1407, 1502, 1503, 1506, 1507, 1606, 1607, 1702, 1802, 1803, 1806, 1807, 1902, 1903, 1906, 1907,
    2002, 2003, 2006, 2007, 2102, 2103, 2106, 2107, 2202, 2203, 2204, 2206, 2302, 2303, 2306, 2307, 2402, 2403, 2406,
    2407, 2502, 2503, 2506, 2507, 2602, 2603, 2606, 2607,
})
OWNER = MAINTAINER | frozenset({1005, 1007, 1105, 1108, 2005, 2105, 2205, 2207})

# name -> (preferred id on a database that has no such role yet, object-scope set, global-scope set, is_owner)
BUILTIN_ROLES = {
    "Reader": (Roles.Reader, READER, frozenset(), False),
    "API_Importer": (Roles.API_Importer, API_IMPORTER, frozenset(), False),
    "Writer": (Roles.Writer, WRITER, frozenset(), False),
    "Maintainer": (Roles.Maintainer, MAINTAINER, frozenset({1008}), False),
    "Owner": (Roles.Owner, OWNER, frozenset({1008}), True),
}


def seed_builtin_roles(Role, RoleDetail, RolePermission):  # noqa: N803 -- model classes, historical or live
    created_with_id = False
    for name, (preferred_id, object_perms, global_perms, is_owner) in BUILTIN_ROLES.items():
        role = Role.objects.filter(name=name).first()
        if role is None:
            if Role.objects.filter(pk=int(preferred_id)).exists():
                role = Role.objects.create(name=name, is_owner=is_owner)
            else:
                role = Role.objects.create(pk=int(preferred_id), name=name, is_owner=is_owner)
                created_with_id = True
        elif role.is_owner != is_owner:
            role.is_owner = is_owner
            role.save(update_fields=["is_owner"])
        detail, _ = RoleDetail.objects.get_or_create(role=role, defaults={"is_system": True})
        if not detail.is_system:
            detail.is_system = True
            detail.save(update_fields=["is_system"])
        wanted = {(p, OBJECT) for p in object_perms} | {(p, GLOBAL) for p in global_perms}
        have = {(rp.permission, rp.scope): rp.id for rp in RolePermission.objects.filter(role=role)}
        stale = [rp_id for key, rp_id in have.items() if key not in wanted]
        if stale:
            RolePermission.objects.filter(id__in=stale).delete()
        RolePermission.objects.bulk_create(
            [RolePermission(role=role, permission=p, scope=s) for p, s in sorted(wanted - have.keys())],
        )
    if created_with_id:
        # An insert with an explicit id does not advance the id sequence; move it past the ids just used.
        with connection.cursor() as cursor:
            for sql in connection.ops.sequence_reset_sql(no_style(), [Role]):
                cursor.execute(sql)
