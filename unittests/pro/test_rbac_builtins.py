"""
RBAC built-in roles (R1a): migration 0003 seeds Reader, API_Importer, Writer, Maintainer and Owner onto the existing
dojo_role rows with exactly the permission sets identity.md captured from the Pro demo, and the seed is idempotent.
"""
from django.core.management.color import no_style
from django.db import connection, transaction

from dojo.authorization.roles_permissions import Roles
from dojo.pro.rbac.builtins import seed_builtin_roles
from dojo.pro.rbac.models import Role, RoleDetail, RolePermission
from unittests.dojo_test_case import DojoTestCase

# Frozen copy of identity.md "RBAC mode with Roles and Groups pages", Built-in sets (live demo capture). Kept as
# literals on purpose: the test must not read builtins.py, which it checks.
READER = {1002, 1102, 1202, 1302, 1402, 1502, 1702, 1803, 1902, 2002, 2102, 2202, 2302, 2402, 2502, 2602}
API_IMPORTER = {1002, 1102, 1202, 1203, 1206, 1302, 1306, 1402, 1404, 1502, 1702, 1902, 2002, 2102, 2402}
WRITER = (READER - {1803}) | {1203, 1206, 1303, 1306, 1403, 1404, 1406, 1503, 1506, 1606, 1802, 1806, 1903, 1906,
                              1907, 2303, 2306, 2307, 2403, 2406, 1803}
MAINTAINER = {
    1001, 1002, 1003, 1004, 1006, 1102, 1103, 1104, 1106, 1107, 1202, 1203, 1206, 1207, 1302, 1303, 1306, 1307, 1402,
    1403, 1404, 1406, 1407, 1502, 1503, 1506, 1507, 1606, 1607, 1702, 1802, 1803, 1806, 1807, 1902, 1903, 1906, 1907,
    2002, 2003, 2006, 2007, 2102, 2103, 2106, 2107, 2202, 2203, 2204, 2206, 2302, 2303, 2306, 2307, 2402, 2403, 2406,
    2407, 2502, 2503, 2506, 2507, 2602, 2603, 2606, 2607,
}
OWNER = MAINTAINER | {1005, 1007, 1105, 1108, 2005, 2105, 2205, 2207}
EXPECTED = {
    "Reader": (READER, set()),
    "API_Importer": (API_IMPORTER, set()),
    "Writer": (WRITER, set()),
    "Maintainer": (MAINTAINER, {1008}),
    "Owner": (OWNER, {1008}),
}


def _reset_role_sequence():
    with connection.cursor() as cursor:
        for sql in connection.ops.sequence_reset_sql(no_style(), [Role]):
            cursor.execute(sql)


def _stored():
    stored = {}
    for name in EXPECTED:
        rows = RolePermission.objects.filter(role__name=name)
        stored[name] = ({p for p, s in rows.values_list("permission", "scope") if s == 1},
                        {p for p, s in rows.values_list("permission", "scope") if s == 2})
    return stored


class BuiltinRolesTest(DojoTestCase):

    def test_migration_seeded_the_identity_md_sets_on_the_existing_role_ids(self):
        # Read before anything reseeds: what migration 0003 left in the test database.
        self.assertEqual(_stored(), EXPECTED)
        for name in EXPECTED:
            role = Role.objects.get(name=name)
            # The upstream ids (dojo 0106 / role fixture), so OSS's Roles enum and stored memberships still line up.
            self.assertEqual(role.pk, int(Roles[name]))
            self.assertEqual(role.is_owner, name == "Owner")
            self.assertTrue(RoleDetail.objects.get(role=role).is_system)

    def test_seed_is_idempotent_and_restores_exact_sets(self):
        api_importer = Role.objects.get(name="API_Importer")
        RolePermission.objects.filter(role=api_importer, permission=1306).delete()
        RolePermission.objects.create(role=api_importer, permission=1407, scope=1)
        seed_builtin_roles(Role, RoleDetail, RolePermission)
        self.assertEqual(_stored(), EXPECTED)
        counts = (Role.objects.count(), RoleDetail.objects.count(), RolePermission.objects.count())
        seed_builtin_roles(Role, RoleDetail, RolePermission)
        self.assertEqual((Role.objects.count(), RoleDetail.objects.count(), RolePermission.objects.count()), counts)

    def test_api_importer_keeps_engagement_and_test_edit_for_reimport(self):
        seed_builtin_roles(Role, RoleDetail, RolePermission)
        granted = set(RolePermission.objects.filter(role__name="API_Importer", scope=1).values_list("permission",
                                                                                                   flat=True))
        self.assertLessEqual({1206, 1306, 1404}, granted)

    def test_seed_creates_missing_roles_on_their_upstream_ids(self):
        # A database without the built-ins (no fixture, no dojo 0106 rows) gets them on ids 1-5, and the id sequence
        # moves past them so the next role does not collide.
        RolePermission.objects.all().delete()
        RoleDetail.objects.all().delete()
        Role.objects.filter(name__in=EXPECTED).delete()
        # As on a database whose role ids were never drawn from the sequence. setval is not transactional, so the
        # cleanup moves the sequence past every id again whatever the outcome.
        self.addCleanup(_reset_role_sequence)
        with connection.cursor() as cursor:
            cursor.execute("SELECT setval(pg_get_serial_sequence('dojo_role', 'id'), 1, false)")
        seed_builtin_roles(Role, RoleDetail, RolePermission)
        self.assertEqual(_stored(), EXPECTED)
        self.assertEqual({r.name: r.pk for r in Role.objects.filter(name__in=EXPECTED)},
                         {name: int(Roles[name]) for name in EXPECTED})
        with transaction.atomic():  # a savepoint, so a collision cannot abort the cleanup's transaction
            self.assertGreater(Role.objects.create(name="Custom after seed").pk, 5)
