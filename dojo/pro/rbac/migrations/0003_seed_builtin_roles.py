"""Seed the five built-in roles (Reader, API_Importer, Writer, Maintainer, Owner); idempotent, see builtins.py."""
from django.db import migrations

from dojo.pro.rbac.builtins import seed_builtin_roles


def seed(apps, schema_editor):
    seed_builtin_roles(
        apps.get_model("pro_rbac", "Role"),
        apps.get_model("pro_rbac", "RoleDetail"),
        apps.get_model("pro_rbac", "RolePermission"),
    )


class Migration(migrations.Migration):

    dependencies = [
        ("pro_rbac", "0002_side_tables"),
    ]

    operations = [
        migrations.RunPython(seed, migrations.RunPython.noop),
    ]
