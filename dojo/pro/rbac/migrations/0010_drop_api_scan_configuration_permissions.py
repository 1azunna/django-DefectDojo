"""
Upstream DefectDojo 3.6.0 removes API Scan Configurations and their four permissions (Product_API_Scan_Configuration
View 2502, Add 2503, Edit 2506, Delete 2507). A role that granted them would keep rows for permissions no page, API
or check knows any more; this deletes them from every role, built-in or custom. Not reversible with data.
"""
from django.db import migrations

REMOVED_PERMISSIONS = (2502, 2503, 2506, 2507)


def drop_removed_permissions(apps, schema_editor):
    RolePermission = apps.get_model("pro_rbac", "RolePermission")
    RolePermission.objects.filter(permission__in=REMOVED_PERMISSIONS).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("pro_rbac", "0009_content_owner"),
    ]

    operations = [
        migrations.RunPython(drop_removed_permissions, migrations.RunPython.noop),
    ]
