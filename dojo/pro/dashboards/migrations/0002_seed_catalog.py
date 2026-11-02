from django.db import migrations


def seed_catalog(apps, schema_editor):
    from dojo.pro.dashboards.catalog import sync_catalog  # noqa: PLC0415 -- static template data, no models

    sync_catalog(apps.get_model("pro_dashboards", "DashboardLayout"))


def remove_catalog(apps, schema_editor):
    apps.get_model("pro_dashboards", "DashboardLayout").objects.filter(is_catalog=True).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("pro_dashboards", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(seed_catalog, remove_catalog),
    ]
