"""
Upstream DefectDojo 3.6.0 removes Tool_Configuration (dojo 0318) and Product_API_Scan_Configuration (dojo 0317).

An upstream connector kept its label and location on a Tool_Configuration and a mapped OSS API record kept an API
Scan Configuration. This copies the label and location onto the connector and drops both foreign keys. It runs
before dojo 0317 (``run_before``), so on an existing database the rows are copied while the OSS tables still exist,
and on a fresh one the dojo migrations never delete a model a Pro field still points at.

Not reversible with data: the reverse adds the foreign keys back empty, and dojo 0318 has dropped the tables.
"""
from django.db import migrations, models


def copy_label_and_location(apps, schema_editor):
    UpstreamConnector = apps.get_model("pro_connectors", "UpstreamConnector")
    for connector in UpstreamConnector.objects.select_related("tool_configuration").iterator():
        tool = connector.tool_configuration
        connector.label = (tool.name or "")[:200]
        connector.location = (tool.url or "")[:2000]
        connector.save(update_fields=["label", "location"])


class Migration(migrations.Migration):

    dependencies = [
        ("dojo", "0316_system_settings_behaviour_settings"),
        ("pro_connectors", "0014_jira_push_error_seen_index"),
    ]

    run_before = [
        ("dojo", "0317_remove_api_scan_configuration"),
    ]

    operations = [
        migrations.AddField(
            model_name="upstreamconnector",
            name="label",
            field=models.CharField(default="", max_length=200, verbose_name="Label"),
        ),
        migrations.AddField(
            model_name="upstreamconnector",
            name="location",
            field=models.CharField(blank=True, default="", max_length=2000, verbose_name="Location"),
        ),
        migrations.RunPython(copy_label_and_location, migrations.RunPython.noop),
        migrations.RemoveField(
            model_name="upstreamconnector",
            name="tool_configuration",
        ),
        migrations.RemoveField(
            model_name="upstreamrecord",
            name="api_scan_configuration",
        ),
        migrations.AlterField(
            model_name="upstreamrecord",
            name="vendor_id",
            field=models.CharField(help_text="The record's key in the tool.", max_length=200),
        ),
        migrations.AlterField(
            model_name="upstreamrecord",
            name="vendor_key_2",
            field=models.CharField(blank=True, default="", help_text="The record's second key in the tool, when it has one.", max_length=200),
        ),
    ]
