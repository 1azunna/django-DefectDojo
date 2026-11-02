import django.db.models.deletion
from django.db import migrations, models


def populate_record_tests(apps, schema_editor):
    UpstreamRecord = apps.get_model("pro_connectors", "UpstreamRecord")
    UpstreamRecordTest = apps.get_model("pro_connectors", "UpstreamRecordTest")
    for record in UpstreamRecord.objects.exclude(test_id__isnull=True):
        UpstreamRecordTest.objects.create(
            record=record,
            subtype="default",
            test_id=record.test_id,
            enabled=True,
            imported_at=record.mapped_at,
        )


def unpopulate_record_tests(apps, schema_editor):
    UpstreamRecord = apps.get_model("pro_connectors", "UpstreamRecord")
    UpstreamRecordTest = apps.get_model("pro_connectors", "UpstreamRecordTest")
    for test_row in UpstreamRecordTest.objects.filter(subtype="default"):
        UpstreamRecord.objects.filter(pk=test_row.record_id).update(test_id=test_row.test_id)


class Migration(migrations.Migration):

    dependencies = [
        ("pro_connectors", "0001_initial"),
        ("dojo", "0300_finding_upper_title_index"),
    ]

    operations = [
        migrations.AddField(
            model_name="upstreamconnector",
            name="options",
            field=models.JSONField(blank=True, default=dict),
        ),
        migrations.AddField(
            model_name="upstreamrecord",
            name="kind",
            field=models.CharField(
                choices=[("project", "Project"), ("tenant", "Tenant"), ("asset", "Asset")],
                default="project",
                max_length=16,
            ),
        ),
        migrations.AddField(
            model_name="upstreamrecord",
            name="attributes",
            field=models.JSONField(blank=True, default=dict),
        ),
        migrations.AddField(
            model_name="upstreamrecord",
            name="last_synced_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.CreateModel(
            name="UpstreamRecordTest",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("subtype", models.CharField(max_length=64)),
                ("enabled", models.BooleanField(default=True)),
                ("minimum_severity", models.CharField(blank=True, default="", max_length=16)),
                ("imported_at", models.DateTimeField(blank=True, null=True)),
                ("record", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="tests", to="pro_connectors.upstreamrecord")),
                ("test", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="+", to="dojo.test")),
            ],
            options={
                "ordering": ("subtype", "id"),
            },
        ),
        migrations.AddConstraint(
            model_name="upstreamrecordtest",
            constraint=models.UniqueConstraint(fields=("record", "subtype"), name="pro_connectors_record_test_unique_subtype"),
        ),
        migrations.RunPython(populate_record_tests, unpopulate_record_tests),
        migrations.RemoveField(
            model_name="upstreamrecord",
            name="test",
        ),
        migrations.AddField(
            model_name="upstreamoperation",
            name="warnings",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="upstreamoperation",
            name="summary",
            field=models.JSONField(blank=True, default=dict),
        ),
        migrations.AddField(
            model_name="upstreamoperationimport",
            name="subtype",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
        migrations.AddField(
            model_name="upstreamoperationimport",
            name="skipped_reason",
            field=models.CharField(blank=True, default="", max_length=200),
        ),
    ]
