"""
Seed the non-deletable Default engine and the (disabled) Finding Enrichment Settings singleton.

The Default engine uses every multiplier at 1.00x and the recommended thresholds of that configuration
(Critical maximum 440.00 x 0.10 / 0.47 / 0.66 / 1.00; see services.normalization_table). The values are
written out here so the migration does not depend on code that may change later.
"""
from django.db import migrations

DEFAULT_ENGINE = {
    "name": "Default",
    "description": "Default prioritization engine: every multiplier at 1.00x the base value.",
    "is_default": True,
    "low_risk_threshold": 44.0,
    "medium_risk_threshold": 206.8,
    "needs_action_risk_threshold": 290.4,
    "urgent_risk_threshold": 440.0,
    "actively_exploited_risk_floor": "Needs Action",
}


def seed(apps, schema_editor):
    engine_model = apps.get_model("pro_prioritization", "PrioritizationEngine")
    settings_model = apps.get_model("pro_prioritization", "FindingEnrichmentSettings")
    if not engine_model.objects.filter(is_default=True).exists():
        existing = engine_model.objects.filter(name=DEFAULT_ENGINE["name"]).first()
        if existing:
            existing.is_default = True
            existing.save(update_fields=["is_default"])
        else:
            engine_model.objects.create(**DEFAULT_ENGINE)
    settings_model.objects.get_or_create(pk=1)


def unseed(apps, schema_editor):
    # Nothing to undo: reversing 0001 drops the tables.
    pass


class Migration(migrations.Migration):

    dependencies = [
        ("pro_prioritization", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(seed, unseed),
    ]
