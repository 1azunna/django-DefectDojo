"""
Backfill the usage log from upstream's import history (Test_Import + Test_Import_Finding_Action).

Upstream never recorded who ran an import or how long it took. The user of a first import is taken from
the audit trail (the request context pghistory attached to the Test's insert event) when audit logging was
on; otherwise, and for reimports, it stays empty. Durations stay empty. Backfilled rows are marked with
metadata["backfilled"] = True.
"""
from django.db import migrations
from django.db.models import Count

ACTION_KEYS = {"N": "created", "C": "closed", "R": "reactivated", "U": "untouched"}
BATCH = 1000


def backfill(apps, schema_editor):
    test_import_model = apps.get_model("dojo", "Test_Import")
    action_model = apps.get_model("dojo", "Test_Import_Finding_Action")
    usage_model = apps.get_model("pro_governance", "UsageRecord")
    user_model = apps.get_model("dojo", "Dojo_User")
    try:
        test_event_model = apps.get_model("dojo", "TestEvent")
    except LookupError:
        test_event_model = None

    done = set(usage_model.objects.exclude(test_import_id=None).values_list("test_import_id", flat=True))
    imports = (test_import_model.objects.exclude(id__in=done)
               .values("id", "created", "type", "test_id", "test__scan_type", "test__test_type__name",
                       "test__engagement__product_id")
               .order_by("id"))
    user_ids = set(user_model.objects.values_list("id", flat=True))
    pending = list(imports)
    for start in range(0, len(pending), BATCH):
        chunk = pending[start:start + BATCH]
        ids = [row["id"] for row in chunk]
        counts = {}
        for row in (action_model.objects.filter(test_import_id__in=ids)
                    .values("test_import_id", "action").annotate(n=Count("id"))):
            key = ACTION_KEYS.get(row["action"])
            if key:
                counts.setdefault(row["test_import_id"], {})[key] = row["n"]
        creators = {}
        if test_event_model is not None:
            test_ids = [row["test_id"] for row in chunk]
            for event in (test_event_model.objects.filter(pgh_label="insert", pgh_obj_id__in=test_ids)
                          .exclude(pgh_context=None).values("pgh_obj_id", "pgh_context__metadata")):
                uid = (event["pgh_context__metadata"] or {}).get("user")
                if isinstance(uid, int) and uid in user_ids:
                    creators.setdefault(event["pgh_obj_id"], uid)
        records = []
        for row in chunk:
            c = counts.get(row["id"], {})
            created, closed = c.get("created", 0), c.get("closed", 0)
            reactivated, untouched = c.get("reactivated", 0), c.get("untouched", 0)
            reimport = row["type"] == "reimport"
            scan_type = row["test__scan_type"] or row["test__test_type__name"] or ""
            records.append(usage_model(
                event_type="reimport" if reimport else "import",
                event_subtype=scan_type[:255],
                timestamp=row["created"],
                user_id=None if reimport else creators.get(row["test_id"]),
                product_id=row["test__engagement__product_id"],
                test_id=row["test_id"],
                test_import_id=row["id"],
                count=created + closed + reactivated + untouched,
                count_created=created,
                count_closed=closed,
                count_reactivated=reactivated,
                count_untouched=untouched,
                duration_ms=None,
                metadata={"test_id": row["test_id"], "test_import_id": row["id"], "scan_type": scan_type,
                          "created": created, "closed": closed, "reactivated": reactivated,
                          "untouched": untouched, "backfilled": True},
            ))
        usage_model.objects.bulk_create(records, batch_size=BATCH)


class Migration(migrations.Migration):

    dependencies = [
        ("pro_governance", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(backfill, migrations.RunPython.noop),
    ]
