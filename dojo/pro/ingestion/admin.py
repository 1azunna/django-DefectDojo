from django.contrib import admin

from dojo.pro.ingestion.models import IngestionAnomaly, IngestionApiImport, IngestionHealthSettings, IngestionSource


class _ReadOnlyAdmin(admin.ModelAdmin):

    """Read-only: these rows are written by the check and the post-import hook, never by hand."""

    def get_readonly_fields(self, request, obj=None):
        return [f.name for f in self.model._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(IngestionHealthSettings)
class IngestionHealthSettingsAdmin(_ReadOnlyAdmin):
    list_display = ("id", "enabled", "updated", "updated_by")


@admin.register(IngestionSource)
class IngestionSourceAdmin(_ReadOnlyAdmin):
    list_display = ("id", "kind", "connector", "rule", "product", "scan_type", "status", "open_anomalies", "computed_at")
    list_filter = ("kind", "status")


@admin.register(IngestionAnomaly)
class IngestionAnomalyAdmin(_ReadOnlyAdmin):
    list_display = ("id", "source", "kind", "status", "detected_at", "acknowledged_at", "resolved_at", "notified_at")
    list_filter = ("kind", "status")


@admin.register(IngestionApiImport)
class IngestionApiImportAdmin(_ReadOnlyAdmin):
    list_display = ("id", "product", "scan_type", "reimport", "findings", "imported_at")
