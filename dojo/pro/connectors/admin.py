from django.contrib import admin

from dojo.pro.connectors.models import (
    McpServiceSettings,
    UpstreamConnector,
    UpstreamOperation,
    UpstreamOperationImport,
    UpstreamRecord,
    UpstreamRecordTest,
)


@admin.register(UpstreamConnector)
class UpstreamConnectorAdmin(admin.ModelAdmin):
    # The encrypted secret is not editable and never listed; it is set through the connector form only.
    list_display = ("id", "connector_key", "tool_configuration", "enabled", "sync_interval_hours", "updated")
    list_filter = ("connector_key", "enabled")
    exclude = ("secret",)
    raw_id_fields = ("tool_configuration", "created_by")


class UpstreamRecordTestInline(admin.TabularInline):
    model = UpstreamRecordTest
    extra = 0
    raw_id_fields = ("test",)


@admin.register(UpstreamRecord)
class UpstreamRecordAdmin(admin.ModelAdmin):
    list_display = ("id", "connector", "vendor_id", "vendor_key_2", "vendor_name", "kind", "state", "product")
    list_filter = ("kind", "state")
    raw_id_fields = ("connector", "product", "engagement", "api_scan_configuration")
    inlines = (UpstreamRecordTestInline,)


class UpstreamOperationImportInline(admin.TabularInline):
    model = UpstreamOperationImport
    extra = 0
    raw_id_fields = ("record", "test", "test_import")


@admin.register(UpstreamOperation)
class UpstreamOperationAdmin(admin.ModelAdmin):
    list_display = ("id", "connector", "operation", "status", "trigger", "queued_at", "start_time", "end_time")
    list_filter = ("operation", "status", "trigger")
    raw_id_fields = ("connector", "requested_by")
    inlines = (UpstreamOperationImportInline,)


@admin.register(McpServiceSettings)
class McpServiceSettingsAdmin(admin.ModelAdmin):
    list_display = ("id", "enabled", "updated", "updated_by")
    raw_id_fields = ("updated_by",)
