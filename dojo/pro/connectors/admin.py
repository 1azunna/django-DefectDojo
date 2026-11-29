from django.contrib import admin

from dojo.pro.connectors.models import (
    DownstreamConnector,
    DownstreamError,
    DownstreamSettings,
    DownstreamTicket,
    IssueTrackerAssignment,
    IssueTrackerMapping,
    JiraPushError,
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
    list_display = ("id", "enabled", "hierarchy_tools", "reporting_tools", "dashboards_tools", "updated", "updated_by")
    raw_id_fields = ("updated_by",)


@admin.register(DownstreamSettings)
class DownstreamSettingsAdmin(admin.ModelAdmin):
    list_display = ("id", "enabled", "updated", "updated_by")
    raw_id_fields = ("updated_by",)


@admin.register(DownstreamConnector)
class DownstreamConnectorAdmin(admin.ModelAdmin):
    # The encrypted token is not editable and never listed; it is set through the connector form only.
    list_display = ("id", "integration_type", "label", "location", "enabled", "updated")
    list_filter = ("integration_type", "enabled")
    exclude = ("secret",)
    raw_id_fields = ("created_by",)


@admin.register(IssueTrackerMapping)
class IssueTrackerMappingAdmin(admin.ModelAdmin):
    list_display = ("id", "connector", "label", "push_notes", "updated")
    raw_id_fields = ("connector",)


@admin.register(IssueTrackerAssignment)
class IssueTrackerAssignmentAdmin(admin.ModelAdmin):
    list_display = ("id", "mapping", "product", "engagement", "config", "minimum_severity", "active_only")
    raw_id_fields = ("mapping", "product", "engagement")


@admin.register(DownstreamTicket)
class DownstreamTicketAdmin(admin.ModelAdmin):
    list_display = ("id", "mapping", "finding", "finding_group", "external_id", "state", "last_pushed_at")
    raw_id_fields = ("mapping", "finding", "finding_group")


@admin.register(DownstreamError)
class DownstreamErrorAdmin(admin.ModelAdmin):
    list_display = ("id", "mapping", "error_type", "code", "timestamp")
    list_filter = ("error_type", "code")
    raw_id_fields = ("mapping", "finding", "finding_group")


@admin.register(JiraPushError)
class JiraPushErrorAdmin(admin.ModelAdmin):
    # Read-only: rows are written by the OSS Jira helper's hook and cleared by successful pushes
    list_display = ("id", "jira_instance", "project_key", "operation", "error_type", "code", "attempts", "timestamp")
    list_filter = ("error_type", "operation")
    raw_id_fields = ("finding", "finding_group", "engagement", "jira_instance", "jira_project")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
