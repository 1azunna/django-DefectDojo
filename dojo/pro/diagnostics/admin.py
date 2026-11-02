from django.contrib import admin

from dojo.pro.diagnostics.models import DiagnosticEvent


@admin.register(DiagnosticEvent)
class DiagnosticEventAdmin(admin.ModelAdmin):
    list_display = ("created_at", "source", "provider", "operation", "status", "severity", "summary", "product")
    list_filter = ("source", "status", "severity", "trigger")
    search_fields = ("summary", "provider", "operation")
    readonly_fields = [f.name for f in DiagnosticEvent._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
