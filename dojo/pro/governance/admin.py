from django.contrib import admin

from dojo.pro.governance.models import UsageRecord


@admin.register(UsageRecord)
class UsageRecordAdmin(admin.ModelAdmin):

    """Read-only: usage records are written by the import hook, never by hand."""

    list_display = ("id", "timestamp", "event_type", "event_subtype", "user", "product", "count")
    list_filter = ("event_type",)
    readonly_fields = [f.name for f in UsageRecord._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
