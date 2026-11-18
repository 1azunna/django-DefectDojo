from django.contrib import admin

from dojo.pro.compliance.models import ScanCadencePolicy, ScanCadenceStatus


@admin.register(ScanCadencePolicy)
class ScanCadencePolicyAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "scope_type", "interval_days", "grace_days", "enabled", "notify")
    list_filter = ("enabled", "scope_type")


@admin.register(ScanCadenceStatus)
class ScanCadenceStatusAdmin(admin.ModelAdmin):

    """Read-only: status rows are written by the evaluator, never by hand."""

    list_display = ("id", "policy", "product", "status", "last_test_at", "overdue_since", "computed_at")
    list_filter = ("status",)
    readonly_fields = [f.name for f in ScanCadenceStatus._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
