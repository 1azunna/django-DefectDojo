from django.contrib import admin

from dojo.pro.insights.models import InsightsSettings


@admin.register(InsightsSettings)
class InsightsSettingsAdmin(admin.ModelAdmin):
    list_display = ("minutes_saved_per_finding", "cost_saved_per_finding", "currency_symbol", "updated")
    readonly_fields = ("updated", "updated_by")

    def has_add_permission(self, request):
        return super().has_add_permission(request) and not InsightsSettings.objects.exists()

    def has_delete_permission(self, request, obj=None):
        return False

    def save_model(self, request, obj, form, change):
        obj.updated_by = request.user
        super().save_model(request, obj, form, change)
