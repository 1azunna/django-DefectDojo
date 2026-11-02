from django.contrib import admin

from dojo.pro.prioritization.models import (
    FindingEnrichmentSettings,
    FindingPriority,
    PrioritizationEngine,
    ProductPrioritization,
)


@admin.register(PrioritizationEngine)
class PrioritizationEngineAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "is_default", "low_risk_threshold", "medium_risk_threshold",
                    "needs_action_risk_threshold", "urgent_risk_threshold", "async_updating")
    readonly_fields = ("is_default", "async_updating", "last_recalculated_at")

    def has_delete_permission(self, request, obj=None):
        return not (obj and obj.is_default) and super().has_delete_permission(request, obj)


@admin.register(ProductPrioritization)
class ProductPrioritizationAdmin(admin.ModelAdmin):
    list_display = ("product", "engine", "updated")
    raw_id_fields = ("product",)


@admin.register(FindingPriority)
class FindingPriorityAdmin(admin.ModelAdmin):
    list_display = ("finding", "priority", "risk", "risk_score", "engine", "overridden", "calculated_at")
    list_filter = ("risk", "overridden", "engine")
    raw_id_fields = ("finding",)
    readonly_fields = ("calculated_at",)


@admin.register(FindingEnrichmentSettings)
class FindingEnrichmentSettingsAdmin(admin.ModelAdmin):
    list_display = ("__str__", "epss_lookup_enabled", "kev_lookup_enabled", "epss_last_status", "kev_last_status")
