from django.contrib import admin

from dojo.pro.prioritization.models import (
    CriticalitySLAMapping,
    FindingEnrichmentSettings,
    FindingPriority,
    PrioritizationEngine,
    ProductPrioritization,
    RiskSLAConfiguration,
    RiskSLASettings,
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


class _ReadOnlyAdmin(admin.ModelAdmin):

    """
    Read-only: changes go through the Service Level Agreements pages, which recalculate the deadlines they move.

    Deleting stays possible so an SLA configuration can still be deleted here with its Risk fields.
    """

    def get_readonly_fields(self, request, obj=None):
        return [f.name for f in self.model._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(RiskSLASettings)
class RiskSLASettingsAdmin(_ReadOnlyAdmin):
    list_display = ("__str__", "enabled", "updated", "updated_by")


@admin.register(RiskSLAConfiguration)
class RiskSLAConfigurationAdmin(_ReadOnlyAdmin):
    list_display = ("sla_configuration", "configuration_type", "urgent_risk", "needs_action_risk", "medium_risk",
                    "low_risk", "cap_by_kev_due_date")


@admin.register(CriticalitySLAMapping)
class CriticalitySLAMappingAdmin(_ReadOnlyAdmin):
    list_display = ("id", "business_criticality", "sla_configuration", "enabled", "updated_at")
