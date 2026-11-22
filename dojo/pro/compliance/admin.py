from django.contrib import admin

from dojo.pro.compliance.models import (
    ComplianceSettings,
    CraDeadlineAlert,
    CraReport,
    CraSuggestionDismissal,
    EuEvidenceOverride,
    EuEvidencePack,
    FedrampProfile,
    FrameworkPresetApplication,
    FrameworkPresetChange,
    PciAsvScan,
    PoamItemDetail,
    PoamSnapshot,
    RegulatoryProfile,
    ScanCadencePolicy,
    ScanCadenceStatus,
    TargetedRiskAnalysis,
)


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


@admin.register(RegulatoryProfile)
class RegulatoryProfileAdmin(admin.ModelAdmin):
    list_display = ("id", "product", "cra_product_class", "supports_critical_or_important_function", "support_period_end",
                    "sla_locked", "updated_at")
    list_filter = ("cra_product_class", "supports_critical_or_important_function", "sla_locked")
    raw_id_fields = ("product", "updated_by", "pci_scope_confirmed_by")


@admin.register(ComplianceSettings)
class ComplianceSettingsAdmin(admin.ModelAdmin):
    list_display = ("id", "regulatory_profiles_enabled", "pci_dss_enabled", "eu_evidence_packs_enabled",
                    "certification_catalogs_enabled", "updated_at", "updated_by")
    raw_id_fields = ("updated_by",)


@admin.register(CraReport)
class CraReportAdmin(admin.ModelAdmin):
    list_display = ("id", "title", "product", "kind", "aware_at", "early_warning_submitted_at",
                    "notification_submitted_at", "final_report_submitted_at", "owner")
    list_filter = ("kind",)
    raw_id_fields = ("product", "findings", "owner", "created_by", "updated_by")


@admin.register(CraSuggestionDismissal)
class CraSuggestionDismissalAdmin(admin.ModelAdmin):
    list_display = ("id", "finding", "dismissed_by", "dismissed_at")
    raw_id_fields = ("finding", "dismissed_by")


@admin.register(CraDeadlineAlert)
class CraDeadlineAlertAdmin(admin.ModelAdmin):
    list_display = ("id", "report", "stage", "alerted_at")
    raw_id_fields = ("report",)


@admin.register(FrameworkPresetApplication)
class FrameworkPresetApplicationAdmin(admin.ModelAdmin):

    """Read-only: applications and their revert log are written by the Framework Presets page only."""

    list_display = ("id", "preset_key", "variant", "status", "applied_by", "applied_at", "reverted_at")
    list_filter = ("status", "preset_key")
    readonly_fields = [f.name for f in FrameworkPresetApplication._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(FrameworkPresetChange)
class FrameworkPresetChangeAdmin(admin.ModelAdmin):
    list_display = ("id", "application", "kind", "action", "object_id", "object_name")
    readonly_fields = [f.name for f in FrameworkPresetChange._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(TargetedRiskAnalysis)
class TargetedRiskAnalysisAdmin(admin.ModelAdmin):
    list_display = ("id", "requirement", "title", "owner", "approved_at", "retired")
    list_filter = ("retired",)
    raw_id_fields = ("owner", "approved_by", "created_by", "updated_by")


@admin.register(PciAsvScan)
class PciAsvScanAdmin(admin.ModelAdmin):
    list_display = ("id", "product", "completed_on", "vendor", "passing")
    list_filter = ("passing",)
    raw_id_fields = ("product", "created_by", "updated_by")


@admin.register(EuEvidenceOverride)
class EuEvidenceOverrideAdmin(admin.ModelAdmin):
    list_display = ("id", "product", "catalog", "control_id", "status", "updated_by", "updated")
    list_filter = ("catalog", "status")
    raw_id_fields = ("product", "created_by", "updated_by")


@admin.register(EuEvidencePack)
class EuEvidencePackAdmin(admin.ModelAdmin):

    """Read-only: a pack is frozen when the EU Evidence Packs page generates it."""

    list_display = ("id", "product", "catalog", "catalog_version", "generated_at", "generated_by")
    list_filter = ("catalog",)
    readonly_fields = [f.name for f in EuEvidencePack._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(FedrampProfile)
class FedrampProfileAdmin(admin.ModelAdmin):
    list_display = ("id", "product", "enabled", "poam_prefix", "impact_level", "updated_by", "updated_at")
    list_filter = ("enabled", "impact_level")
    raw_id_fields = ("product", "updated_by")


@admin.register(PoamItemDetail)
class PoamItemDetailAdmin(admin.ModelAdmin):
    list_display = ("id", "finding", "vendor_dependency", "updated_by", "updated")
    raw_id_fields = ("finding", "updated_by")


@admin.register(PoamSnapshot)
class PoamSnapshotAdmin(admin.ModelAdmin):

    """Read-only: a snapshot is frozen when the Federal Compliance page generates it."""

    list_display = ("id", "product", "period", "generated_at", "generated_by")
    readonly_fields = [f.name for f in PoamSnapshot._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
