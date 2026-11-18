from django.contrib import admin

from dojo.pro.hierarchy.models import ArchiveRecord, AssetLink, ChangePlan


@admin.register(AssetLink)
class AssetLinkAdmin(admin.ModelAdmin):
    list_display = ("source", "relationship", "target", "origin", "created_by", "created_at")
    list_filter = ("relationship", "origin")
    raw_id_fields = ("source", "target", "created_by")


@admin.register(ChangePlan)
class ChangePlanAdmin(admin.ModelAdmin):
    list_display = ("name", "status", "source", "created_by", "created_at", "applied_at")
    list_filter = ("status", "source")
    raw_id_fields = ("inverse_of", "created_by", "applied_by")
    readonly_fields = ("ops", "diff", "result", "summary", "created_at", "apply_started_at", "applied_at", "updated_at")


@admin.register(ArchiveRecord)
class ArchiveRecordAdmin(admin.ModelAdmin):
    list_display = ("model", "object_id", "label", "state", "source", "created_by", "created_at")
    list_filter = ("model", "state", "source")
    raw_id_fields = ("created_by",)
    readonly_fields = [field.name for field in ArchiveRecord._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        # Deleting the record would leave its rows archived with nothing to restore them from.
        return False
