from django.contrib import admin

from dojo.pro.ingest.models import HostAssignment, UniversalParser


@admin.register(UniversalParser)
class UniversalParserAdmin(admin.ModelAdmin):
    list_display = ("id", "label", "active", "file_type", "created_at")
    # active and the tool flags are mirrored on the Test_Type; they change through the Pro page, which keeps both in step
    readonly_fields = ("label", "active", "file_type", "records_path", "static_tool", "dynamic_tool", "test_type",
                       "identity_generation", "created_by", "created_at", "updated_at")
    search_fields = ("label",)

    def has_add_permission(self, request):
        return False  # created through the wizard, which also creates the test type and the first revision

    def has_delete_permission(self, request, obj=None):
        return False  # no delete, as in Pro; deactivate instead


@admin.register(HostAssignment)
class HostAssignmentAdmin(admin.ModelAdmin):
    list_display = ("id", "host", "product", "created_by", "created")
    search_fields = ("host",)
    readonly_fields = ("host", "product", "created_by", "created")

    def has_add_permission(self, request):
        return False  # created by assigning findings, which checks the asset permissions

    def has_change_permission(self, request, obj=None):
        return False  # a rule is removed and recreated, never edited

    def has_delete_permission(self, request, obj=None):
        return False  # removed on the Pro host rules page, which checks Product_Edit on the asset
