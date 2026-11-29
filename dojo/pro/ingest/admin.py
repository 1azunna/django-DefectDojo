from django.contrib import admin

from dojo.pro.ingest.models import UniversalParser


@admin.register(UniversalParser)
class UniversalParserAdmin(admin.ModelAdmin):
    list_display = ("id", "label", "active", "file_type", "created_at")
    readonly_fields = ("label", "file_type", "records_path", "test_type", "identity_generation", "created_by",
                       "created_at", "updated_at")
    search_fields = ("label",)

    def has_add_permission(self, request):
        return False  # created through the wizard, which also creates the test type and the first revision

    def has_delete_permission(self, request, obj=None):
        return False  # no delete, as in Pro; deactivate instead
