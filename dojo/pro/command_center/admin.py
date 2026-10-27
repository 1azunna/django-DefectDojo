from django.contrib import admin

from dojo.pro.command_center.models import PostureLedgerDay


@admin.register(PostureLedgerDay)
class PostureLedgerDayAdmin(admin.ModelAdmin):
    list_display = ("date", "product", "score", "reconstructed", "formula_version", "updated")
    list_filter = ("reconstructed", "formula_version")
    date_hierarchy = "date"
    raw_id_fields = ("product",)
    readonly_fields = ("created", "updated")
