from django.contrib import admin

from dojo.pro.hierarchy.models import AssetLink


@admin.register(AssetLink)
class AssetLinkAdmin(admin.ModelAdmin):
    list_display = ("source", "relationship", "target", "origin", "created_by", "created_at")
    list_filter = ("relationship", "origin")
    raw_id_fields = ("source", "target", "created_by")
