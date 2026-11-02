from django.contrib import admin

from dojo.pro.dashboards.models import DashboardLayout, DashboardPreference


@admin.register(DashboardLayout)
class DashboardLayoutAdmin(admin.ModelAdmin):
    list_display = ("name", "owner", "category", "is_catalog", "is_shared", "is_global_default", "updated")
    list_filter = ("is_catalog", "is_shared", "is_global_default", "category")
    search_fields = ("name", "description", "owner__username")
    raw_id_fields = ("owner", "cloned_from")


@admin.register(DashboardPreference)
class DashboardPreferenceAdmin(admin.ModelAdmin):
    list_display = ("user", "default_layout", "updated")
    raw_id_fields = ("user", "default_layout")
