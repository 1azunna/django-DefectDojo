from django.contrib import admin

from dojo.pro.workflow.models import FindingMitigationPolicy, MitigationPolicy


@admin.register(MitigationPolicy)
class MitigationPolicyAdmin(admin.ModelAdmin):
    list_display = ("id", "title", "is_default", "updated")
    search_fields = ("title",)


@admin.register(FindingMitigationPolicy)
class FindingMitigationPolicyAdmin(admin.ModelAdmin):
    list_display = ("finding", "policy", "set_by", "updated")
    raw_id_fields = ("finding", "set_by")
