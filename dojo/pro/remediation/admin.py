from django.contrib import admin

from dojo.pro.remediation.models import (
    RemediationAction,
    RemediationActivity,
    RemediationCampaign,
    RemediationSettings,
)


@admin.register(RemediationAction)
class RemediationActionAdmin(admin.ModelAdmin):
    list_display = ("id", "title", "product", "action_type", "source_category", "status", "open_findings", "due_date")
    list_filter = ("status", "action_type", "source_category", "suppressed")
    search_fields = ("title", "scope_label")
    raw_id_fields = ("product", "assignee", "campaign", "driving_finding")


@admin.register(RemediationCampaign)
class RemediationCampaignAdmin(admin.ModelAdmin):
    list_display = ("id", "title", "subject", "action_type")
    search_fields = ("title", "subject")


@admin.register(RemediationActivity)
class RemediationActivityAdmin(admin.ModelAdmin):
    list_display = ("id", "action", "kind", "actor", "message", "created_at")
    list_filter = ("kind",)
    raw_id_fields = ("action", "actor")


admin.site.register(RemediationSettings)
