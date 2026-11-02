from django.contrib import admin

from dojo.pro.rules.models import Rule, RuleDelivery, RuleRun, RuleVersion


@admin.register(Rule)
class RuleAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "enabled", "mode", "trigger_type", "version", "owner", "updated")
    list_filter = ("enabled", "mode", "trigger_type")
    search_fields = ("name", "description")
    readonly_fields = ("graph", "version", "last_run", "created", "updated")


@admin.register(RuleVersion)
class RuleVersionAdmin(admin.ModelAdmin):
    list_display = ("rule", "version", "name", "saved_by", "saved_at")
    readonly_fields = ("graph",)


@admin.register(RuleRun)
class RuleRunAdmin(admin.ModelAdmin):
    list_display = ("id", "rule_name", "status", "trigger", "mode", "started", "finished")
    list_filter = ("status", "mode")
    readonly_fields = ("stats", "event")


@admin.register(RuleDelivery)
class RuleDeliveryAdmin(admin.ModelAdmin):
    list_display = ("id", "channel", "status", "mode", "rule_name", "created_at")
    list_filter = ("channel", "status", "mode")
    exclude = ("signing_secret",)
    readonly_fields = ("payload", "response", "destination")
