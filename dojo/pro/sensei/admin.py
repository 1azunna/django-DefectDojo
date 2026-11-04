from django.contrib import admin

from dojo.pro.sensei.models import SECRET_FIELDS, AIModelSettings, SenseiAssetSettings, SenseiRepository, SenseiRun


@admin.register(AIModelSettings)
class AIModelSettingsAdmin(admin.ModelAdmin):
    # The encrypted secrets are never listed or edited here; they are set through AI Model Settings only.
    list_display = ("id", "provider", "model", "base_url", "daily_fix_quota", "updated_at", "updated_by")
    exclude = (*SECRET_FIELDS, "api_key_base_url", "aws_secret_base_url")
    raw_id_fields = ("updated_by",)


@admin.register(SenseiRun)
class SenseiRunAdmin(admin.ModelAdmin):
    list_display = ("id", "kind", "status", "trigger", "actor", "product", "model", "created_at")
    list_filter = ("kind", "status", "trigger")

    def get_readonly_fields(self, request, obj=None):
        return [field.name for field in self.model._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(SenseiRepository)
class SenseiRepositoryAdmin(admin.ModelAdmin):
    # The encrypted token is never listed or edited here; it is set through the Sensei repository form only.
    list_display = ("id", "full_name", "provider", "product", "status", "last_checked_at")
    list_filter = ("provider", "status")
    exclude = ("access_token", "token_base_url", "token_provider")
    raw_id_fields = ("product", "created_by")


@admin.register(SenseiAssetSettings)
class SenseiAssetSettingsAdmin(admin.ModelAdmin):
    list_display = ("product", "fixes_enabled", "egress_destination", "egress_acknowledged_by", "egress_acknowledged_at")
    raw_id_fields = ("product", "egress_acknowledged_by")
