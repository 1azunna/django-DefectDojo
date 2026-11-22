from django.contrib import admin

from dojo.pro.ai_guardrails.models import GuardrailPolicy, GuardrailSettings, PromptEvent


class _ReadOnlyAdmin(admin.ModelAdmin):

    """Read-only: policies are edited on the AI Guardrails page (its form checks patterns); events come from the hook."""

    def get_readonly_fields(self, request, obj=None):
        return [f.name for f in self.model._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(GuardrailSettings)
class GuardrailSettingsAdmin(_ReadOnlyAdmin):
    list_display = ("id", "record_excerpts", "updated", "updated_by")


@admin.register(GuardrailPolicy)
class GuardrailPolicyAdmin(_ReadOnlyAdmin):
    list_display = ("id", "name", "enabled", "order", "kind", "action")
    list_filter = ("kind", "action", "enabled")


@admin.register(PromptEvent)
class PromptEventAdmin(_ReadOnlyAdmin):
    list_display = ("id", "occurred_at", "user", "event", "tool_name", "decision", "policy_name")
    list_filter = ("decision", "event")
