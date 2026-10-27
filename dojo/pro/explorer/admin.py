from django.contrib import admin

from dojo.pro.explorer.models import RootCauseFeedback, RootCauseState


@admin.register(RootCauseState)
class RootCauseStateAdmin(admin.ModelAdmin):
    list_display = ("identity_key", "muted", "mute_reason", "muted_by", "muted_at")
    list_filter = ("muted",)
    search_fields = ("identity_key", "mute_reason")
    raw_id_fields = ("muted_by",)


@admin.register(RootCauseFeedback)
class RootCauseFeedbackAdmin(admin.ModelAdmin):
    list_display = ("identity_key", "finding", "status", "user", "updated")
    list_filter = ("status",)
    search_fields = ("identity_key",)
    raw_id_fields = ("finding", "user")
