from django.contrib import admin

from dojo.pro.reporting.models import (
    CalendarFeed,
    GeneratedReport,
    ReportBlock,
    ReportSchedule,
    ReportScheduleRun,
    ReportTemplate,
    ReportTemplateBlock,
    ReportTheme,
)


class ReportTemplateBlockInline(admin.TabularInline):
    model = ReportTemplateBlock
    extra = 0


@admin.register(ReportTheme)
class ReportThemeAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "primary_color", "footer_text", "show_page_numbers")


@admin.register(ReportBlock)
class ReportBlockAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "block_type", "header")
    list_filter = ("block_type",)


@admin.register(ReportTemplate)
class ReportTemplateAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "theme")
    inlines = (ReportTemplateBlockInline,)


@admin.register(GeneratedReport)
class GeneratedReportAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "requested_by", "requested_at", "status", "file_format", "completed_at")
    list_filter = ("status", "file_format")
    readonly_fields = ("file", "error_message", "requested_at", "started_at", "completed_at")


@admin.register(ReportSchedule)
class ReportScheduleAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "template", "file_format", "trigger_expression", "timezone", "enabled", "next_run",
                    "created_by")
    list_filter = ("enabled", "file_format")
    readonly_fields = ("next_run", "last_run", "created", "updated")


@admin.register(ReportScheduleRun)
class ReportScheduleRunAdmin(admin.ModelAdmin):
    list_display = ("id", "schedule", "trigger", "slot", "status", "attempts", "delivery", "finished_at")
    list_filter = ("status", "trigger")
    readonly_fields = ("report", "coverage", "error_message", "created", "claimed_at", "sent_at", "finished_at")


@admin.register(CalendarFeed)
class CalendarFeedAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "user", "created", "last_used")
    exclude = ("token_hash",)  # the token is shown once to its user; the admin never shows or sets its hash
    readonly_fields = ("lookup", "created", "rotated", "last_used")
