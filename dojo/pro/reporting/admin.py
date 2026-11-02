from django.contrib import admin

from dojo.pro.reporting.models import GeneratedReport, ReportBlock, ReportTemplate, ReportTemplateBlock, ReportTheme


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
