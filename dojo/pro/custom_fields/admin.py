from django.contrib import admin

from dojo.pro.custom_fields.models import CustomFieldDefinition, CustomFieldValue


@admin.register(CustomFieldDefinition)
class CustomFieldDefinitionAdmin(admin.ModelAdmin):
    list_display = ("id", "entity_type", "name", "label", "field_type", "required", "updated")
    list_filter = ("entity_type", "field_type")
    search_fields = ("name", "label")


@admin.register(CustomFieldValue)
class CustomFieldValueAdmin(admin.ModelAdmin):
    list_display = ("id", "definition", "value", "updated")
    raw_id_fields = ("definition", "finding", "product", "product_type", "engagement", "test", "risk_acceptance")
