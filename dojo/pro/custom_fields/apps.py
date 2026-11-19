from django.apps import AppConfig


class CustomFieldsConfig(AppConfig):
    name = "dojo.pro.custom_fields"
    label = "pro_custom_fields"
    verbose_name = "Pro: Custom Fields"

    def ready(self):
        from dojo.pro.custom_fields import admin  # noqa: F401, PLC0415 -- registers the admin
