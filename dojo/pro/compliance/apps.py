from django.apps import AppConfig


class ComplianceConfig(AppConfig):
    name = "dojo.pro.compliance"
    label = "pro_compliance"
    verbose_name = "Pro: Compliance"

    def ready(self):
        from dojo.pro.compliance import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.compliance.signals import on_import  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415

        register_post_import(on_import)
