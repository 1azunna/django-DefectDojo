from django.apps import AppConfig


class DiagnosticsConfig(AppConfig):
    name = "dojo.pro.diagnostics"
    label = "pro_diagnostics"
    verbose_name = "Pro: Diagnostics"

    def ready(self):
        from dojo.pro.diagnostics import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.diagnostics.signals import on_import  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415

        register_post_import(on_import)
