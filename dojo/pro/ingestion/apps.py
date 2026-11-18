from django.apps import AppConfig


class IngestionConfig(AppConfig):
    name = "dojo.pro.ingestion"
    label = "pro_ingestion"
    verbose_name = "Pro: Ingestion Health"

    def ready(self):
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415
        from dojo.pro.ingestion import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.ingestion.signals import on_import  # noqa: PLC0415 -- app registry must be ready

        register_post_import(on_import)
