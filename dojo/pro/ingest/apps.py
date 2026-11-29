from django.apps import AppConfig


class IngestConfig(AppConfig):
    name = "dojo.pro.ingest"
    label = "pro_ingest"
    verbose_name = "Pro: Import"

    def ready(self):
        from dojo.pro.ingest import admin  # noqa: F401, PLC0415 -- registers the admin
