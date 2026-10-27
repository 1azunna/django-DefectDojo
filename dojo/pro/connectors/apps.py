from django.apps import AppConfig


class ConnectorsConfig(AppConfig):
    name = "dojo.pro.connectors"
    label = "pro_connectors"
    verbose_name = "Pro: Connectors"

    def ready(self):
        from dojo.pro.connectors import admin  # noqa: F401, PLC0415 -- registers the admin
