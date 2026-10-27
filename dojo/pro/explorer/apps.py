from django.apps import AppConfig


class ExplorerConfig(AppConfig):
    name = "dojo.pro.explorer"
    label = "pro_explorer"
    verbose_name = "Pro: Explorer"

    def ready(self):
        from dojo.pro.explorer import admin  # noqa: F401, PLC0415 -- registers the admin
