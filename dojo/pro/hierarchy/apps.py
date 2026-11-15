from django.apps import AppConfig


class HierarchyConfig(AppConfig):
    name = "dojo.pro.hierarchy"
    label = "pro_hierarchy"
    verbose_name = "Pro: Asset Hierarchy"

    def ready(self):
        from dojo.pro.hierarchy import admin, signals  # noqa: F401, PLC0415 -- registers the admin and the receivers

        signals.connect()
