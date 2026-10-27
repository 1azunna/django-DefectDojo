from django.apps import AppConfig


class InsightsConfig(AppConfig):
    name = "dojo.pro.insights"
    label = "pro_insights"
    verbose_name = "Pro: Insights"

    def ready(self):
        from dojo.pro.insights import admin  # noqa: F401, PLC0415 -- registers the admin
