from django.apps import AppConfig


class DashboardsConfig(AppConfig):
    name = "dojo.pro.dashboards"
    label = "pro_dashboards"
    verbose_name = "Pro: Dashboards"

    def ready(self):
        from dojo.pro.dashboards import admin  # noqa: F401, PLC0415 -- registers the admin
