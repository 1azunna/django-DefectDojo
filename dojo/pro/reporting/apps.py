from django.apps import AppConfig


class ReportingConfig(AppConfig):
    name = "dojo.pro.reporting"
    label = "pro_reporting"
    verbose_name = "Pro: Reporting"

    def ready(self):
        from dojo.pro.reporting import admin, tasks  # noqa: F401, PLC0415 -- registers the admin and the task
