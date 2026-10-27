from django.apps import AppConfig


class CommandCenterConfig(AppConfig):
    name = "dojo.pro.command_center"
    label = "pro_command_center"
    verbose_name = "Pro: Command Center"

    def ready(self):
        from dojo.pro.command_center import admin, tasks  # noqa: F401, PLC0415 -- registers the admin and tasks
