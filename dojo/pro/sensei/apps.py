from django.apps import AppConfig


class SenseiConfig(AppConfig):
    name = "dojo.pro.sensei"
    label = "pro_sensei"
    verbose_name = "Pro: Sensei"

    def ready(self):
        from dojo.pro.sensei import admin  # noqa: F401, PLC0415 -- registers the admin
