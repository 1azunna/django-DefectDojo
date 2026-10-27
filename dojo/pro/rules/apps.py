from django.apps import AppConfig


class RulesConfig(AppConfig):
    name = "dojo.pro.rules"
    label = "pro_rules"
    verbose_name = "Pro: Rules Engine"

    def ready(self):
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.rules import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.rules.signals import on_import  # noqa: PLC0415

        register_post_import(on_import)
