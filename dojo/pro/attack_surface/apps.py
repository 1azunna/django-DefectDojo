from django.apps import AppConfig


class AttackSurfaceConfig(AppConfig):
    name = "dojo.pro.attack_surface"
    label = "pro_attack_surface"
    verbose_name = "Pro: Attack Surface"

    def ready(self):
        from dojo.pro.attack_surface.signals import on_import  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415 -- app registry must be ready

        register_post_import(on_import)
