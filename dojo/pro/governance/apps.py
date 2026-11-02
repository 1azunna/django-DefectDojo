from django.apps import AppConfig


class GovernanceConfig(AppConfig):
    name = "dojo.pro.governance"
    label = "pro_governance"
    verbose_name = "Pro: Governance"

    def ready(self):
        from dojo.pro.governance import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.governance.signals import on_import  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415

        register_post_import(on_import)
