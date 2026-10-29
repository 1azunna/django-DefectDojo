from django.apps import AppConfig


class RulesConfig(AppConfig):
    name = "dojo.pro.rules"
    label = "pro_rules"
    verbose_name = "Pro: Rules Engine"

    def ready(self):
        from fieldsignals import pre_save_changed  # noqa: PLC0415

        from dojo.models import Finding  # noqa: PLC0415
        from dojo.pro.command_center.automation import register_automation_provider  # noqa: PLC0415
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.rules import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.rules.automation import rule_actions  # noqa: PLC0415
        from dojo.pro.rules.constants import TRACKED_FIELDS  # noqa: PLC0415
        from dojo.pro.rules.signals import on_finding_fields_changed, on_import  # noqa: PLC0415

        register_post_import(on_import)
        pre_save_changed.connect(on_finding_fields_changed, sender=Finding, fields=TRACKED_FIELDS)
        # Home's Automation card and "removed by rules" receipts read live rule actions from here.
        register_automation_provider(rule_actions)
