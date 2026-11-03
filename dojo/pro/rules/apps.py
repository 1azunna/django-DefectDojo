from django.apps import AppConfig


class RulesConfig(AppConfig):
    name = "dojo.pro.rules"
    label = "pro_rules"
    verbose_name = "Pro: Rules Engine"

    def ready(self):
        from celery.signals import task_prerun  # noqa: PLC0415
        from django.core.signals import request_started  # noqa: PLC0415
        from django.db.backends.signals import connection_created  # noqa: PLC0415
        from django.db.models.signals import pre_save  # noqa: PLC0415

        from dojo.pro.command_center.automation import register_automation_provider  # noqa: PLC0415
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.rules import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.rules.automation import rule_actions  # noqa: PLC0415
        from dojo.pro.rules.signals import (  # noqa: PLC0415
            check_on_connect,
            on_import,
            recheck_on_request,
            recheck_on_save,
            recheck_on_task,
        )

        register_post_import(on_import)
        # The Finding field-change receiver is connected only while an enabled On Finding Event rule exists
        # (signals.sync_finding_listener). No query here: the process's first database connection checks it
        # (management commands included), requests and tasks re-check it, and in a process with neither (a
        # long-running command or shell) a Finding save does.
        connection_created.connect(check_on_connect, dispatch_uid="pro_rules_finding_listener_startup")
        request_started.connect(recheck_on_request, dispatch_uid="pro_rules_finding_listener_request")
        task_prerun.connect(recheck_on_task, weak=False, dispatch_uid="pro_rules_finding_listener_task")
        pre_save.connect(recheck_on_save, sender="dojo.Finding", dispatch_uid="pro_rules_finding_listener_save")
        # Home's Automation card and "removed by rules" receipts read live rule actions from here.
        register_automation_provider(rule_actions)
