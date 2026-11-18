from django.apps import AppConfig
from django.db.models.signals import post_save


class WorkflowConfig(AppConfig):
    name = "dojo.pro.workflow"
    label = "pro_workflow"
    verbose_name = "Pro: Finding Workflow"

    def ready(self):
        from dojo.models import Finding  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415
        from dojo.pro.workflow import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.workflow.signals import finding_saved, on_import  # noqa: PLC0415

        register_post_import(on_import)
        post_save.connect(finding_saved, sender=Finding, dispatch_uid="pro_workflow_finding_saved")
