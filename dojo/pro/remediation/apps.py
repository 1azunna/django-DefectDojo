from django.apps import AppConfig
from django.db.models.signals import post_delete, post_save


class RemediationConfig(AppConfig):
    name = "dojo.pro.remediation"
    label = "pro_remediation"
    verbose_name = "Pro: Remediation Center"

    def ready(self):
        from dojo.models import Finding  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415
        from dojo.pro.remediation import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.remediation.signals import finding_changed, on_import  # noqa: PLC0415

        register_post_import(on_import)
        post_save.connect(finding_changed, sender=Finding, dispatch_uid="pro_remediation_finding_saved")
        post_delete.connect(finding_changed, sender=Finding, dispatch_uid="pro_remediation_finding_deleted")
