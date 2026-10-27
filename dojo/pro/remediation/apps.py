from django.apps import AppConfig
from django.db.models.signals import post_delete, post_init, post_save


class RemediationConfig(AppConfig):
    name = "dojo.pro.remediation"
    label = "pro_remediation"
    verbose_name = "Pro: Remediation Center"

    def ready(self):
        from dojo.models import Engagement, Finding  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415
        from dojo.pro.remediation import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.remediation.signals import (  # noqa: PLC0415
            engagement_loaded,
            engagement_saved,
            finding_changed,
            on_import,
        )

        register_post_import(on_import)
        post_save.connect(finding_changed, sender=Finding, dispatch_uid="pro_remediation_finding_saved")
        post_delete.connect(finding_changed, sender=Finding, dispatch_uid="pro_remediation_finding_deleted")
        post_init.connect(engagement_loaded, sender=Engagement, dispatch_uid="pro_remediation_engagement_loaded")
        post_save.connect(engagement_saved, sender=Engagement, dispatch_uid="pro_remediation_engagement_saved")
