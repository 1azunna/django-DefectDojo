from django.apps import AppConfig
from django.db.models.signals import post_delete, post_migrate, post_save


class PrioritizationConfig(AppConfig):
    name = "dojo.pro.prioritization"
    label = "pro_prioritization"
    verbose_name = "Pro: Prioritization"

    def ready(self):
        from dojo.models import Finding, Product  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415
        from dojo.pro.prioritization import (  # noqa: PLC0415 -- app registry must be ready
            admin,  # noqa: F401 -- registers the admin
            sla,
        )
        from dojo.pro.prioritization.models import RiskSLAConfiguration, RiskSLASettings  # noqa: PLC0415
        from dojo.pro.prioritization.signals import (  # noqa: PLC0415
            finding_saved,
            on_import,
            product_saved,
            product_saved_for_sla,
            risk_sla_changed,
        )

        register_post_import(on_import)
        post_save.connect(finding_saved, sender=Finding, dispatch_uid="pro_prioritization_finding_saved")
        post_save.connect(product_saved, sender=Product, dispatch_uid="pro_prioritization_product_saved")
        # Risk-based SLAs: the hook's state follows every committed change, and is published after migrate.
        post_save.connect(product_saved_for_sla, sender=Product, dispatch_uid="pro_prioritization_product_sla")
        for model in (RiskSLASettings, RiskSLAConfiguration):
            post_save.connect(risk_sla_changed, sender=model, dispatch_uid=f"pro_risk_sla_saved_{model.__name__}")
            post_delete.connect(risk_sla_changed, sender=model, dispatch_uid=f"pro_risk_sla_deleted_{model.__name__}")
        post_migrate.connect(sla.warm_after_migrate, sender=self, dispatch_uid="pro_risk_sla_warm")
