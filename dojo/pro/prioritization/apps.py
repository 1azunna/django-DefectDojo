from django.apps import AppConfig
from django.db.models.signals import post_save


class PrioritizationConfig(AppConfig):
    name = "dojo.pro.prioritization"
    label = "pro_prioritization"
    verbose_name = "Pro: Prioritization"

    def ready(self):
        from dojo.models import Finding, Product  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.hooks import register_post_import  # noqa: PLC0415
        from dojo.pro.prioritization import admin  # noqa: F401, PLC0415 -- registers the admin
        from dojo.pro.prioritization.signals import finding_saved, on_import, product_saved  # noqa: PLC0415

        register_post_import(on_import)
        post_save.connect(finding_saved, sender=Finding, dispatch_uid="pro_prioritization_finding_saved")
        post_save.connect(product_saved, sender=Product, dispatch_uid="pro_prioritization_product_saved")
