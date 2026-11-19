from django.apps import AppConfig
from django.db.models.signals import post_delete, post_migrate, post_save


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

        # Dedupe Pools: every committed pool or membership change republishes the state the dedupe hooks read.
        from dojo.pro.workflow import dedupe  # noqa: PLC0415
        from dojo.pro.workflow.models import DedupePool, DedupePoolMembership  # noqa: PLC0415

        for model in (DedupePool, DedupePoolMembership):
            post_save.connect(dedupe.publish_on_commit, sender=model, dispatch_uid=f"pro_dedupe_publish_save_{model.__name__}")
            post_delete.connect(dedupe.publish_on_commit, sender=model,
                                dispatch_uid=f"pro_dedupe_publish_delete_{model.__name__}")
        post_migrate.connect(dedupe.warm_after_migrate, sender=self, dispatch_uid="pro_dedupe_pools_warm")

        # Matching Configuration: every committed override change republishes the fields the hash hook reads.
        from dojo.pro.workflow import matching  # noqa: PLC0415
        from dojo.pro.workflow.models import MatchingOverride  # noqa: PLC0415

        post_save.connect(matching.publish_on_commit, sender=MatchingOverride, dispatch_uid="pro_matching_publish_save")
        post_delete.connect(matching.publish_on_commit, sender=MatchingOverride,
                            dispatch_uid="pro_matching_publish_delete")
        post_migrate.connect(matching.warm_after_migrate, sender=self, dispatch_uid="pro_matching_warm")
