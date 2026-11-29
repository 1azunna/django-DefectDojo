from django.apps import AppConfig


class ConnectorsConfig(AppConfig):
    name = "dojo.pro.connectors"
    label = "pro_connectors"
    verbose_name = "Pro: Connectors"

    def ready(self):
        from django.db.models.signals import m2m_changed, post_delete, post_save  # noqa: PLC0415

        from dojo.pro.connectors import admin, jira_errors, signals  # noqa: F401, PLC0415 -- admin registers admins
        from dojo.pro.hooks import register_jira_push_failed, register_post_import  # noqa: PLC0415 -- app registry

        # Downstream ticketing: queue pushes; never call a vendor here
        post_save.connect(signals.on_finding_saved, sender="dojo.Finding", dispatch_uid="pro_downstream_finding_saved")
        m2m_changed.connect(signals.on_finding_notes_changed, sender=self.apps.get_model("dojo", "Finding").notes.through,
                            dispatch_uid="pro_downstream_finding_notes")
        for model in ("IssueTrackerAssignment",):
            post_save.connect(signals.forget_assignments, sender=f"pro_connectors.{model}",
                              dispatch_uid=f"pro_downstream_forget_{model}_save")
            post_delete.connect(signals.forget_assignments, sender=f"pro_connectors.{model}",
                                dispatch_uid=f"pro_downstream_forget_{model}_delete")
        register_post_import(signals.on_import)
        # Jira push errors: the OSS helper's failures are recorded through the hook, and cleared once a push saves the
        # target's JIRA_Issue
        register_jira_push_failed(jira_errors.record_push_failure)
        post_save.connect(jira_errors.clear_for_issue, sender="dojo.JIRA_Issue", dispatch_uid="pro_jira_errors_clear")
