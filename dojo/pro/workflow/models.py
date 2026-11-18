"""
Mitigation Policies (Pro: Settings > Finding Workflow > Mitigation Policies).

``MitigationPolicy``         a named statement of how to remediate a finding: steps, checks, people to inform. At
                             most one is the default, which new findings and findings without a policy receive.
``FindingMitigationPolicy``  side table: the policy of one finding (``Finding.pro_mitigation_policy``). No column on
                             dojo_finding. Deleting a policy deletes its rows, so its findings have no policy.

A policy is guidance only: nothing here reads or changes a finding's status, SLA or risk acceptance.
Both models are tracked by pghistory, so the Audit Log lists every change.
"""
import pghistory
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.workflow.constants import TITLE_MAX_LENGTH

_AUDIT_META = {
    "indexes": [
        models.Index(fields=["pgh_created_at"]),
        models.Index(fields=["pgh_label"]),
        models.Index(fields=["pgh_context_id"]),
    ],
}


def _tracked(model):
    return pghistory.track(
        pghistory.InsertEvent(),
        pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
        pghistory.DeleteEvent(),
        meta=_AUDIT_META,
    )(model)


@_tracked
class MitigationPolicy(models.Model):
    title = models.CharField(_("Title"), max_length=TITLE_MAX_LENGTH, unique=True,
                             help_text=_("A brief description of the mitigation policy. Shown on findings and in "
                                         "finding filters."))
    description = models.TextField(_("Description"), help_text=_(
        "The detailed description of the policy, including how to mitigate the finding and any stakeholders to "
        "inform. Markdown is supported."))
    is_default = models.BooleanField(_("Default"), default=False, help_text=_(
        "Whether this policy is the default policy for findings where no policy is specified. Only one policy is "
        "the default: making this one the default clears the previous one."))
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("id",)
        verbose_name = _("Mitigation Policy")
        verbose_name_plural = _("Mitigation Policies")
        constraints = [
            models.UniqueConstraint(fields=["is_default"], condition=models.Q(is_default=True),
                                    name="pro_workflow_single_default_policy"),
        ]

    def __str__(self):
        return self.title

    def validate_constraints(self, exclude=None):
        # Forms never reject a second default: saving one clears the previous default (services.save_policy), and the
        # single-default constraint still guards the table.
        return super().validate_constraints(exclude={*(exclude or ()), "is_default"})


@_tracked
class FindingMitigationPolicy(models.Model):
    finding = models.OneToOneField("dojo.Finding", on_delete=models.CASCADE, primary_key=True,
                                   related_name="pro_mitigation_policy")
    policy = models.ForeignKey(MitigationPolicy, on_delete=models.CASCADE, related_name="finding_rows")
    # Who chose it; empty when the default was applied automatically.
    set_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Finding Mitigation Policy")
        verbose_name_plural = _("Finding Mitigation Policies")
        indexes = [models.Index(fields=["policy"], name="pro_wf_fmp_policy")]

    def __str__(self):
        return f"{self.finding_id} -> {self.policy_id}"
