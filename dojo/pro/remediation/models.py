"""
Remediation Center models.

``RemediationAction``         one change at one location: doing it closes every finding grouped under it.
                              Built by the grouping engine (``services.regroup``); the count/deadline/risk
                              columns are a cache the engine refreshes (never written on a GET).
``RemediationActionFinding``  membership: a finding belongs to at most one action.
``RemediationCampaign``       the same change everywhere it is needed: every action sharing a ``subject``.
                              Derived by the engine; its counts are aggregated per viewer, never stored.
``RemediationActivity``       the action's timeline (engine events, workflow changes, comments).
``RemediationSettings``       singleton: SLA windows for the pills and due-date alert preferences.
"""
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.prioritization.constants import RiskBand
from dojo.pro.remediation.constants import (
    DEFAULT_ALERT_DAYS,
    DEFAULT_AT_RISK_DAYS,
    DEFAULT_DUE_SOON_DAYS,
    NO_SEVERITY_RANK,
    ActionStatus,
    ActionType,
    ActivityKind,
    Confidence,
    Membership,
    Rule,
    ScopeType,
    SourceCategory,
)


def default_alert_days():
    return list(DEFAULT_ALERT_DAYS)


class RemediationCampaign(models.Model):
    subject = models.CharField(max_length=255, unique=True, help_text=_("Key shared by every action of the campaign, e.g. cwe:79."))
    title = models.CharField(max_length=600)
    short_title = models.CharField(max_length=64, blank=True, default="")
    action_type = models.CharField(max_length=20, choices=ActionType.choices, default=ActionType.OTHER)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("id",)
        verbose_name = _("Remediation Campaign")
        verbose_name_plural = _("Remediation Campaigns")

    def __str__(self):
        return self.title


class RemediationAction(models.Model):
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="pro_remediation_actions")
    grouping_key = models.CharField(max_length=64, help_text=_("SHA-256 of the grouping rule's key."))
    rule = models.CharField(max_length=20, choices=Rule.choices)
    confidence = models.CharField(max_length=10, choices=Confidence.choices, default=Confidence.EXACT)
    rationale = models.JSONField(default=dict, blank=True)
    rationale_text = models.TextField(blank=True, default="")

    action_type = models.CharField(max_length=20, choices=ActionType.choices, default=ActionType.OTHER)
    source_category = models.CharField(max_length=20, choices=SourceCategory.choices, default=SourceCategory.OTHER)
    scope_type = models.CharField(max_length=20, choices=ScopeType.choices, default=ScopeType.ASSET)
    scope_label = models.CharField(max_length=500, blank=True, default="")
    scope_detail = models.CharField(max_length=1000, blank=True, default="")

    title = models.CharField(max_length=600)
    subject = models.CharField(max_length=255, blank=True, default="")
    component_name = models.CharField(max_length=255, blank=True, default="")
    current_versions = models.JSONField(default=list, blank=True)
    target_version = models.CharField(max_length=100, blank=True, default="")
    target_alternatives = models.JSONField(default=list, blank=True)
    major_upgrade = models.BooleanField(default=False)
    solution = models.TextField(blank=True, default="")

    status = models.CharField(max_length=24, choices=ActionStatus.choices, default=ActionStatus.NEW)
    status_changed_at = models.DateTimeField(null=True, blank=True)
    suppressed = models.BooleanField(default=False)
    suppressed_reason = models.TextField(blank=True, default="")
    blocked_reason = models.TextField(blank=True, default="")
    assignee = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="pro_remediation_actions")
    campaign = models.ForeignKey(RemediationCampaign, null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="actions")
    ticket_url = models.URLField(max_length=1000, blank=True, default="")

    # Cache refreshed by the engine only.
    due_date = models.DateField(null=True, blank=True)
    driving_finding = models.ForeignKey("dojo.Finding", null=True, blank=True, on_delete=models.SET_NULL,
                                        related_name="+")
    open_findings = models.PositiveIntegerField(default=0)
    total_findings = models.PositiveIntegerField(default=0)
    cve_count = models.PositiveIntegerField(default=0)
    kev_count = models.PositiveIntegerField(default=0)
    max_severity = models.CharField(max_length=20, blank=True, default="")
    severity_rank = models.PositiveSmallIntegerField(default=NO_SEVERITY_RANK, help_text=_("0 = Critical ... 4 = Info."))
    max_priority = models.FloatField(null=True, blank=True)
    max_risk = models.CharField(max_length=16, choices=RiskBand.choices, null=True, blank=True)
    max_risk_score = models.PositiveSmallIntegerField(null=True, blank=True)
    risk_bands = models.JSONField(default=list, blank=True)
    scanners = models.JSONField(default=list, blank=True)

    is_manual = models.BooleanField(default=False)
    overridden_fields = models.JSONField(default=list, blank=True)
    reopen_count = models.PositiveIntegerField(default=0)
    completed_at = models.DateTimeField(null=True, blank=True)
    last_computed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("id",)
        verbose_name = _("Remediation Action")
        verbose_name_plural = _("Remediation Actions")
        constraints = [
            models.UniqueConstraint(fields=["product", "grouping_key"], condition=models.Q(is_manual=False),
                                    name="pro_rem_unique_auto_action"),
        ]
        indexes = [
            models.Index(fields=["status", "suppressed"], name="pro_rem_status_idx"),
            models.Index(fields=["due_date"], name="pro_rem_due_idx"),
            models.Index(fields=["product", "status"], name="pro_rem_product_status_idx"),
            models.Index(fields=["completed_at"], name="pro_rem_completed_idx"),
            models.Index(fields=["created_at"], name="pro_rem_created_idx"),
        ]

    def __str__(self):
        return self.title

    @property
    def is_open(self):
        return not self.suppressed and self.status != ActionStatus.COMPLETE

    @property
    def resolved_findings(self):
        return max(0, self.total_findings - self.open_findings)


class RemediationActionFinding(models.Model):
    action = models.ForeignKey(RemediationAction, on_delete=models.CASCADE, related_name="memberships")
    finding = models.OneToOneField("dojo.Finding", on_delete=models.CASCADE, related_name="pro_remediation_membership")
    membership = models.CharField(max_length=10, choices=Membership.choices, default=Membership.AUTO)
    added_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Remediation Action Finding")
        indexes = [models.Index(fields=["action"], name="pro_rem_member_action_idx")]

    def __str__(self):
        return f"{self.action_id} <- {self.finding_id}"


class RemediationActivity(models.Model):
    action = models.ForeignKey(RemediationAction, on_delete=models.CASCADE, related_name="activities")
    kind = models.CharField(max_length=20, choices=ActivityKind.choices)
    actor = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                              help_text=_("Empty when the grouping engine did it."))
    body = models.TextField(blank=True, default="")
    message = models.CharField(max_length=500, blank=True, default="")
    data = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at", "-id")
        verbose_name = _("Remediation Activity")
        verbose_name_plural = _("Remediation Activity")
        indexes = [models.Index(fields=["action", "-created_at"], name="pro_rem_activity_idx"),
                   models.Index(fields=["kind", "created_at"], name="pro_rem_activity_kind_idx")]

    def __str__(self):
        return self.message or self.kind


class RemediationSettings(models.Model):
    at_risk_days = models.PositiveSmallIntegerField(
        default=DEFAULT_AT_RISK_DAYS, validators=[MinValueValidator(0), MaxValueValidator(365)],
        verbose_name=_("At Risk Within (Days)"),
        help_text=_("Open actions due within this many days show as At risk."))
    due_soon_days = models.PositiveSmallIntegerField(
        default=DEFAULT_DUE_SOON_DAYS, validators=[MinValueValidator(0), MaxValueValidator(365)],
        verbose_name=_("Due Soon Within (Days)"),
        help_text=_("Open actions due within this many days (and not at risk) show as Due soon."))
    alerts_enabled = models.BooleanField(default=True, verbose_name=_("Send Due-Date Alerts"))
    alert_days = models.JSONField(default=default_alert_days, blank=True, verbose_name=_("Alert Days Before Due Date"),
                                  help_text=_("Overdue actions are always escalated once."))
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Remediation Center Settings")
        verbose_name_plural = _("Remediation Center Settings")

    def __str__(self):
        return str(_("Remediation Center Settings"))

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def clean(self):
        super().clean()
        if self.at_risk_days is not None and self.due_soon_days is not None and self.due_soon_days < self.at_risk_days:
            raise ValidationError({"due_soon_days": _("Due Soon must be at least the At Risk window.")})

    @classmethod
    def load(cls):
        obj = cls.objects.filter(pk=1).first()
        return obj if obj is not None else cls(pk=1)
