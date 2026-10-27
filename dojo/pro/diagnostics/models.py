"""DiagnosticEvent: one integration attempt (import, enrichment sync, recalculation, ...). Pro's field set."""
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.diagnostics.constants import FAILURE_STATUSES, Severity, Source, Status, Trigger


class DiagnosticEvent(models.Model):
    source = models.CharField(max_length=32, choices=Source.choices)
    provider = models.CharField(max_length=255, blank=True, default="")
    operation = models.CharField(max_length=100, blank=True, default="")
    status = models.CharField(max_length=16, choices=Status.choices)
    severity = models.CharField(max_length=16, choices=Severity.choices, default=Severity.INFO)
    trigger = models.CharField(max_length=16, choices=Trigger.choices, default=Trigger.SYSTEM)
    summary = models.CharField(max_length=500)
    detail_message = models.TextField(blank=True, default="")
    detail = models.JSONField(default=dict, blank=True)
    redaction_applied = models.BooleanField(default=False)
    actor = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                              related_name="+")
    remote_ip = models.GenericIPAddressField(null=True, blank=True)
    # NULL = instance-wide (visible to superusers / the diagnostics permission only). Deleting an asset
    # keeps its events as instance-wide records, so they stay visible to administrators only.
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL,
                                related_name="+")
    object_model = models.CharField(max_length=100, blank=True, default="")
    object_id = models.PositiveBigIntegerField(null=True, blank=True)
    object_label = models.CharField(max_length=255, blank=True, default="")
    config_label = models.CharField(max_length=255, blank=True, default="")
    config_id = models.PositiveBigIntegerField(null=True, blank=True)
    external_reference = models.CharField(max_length=255, blank=True, default="")
    correlation_id = models.CharField(max_length=64, blank=True, default="")
    origin_model = models.CharField(max_length=100, blank=True, default="")
    origin_id = models.PositiveBigIntegerField(null=True, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at", "-id")
        verbose_name = _("Diagnostic Event")
        verbose_name_plural = _("Diagnostic Events")
        indexes = [
            models.Index(fields=["-created_at"], name="pro_diag_created"),
            models.Index(fields=["source", "status"], name="pro_diag_source_status"),
            models.Index(fields=["product", "-created_at"], name="pro_diag_product_created"),
        ]

    def __str__(self):
        return f"{self.get_source_display()} {self.operation}: {self.summary}"

    @property
    def is_failure(self):
        return self.status in FAILURE_STATUSES
