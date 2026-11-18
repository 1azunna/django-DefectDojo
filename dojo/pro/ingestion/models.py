"""
Ingestion Health side tables. Nothing here changes an OSS or another Pro app's table:

``IngestionHealthSettings`` singleton: whether the hourly check runs (the fork's stand-in for Pro's feature flag).
``IngestionApiImport``      one import or reimport through the REST API, recorded by the post-import hook: the
                            history API import streams are judged on (OSS keeps no record of how a scan arrived).
``IngestionSource``         one connector, scheduled Triage Engine rule or API import stream (asset and scan type),
                            with what the last check computed and its thresholds.
``IngestionAnomaly``        one anomaly of a source: at most one unresolved anomaly of each kind per source.
"""
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from dojo.pro.ingestion.constants import (
    DEFAULT_STALE_AFTER_MISSED_RUNS,
    DEFAULT_VOLUME_DROP_PERCENT,
    MAX_STALE_AFTER_MISSED_RUNS,
    MAX_VOLUME_DROP_PERCENT,
    MIN_STALE_AFTER_MISSED_RUNS,
    MIN_VOLUME_DROP_PERCENT,
    AnomalyKind,
    AnomalyStatus,
    SourceKind,
    SourceStatus,
)

SCAN_TYPE_LENGTH = 200


class IngestionHealthSettings(models.Model):
    enabled = models.BooleanField(_("Check Ingestion Health"), default=True, help_text=_(
        "When off, nothing is checked, no anomaly is raised and API imports are not recorded. Existing sources and "
        "anomalies are kept."))
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("ingestion health settings")
        verbose_name_plural = _("ingestion health settings")

    def __str__(self):
        return f"Ingestion health ({'on' if self.enabled else 'off'})"

    @classmethod
    def load(cls):
        """The singleton, unsaved when it was never configured (GET handlers must not write)."""
        return cls.objects.order_by("id").first() or cls(enabled=True)


class IngestionApiImport(models.Model):
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    scan_type = models.CharField(max_length=SCAN_TYPE_LENGTH)
    reimport = models.BooleanField(default=False)
    # Findings the report submitted: created plus reactivated plus left untouched (closed ones were not in it).
    findings = models.PositiveIntegerField(default=0)
    imported_at = models.DateTimeField()

    class Meta:
        indexes = [models.Index(fields=("product", "scan_type", "imported_at"), name="pro_ing_api_stream_idx"),
                   models.Index(fields=("imported_at",), name="pro_ing_api_time_idx")]

    def __str__(self):
        return f"{self.product_id} / {self.scan_type} at {self.imported_at:%Y-%m-%d %H:%M}"


def _target_condition():
    """Each kind names exactly its own target: a connector, a rule, or an asset with a scan type."""
    return (Q(kind=SourceKind.CONNECTOR, connector__isnull=False, rule__isnull=True, product__isnull=True, scan_type="")
            | Q(kind=SourceKind.SCHEDULED_RULE, rule__isnull=False, connector__isnull=True, product__isnull=True,
                scan_type="")
            | (Q(kind=SourceKind.API_IMPORT, product__isnull=False, connector__isnull=True, rule__isnull=True)
               & ~Q(scan_type="")))


class IngestionSource(models.Model):
    kind = models.CharField(max_length=20, choices=SourceKind.choices)
    connector = models.ForeignKey("pro_connectors.UpstreamConnector", null=True, blank=True,
                                  on_delete=models.CASCADE, related_name="+")
    rule = models.ForeignKey("pro_rules.Rule", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    scan_type = models.CharField(max_length=SCAN_TYPE_LENGTH, blank=True, default="")
    # Written by the check only.
    status = models.CharField(max_length=20, choices=SourceStatus.choices, default=SourceStatus.NEVER_RAN)
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_run_status = models.CharField(max_length=32, blank=True, default="")
    last_result_count = models.PositiveIntegerField(null=True, blank=True)
    baseline_median = models.FloatField(null=True, blank=True)
    baseline_sample_size = models.PositiveIntegerField(default=0)
    expected_interval_seconds = models.PositiveIntegerField(null=True, blank=True)
    longest_gap_seconds = models.PositiveIntegerField(null=True, blank=True)
    next_expected_at = models.DateTimeField(null=True, blank=True)
    open_anomalies = models.PositiveIntegerField(default=0)
    acknowledged_anomalies = models.PositiveIntegerField(default=0)
    computed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # Thresholds and snooze (Pro's defaults).
    volume_drop_percent = models.PositiveSmallIntegerField(
        _("Volume Drop Below"), default=DEFAULT_VOLUME_DROP_PERCENT,
        validators=[MinValueValidator(MIN_VOLUME_DROP_PERCENT), MaxValueValidator(MAX_VOLUME_DROP_PERCENT)])
    stale_after_missed_runs = models.PositiveSmallIntegerField(
        _("Stale After Missed Runs"), default=DEFAULT_STALE_AFTER_MISSED_RUNS,
        validators=[MinValueValidator(MIN_STALE_AFTER_MISSED_RUNS), MaxValueValidator(MAX_STALE_AFTER_MISSED_RUNS)])
    snooze_until = models.DateField(_("Snooze Until"), null=True, blank=True)
    alert_on_zero_results = models.BooleanField(_("Alert on Zero Results"), default=True)

    class Meta:
        ordering = ("id",)
        constraints = [
            models.CheckConstraint(condition=_target_condition(), name="pro_ingestion_source_one_target"),
            models.UniqueConstraint(fields=("connector",), condition=Q(connector__isnull=False),
                                    name="pro_ingestion_source_unique_connector"),
            models.UniqueConstraint(fields=("rule",), condition=Q(rule__isnull=False),
                                    name="pro_ingestion_source_unique_rule"),
            models.UniqueConstraint(fields=("product", "scan_type"), condition=Q(kind=SourceKind.API_IMPORT),
                                    name="pro_ingestion_source_unique_stream"),
            models.CheckConstraint(
                condition=Q(volume_drop_percent__gte=MIN_VOLUME_DROP_PERCENT,
                            volume_drop_percent__lte=MAX_VOLUME_DROP_PERCENT,
                            stale_after_missed_runs__gte=MIN_STALE_AFTER_MISSED_RUNS,
                            stale_after_missed_runs__lte=MAX_STALE_AFTER_MISSED_RUNS),
                name="pro_ingestion_source_threshold_bounds"),
        ]
        indexes = [models.Index(fields=("kind", "status"), name="pro_ing_source_kind_idx")]

    def __str__(self):
        return f"{self.kind} #{self.pk}"


class IngestionAnomaly(models.Model):
    source = models.ForeignKey(IngestionSource, on_delete=models.CASCADE, related_name="anomalies")
    kind = models.CharField(max_length=20, choices=AnomalyKind.choices)
    status = models.CharField(max_length=16, choices=AnomalyStatus.choices, default=AnomalyStatus.OPEN)
    detected_at = models.DateTimeField()
    observed_value = models.PositiveIntegerField(null=True, blank=True)
    baseline_value = models.FloatField(null=True, blank=True)
    reason = models.TextField(blank=True, default="")
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    acknowledged_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                        related_name="+")
    resolved_at = models.DateTimeField(null=True, blank=True)
    notified_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-detected_at", "-id")
        constraints = [
            # One of each kind per source at a time: a recurrence after resolution is a new row.
            models.UniqueConstraint(fields=("source", "kind"), condition=~Q(status=AnomalyStatus.RESOLVED),
                                    name="pro_ingestion_anomaly_one_unresolved"),
            models.CheckConstraint(condition=Q(status=AnomalyStatus.RESOLVED, resolved_at__isnull=False)
                                   | (~Q(status=AnomalyStatus.RESOLVED) & Q(resolved_at__isnull=True)),
                                   name="pro_ingestion_anomaly_resolved_at"),
        ]
        indexes = [models.Index(fields=("source", "status"), name="pro_ing_anomaly_source_idx"),
                   models.Index(fields=("status", "notified_at"), name="pro_ing_anomaly_notify_idx")]

    def __str__(self):
        return f"{self.kind} of source {self.source_id} ({self.status})"
