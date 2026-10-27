"""
Connectors models.

An upstream connector reuses the OSS integration models instead of duplicating them:

``UpstreamConnector``  side table of one OSS ``Tool_Configuration`` (label = name, location = url, tool options =
                       extras). It adds what the OSS model lacks: the secret, encrypted with ``dojo_crypto_encrypt``
                       (the OSS model keeps API keys in clear text, so the connector never writes one there), the
                       import's minimum severity and the discovery and synchronization schedules.
``UpstreamRecord``     one project/asset of the tool. A mapped (GOOD) record owns the OSS
                       ``Product_API_Scan_Configuration`` the importer reads, plus the engagement and test it imports
                       into, so every sync after the first reimports into the same test.
``UpstreamOperation``  one discovery or sync run (queued, running, finished) with its errors.
``UpstreamOperationImport`` one record's import within a sync, linked to the OSS ``Test_Import`` it produced.
``McpServiceSettings`` singleton: whether the read-only MCP endpoint answers.
"""
import json
from datetime import time

from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.pro.connectors.constants import (
    INTERVAL_CHOICES,
    MINIMUM_SEVERITY_CHOICES,
    OperationStatus,
    OperationTrigger,
    OperationType,
    RecordState,
)


class UpstreamConnector(models.Model):
    tool_configuration = models.OneToOneField("dojo.Tool_Configuration", on_delete=models.CASCADE,
                                              related_name="pro_upstream_connector")
    connector_key = models.CharField(max_length=64, db_index=True,
                                     help_text=_("The catalog entry this connector was created from."))
    secret = models.TextField(blank=True, default="", editable=False,
                              help_text=_("Encrypted with dojo_crypto_encrypt; never rendered."))
    minimum_severity = models.CharField(max_length=16, choices=MINIMUM_SEVERITY_CHOICES, default="Info",
                                        verbose_name=_("Minimum Severity"))
    enabled = models.BooleanField(default=True, help_text=_("Scheduled discoveries and syncs run only when enabled."))
    discovery_interval_hours = models.PositiveSmallIntegerField(choices=INTERVAL_CHOICES, default=24)
    discovery_time = models.TimeField(default=time(0, 0))
    sync_interval_hours = models.PositiveSmallIntegerField(choices=INTERVAL_CHOICES, default=24)
    sync_time = models.TimeField(default=time(0, 15))
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+", help_text=_("Scheduled imports are attributed to this user."))
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("id",)

    def __str__(self):
        return f"{self.connector_key}: {self.label}"

    @property
    def label(self):
        return self.tool_configuration.name

    @property
    def location(self):
        return self.tool_configuration.url or ""

    @property
    def has_secret(self):
        return bool(self.secret)


class UpstreamRecord(models.Model):
    connector = models.ForeignKey(UpstreamConnector, on_delete=models.CASCADE, related_name="records")
    vendor_id = models.CharField(max_length=200, help_text=_("Stored as Service key 1 of the API Scan Configuration."))
    vendor_key_2 = models.CharField(max_length=200, blank=True, default="",
                                    help_text=_("Stored as Service key 2 of the API Scan Configuration."))
    vendor_name = models.CharField(max_length=500, blank=True, default="")
    state = models.CharField(max_length=16, choices=RecordState.choices, default=RecordState.NEW)
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    engagement = models.ForeignKey("dojo.Engagement", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    api_scan_configuration = models.ForeignKey("dojo.Product_API_Scan_Configuration", null=True, blank=True,
                                               on_delete=models.SET_NULL, related_name="+")
    test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                             help_text=_("The test each sync reimports into, set by the first sync."))
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(null=True, blank=True, help_text=_("When discovery last found the record."))
    mapped_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("vendor_name", "vendor_id")
        constraints = [
            models.UniqueConstraint(fields=("connector", "vendor_id", "vendor_key_2"),
                                    name="pro_connectors_record_unique_vendor_key"),
        ]

    def __str__(self):
        return self.display_name

    @property
    def display_name(self):
        if self.vendor_name:
            return self.vendor_name
        return f"{self.vendor_id} / {self.vendor_key_2}" if self.vendor_key_2 else self.vendor_id

    @property
    def effective_state(self):
        """GOOD whose asset or API Scan Configuration was deleted reads as STALE (the FKs were nulled)."""
        if self.state == RecordState.GOOD and not (self.api_scan_configuration_id and self.product_id):
            return RecordState.STALE
        return self.state

    @property
    def is_mapped(self):
        return self.effective_state in {RecordState.GOOD, RecordState.MISSING} and self.product_id is not None


class UpstreamOperation(models.Model):
    connector = models.ForeignKey(UpstreamConnector, on_delete=models.CASCADE, related_name="operations")
    operation = models.CharField(max_length=16, choices=OperationType.choices)
    status = models.CharField(max_length=16, choices=OperationStatus.choices, default=OperationStatus.QUEUED)
    trigger = models.CharField(max_length=16, choices=OperationTrigger.choices, default=OperationTrigger.MANUAL)
    requested_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    queued_at = models.DateTimeField(auto_now_add=True)
    start_time = models.DateTimeField(null=True, blank=True)
    end_time = models.DateTimeField(null=True, blank=True)
    errors = models.JSONField(default=list, blank=True)
    records_processed = models.PositiveIntegerField(default=0)
    findings_new = models.PositiveIntegerField(default=0)
    findings_closed = models.PositiveIntegerField(default=0)
    findings_reactivated = models.PositiveIntegerField(default=0)
    findings_untouched = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ("-queued_at", "-id")
        indexes = [models.Index(fields=("connector", "-queued_at"), name="pro_conn_op_connector_idx")]

    def __str__(self):
        return f"{self.get_operation_display()} #{self.pk} ({self.status})"

    @property
    def duration(self):
        if self.start_time and self.end_time:
            return self.end_time - self.start_time
        return None

    @property
    def errors_json(self):
        return json.dumps([str(error) for error in self.errors or []])


class UpstreamOperationImport(models.Model):
    operation = models.ForeignKey(UpstreamOperation, on_delete=models.CASCADE, related_name="imports")
    record = models.ForeignKey(UpstreamRecord, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    record_label = models.CharField(max_length=500, blank=True, default="")
    test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    test_import = models.ForeignKey("dojo.Test_Import", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    reimport = models.BooleanField(default=False)
    succeeded = models.BooleanField(default=False)
    error = models.TextField(blank=True, default="")
    findings_new = models.PositiveIntegerField(default=0)
    findings_closed = models.PositiveIntegerField(default=0)
    findings_reactivated = models.PositiveIntegerField(default=0)
    findings_untouched = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ("id",)

    def __str__(self):
        return f"{self.record_label} ({'ok' if self.succeeded else 'failed'})"


class McpServiceSettings(models.Model):
    enabled = models.BooleanField(default=False, verbose_name=_("MCP Status"),
                                  help_text=_("When disabled, the MCP endpoint answers 404."))
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("MCP service settings")
        verbose_name_plural = _("MCP service settings")

    def __str__(self):
        return f"MCP service ({'enabled' if self.enabled else 'disabled'})"

    @classmethod
    def load(cls):
        """The singleton, unsaved when it was never configured (GET handlers must not write)."""
        return cls.objects.order_by("id").first() or cls(enabled=False)
