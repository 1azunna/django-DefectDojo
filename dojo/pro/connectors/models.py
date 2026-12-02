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
``ConnectorLocation``  one cloud resource a connector reported for a record (Connector Location Inventory): it sits
                       on the record's mapped asset, Active while the vendor reports it and Mitigated once a complete
                       sync no longer does; never deleted by a sync.
``McpServiceSettings`` singleton: whether the MCP endpoint answers, and which MCP toolsets (and their write tools)
                       it offers.

Downstream ticketing (generic, so every ticketing integrator of ``downstream_registry`` reuses it):

``DownstreamSettings``      singleton: the global "Downstream Connectors" on/off switch.
``DownstreamConnector``     one configured integrator instance: type, label, location, encrypted token.
``IssueTrackerMapping``     where tickets go (identifiers) and how severity and status map to the vendor's fields.
``IssueTrackerAssignment``  which asset or engagement a mapping serves, and whether pushes are automatic.
``DownstreamTicket``        the link between a finding (or finding group) and its vendor ticket.
``DownstreamError``         one failed push, shown in the mapping's errors table.

OSS Jira (``dojo.jira``) keeps its own configuration; only its failures are recorded here:

``JiraPushError``           one OSS Jira push failure per target (finding, finding group or engagement) and error,
                            with its attempt count; recorded through ``dojo.pro.hooks.jira_push_failed`` (the two
                            ``Pro:`` lines in ``dojo/jira/helper.py``) and deleted once the target's push succeeds.
"""
from __future__ import annotations

import hashlib
import json
from datetime import time

from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.pro.connectors.constants import (
    INTERVAL_CHOICES,
    MINIMUM_SEVERITY_CHOICES,
    AssignmentConfig,
    ConnectorType,
    DownstreamAuthType,
    DownstreamErrorType,
    Engine,
    JiraPushOperation,
    LocationStatus,
    OperationStatus,
    OperationTrigger,
    OperationType,
    RecordKind,
    RecordState,
    TicketState,
)


class UpstreamConnector(models.Model):
    tool_configuration = models.OneToOneField("dojo.Tool_Configuration", on_delete=models.CASCADE,
                                              related_name="pro_upstream_connector")
    connector_key = models.CharField(max_length=64, db_index=True,
                                     help_text=_("The catalog entry this connector was created from."))
    secret = models.TextField(blank=True, default="", editable=False,
                              help_text=_("Encrypted with dojo_crypto_encrypt; never rendered."))
    options = models.JSONField(default=dict, blank=True)
    minimum_severity = models.CharField(max_length=16, choices=MINIMUM_SEVERITY_CHOICES, default="Info",
                                        verbose_name=_("Minimum Severity"))
    enabled = models.BooleanField(default=True, help_text=_("Scheduled discoveries and syncs run only when enabled."))
    discovery_interval_hours = models.PositiveSmallIntegerField(choices=INTERVAL_CHOICES, default=24)
    discovery_time = models.TimeField(default=time(0, 0))
    sync_interval_hours = models.PositiveSmallIntegerField(choices=INTERVAL_CHOICES, default=24)
    sync_time = models.TimeField(default=time(0, 15))
    auto_map = models.BooleanField(default=False, verbose_name=_("Enable Auto-Mapping"))
    auto_map_organization = models.ForeignKey("dojo.Product_Type", null=True, blank=True,
                                              on_delete=models.SET_NULL, related_name="+")
    # {subtype key: {"enabled": bool, "minimum_severity": "" or a severity}}, copied onto a record's subtype rows
    # when the record is mapped (Pro's per-scan-type defaults)
    subtype_defaults = models.JSONField(default=dict, blank=True)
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
    kind = models.CharField(max_length=16, choices=RecordKind.choices, default=RecordKind.PROJECT)
    attributes = models.JSONField(default=dict, blank=True)
    state = models.CharField(max_length=16, choices=RecordState.choices, default=RecordState.NEW)
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    engagement = models.ForeignKey("dojo.Engagement", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    api_scan_configuration = models.ForeignKey("dojo.Product_API_Scan_Configuration", null=True, blank=True,
                                               on_delete=models.SET_NULL, related_name="+")
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(null=True, blank=True, help_text=_("When discovery last found the record."))
    last_synced_at = models.DateTimeField(null=True, blank=True)
    mapped_at = models.DateTimeField(null=True, blank=True)
    finalized_at = models.DateTimeField(null=True, blank=True)
    finalized_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True,
                                     on_delete=models.SET_NULL, related_name="+")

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
        from dojo.pro.connectors.registry import get_spec  # noqa: PLC0415

        spec = get_spec(self.connector.connector_key) if self.connector_id else None
        if spec and (spec.connector_type == ConnectorType.ASSETS or spec.engine == Engine.ASSETS):
            if not self.product_id:
                return RecordState.NEW
            return self.state

        if self.state == RecordState.GOOD:
            if spec and spec.engine == Engine.FETCH:
                if not self.product_id:
                    return RecordState.STALE
            elif not (self.api_scan_configuration_id and self.product_id):
                return RecordState.STALE
        return self.state

    @property
    def is_mapped(self):
        return self.effective_state in {RecordState.GOOD, RecordState.MISSING} and self.product_id is not None

    @property
    def primary_test(self):
        from dojo.pro.connectors.registry import get_spec  # noqa: PLC0415

        spec = get_spec(self.connector.connector_key) if self.connector_id else None
        first_subtype = spec.effective_subtypes[0].key if spec and spec.effective_subtypes else "default"
        if hasattr(self, "_prefetched_objects_cache") and "tests" in self._prefetched_objects_cache:
            for t in self.tests.all():
                if t.subtype == first_subtype:
                    return t.test
            for t in self.tests.all():
                if t.test:
                    return t.test
            return None
        test_row = self.tests.filter(subtype=first_subtype).select_related("test").first()
        if test_row and test_row.test:
            return test_row.test
        test_row = self.tests.select_related("test").first()
        return test_row.test if test_row else None

    @property
    def test(self):
        return self.primary_test

    @test.setter
    def test(self, value):
        if self.pk:
            UpstreamRecordTest.objects.update_or_create(
                record=self,
                subtype="default",
                defaults={"test": value, "imported_at": self.mapped_at or timezone.now()},
            )

    @property
    def test_id(self):
        t = self.primary_test
        return t.id if t else None

    def test_for_subtype(self, key: str) -> UpstreamRecordTest | None:
        for t in self.tests.all():
            if t.subtype == key:
                return t
        return None


class UpstreamRecordTest(models.Model):
    record = models.ForeignKey(UpstreamRecord, on_delete=models.CASCADE, related_name="tests")
    subtype = models.CharField(max_length=64)
    test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    enabled = models.BooleanField(default=True)
    minimum_severity = models.CharField(max_length=16, blank=True, default="")
    imported_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("subtype", "id")
        constraints = [
            models.UniqueConstraint(fields=("record", "subtype"), name="pro_connectors_record_test_unique_subtype"),
        ]

    def __str__(self):
        return f"{self.record.display_name} [{self.subtype}]"


class ConnectorLocation(models.Model):

    """
    One cloud resource (its provider resource ID) that a connector reported for a record (P8 8.5). The record is the
    attribution (its connector is the source) and its current mapping is the asset, so a remap moves the location
    with the record. Written only by the record's own syncs (``dojo.pro.connectors.locations.reconcile``).
    """

    record = models.ForeignKey(UpstreamRecord, on_delete=models.CASCADE, related_name="locations")
    value = models.TextField(help_text=_("The provider resource ID, for example an AWS ARN or an Azure resource ID."))
    value_hash = models.CharField(max_length=64, editable=False)
    name = models.CharField(max_length=500, blank=True, default="")
    resource_type = models.CharField(max_length=200, blank=True, default="")
    provider = models.CharField(max_length=100, blank=True, default="")
    region = models.CharField(max_length=200, blank=True, default="")
    account = models.CharField(max_length=500, blank=True, default="")
    status = models.CharField(max_length=16, choices=LocationStatus.choices, default=LocationStatus.ACTIVE)
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    mitigated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("record", "value_hash"), name="pro_connectors_location_unique_value"),
        ]

    def __str__(self):
        return self.value

    @staticmethod
    def hash_value(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()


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
    warnings = models.JSONField(default=list, blank=True)
    summary = models.JSONField(default=dict, blank=True)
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

    @property
    def warnings_json(self):
        return json.dumps([str(warning) for warning in self.warnings or []])


class UpstreamOperationImport(models.Model):
    operation = models.ForeignKey(UpstreamOperation, on_delete=models.CASCADE, related_name="imports")
    record = models.ForeignKey(UpstreamRecord, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    record_label = models.CharField(max_length=500, blank=True, default="")
    subtype = models.CharField(max_length=64, blank=True, default="")
    skipped_reason = models.CharField(max_length=200, blank=True, default="")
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
    # The MCP toolsets (dojo.pro.connectors.mcp_toolsets), each off by default; a write switch counts only while its
    # toolset is on
    hierarchy_tools = models.BooleanField(default=False, verbose_name=_("Asset Hierarchy tools"))
    hierarchy_write_tools = models.BooleanField(default=False, verbose_name=_("Asset Hierarchy write tools"))
    reporting_tools = models.BooleanField(default=False, verbose_name=_("Reporting tools"))
    reporting_write_tools = models.BooleanField(default=False, verbose_name=_("Reporting write tools"))
    dashboards_tools = models.BooleanField(default=False, verbose_name=_("Dashboards tools"))
    dashboards_write_tools = models.BooleanField(default=False, verbose_name=_("Dashboards write tools"))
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


class DownstreamSettings(models.Model):
    enabled = models.BooleanField(default=True, verbose_name=_("Downstream Connectors"),
                                  help_text=_("When off, nothing is sent to any downstream connector."))
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("downstream connector settings")
        verbose_name_plural = _("downstream connector settings")

    def __str__(self):
        return f"Downstream connectors ({'on' if self.enabled else 'off'})"

    @classmethod
    def load(cls):
        """The singleton, unsaved when it was never configured (GET handlers must not write)."""
        return cls.objects.order_by("id").first() or cls(enabled=True)


class DownstreamConnector(models.Model):
    integration_type = models.CharField(max_length=16, verbose_name=_("Connector Type"))
    label = models.CharField(max_length=255, verbose_name=_("Instance Label"))
    location = models.CharField(max_length=255, verbose_name=_("Location"))
    # The token, or the GitHub App's private key (PEM), encrypted with dojo_crypto_encrypt; never rendered
    secret = models.TextField(blank=True, default="", editable=False,
                              help_text=_("Encrypted with dojo_crypto_encrypt; never rendered."))
    auth_type = models.CharField(max_length=16, choices=DownstreamAuthType.choices, default=DownstreamAuthType.TOKEN,
                                 verbose_name=_("Authentication Type"))
    app_id = models.CharField(max_length=32, blank=True, default="", verbose_name=_("App ID"))
    installation_id = models.CharField(max_length=32, blank=True, default="", verbose_name=_("Installation ID"))
    vendor_details = models.JSONField(default=dict, blank=True)
    enabled = models.BooleanField(default=True)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("label", "id")
        constraints = [
            models.UniqueConstraint(fields=("integration_type", "label"), name="pro_connectors_downstream_unique_label"),
        ]

    def __str__(self):
        return f"{self.integration_type}: {self.label}"

    @property
    def has_token(self):
        return bool(self.secret)

    @property
    def uses_app(self):
        return self.auth_type == DownstreamAuthType.APP


class IssueTrackerMapping(models.Model):
    connector = models.ForeignKey(DownstreamConnector, on_delete=models.CASCADE, related_name="mappings")
    label = models.CharField(max_length=255, verbose_name=_("Issue Tracker Mapping Label"))
    identifiers = models.JSONField(default=dict, blank=True)
    severity_mapping = models.JSONField(default=dict, blank=True)
    status_mapping = models.JSONField(default=dict, blank=True)
    push_notes = models.BooleanField(default=False, verbose_name=_("Push Notes as Comments"))
    # The vendor's ids for the identifiers and the mapped fields and options, cleared whenever the mapping is saved.
    vendor_cache = models.JSONField(default=dict, blank=True, editable=False)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("label", "id")
        constraints = [
            models.UniqueConstraint(fields=("connector", "label"), name="pro_connectors_mapping_unique_label"),
        ]

    def __str__(self):
        return self.label


class IssueTrackerAssignment(models.Model):
    mapping = models.ForeignKey(IssueTrackerMapping, on_delete=models.CASCADE, related_name="assignments")
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    engagement = models.ForeignKey("dojo.Engagement", null=True, blank=True, on_delete=models.CASCADE,
                                   related_name="+")
    config = models.CharField(max_length=32, choices=AssignmentConfig.choices,
                              default=AssignmentConfig.NO_AUTO_FEATURE, verbose_name=_("Configuration"))
    minimum_severity = models.CharField(max_length=16, blank=True, default="", choices=MINIMUM_SEVERITY_CHOICES,
                                        verbose_name=_("Minimum Severity"))
    active_only = models.BooleanField(default=False, verbose_name=_("Active Findings Only"))
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("id",)
        constraints = [
            models.CheckConstraint(
                condition=(models.Q(product__isnull=False, engagement__isnull=True)
                           | models.Q(product__isnull=True, engagement__isnull=False)),
                name="pro_connectors_assignment_one_target"),
            models.UniqueConstraint(fields=("mapping", "product"), condition=models.Q(product__isnull=False),
                                    name="pro_connectors_assignment_unique_product"),
            models.UniqueConstraint(fields=("mapping", "engagement"), condition=models.Q(engagement__isnull=False),
                                    name="pro_connectors_assignment_unique_engagement"),
        ]

    def __str__(self):
        return f"{self.mapping} -> {self.engagement or self.product}"


class DownstreamTicket(models.Model):
    mapping = models.ForeignKey(IssueTrackerMapping, on_delete=models.PROTECT, related_name="tickets")
    finding = models.ForeignKey("dojo.Finding", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    finding_group = models.ForeignKey("dojo.Finding_Group", null=True, blank=True, on_delete=models.CASCADE,
                                      related_name="+")
    external_id = models.CharField(max_length=64, blank=True, default="")
    external_node_id = models.CharField(max_length=100, blank=True, default="")
    item_id = models.CharField(max_length=100, blank=True, default="")
    url = models.URLField(max_length=500, blank=True, default="")
    state = models.CharField(max_length=8, choices=TicketState.choices, blank=True, default="")
    last_severity_option = models.CharField(max_length=255, blank=True, default="")
    last_status_option = models.CharField(max_length=255, blank=True, default="")
    # The random nonce of the issue's hidden marker, stored when the ticket is claimed, before the issue is created
    marker_nonce = models.CharField(max_length=64, blank=True, default="", editable=False)
    content_hash = models.CharField(max_length=64, blank=True, default="")
    posted_note_ids = models.JSONField(default=list, blank=True)
    pending_since = models.DateTimeField(null=True, blank=True)
    last_pushed_at = models.DateTimeField(null=True, blank=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("id",)
        constraints = [
            models.UniqueConstraint(fields=("mapping", "finding"), condition=models.Q(finding__isnull=False),
                                    name="pro_connectors_ticket_unique_finding"),
            models.UniqueConstraint(fields=("mapping", "finding_group"),
                                    condition=models.Q(finding_group__isnull=False),
                                    name="pro_connectors_ticket_unique_group"),
        ]

    def __str__(self):
        return self.url or f"ticket #{self.pk}"


class DownstreamError(models.Model):
    mapping = models.ForeignKey(IssueTrackerMapping, on_delete=models.CASCADE, related_name="errors")
    finding = models.ForeignKey("dojo.Finding", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    finding_group = models.ForeignKey("dojo.Finding_Group", null=True, blank=True, on_delete=models.SET_NULL,
                                      related_name="+")
    error_type = models.CharField(max_length=16, choices=DownstreamErrorType.choices, blank=True, default="")
    code = models.CharField(max_length=32, blank=True, default="")
    user_message = models.TextField(blank=True, default="")
    original_message = models.TextField(blank=True, default="")
    timestamp = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ("-timestamp", "-id")
        indexes = [models.Index(fields=("mapping", "-timestamp"), name="pro_conn_ds_error_idx")]

    def __str__(self):
        return f"{self.code}: {self.user_message[:60]}"


class JiraPushError(models.Model):
    # The target: a finding, a finding group or an engagement (an epic); none for a failure tied only to the project
    finding = models.ForeignKey("dojo.Finding", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    finding_group = models.ForeignKey("dojo.Finding_Group", null=True, blank=True, on_delete=models.CASCADE,
                                      related_name="+")
    engagement = models.ForeignKey("dojo.Engagement", null=True, blank=True, on_delete=models.CASCADE,
                                   related_name="+")
    jira_instance = models.ForeignKey("dojo.JIRA_Instance", null=True, blank=True, on_delete=models.CASCADE,
                                      related_name="+")
    jira_project = models.ForeignKey("dojo.JIRA_Project", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    # Kept apart from jira_project: the errors page groups by instance and project key, as Pro's mappings do
    project_key = models.CharField(max_length=200, blank=True, default="")
    operation = models.CharField(max_length=16, choices=JiraPushOperation.choices, default=JiraPushOperation.PUSH)
    error_type = models.CharField(max_length=16, choices=DownstreamErrorType.choices, blank=True, default="")
    code = models.CharField(max_length=64, blank=True, default="")
    # Credentials removed and bounded (JIRA_ERROR_USER_MESSAGE_MAX / JIRA_ERROR_ORIGINAL_MESSAGE_MAX)
    user_message = models.CharField(max_length=500, blank=True, default="")
    original_message = models.TextField(blank=True, default="")
    attempts = models.PositiveIntegerField(default=1)
    first_seen = models.DateTimeField(default=timezone.now)
    timestamp = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ("-timestamp", "-id")
        indexes = [
            models.Index(fields=("jira_instance", "project_key", "-timestamp"), name="pro_conn_jira_err_idx"),
            # The nightly retention purge (tasks.purge_jira_push_errors) selects by timestamp alone
            models.Index(fields=("timestamp",), name="pro_conn_jira_err_seen_idx"),
        ]
        # One open row per target and error, nulls equal, so concurrent workers merge into it (record_push_failure)
        constraints = [
            models.UniqueConstraint(
                fields=("finding", "finding_group", "engagement", "jira_instance", "project_key", "operation",
                        "error_type", "code"),
                nulls_distinct=False, name="pro_conn_jira_err_unique"),
        ]

    def __str__(self):
        return f"{self.code}: {self.user_message[:60]}"
