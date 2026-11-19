"""
Triage Engine (Rules Engine v2) data model.

A Rule stores a Pro-compatible graph (trigger -> logic -> actions / egress) as JSON:
``{"nodes": [{"id", "type", "name", "config", "position"}], "edges": [{"id", "source", "target",
"sourceHandle"}]}``. Every save is validated (graph.validate_graph) and snapshotted as a RuleVersion.
A RuleRun is one execution with a per-node trace (RuleRunNode); every outbound side effect is written to
the RuleDelivery ledger before it is sent.
"""
import uuid
from datetime import timedelta

import pghistory
from django.db import models
from django.db.models.signals import post_delete
from django.dispatch import receiver
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.pro.rules.constants import (
    MAX_ATTEMPTS,
    OVERDUE_MINUTES,
    RETENTION_DAYS,
    SCHEDULED_TRIGGERS,
    AuthMode,
    Channel,
    CycleStatus,
    DeliveryStatus,
    Fidelity,
    Mode,
    NodeStatus,
    ReceiptStatus,
    RunStatus,
)


class Rule(models.Model):
    name = models.CharField(max_length=255, unique=True)
    description = models.TextField(blank=True, default="")
    # A rule runs as its owner and only sees what the owner may edit. Saving a rule makes the saver its owner,
    # so a rule always acts with the authority of whoever last decided what it does.
    owner = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    enabled = models.BooleanField(default=False)
    mode = models.CharField(max_length=16, choices=Mode.choices, default=Mode.SIMULATE)
    graph = models.JSONField(default=dict, blank=True)
    # Denormalised from the trigger node so lists and event dispatch need no JSON parsing.
    trigger_type = models.CharField(max_length=64, blank=True, default="")
    trigger_event = models.CharField(max_length=32, blank=True, default="")
    node_count = models.PositiveIntegerField(default=0)
    version = models.PositiveIntegerField(default=1)
    # {"frequency": "hourly"|"daily"|"weekly", "minute": 0|15|30|45, "hour": 0-23, "weekday": 0-6}
    schedule = models.JSONField(default=dict, blank=True)
    next_run_at = models.DateTimeField(null=True, blank=True)
    template_slug = models.CharField(max_length=100, blank=True, default="")
    last_run = models.ForeignKey("pro_rules.RuleRun", null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-id",)
        verbose_name = _("Rule")
        verbose_name_plural = _("Rules")
        indexes = [
            models.Index(fields=["enabled", "trigger_type"], name="pro_rules_enabled_trigger"),
            models.Index(fields=["next_run_at"], name="pro_rules_next_run"),
        ]

    def __str__(self):
        return self.name

    @property
    def trigger_label(self):
        if not self.trigger_type:
            return ""
        kind = self.trigger_type.removeprefix("trigger.")
        return f"{kind}: {self.trigger_event}" if self.trigger_event else kind

    @property
    def is_scheduled(self):
        return self.trigger_type in SCHEDULED_TRIGGERS and bool(self.schedule)

    @property
    def overdue(self):
        """Enabled, scheduled and more than OVERDUE_MINUTES past its expected run (Pro's red Overdue chip)."""
        return bool(self.enabled and self.is_scheduled and self.next_run_at
                    and self.next_run_at < timezone.now() - timedelta(minutes=OVERDUE_MINUTES))


class RuleVersion(models.Model):
    rule = models.ForeignKey(Rule, on_delete=models.CASCADE, related_name="versions")
    version = models.PositiveIntegerField()
    name = models.CharField(max_length=255)
    description = models.TextField(blank=True, default="")
    mode = models.CharField(max_length=16, choices=Mode.choices, default=Mode.SIMULATE)
    graph = models.JSONField(default=dict, blank=True)
    schedule = models.JSONField(default=dict, blank=True)
    saved_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    saved_at = models.DateTimeField(auto_now_add=True)
    note = models.CharField(max_length=255, blank=True, default="")

    class Meta:
        ordering = ("-version",)
        constraints = [models.UniqueConstraint(fields=["rule", "version"], name="pro_rules_unique_version")]

    def __str__(self):
        return f"{self.name} v{self.version}"

    @property
    def node_count(self):
        return len((self.graph or {}).get("nodes") or [])


class RuleRun(models.Model):
    rule = models.ForeignKey(Rule, null=True, blank=True, on_delete=models.SET_NULL, related_name="runs")
    rule_name = models.CharField(max_length=255)
    rule_version = models.PositiveIntegerField(default=1)
    status = models.CharField(max_length=1, choices=RunStatus.choices, default=RunStatus.RUNNING)
    mode = models.CharField(max_length=16, choices=Mode.choices, default=Mode.SIMULATE)
    trigger = models.CharField(max_length=64)
    event = models.JSONField(default=dict, blank=True)
    triggered_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    depth = models.PositiveSmallIntegerField(default=0)
    source_run = models.ForeignKey("self", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    started = models.DateTimeField(default=timezone.now)
    finished = models.DateTimeField(null=True, blank=True)
    error = models.TextField(blank=True, default="")
    # {"entity", "scanned", "changed", "left_alone", "cascaded_events": [], "changed_ids": [...]}
    stats = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ("-started", "-id")
        indexes = [
            models.Index(fields=["rule", "-started"], name="pro_rules_run_rule_started"),
            models.Index(fields=["-started"], name="pro_rules_run_started"),
            models.Index(fields=["status"], name="pro_rules_run_status"),
        ]

    def __str__(self):
        return f"#{self.id} {self.rule_name}"

    @property
    def changed(self):
        return int((self.stats or {}).get("changed") or 0)

    @property
    def left_alone(self):
        stats = self.stats or {}
        return max(0, int(stats.get("scanned") or 0) - int(stats.get("changed") or 0))

    @property
    def retention_expires(self):
        return self.started + timedelta(days=RETENTION_DAYS)


class RuleRunNode(models.Model):
    run = models.ForeignKey(RuleRun, on_delete=models.CASCADE, related_name="nodes")
    order = models.PositiveSmallIntegerField(default=0)
    node_id = models.CharField(max_length=100)
    node_type = models.CharField(max_length=64)
    label = models.CharField(max_length=255, blank=True, default="")
    status = models.CharField(max_length=1, choices=NodeStatus.choices, default=NodeStatus.SUCCESS)
    input_count = models.PositiveIntegerField(default=0)
    output_counts = models.JSONField(default=dict, blank=True)
    summary = models.JSONField(default=dict, blank=True)
    error = models.TextField(blank=True, default="")

    class Meta:
        ordering = ("run", "order")

    def __str__(self):
        return f"{self.run_id}:{self.node_id}"


class RuleDelivery(models.Model):
    rule = models.ForeignKey(Rule, null=True, blank=True, on_delete=models.SET_NULL, related_name="deliveries")
    rule_name = models.CharField(max_length=255, blank=True, default="")
    run = models.ForeignKey(RuleRun, null=True, blank=True, on_delete=models.SET_NULL, related_name="deliveries")
    node_id = models.CharField(max_length=100, blank=True, default="")
    channel = models.CharField(max_length=16, choices=Channel.choices)
    target = models.CharField(max_length=500, blank=True, default="")
    # Where to send it: {"endpoint_id": n} | {"url": "..."} | {"recipients": [...]}. Never holds a credential.
    destination = models.JSONField(default=dict, blank=True)
    # Encrypted (dojo_crypto_encrypt) HMAC signing secret for webhooks; never rendered.
    signing_secret = models.TextField(blank=True, default="")
    title = models.CharField(max_length=500, blank=True, default="")
    payload = models.JSONField(default=dict, blank=True)
    mode = models.CharField(max_length=16, choices=Mode.choices, default=Mode.SIMULATE)
    status = models.CharField(max_length=16, choices=DeliveryStatus.choices, default=DeliveryStatus.PENDING)
    payload_fidelity = models.CharField(max_length=16, choices=Fidelity.choices, default=Fidelity.EXACT)
    attempts = models.PositiveSmallIntegerField(default=0)
    max_attempts = models.PositiveSmallIntegerField(default=MAX_ATTEMPTS)
    last_error = models.TextField(blank=True, default="")
    response = models.JSONField(default=dict, blank=True)
    external_ref = models.CharField(max_length=255, blank=True, default="")
    external_url = models.URLField(max_length=1000, blank=True, default="")
    finding = models.ForeignKey("dojo.Finding", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    finding_title = models.CharField(max_length=511, blank=True, default="")
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    dispatched_at = models.DateTimeField(null=True, blank=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    replayed_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")
    replayed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created_at", "-id")
        verbose_name_plural = _("Rule deliveries")
        indexes = [
            models.Index(fields=["-created_at"], name="pro_rules_delivery_created"),
            models.Index(fields=["status"], name="pro_rules_delivery_status"),
        ]

    def __str__(self):
        return f"#{self.id} {self.channel} {self.status}"

    @property
    def can_replay(self):
        return self.mode == Mode.LIVE and self.status in {DeliveryStatus.FAILED, DeliveryStatus.DEAD}

    @property
    def retention_expires(self):
        return self.created_at + timedelta(days=RETENTION_DAYS)


class RuleSecret(models.Model):

    """
    A write-only credential of one node (a webhook signing secret), kept out of the graph JSON.

    The graph is sent to the builder and stored in every version, so it only carries ``secret_set: true``;
    the value lives here encrypted with ``dojo_crypto_encrypt`` and is never rendered back.
    """

    rule = models.ForeignKey(Rule, on_delete=models.CASCADE, related_name="secrets")
    node_id = models.CharField(max_length=100)
    value = models.TextField(blank=True, default="")
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["rule", "node_id"], name="pro_rules_unique_secret")]

    def __str__(self):
        return f"{self.rule_id}:{self.node_id}"


class PendingFindingEvent(models.Model):
    finding_id = models.IntegerField()
    kind = models.CharField(max_length=32)
    actor = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    changed_fields = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["kind", "actor"], name="pro_rules_pending_event_key"),
        ]

    def __str__(self):
        return f"PendingEvent finding={self.finding_id} {self.kind}"


class PendingFindingEventGate(models.Model):
    kind = models.CharField(max_length=32)
    actor = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        # Two constraints rather than nulls_distinct=False: Django skips that one on PostgreSQL 14 (W047).
        constraints = [
            models.UniqueConstraint(fields=["kind", "actor"], name="pro_rules_pending_gate_unique"),
            models.UniqueConstraint(fields=["kind"], condition=models.Q(actor__isnull=True),
                                    name="pro_rules_pending_gate_unique_null_actor"),
        ]

    def __str__(self):
        return f"PendingGate {self.kind} actor={self.actor_id}"


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class TriageEngineSettings(models.Model):

    """Triage Engine instance settings: a singleton (pk=1), changed by superusers only. With no row, the defaults apply."""

    restrict_email_to_users = models.BooleanField(
        default=True, verbose_name=_("Restrict Triage Engine Emails to DefectDojo Users"),
        help_text=_("Send Triage Engine emails only to active DefectDojo users, and each email only to the recipients "
                    "who can see every finding it lists. Off, a rule emails any address in its Recipients."))
    webhook_receivers_enabled = models.BooleanField(
        default=False, verbose_name=_("Accept Inbound Webhooks"),
        help_text=_("Let webhook receivers accept deliveries at their public URL. Off, every receiver URL answers "
                    "404 and nothing is recorded."))
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Triage Engine Settings")
        verbose_name_plural = _("Triage Engine Settings")

    def __str__(self):
        return "Triage Engine Settings"

    @classmethod
    def load(cls):
        """The saved row, or an unsaved instance with the defaults (GET handlers must not write)."""
        return cls.objects.filter(pk=1).first() or cls()


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
    exclude=["token_digest", "secret", "sample_payload", "last_received", "receipt_count"],
)
class WebhookReceiver(models.Model):

    """
    An inbound webhook URL (``api/webhooks/in/<public_id>/<token>/``) whose deliveries wake Triage Engine rules.

    Only the SHA-256 of the URL token is stored; the token is shown once, when it is issued or rotated. The optional
    shared secret (header value, HMAC key or Basic password) is encrypted with ``dojo_crypto_encrypt`` and never
    rendered back. A receiver belongs to its creator; superusers see every receiver.
    """

    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=255, unique=True)
    owner = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    enabled = models.BooleanField(default=True)
    auth_mode = models.CharField(max_length=16, choices=AuthMode.choices, default=AuthMode.TOKEN)
    token_digest = models.CharField(max_length=64)
    token_rotated_at = models.DateTimeField(null=True, blank=True)
    secret = models.TextField(blank=True, default="")
    secret_header = models.CharField(max_length=100, blank=True, default="")
    signature_header = models.CharField(max_length=100, blank=True, default="X-Hub-Signature")
    signature_prefix = models.CharField(max_length=50, blank=True, default="sha256=")
    basic_username = models.CharField(max_length=150, blank=True, default="")
    dedupe_header = models.CharField(max_length=100, blank=True, default="")
    sample_payload = models.JSONField(null=True, blank=True)
    last_received = models.DateTimeField(null=True, blank=True)
    receipt_count = models.PositiveIntegerField(default=0)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name",)
        verbose_name = _("Webhook Receiver")
        verbose_name_plural = _("Webhook Receivers")

    def __str__(self):
        return self.name

    @property
    def has_secret(self):
        return bool(self.secret)


class WebhookReceipt(models.Model):

    """
    One delivery to a receiver. A rejected receipt keeps only its size, digest and reason; an accepted one keeps the
    parsed body (values under credential-like keys redacted) and the allowlisted headers, never Authorization, cookies,
    the secret header or the signature.
    """

    receiver = models.ForeignKey(WebhookReceiver, on_delete=models.CASCADE, related_name="receipts")
    status = models.CharField(max_length=16, choices=ReceiptStatus.choices, default=ReceiptStatus.RECEIVED)
    received_at = models.DateTimeField(default=timezone.now)
    headers = models.JSONField(default=dict, blank=True)
    body = models.JSONField(null=True, blank=True)
    body_size = models.PositiveIntegerField(default=0)
    body_digest = models.CharField(max_length=64, blank=True, default="")
    dedupe_key = models.CharField(max_length=255, blank=True, default="")
    reason = models.CharField(max_length=500, blank=True, default="")
    rules_dispatched = models.JSONField(default=list, blank=True)
    dispatch_attempts = models.PositiveSmallIntegerField(default=0)
    replayed_from = models.ForeignKey("self", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    replayed_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                    related_name="+")

    class Meta:
        ordering = ("-received_at", "-id")
        indexes = [
            models.Index(fields=["receiver", "-received_at"], name="pro_rules_receipt_received"),
            models.Index(fields=["receiver", "dedupe_key"], name="pro_rules_receipt_dedupe"),
            models.Index(fields=["status"], name="pro_rules_receipt_status"),
        ]

    def __str__(self):
        return f"#{self.id} {self.status}"

    @property
    def can_replay(self):
        return self.status != ReceiptStatus.REJECTED and self.body is not None


class ImportGroupCycle(models.Model):

    """
    One wait of a "When a Group of Scans Has Landed" rule for one asset (and group key): the first expected scan opens
    it, later ones of the same type replace earlier ones, and close_import_groups closes it complete or incomplete.
    """

    rule = models.ForeignKey(Rule, on_delete=models.CASCADE, related_name="import_group_cycles")
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    group_key = models.CharField(max_length=255, blank=True, default="")
    status = models.CharField(max_length=16, choices=CycleStatus.choices, default=CycleStatus.OPEN)
    # The scan types the group waits for, fixed when it opens: ["Trivy Scan", ...]
    expected = models.JSONField(default=list, blank=True)
    # {scan type: {"test_import_id", "test_id", "arrived_at"}}
    members = models.JSONField(default=dict, blank=True)
    opened_at = models.DateTimeField(default=timezone.now)
    last_arrival_at = models.DateTimeField(default=timezone.now)
    deadline = models.DateTimeField()
    closed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["status", "deadline"], name="pro_rules_cycle_status")]
        constraints = [models.UniqueConstraint(fields=["rule", "product", "group_key"],
                                               condition=models.Q(status=CycleStatus.OPEN),
                                               name="pro_rules_one_open_cycle")]

    def __str__(self):
        return f"{self.rule_id}:{self.product_id}:{self.group_key} {self.status}"


class RuleReport(models.Model):

    """The report a Generate a Report delivery produced (a side table: reporting's GeneratedReport stays untouched)."""

    delivery = models.OneToOneField(RuleDelivery, on_delete=models.CASCADE, related_name="rule_report")
    report = models.ForeignKey("pro_reporting.GeneratedReport", null=True, blank=True, on_delete=models.SET_NULL,
                               related_name="+")
    delete_after = models.DateField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["delete_after"], name="pro_rules_report_delete_after")]

    def __str__(self):
        return f"{self.delivery_id}:{self.report_id}"


@receiver(post_delete, sender=Rule)
def _clear_listener_cache_on_rule_delete(sender, **kwargs):
    from dojo.pro.rules.events import clear_listener_cache  # noqa: PLC0415
    from dojo.pro.rules.signals import sync_finding_listener  # noqa: PLC0415
    clear_listener_cache()
    sync_finding_listener(force=True)
