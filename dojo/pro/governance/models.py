from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.governance.constants import UsageEventType


class UsageRecord(models.Model):

    """
    One metered unit of work (Pro's usage record): an import or a reimport and what it did.

    Written after every import/reimport by the post-import hook (see signals.py), and backfilled from
    upstream's ``Test_Import`` history by migration 0002. Backfilled rows carry
    ``metadata["backfilled"] = True`` and no duration, because upstream never recorded one.
    """

    event_type = models.CharField(max_length=32, choices=UsageEventType.choices)
    event_subtype = models.CharField(max_length=255, blank=True, default="", help_text=_("The scan type."))
    timestamp = models.DateTimeField()
    user = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    test_import = models.OneToOneField("dojo.Test_Import", null=True, blank=True, on_delete=models.SET_NULL,
                                       related_name="+")
    count = models.PositiveIntegerField(default=0)
    count_created = models.PositiveIntegerField(default=0)
    count_closed = models.PositiveIntegerField(default=0)
    count_reactivated = models.PositiveIntegerField(default=0)
    count_untouched = models.PositiveIntegerField(default=0)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True, default="")

    class Meta:
        ordering = ("-timestamp", "-id")
        indexes = [
            models.Index(fields=["timestamp"], name="pro_gov_usage_ts_idx"),
            models.Index(fields=["event_type", "timestamp"], name="pro_gov_usage_type_ts_idx"),
        ]
        permissions = [
            ("view_audit_log", "Can view the instance audit log"),
        ]

    def __str__(self):
        return f"{self.event_type} {self.event_subtype} ({self.timestamp:%Y-%m-%d %H:%M})"
