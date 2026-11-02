"""
Explorer models: the only state root causes keep. Membership is never stored (clusters are computed from the
findings on every request), so there is no rebuild job and nothing goes stale; these tables hold what people
decide about a root cause, keyed by its stable identity key (``component:<name>@<version>`` / ``cve:<id>``).
"""
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.explorer.constants import FEEDBACK_CONFIRMED, FEEDBACK_REJECTED

IDENTITY_KEY_LENGTH = 700  # "component:" + component_name (500) + "@" + component_version (100), with headroom


class RootCauseState(models.Model):

    """Instance-wide mute of one root cause (Pro's Mute / Unmute)."""

    identity_key = models.CharField(max_length=IDENTITY_KEY_LENGTH, unique=True)
    muted = models.BooleanField(default=False)
    mute_reason = models.CharField(max_length=500, blank=True, default="")
    muted_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    muted_at = models.DateTimeField(null=True, blank=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Root cause state")

    def __str__(self):
        return f"{self.identity_key} ({'muted' if self.muted else 'active'})"


class RootCauseFeedback(models.Model):

    """A person's verdict on one finding's membership in a root cause; rejected edges leave the cluster."""

    STATUS_CHOICES = ((FEEDBACK_CONFIRMED, _("Confirmed")), (FEEDBACK_REJECTED, _("Rejected")))

    identity_key = models.CharField(max_length=IDENTITY_KEY_LENGTH)
    finding = models.ForeignKey("dojo.Finding", on_delete=models.CASCADE, related_name="+")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES)
    user = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Root cause feedback")
        constraints = [
            models.UniqueConstraint(fields=("identity_key", "finding"), name="pro_explorer_feedback_unique_edge"),
        ]
        indexes = [models.Index(fields=("finding", "status"), name="pro_explorer_feedback_finding")]

    def __str__(self):
        return f"{self.identity_key} / finding {self.finding_id}: {self.status}"
