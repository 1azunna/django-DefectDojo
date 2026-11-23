"""
Supply Chain Security side tables: the switch, the synced OSSF malicious-package records (one row per record and
affected package), each ecosystem's feed state, and licence policies (the default and per-asset replacements).
OSS tables gain no column.
"""
from django.contrib.postgres.fields import ArrayField
from django.db import models
from django.db.models import Value
from django.db.models.functions import Coalesce
from django.utils.translation import gettext_lazy as _

from dojo.pro.supply_chain.constants import (
    ECOSYSTEMS,
    LICENSE_ENTRY_LENGTH,
    NAME_LENGTH,
    OSV_ID_LENGTH,
    OSV_RECORD_URL,
    SEVERITIES,
    SUMMARY_LENGTH,
)

SEVERITY_CHOICES = [(severity, severity) for severity in SEVERITIES]
ECOSYSTEM_CHOICES = [(ecosystem, ecosystem) for ecosystem in ECOSYSTEMS]


def all_ecosystems():
    return list(ECOSYSTEMS)


class SupplyChainSettings(models.Model):

    """Singleton: Supply Chain Security on or off (off by default; Q18 replaces Pro's flag) and the ecosystems synced."""

    enabled = models.BooleanField(_("Supply Chain Security"), default=False)
    ecosystems = ArrayField(models.CharField(max_length=32, choices=ECOSYSTEM_CHOICES), default=all_ecosystems,
                            blank=True, verbose_name=_("Ecosystems"))
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("supply chain settings")
        verbose_name_plural = _("supply chain settings")

    def __str__(self):
        return f"Supply Chain Security ({'on' if self.enabled else 'off'})"

    @classmethod
    def load(cls):
        """The singleton, unsaved when it was never configured (GET handlers must not write)."""
        return cls.objects.order_by("id").first() or cls(enabled=False, ecosystems=all_ecosystems())


class MaliciousPackage(models.Model):

    """One affected package of one OSSF malicious-package (OSV ``MAL-``) record."""

    osv_id = models.CharField(max_length=OSV_ID_LENGTH)
    ecosystem = models.CharField(max_length=32)
    purl_type = models.CharField(max_length=32)
    package_name = models.CharField(max_length=NAME_LENGTH)
    normalized_name = models.CharField(max_length=NAME_LENGTH)
    affected_versions = models.JSONField(default=list, blank=True)
    affected_ranges = models.JSONField(default=list, blank=True)
    all_versions = models.BooleanField(default=False)
    summary = models.CharField(max_length=SUMMARY_LENGTH, blank=True, default="")
    details = models.TextField(blank=True, default="")
    aliases = models.JSONField(default=list, blank=True)
    published = models.DateTimeField(null=True, blank=True)
    modified = models.DateTimeField(null=True, blank=True)
    # sha256 of the stored fields (feed.content_hash): the sync compares it instead of reading every row's content.
    content_hash = models.CharField(max_length=64, blank=True, default="")

    class Meta:
        constraints = [models.UniqueConstraint(fields=["ecosystem", "osv_id", "normalized_name"],
                                               name="pro_sc_malicious_unique")]
        indexes = [models.Index(fields=["ecosystem", "normalized_name"], name="pro_sc_malicious_name")]

    def __str__(self):
        return f"{self.osv_id} {self.ecosystem}/{self.package_name}"

    @property
    def source_url(self):
        return OSV_RECORD_URL + self.osv_id


class MalwareFeedState(models.Model):

    """When one ecosystem of the feed last synced, what the server said about it, and the last error."""

    ecosystem = models.CharField(max_length=32, unique=True)
    etag = models.CharField(max_length=255, blank=True, default="")
    last_modified = models.CharField(max_length=64, blank=True, default="")
    last_attempt_at = models.DateTimeField(null=True, blank=True)
    last_synced_at = models.DateTimeField(null=True, blank=True)
    record_count = models.PositiveIntegerField(default=0)
    bytes = models.BigIntegerField(default=0)
    skipped = models.PositiveIntegerField(default=0)
    last_error = models.TextField(blank=True, default="")

    def __str__(self):
        return f"{self.ecosystem} feed"


class LicensePolicy(models.Model):

    """Licences by SPDX id: denied, needing review and (optionally) allowed. No asset: the instance default."""

    name = models.CharField(_("Name"), max_length=128)
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.CASCADE, related_name="+",
                                verbose_name=_("Asset"))
    enabled = models.BooleanField(_("Enabled"), default=True)
    denied_licenses = ArrayField(models.CharField(max_length=LICENSE_ENTRY_LENGTH), default=list, blank=True,
                                 verbose_name=_("Denied Licenses"))
    review_licenses = ArrayField(models.CharField(max_length=LICENSE_ENTRY_LENGTH), default=list, blank=True,
                                 verbose_name=_("Review Licenses"))
    allowed_licenses = ArrayField(models.CharField(max_length=LICENSE_ENTRY_LENGTH), default=list, blank=True,
                                  verbose_name=_("Allowed Licenses"))
    flag_unknown = models.BooleanField(_("Flag Unknown Licenses"), default=True)
    denied_severity = models.CharField(_("Denied Severity"), max_length=16, choices=SEVERITY_CHOICES, default="High")
    review_severity = models.CharField(_("Review Severity"), max_length=16, choices=SEVERITY_CHOICES, default="Low")
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        # One policy per asset, and one default (no asset, read as 0).
        constraints = [models.UniqueConstraint(Coalesce("product", Value(0)), name="pro_sc_license_policy_scope")]

    def __str__(self):
        return self.name
