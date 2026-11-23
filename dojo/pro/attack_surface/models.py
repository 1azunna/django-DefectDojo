"""
Attack Surface side tables: Pro's Dependency records (hand-entered dependencies, and the supplier and support metadata
of any dependency), Container Image records (the images Trivy, Grype and Anchore scans were run on) and Certificate
records (TLS certificates by SHA-256 fingerprint; nothing writes them yet), one set per Organization. AI
Governance Policies and the verdicts they give the AI Inventory's packages live here too (the end of this module).

The Dependencies list is first derived from findings (each finding's component name and version, as
``pkg:generic/<name>@<version>``; nothing is stored for it). A ``Dependency`` row is written only when someone
enters a dependency by hand or sets its supplier and support metadata, or an SBOM import carries that metadata
(``sbom``; a hand-set field always wins over an SBOM's), and it belongs to one Organization
(Product_Type): its identity is (organization, pURL parts), and its ties point only at that Organization's assets and
findings. A derived row joins the record of its finding's own Organization, never another one. OSS tables gain no
column: ties to assets and findings live here.

Pro keeps one global record per pURL; scoping records per Organization is a deliberate deviation, so that one
Organization's records, ties or findings never show in, change or hide another Organization's view.

Visibility: a record is seen, read and changed by the users of its Organization, under the OSS permissions on that
Organization's assets (``queries`` documents the rule); superusers see every record.
"""
import hashlib

import pghistory
from django.contrib.postgres.fields import ArrayField
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.attack_surface import ai, oci
from dojo.pro.attack_surface.constants import (
    GOVERNANCE_MATCH_MAX_LENGTH,
    GOVERNANCE_MATCH_TYPES,
    GOVERNANCE_SCOPES,
    SEVERITIES,
    SUPPORT_LEVELS,
)
from dojo.pro.attack_surface.purl import GENERIC, purl

NAME_LENGTH = 500  # Finding.component_name
VERSION_LENGTH = 255  # holds Finding.component_version (100)
PART_LENGTH = 255  # package type, namespace, qualifiers, subpath
TAG_LENGTH = 100
IDENTITY_FIELDS = ("purl_type", "namespace", "name", "version", "qualifiers", "subpath")
# The fields an SBOM import may fill (P7 7.7, ``sbom``); every one but the author can also be set by hand.
SBOM_FIELDS = ("supplier_name", "supplier_url", "author", "support_level", "end_of_support_date")


def metadata_sources(values):
    """
    {field: "sbom" or "manual"} for the SBOM_FIELDS that hold a value in ``values`` (a Dependency, or a row dict with
    its columns): "sbom" when the value came from an SBOM import (``sbom_fields``), else "manual".
    """
    get = values.get if isinstance(values, dict) else lambda name: getattr(values, name, None)
    held = set(get("sbom_fields") or ())
    return {name: "sbom" if name in held else "manual" for name in SBOM_FIELDS if get(name) not in {None, ""}}


def identity_hash(purl_type, namespace, name, version, qualifiers, subpath):
    """sha256 over the six pURL parts (a unique index cannot hold the parts themselves at any length)."""
    parts = f"{purl_type}\x1f{namespace}\x1f{name}\x1f{version}\x1f{qualifiers}\x1f{subpath}"
    return hashlib.sha256(parts.encode("utf-8")).hexdigest()


class Dependency(models.Model):

    """One package identity in one Organization (Pro's Dependency location) with its supplier and support metadata."""

    organization = models.ForeignKey("dojo.Product_Type", on_delete=models.CASCADE, related_name="+")
    purl_type = models.CharField(_("Package Type"), max_length=PART_LENGTH, default=GENERIC)
    namespace = models.CharField(_("Namespace"), max_length=PART_LENGTH, blank=True, default="")
    name = models.CharField(_("Name"), max_length=NAME_LENGTH)
    version = models.CharField(_("Version"), max_length=VERSION_LENGTH, blank=True, default="")
    qualifiers = models.CharField(_("Qualifiers"), max_length=PART_LENGTH, blank=True, default="")
    subpath = models.CharField(_("Subpath"), max_length=PART_LENGTH, blank=True, default="")
    identity_hash = models.CharField(max_length=64, editable=False)
    tags = ArrayField(models.CharField(max_length=TAG_LENGTH), default=list, blank=True)
    supplier_name = models.CharField(_("Supplier"), max_length=255, blank=True, default="")
    supplier_url = models.URLField(_("Supplier URL"), max_length=1024, blank=True, default="")
    # Empty until someone sets it: the list shows it as unavailable, never as "unknown".
    support_level = models.CharField(_("Support Level"), max_length=32, choices=SUPPORT_LEVELS, blank=True, default="")
    end_of_support_date = models.DateField(_("End of Support"), null=True, blank=True)
    support_updated_at = models.DateTimeField(null=True, blank=True)
    support_updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                           related_name="+")
    author = models.CharField(_("Author"), max_length=255, blank=True, default="")
    # Precedence per field, manual > SBOM > none: the SBOM_FIELDS whose value came from an SBOM import. An import writes
    # a field only when it is empty or listed here; setting a field by hand takes it out.
    sbom_fields = ArrayField(models.CharField(max_length=32), default=list, blank=True)
    sbom_recorded_at = models.DateTimeField(null=True, blank=True)
    sbom_test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Dependency")
        verbose_name_plural = _("Dependencies")
        constraints = [models.UniqueConstraint(fields=["organization", "identity_hash"],
                                               name="pro_as_dependency_org_identity")]
        indexes = [models.Index(fields=["organization", "name", "version"], name="pro_as_dependency_org_name_ver")]

    def __str__(self):
        return self.purl

    def save(self, *args, **kwargs):
        self.identity_hash = identity_hash(*self.identity)
        if kwargs.get("update_fields") is not None:
            kwargs["update_fields"] = {*kwargs["update_fields"], "identity_hash"}
        super().save(*args, **kwargs)

    @property
    def identity(self):
        return tuple(getattr(self, name) for name in IDENTITY_FIELDS)

    @property
    def purl(self):
        return purl(*self.identity)


class DependencyAsset(models.Model):

    """A dependency used by an asset of the dependency's Organization (Pro's location-to-asset reference)."""

    dependency = models.ForeignKey(Dependency, on_delete=models.CASCADE, related_name="asset_ties")
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["dependency", "product"], name="pro_as_dependency_asset_unique")]


class DependencyFinding(models.Model):

    """A finding of the dependency's Organization tied to it (Pro's location-to-finding reference)."""

    dependency = models.ForeignKey(Dependency, on_delete=models.CASCADE, related_name="finding_ties")
    finding = models.ForeignKey("dojo.Finding", on_delete=models.CASCADE, related_name="+")
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["dependency", "finding"],
                                               name="pro_as_dependency_finding_unique")]


# --------------------------------------------------------------------------------------------------
# Container images (Pro's Container Image Locations)
# --------------------------------------------------------------------------------------------------
# An image belongs to the Organization of the asset whose scan reported it first: its identity is (organization,
# canonical value), its Runs In ties point only at that Organization's assets, and its Built From asset is one of them,
# so the hierarchy links it feeds (derived_from, deploys_to) never cross Organizations. Pro keeps one global record per
# image; the per-Organization scope is the same deliberate deviation as Dependency's.


# The hand-made Built From decision is audited (as the hierarchy's links are); scan updates (tag, labels) are not.
@pghistory.track(pghistory.InsertEvent(),
                 pghistory.UpdateEvent(condition=pghistory.AnyChange("built_from", "built_from_revision")),
                 pghistory.DeleteEvent())
class ContainerImage(models.Model):

    """One container image in one Organization: Pro's Image location, with its Built From repository asset."""

    organization = models.ForeignKey("dojo.Product_Type", on_delete=models.CASCADE, related_name="+")
    registry = models.CharField(_("Registry"), max_length=oci.REGISTRY_LENGTH)
    repository = models.CharField(_("Repository"), max_length=oci.REPOSITORY_LENGTH)
    tag = models.CharField(_("Tag"), max_length=oci.TAG_LENGTH, blank=True, default="")
    digest = models.CharField(_("Digest"), max_length=oci.DIGEST_LENGTH, blank=True, default="")
    digest_known = models.BooleanField(default=False)
    oci_source = models.CharField(_("Source Label"), max_length=oci.SOURCE_LENGTH, blank=True, default="")
    oci_revision = models.CharField(_("Revision Label"), max_length=oci.REVISION_LENGTH, blank=True, default="")
    identity_hash = models.CharField(max_length=64, editable=False)
    # Built From: the asset whose repository built the image, linked by hand (Link Repository); empty until then.
    built_from = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    built_from_revision = models.CharField(_("Revision"), max_length=oci.REVISION_LENGTH, blank=True, default="")
    built_from_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                      related_name="+")
    built_from_at = models.DateTimeField(null=True, blank=True)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Container Image")
        verbose_name_plural = _("Container Images")
        constraints = [models.UniqueConstraint(fields=["organization", "identity_hash"],
                                               name="pro_as_image_org_identity")]
        indexes = [models.Index(fields=["organization", "registry", "repository"], name="pro_as_image_org_repo")]

    def __str__(self):
        return self.value

    def save(self, *args, **kwargs):
        self.identity_hash = oci.identity_hash(self.value)
        if kwargs.get("update_fields") is not None:
            kwargs["update_fields"] = {*kwargs["update_fields"], "identity_hash"}
        super().save(*args, **kwargs)

    @property
    def parts(self):
        return (self.registry, self.repository, self.tag, self.digest, self.digest_known)

    @property
    def value(self):
        return oci.value(*self.parts)

    @property
    def purl(self):
        return oci.purl(*self.parts)

    @property
    def short_digest(self):
        return oci.short_digest(self.digest)


class ContainerImageAsset(models.Model):

    """Runs In: an asset of the image's Organization whose scan reported the image (Pro's used_by_assets)."""

    image = models.ForeignKey(ContainerImage, on_delete=models.CASCADE, related_name="runs_in_ties")
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["image", "product"], name="pro_as_image_asset_unique")]


class ContainerImageFinding(models.Model):

    """A finding of the image's Organization that a scan reported in the image (Findings in This Image)."""

    image = models.ForeignKey(ContainerImage, on_delete=models.CASCADE, related_name="finding_ties")
    finding = models.ForeignKey("dojo.Finding", on_delete=models.CASCADE, related_name="+")
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["image", "finding"], name="pro_as_image_finding_unique")]


# --------------------------------------------------------------------------------------------------
# Certificates (Pro's Certificate Locations, one per SHA-256 fingerprint)
# --------------------------------------------------------------------------------------------------
# Nothing in this edition writes these tables yet: OSS scanners report a certificate only as finding text, and this
# edition has no discovery collector. A writer (an import hook reading a TLS scanner's report, or a discovery
# connector) records a certificate in the Organization of the asset it was seen on, ties it to that asset (Seen On) and
# to the findings the scan raised about it, exactly as the container image hook does; the All Certificates page shows
# what they write. Scoping and visibility are ContainerImage's: one record per (Organization, fingerprint), seen by
# the users who may view one of its Seen On assets.

FINGERPRINT_LENGTH = 64  # SHA-256, lower-case hex
DN_LENGTH = 1024


class Certificate(models.Model):

    """One TLS certificate in one Organization, identified by its SHA-256 fingerprint."""

    organization = models.ForeignKey("dojo.Product_Type", on_delete=models.CASCADE, related_name="+")
    sha256_fingerprint = models.CharField(_("SHA-256 Fingerprint"), max_length=FINGERPRINT_LENGTH)
    subject = models.CharField(_("Subject"), max_length=DN_LENGTH, blank=True, default="")
    common_name = models.CharField(_("Common Name"), max_length=255, blank=True, default="")
    subject_alt_names = ArrayField(models.CharField(max_length=255), default=list, blank=True,
                                   verbose_name=_("Subject Alternative Names"))
    issuer = models.CharField(_("Issuer"), max_length=DN_LENGTH, blank=True, default="")
    serial_number = models.CharField(_("Serial Number"), max_length=128, blank=True, default="")
    not_before = models.DateTimeField(_("Valid From"), null=True, blank=True)
    not_after = models.DateTimeField(_("Expires"), null=True, blank=True)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Certificate")
        verbose_name_plural = _("Certificates")
        constraints = [models.UniqueConstraint(fields=["organization", "sha256_fingerprint"],
                                               name="pro_as_certificate_org_fingerprint")]

    def __str__(self):
        return self.common_name or self.sha256_fingerprint


class CertificateAsset(models.Model):

    """Seen On: an asset of the certificate's Organization that served it (at ``host``:``port`` when known)."""

    certificate = models.ForeignKey(Certificate, on_delete=models.CASCADE, related_name="seen_on_ties")
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    host = models.CharField(_("Host"), max_length=256, blank=True, default="")
    port = models.PositiveIntegerField(_("Port"), null=True, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["certificate", "product"],
                                               name="pro_as_certificate_asset_unique")]


class CertificateFinding(models.Model):

    """A finding of the certificate's Organization that a scan raised about it (an expired or weak certificate)."""

    certificate = models.ForeignKey(Certificate, on_delete=models.CASCADE, related_name="finding_ties")
    finding = models.ForeignKey("dojo.Finding", on_delete=models.CASCADE, related_name="+")
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["certificate", "finding"],
                                               name="pro_as_certificate_finding_unique")]


# --------------------------------------------------------------------------------------------------
# AI Governance Policies (P7 7.4; spec: ai-sensei.md "AI Governance Policies")
# --------------------------------------------------------------------------------------------------

class AIGovernanceSettings(models.Model):

    """Singleton: whether AI packages no policy has decided raise Info findings (Pro's switch, off by default)."""

    needs_review_findings = models.BooleanField(_("Raise Info Findings for AI Components Needing Review"),
                                                default=False)
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("AI governance settings")
        verbose_name_plural = _("AI governance settings")

    def __str__(self):
        return f"AI governance (needs review findings {'on' if self.needs_review_findings else 'off'})"

    @classmethod
    def load(cls):
        """The singleton, unsaved when it was never configured (GET handlers must not write)."""
        return cls.objects.order_by("id").first() or cls(needs_review_findings=False)


class AIGovernancePolicy(models.Model):

    """One decision over AI Inventory packages: which ones (scope and match), and authorized, unauthorized or review."""

    name = models.CharField(_("Name"), max_length=200)
    scope = models.CharField(_("Scope"), max_length=20, choices=GOVERNANCE_SCOPES, default="global")
    organization = models.ForeignKey("dojo.Product_Type", null=True, blank=True, on_delete=models.CASCADE,
                                     related_name="+")
    asset = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    match_type = models.CharField(_("Match Type"), max_length=20, choices=GOVERNANCE_MATCH_TYPES,
                                  default="purl_glob")
    match_value = models.CharField(_("Match Value"), max_length=GOVERNANCE_MATCH_MAX_LENGTH)
    decision = models.CharField(_("Decision"), max_length=20, choices=ai.AUTHORIZATIONS, default=ai.UNAUTHORIZED)
    severity = models.CharField(_("Finding Severity"), max_length=10, blank=True, default="",
                                choices=[(severity, severity) for severity in SEVERITIES])
    justification = models.TextField(_("Justification"), blank=True, default="", max_length=2000)
    enabled = models.BooleanField(_("Enabled"), default=True)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name", "id")
        verbose_name = _("AI governance policy")
        verbose_name_plural = _("AI governance policies")

    def __str__(self):
        return self.name


class AIComponentVerdict(models.Model):

    """The decision the policies made about one AI package of one asset, at the last evaluation."""

    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    name = models.CharField(max_length=NAME_LENGTH)  # the normalized catalog name (ai.normalize)
    decision = models.CharField(max_length=20, choices=ai.AUTHORIZATIONS)
    policy = models.ForeignKey(AIGovernancePolicy, null=True, blank=True, on_delete=models.SET_NULL,
                               related_name="verdicts")
    policy_name = models.CharField(max_length=200, blank=True, default="")
    severity = models.CharField(max_length=10, blank=True, default="")
    versions = models.CharField(max_length=2000, blank=True, default="")  # the versions the decision covers
    evaluated_at = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["product", "name"], name="pro_as_ai_verdict_unique")]

    def __str__(self):
        return f"{self.name}: {self.decision}"
