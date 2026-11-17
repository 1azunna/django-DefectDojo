"""
Attack Surface side tables: Pro's Dependency records (hand-entered dependencies, and the supplier and support metadata
of any dependency), one set per Organization.

The Dependencies list is first derived from findings (each finding's component name and version, as
``pkg:generic/<name>@<version>``; nothing is stored for it). A ``Dependency`` row is written only when someone
enters a dependency by hand or sets its supplier and support metadata, and it belongs to one Organization
(Product_Type): its identity is (organization, pURL parts), and its ties point only at that Organization's assets and
findings. A derived row joins the record of its finding's own Organization, never another one. OSS tables gain no
column: ties to assets and findings live here.

Pro keeps one global record per pURL; scoping records per Organization is a deliberate deviation, so that one
Organization's records, ties or findings never show in, change or hide another Organization's view.

Visibility: a record is seen, read and changed by the users of its Organization, under the OSS permissions on that
Organization's assets (``queries`` documents the rule); superusers see every record.
"""
import hashlib

from django.contrib.postgres.fields import ArrayField
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.attack_surface.constants import SUPPORT_LEVELS
from dojo.pro.attack_surface.purl import GENERIC, purl

NAME_LENGTH = 500  # Finding.component_name
VERSION_LENGTH = 255  # holds Finding.component_version (100)
PART_LENGTH = 255  # package type, namespace, qualifiers, subpath
TAG_LENGTH = 100
IDENTITY_FIELDS = ("purl_type", "namespace", "name", "version", "qualifiers", "subpath")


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
