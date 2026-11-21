"""
Compliance side tables. Nothing here changes an OSS table: Scan Cadence policies point at OSS Product_Type,
Regulation, Product and Test_Type rows, and statuses are what the evaluator last computed for each in-scope asset of a
policy. A Regulatory Profile is a one-to-one side row of an asset; ComplianceSettings holds the superuser switch that
turns profiles on.
"""
import pghistory
from django.core.validators import EmailValidator, MaxValueValidator, MinValueValidator, URLValidator
from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from dojo.pro.compliance.constants import (
    CVD_POLICY_URL_LENGTH,
    DEFAULT_GRACE_DAYS,
    DEFAULT_INTERVAL_DAYS,
    MAX_DAYS,
    NAME_LENGTH,
    SCOPE_SELECTOR,
    SECURITY_CONTACT_LENGTH,
    SELECTORS,
    URL_SCHEMES,
    CadenceStatus,
    CraProductClass,
    Scope,
)
from dojo.product.models import Product

_EMPTY = {"product_type": Q(product_type__isnull=True), "regulation": Q(regulation__isnull=True),
          "business_criticality": Q(business_criticality=""), "product": Q(product__isnull=True)}


def _scope_condition():
    """Each scope requires its own selector and forbids the others (Pro: exactly one selector is populated)."""
    condition = Q()
    for scope, selector in SCOPE_SELECTOR.items():
        part = Q(scope_type=scope)
        for name in SELECTORS:
            part &= ~_EMPTY[name] if name == selector else _EMPTY[name]
        condition |= part
    return condition


class ScanCadencePolicy(models.Model):
    name = models.CharField(_("Policy Name"), max_length=NAME_LENGTH)
    enabled = models.BooleanField(_("Enable Policy"), default=True)
    scope_type = models.CharField(_("Scope"), max_length=20, choices=Scope.choices, default=Scope.ALL)
    # A policy's scope target going away takes the policy with it: it would cover nothing.
    product_type = models.ForeignKey("dojo.Product_Type", null=True, blank=True, on_delete=models.CASCADE,
                                     related_name="+")
    regulation = models.ForeignKey("dojo.Regulation", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    business_criticality = models.CharField(max_length=9, choices=Product.BUSINESS_CRITICALITY_CHOICES, blank=True,
                                            default="")
    product = models.ForeignKey("dojo.Product", null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    critical_functions_only = models.BooleanField(_("Only Critical or Important Functions"), default=False)
    required_test_types = models.ManyToManyField("dojo.Test_Type", blank=True, related_name="+",
                                                 verbose_name=_("Qualifying Test Types"))
    interval_days = models.PositiveIntegerField(_("Interval (Days)"), default=DEFAULT_INTERVAL_DAYS,
                                                validators=[MinValueValidator(1), MaxValueValidator(MAX_DAYS)])
    grace_days = models.PositiveIntegerField(_("Grace (Days)"), default=DEFAULT_GRACE_DAYS,
                                             validators=[MaxValueValidator(MAX_DAYS)])
    notify = models.BooleanField(_("Alert When an Asset Becomes Overdue"), default=True)
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name", "id")
        constraints = [
            models.CheckConstraint(condition=_scope_condition(), name="pro_compliance_policy_one_selector"),
            models.CheckConstraint(condition=Q(interval_days__gte=1, interval_days__lte=MAX_DAYS, grace_days__lte=MAX_DAYS),
                                   name="pro_compliance_policy_day_bounds"),
        ]

    def __str__(self):
        return self.name


class ScanCadenceStatus(models.Model):

    """Pro's ProductCadenceStatus: one row per enabled policy and in-scope asset, written only by the evaluator."""

    policy = models.ForeignKey(ScanCadencePolicy, on_delete=models.CASCADE, related_name="statuses")
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    status = models.CharField(max_length=20, choices=CadenceStatus.choices)
    last_test_at = models.DateTimeField(null=True, blank=True)
    last_test_type = models.ForeignKey("dojo.Test_Type", null=True, blank=True, on_delete=models.SET_NULL,
                                       related_name="+")
    # When the evaluator first saw this asset overdue; cleared once it is not. alerted_at: when that episode alerted.
    overdue_since = models.DateTimeField(null=True, blank=True)
    alerted_at = models.DateTimeField(null=True, blank=True)
    computed_at = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=("policy", "product"), name="pro_compliance_status_unique")]
        indexes = [
            models.Index(fields=("product", "status"), name="pro_cad_status_prod_idx"),
            models.Index(fields=("policy", "status"), name="pro_cad_status_policy_idx"),
        ]

    def __str__(self):
        return f"{self.policy_id}/{self.product_id}: {self.status}"


def validate_security_contact(value):
    """An email address, or an http(s) URL of a page or form for reporting vulnerabilities."""
    if not value:
        return
    if "@" in value and "://" not in value:
        EmailValidator(message=_("Enter a valid email address or an http(s) URL."))(value)
        return
    URLValidator(schemes=URL_SCHEMES, message=_("Enter a valid email address or an http(s) URL."))(value)


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class ComplianceSettings(models.Model):

    """Compliance instance settings: a singleton (pk=1), changed by superusers only. With no row, the defaults apply."""

    regulatory_profiles_enabled = models.BooleanField(
        default=False, verbose_name=_("Enable Regulatory Profiles"),
        help_text=_("Show the Regulatory Profile card on each asset, let people with edit permission on the asset fill "
                    "it in, serve /api/v2/regulatory_profiles/, and let Scan Cadence policies limited to critical or "
                    "important functions read the profile instead of business criticality."))
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Compliance Settings")
        verbose_name_plural = _("Compliance Settings")

    def __str__(self):
        return "Compliance Settings"

    @classmethod
    def load(cls):
        """The saved row, or an unsaved instance with the defaults (GET handlers must not write)."""
        return cls.objects.filter(pk=1).first() or cls()


@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(condition=pghistory.AnyChange(exclude_auto=True)),
    pghistory.DeleteEvent(),
)
class RegulatoryProfile(models.Model):

    """
    Pro's per-asset Regulatory Profile: the facts regulation asks a manufacturer or financial entity to record about a
    product. Each field is the entity's own determination; DefectDojo records it and never decides it. The PCI DSS and
    FDA 524B fields of Pro's profile belong to later compliance-pack items and are not here.
    """

    product = models.OneToOneField("dojo.Product", on_delete=models.CASCADE, related_name="pro_regulatory_profile")
    supports_critical_or_important_function = models.BooleanField(
        _("Supports a Critical or Important Function"), default=False,
        help_text=_("The asset supports a function whose disruption would materially impair the business (DORA, "
                    "Regulation (EU) 2022/2554, Article 8(1)). Scan Cadence policies limited to critical or important "
                    "functions cover it."))
    cra_product_class = models.CharField(
        _("CRA Product Class"), max_length=20, choices=CraProductClass.choices, default=CraProductClass.NOT_APPLICABLE,
        help_text=_("The category of the product with digital elements under the Cyber Resilience Act (Regulation (EU) "
                    "2024/2847, Article 7, Annexes III and IV). Any class other than Not Applicable puts the asset in "
                    "CRA scope."))
    support_period_end = models.DateField(
        _("Support Period End"), null=True, blank=True,
        help_text=_("The last day of the support period during which vulnerabilities are handled (CRA Article 13(8))."))
    security_contact = models.CharField(
        _("Security Contact"), max_length=SECURITY_CONTACT_LENGTH, blank=True, default="",
        validators=[validate_security_contact],
        help_text=_("Where to report a vulnerability in the product: an email address or an http(s) URL (CRA Annex I, "
                    "Part II, point 6)."))
    cvd_policy_url = models.URLField(
        _("Disclosure Policy URL"), max_length=CVD_POLICY_URL_LENGTH, blank=True, default="",
        validators=[URLValidator(schemes=URL_SCHEMES)],
        help_text=_("The published coordinated vulnerability disclosure policy (CRA Annex I, Part II, point 5). "
                    "Recorded only; DefectDojo never fetches it."))
    sla_locked = models.BooleanField(
        _("SLA Locked"), default=False,
        help_text=_("Keep the asset's SLA configuration: Criticality to SLA mappings do not move it while regulatory "
                    "profiles are enabled."))
    notes = models.TextField(_("Notes"), blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("Regulatory Profile")
        verbose_name_plural = _("Regulatory Profiles")

    def __str__(self):
        return f"Regulatory profile of {self.product_id}"

    @property
    def in_cra_scope(self):
        return self.cra_product_class != CraProductClass.NOT_APPLICABLE
