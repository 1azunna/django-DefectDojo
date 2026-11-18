"""
Scan Cadence side tables. Nothing here changes an OSS table: policies point at OSS Product_Type, Regulation, Product
and Test_Type rows, and statuses are what the evaluator last computed for each in-scope asset of a policy.
"""
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from dojo.pro.compliance.constants import (
    DEFAULT_GRACE_DAYS,
    DEFAULT_INTERVAL_DAYS,
    MAX_DAYS,
    NAME_LENGTH,
    SCOPE_SELECTOR,
    SELECTORS,
    CadenceStatus,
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
