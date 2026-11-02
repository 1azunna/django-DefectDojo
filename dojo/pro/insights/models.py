"""
Insights models.

Insights are read-only computations over authorized findings, so the app stores only one thing:
``InsightsSettings``, the singleton holding the estimates Program Insights multiplies its real noise
counts by (analyst minutes and cost saved per suppressed finding). Pro hard-codes these; here an
administrator can change them, and every chart that uses them is labelled "Estimated".
"""
from decimal import Decimal

from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils.translation import gettext_lazy as _

DEFAULT_MINUTES_SAVED = 5
DEFAULT_COST_SAVED = Decimal("50.00")
DEFAULT_CURRENCY_SYMBOL = "$"


class InsightsSettings(models.Model):

    """Singleton (pk=1). Reading never writes: ``load()`` returns unsaved defaults when the row is missing."""

    minutes_saved_per_finding = models.PositiveIntegerField(
        default=DEFAULT_MINUTES_SAVED,
        validators=[MinValueValidator(0), MaxValueValidator(1440)],
        verbose_name=_("Analyst Minutes Saved per Suppressed Finding"),
        help_text=_("Estimated analyst time saved each time a duplicate, false positive or reimport-closed finding "
                    "does not need manual triage. Drives the Hours Saved series on Program Insights."),
    )
    cost_saved_per_finding = models.DecimalField(
        max_digits=10, decimal_places=2, default=DEFAULT_COST_SAVED,
        validators=[MinValueValidator(Decimal("0.00"))],
        verbose_name=_("Cost Saved per Suppressed Finding"),
        help_text=_("Estimated cost of triaging one finding by hand. Drives the Cumulative Cost Savings chart on "
                    "Program Insights."),
    )
    currency_symbol = models.CharField(
        max_length=8, default=DEFAULT_CURRENCY_SYMBOL, verbose_name=_("Currency Symbol"),
        help_text=_("Shown in front of cost estimates, e.g. $, € or R."),
    )
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+", editable=False)

    class Meta:
        verbose_name = _("Insights Settings")
        verbose_name_plural = _("Insights Settings")

    def __str__(self):
        return str(_("Insights Settings"))

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    @classmethod
    def load(cls):
        return cls.objects.filter(pk=1).first() or cls(pk=1)

    @property
    def hours_per_finding(self) -> float:
        return self.minutes_saved_per_finding / 60.0
