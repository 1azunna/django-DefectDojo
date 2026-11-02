"""Command Center data: the daily posture ledger."""
from django.db import models

from dojo.pro.command_center.formula import FORMULA_VERSION


class PostureLedgerDay(models.Model):

    """
    One asset's posture inputs on one day.

    ``inputs`` holds additive counts (see ``formula.merge_inputs``), so the posture of any authorized scope on
    any day is computed by summing that scope's rows: deltas, sparklines and the as-of replay need no
    per-user rows. ``reconstructed`` rows were rebuilt afterwards from finding dates by the
    ``backfill_posture_ledger`` command; live rows are written by the daily snapshot task.
    """

    date = models.DateField()
    product = models.ForeignKey("dojo.Product", on_delete=models.CASCADE, related_name="+")
    inputs = models.JSONField(default=dict)
    score = models.PositiveSmallIntegerField(help_text="This asset's own posture score on the day.")
    formula_version = models.PositiveSmallIntegerField(default=FORMULA_VERSION)
    reconstructed = models.BooleanField(default=False)
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["date", "product"], name="pro_cc_ledger_date_product"),
        ]
        indexes = [
            models.Index(fields=["product", "date"], name="pro_cc_ledger_product_date"),
            models.Index(fields=["date"], name="pro_cc_ledger_date"),
        ]
        ordering = ("-date", "product_id")

    def __str__(self):
        return f"{self.date} {self.product_id}: {self.score}"
