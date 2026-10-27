"""Filter helpers the OSS finding filters use for Risk and Priority (no model imports at module load)."""
from django.db.models import F
from django_filters import MultipleChoiceFilter, OrderingFilter

from dojo.pro.prioritization.constants import RiskBand

# Ordering fields whose missing values (unscored findings) must sort last in both directions.
NULLS_LAST_FIELDS = frozenset({"pro_priority__priority"})


class ProOrderingFilter(OrderingFilter):

    """OrderingFilter that keeps unscored findings at the end when sorting by priority."""

    def get_ordering_value(self, param):
        value = super().get_ordering_value(param)
        name = value.lstrip("-")
        if name in NULLS_LAST_FIELDS:
            return F(name).desc(nulls_last=True) if value.startswith("-") else F(name).asc(nulls_last=True)
        return value


def risk_band_filter():
    """The Risk filter (Pro's ``risk=<band>``); unscored findings never match a band."""
    return MultipleChoiceFilter(field_name="pro_priority__risk", choices=RiskBand.choices, label="Risk", distinct=False)
