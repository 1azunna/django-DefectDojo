"""Filter helpers the OSS finding filters use for Risk and Priority (no model imports at module load)."""
from django.db.models import F, Min, Q
from django_filters import MultipleChoiceFilter, NumberFilter, OrderingFilter

from dojo.filters import MultivaluedOrderingFilter
from dojo.pro.prioritization.constants import Reachability, RiskBand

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


class ProMultivaluedOrderingFilter(MultivaluedOrderingFilter):

    """MultivaluedOrderingFilter that keeps unscored findings at the end when sorting by priority."""

    def filter(self, qs, value):
        if not value:
            return qs

        ordering = []
        for param in value:
            val = self.get_ordering_value(param)
            if hasattr(val, "resolve_expression"):
                ordering.append(val)
                continue
            ordering_param = str(val).strip()
            raw_field = ordering_param.lstrip("-")
            descending = ordering_param.startswith("-")

            if raw_field in NULLS_LAST_FIELDS:
                ordering.append(F(raw_field).desc(nulls_last=True) if descending else F(raw_field).asc(nulls_last=True))
                continue

            order_field = raw_field
            if raw_field in self.multivalued_fields:
                order_field = f"_ord_{raw_field.replace('__', '_')}"
                if order_field not in qs.query.annotations:
                    qs = qs.annotate(**{order_field: Min(raw_field)})

            ordering.append(f"-{order_field}" if descending else order_field)

        return qs.order_by(*ordering)

    def get_ordering_value(self, param):
        value = super().get_ordering_value(param)
        name = value.lstrip("-")
        if name in NULLS_LAST_FIELDS:
            return F(name).desc(nulls_last=True) if value.startswith("-") else F(name).asc(nulls_last=True)
        return value


def risk_band_filter():
    """The Risk filter (Pro's ``risk=<band>``); unscored findings never match a band."""
    return MultipleChoiceFilter(field_name="pro_priority__risk", choices=RiskBand.choices, label="Risk", distinct=False)


def priority_filter():
    """The Priority filter (Pro's ``priority=<value>``)."""
    return NumberFilter(field_name="pro_priority__priority", label="Priority")


def _filter_reachability(queryset, name, value):
    if not value:
        return queryset
    selected = Q(pro_risk_inputs__reachability__in=value)
    if Reachability.UNKNOWN in value:
        selected |= Q(pro_risk_inputs__isnull=True)
    return queryset.filter(selected)


def reachability_filter():
    """The Reachability filter (multiselect). Unknown also matches findings with no resolved row."""
    return MultipleChoiceFilter(field_name="pro_risk_inputs__reachability", choices=Reachability.choices,
                                label="Reachability", method=_filter_reachability, distinct=False)
