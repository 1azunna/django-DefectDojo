"""The Mitigation Policy filter the OSS finding filters use (no model imports at module load)."""
from django_filters import ModelMultipleChoiceFilter

from dojo.filters import NumberInFilter


def _policies(request=None):
    from dojo.pro.workflow.models import MitigationPolicy  # noqa: PLC0415 -- lazy: OSS filters load before apps are ready

    return MitigationPolicy.objects.order_by("title")


def mitigation_policy_filter():
    """UI filter: findings whose policy is one of the chosen ones (Pro's multi-select filter)."""
    return ModelMultipleChoiceFilter(field_name="pro_mitigation_policy__policy", queryset=_policies,
                                     label="Mitigation Policy", distinct=False)


def mitigation_policy_api_filter():
    """API filter (Pro's ``mitigation_policy=1,2``): findings whose policy id is one of these."""
    return NumberInFilter(field_name="pro_mitigation_policy__policy", lookup_expr="in", label="Mitigation Policy",
                          distinct=False)
