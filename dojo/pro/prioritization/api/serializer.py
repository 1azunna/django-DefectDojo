"""DRF serializer mixin for Pro finding risk fields."""
from django.core.exceptions import ObjectDoesNotExist
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from dojo.pro.prioritization.constants import RiskBand


def _get_priority_obj(obj):
    try:
        return getattr(obj, "pro_priority", None)
    except ObjectDoesNotExist:
        return None


class FindingRiskFieldsMixin(serializers.Serializer):

    """Read-only finding risk fields for FindingSerializer (Pro)."""

    priority = serializers.SerializerMethodField()
    risk = serializers.SerializerMethodField()
    risk_score = serializers.SerializerMethodField()
    risk_bands = serializers.SerializerMethodField()
    overridden_priority_risk_calculation = serializers.SerializerMethodField()

    @extend_schema_field(serializers.FloatField(allow_null=True))
    def get_priority(self, obj):
        p = _get_priority_obj(obj)
        return float(p.priority) if p is not None and p.priority is not None else None

    @extend_schema_field(serializers.ChoiceField(choices=RiskBand.choices, allow_null=True))
    def get_risk(self, obj):
        p = _get_priority_obj(obj)
        return str(p.risk) if p is not None and p.risk else None

    @extend_schema_field(serializers.IntegerField(allow_null=True))
    def get_risk_score(self, obj):
        p = _get_priority_obj(obj)
        return int(p.risk_score) if p is not None and p.risk_score is not None else None

    @extend_schema_field(serializers.ListField(child=serializers.IntegerField(), allow_null=True))
    def get_risk_bands(self, obj):
        p = _get_priority_obj(obj)
        if p is None or not isinstance(p.factors, dict):
            return None
        return p.factors.get("bands")

    @extend_schema_field(serializers.BooleanField())
    def get_overridden_priority_risk_calculation(self, obj):
        p = _get_priority_obj(obj)
        return bool(p.overridden) if p is not None else False
