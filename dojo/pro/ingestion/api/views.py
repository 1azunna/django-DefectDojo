"""
Ingestion Health REST API, Pro's contract (Pro demo v2 OpenAPI schema, 3.6.0): ``/api/v2/ingestion_health/sources/``
(list), ``.../sources/{id}/`` (retrieve) and ``.../sources/{id}/anomalies/`` (the source's anomalies, newest first, at
most ANOMALY_HISTORY_LIMIT). Read only, as Pro's ("no thresholds action"): acknowledging and thresholds stay on the page.

Mounted from ``ingestion/ui/urls.py`` through ``dojo.pro.api_routes`` (not the OSS v2 router, whose entries need full
CRUD). The page's rules (``queries``): the caller needs the connector view permission (else 403, Pro's "Connector
View"); connector rows are listed to it, scheduled-rule rows only with the rule view permission, and API import streams
only for assets it may view (archived assets hidden). Any other source, and its anomalies, is a 404. Deviation from
Pro: a list GET never queues a check (the hourly beat entry is the only trigger), so GETs write nothing.

Lists are paginated (limit/offset, at most 100 rows); ``can_edit`` is computed for the page in bulk
(``queries.editable_ids``).
"""
from django.utils.translation import gettext_lazy as _
from django_filters import CharFilter, ChoiceFilter, OrderingFilter
from django_filters.rest_framework import DjangoFilterBackend, FilterSet
from drf_spectacular.utils import extend_schema, extend_schema_field
from rest_framework import mixins, permissions, serializers, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.response import Response

from dojo.pro.api_routes import ProApiErrorsMixin, bounded_read
from dojo.pro.ingestion import queries
from dojo.pro.ingestion.constants import SEARCH_MAX_LENGTH, SourceKind, SourceStatus
from dojo.pro.ingestion.models import IngestionAnomaly, IngestionSource

TIMEOUT_DETAIL = _("The ingestion health read took too long and was stopped. Narrow it with a filter.")
TAG = "Ingestion Health"


class IngestionSourcePagination(LimitOffsetPagination):
    default_limit = 25
    max_limit = 100


class ThresholdsSerializer(serializers.Serializer):
    volume_drop_percent = serializers.IntegerField()
    stale_after_missed_runs = serializers.IntegerField()
    snooze_until = serializers.DateField(allow_null=True)
    alert_on_zero_results = serializers.BooleanField()


class IngestionSourceSerializer(serializers.ModelSerializer):

    """One row of the Ingestion Health grid (Pro's IngestionSource)."""

    name = serializers.CharField(source="display_name", read_only=True, allow_null=True)
    connector_id = serializers.IntegerField(read_only=True, allow_null=True)
    rule_id = serializers.IntegerField(read_only=True, allow_null=True)
    product_id = serializers.IntegerField(read_only=True, allow_null=True)
    thresholds = serializers.SerializerMethodField()
    can_edit = serializers.SerializerMethodField()

    class Meta:
        model = IngestionSource
        fields = ("id", "kind", "name", "connector_id", "rule_id", "product_id", "scan_type", "status", "last_run_at",
                  "last_run_status", "last_result_count", "baseline_median", "baseline_sample_size",
                  "expected_interval_seconds", "next_expected_at", "open_anomalies", "acknowledged_anomalies",
                  "thresholds", "can_edit")
        read_only_fields = fields

    @extend_schema_field(ThresholdsSerializer)
    def get_thresholds(self, source):
        return {"volume_drop_percent": source.volume_drop_percent,
                "stale_after_missed_runs": source.stale_after_missed_runs,
                "snooze_until": source.snooze_until.isoformat() if source.snooze_until else None,
                "alert_on_zero_results": source.alert_on_zero_results}

    def get_can_edit(self, source) -> bool:
        return source.id in self.context.get("editable", ())


class IngestionAnomalySerializer(serializers.ModelSerializer):

    """One anomaly of a source (Pro's IngestionAnomaly)."""

    acknowledged_by = serializers.CharField(source="acknowledged_by.username", read_only=True, allow_null=True,
                                            default=None)

    class Meta:
        model = IngestionAnomaly
        fields = ("id", "kind", "status", "detected_at", "observed_value", "baseline_value", "reason",
                  "acknowledged_at", "acknowledged_by", "resolved_at")
        read_only_fields = fields


class IngestionSourceFilter(FilterSet):
    kind = ChoiceFilter(choices=SourceKind.choices)
    status = ChoiceFilter(choices=SourceStatus.choices)
    search = CharFilter(field_name="display_name", lookup_expr="icontains", max_length=SEARCH_MAX_LENGTH,
                        label=_("Search Across: name"))
    o = OrderingFilter(fields=(("id", "id"), ("display_name", "name"), ("scan_type", "scan_type"), ("kind", "kind"),
                               ("status", "status"), ("last_run_at", "last_run_at"),
                               ("last_result_count", "last_result_count"), ("baseline_median", "baseline_median"),
                               ("next_expected_at", "next_expected_at"), ("open_anomalies", "open_anomalies")))

    class Meta:
        model = IngestionSource
        fields = ()


class CanOpenIngestionHealth(permissions.BasePermission):
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        if not queries.can_open(request.user):
            raise PermissionDenied
        return True


@extend_schema(tags=[TAG])
class IngestionSourceViewSet(ProApiErrorsMixin, mixins.ListModelMixin, mixins.RetrieveModelMixin,
                             viewsets.GenericViewSet):
    serializer_class = IngestionSourceSerializer
    queryset = IngestionSource.objects.none()
    permission_classes = (CanOpenIngestionHealth,)
    pagination_class = IngestionSourcePagination
    filter_backends = (DjangoFilterBackend,)
    filterset_class = IngestionSourceFilter

    def get_queryset(self):
        sources = queries.with_names(queries.visible_sources(self.request.user))
        return queries.order_sources(sources, None)[0]

    @extend_schema(description="Every source the reader may see. A list read never queues a check here.")
    @bounded_read(TIMEOUT_DETAIL)
    def list(self, request, *args, **kwargs):
        page = self.paginate_queryset(self.filter_queryset(self.get_queryset()))
        context = {**self.get_serializer_context(), "editable": queries.editable_ids(request.user, page)}
        return self.get_paginated_response(self.get_serializer_class()(page, many=True, context=context).data)

    @extend_schema(description="One source. Read only: thresholds and acknowledgement are on the page.")
    def retrieve(self, request, *args, **kwargs):
        source = self.get_object()
        context = {**self.get_serializer_context(), "editable": queries.editable_ids(request.user, [source])}
        return Response(self.get_serializer_class()(source, context=context).data)

    @extend_schema(description="The source's anomalies, newest first (at most ANOMALY_HISTORY_LIMIT).",
                   responses={200: IngestionAnomalySerializer(many=True)}, filters=False)
    @action(detail=True, methods=["get"], pagination_class=None, filter_backends=())
    def anomalies(self, request, pk=None):
        source = self.get_object()
        return Response(IngestionAnomalySerializer(queries.source_anomalies(source), many=True).data)
