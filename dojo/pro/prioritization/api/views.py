"""
Reachability API: ``GET`` and ``POST /api/v2/reachability/verdicts/``.

Mounted in ``ui/urls.py`` (not on the v2 router, whose endpoint tests require full CRUD for every route). The
login middleware leaves ``api/v2/`` to DRF, so the default API authentication applies.

GET lists verdicts on findings the caller may view (``?finding=<id>`` narrows to one finding). POST upserts one
source's verdict for one finding: the caller needs Finding_Edit on it (a finding outside their scope is 404), the
response carries the finding's resolved reachability, and a Celery task writes the resolution and rescores.
"""
import json

from django.db import transaction
from django.utils import timezone
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import serializers, status, viewsets
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.finding.queries import get_authorized_findings
from dojo.pro.archived import live
from dojo.pro.prioritization import reachability as reach
from dojo.pro.prioritization.constants import (
    MANUAL_SOURCE,
    REACHABILITY_DETAIL_MAX_BYTES,
    VERDICT_CHOICES,
    Reachability,
    VerdictSourceKind,
)
from dojo.pro.prioritization.models import ReachabilityVerdict


class ReachabilityVerdictSerializer(serializers.ModelSerializer):

    """A stored reachability verdict."""

    class Meta:
        model = ReachabilityVerdict
        fields = ("id", "finding", "source", "source_kind", "verdict", "confidence", "detail", "analyzed_commit",
                  "observed_at", "created", "updated")
        read_only_fields = fields


class ReachabilityVerdictInputSerializer(serializers.Serializer):

    """One source's verdict for one finding."""

    finding = serializers.IntegerField(min_value=1)
    source = serializers.CharField(max_length=100)
    verdict = serializers.ChoiceField(choices=VERDICT_CHOICES)
    confidence = serializers.FloatField(min_value=0.0, max_value=1.0, default=1.0)
    detail = serializers.JSONField(required=False, default=dict)
    analyzed_commit = serializers.CharField(max_length=64, required=False, allow_blank=True, default="")
    observed_at = serializers.DateTimeField(required=False)

    def validate_source(self, value):
        value = value.strip()
        if reach.is_manual_source(value):
            msg = f'"{MANUAL_SOURCE}" is reserved for verdicts set by a person.'
            raise serializers.ValidationError(msg)
        if reach.is_scanner_source(value):
            msg = "This name is the source of scanner verdicts from imports; use another name."
            raise serializers.ValidationError(msg)
        return value

    def validate_detail(self, value):
        if not isinstance(value, dict):
            msg = "Detail must be a JSON object."
            raise serializers.ValidationError(msg)
        if len(json.dumps(value, default=str)) > REACHABILITY_DETAIL_MAX_BYTES:
            msg = f"Detail must be at most {REACHABILITY_DETAIL_MAX_BYTES} bytes of JSON."
            raise serializers.ValidationError(msg)
        return value


class ResolvedReachabilitySerializer(serializers.Serializer):
    verdict = serializers.ChoiceField(choices=Reachability.choices)
    confidence = serializers.FloatField(allow_null=True)
    source = serializers.CharField(allow_blank=True)


class ReachabilityVerdictCreatedSerializer(ReachabilityVerdictSerializer):

    """The stored row plus the finding's resolved reachability."""

    resolved = ResolvedReachabilitySerializer(read_only=True)

    class Meta(ReachabilityVerdictSerializer.Meta):
        fields = (*ReachabilityVerdictSerializer.Meta.fields, "resolved")
        read_only_fields = fields


class ReachabilityVerdictViewSet(viewsets.GenericViewSet):
    serializer_class = ReachabilityVerdictSerializer
    permission_classes = (IsAuthenticated,)
    queryset = ReachabilityVerdict.objects.none()

    def get_queryset(self):
        findings = live(get_authorized_findings(Permissions.Finding_View, user=self.request.user))
        queryset = ReachabilityVerdict.objects.filter(finding__in=findings).order_by("finding_id", "source")
        finding = self.request.query_params.get("finding")
        if finding:
            try:
                queryset = queryset.filter(finding_id=int(finding))
            except ValueError:
                raise ValidationError({"finding": "A finding id is a number."}) from None
        return queryset

    @extend_schema(parameters=[OpenApiParameter("finding", int, description="Only this finding's verdicts")],
                   responses=ReachabilityVerdictSerializer(many=True))
    def list(self, request, *args, **kwargs):
        page = self.paginate_queryset(self.get_queryset())
        return self.get_paginated_response(ReachabilityVerdictSerializer(page, many=True).data)

    @extend_schema(request=ReachabilityVerdictInputSerializer,
                   responses={status.HTTP_201_CREATED: ReachabilityVerdictCreatedSerializer})
    def create(self, request, *args, **kwargs):
        from dojo.pro.prioritization.tasks import recalculate_reachability  # noqa: PLC0415 -- celery app import order

        payload = ReachabilityVerdictInputSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        data = payload.validated_data
        finding = live(get_authorized_findings(Permissions.Finding_View, user=request.user)).filter(id=data["finding"]).first()
        if finding is None:
            raise NotFound
        if not user_has_permission(request.user, finding, Permissions.Finding_Edit):
            raise PermissionDenied
        values = {"source_kind": VerdictSourceKind.API, "test": None, "verdict": data["verdict"],
                  "confidence": data["confidence"], "detail": reach.clean_detail(data["detail"]),
                  "analyzed_commit": data["analyzed_commit"], "observed_at": data.get("observed_at") or timezone.now()}
        row, _created = ReachabilityVerdict.objects.update_or_create(
            finding=finding, source=data["source"], defaults=values,
            create_defaults={**values, "created_by": request.user},
        )
        verdict, confidence, source = reach.resolve(reach.cluster_verdicts_query(finding))
        finding_id = finding.id
        transaction.on_commit(lambda: dojo_dispatch_task(recalculate_reachability, [finding_id]))
        row.resolved = {"verdict": verdict, "confidence": confidence, "source": source}
        return Response(ReachabilityVerdictCreatedSerializer(row).data, status=status.HTTP_201_CREATED)
