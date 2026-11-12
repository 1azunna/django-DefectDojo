"""REST API of the connectors app: Pro's Push to Connector for API clients (token or session)."""
from drf_spectacular.utils import extend_schema, inline_serializer
from rest_framework import serializers, status, viewsets
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from dojo.pro.connectors.ui.downstream_views import MAX_PUSH_FINDINGS, push_findings


class DownstreamPushRequestSerializer(serializers.Serializer):
    finding_ids = serializers.ListField(child=serializers.IntegerField(min_value=1), min_length=1,
                                        max_length=MAX_PUSH_FINDINGS)


class DownstreamPushViewSet(viewsets.ViewSet):

    """Queue findings for their downstream connector. Needs Finding_Edit on every finding; never calls a vendor."""

    permission_classes = (IsAuthenticated,)

    @extend_schema(request=DownstreamPushRequestSerializer, responses={200: inline_serializer(
        "DownstreamPushResult", {"reason": serializers.CharField(), "sent": serializers.IntegerField(),
                                 "not_sent": serializers.IntegerField(), "title": serializers.CharField(),
                                 "message": serializers.CharField(), "severity": serializers.CharField()})})
    def create(self, request):
        serializer = DownstreamPushRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        code, body = push_findings(request.user, serializer.validated_data["finding_ids"])
        if code != status.HTTP_200_OK:
            return Response({"detail": str(body["detail"])}, status=code)
        return Response({k: v if isinstance(v, int) else str(v) for k, v in body.items()})
