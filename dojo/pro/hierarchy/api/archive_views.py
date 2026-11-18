"""
Pro's Archive API (P3 3.7): ``GET {model}/{id}/archive_preview/`` and ``POST {model}/{id}/archive/`` on
``/api/v2/{product_types, products, assets, engagements, tests, findings}/``, and ``/api/v2/archive/records/`` with
``{id}/`` and ``{id}/unarchive/``. Mounted in ``ui/urls.py`` ahead of the v2 router, like the hierarchy endpoints.

Refusals carry Pro's codes: ``not_found`` (404, also for an object the caller cannot view or one already archived),
``permission_denied`` (403, one message whatever row is not editable), ``archive_busy`` and ``parent_archived`` (400).
Nothing is purged here, so a preview's ``purge_date`` is null and ``acknowledge_retention`` is accepted but not
required.
"""
from django.db.models import Q
from django.utils.translation import gettext as _
from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_field
from rest_framework import serializers, status
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.response import Response

from dojo.pro.hierarchy import archive
from dojo.pro.hierarchy.api.views import HierarchyAPIView
from dojo.pro.hierarchy.models import ArchiveModel, ArchiveRecord, ArchiveSource

TAG = "Archive"
ROUTE_MODELS = {
    "product_types": ArchiveModel.ORGANIZATION,
    "products": ArchiveModel.ASSET,
    "assets": ArchiveModel.ASSET,
    "engagements": ArchiveModel.ENGAGEMENT,
    "tests": ArchiveModel.TEST,
    "findings": ArchiveModel.FINDING,
}


class ArchiveRecordSerializer(serializers.ModelSerializer):
    archived_by = serializers.SerializerMethodField()
    purge_date = serializers.SerializerMethodField()

    class Meta:
        model = ArchiveRecord
        fields = ("id", "batch", "model", "object_id", "label", "reason", "source", "state", "contents",
                  "archived_by", "created_at", "purge_date")

    def get_archived_by(self, record) -> str | None:
        return record.created_by.username if record.created_by else None

    @extend_schema_field(serializers.DateTimeField(allow_null=True))
    def get_purge_date(self, record):
        return None  # nothing is purged: an archive is kept until it is restored


class ArchiveBodySerializer(serializers.Serializer):
    reason = serializers.CharField(max_length=archive.REASON_MAX, allow_blank=True)
    acknowledge_retention = serializers.BooleanField(required=False, default=False)


class PreviewSerializer(serializers.Serializer):
    contents = serializers.DictField(child=serializers.IntegerField())
    purge_date = serializers.DateTimeField(allow_null=True)


def refusal(error):
    response = Response({"detail": error.message, "code": error.code}, status=error.status)
    response._has_been_logged = True  # an expected refusal, not a server error
    return response


class ArchivePreviewView(HierarchyAPIView):
    @extend_schema(tags=[TAG], responses={200: PreviewSerializer})
    def get(self, request, route, id):  # noqa: A002 -- Pro's URL keyword
        try:
            contents = archive.preview(request.user, ROUTE_MODELS[route], [id])
        except archive.ArchiveError as error:
            return refusal(error)
        return Response({"contents": contents, "purge_date": None})


class ArchiveObjectView(HierarchyAPIView):
    @extend_schema(tags=[TAG], request=ArchiveBodySerializer, responses={202: ArchiveRecordSerializer})
    def post(self, request, route, id):  # noqa: A002 -- Pro's URL keyword
        body = self.body(ArchiveBodySerializer)
        try:
            record = archive.archive(request.user, ROUTE_MODELS[route], [id], body["reason"],
                                     source=ArchiveSource.API)
        except archive.ArchiveError as error:
            return refusal(error)
        return Response(ArchiveRecordSerializer(record).data, status=status.HTTP_202_ACCEPTED)


class ArchiveRecordsView(HierarchyAPIView):
    @extend_schema(tags=[TAG], responses={200: ArchiveRecordSerializer(many=True)}, parameters=[
        OpenApiParameter("model", str, enum=ArchiveModel.values), OpenApiParameter("search", str),
        OpenApiParameter("limit", int), OpenApiParameter("offset", int)])
    def get(self, request):
        records = archive.visible_records(request.user)
        model = request.query_params.get("model")
        if model:
            records = records.filter(model=model)
        search = (request.query_params.get("search") or "").strip()[:200]
        if search:
            records = records.filter(Q(reason__icontains=search) | Q(label__icontains=search))
        paginator = LimitOffsetPagination()
        page = paginator.paginate_queryset(records, request, view=self)
        return paginator.get_paginated_response(ArchiveRecordSerializer(page, many=True).data)


class ArchiveRecordView(HierarchyAPIView):
    @extend_schema(tags=[TAG], responses={200: ArchiveRecordSerializer})
    def get(self, request, id):  # noqa: A002 -- Pro's URL keyword
        try:
            record = archive.get_visible(request.user, id)
        except archive.ArchiveError as error:
            return refusal(error)
        return Response(ArchiveRecordSerializer(record).data)


class UnarchiveView(HierarchyAPIView):
    @extend_schema(tags=[TAG], request=None, responses={202: ArchiveRecordSerializer})
    def post(self, request, id):  # noqa: A002 -- Pro's URL keyword
        try:
            snapshot = ArchiveRecordSerializer(archive.get_visible(request.user, id)).data
            record = archive.unarchive(request.user, id)
        except archive.ArchiveError as error:
            return refusal(error)
        if record is None:
            return Response({**snapshot, "state": "restored", "detail": _("The archive was restored.")},
                            status=status.HTTP_202_ACCEPTED)
        return Response(ArchiveRecordSerializer(record).data, status=status.HTTP_202_ACCEPTED)
