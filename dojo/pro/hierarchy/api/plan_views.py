"""
Pro's v2 Change Plan endpoints (``/api/v2/hierarchy/...``), mounted with the other hierarchy endpoints in
``ui/urls.py``. Thin views over ``plans``: a plan the caller may not see is a 404; every plan body is redacted for the
caller (D3); reads run under the hierarchy statement timeout (503 when it runs out). 401/403 bodies are Pro's
``{detail, code}``; a refused state change is Pro's PlanRefused (400), PlanStale or PlanLocked (409).
"""
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.http import StreamingHttpResponse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, PolymorphicProxySerializer, extend_schema
from rest_framework import exceptions, serializers, status
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.renderers import BaseRenderer, JSONRenderer
from rest_framework.response import Response

from dojo.pro.hierarchy import plans, queries
from dojo.pro.hierarchy.api import serializers as api
from dojo.pro.hierarchy.api.views import PRO_ERRORS, HierarchyAPIView, timed, timeout_response
from dojo.pro.hierarchy.models import PlanStatus

TAG = "hierarchy"


class PlanPagination(LimitOffsetPagination):
    default_limit = 25
    max_limit = 250


class PaginatedPlanListListSerializer(serializers.Serializer):
    count = serializers.IntegerField()
    next = serializers.URLField(allow_null=True, required=False)
    previous = serializers.URLField(allow_null=True, required=False)
    results = api.PlanListSerializer(many=True)


class PlanListQuerySerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=PlanStatus.choices, required=False)


class CSVRenderer(BaseRenderer):
    media_type = "text/csv"
    format = "csv"
    charset = "utf-8"

    def render(self, data, accepted_media_type=None, renderer_context=None):
        return data.encode("utf-8") if isinstance(data, str) else JSONRenderer().render(data)


APPLY_CONFLICT = PolymorphicProxySerializer(component_name="ChangePlanApplyConflict",
                                            serializers=[api.PlanStaleSerializer, api.PlanLockedSerializer],
                                            resource_type_field_name=None)
FORMAT = OpenApiParameter("format", str, enum=["csv", "json"])


def handled(action):
    """Run a plan action: PermissionDenied -> 403, PlanError -> 400/409 body, a dry run past the timeout -> 503."""
    try:
        return action(), None
    except DjangoPermissionDenied as error:
        raise exceptions.PermissionDenied(str(error)) from None
    except plans.PlanError as error:
        return None, refused(error)
    except queries.ReadTimeoutError:
        return None, timeout_response()


def refused(error):
    """A plans.PlanError as Pro's PlanRefused (400), PlanStale or PlanLocked (409) body."""
    if isinstance(error, plans.PlanStaleError):
        return Response({"detail": str(error.detail), "drift": error.drift}, status=status.HTTP_409_CONFLICT)
    if isinstance(error, plans.PlanLockedError):
        return Response({"detail": str(error.detail), "locked": error.locked}, status=status.HTTP_409_CONFLICT)
    body = {"detail": str(error.detail)}
    if error.errors:
        body["errors"] = error.errors
    if error.code:
        body["code"] = error.code
    return Response(body, status=status.HTTP_400_BAD_REQUEST)


class PlanAPIView(HierarchyAPIView):
    def plan(self, plan_id):
        plan = (plans.visible_plans(self.request.user).select_related("created_by", "applied_by")
                .filter(pk=plan_id).first())
        if plan is None:
            raise exceptions.NotFound
        return plan

    def detail(self, plan, code=status.HTTP_200_OK):
        return Response(api.PlanDetailSerializer(plan, context={"request": self.request}).data, status=code)


class PlansView(PlanAPIView):
    parser_classes = (JSONParser, MultiPartParser, FormParser)

    @extend_schema(
        tags=[TAG], operation_id="hierarchy_plans_list",
        parameters=[OpenApiParameter("limit", int, description="Number of results to return per page."),
                    OpenApiParameter("offset", int, description="The initial index from which to return the "
                                                                "results."),
                    OpenApiParameter("status", str, enum=sorted(PlanStatus.values))],
        responses={200: PaginatedPlanListListSerializer, **PRO_ERRORS},
        description="Change plans visible to you (yours, and every plan for superusers), newest first.")
    @timed
    def get(self, request):
        query = PlanListQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        rows = plans.visible_plans(request.user).select_related("created_by", "applied_by").order_by("-created_at", "-id")
        if request.user.is_superuser:  # the stored summary; everyone else's is counted from the redacted diff
            rows = rows.defer("ops", "diff", "result")
        if query.validated_data.get("status"):
            rows = rows.filter(status=query.validated_data["status"])
        paginator = PlanPagination()
        page = paginator.paginate_queryset(rows, request, view=self)
        context = {"request": request, "summaries": plans.summaries_for(page, request.user)}
        return paginator.get_paginated_response(api.PlanListSerializer(page, many=True, context=context).data)

    @extend_schema(
        tags=[TAG], operation_id="hierarchy_plans_create",
        request={"application/json": api.PlanCreateSerializer, "multipart/form-data": api.PlanUploadSerializer},
        responses={201: api.PlanDetailSerializer, 400: OpenApiResponse(description="The request is malformed."),
                   **PRO_ERRORS},
        description="Dry-run a list of operations and save it as a draft plan. Nothing is written to assets: every "
                    "name is resolved to an id, every operation is checked against the hierarchy rules and your "
                    "permissions, and the response carries the diff and per-operation errors. An operation you may "
                    "not perform is listed with code forbidden; a plan with any error cannot be applied. Instead of "
                    "JSON, upload an asset CSV as multipart form data (a file field named file, plus name).")
    def post(self, request):
        if request.content_type.startswith("multipart/"):
            data = self.body(api.PlanUploadSerializer)
            try:
                upload = plans.read_upload(data["file"])
                plan, response = handled(lambda: plans.import_csv(request.user, data["name"], upload))
            except plans.CsvRejectedError as error:
                raise serializers.ValidationError({"file": error.messages}) from None
        else:
            data = self.body(api.PlanCreateSerializer)
            plan, response = handled(lambda: plans.create_plan(request.user, data["name"], data["ops"]))
        return response or self.detail(plan, status.HTTP_201_CREATED)


class PlanDetailView(PlanAPIView):
    @extend_schema(tags=[TAG], operation_id="hierarchy_plans_retrieve",
                   responses={200: api.PlanDetailSerializer, **PRO_ERRORS},
                   description="One change plan with its operations, its diff, and the record of an apply.")
    @timed
    def get(self, request, id):  # noqa: A002 -- Pro's path parameter name
        return self.detail(self.plan(id))


class PlanApplyView(PlanAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_plans_apply_create", request=api.PlanApplySerializer,
        responses={202: api.PlanDetailSerializer, 400: api.PlanRefusedSerializer,
                   409: OpenApiResponse(APPLY_CONFLICT, description="Stale (the body carries drift) or locked (the "
                                                                    "body carries locked)."), **PRO_ERRORS},
        description="Apply a draft plan. The plan is dry-run again as you: if any operation is refused the request "
                    "fails with 400 and the errors; if an asset is still recalculating an earlier SLA change, it "
                    "fails with 409 and lists them under locked (the plan stays a draft); if any value recorded in "
                    "the diff no longer matches the current state the plan is marked stale and the request fails "
                    "with 409 and the drifted entries. Otherwise the plan becomes applying and is written in the "
                    "background, as one unit under the organization locks and one audit context carrying the plan "
                    "id; poll the plan for applied, failed or stale. A failed apply writes nothing.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        self.body(api.PlanApplySerializer)
        plan = self.plan(id)
        plan, response = handled(lambda: plans.apply(plan, request.user))
        return response or self.detail(plan, status.HTTP_202_ACCEPTED)


class PlanDiscardView(PlanAPIView):
    @extend_schema(tags=[TAG], operation_id="hierarchy_plans_discard_create", request=None,
                   responses={200: api.PlanDetailSerializer, 400: api.PlanRefusedSerializer, **PRO_ERRORS},
                   description="Discard a draft or stale plan so it can no longer be applied. Nothing else changes.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        try:
            plan = plans.discard(self.plan(id), request.user)
        except plans.PlanError as error:
            return refused(error)
        return self.detail(plan)


class PlanRebuildView(PlanAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_plans_rebuild_create", request=api.PlanRebuildSerializer,
        responses={201: api.PlanDetailSerializer, 400: api.PlanRefusedSerializer, **PRO_ERRORS},
        description="Dry-run a plan's operations again as a NEW draft, leaving out the operation indexes in "
                    "exclude_ops. A draft or stale plan is rebuilt from all its operations and is then discarded. A "
                    "failed plan is rebuilt from the operations it did not apply, and keeps its record.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        data = self.body(api.PlanRebuildSerializer)
        plan = self.plan(id)
        rebuilt, response = handled(lambda: plans.rebuild(plan, request.user, data["exclude_ops"]))
        return response or self.detail(rebuilt, status.HTTP_201_CREATED)


class PlanUndoView(PlanAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_plans_undo_create", request=None,
        responses={201: api.PlanDetailSerializer, 400: api.PlanRefusedSerializer, **PRO_ERRORS},
        description="Create a NEW draft plan that reverses what this applied plan changed, so the undo gets its own "
                    "review. Assets move back one by one, removed parent links are restored and fields return to "
                    "their recorded values. Organizations and assets the plan created are left in place (listed in "
                    "the new plan's warnings and assets_kept).")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        plan = self.plan(id)
        undone, response = handled(lambda: plans.undo(plan, request.user))
        return response or self.detail(undone, status.HTTP_201_CREATED)


class CSVView(PlanAPIView):

    """A GET answered as text/csv (the default) or JSON (``?format=json``); errors are always JSON."""

    renderer_classes = (CSVRenderer, JSONRenderer)

    def finalize_response(self, request, response, *args, **kwargs):
        if response.status_code >= 400:
            request.accepted_renderer = JSONRenderer()
            request.accepted_media_type = JSONRenderer.media_type
        return super().finalize_response(request, response, *args, **kwargs)

    def table(self, request, columns, rows, filename):
        if request.accepted_renderer.format == "json":
            return Response(rows)
        response = Response(plans.write_csv(columns, rows), content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response


class PlanExportView(CSVView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_plans_export.csv_retrieve", parameters=[FORMAT],
        responses={(200, "text/csv"): OpenApiResponse(OpenApiTypes.BINARY, description=""), **PRO_ERRORS},
        description="The plan's diff as CSV for spreadsheet review: one row per organization created, asset created, "
                    "field change, descendant carried along, parent link removed, recalculated organization, warning "
                    "and error. Columns: kind, op_index, asset_id, asset_name, field, from, to, from_value, to_value, "
                    "via_asset_id, via_asset_name, code, message. Cells that a spreadsheet would run as a formula are "
                    "prefixed with an apostrophe.")
    @timed
    def get(self, request, id):  # noqa: A002 -- Pro's path parameter name
        plan = self.plan(id)
        return self.table(request, plans.EXPORT_COLUMNS, plans.export_rows(plan, request.user),
                          f"change-plan-{plan.id}.csv")


class AssetsCsvQuerySerializer(serializers.Serializer):
    organization = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)


class AssetsCsvView(CSVView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_assets.csv_retrieve",
        parameters=[FORMAT, OpenApiParameter("organization", int, many=True,
                                             description="Only assets in these organizations (repeat the parameter "
                                                         "for several).")],
        responses={(200, "text/csv"): OpenApiResponse(OpenApiTypes.BINARY, description=""), **PRO_ERRORS},
        description="Every asset you can see, one row each, in the change plan CSV format: asset_id, asset_name, "
                    "organization, parent_id, parent_name, asset_type, business_criticality, user_records, revenue, "
                    "external_audience, internet_accessible, prioritization_engine, sla_configuration, "
                    "technical_contact, team_manager, product_manager, tags_add, tags_remove. Edit the cells you want "
                    "to change and upload the file to POST /api/v2/hierarchy/plans/ to review the diff; an unedited "
                    "file produces an empty plan. The tag columns are empty on export. Cells that a spreadsheet would "
                    "run as a formula are prefixed with an apostrophe, and the import strips it.")
    def get(self, request):
        # Streamed: each chunk of assets is read under its own statement timeout (plans.iter_asset_rows), so this view
        # holds no transaction or timeout of its own; a chunk past the timeout ends the file with a truncation line.
        query = AssetsCsvQuerySerializer(data={"organization": request.query_params.getlist("organization")})
        query.is_valid(raise_exception=True)
        rows = plans.iter_asset_rows(request.user, query.validated_data["organization"])
        if request.accepted_renderer.format == "json":
            return StreamingHttpResponse(plans.stream_json(rows), content_type="application/json")
        response = StreamingHttpResponse(plans.stream_csv(plans.ASSET_COLUMNS, rows),
                                         content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = 'attachment; filename="assets.csv"'
        return response
