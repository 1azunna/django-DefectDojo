"""
Pro's v2 hierarchy endpoints (D6/Q1): ``/api/v2/asset_hierarchy/{load_tree, load_forest, expand_tree_down,
expand_tree_up, node_stats, structure_summary}/`` (POSTs that only read), ``/api/v2/assets/{id}/remove_parent/`` and
``/api/v2/assets/bulk_update/`` (with Pro's ``/api/v2/products/`` aliases).

Mounted in ``ui/urls.py``, ahead of the v2 router (whose ``assets/{pk}/`` route would otherwise take
``assets/bulk_update/``), with the OSS API's authentication classes. Views are thin: they validate the body, then call
``queries`` (reads, scoped to what the caller may view) or ``services`` (changes, Product_Edit on every asset
involved, D2). An asset the caller cannot view is a 404 (or "not found" in a bulk refusal), and adds nothing to any
count or name. 401 and 403 bodies are Pro's ``{detail, code}``.
"""
from functools import wraps

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.utils.translation import gettext as _
from drf_spectacular.utils import PolymorphicProxySerializer, extend_schema
from rest_framework import exceptions, status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from dojo.api_v2.exception_handler import custom_exception_handler
from dojo.pro.hierarchy import queries, services
from dojo.pro.hierarchy.api import serializers

PRO_ERRORS = {401: serializers.ProErrorResponseSerializer, 403: serializers.ProErrorResponseSerializer}
READ_ERRORS = {**PRO_ERRORS, 503: serializers.ProErrorResponseSerializer}
TAG = "Asset Hierarchy"

# Pro's other bulk-update fields. This server applies only the hierarchy fields; a request that would apply one of
# these is refused (400, Pro's BulkUpdateRejected shape) rather than half done. A value that applies nothing in Pro
# (``null`` for the two "applied when non-null" fields, an empty tag list) is accepted.
UNSUPPORTED_BULK_FIELDS = ("asset_type", "business_criticality", "technical_contact", "team_manager",
                           "product_manager", "sla_configuration", "prioritization_engine", "tags")


def pro_exception_handler(exc, context):
    """
    The OSS handler, with Pro's ``code`` added to 401 and 403 bodies, and without the OSS "Pro comes with support"
    key (``pro``) it adds to 4xx bodies: a 400 is the field map plus the OSS ``message`` sentence.
    """
    response = custom_exception_handler(exc, context)
    if response is not None and isinstance(response.data, dict):
        response.data.pop("pro", None)
    if response is not None and response.status_code in {401, 403}:
        if isinstance(exc, exceptions.APIException) and isinstance(exc.detail, str):
            code = exc.get_codes()
        else:
            code = "not_authenticated" if response.status_code == 401 else "permission_denied"
        response.data = {"detail": str(response.data.get("detail", exc)), "code": code}
    return response


class HierarchyAPIView(APIView):
    permission_classes = (IsAuthenticated,)

    def get_exception_handler(self):
        return pro_exception_handler

    def get_authenticate_header(self, request):
        # Pro answers an unauthenticated call with 401; the first OSS authentication class (session) has no header.
        return "Token"

    def body(self, serializer_class):
        serializer = serializer_class(data=self.request.data)
        serializer.is_valid(raise_exception=True)
        return serializer.validated_data


def timeout_response():
    """503 for a hierarchy read (or a change plan's dry run) stopped by the statement timeout."""
    response = Response({"detail": _("The hierarchy read took too long and was stopped. Ask for fewer levels or "
                                     "nodes, or narrow it to fewer assets."),
                         "code": "timeout"}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
    response._has_been_logged = True  # an expected, bounded refusal: not a server error to report
    return response


def timed(handler):
    """A read under the hierarchy statement timeout (``queries.statement_timeout``): 503 when it runs out."""
    @wraps(handler)
    def bounded(self, request, *args, **kwargs):
        try:
            with queries.statement_timeout():
                return handler(self, request, *args, **kwargs)
        except queries.ReadTimeoutError:
            return timeout_response()
    return bounded


def read(request_serializer, response_serializer, description):
    """Schema of a read, and its statement timeout (``timed``)."""
    schema = extend_schema(tags=[TAG], description=description, request=request_serializer,
                           responses={200: response_serializer, **READ_ERRORS})

    def decorate(post):
        return schema(timed(post))
    return decorate


def found(result):
    if result is None:
        raise exceptions.NotFound
    return result


class LoadTreeView(HierarchyAPIView):
    @read(serializers.LoadTreeRequestSerializer, serializers.LoadTreeResponseSerializer,
          "Load initial hierarchy data for one or more root nodes. Follows every relationship type when "
          "`relationship_types` is empty. Roots the caller cannot view are left out. A POST that reads: it writes "
          "nothing.")
    def post(self, request):
        data = self.body(serializers.LoadTreeRequestSerializer)
        result = queries.load_tree(request.user, data["root_node_ids"], depth=data["initial_depth"],
                                   per_level=data["nodes_per_level"], relationship_types=data["relationship_types"])
        return Response(serializers.LoadTreeResponseSerializer(result).data)


class LoadForestView(HierarchyAPIView):
    @read(serializers.LoadForestRequestSerializer, serializers.LoadForestResponseSerializer,
          "Map-first landing: every parent hierarchy the caller can see, in one response. Roots are authorized assets "
          "heading a parent tree (children but no parent), ordered organization-name then name. Traversal defaults "
          "to the parent relationship only. An empty graph is a 200 with empty trees, not an error.")
    def post(self, request):
        data = self.body(serializers.LoadForestRequestSerializer)
        result = queries.load_forest(request.user, depth=data["initial_depth"], per_level=data["nodes_per_level"],
                                     max_roots=data["max_roots"], relationship_types=data["relationship_types"])
        return Response(serializers.LoadForestResponseSerializer(result).data)


class ExpandTreeDownView(HierarchyAPIView):
    @read(serializers.ExpandNodeRequestSerializer, serializers.ExpandNodeResponseSerializer,
          "Expand a node in the hierarchy to load more children.")
    def post(self, request):
        data = self.body(serializers.ExpandNodeRequestSerializer)
        result = found(queries.expand_down(request.user, data["node_id"], depth=data["depth"], limit=data["limit"],
                                           offset=data["offset"], relationship_types=data["relationship_types"]))
        return Response(serializers.ExpandNodeResponseSerializer(result).data)


class ExpandTreeUpView(HierarchyAPIView):
    @read(serializers.LoadTreeFromNodeRequestSerializer, serializers.LoadTreeFromNodeResponseSerializer,
          "Load tree centered around a specific node, gathering both ancestors and children.")
    def post(self, request):
        data = self.body(serializers.LoadTreeFromNodeRequestSerializer)
        result = found(queries.expand_up(request.user, data["target_node_id"], depth_up=data["depth_up"],
                                         depth_down=data["depth_down"], per_level=data["nodes_per_level"],
                                         relationship_types=data["relationship_types"]))
        return Response(serializers.LoadTreeFromNodeResponseSerializer(result).data)


class NodeStatsView(HierarchyAPIView):
    @read(serializers.NodeStatsRequestSerializer, serializers.NodeStatsResponseSerializer,
          "Lazy per-click rollup for one node: active finding counts directly on the asset (direct) and across its "
          "viewable descendant subtree over the parent and contains relationships (indirect, each finding once), "
          "plus the count of its viewable descendants over the parent relationship.")
    def post(self, request):
        data = self.body(serializers.NodeStatsRequestSerializer)
        result = found(queries.node_stats(request.user, data["node_id"]))
        return Response(serializers.NodeStatsResponseSerializer(result).data)


class StructureSummaryView(HierarchyAPIView):
    @read(serializers.StructureSummaryRequestSerializer, serializers.StructureSummaryResponseSerializer,
          "Cleanup review of the caller's authorized hierarchy in one call: totals (organizations, assets, hierarchy "
          "roots, deepest tree), assets outside any parent hierarchy, asset names that collide case-insensitively, "
          "and organizations with no assets. Example lists are capped by `limit` (default 25, max 100); the counts "
          "are always complete. Only assets and organizations the caller can view are counted. A POST that reads: it "
          "writes nothing.")
    def post(self, request):
        data = self.body(serializers.StructureSummaryRequestSerializer)
        result = queries.structure_summary(request.user, limit=data["limit"])
        return Response(serializers.StructureSummaryResponseSerializer(result).data)


class RemoveParentView(HierarchyAPIView):
    @extend_schema(
        request=serializers.RemoveParentSerializer, responses={204: None, **PRO_ERRORS},
        description="Detach this asset from its current parent and decide what happens to the asset's own children "
                    "in the same transaction. `orphan_child_children: false` closes the gap (the children move under "
                    "the asset's former parent); `true` scatters them (each child becomes a root). Requires "
                    "Product_Edit on the asset, its parent and its children. 400 when the asset has no parent (or "
                    "none the caller can view) or the resulting graph would break a hierarchy constraint.")
    def post(self, request, **kwargs):
        data = self.body(serializers.RemoveParentSerializer)
        asset = queries.viewable_products(request.user).filter(id=kwargs["id"]).first()
        if asset is None:
            raise exceptions.NotFound
        try:
            services.remove_visible_parent(asset, orphan_children=data["orphan_child_children"], user=request.user)
        except services.HierarchyPermissionError as error:
            raise exceptions.PermissionDenied(str(error.detail)) from None
        except services.HierarchyError as error:
            return Response({"detail": str(error.detail), "code": error.code}, status=status.HTTP_400_BAD_REQUEST)
        return Response(status=status.HTTP_204_NO_CONTENT)


def unsupported_bulk_fields(data):
    for name in UNSUPPORTED_BULK_FIELDS:
        if name not in data:
            continue
        value = data.getlist(name) if name == "tags" and hasattr(data, "getlist") else data.get(name)
        applies_nothing = value in {None, ""} if name in {"sla_configuration", "prioritization_engine"} else (
            name == "tags" and not value)
        if applies_nothing:
            continue
        yield name


class BulkUpdateView(HierarchyAPIView):
    @extend_schema(
        request=serializers.BulkUpdateAssetSerializer,
        responses={200: PolymorphicProxySerializer(
            component_name="BulkUpdateResponse", resource_type_field_name=None,
            serializers=[serializers.BulkUpdateResultSerializer, serializers.BulkDryRunSerializer]),
            400: serializers.BulkUpdateRejectedSerializer, **PRO_ERRORS},
        description="Apply the same hierarchy change to many assets in one request: organization (`prod_type`, "
                    "applied when not null) and parent (`null` detaches, keeping the subtree). At most 500 assets per "
                    "request. All-or-nothing: if any asset is refused, nothing is written and the 400 lists every "
                    "refused asset under `errors`. Product_Edit on each asset and on the new parent, "
                    "Product_Type_Add_Product on the destination organization. Moving an asset to another "
                    "organization moves its descendants with it unless `move_children` is false (the children then "
                    "stay behind and become roots), and removes a link left crossing organizations. Pro's other bulk "
                    "fields (asset type, business criticality, contacts, SLA configuration, prioritization engine, "
                    "tags) are not supported here and are refused. `dry_run: true` writes nothing and returns the "
                    "change plan diff of the request instead: every change with its value before and after, the "
                    "descendants that move along, the parent links a move removes, the organizations whose priority "
                    "is recalculated, and every refused asset (the same shape as `diff` on "
                    "`/api/v2/hierarchy/plans/`).")
    def post(self, request):
        refused = [{"product": None, "field": name, "message": _("This field is not supported by this bulk update.")}
                   for name in unsupported_bulk_fields(request.data)]
        if refused:
            return self.rejected(services.BulkUpdateRejectedError(refused))
        data = self.body(serializers.BulkUpdateAssetSerializer)
        if data["dry_run"]:
            from dojo.pro.hierarchy import plans  # noqa: PLC0415 -- plans imports this app's services and queries

            try:
                diff = plans.bulk_dry_run(data["products"], user=request.user, parent=data.get("parent", services.UNSET),
                                          organization_id=data.get("prod_type"), move_children=data["move_children"])
            except queries.ReadTimeoutError:
                return timeout_response()
            return Response(serializers.BulkDryRunSerializer(diff).data)
        try:
            result = services.bulk_update(
                data["products"], user=request.user, parent=data.get("parent", services.UNSET),
                organization_id=data.get("prod_type"), move_children=data["move_children"])
        except services.BulkUpdateRejectedError as error:
            return self.rejected(error)
        except services.HierarchyPermissionError as error:
            raise exceptions.PermissionDenied(str(error.detail)) from None
        except DjangoPermissionDenied as error:
            raise exceptions.PermissionDenied(str(error)) from None
        return Response(serializers.BulkUpdateResultSerializer(result).data)

    def rejected(self, error):
        body = {"detail": str(error.detail), "errors": error.errors}
        return Response(serializers.BulkUpdateRejectedSerializer(body).data, status=status.HTTP_400_BAD_REQUEST)
