"""
Supply Chain Security REST API (spec: ai-sensei.md "Supply Chain Security"), Pro's v2 routes.

``POST /api/v2/supply_chain_evaluate/`` answers allow/warn/block from the local tables (no outbound HTTP, nothing
written); ``GET /api/v2/supply_chain_malicious_packages/`` and ``/supply_chain_malware_feed/`` list the synced public
data; ``/api/v2/supply_chain_license_policies/`` manages licence policies (the default for superusers, an asset's for
those who may edit the asset). The evaluate, record and feed routes answer 403 "Supply Chain Security is not enabled."
while it is off; the licence policy routes only while Locations is off (policies can be prepared before the sync is on).
"""
from django.db.models import Q
from django.utils.dateparse import parse_datetime
from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view
from rest_framework import generics, permissions
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from dojo.api_v2.views import DojoModelViewSet
from dojo.location.feature import locations_enabled
from dojo.pro.hierarchy.api.views import pro_exception_handler
from dojo.pro.supply_chain import services
from dojo.pro.supply_chain.api.serializers import (
    EvaluateRequestSerializer,
    EvaluateResponseSerializer,
    LicensePolicySerializer,
    MaliciousPackageSerializer,
    MalwareFeedStateSerializer,
    can_change,
    viewable_products,
)
from dojo.pro.supply_chain.constants import DISABLED, ECOSYSTEMS
from dojo.pro.supply_chain.matching import normalize
from dojo.pro.supply_chain.models import LicensePolicy, MaliciousPackage, MalwareFeedState


class SupplyChainAvailable(permissions.BasePermission):
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        if not services.available():
            raise PermissionDenied(DISABLED)
        return True


class SupplyChainAPIView(APIView):
    permission_classes = (IsAuthenticated, SupplyChainAvailable)

    def get_exception_handler(self):
        return pro_exception_handler

    def get_authenticate_header(self, request):
        return "Token"  # 401, not 403, for a call without credentials


class Pagination(LimitOffsetPagination):
    default_limit = 25
    max_limit = 250


class EvaluateView(SupplyChainAPIView):
    @extend_schema(request=EvaluateRequestSerializer, responses=EvaluateResponseSerializer,
                   description="Decide allow / warn / block for a list of components from the synced malicious-package "
                               "records and the license policy of ``product`` (or the default). Nothing is written.")
    def post(self, request):
        serializer = EvaluateRequestSerializer(data=request.data, user=request.user)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        return Response(services.evaluate_components(data["components"], data.get("product")))


@extend_schema_view(get=extend_schema(parameters=[
    OpenApiParameter(name, str, description=description) for name, description in (
        ("ecosystem", "The OSV ecosystem."), ("purl_type", "The Package URL type."), ("osv_id", "The OSV identifier."),
        ("package", "Package name, as the registry spells it"), ("modified_after", "ISO 8601 date and time."),
        ("withdrawn", "true lists nothing: withdrawn records are deleted."))]))
class MaliciousPackagesView(SupplyChainAPIView, generics.ListAPIView):
    serializer_class = MaliciousPackageSerializer
    pagination_class = Pagination
    filter_backends = ()

    def get_queryset(self):
        request = self.request
        rows = MaliciousPackage.objects.all()
        params = request.query_params
        ecosystem = params.get("ecosystem")
        if ecosystem:
            rows = rows.filter(ecosystem=ecosystem)
        if params.get("purl_type"):
            rows = rows.filter(purl_type=params["purl_type"])
        if params.get("osv_id"):
            rows = rows.filter(osv_id=params["osv_id"])
        if params.get("package"):
            package = params["package"]
            names = {normalize(e, package) for e in ([ecosystem] if ecosystem else ECOSYSTEMS)}
            rows = rows.filter(Q(normalized_name__in=names) | Q(package_name=package))
        if params.get("modified_after"):
            when = parse_datetime(params["modified_after"])
            if when is None:
                raise ValidationError({"modified_after": ["Enter an ISO 8601 date and time."]})
            rows = rows.filter(modified__gt=when)
        if params.get("withdrawn") in {"true", "True", "1"}:
            rows = rows.none()  # withdrawn records are deleted
        return rows.order_by("ecosystem", "osv_id", "id")


class MaliciousPackageView(SupplyChainAPIView, generics.RetrieveAPIView):
    serializer_class = MaliciousPackageSerializer
    queryset = MaliciousPackage.objects.all()


class MalwareFeedView(SupplyChainAPIView, generics.ListAPIView):
    serializer_class = MalwareFeedStateSerializer
    pagination_class = Pagination
    filter_backends = ()
    queryset = MalwareFeedState.objects.order_by("ecosystem")


class MalwareFeedEcosystemView(SupplyChainAPIView, generics.RetrieveAPIView):
    serializer_class = MalwareFeedStateSerializer
    queryset = MalwareFeedState.objects.all()
    lookup_field = "ecosystem"


def visible_policies(user):
    """The default policy and the policies of the assets ``user`` can view."""
    return LicensePolicy.objects.filter(Q(product__isnull=True) | Q(product__in=viewable_products(user).values("id")))


class LicensePolicyPermission(permissions.BasePermission):
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        if not locations_enabled():
            raise PermissionDenied(DISABLED)
        return True

    def has_object_permission(self, request, view, obj):
        if request.method in permissions.SAFE_METHODS:
            return True
        return can_change(request.user, obj.product)


class LicensePolicyViewSet(DojoModelViewSet):
    serializer_class = LicensePolicySerializer
    queryset = LicensePolicy.objects.none()
    permission_classes = (LicensePolicyPermission,)
    pagination_class = Pagination

    def get_exception_handler(self):
        return pro_exception_handler

    def get_queryset(self):
        rows = visible_policies(self.request.user).select_related("product").order_by("id")
        params = self.request.query_params
        if params.get("default") in {"true", "1"}:
            rows = rows.filter(product__isnull=True)
        elif params.get("default") in {"false", "0"}:
            rows = rows.filter(product__isnull=False)
        if params.get("enabled") in {"true", "false", "1", "0"}:
            rows = rows.filter(enabled=params["enabled"] in {"true", "1"})
        if params.get("product", "").isdigit():
            rows = rows.filter(product_id=int(params["product"]))
        return rows

    def perform_create(self, serializer):
        serializer.save(created_by=self.request.user, updated_by=self.request.user)  # the scope is checked in validate

    def perform_update(self, serializer):
        serializer.save(updated_by=self.request.user)
