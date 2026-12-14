"""
Scan Cadence REST API, Pro's contract (Pro demo v2 OpenAPI schema, 3.6.0): ``/api/v2/scan_cadence_policies/`` (list,
create, retrieve, PUT, PATCH, delete), ``/api/v2/scan_cadence_status/`` (list, retrieve) and
``/api/v2/scan_cadence_status/attestation/`` (GET, a file download).

Mounted from ``compliance/ui/urls.py`` through ``dojo.pro.api_routes`` (not the OSS v2 router: neither viewset has
delete_preview, and the statuses are read-only). The same rules as the page (``ui/views.py``):

* every signed-in caller reads the policies, statuses and attestation rows of the assets it may view
  (``queries.visible_policies`` / ``queries.visible_statuses``; archived assets are hidden); anything else is a 404;
* policy writes need ``queries.can_manage`` (a superuser or the global Product_Edit permission, which RBAC grants to
  global Maintainers and Owners), else 403; the scope rules are the dialog's (the chosen scope's selector is required,
  the others are cleared), an organization or asset is accepted only among those the caller may view, and every save
  dispatches the policy's evaluation once committed (``signals.policy_saved``), as the dialog does;
* session writes need CSRF (DRF's SessionAuthentication); read-only mode refuses writes (OSS middleware, 423).

Lists are paginated (limit/offset, at most 100 rows) and every read is a fixed number of queries.
"""
from django.core.exceptions import ValidationError as DjangoValidationError
from django.http import HttpResponse
from django.utils.translation import gettext_lazy as _
from django_filters import CharFilter, ChoiceFilter, NumberFilter
from django_filters.rest_framework import DjangoFilterBackend, FilterSet
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema, extend_schema_field
from rest_framework import mixins, permissions, serializers, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.pagination import LimitOffsetPagination

from dojo.models import Product, Product_Type, Regulation, Test_Type
from dojo.pro.api_routes import ProApiErrorsMixin, bounded_read
from dojo.pro.compliance import queries, services, signals
from dojo.pro.compliance.constants import ATTESTATION_FORMATS, SCOPE_SELECTOR, SELECTORS, CadenceStatus, Scope
from dojo.pro.compliance.models import ScanCadencePolicy, ScanCadenceStatus
from dojo.pro.compliance.ui.forms import AttestationForm
from dojo.pro.hierarchy.api.serializers import ProErrorResponseSerializer

TIMEOUT_DETAIL = _("The scan cadence read took too long and was stopped. Narrow it with a filter.")
CONTENT_TYPES = {"csv": "text/csv; charset=utf-8",
                 "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
PRO_ERRORS = {401: ProErrorResponseSerializer, 403: ProErrorResponseSerializer}
TAG = "Scan Cadence"


class ScanCadencePagination(LimitOffsetPagination):
    default_limit = 25
    max_limit = 100


class TestTypeDetailSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()


class ScanCadencePolicySerializer(serializers.ModelSerializer):

    """Pro's ScanCadencePolicy. ``business_criticality`` null is stored as empty; ``*_name`` are empty when unset."""

    product_type = serializers.PrimaryKeyRelatedField(queryset=Product_Type.objects.none(), allow_null=True,
                                                      required=False)
    regulation = serializers.PrimaryKeyRelatedField(queryset=Regulation.objects.all(), allow_null=True,
                                                    required=False)
    product = serializers.PrimaryKeyRelatedField(queryset=Product.objects.none(), allow_null=True, required=False)
    business_criticality = serializers.ChoiceField(choices=Product.BUSINESS_CRITICALITY_CHOICES, allow_null=True,
                                                   allow_blank=True, required=False)
    required_test_types = serializers.PrimaryKeyRelatedField(
        many=True, queryset=Test_Type.objects.all(), required=False,
        help_text=_("Empty means any test type qualifies."))
    created_by = serializers.PrimaryKeyRelatedField(read_only=True)
    product_name = serializers.SerializerMethodField()
    product_type_name = serializers.SerializerMethodField()
    regulation_name = serializers.SerializerMethodField()
    test_type_details = serializers.SerializerMethodField()

    class Meta:
        model = ScanCadencePolicy
        fields = ("id", "name", "enabled", "scope_type", "product_type", "regulation", "product",
                  "business_criticality", "critical_functions_only", "required_test_types", "interval_days",
                  "grace_days", "notify", "created_by", "created_at", "updated_at", "product_name",
                  "product_type_name", "regulation_name", "test_type_details")
        read_only_fields = ("id", "created_by", "created_at", "updated_at")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        request = self.context.get("request")
        if request is not None:
            self.fields["product_type"].queryset = queries.viewable_product_types(request.user)
            self.fields["product"].queryset = queries.viewable_products(request.user)

    def get_product_name(self, policy) -> str:
        return policy.product.name if policy.product_id else ""

    def get_product_type_name(self, policy) -> str:
        return policy.product_type.name if policy.product_type_id else ""

    def get_regulation_name(self, policy) -> str:
        return policy.regulation.name if policy.regulation_id else ""

    @extend_schema_field(TestTypeDetailSerializer(many=True))
    def get_test_type_details(self, policy):
        return [{"id": test_type.id, "name": test_type.name} for test_type in policy.required_test_types.all()]

    def to_representation(self, policy):
        data = super().to_representation(policy)
        data["business_criticality"] = data["business_criticality"] or None
        return data

    def validate(self, attrs):
        """The dialog's scope rule: the chosen scope's selector is required and every other selector is cleared."""
        def current(name, default=None):
            if name in attrs:
                return attrs[name]
            return getattr(self.instance, name) if self.instance is not None else default

        scope = current("scope_type") or Scope.ALL
        selector = SCOPE_SELECTOR[Scope(scope)]
        for name in SELECTORS:
            if name != selector:
                attrs[name] = "" if name == "business_criticality" else None
        if selector:
            value = current(selector)
            if not value:
                raise ValidationError({selector: [_("Choose a value for this scope.")]})
            attrs[selector] = value
        attrs["scope_type"] = scope
        return attrs


class ScanCadencePolicyPermission(permissions.BasePermission):
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        return request.method in permissions.SAFE_METHODS or queries.can_manage(request.user)


class ScanCadencePolicyFilter(FilterSet):
    name__icontains = CharFilter(field_name="name", lookup_expr="icontains", max_length=200)

    class Meta:
        model = ScanCadencePolicy
        fields = ()


@extend_schema(tags=[TAG])
class ScanCadencePolicyViewSet(ProApiErrorsMixin, mixins.ListModelMixin, mixins.RetrieveModelMixin,
                               mixins.CreateModelMixin, mixins.UpdateModelMixin, mixins.DestroyModelMixin,
                               viewsets.GenericViewSet):
    serializer_class = ScanCadencePolicySerializer
    queryset = ScanCadencePolicy.objects.none()
    permission_classes = (ScanCadencePolicyPermission,)
    pagination_class = ScanCadencePagination
    filter_backends = (DjangoFilterBackend,)
    filterset_class = ScanCadencePolicyFilter

    def get_queryset(self):
        return (queries.visible_policies(self.request.user)
                .select_related("product", "product_type", "regulation")
                .prefetch_related("required_test_types").order_by("name", "id"))

    def perform_create(self, serializer):
        policy = serializer.save(created_by=self.request.user)
        signals.policy_saved(policy.id)

    def perform_update(self, serializer):
        policy = serializer.save()
        signals.policy_saved(policy.id)

    @bounded_read(TIMEOUT_DETAIL)
    def list(self, request, *args, **kwargs):
        return super().list(request, *args, **kwargs)


class ProductCadenceStatusSerializer(serializers.ModelSerializer):

    """Pro's ProductCadenceStatus: one asset under one policy, as the evaluator last computed it."""

    product_name = serializers.CharField(source="product.name", read_only=True)
    policy_name = serializers.CharField(source="policy.name", read_only=True)
    last_test_type_name = serializers.SerializerMethodField()
    interval_days = serializers.IntegerField(source="policy.interval_days", read_only=True)
    grace_days = serializers.IntegerField(source="policy.grace_days", read_only=True)

    class Meta:
        model = ScanCadenceStatus
        fields = ("id", "product", "product_name", "policy", "policy_name", "status", "last_test_at",
                  "last_test_type", "last_test_type_name", "overdue_since", "computed_at", "interval_days",
                  "grace_days")
        read_only_fields = fields

    def get_last_test_type_name(self, row) -> str:
        return row.last_test_type.name if row.last_test_type_id else ""


class ScanCadenceStatusFilter(FilterSet):
    policy = NumberFilter(field_name="policy_id")
    product = NumberFilter(field_name="product_id")
    product_type = NumberFilter(field_name="product__prod_type_id")
    regulation = NumberFilter(field_name="product__regulations")
    status = ChoiceFilter(choices=CadenceStatus.choices)

    class Meta:
        model = ScanCadenceStatus
        fields = ()


ATTESTATION_PARAMETERS = [
    OpenApiParameter("policy", OpenApiTypes.INT, required=True, description=_("A policy the caller can see.")),
    OpenApiParameter("start", OpenApiTypes.DATE, required=True, description=_("First UTC day, inclusive.")),
    OpenApiParameter("end", OpenApiTypes.DATE, required=True,
                     description=_("Last UTC day, inclusive; today runs to the generation time. No future dates.")),
    OpenApiParameter("format", OpenApiTypes.STR, enum=list(ATTESTATION_FORMATS), required=True),
]


@extend_schema(tags=[TAG])
class ScanCadenceStatusViewSet(ProApiErrorsMixin, mixins.ListModelMixin, mixins.RetrieveModelMixin,
                               viewsets.GenericViewSet):
    serializer_class = ProductCadenceStatusSerializer
    queryset = ScanCadenceStatus.objects.none()
    permission_classes = (permissions.IsAuthenticated,)
    pagination_class = ScanCadencePagination
    filter_backends = (DjangoFilterBackend,)
    filterset_class = ScanCadenceStatusFilter

    def get_queryset(self):
        return (queries.visible_statuses(self.request.user)
                .select_related("product", "policy", "last_test_type")
                .annotate(rank=queries.status_rank()).order_by("rank", "product__name", "id"))

    def perform_content_negotiation(self, request, force=False):  # noqa: FBT002 -- DRF signature
        # The attestation's ``format`` is Pro's file format, not DRF's renderer override (which would 404 on csv).
        return super().perform_content_negotiation(request, force=force or self.action == "attestation")

    @bounded_read(TIMEOUT_DETAIL)
    def list(self, request, *args, **kwargs):
        return super().list(request, *args, **kwargs)

    @extend_schema(parameters=ATTESTATION_PARAMETERS, filters=False, responses={
        (200, "application/octet-stream"): OpenApiResponse(OpenApiTypes.BINARY, description=_("CSV or XLSX file.")),
        400: OpenApiResponse(description=_("A field map of what is wrong.")), **PRO_ERRORS})
    @action(detail=False, methods=["get"], pagination_class=None, filter_backends=())
    @bounded_read(TIMEOUT_DETAIL)
    def attestation(self, request):
        """The dated attestation of one visible policy, as the page's Download Attestation."""
        form = AttestationForm(request.query_params, user=request.user)
        if not form.is_valid():
            raise ValidationError({field: list(errors) for field, errors in form.errors.items()})
        data = form.cleaned_data
        try:
            content = services.build_attestation(request.user, data["policy"], data["start"], data["end"],
                                                 data["format"])
        except DjangoValidationError as error:
            raise ValidationError({"non_field_errors": error.messages}) from error
        response = HttpResponse(content, content_type=CONTENT_TYPES[data["format"]])
        filename = services.attestation_filename(data["policy"], data["start"], data["end"], data["format"])
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response
