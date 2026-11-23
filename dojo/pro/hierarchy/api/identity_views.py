"""
Pro's Asset Identity API (P8 8.1; remediation-explorer.md):
GET/POST ``/api/v2/asset_aliases/`` (?product=),
GET/DELETE ``/api/v2/asset_aliases/<id>/``,
GET ``/api/v2/asset_aliases/vocabulary/``.
Mounted in ``ui/urls.py`` ahead of the v2 router.
"""
from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils.translation import gettext as _
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import exceptions, serializers, status
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.response import Response

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Product
from dojo.pro.hierarchy import identity
from dojo.pro.hierarchy.api.views import HierarchyAPIView
from dojo.pro.hierarchy.models import AssetAlias
from dojo.product.queries import get_authorized_products

TAG = "Asset Identity"


class AssetAliasSerializer(serializers.ModelSerializer):
    asset_name = serializers.CharField(source="product.name", read_only=True)

    class Meta:
        model = AssetAlias
        fields = ("id", "product", "asset_name", "namespace", "alias_type", "value", "origin", "created_at",
                  "updated_at")
        read_only_fields = ("id", "asset_name", "origin", "created_at", "updated_at")


class AssetAliasCreateSerializer(serializers.Serializer):
    product = serializers.IntegerField()
    namespace = serializers.CharField(max_length=32)
    alias_type = serializers.CharField(max_length=32)
    value = serializers.CharField(max_length=500)

    def validate(self, attrs):
        request = self.context.get("request")
        user = request.user if request else None
        product_id = attrs["product"]
        if not get_authorized_products(Permissions.Product_View, user).filter(id=product_id).exists():
            raise serializers.ValidationError({"product": _("Product %(id)s does not exist.") % {"id": product_id}})
        product = Product.objects.filter(id=product_id).first()
        if not identity.can_edit(user, product):
            raise exceptions.PermissionDenied(_("You do not have permission to perform this action."))
        if (attrs["namespace"], attrs["alias_type"]) not in identity.KINDS:
            raise serializers.ValidationError({"namespace": _("Choose a namespace and an identifier type from the list.")})
        try:
            attrs["value_key"] = identity.normalize(attrs["namespace"], attrs["alias_type"], attrs["value"])
        except DjangoValidationError as error:
            raise serializers.ValidationError({"value": list(error.messages)}) from error
        attrs["product_obj"] = product
        return attrs


class AssetAliasesView(HierarchyAPIView):
    @extend_schema(
        tags=[TAG],
        responses={200: AssetAliasSerializer(many=True)},
        parameters=[
            OpenApiParameter("product", int, description="Filter by asset ID"),
            OpenApiParameter("limit", int),
            OpenApiParameter("offset", int),
        ],
    )
    def get(self, request):
        viewable = get_authorized_products(Permissions.Product_View, request.user).values_list("id", flat=True)
        queryset = AssetAlias.objects.filter(product_id__in=viewable).select_related("product").order_by("id")
        product_param = request.query_params.get("product")
        if product_param is not None:
            try:
                product_id = int(product_param)
            except (ValueError, TypeError):
                return Response({"product": [_("Enter a valid integer.")]}, status=status.HTTP_400_BAD_REQUEST)
            queryset = queryset.filter(product_id=product_id)
        paginator = LimitOffsetPagination()
        page = paginator.paginate_queryset(queryset, request, view=self)
        return paginator.get_paginated_response(AssetAliasSerializer(page, many=True).data)

    @extend_schema(tags=[TAG], request=AssetAliasCreateSerializer, responses={201: AssetAliasSerializer})
    def post(self, request):
        serializer = AssetAliasCreateSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        try:
            alias = identity.add_alias(
                data["product_obj"],
                namespace=data["namespace"],
                alias_type=data["alias_type"],
                value=data["value"],
                user=request.user,
            )
        except DjangoValidationError as error:
            return Response({"detail": " ".join(error.messages)}, status=status.HTTP_400_BAD_REQUEST)
        return Response(AssetAliasSerializer(alias).data, status=status.HTTP_201_CREATED)


class AssetAliasDetailView(HierarchyAPIView):
    def get_object(self, id):  # noqa: A002 -- Pro's URL keyword
        alias = AssetAlias.objects.filter(id=id).select_related("product").first()
        if alias is None:
            raise exceptions.NotFound
        if not get_authorized_products(Permissions.Product_View, self.request.user).filter(id=alias.product_id).exists():
            raise exceptions.NotFound
        return alias

    @extend_schema(tags=[TAG], responses={200: AssetAliasSerializer})
    def get(self, request, id):  # noqa: A002 -- Pro's URL keyword
        alias = self.get_object(id)
        return Response(AssetAliasSerializer(alias).data)

    @extend_schema(tags=[TAG], responses={204: None})
    def delete(self, request, id):  # noqa: A002 -- Pro's URL keyword
        alias = self.get_object(id)
        if not identity.can_edit(request.user, alias.product):
            raise exceptions.PermissionDenied
        identity.withdraw_alias(alias)
        return Response(status=status.HTTP_204_NO_CONTENT)


class VocabularyView(HierarchyAPIView):
    @extend_schema(tags=[TAG], responses={200: dict})
    def get(self, request):
        return Response(identity.vocabulary())
