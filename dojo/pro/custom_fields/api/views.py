"""
/api/v2/custom_fields/definitions/ and /api/v2/custom_fields/values/ (Pro's shape).

Definitions: any signed-in user reads them (every record page needs them); writes, and the delete preview, need the
configuration permission that stands for Pro's CustomFieldManage. Values: a value is listed and read where its record
can be viewed, and written or deleted where its record can be edited; values on archived records are not served.
A filter id that is not a whole number, or an unknown entity_type, is a 400 with Pro's ``{"<param>": [...],
"message": "..."}`` body (the OSS exception handler adds ``message``).
"""
from django import forms
from django.db.models import Q
from django.utils.translation import gettext as _
from django_filters import Filter, FilterSet
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view
from rest_framework import permissions
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError

from dojo.api_v2 import serializers as api_v2_serializers
from dojo.api_v2.views import DojoModelViewSet
from dojo.authorization.authorization import user_has_configuration_permission
from dojo.pro.custom_fields import entities, services
from dojo.pro.custom_fields.api.serializers import CustomFieldDefinitionSerializer, CustomFieldValueSerializer
from dojo.pro.custom_fields.constants import ENTITY_ALIASES, MANAGE_PERMISSION, EntityType
from dojo.pro.custom_fields.models import CustomFieldDefinition, CustomFieldValue

ENTITY_TYPE_VALUES = sorted({*EntityType.values, *ENTITY_ALIASES})


def can_manage(user):
    return bool(user and user.is_authenticated) and user_has_configuration_permission(user, MANAGE_PERMISSION)


def visible_values(user):
    """The values on records the user may view (one query: a subquery per record type)."""
    visible = Q()
    for entity in entities.ENTITIES.values():
        visible |= Q(**{f"{entity.key}__in": entity.viewable(user).values("pk")})
    return CustomFieldValue.objects.filter(visible)


class PreviewRows:

    """
    A delete preview's rows, ``[definition, *values]``, paginated as one list (as OSS's ``DeletePreviewModelMixin``
    paginates its flattened rows), so ``count`` and ``results`` agree on every page. Sliced lazily: a page reads only
    its own values, and the count is one COUNT query.
    """

    def __init__(self, head, values):
        self.head = head
        self.values = values
        self._count = None

    def __len__(self):
        if self._count is None:
            self._count = 1 + self.values.count()
        return self._count

    def __getitem__(self, index):
        if not isinstance(index, slice) or index.step not in {None, 1}:
            raise TypeError(index)
        start, stop, _ = index.indices(len(self))
        rows = [self.head] if start == 0 and stop > 0 else []
        values = self.values[max(start - 1, 0):max(stop - 1, 0)]
        rows += [{"model": "CustomFieldValue", "id": row.id, "name": str(row)} for row in values]
        return rows


class DefinitionPermission(permissions.BasePermission):
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        if request.method in permissions.SAFE_METHODS and view.action != "delete_preview":
            return True
        return can_manage(request.user)


class ValuePermission(permissions.BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated)

    def has_object_permission(self, request, view, obj):
        if request.method in permissions.SAFE_METHODS:
            return True
        entity = entities.ENTITIES[obj.definition.entity_type]
        return entity.can_edit(request.user, getattr(obj, entity.key))


@extend_schema_view(list=extend_schema(parameters=[OpenApiParameter(
    "entity_type", OpenApiTypes.STR, enum=ENTITY_TYPE_VALUES,
    description="Only definitions for this object type. `asset` is the same as `product`, and `organization` the same "
                "as `product_type`.")]))
class CustomFieldDefinitionViewSet(DojoModelViewSet):
    serializer_class = CustomFieldDefinitionSerializer
    queryset = CustomFieldDefinition.objects.none()
    permission_classes = (DefinitionPermission,)
    filter_backends = ()

    def get_queryset(self):
        definitions = CustomFieldDefinition.objects.order_by("-created", "-id")
        raw = self.request.query_params.get("entity_type")
        if raw is None or self.action != "list":
            return definitions
        entity = entities.resolve(raw)
        if entity is None:
            raise ValidationError({"entity_type": [
                _("Invalid value for 'entity_type': %(value)s is not a valid identifier.") % {"value": raw}]})
        return definitions.filter(entity_type=entity.key)

    def perform_destroy(self, instance):
        services.delete_definition(instance)

    @extend_schema(methods=["GET"], responses={200: api_v2_serializers.DeletePreviewSerializer(many=True)})
    @action(detail=True, methods=["get"], filter_backends=[], suffix="List")
    def delete_preview(self, request, pk=None):
        """The field and its values a delete would remove, limited to values on records the user may view."""
        definition = self.get_object()
        rows = PreviewRows({"model": "CustomFieldDefinition", "id": definition.id, "name": str(definition)},
                           visible_values(request.user).filter(definition=definition).order_by("id"))
        page = self.paginate_queryset(rows)
        return self.get_paginated_response(api_v2_serializers.DeletePreviewSerializer(page, many=True).data)


class IntegerFilter(Filter):
    field_class = forms.IntegerField


class CustomFieldValueFilter(FilterSet):
    finding = IntegerFilter(field_name="finding_id", help_text="Only values on the finding with this id.")
    asset = IntegerFilter(field_name="product_id",
                          help_text="Only values on the Asset (Product) with this id; same as `product`.")
    product = IntegerFilter(field_name="product_id", help_text="Only values on the Asset (Product) with this id.")
    organization = IntegerFilter(field_name="product_type_id", help_text=(
        "Only values on the Organization (Product Type) with this id; same as `product_type`."))
    product_type = IntegerFilter(field_name="product_type_id",
                                 help_text="Only values on the Organization (Product Type) with this id.")
    engagement = IntegerFilter(field_name="engagement_id", help_text="Only values on the engagement with this id.")
    test = IntegerFilter(field_name="test_id", help_text="Only values on the test with this id.")
    risk_acceptance = IntegerFilter(field_name="risk_acceptance_id",
                                    help_text="Only values on the risk acceptance with this id.")

    class Meta:
        model = CustomFieldValue
        fields = ()


class CustomFieldValueViewSet(DojoModelViewSet):
    serializer_class = CustomFieldValueSerializer
    queryset = CustomFieldValue.objects.none()
    permission_classes = (ValuePermission,)
    filter_backends = (DjangoFilterBackend,)
    filterset_class = CustomFieldValueFilter

    def get_queryset(self):
        return visible_values(self.request.user).order_by("id")

    def _write(self, serializer):
        data = serializer.validated_data
        if not data["entity"].can_edit(self.request.user, data["record"]):
            raise PermissionDenied
        services.set_value(data["definition"], data["record"].pk, data["value"], data["value_options"])
        serializer.instance = CustomFieldValue.objects.get(definition=data["definition"],
                                                           **{f"{data['entity'].key}_id": data["record"].pk})

    def perform_create(self, serializer):
        self._write(serializer)

    def perform_update(self, serializer):
        self._write(serializer)
