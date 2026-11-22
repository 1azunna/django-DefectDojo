"""
/api/v2/regulatory_profiles/ (Pro's v2 route; list, create, retrieve, update, partial update, delete).

Every request answers 403 "Regulatory profiles are not enabled." until a superuser turns Regulatory Profiles or PCI
DSS on; the fields follow the switches that are on (``regulatory.editable_fields``). Profiles are
listed and read where their asset can be viewed (others are a 404), and created, changed or deleted where the asset
can be edited (403 otherwise). Writes go through ``regulatory.save_profile``, the same path as the asset page.
"""
from django.core.exceptions import ValidationError as DjangoValidationError
from django_filters import NumberFilter
from django_filters.rest_framework import DjangoFilterBackend, FilterSet
from rest_framework import permissions
from rest_framework.exceptions import PermissionDenied
from rest_framework.serializers import ValidationError

from dojo.api_v2.views import DojoModelViewSet
from dojo.pro.compliance import regulatory
from dojo.pro.compliance.api.serializers import RegulatoryProfileSerializer
from dojo.pro.compliance.constants import PROFILES_DISABLED
from dojo.pro.compliance.models import ComplianceSettings, RegulatoryProfile


class RegulatoryProfilePermission(permissions.BasePermission):
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        if not regulatory.available():
            raise PermissionDenied(PROFILES_DISABLED)
        return True

    def has_object_permission(self, request, view, obj):
        if request.method in permissions.SAFE_METHODS:
            return True
        return regulatory.can_edit(request.user, obj.product)


class RegulatoryProfileFilter(FilterSet):
    product = NumberFilter(field_name="product_id", help_text="Only the profile of the asset (product) with this id.")

    class Meta:
        model = RegulatoryProfile
        fields = ()


class RegulatoryProfileViewSet(DojoModelViewSet):
    serializer_class = RegulatoryProfileSerializer
    queryset = RegulatoryProfile.objects.none()
    permission_classes = (RegulatoryProfilePermission,)
    filter_backends = (DjangoFilterBackend,)
    filterset_class = RegulatoryProfileFilter

    def get_queryset(self):
        return (regulatory.visible_profiles(self.request.user)
                .select_related("product", "pci_scope_confirmed_by").order_by("id"))

    def get_serializer_context(self):
        return {**super().get_serializer_context(), "compliance_settings": ComplianceSettings.load()}

    def _save(self, serializer, product):
        if not regulatory.can_edit(self.request.user, product):
            raise PermissionDenied
        values = {name: value for name, value in serializer.validated_data.items() if name != "product"}
        try:
            serializer.instance = regulatory.save_profile(product, values, self.request.user)
        except DjangoValidationError as error:
            raise ValidationError(error.message_dict) from error

    def perform_create(self, serializer):
        self._save(serializer, serializer.validated_data["product"])

    def perform_update(self, serializer):
        self._save(serializer, serializer.instance.product)
