from django_filters import CharFilter, FilterSet
from django_filters.rest_framework import DjangoFilterBackend
from rest_framework import permissions
from rest_framework.filters import OrderingFilter

from dojo.api_v2.views import DojoModelViewSet
from dojo.authorization.authorization import user_has_configuration_permission
from dojo.pro.workflow import services
from dojo.pro.workflow.api.serializers import MitigationPolicySerializer
from dojo.pro.workflow.models import MitigationPolicy

WRITE_PERMISSIONS = {
    "POST": "pro_workflow.add_mitigationpolicy",
    "PUT": "pro_workflow.change_mitigationpolicy",
    "PATCH": "pro_workflow.change_mitigationpolicy",
    "DELETE": "pro_workflow.delete_mitigationpolicy",
}


class MitigationPolicyPermission(permissions.BasePermission):

    """Any signed-in user reads policies (they are guidance); writes need the configuration permission, as on the UI."""

    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        if request.method in permissions.SAFE_METHODS:
            return True
        return user_has_configuration_permission(request.user, WRITE_PERMISSIONS.get(request.method, ""))


class MitigationPolicyFilter(FilterSet):
    title = CharFilter(field_name="title", lookup_expr="icontains")

    class Meta:
        model = MitigationPolicy
        fields = ("id", "title", "is_default")


class MitigationPolicyViewSet(DojoModelViewSet):
    serializer_class = MitigationPolicySerializer
    queryset = MitigationPolicy.objects.none()
    permission_classes = (MitigationPolicyPermission,)
    filter_backends = (DjangoFilterBackend, OrderingFilter)
    filterset_class = MitigationPolicyFilter
    ordering_fields = ("id", "title", "is_default", "created", "updated")

    def get_queryset(self):
        return MitigationPolicy.objects.order_by("id")

    def perform_create(self, serializer):
        policy = MitigationPolicy(**serializer.validated_data)
        services.save_policy(policy)
        serializer.instance = policy

    def perform_update(self, serializer):
        policy = serializer.instance
        for field, value in serializer.validated_data.items():
            setattr(policy, field, value)
        services.save_policy(policy)

    def perform_destroy(self, instance):
        services.delete_policy(instance)
