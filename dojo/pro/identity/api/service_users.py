"""
/api/v2/service_users/ (P4 4.1), Pro's contract where the fork has the feature: list, create, retrieve, PATCH, delete
and regenerate_token, plus the fork's revoke_token. The token appears only in the response to a create or a regenerate.
Superusers only, as the page. Memberships are not fields here: a service user is added to an Organization's or Asset's
authorized users through the same OSS pages and endpoints as any user.
"""
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_filters import BooleanFilter, FilterSet
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import extend_schema
from rest_framework import mixins, permissions, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.filters import OrderingFilter, SearchFilter
from rest_framework.response import Response

from dojo.pro.identity import service_users
from dojo.pro.identity.constants import SERVICE_DEFAULT_EXPIRY_DAYS, SERVICE_EXPIRY_CHOICES
from dojo.pro.identity.models import ServiceUser

EXPIRY_FIELD_HELP = _("Token lifetime in days: 30, 60, 90 or 180, or null for No Expiration.")


class CanManageServiceUsers(permissions.BasePermission):
    def has_permission(self, request, view):
        return service_users.can_manage(request.user)


class ServiceUserSerializer(serializers.ModelSerializer):

    """One service user. ``token`` appears only in the response to a create or a regenerate."""

    user_id = serializers.IntegerField(read_only=True, help_text=_("The user this service user authenticates as"))
    kind = serializers.SerializerMethodField(help_text=_("Always token: the fork has no Group Automation identities"))
    group = serializers.SerializerMethodField()
    username = serializers.CharField(source="user.username", read_only=True)
    display_name = serializers.SerializerMethodField()
    is_active = serializers.BooleanField(source="user.is_active", read_only=True)
    status = serializers.SerializerMethodField()
    global_role = serializers.SerializerMethodField()
    token_prefix = serializers.SerializerMethodField(
        help_text=_("The leading characters of the token, shown so admins can recognize it"))
    token_issued_by = serializers.SlugRelatedField(slug_field="username", read_only=True)
    created_by = serializers.SlugRelatedField(slug_field="username", read_only=True)

    class Meta:
        model = ServiceUser
        fields = ("id", "user_id", "kind", "group", "username", "label", "display_name", "description", "is_active",
                  "status", "global_role", "token_prefix", "token_issued_at", "token_issued_by", "expires_in_days",
                  "expires_at", "last_used_at", "last_used_ip", "created_by", "created_at", "updated_at")
        read_only_fields = fields

    def get_kind(self, obj) -> str:
        return "token"

    def get_group(self, obj) -> dict | None:
        return None

    def get_global_role(self, obj) -> dict | None:
        return None

    def get_display_name(self, obj) -> str:
        return f"{obj.label} ({obj.user.username})"

    def get_status(self, obj) -> str:
        return str(service_users.STATUS_LABELS[service_users.status_of(obj)])

    def get_token_prefix(self, obj) -> str:
        return service_users.token_prefix(obj)


class ServiceUserTokenSerializer(ServiceUserSerializer):
    token = serializers.SerializerMethodField(help_text=_("The token, returned once. It is not stored."))

    class Meta(ServiceUserSerializer.Meta):
        fields = (*ServiceUserSerializer.Meta.fields, "token")
        read_only_fields = fields

    def get_token(self, obj) -> str:
        return self.context["token"]


class _ExpiryField(serializers.ChoiceField):
    def __init__(self, **kwargs):
        super().__init__(choices=[*SERVICE_EXPIRY_CHOICES], allow_null=True, help_text=EXPIRY_FIELD_HELP, **kwargs)


class ServiceUserCreateSerializer(serializers.Serializer):
    label = serializers.CharField(max_length=150)
    username = serializers.CharField(max_length=150)
    description = serializers.CharField(required=False, allow_blank=True, default="")
    expires_in_days = _ExpiryField(required=False, default=SERVICE_DEFAULT_EXPIRY_DAYS)


class ServiceUserUpdateSerializer(serializers.Serializer):
    label = serializers.CharField(max_length=150, required=False)
    description = serializers.CharField(required=False, allow_blank=True)
    expires_in_days = _ExpiryField(required=False)
    is_active = serializers.BooleanField(required=False)


class ServiceUserFilter(FilterSet):
    is_active = BooleanFilter(field_name="user__is_active")
    expired = BooleanFilter(method="filter_expired", label=_("Expired"))

    class Meta:
        model = ServiceUser
        fields = ("is_active",)

    def filter_expired(self, queryset, name, value):
        expired = Q(expires_at__isnull=False, expires_at__lte=timezone.now())
        return queryset.filter(expired) if value else queryset.exclude(expired)


@extend_schema(description="API-only service users. The token is returned once, by create and by regenerate_token.")
class ServiceUserViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.DestroyModelMixin,
                         viewsets.GenericViewSet):
    serializer_class = ServiceUserSerializer
    queryset = ServiceUser.objects.none()
    permission_classes = (permissions.IsAuthenticated, CanManageServiceUsers)
    filter_backends = (DjangoFilterBackend, SearchFilter, OrderingFilter)
    filterset_class = ServiceUserFilter
    search_fields = ("label", "user__username", "description")
    ordering_fields = ("label", "expires_at", "last_used_at", "created_at", "id")
    http_method_names = ["get", "post", "patch", "delete", "head", "options"]

    def get_queryset(self):
        return ServiceUser.objects.select_related("user", "created_by", "token_issued_by").order_by("label", "id")

    def _token_response(self, service_user, token, status_code):
        return Response(ServiceUserTokenSerializer(service_user, context={"token": token}).data, status=status_code)

    @extend_schema(request=ServiceUserCreateSerializer, responses={201: ServiceUserTokenSerializer})
    def create(self, request, *args, **kwargs):
        data = ServiceUserCreateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        try:
            service_user, token = service_users.create(acting_user=request.user, **data.validated_data)
        except service_users.ServiceUserError as error:
            raise serializers.ValidationError({"detail": str(error)}) from error
        return self._token_response(service_user, token, status.HTTP_201_CREATED)

    @extend_schema(request=ServiceUserUpdateSerializer, responses={200: ServiceUserSerializer})
    def partial_update(self, request, *args, **kwargs):
        service_user = self.get_object()
        data = ServiceUserUpdateSerializer(data=request.data, partial=True)
        data.is_valid(raise_exception=True)
        try:
            service_users.update(service_user, acting_user=request.user, **data.validated_data)
        except service_users.ServiceUserError as error:
            raise serializers.ValidationError({"detail": str(error)}) from error
        return Response(ServiceUserSerializer(self.get_queryset().get(pk=service_user.pk)).data)

    def destroy(self, request, *args, **kwargs):
        try:
            service_users.delete(self.get_object(), acting_user=request.user)
        except service_users.ServiceUserError as error:
            return Response({"detail": str(error)}, status=status.HTTP_409_CONFLICT)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @extend_schema(request=None, responses={200: ServiceUserTokenSerializer})
    @action(detail=True, methods=["post"])
    def regenerate_token(self, request, pk=None):
        service_user = self.get_object()
        token = service_users.regenerate(service_user, acting_user=request.user)
        return self._token_response(service_user, token, status.HTTP_200_OK)

    @extend_schema(request=None, responses={200: ServiceUserSerializer})
    @action(detail=True, methods=["post"])
    def revoke_token(self, request, pk=None):
        service_user = self.get_object()
        service_users.revoke(service_user, acting_user=request.user)
        return Response(ServiceUserSerializer(service_user).data)
