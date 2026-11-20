"""
/api/v2/roles/ (R2), Pro's contract: list and retrieve, create, PATCH, ``permissions_catalog``, ``{id}/clone/``,
DELETE with ``?reassign_to=`` and ``{id}/history/``. Reads for any authenticated user; writes for superusers and
built-in global Owners (``services.can_manage_roles``). Everything is a 404 while RBAC mode is off.
"""
from django.utils.translation import gettext_lazy as _
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import permissions, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import NotFound
from rest_framework.response import Response

from dojo.pro.rbac import catalog, mode, services
from dojo.pro.rbac.models import Role


class PermissionItemSerializer(serializers.Serializer):
    permission = serializers.IntegerField(help_text=_("An OSS Permissions id from the permissions catalog"))
    scope = serializers.ChoiceField(choices=((1, "object"), (2, "global")), required=False,
                                    help_text=_("1 object, 2 global; defaults to the id's own scope"))


class RoleSerializer(serializers.Serializer):

    """One role in Pro's shape; ``global_user_count`` counts users holding it as a global role (never who)."""

    id = serializers.IntegerField(read_only=True)
    name = serializers.CharField(read_only=True)
    description = serializers.CharField(read_only=True, allow_null=True)
    is_owner = serializers.BooleanField(read_only=True)
    is_owner_tier = serializers.BooleanField(read_only=True)
    is_system = serializers.BooleanField(read_only=True)
    cloned_from = serializers.IntegerField(read_only=True, allow_null=True)
    global_user_count = serializers.IntegerField(read_only=True)
    permissions = PermissionItemSerializer(many=True, read_only=True)

    def to_representation(self, instance):
        counts = self.context.get("user_counts")
        if counts is None:
            counts = services.global_user_counts([instance.pk])
        return services.describe(instance, counts)


class RoleWriteSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=services.NAME_MAX_LENGTH)
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, default="")
    permissions = PermissionItemSerializer(many=True, required=False, default=list)


class RoleHistoryEntrySerializer(serializers.Serializer):
    at = serializers.DateTimeField()
    user = serializers.DictField(allow_null=True)
    action = serializers.CharField()
    name = serializers.CharField(allow_null=True)
    description = serializers.CharField(allow_null=True)
    added = PermissionItemSerializer(many=True)
    removed = PermissionItemSerializer(many=True)


def _error(error):
    return Response({"detail": str(error)}, status=error.status)


class RoleViewSet(viewsets.GenericViewSet):
    serializer_class = RoleSerializer
    queryset = Role.objects.none()
    permission_classes = (permissions.IsAuthenticated,)
    http_method_names = ["get", "post", "patch", "delete", "head", "options"]

    def initial(self, request, *args, **kwargs):
        if not mode.enabled():
            raise NotFound
        super().initial(request, *args, **kwargs)

    def get_queryset(self):
        return services.roles_queryset(self.request.query_params.get("search", ""))

    def _out(self, roles):
        counts = services.global_user_counts([role.pk for role in roles])
        return RoleSerializer(roles, many=True, context={"user_counts": counts}).data

    def _one(self, role, status_code=status.HTTP_200_OK):
        role = services.roles_queryset().get(pk=role.pk)
        return Response(RoleSerializer(role).data, status=status_code)

    @extend_schema(parameters=[OpenApiParameter("search", OpenApiTypes.STR, description="Name or description")])
    def list(self, request, *args, **kwargs):
        page = self.paginate_queryset(self.get_queryset())
        if page is not None:
            return self.get_paginated_response(self._out(page))
        return Response(self._out(list(self.get_queryset())))

    def retrieve(self, request, *args, **kwargs):
        return self._one(self.get_object())

    def _write_data(self, request, *, partial):
        data = RoleWriteSerializer(data=request.data, partial=partial)
        data.is_valid(raise_exception=True)
        values = dict(data.validated_data)
        if "description" in values and values["description"] is None:
            values["description"] = ""
        if "permissions" in values:
            values["permissions"] = [dict(item) for item in values["permissions"]]
        return values

    @extend_schema(request=RoleWriteSerializer, responses={201: RoleSerializer})
    def create(self, request, *args, **kwargs):
        values = self._write_data(request, partial=False)
        try:
            role = services.create_role(request.user, **values)
        except services.RoleError as error:
            return _error(error)
        return self._one(role, status.HTTP_201_CREATED)

    @extend_schema(request=RoleWriteSerializer, responses={200: RoleSerializer})
    def partial_update(self, request, *args, **kwargs):
        role = self.get_object()
        values = self._write_data(request, partial=True)
        try:
            role = services.update_role(request.user, role, **values)
        except services.RoleError as error:
            return _error(error)
        return self._one(role)

    @extend_schema(parameters=[OpenApiParameter("reassign_to", OpenApiTypes.INT,
                                                description="Role to move the deleted role's holders to; required "
                                                            "when the role is in use")],
                   responses={204: None})
    def destroy(self, request, *args, **kwargs):
        role = self.get_object()
        reassign_to = request.query_params.get("reassign_to")
        if reassign_to not in {None, ""}:
            try:
                reassign_to = int(reassign_to)
            except ValueError:
                return Response({"detail": "reassign_to must be a role id."}, status=status.HTTP_400_BAD_REQUEST)
        else:
            reassign_to = None
        try:
            services.delete_role(request.user, role, reassign_to=reassign_to)
        except services.RoleError as error:
            return _error(error)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @extend_schema(responses={200: OpenApiTypes.OBJECT})
    @action(detail=False, methods=["get"])
    def permissions_catalog(self, request):
        return Response(catalog.catalog())

    @extend_schema(request=None, responses={201: RoleSerializer})
    @action(detail=True, methods=["post"])
    def clone(self, request, pk=None):
        try:
            role = services.clone_role(request.user, self.get_object())
        except services.RoleError as error:
            return _error(error)
        return self._one(role, status.HTTP_201_CREATED)

    @extend_schema(responses={200: RoleHistoryEntrySerializer(many=True)})
    @action(detail=True, methods=["get"])
    def history(self, request, pk=None):
        entries = services.history_for_display(self.get_object())
        return Response({"count": len(entries), "results": RoleHistoryEntrySerializer(entries, many=True).data})
