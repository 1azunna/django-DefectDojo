"""
The membership, group and global-role endpoints (R3a): ``dojo_groups``, ``dojo_group_members``, ``global_roles``,
``product_members``, ``product_groups``, ``product_type_members`` and ``product_type_groups``, with upstream's routes,
basenames, filters and JSON shapes (``dojo/api_v2`` before 0268, the commented registrations in ``dojo/urls.py``).

Shapes: a membership is ``{id, <parent>, <user|group>, role}`` (ids); a global role ``{id, user, group, role}``; a
group ``{id, name, description, users, social_provider, configuration_permissions}`` plus Pro's ``email``. As
upstream, the member endpoints have no PATCH (405) and a PUT changes only the role (upstream could also move the row;
here the parent and the user or group are fixed, so a move is a delete and an add).

Every rule lives in ``member_services``: these views parse, call it and map its errors to statuses (400, 403, 404).
Lists and detail routes show only what the caller may see (``member_services.visible_*``), so a row on an object they
cannot view is a 404; a parent, group or user field naming an object the caller cannot view is rejected exactly like
an id that does not exist. Everything is a 404 while RBAC mode is off.
"""
from django.utils.translation import gettext_lazy as _
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import extend_schema
from rest_framework import permissions, serializers, status
from rest_framework.decorators import action
from rest_framework.exceptions import NotFound
from rest_framework.response import Response

from dojo.api_v2.serializers import DeletePreviewSerializer
from dojo.api_v2.views import DojoModelViewSet
from dojo.pro.rbac import member_services, mode
from dojo.pro.rbac.models import (
    Dojo_Group,
    Dojo_Group_Member,
    Global_Role,
    GroupDetail,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
)

FIXED_MESSAGE = _("A membership's object and user or group cannot be changed: delete it and add a new one.")


def _request_user(serializer):
    request = serializer.context.get("request")
    return getattr(request, "user", None)


class _MembershipSerializer(serializers.ModelSerializer):

    """Upstream's ``fields = "__all__"`` shape; the parent and principal querysets follow what the caller may see."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        user = _request_user(self)
        if user is None:
            return
        kind = member_services.KINDS[self.Meta.model]
        self.fields[kind.parent_attr].queryset = member_services.parent_queryset(user, kind.parent_attr)
        if kind.principal_attr == "group":
            self.fields["group"].queryset = member_services.parent_queryset(user, "group")

    def validate(self, data):
        kind = member_services.KINDS[self.Meta.model]
        if self.instance is not None:
            for attr in (kind.parent_attr, kind.principal_attr):
                if attr in data and data[attr] != getattr(self.instance, attr):
                    raise serializers.ValidationError({attr: [FIXED_MESSAGE]})
        return data


def _membership_serializer(model):
    kind = member_services.KINDS[model]
    meta = type("Meta", (), {"model": model, "fields": ("id", kind.parent_attr, kind.principal_attr, "role")})
    return type(f"{model.__name__}Serializer", (_MembershipSerializer,), {"Meta": meta})


ProductMemberSerializer = _membership_serializer(Product_Member)
ProductGroupSerializer = _membership_serializer(Product_Group)
ProductTypeMemberSerializer = _membership_serializer(Product_Type_Member)
ProductTypeGroupSerializer = _membership_serializer(Product_Type_Group)
DojoGroupMemberSerializer = _membership_serializer(Dojo_Group_Member)


class GlobalRoleSerializer(serializers.ModelSerializer):
    class Meta:
        model = Global_Role
        fields = ("id", "user", "group", "role")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        user = _request_user(self)
        if user is not None:
            self.fields["group"].queryset = member_services.parent_queryset(user, "group")

    def validate(self, data):
        user = data.get("user", getattr(self.instance, "user", None))
        group = data.get("group", getattr(self.instance, "group", None))
        if user is None and group is None:
            msg = "Global_Role must have either user or group"
            raise serializers.ValidationError(msg)
        if user is not None and group is not None:
            msg = "Global_Role cannot have both user and group"
            raise serializers.ValidationError(msg)
        if self.instance is not None and (user != self.instance.user or group != self.instance.group):
            msg = "A global role's user or group cannot be changed: delete it and add a new one."
            raise serializers.ValidationError(msg)
        if data.get("role", getattr(self.instance, "role", None)) is None:
            raise serializers.ValidationError({"role": [_("This field is required.")]})
        return data


class DojoGroupSerializer(serializers.ModelSerializer):
    users = serializers.SerializerMethodField(help_text=_("Ids of the group's members"))
    configuration_permissions = serializers.ListField(
        child=serializers.IntegerField(), required=False,
        help_text=_("Ids of the Django configuration permissions the group's members get"))
    email = serializers.EmailField(required=False, allow_blank=True, help_text=_("Address for the weekly digest"))

    class Meta:
        model = Dojo_Group
        fields = ("id", "name", "description", "users", "social_provider", "configuration_permissions", "email")
        read_only_fields = ("social_provider",)
        # The name's uniqueness (case-insensitive) is checked by member_services under a lock.
        extra_kwargs = {"name": {"validators": []}}

    def get_users(self, obj) -> list[int]:
        return sorted(obj.members.values_list("user_id", flat=True))

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data["configuration_permissions"] = member_services.group_configuration_permission_ids(instance)
        detail = GroupDetail.objects.filter(group=instance).first()
        data["email"] = detail.email if detail else ""
        return data


class _RbacViewSet(DojoModelViewSet):
    permission_classes = (permissions.IsAuthenticated,)
    filter_backends = (DjangoFilterBackend,)

    def initial(self, request, *args, **kwargs):
        if not mode.enabled():
            raise NotFound
        super().initial(request, *args, **kwargs)

    def handle_exception(self, exc):
        if isinstance(exc, member_services.MembershipError):
            return Response({"detail": str(exc)}, status=exc.status)
        return super().handle_exception(exc)

    def _parse(self, instance=None, *, partial=False):
        serializer = self.get_serializer(instance, data=self.request.data, partial=partial)
        serializer.is_valid(raise_exception=True)
        return serializer.validated_data

    def _out(self, row, status_code=status.HTTP_200_OK):
        return Response(self.get_serializer(row).data, status=status_code)


class _MembershipViewSet(_RbacViewSet):
    model = None
    # Upstream offered no PATCH on these routes.
    http_method_names = ["get", "post", "put", "delete", "head", "options"]

    def get_queryset(self):
        return member_services.visible_memberships(self.request.user, self.model)

    def create(self, request, *args, **kwargs):
        kind = member_services.KINDS[self.model]
        data = self._parse()
        row = member_services.add_membership(request.user, self.model, data[kind.parent_attr],
                                             data[kind.principal_attr], data["role"])
        return self._out(row, status.HTTP_201_CREATED)

    def update(self, request, *args, **kwargs):
        row = self.get_object()
        data = self._parse(row)
        return self._out(member_services.change_membership_role(request.user, row, data["role"]))

    def destroy(self, request, *args, **kwargs):
        member_services.remove_membership(request.user, self.get_object())
        return Response(status=status.HTTP_204_NO_CONTENT)


class ProductMemberViewSet(_MembershipViewSet):
    model = Product_Member
    serializer_class = ProductMemberSerializer
    queryset = Product_Member.objects.none()
    filterset_fields = ["id", "product_id", "user_id"]


class ProductGroupViewSet(_MembershipViewSet):
    model = Product_Group
    serializer_class = ProductGroupSerializer
    queryset = Product_Group.objects.none()
    filterset_fields = ["id", "product_id", "group_id"]


class ProductTypeMemberViewSet(_MembershipViewSet):
    model = Product_Type_Member
    serializer_class = ProductTypeMemberSerializer
    queryset = Product_Type_Member.objects.none()
    filterset_fields = ["id", "product_type_id", "user_id"]


class ProductTypeGroupViewSet(_MembershipViewSet):
    model = Product_Type_Group
    serializer_class = ProductTypeGroupSerializer
    queryset = Product_Type_Group.objects.none()
    filterset_fields = ["id", "product_type_id", "group_id"]


class DojoGroupMemberViewSet(_MembershipViewSet):
    model = Dojo_Group_Member
    serializer_class = DojoGroupMemberSerializer
    queryset = Dojo_Group_Member.objects.none()
    filterset_fields = ["id", "group_id", "user_id"]


class GlobalRoleViewSet(_RbacViewSet):
    serializer_class = GlobalRoleSerializer
    queryset = Global_Role.objects.none()
    filterset_fields = ["id", "user", "group", "role"]

    def get_queryset(self):
        return member_services.visible_global_roles(self.request.user)

    def create(self, request, *args, **kwargs):
        data = self._parse()
        user, group = data.get("user"), data.get("group")
        existing = Global_Role.objects.filter(user=user) if user is not None else Global_Role.objects.filter(
            group=group)
        if existing.exists():
            return Response({"detail": "Global_Role already exists"}, status=status.HTTP_400_BAD_REQUEST)
        row = member_services.set_global_role(request.user, data["role"], user=user, group=group)
        return self._out(row, status.HTTP_201_CREATED)

    def update(self, request, *args, **kwargs):
        row = self.get_object()
        data = self._parse(row, partial=kwargs.get("partial", False))
        role = data.get("role", row.role)
        return self._out(member_services.set_global_role(request.user, role, user=row.user, group=row.group))

    def destroy(self, request, *args, **kwargs):
        member_services.remove_global_role(request.user, self.get_object())
        return Response(status=status.HTTP_204_NO_CONTENT)


class DojoGroupViewSet(_RbacViewSet):
    serializer_class = DojoGroupSerializer
    queryset = Dojo_Group.objects.none()
    filterset_fields = ["id", "name", "social_provider"]

    def get_queryset(self):
        return member_services.visible_groups(self.request.user)

    def create(self, request, *args, **kwargs):
        data = self._parse()
        group = member_services.create_group(
            request.user, name=data["name"], description=data.get("description") or "",
            email=data.get("email", ""), configuration_permissions=data.get("configuration_permissions"))
        return self._out(group, status.HTTP_201_CREATED)

    def update(self, request, *args, **kwargs):
        group = self.get_object()
        data = self._parse(group, partial=kwargs.get("partial", False))
        description = data.get("description")
        if "description" in data and description is None:
            description = ""
        group = member_services.update_group(
            request.user, group, name=data.get("name"), description=description, email=data.get("email"),
            configuration_permissions=data.get("configuration_permissions"))
        return self._out(group)

    def destroy(self, request, *args, **kwargs):
        member_services.delete_group(request.user, self.get_object())
        return Response(status=status.HTTP_204_NO_CONTENT)

    @extend_schema(methods=["GET"], responses={status.HTTP_200_OK: DeletePreviewSerializer(many=True)})
    @action(detail=True, methods=["get"], filter_backends=[], suffix="List")
    def delete_preview(self, request, pk=None):
        # A group holding an asset's or organization's only Owner grant cannot be deleted: say so instead of previewing.
        blockers = member_services.group_delete_blockers(self.get_object(), viewer=request.user)
        if blockers:
            return Response({"detail": " ".join(blockers)}, status=status.HTTP_400_BAD_REQUEST)
        return super().delete_preview(request, pk=pk)


# Upstream's routes and basenames (dojo/urls.py before 0268).
ROUTES = (
    ("dojo_groups", DojoGroupViewSet, "dojo_group"),
    ("dojo_group_members", DojoGroupMemberViewSet, "dojo_group_member"),
    ("global_roles", GlobalRoleViewSet, "global_role"),
    ("product_members", ProductMemberViewSet, "product_member"),
    ("product_groups", ProductGroupViewSet, "product_group"),
    ("product_type_members", ProductTypeMemberViewSet, "product_type_member"),
    ("product_type_groups", ProductTypeGroupViewSet, "product_type_group"),
)
