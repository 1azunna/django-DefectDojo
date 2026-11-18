import pghistory
from django.db import transaction
from django.utils.crypto import constant_time_compare
from django.utils.translation import gettext as _
from django_filters import CharFilter, FilterSet
from django_filters.rest_framework import DjangoFilterBackend
from rest_framework import permissions, status
from rest_framework.exceptions import NotFound
from rest_framework.filters import OrderingFilter
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from dojo.api_v2.views import DojoModelViewSet
from dojo.authorization import api_permissions
from dojo.authorization.authorization import user_has_configuration_permission
from dojo.finding.api.serializer import FindingSerializer
from dojo.finding.api.views import FindingViewSet
from dojo.finding.queries import get_authorized_findings
from dojo.models import Finding
from dojo.pro.archived import live
from dojo.pro.workflow import inline, services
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


class _StaleEdit(Exception):  # noqa: N818 -- control flow out of the transaction, never raised to callers

    def __init__(self, finding):
        super().__init__()
        self.finding = finding


class FindingInlineEditView(APIView):

    """
    PATCH /finding/<id>/inline-edit: save the in-place edits of the OSS finding page (Inline Editing).

    Body ``{"version": <token from the page>, "changes": {<field>: <value>}}`` with fields from
    inline.EDITABLE_FIELDS only. The finding must be one the user can view (404 otherwise), and the OSS API's rule for
    a finding PATCH applies (UserHasFindingPermission: edit). The row is locked and its version compared with the
    page's: a finding changed since the page loaded is never overwritten (409, naming who changed it and when). The
    OSS FindingSerializer validates the change and FindingViewSet.perform_update saves it (JIRA push included), so
    OSS's rules and its pghistory audit trail apply.
    """

    permission_classes = (IsAuthenticated, api_permissions.UserHasFindingPermission)

    def patch(self, request, finding_id):
        finding = live(get_authorized_findings("view", user=request.user)).filter(pk=finding_id).first()
        if finding is None:
            raise NotFound
        self.check_object_permissions(request, finding)
        version, changes = request.data.get("version"), request.data.get("changes")
        if not isinstance(version, str) or not isinstance(changes, dict) or not changes:
            return Response({"error": _("Send the page's version and at least one change.")},
                            status=status.HTTP_400_BAD_REQUEST)
        refused = sorted(set(changes) - set(inline.EDITABLE_FIELDS))
        if refused:
            return Response({"errors": {name: [_("This field cannot be changed in place.")] for name in refused}},
                            status=status.HTTP_400_BAD_REQUEST)
        try:
            with transaction.atomic(), pghistory.context(source="pro_inline_edit", fields=sorted(changes)):
                # Deleted after the permission check: the same 404 as a finding that was never there.
                locked = Finding.objects.filter(pk=finding.pk).select_for_update().first()
                if locked is None:
                    raise NotFound
                if not constant_time_compare(inline.version_token(locked), version):
                    raise _StaleEdit(locked)
                serializer = FindingSerializer(locked, data=changes, partial=True,
                                               context={"request": request, "view": self})
                if not serializer.is_valid():
                    return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
                FindingViewSet().perform_update(serializer)
        except _StaleEdit as stale:
            change = inline.last_change(stale.finding)
            return Response({
                "code": "finding_changed",
                "error": _("This finding was changed after the page loaded, so nothing was saved."),
                "changed_by": change["by"], "changed_at": change["at"],
                "version": inline.version_token(stale.finding),
            }, status=status.HTTP_409_CONFLICT)
        saved = Finding.objects.get(pk=finding.pk)
        return Response({"version": inline.version_token(saved), "values": inline.current_values(saved)})
