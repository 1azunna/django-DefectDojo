"""
Pro's Universal Parser API (``/api/v2/pro_universal_parsers/``): the only API through which these scan types import
(owner decision 2026-11-29; ``/api/v2/import-scan/`` refuses them as unknown scan types).

List and retrieve follow Pro's ``universal_parser_configs`` contract. Every action needs a ``pro_ingest``
configuration permission; an import also needs the import permission on its target, and a target the user cannot
import into is refused with the same 403 whether or not it exists.
"""
import json

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.utils.translation import gettext as _
from drf_spectacular.utils import extend_schema, extend_schema_field, inline_serializer
from rest_framework import mixins, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.models import SEVERITY_CHOICES, Engagement, Test
from dojo.pro.ingest import services
from dojo.pro.ingest.constants import ADD_PERMISSION, CHANGE_PERMISSION, FILE_TYPES, MAX_SAMPLE_BYTES, VIEW_PERMISSION
from dojo.pro.ingest.models import UniversalParser
from dojo.pro.ingest.parsing import DefinitionError, IngestFileError, ParserSpec, supported_fields_contract


class MappingSerializer(serializers.Serializer):
    defectdojo_field = serializers.CharField(max_length=64)
    query_path = serializers.CharField(max_length=500, trim_whitespace=False)
    scan_file_field = serializers.CharField(max_length=255, required=False, allow_blank=True)


class UniversalParserSerializer(serializers.ModelSerializer):
    scan_type = serializers.CharField(read_only=True)
    test_type_id = serializers.IntegerField(read_only=True)
    mappings = serializers.SerializerMethodField()

    class Meta:
        model = UniversalParser
        fields = ("id", "label", "active", "file_type", "scan_type", "test_type_id", "records_path", "static_tool",
                  "dynamic_tool", "soc", "created_at", "mappings")
        read_only_fields = fields

    @extend_schema_field(MappingSerializer(many=True))
    def get_mappings(self, obj):
        return [mapping.as_dict() for mapping in obj.mappings.all()]


class UniversalParserCreateSerializer(serializers.Serializer):
    label = serializers.CharField(max_length=100)
    file_type = serializers.ChoiceField(choices=FILE_TYPES)
    records_path = serializers.CharField(max_length=500, required=False, allow_blank=True, default="")
    static_tool = serializers.BooleanField(required=False, default=False)
    dynamic_tool = serializers.BooleanField(required=False, default=False)
    soc = serializers.BooleanField(required=False, default=False)
    mappings = MappingSerializer(many=True)


class MappingsUpdateSerializer(serializers.Serializer):
    mappings = MappingSerializer(many=True)
    acknowledge_identity_change = serializers.BooleanField(required=False, default=False)


class PreviewSerializer(serializers.Serializer):
    file = serializers.FileField()
    file_type = serializers.ChoiceField(choices=FILE_TYPES)
    records_path = serializers.CharField(max_length=500, required=False, allow_blank=True, default="")
    mappings = serializers.CharField(help_text="The mappings as a JSON array (multipart form field).")


class ImportSerializer(serializers.Serializer):
    file = serializers.FileField()
    engagement = serializers.IntegerField(required=False, min_value=1, help_text="Import into a new test.")
    test = serializers.IntegerField(required=False, min_value=1, help_text="Reimport into this test.")
    minimum_severity = serializers.ChoiceField(choices=SEVERITY_CHOICES, required=False, default="Info")
    close_old_findings = serializers.BooleanField(required=False, allow_null=True, default=None)
    version = serializers.CharField(required=False, allow_blank=True, max_length=100)

    def validate(self, attrs):
        if ("engagement" in attrs) == ("test" in attrs):
            raise ValidationError(_("Give an engagement to import into, or a test to reimport into."))
        return attrs


IMPORT_RESULT = inline_serializer("UniversalParserImportResult", {
    "test_id": serializers.IntegerField(), "engagement_id": serializers.IntegerField(),
    "new": serializers.IntegerField(), "closed": serializers.IntegerField(),
    "reactivated": serializers.IntegerField(), "untouched": serializers.IntegerField()})


def _definition_error(exc: DefinitionError) -> ValidationError:
    return ValidationError({key: [str(message) for message in messages] for key, messages in exc.errors.items()})


class UniversalParserViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):

    """Universal Parser definitions; preview and import run the definition over an uploaded file."""

    permission_classes = (IsAuthenticated,)
    serializer_class = UniversalParserSerializer
    parser_classes = (JSONParser, MultiPartParser, FormParser)
    queryset = UniversalParser.objects.none()

    PERMISSIONS = {"create": ADD_PERMISSION, "mappings": CHANGE_PERMISSION}

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not user_has_configuration_permission(request.user, self.PERMISSIONS.get(self.action, VIEW_PERMISSION)):
            raise PermissionDenied

    def get_queryset(self):
        return UniversalParser.objects.prefetch_related("mappings").order_by("id")

    @extend_schema(request=UniversalParserCreateSerializer, responses={201: UniversalParserSerializer})
    def create(self, request):
        data = UniversalParserCreateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        values = data.validated_data
        try:
            parser = services.create_parser(
                label=values["label"], file_type=values["file_type"], records_path=values["records_path"],
                flags={flag: values[flag] for flag in services.FLAGS}, mappings=[dict(m) for m in values["mappings"]],
                user=request.user)
        except DefinitionError as exc:
            raise _definition_error(exc) from exc
        return Response(UniversalParserSerializer(parser).data, status=status.HTTP_201_CREATED)

    @extend_schema(request=None, responses={200: inline_serializer("UniversalParserSupportedFields", {
        "title": serializers.DictField()})})
    @action(detail=False, methods=["get"], url_path="supported_fields")
    def supported_fields(self, request):
        return Response(supported_fields_contract())

    @extend_schema(request={"multipart/form-data": PreviewSerializer}, responses={200: inline_serializer(
        "UniversalParserPreview", {"total": serializers.IntegerField(), "shown": serializers.IntegerField(),
                                   "findings": serializers.ListField(child=serializers.DictField())})})
    @action(detail=False, methods=["post"])
    def preview(self, request):
        data = PreviewSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        values = data.validated_data
        if values["file"].size > MAX_SAMPLE_BYTES:
            raise ValidationError({"file": [_("The sample file is larger than 2 MB.")]})
        try:
            mappings = json.loads(values["mappings"])
            spec = ParserSpec.build(label="preview", file_type=values["file_type"],
                                    records_path=values["records_path"], mappings=mappings, check_label=False)
            return Response(services.preview(spec, services.read_upload(values["file"], MAX_SAMPLE_BYTES)))
        except RecursionError as exc:
            raise ValidationError({"mappings": [_("The mappings are not valid JSON.")]}) from exc
        except ValueError as exc:
            if isinstance(exc, DefinitionError):
                raise _definition_error(exc) from exc
            raise ValidationError({"file": [str(exc)]} if isinstance(exc, IngestFileError) else
                                  {"mappings": [_("The mappings are not valid JSON.")]}) from exc

    @extend_schema(request=MappingsUpdateSerializer, responses={200: UniversalParserSerializer})
    @action(detail=True, methods=["post"])
    def mappings(self, request, pk=None):
        parser = self.get_object()
        data = MappingsUpdateSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        try:
            services.update_mappings(parser, [dict(m) for m in data.validated_data["mappings"]], user=request.user,
                                     acknowledge_identity_change=data.validated_data["acknowledge_identity_change"])
        except DefinitionError as exc:
            raise _definition_error(exc) from exc
        except services.IdentityChangeError as exc:
            return Response({"detail": str(exc), "changed_fields": exc.changed_fields},
                            status=status.HTTP_409_CONFLICT)
        return Response(UniversalParserSerializer(self.get_queryset().get(pk=parser.pk)).data)

    @extend_schema(request={"multipart/form-data": ImportSerializer}, responses={201: IMPORT_RESULT})
    @action(detail=True, methods=["post"], url_path="import")
    def import_scan(self, request, pk=None):
        parser = self.get_object()
        data = ImportSerializer(data=request.data)
        data.is_valid(raise_exception=True)
        values = data.validated_data
        if not parser.active:  # decided before any target is looked up, so the answer never depends on hidden ids
            raise ValidationError({"detail": [str(services.INACTIVE)]})
        denied = PermissionDenied(_("You are not authorized to import findings into this target."))
        engagement = test = None
        if "test" in values:
            test = Test.objects.select_related("engagement__product").filter(pk=values["test"]).first()
            if test is None:
                raise denied
        else:
            engagement = Engagement.objects.select_related("product").filter(pk=values["engagement"]).first()
            if engagement is None:
                raise denied
        try:
            result = services.import_file(
                parser, user=request.user, scan_file=values["file"], engagement=engagement, test=test,
                minimum_severity=values["minimum_severity"], close_old_findings=values["close_old_findings"],
                version=values.get("version") or None)
        except (services.ImportDeniedError, DjangoPermissionDenied) as exc:
            raise denied from exc
        except (services.IngestError, IngestFileError) as exc:
            raise ValidationError({"detail": [str(exc)]}) from exc
        return Response({"test_id": result.test.id, "engagement_id": result.test.engagement_id, "new": result.new,
                         "closed": result.closed, "reactivated": result.reactivated, "untouched": result.untouched},
                        status=status.HTTP_201_CREATED)
