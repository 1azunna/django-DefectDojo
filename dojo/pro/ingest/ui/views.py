"""
Universal Parser pages (connectors-import.md "Universal Parser"): thin views over ``dojo.pro.ingest.services``.

Every route needs a ``pro_ingest`` configuration permission (``user_is_configuration_authorized``): view for the list,
inspection, preview and the import page, add for the new-parser wizard, change for editing, impact and
activation. The import also needs the import permission on its target, re-checked by the service. Inspection and
preview read the uploaded file in memory and write nothing; the file is never stored.
"""
import json
import logging
from urllib.parse import urlencode

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods, require_POST

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.pro.ingest import services
from dojo.pro.ingest.constants import (
    ADD_PERMISSION,
    CHANGE_PERMISSION,
    FILE_TYPES,
    IDENTITY_WARNING,
    MAX_SAMPLE_BYTES,
    PAGE_SIZE,
    PREVIEW_LIMIT,
    SCAN_TYPE_PREFIX,
    VIEW_PERMISSION,
)
from dojo.pro.ingest.models import UniversalParser
from dojo.pro.ingest.parsing import DefinitionError, IngestFileError, ParserSpec, inspect, supported_fields_contract
from dojo.pro.ingest.ui.forms import UniversalParserImportForm

logger = logging.getLogger(__name__)

SORTS = {"id": "id", "label": "label", "active": "active", "file_type": "file_type", "scan_type": "label",
         "created": "created_at"}
REVISIONS_SHOWN = 10


def _error(message, status=400, **extra):
    return JsonResponse({"error": str(message), **extra}, status=status)


def _definition_error(exc: DefinitionError):
    return JsonResponse({"error": str(exc), "errors": {k: [str(m) for m in v] for k, v in exc.errors.items()}},
                        status=400)


def _json_body(request) -> dict:
    try:
        body = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError, RecursionError):
        return {}
    return body if isinstance(body, dict) else {}


def _sample(request) -> bytes:
    upload = request.FILES.get("file")
    if upload is None:
        raise IngestFileError(_("Choose a scan file."))
    if upload.size > MAX_SAMPLE_BYTES:
        raise IngestFileError(_("The sample file is larger than 2 MB."))
    return upload.read(MAX_SAMPLE_BYTES + 1)


def _wizard_context(request, parser=None):
    return {
        "parser": parser,
        "supported_fields": supported_fields_contract(),
        "file_types": FILE_TYPES,
        "scan_type_prefix": SCAN_TYPE_PREFIX,
        "preview_limit": PREVIEW_LIMIT,
        "identity_warning": IDENTITY_WARNING,
        "can_change": user_has_configuration_permission(request.user, CHANGE_PERMISSION),
        "config": {
            "mode": "edit" if parser else "new",
            "inspect_url": reverse("pro_universal_parser_inspect"),
            "preview_url": reverse("pro_universal_parser_preview"),
            "submit_url": reverse("pro_universal_parser", args=[parser.id]) if parser else
            reverse("pro_universal_parser_new"),
            "impact_url": reverse("pro_universal_parser_impact", args=[parser.id]) if parser else "",
            "list_url": reverse("pro_universal_parsers"),
            "file_type": parser.file_type if parser else "",
            "records_path": parser.records_path if parser else "",
            "mappings": [m.as_dict() for m in parser.mappings.all()] if parser else [],
        },
    }


@require_http_methods(["GET", "HEAD"])
@user_is_configuration_authorized(VIEW_PERMISSION)
def parsers(request):
    search = (request.GET.get("q") or "").strip()[:200]
    order = request.GET.get("o") or "id"
    field = SORTS.get(order.lstrip("-"), "id")
    descending = order.startswith("-")
    queryset = UniversalParser.objects.order_by(f"-{field}" if descending else field, "id")
    if search:
        label = search[len(SCAN_TYPE_PREFIX):] if search.lower().startswith(SCAN_TYPE_PREFIX.lower()) else search
        queryset = queryset.filter(Q(label__icontains=label) | Q(file_type__iexact=search))
    page = Paginator(queryset.only("id", "label", "active", "file_type", "created_at"), PAGE_SIZE).get_page(
        request.GET.get("page"))
    kept = {key: value for key, value in (("q", search), ("o", order if order != "id" else "")) if value}
    extra = f"&{urlencode(kept)}" if kept else ""
    return render(request, "pro/ingest/universal_parsers.html", {
        "page": page, "search": search, "order": order, "extra": extra,
        "can_add": user_has_configuration_permission(request.user, ADD_PERMISSION),
        "can_change": user_has_configuration_permission(request.user, CHANGE_PERMISSION),
        "sort_columns": (("id", _("ID")), ("label", _("Label")), ("active", _("Active")),
                         ("file_type", _("File Type")), ("scan_type", _("Scan Type")), ("created", _("Created"))),
    })


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(ADD_PERMISSION)
def new_parser(request):
    if request.method == "GET":
        return render(request, "pro/ingest/universal_parser_wizard.html", _wizard_context(request))
    body = _json_body(request)
    try:
        parser = services.create_parser(
            label=body.get("label"), file_type=body.get("file_type"), records_path=body.get("records_path") or "",
            flags={flag: body.get(flag) is True for flag in services.FLAGS}, mappings=body.get("mappings"),
            user=request.user)
    except DefinitionError as exc:
        return _definition_error(exc)
    messages.success(request, _("Universal Parser %(label)s created. Its scan type is %(scan_type)s.")
                     % {"label": parser.label, "scan_type": parser.scan_type})
    return JsonResponse({"id": parser.id, "url": reverse("pro_universal_parser", args=[parser.id])}, status=201)


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(CHANGE_PERMISSION)
def edit_parser(request, pid):
    parser = get_object_or_404(UniversalParser.objects.select_related("test_type"), pk=pid)
    if request.method == "GET":
        context = _wizard_context(request, parser)
        context["revisions"] = list(parser.revisions.select_related("saved_by")[:REVISIONS_SHOWN])
        return render(request, "pro/ingest/universal_parser_wizard.html", context)
    body = _json_body(request)
    try:
        revision = services.update_mappings(parser, body.get("mappings"), user=request.user,
                                            acknowledge_identity_change=body.get("acknowledge_identity_change") is True)
    except DefinitionError as exc:
        return _definition_error(exc)
    except services.IdentityChangeError as exc:
        return _error(exc, status=409, changed_fields=exc.changed_fields)
    messages.success(request, _("Field mappings saved as revision %(number)s.") % {"number": revision.number})
    return JsonResponse({"revision": revision.number, "identity_change": revision.identity_change,
                         "url": reverse("pro_universal_parser", args=[parser.id])})


@require_POST
@user_is_configuration_authorized(VIEW_PERMISSION)
def inspect_file(request):
    try:
        return JsonResponse(inspect(_sample(request), request.POST.get("file_type")))
    except IngestFileError as exc:
        return _error(exc)


@require_POST
@user_is_configuration_authorized(VIEW_PERMISSION)
def preview(request):
    try:
        mappings = json.loads(request.POST.get("mappings") or "[]")
    except (ValueError, RecursionError):
        return _error(_("The mappings are not valid JSON."))
    try:
        spec = ParserSpec.build(label="preview", file_type=request.POST.get("file_type"),
                                records_path=request.POST.get("records_path") or "", mappings=mappings,
                                static_tool=request.POST.get("static_tool") == "true",
                                dynamic_tool=request.POST.get("dynamic_tool") == "true", check_label=False)
        return JsonResponse(services.preview(spec, _sample(request)))
    except DefinitionError as exc:
        return _definition_error(exc)
    except IngestFileError as exc:
        return _error(exc)


@require_POST
@user_is_configuration_authorized(CHANGE_PERMISSION)
def impact(request, pid):
    parser = get_object_or_404(UniversalParser, pk=pid)
    try:
        return JsonResponse(services.impact(parser, _json_body(request).get("mappings"), request.user))
    except DefinitionError as exc:
        return _definition_error(exc)


@require_POST
@user_is_configuration_authorized(CHANGE_PERMISSION)
def toggle(request, pid):
    parser = get_object_or_404(UniversalParser, pk=pid)
    services.set_active(parser, active=not parser.active)
    if parser.active:
        messages.success(request, _("Universal Parser %(label)s activated.") % {"label": parser.label})
    else:
        messages.success(request, _("Universal Parser %(label)s deactivated. Existing tests keep their findings.")
                         % {"label": parser.label})
    return redirect("pro_universal_parsers")


@require_http_methods(["GET", "POST"])
@user_is_configuration_authorized(VIEW_PERMISSION)
def import_view(request, pid):
    parser = get_object_or_404(UniversalParser.objects.select_related("test_type"), pk=pid)
    form = UniversalParserImportForm(request.POST or None, request.FILES or None, parser=parser)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        try:
            result = services.import_file(
                parser, user=request.user, scan_file=data["file"], engagement=data.get("engagement"),
                test=data.get("test"), minimum_severity=data["minimum_severity"],
                close_old_findings=data["close_old_findings"] if data.get("test") else False,
                version=data.get("version") or None)
        except (services.IngestError, IngestFileError) as exc:
            form.add_error(None, str(exc))
        except PermissionDenied:
            form.add_error(None, _("You are not authorized to import findings into this target."))
        else:
            messages.success(request, _("%(new)s new, %(closed)s closed, %(reactivated)s reactivated and "
                                        "%(untouched)s untouched findings.") % {
                "new": result.new, "closed": result.closed, "reactivated": result.reactivated,
                "untouched": result.untouched})
            return redirect("view_test", result.test.id)
    return render(request, "pro/ingest/universal_parser_import.html", {
        "parser": parser, "form": form,
        "can_change": user_has_configuration_permission(request.user, CHANGE_PERMISSION),
    })
