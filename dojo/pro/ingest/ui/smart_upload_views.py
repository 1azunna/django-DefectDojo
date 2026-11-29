"""
Smart Upload and Unassigned Findings pages (connectors-import.md "Smart Upload and Unassigned Findings"): thin views over
``dojo.pro.ingest.smart_upload``.

Uploading needs ``pro_ingest.add_smartupload``; the Unassigned Findings page and assigning need
``pro_ingest.view_unassignedfinding`` (unassigned findings belong to no asset yet, so this is a configuration
permission) and shows the user's own uploads' rows (a superuser's: everyone's). Assigning needs
``pro_ingest.change_unassignedfinding`` and the import permission on the target asset, re-checked by the service;
disregarding needs ``pro_ingest.delete_unassignedfinding``. The asset choices are the assets the user can import into,
so a hidden asset is never named. The host rules page lists and removes the rules of assets the user may edit.
"""
from urllib.parse import urlencode

from crum import impersonate
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Q
from django.db.models.fields.json import KT
from django.db.models.functions import Left
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.utils.translation import ngettext
from django.views.decorators.http import require_http_methods, require_POST

from dojo.authorization.authorization import user_has_configuration_permission, user_has_permission
from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import live
from dojo.pro.ingest import smart_upload
from dojo.pro.ingest.constants import (
    SMART_UPLOAD_PERMISSION,
    SMART_UPLOAD_STARTED,
    UNASSIGNED_CHANGE_PERMISSION,
    UNASSIGNED_DELETE_PERMISSION,
    UNASSIGNED_PAGE_SIZE,
    UNASSIGNED_RETENTION_DAYS,
    UNASSIGNED_VIEW_PERMISSION,
)
from dojo.pro.ingest.models import HostAssignment
from dojo.pro.ingest.ui.forms import SmartUploadForm
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types

FILTERS = ("q", "scan_type", "host")
RULES_PAGE_SIZE = 50


@require_http_methods(["GET", "HEAD", "POST"])
@user_is_configuration_authorized(SMART_UPLOAD_PERMISSION)
def upload(request):
    form = SmartUploadForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        options = {key: data.get(key) for key in ("scan_date", "tags", "minimum_severity", "version", "branch_tag",
                                                  "commit_hash", "build_id", "group_by", "active", "verified",
                                                  "close_old_findings")}
        try:
            smart_upload.start_smart_upload(user=request.user, scan_file=data["file"], scan_type=data["scan_type"],
                                            options=options)
        except smart_upload.SmartUploadError as exc:
            form.add_error(None, str(exc))
        else:
            messages.success(request, SMART_UPLOAD_STARTED)
            return redirect("pro_smart_upload")
    return render(request, "pro/ingest/smart_upload.html", {
        "form": form, "can_view_unassigned": user_has_configuration_permission(request.user,
                                                                               UNASSIGNED_VIEW_PERMISSION),
    })


def _filters(source) -> dict:
    # NUL never reaches a query (PostgreSQL refuses it in text)
    return {key: (source.get(key) or "").replace("\x00", "").strip()[:200] for key in FILTERS}


def _list_url(source) -> str:
    kept = {key: value for key, value in _filters(source).items() if value}
    page = (source.get("page") or "").strip()
    if page.isdigit():
        kept["page"] = page
    return reverse("pro_unassigned_findings") + (f"?{urlencode(kept)}" if kept else "")


@require_http_methods(["GET", "HEAD"])
@user_is_configuration_authorized(UNASSIGNED_VIEW_PERMISSION)
def unassigned_findings(request):
    filters = _filters(request.GET)
    visible = smart_upload.visible_unassigned(request.user)
    queryset = visible.select_related("upload__uploaded_by").only(
        "id", "title", "severity", "host", "scan_type", "created", "upload__file_name",
        "upload__uploaded_by__username").annotate(
        excerpt=Left(KT("payload__fields__description"), 160), active_flag=KT("payload__fields__active"))
    if filters["q"]:
        queryset = queryset.filter(Q(title__icontains=filters["q"]) | Q(host__icontains=filters["q"]))
    if filters["scan_type"]:
        queryset = queryset.filter(scan_type=filters["scan_type"])
    if filters["host"]:
        queryset = queryset.filter(host__icontains=filters["host"])
    page = Paginator(queryset.order_by("severity_order", "-id"), UNASSIGNED_PAGE_SIZE).get_page(request.GET.get("page"))
    kept = {key: value for key, value in filters.items() if value}
    return render(request, "pro/ingest/unassigned_findings.html", {
        "page": page, "filters": filters, "extra": f"&{urlencode(kept)}" if kept else "",
        "scan_types": list(visible.order_by("scan_type").values_list("scan_type", flat=True).distinct()),
        "products": list(live(get_authorized_products(Permissions.Import_Scan_Result, user=request.user)).only(
            "id", "name").order_by("name")),
        "organizations": _organizations(request.user),
        "can_assign": user_has_configuration_permission(request.user, UNASSIGNED_CHANGE_PERMISSION),
        "can_disregard": user_has_configuration_permission(request.user, UNASSIGNED_DELETE_PERMISSION),
        "retention_days": UNASSIGNED_RETENTION_DAYS,
    })


def _organizations(user) -> list:
    # get_authorized_product_types reads the current user (crum); it is set to the user explicitly here
    with impersonate(user):
        return list(live(get_authorized_product_types(Permissions.Product_Type_Add_Product)).only(
            "id", "name").order_by("name"))


@require_POST
@user_is_configuration_authorized(UNASSIGNED_CHANGE_PERMISSION)
def assign(request):
    ids = request.POST.getlist("ids")
    try:
        if request.POST.get("mode") == "new":
            result = smart_upload.assign(ids, user=request.user, new_asset_name=request.POST.get("name", ""),
                                         organization=request.POST.get("organization"))
        else:
            result = smart_upload.assign(ids, user=request.user, product=request.POST.get("product"))
    except smart_upload.SmartUploadError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, ngettext("%(count)s finding assigned to %(asset)s.",
                                           "%(count)s findings assigned to %(asset)s.", result.assigned)
                         % {"count": result.assigned, "asset": result.product.name})
        if result.rules_refused:
            messages.warning(request, ngettext(
                "%(count)s host was not recorded as a rule: recording rules needs the host rule permission and Edit "
                "on the asset, and a host another asset holds needs Edit on that asset too. Later scans of it stay "
                "unassigned.",
                "%(count)s hosts were not recorded as rules: recording rules needs the host rule permission and Edit "
                "on the asset, and a host another asset holds needs Edit on that asset too. Later scans of them stay "
                "unassigned.", result.rules_refused) % {"count": result.rules_refused})
    return redirect(_list_url(request.POST))


@require_POST
@user_is_configuration_authorized(UNASSIGNED_DELETE_PERMISSION)
def disregard(request):
    try:
        count = smart_upload.disregard(request.POST.getlist("ids"), user=request.user)
    except smart_upload.SmartUploadError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, ngettext("%(count)s finding disregarded.", "%(count)s findings disregarded.", count)
                         % {"count": count})
    return redirect(_list_url(request.POST))


@login_required
@require_http_methods(["GET", "HEAD"])
def host_assignments(request):
    """The host rules of the assets the user may edit (Product_Edit), newest first."""
    editable = get_authorized_products(Permissions.Product_Edit, user=request.user)
    queryset = HostAssignment.objects.filter(product__in=editable).select_related("product", "created_by").order_by(
        "-id")
    page = Paginator(queryset, RULES_PAGE_SIZE).get_page(request.GET.get("page"))
    return render(request, "pro/ingest/host_assignments.html", {"page": page})


@login_required
@require_POST
def remove_host_assignment(request, rid):
    pk = smart_upload._pk(rid)
    rule = HostAssignment.objects.select_related("product").filter(pk=pk).first() if pk else None
    # A rule of an asset the user cannot edit gets the answer of one that does not exist. Rules of an archived asset
    # can be removed on purpose: they still route scans (refused on import), and removing one is how it is undone
    if rule is None or not user_has_permission(request.user, rule.product, Permissions.Product_Edit):
        messages.error(request, _("Host rule not found."))
    else:
        host = rule.host
        rule.delete()
        messages.success(request, _("Host rule %(host)s removed. Later scans of it are no longer routed to %(asset)s.")
                         % {"host": host, "asset": rule.product.name})
    return redirect("pro_host_assignments")
